/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/yaml"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/ask"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/selection"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/fleetclient"
)

// The tools with which a person starts, follows and stops Investigations. Starting and stopping write in the person's
// name, after their yes in their own client: vexplain-mcp has no right of its own to write Investigations, and the API
// server checks the person's.
const (
	toolStartInvestigation = "start_investigation"
	toolGetInvestigation   = "get_investigation"
	toolStopInvestigation  = "stop_investigation"
)

const (
	// defaultMaxCases is how many cases an Investigation hands to the model unless the call says otherwise.
	defaultMaxCases = 50
	// shownNote is how many characters of the note, or of a Verdict's reason, the question shows.
	shownNote = 100
	// maxRunsCounted is how many of a playbook's latest judged runs the mean of their tokens is taken over.
	maxRunsCounted = 100
	// investigationsResource is the resource of the Investigations, which a person's rights are asked for.
	investigationsResource = "investigations"
	// startCommand applies the manifest of start_investigation.
	startCommand = "kubectl create -f -"
)

// The schemas of the tools' arguments.
const (
	namespaceArg = `{"type": "string", "minLength": 1, "maxLength": 63, "pattern": "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$", "description": "The namespace of the Investigation. Without it, the one that vexplain-mcp is set up with."}`
	startArg     = `{"type": "object", "additionalProperties": false, "properties": {
  "value": {"type": "string", "minLength": 1, "maxLength": 1024, "description": "A value that find_cases found, such as a CVE's ID: whole, upper and lower case as written. Give it or needsAction."},
  "needsAction": {"type": "string", "enum": ["Immediate"], "description": "Instead of a value: the findings that need action at once."},
  "playbook": {"type": "string", "minLength": 1, "maxLength": 253, "description": "The name of a Playbook. Without it, every playbook in which the value is found."},
  "note": {"type": "string", "minLength": 1, "maxLength": 500, "description": "A note for the agent, which directs what it looks at and is never proof."},
  "maxCases": {"type": "integer", "minimum": 1, "maximum": 1000, "description": "The most cases that each Investigation hands to the model: 50 without it."},
  "namespace": ` + namespaceArg + `}}`
	investigationArg = `{"type": "object", "additionalProperties": false, "required": ["name"], "properties": {
  "name": {"type": "string", "minLength": 1, "maxLength": 253, "description": "The name of the Investigation."},
  "namespace": ` + namespaceArg + `}}`
)

// The notes of start_investigation's answers that wrote nothing.
const (
	nothingOpen = "No playbook where the value is found has a case to hand to the agent, so nothing was started and " +
		"nobody was asked. notStarted says why for each, and the lookup says where each case stands, and where " +
		"vexplain can't tell."
	notActedFor = "The API server refused to let vexplain-mcp write in the person's name, so nothing was written: " +
		"for example, the component that lets vexplain-mcp act for people is missing; the reason is in " +
		"vexplain-mcp's log. Show the person the manifest: if they want it, they apply it with the command, as " +
		"themselves."
	noLongerOpen = "No playbook where the value is found has a case to hand to the agent any more, so nothing was " +
		"started."
)

// notStarted is a playbook in which the value is found, and why no Investigation of it starts.
type notStarted struct {
	Playbook string `json:"playbook"`
	Why      string `json:"why"`
}

// nothingStarted is start_investigation's answer where it starts nothing: why, and the lookup.
type nothingStarted struct {
	Written    bool         `json:"written"`
	Note       string       `json:"note"`
	NotStarted []notStarted `json:"notStarted"`
	Lookup     any          `json:"lookup"`
}

// writeScheme knows the kinds that vexplain-mcp writes in a person's name.
var writeScheme = func() *runtime.Scheme {
	s := runtime.NewScheme()
	if err := triagev1alpha1.AddToScheme(s); err != nil {
		panic(err)
	}
	return s
}()

// startArgs are the arguments of start_investigation.
type startArgs struct {
	Value       string `json:"value"`
	NeedsAction string `json:"needsAction"`
	Playbook    string `json:"playbook"`
	Note        string `json:"note"`
	MaxCases    *int32 `json:"maxCases"`
	Namespace   string `json:"namespace"`
}

// investigationArgs name one Investigation.
type investigationArgs struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// investigationTools returns the tools that start, follow and stop Investigations.
func (s *Server) investigationTools() []personTool {
	return []personTool{
		inPersonsName(toolStartInvestigation, "Start an Investigation of a value that find_cases found, or of "+
			"what needs action at once: one for each playbook in which the value has open cases, which runs once and "+
			"hands at most maxCases of them to the model. It asks the person in their client first, so don't ask in "+
			"the chat; it writes in their name after a yes. Where nothing is open, it starts nothing and answers the "+
			"lookup.", startArg, adds, s.startInvestigation),
		inPersonsName(toolGetInvestigation, "Read how far an Investigation is: its status, and the Assessments "+
			"that it handed out in short rows. Nothing says when it is done: ask again.", investigationArg,
			reads, s.getInvestigation),
		inPersonsName(toolStopInvestigation, "Stop an Investigation: its waiting cases leave the queue, its "+
			"running ones are cancelled, and what is assessed stays. It asks the person in their client first, so "+
			"don't ask in the chat; it writes in their name after a yes.", investigationArg, takesAway,
			s.stopInvestigation),
	}
}

// inPersonsName returns the people's tool whose arguments are those of the schema, a type A. It refuses a caller
// without a name before anything else, and checks the arguments against the schema; serve asks the person's rights.
func inPersonsName[A any](name, description, schema string, hints *mcp.ToolAnnotations,
	serve func(ctx context.Context, call *mcp.CallToolRequest, who identity.Caller, args A) (any, error)) personTool {
	raw := json.RawMessage(schema)
	compiled := compile(name, raw)
	return personTool{
		definition: &mcp.Tool{Name: name, Description: description, InputSchema: raw, Annotations: hints},
		serve: func(ctx context.Context, call *mcp.CallToolRequest, who identity.Caller) (any, error) {
			if who.Name == "" {
				return nil, errNoCaller
			}
			arguments, err := checked(compiled, name, call.Params.Arguments)
			if err != nil {
				return nil, err
			}
			var args A
			if err := json.Unmarshal(arguments, &args); err != nil {
				return nil, errArguments
			}
			return serve(ctx, call, who, args)
		},
	}
}

// actingFor returns a client whose requests act for who, with vexplain-mcp's own token. A caller without a name is
// refused: a request that names nobody would run as vexplain-mcp itself.
func (s *Server) actingFor(who identity.Caller) (client.Client, error) {
	if who.Name == "" {
		return nil, errNoCaller
	}
	if s.o.Config == nil || s.o.Mapper == nil {
		return nil, errors.New("vexplain-mcp is set up to write nothing")
	}
	acting, err := client.New(identity.Impersonating(s.o.Config, who), client.Options{Scheme: writeScheme,
		Mapper: s.o.Mapper})
	if err != nil {
		return nil, fmt.Errorf("vexplain-mcp could not build its client to write in the person's name: %w", err)
	}
	return acting, nil
}

// namespaceOf returns the namespace that a call names, or else the one that vexplain-mcp is set up with.
func (s *Server) namespaceOf(named string) (string, error) {
	switch {
	case named != "":
		return named, nil
	case s.o.InvestigationNamespace != "":
		return s.o.InvestigationNamespace, nil
	}
	return "", gateway.Refuse("name the namespace of the Investigation: vexplain-mcp is set up with none")
}

// picked is what one Investigation that start_investigation writes picks, as its question counts it: the open cases
// that go to the model, the cases settled or decided already, and the mean tokens of the playbook's judged runs.
type picked struct {
	Playbook string
	ToModel  int
	// ToPeople says that the playbook's profile leaves its cases to people's agents, which take them: no model gets them.
	ToPeople   bool
	Settled    int
	Decided    int
	MeanTokens int64
	Runs       int
	// Existing counts the Investigations in the namespace with the same playbook and selector, so that a second yes to
	// the same numbers, once the first has written, is asked again.
	Existing int
}

// plannedStart is what start_investigation writes, and what it asks about.
type plannedStart struct {
	namespace      string
	note           string
	investigations []*triagev1alpha1.Investigation
	picks          []picked
	manifest       string
}

// startInvestigation asks the person's rights, looks the value up, and answers the lookup where nothing is open.
// Otherwise it runs the Investigations as a dry run in the person's name, so that nobody is asked about what they may
// not do, then asks them, and after a yes writes them.
func (s *Server) startInvestigation(ctx context.Context, call *mcp.CallToolRequest, who identity.Caller,
	args startArgs) (any, error) {
	if (args.Value == "") == (args.NeedsAction == "") {
		return nil, gateway.Refuse("give a value or needsAction, and not both")
	}
	if args.Note != "" && strings.TrimSpace(args.Note) == "" {
		return nil, gateway.Refuse("the note is only spaces: give one, or none")
	}
	namespace, err := s.namespaceOf(args.Namespace)
	if err != nil {
		return nil, err
	}
	if err := s.mayAll(ctx, who, "starting an Investigation needs"+nothingWritten,
		access{right: right{verbCreate, triageGroup, investigationsResource}, namespace: namespace},
		// The question counts the namespace's Investigations of the same cases.
		access{right: right{verbList, triageGroup, investigationsResource}, namespace: namespace},
		access{right: right{verbList, fleetGroup, results}}, access{right: right{verbList, triageGroup, assessments}},
	); err != nil {
		return nil, err
	}
	acting, err := s.actingFor(who)
	if err != nil {
		return nil, err
	}
	// A call that answers is planned, and refused, by the question alone, under the Asker's lock, so that a repeat of
	// a spent answer gets that answer before anything that has changed since refuses it.
	fresh := !answers(call)
	var planned plannedStart
	if fresh {
		var nothing any
		if planned, nothing, err = s.planStart(ctx, args, namespace); err != nil || nothing != nil {
			return nothing, err
		}
	}
	// replan plans anew, as the question and the try of a call that answers do.
	replan := func(ctx context.Context) error {
		latest, nothing, err := s.planStart(ctx, args, namespace)
		switch {
		case err != nil:
			return err
		case nothing != nil:
			return gateway.Refuse(noLongerOpen)
		}
		planned = latest
		return nil
	}
	// The question is counted anew when the person's answer comes, so that the yes holds for what is written.
	question := func(ctx context.Context) (ask.Question, error) {
		if fresh {
			fresh = false
			return planned.question(), nil
		}
		if err := replan(ctx); err != nil {
			return ask.Question{}, err
		}
		return planned.question(), nil
	}
	// The try writes what the question was last asked about, and plans first where nothing was planned yet: for a
	// client that can't ask, whose answer comes without a question.
	try := func(ctx context.Context) (attempt, error) {
		if len(planned.investigations) == 0 {
			if err := replan(ctx); err != nil {
				return attempt{}, err
			}
		}
		return s.dryRun(ctx, func() error {
			for _, inv := range planned.investigations {
				if err := acting.Create(ctx, inv.DeepCopy(), client.DryRunAll); err != nil {
					return err
				}
			}
			return nil
		}, planned.manifest, startCommand)
	}
	write := func(ctx context.Context) (any, error) {
		type started struct {
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
			Playbook  string `json:"playbook"`
		}
		var written []started
		for _, inv := range planned.investigations {
			created := inv.DeepCopy()
			if err := acting.Create(ctx, created); err != nil {
				before := make([]string, 0, len(written))
				for _, w := range written {
					before = append(before, w.Namespace+"/"+w.Name)
				}
				return nil, s.writeFailed(ctx, "create the Investigation of "+inv.Spec.PlaybookRef.Name, err, before)
			}
			written = append(written, started{created.Namespace, created.Name, created.Spec.PlaybookRef.Name})
		}
		return struct {
			Written        bool      `json:"written"`
			Investigations []started `json:"investigations"`
			Note           string    `json:"note"`
		}{true, written, "get_investigation tells how far each is."}, nil
	}
	return s.asking(ctx, call, who, toolStartInvestigation, question, try, write)
}

// dryRun runs write, a dry run in the person's name, and returns the attempt of the manifest and the command. When
// the API server refuses it, the rights of the person having been asked before, it is vexplain-mcp that may not act
// for them: the attempt is refused with the manifest, the command, and why nothing was written. Any other failure is
// an error, which names no text of the API server's.
func (s *Server) dryRun(ctx context.Context, write func() error, manifest, command string) (attempt, error) {
	tried := attempt{manifest: manifest, command: command}
	err := write()
	switch {
	case err == nil:
		return tried, nil
	case apierrors.IsForbidden(err):
		logf.FromContext(ctx).Info("The API server refused to let vexplain-mcp act for a person", "error", err.Error())
		tried.refused = unwritten{Manifest: manifest, Command: command, Note: notActedFor}
		return tried, nil
	case apierrors.IsNotFound(err):
		return attempt{}, gateway.Refuse("the API server has nothing of what the write names, such as its namespace: " +
			"nothing was written")
	}
	return attempt{}, s.unavailable(ctx, "try the write as a dry run", err)
}

// writeFailed returns the error of a write in the person's name, which names what was written before it, and no text
// of the API server's, which goes to the log.
func (s *Server) writeFailed(ctx context.Context, step string, err error, before []string) error {
	logf.FromContext(ctx).Error(err, "Could not write in a person's name", "step", step)
	text := "vexplain-mcp could not " + step + ": ask again"
	if apierrors.IsForbidden(err) {
		text = "the API server refused to " + step + " in the person's name"
	}
	if len(before) > 0 {
		text += "; written before it: " + strings.Join(before, ", ")
	}
	return errors.New(text)
}

// where is a playbook in which the lookup found what an Investigation starts on: the labels that pick its results,
// and its cases that rules settled or a decision decided already.
type where struct {
	playbook         string
	selector         map[string]string
	settled, decided int
}

// planStart returns the Investigations that the arguments start, one for each playbook in which the lookup found the
// value and the hub would pick open cases, and what the question counts of each. Where it would start none, it
// returns the answer that starts nothing instead: why, for each playbook where the value is found, and the lookup as
// find_cases answers it.
func (s *Server) planStart(ctx context.Context, args startArgs, namespace string) (plannedStart, any, error) {
	byValue, needed, err := s.lookup(ctx, findArgs{Value: args.Value, Playbook: args.Playbook})
	if err != nil {
		return plannedStart{}, nil, err
	}
	var found []where
	if byValue != nil {
		for _, p := range byValue.Playbooks {
			if len(p.Groups) == 0 {
				continue
			}
			w := where{playbook: p.Playbook,
				selector: map[string]string{fleetv1beta1.FindingLabelPrefix + p.Field: fleetv1beta1.LabelValue(byValue.Value)}}
			for _, g := range p.Groups {
				switch g.State {
				case cases.Settled:
					w.settled += g.Cases
				case cases.Decided:
					w.decided += g.Cases
				}
			}
			found = append(found, w)
		}
	} else {
		for _, p := range needed.Playbooks {
			if !slices.ContainsFunc(p.Groups, func(g actionGroup) bool { return g.Urgency == args.NeedsAction }) {
				continue
			}
			found = append(found, where{playbook: p.Playbook,
				selector: map[string]string{fleetv1beta1.LabelNeedsAction: args.NeedsAction}})
		}
	}
	planned := plannedStart{namespace: namespace, note: args.Note}
	// Read without a cache: the Investigation that the last yes wrote must count at once.
	var existing triagev1alpha1.InvestigationList
	if len(found) > 0 {
		if err := s.o.Reader.List(ctx, &existing, client.InNamespace(namespace)); err != nil {
			return plannedStart{}, nil, s.unavailable(ctx, "list the Investigations of the namespace", err)
		}
	}
	skipped := []notStarted{}
	for _, w := range found {
		var pb configv1beta1.Playbook
		if err := s.o.Client.Get(ctx, client.ObjectKey{Name: w.playbook}, &pb); err != nil {
			return plannedStart{}, nil, s.unavailable(ctx, "read the Playbook "+w.playbook, err)
		}
		inv, open, why, err := s.investigationOf(ctx, args, namespace, &pb, w.selector)
		if err != nil {
			return plannedStart{}, nil, err
		}
		if inv == nil {
			skipped = append(skipped, notStarted{w.playbook, why})
			continue
		}
		if byValue == nil { // the groups of a value have told it already
			if w.settled, w.decided, err = s.settledAndDecided(ctx, w.playbook, w.selector); err != nil {
				return plannedStart{}, nil, err
			}
		}
		mean, runs, err := s.meanTokens(ctx, w.playbook)
		if err != nil {
			return plannedStart{}, nil, err
		}
		toPeople, err := s.toPeople(ctx, &pb)
		if err != nil {
			return plannedStart{}, nil, err
		}
		planned.investigations = append(planned.investigations, inv)
		planned.picks = append(planned.picks, picked{Playbook: w.playbook, ToModel: min(int(inv.Spec.MaxCases), open),
			Settled: w.settled, Decided: w.decided, MeanTokens: mean, Runs: runs, Existing: alike(existing.Items, inv),
			ToPeople: toPeople})
	}
	if len(planned.investigations) == 0 {
		nothing := nothingStarted{Note: nothingOpen, NotStarted: skipped}
		around, _ := json.Marshal(nothing)
		if byValue != nil {
			fitAnswer(byValue, len(around))
			nothing.Lookup = *byValue
		} else {
			fitAnswer(needed, len(around))
			nothing.Lookup = *needed
		}
		return plannedStart{}, nothing, nil
	}
	docs := make([]string, 0, len(planned.investigations))
	for _, inv := range planned.investigations {
		raw, err := yaml.Marshal(manifestOf(inv))
		if err != nil {
			return plannedStart{}, nil, s.unavailable(ctx, "write the manifest", err)
		}
		docs = append(docs, string(raw))
	}
	planned.manifest = strings.Join(docs, "---\n")
	return planned, nil, nil
}

// investigationOf returns the Investigation that starts on the playbook's results that the selector picks, and how many
// open cases the hub would pick for it. Where none starts, it returns nil and why. A triage section that isn't checked
// yet is no reason: the Investigation waits for the check itself.
func (s *Server) investigationOf(ctx context.Context, args startArgs, namespace string, pb *configv1beta1.Playbook,
	selector map[string]string) (inv *triagev1alpha1.Investigation, open int, why string, err error) {
	if pb.Spec.Triage == nil {
		return nil, 0, "no agent investigates its cases: it has no triage section", nil
	}
	if valid := conditions.At(pb.Status.Conditions, configv1beta1.ConditionTriageValid, pb.Generation); valid != nil &&
		valid.Status != metav1.ConditionTrue {
		return nil, 0, "its triage section isn't valid, so none of its cases is handed out: " + valid.Message, nil
	}
	inv = &triagev1alpha1.Investigation{
		TypeMeta:   metav1.TypeMeta{APIVersion: triagev1alpha1.GroupVersion.String(), Kind: "Investigation"},
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, GenerateName: generatedName(args) + "-"},
		Spec: triagev1alpha1.InvestigationSpec{
			PlaybookRef:    triagev1alpha1.PlaybookReference{Name: pb.Name},
			ResultSelector: &metav1.LabelSelector{MatchLabels: selector},
			Trigger:        &triagev1alpha1.InvestigationTrigger{Type: triagev1alpha1.TriggerOnce},
			MaxCases:       ptr.Deref(args.MaxCases, defaultMaxCases),
		},
	}
	if args.Note != "" {
		inv.Spec.Context = ptr.To(args.Note)
	}
	chosen, err := selection.Select(ctx, s.o.Hub, s.o.Evidence, pb, inv)
	var conditionErr selection.ConditionError
	var selectorErr selection.SelectorError
	switch {
	case errors.As(err, &conditionErr), errors.As(err, &selectorErr):
		return nil, 0, "", gateway.Refuse("the playbook %s can't pick its cases: %v", pb.Name, err)
	case err != nil:
		return nil, 0, "", s.unavailable(ctx, "pick the cases of the playbook "+pb.Name, err)
	case len(chosen.Cases) == 0 && len(chosen.Waiting) > 0:
		return nil, 0, fmt.Sprintf("none of its cases is open: %d wait for evidence, and its rules judge them once the "+
			"evidence is back", len(chosen.Waiting)), nil
	case len(chosen.Cases) == 0:
		return nil, 0, "none of its cases is open and meets its conditions: rules or decisions have settled them, or " +
			"its conditions leave them out", nil
	}
	return inv, len(chosen.Cases), "", nil
}

// manifestOf returns the Investigation as a manifest shows it: what is written, without an empty status or metadata.
func manifestOf(inv *triagev1alpha1.Investigation) map[string]any {
	return manifestFrom(inv.TypeMeta, map[string]any{"generateName": inv.GenerateName, "namespace": inv.Namespace},
		inv.Spec)
}

// manifestFrom returns an object as a manifest shows it: its type, the metadata that is written, and its spec.
func manifestFrom(t metav1.TypeMeta, metadata map[string]any, spec any) map[string]any {
	return map[string]any{"apiVersion": t.APIVersion, "kind": t.Kind, "metadata": metadata, "spec": spec}
}

// generatedName returns the start of the names of the Investigations of a call: the value, as far as a name can hold
// it, or the urgency that needs action.
func generatedName(args startArgs) string {
	if args.NeedsAction != "" {
		return "needs-action-" + strings.ToLower(args.NeedsAction)
	}
	return cmp.Or(namePart(args.Value), "investigation")
}

// namePart returns the text as the start of a generated name holds it: in small letters, every run of characters that
// a name can't hold as one dash, at most 40 characters, and no dash at either end; "" where nothing is left.
func namePart(text string) string {
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(strings.TrimSpace(text)))
	for strings.Contains(name, "--") {
		name = strings.ReplaceAll(name, "--", "-")
	}
	return strings.Trim(name[:min(len(name), 40)], "-")
}

// settledAndDecided counts the cases of the playbook whose results the selector picks, each read whole, that rules
// settled and that a decision decided.
//
// shortcut: one list per picked case, as the pick itself makes them again; count with the pick when the lists show.
func (s *Server) settledAndDecided(ctx context.Context, playbook string, selector map[string]string) (
	settled, decided int, err error) {
	byLabels := client.MatchingLabels{fleetv1beta1.LabelPlaybook: playbook}
	maps.Copy(byLabels, selector)
	picked, whole := cases.NewGroups(playbook), cases.NewGroups(playbook)
	if err := fleetclient.ListResults(ctx, s.o.Hub, picked.Add, byLabels); err != nil {
		return 0, 0, s.unavailable(ctx, "read the results of the playbook "+playbook, err)
	}
	for _, c := range picked.Cases() {
		if err := selection.ReadCase(ctx, s.o.Hub, whole, c); err != nil {
			return 0, 0, s.unavailable(ctx, "read the results of a case of the playbook "+playbook, err)
		}
	}
	all := whole.Cases()
	byName, err := s.assessmentsOf(ctx, all)
	if err != nil {
		return 0, 0, err
	}
	for _, c := range all {
		switch cases.StateOf(c, byName[c.Name()]) {
		case cases.Settled:
			settled++
		case cases.Decided:
			decided++
		}
	}
	return settled, decided, nil
}

// meanTokens returns the mean of the tokens, read and written, of the playbook's latest judged runs that counted
// them, and how many it is taken over.
//
// shortcut: one list of every Assessment of the playbook; read the latest by pages when a playbook's Assessments show
// in the time of a call.
func (s *Server) meanTokens(ctx context.Context, playbook string) (int64, int, error) {
	var list triagev1alpha1.AssessmentList
	if err := s.o.Reader.List(ctx, &list, client.MatchingLabels{triagev1alpha1.LabelPlaybook: playbook}); err != nil {
		return 0, 0, s.unavailable(ctx, "list the Assessments of the playbook "+playbook, err)
	}
	runs := slices.DeleteFunc(list.Items, func(a triagev1alpha1.Assessment) bool {
		u := a.Status.Usage
		return reasonOf(a.Status.Conditions, configv1beta1.ConditionReady) != triagev1alpha1.ReasonJudged || u == nil ||
			u.InputTokens == nil && u.OutputTokens == nil
	})
	slices.SortFunc(runs, func(a, b triagev1alpha1.Assessment) int { // the latest first, and those without a time last
		return cmp.Compare(timeOf(b.Status.CompletionTime), timeOf(a.Status.CompletionTime))
	})
	runs = runs[:min(len(runs), maxRunsCounted)]
	if len(runs) == 0 {
		return 0, 0, nil
	}
	var sum int64
	for _, a := range runs {
		sum += ptr.Deref(a.Status.Usage.InputTokens, 0) + ptr.Deref(a.Status.Usage.OutputTokens, 0)
	}
	return sum / int64(len(runs)), len(runs), nil
}

// timeOf returns the time in Unix nanoseconds, and 0 without one.
func timeOf(t *metav1.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixNano()
}

// question returns what the person is asked before the Investigations are written: what is handed to the model or
// left to people's agents, what is settled or decided already with the tokens that a run takes, and the start of the
// note. A yes holds for the manifest as it is written and for the numbers.
//
// shortcut: the manifest and the lines grow by each playbook in which the value is found, and aren't fitted to an
// answer's 40,000 characters, nor to a client's window; cap the playbooks of one call when a value is found in more
// than a few dozen.
func (p plannedStart) question() ask.Question {
	var toModel, toPeople []string
	counts := make([]string, 0, len(p.picks))
	for _, k := range p.picks {
		each := &toModel
		if k.ToPeople {
			each = &toPeople
		}
		if len(toModel)+len(toPeople) == 0 {
			*each = append(*each, fmt.Sprintf("up to %d open cases of %s", k.ToModel, k.Playbook))
		} else {
			*each = append(*each, fmt.Sprintf("up to %d of %s", k.ToModel, k.Playbook))
		}
		tokens := "no earlier run counted its tokens"
		if k.Runs > 0 {
			tokens = fmt.Sprintf("a run took %d tokens on average, and one that fails is repeated", k.MeanTokens)
		}
		count := fmt.Sprintf("%s: %d settled and %d decided already; %s.", k.Playbook, k.Settled, k.Decided, tokens)
		switch {
		case k.Existing == 1:
			count += " 1 such investigation exists already."
		case k.Existing > 1:
			count += fmt.Sprintf(" %d such investigations exist already.", k.Existing)
		}
		counts = append(counts, count)
	}
	what := "Start an investigation"
	if len(p.picks) > 1 {
		what = fmt.Sprintf("Start %d investigations", len(p.picks))
	}
	var where []string
	if len(toModel) > 0 {
		where = append(where, strings.Join(toModel, ", ")+" go to the model")
	}
	if len(toPeople) > 0 {
		where = append(where, strings.Join(toPeople, ", ")+" wait for people's agents, which take them")
	}
	return ask.Question{
		Lines: [3]string{fmt.Sprintf("%s in %s: %s.", what, p.namespace, strings.Join(where, "; ")),
			strings.Join(counts, " "), noteLine(p.note)},
		About: fmt.Appendf([]byte(p.manifest), "\n%+v", p.picks),
	}
}

// noteLine returns the question's line of the note for the agent: its start, on one line.
func noteLine(note string) string {
	if note == "" {
		return "Note for the agent: none."
	}
	return "Note for the agent: " + startOf(note)
}

// startOf returns the start of a person's text, on one line, as a question shows it, without the characters that
// quote takes out, so that text from others can't hide what a question says.
func startOf(text string) string {
	shown := strings.Join(strings.Fields(stripped(text).(string)), " ")
	if utf8.RuneCountInString(shown) > shownNote {
		shown = string([]rune(shown)[:shownNote]) + "…"
	}
	return shown
}

// getInvestigation returns the Investigation's status, its author, and the Assessments that it handed out in short
// rows, as many as fit an answer.
//
// shortcut: it lists every Assessment of the Investigation's playbook, since no label names the Investigation, and
// keeps those that it handed out; label an Assessment with its Investigation when a playbook's show in a call's time.
func (s *Server) getInvestigation(ctx context.Context, _ *mcp.CallToolRequest, who identity.Caller,
	args investigationArgs) (any, error) {
	namespace, err := s.namespaceOf(args.Namespace)
	if err != nil {
		return nil, err
	}
	if err := s.mayAll(ctx, who, "this tool reads",
		access{right: right{verbGet, triageGroup, investigationsResource}, namespace: namespace, name: args.Name},
		access{right: right{verbList, triageGroup, assessments}}); err != nil {
		return nil, err
	}
	inv, err := s.investigation(ctx, namespace, args.Name)
	if err != nil {
		return nil, err
	}
	var list triagev1alpha1.AssessmentList
	if err := s.o.Reader.List(ctx, &list,
		client.MatchingLabels{triagev1alpha1.LabelPlaybook: inv.Spec.PlaybookRef.Name}); err != nil {
		return nil, s.unavailable(ctx, "list the Assessments of the Investigation", err)
	}
	rows := []assessmentRow{}
	for i := range list.Items {
		if ref := list.Items[i].Status.InvestigationRef; ref != nil && ref.UID == string(inv.UID) {
			rows = append(rows, rowOf(&list.Items[i]))
		}
	}
	found := struct {
		Namespace   string                             `json:"namespace"`
		Name        string                             `json:"name"`
		Playbook    string                             `json:"playbook"`
		Author      string                             `json:"author"`
		State       triagev1alpha1.InvestigationState  `json:"state"`
		MaxCases    int32                              `json:"maxCases"`
		Selector    *metav1.LabelSelector              `json:"resultSelector,omitempty"`
		Note        *quoted                            `json:"note,omitempty"`
		Status      triagev1alpha1.InvestigationStatus `json:"status"`
		Assessments []assessmentRow                    `json:"assessments"`
		Left        int                                `json:"left"`
	}{Namespace: inv.Namespace, Name: inv.Name, Playbook: inv.Spec.PlaybookRef.Name,
		Author: cmp.Or(inv.Annotations[triagev1alpha1.AnnotationAuthor], "unknown"),
		State:  ptr.Deref(inv.Spec.State, triagev1alpha1.InvestigationEnabled), MaxCases: inv.Spec.MaxCases,
		Selector: inv.Spec.ResultSelector, Status: inv.Status, Assessments: []assessmentRow{}}
	if inv.Spec.Context != nil { // a person's words
		note := quote(*inv.Spec.Context)
		found.Note = &note
	}
	around, _ := json.Marshal(found)
	found.Assessments, found.Left = fit(rows, len(around)+answerAround)
	return found, nil
}

// investigation returns the Investigation, from the cache.
func (s *Server) investigation(ctx context.Context, namespace, name string) (*triagev1alpha1.Investigation, error) {
	var inv triagev1alpha1.Investigation
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &inv); {
	case apierrors.IsNotFound(err):
		return nil, gateway.Refuse("there is no Investigation %s/%s: one that was just started can take a moment "+
			"to show", namespace, name)
	case err != nil:
		return nil, s.unavailable(ctx, "read the Investigation", err)
	}
	return &inv, nil
}

// stopInvestigation asks the person's rights, tries the stop as a dry run in their name, asks them, and after a yes
// sets the Investigation's state to Disabled with a merge patch, which holds only for the object that was asked about.
func (s *Server) stopInvestigation(ctx context.Context, call *mcp.CallToolRequest, who identity.Caller,
	args investigationArgs) (any, error) {
	namespace, err := s.namespaceOf(args.Namespace)
	if err != nil {
		return nil, err
	}
	if err := s.mayAll(ctx, who, "stopping an Investigation needs"+nothingWritten,
		access{right: right{"patch", triageGroup, investigationsResource}, namespace: namespace, name: args.Name},
		access{right: right{verbGet, triageGroup, investigationsResource}, namespace: namespace, name: args.Name},
	); err != nil {
		return nil, err
	}
	acting, err := s.actingFor(who)
	if err != nil {
		return nil, err
	}
	// The Investigation as it is now, which a stop is about: there is none to stop when it is gone or stopped.
	stoppable := func(ctx context.Context) (*triagev1alpha1.Investigation, error) {
		inv, err := s.investigation(ctx, namespace, args.Name)
		if err != nil {
			return nil, err
		}
		if ptr.Deref(inv.Spec.State, triagev1alpha1.InvestigationEnabled) == triagev1alpha1.InvestigationDisabled {
			return nil, gateway.Refuse("the Investigation %s/%s is stopped already", namespace, args.Name)
		}
		return inv, nil
	}
	target := func() *triagev1alpha1.Investigation {
		return &triagev1alpha1.Investigation{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: args.Name}}
	}
	// The patch of the Investigation that the question was last asked about. As start_investigation's, a call that
	// answers is refused by the question alone, after a spent answer.
	var patch []byte
	try := func(ctx context.Context) (attempt, error) {
		if patch == nil { // nothing was asked yet
			inv, err := stoppable(ctx)
			if err != nil {
				return attempt{}, err
			}
			patch = stopPatch(inv.UID)
		}
		command := fmt.Sprintf("kubectl patch investigations.%s %s -n %s --type merge -p '%s'", triageGroup,
			args.Name, namespace, patch)
		return s.dryRun(ctx, func() error {
			return acting.Patch(ctx, target(), client.RawPatch(types.MergePatchType, patch), client.DryRunAll)
		}, string(patch), command)
	}
	question := func(ctx context.Context) (ask.Question, error) {
		inv, err := stoppable(ctx)
		if err != nil {
			return ask.Question{}, err
		}
		patch = stopPatch(inv.UID)
		counts := ptr.Deref(inv.Status.Cases, triagev1alpha1.InvestigationCases{})
		lines := [3]string{
			fmt.Sprintf("Stop the investigation %s/%s of %s: its waiting cases leave the queue, and its running ones "+
				"are cancelled.", namespace, args.Name, inv.Spec.PlaybookRef.Name),
			fmt.Sprintf("%d wait and %d run; the %d judged stay as they are.", ptr.Deref(counts.Queued, 0),
				ptr.Deref(counts.Running, 0), ptr.Deref(counts.Judged, 0)),
			noteLine(ptr.Deref(inv.Spec.Context, "")),
		}
		return ask.Question{Lines: lines, About: fmt.Appendf(patch, "\n%s/%s\nstate %s\n%s\n%s", namespace,
			args.Name, ptr.Deref(inv.Spec.State, ""), lines[0], lines[1])}, nil
	}
	write := func(ctx context.Context) (any, error) {
		stopped := target()
		if err := acting.Patch(ctx, stopped, client.RawPatch(types.MergePatchType, patch)); err != nil {
			return nil, s.writeFailed(ctx, "stop the Investigation "+namespace+"/"+args.Name, err, nil)
		}
		return struct {
			Written   bool                              `json:"written"`
			Namespace string                            `json:"namespace"`
			Name      string                            `json:"name"`
			State     triagev1alpha1.InvestigationState `json:"state"`
		}{true, namespace, args.Name, ptr.Deref(stopped.Spec.State, "")}, nil
	}
	return s.asking(ctx, call, who, toolStopInvestigation, question, try, write)
}

// stopPatch is the merge patch that stops the Investigation of the UID, and only that one: the API server refuses it
// for another object of the name.
func stopPatch(uid types.UID) []byte {
	return fmt.Appendf(nil, `{"metadata":{"uid":%q},"spec":{"state":%q}}`, uid, triagev1alpha1.InvestigationDisabled)
}

// alike counts the Investigations with the playbook and the selector of inv.
func alike(existing []triagev1alpha1.Investigation, inv *triagev1alpha1.Investigation) int {
	n := 0
	for _, e := range existing {
		if e.Spec.PlaybookRef == inv.Spec.PlaybookRef &&
			equality.Semantic.DeepEqual(e.Spec.ResultSelector, inv.Spec.ResultSelector) {
			n++
		}
	}
	return n
}

// toPeople says whether the playbook's profile leaves its cases to people's agents. A profile that doesn't exist
// says nothing of people, and the question words its cases as the model's.
func (s *Server) toPeople(ctx context.Context, pb *configv1beta1.Playbook) (bool, error) {
	if pb.Spec.Triage == nil {
		return false, nil
	}
	var p configv1alpha1.AgentProfile
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Name: pb.Spec.Triage.AgentProfileRef.Name}, &p); {
	case apierrors.IsNotFound(err):
		return false, nil
	case err != nil:
		return false, s.unavailable(ctx, "read the AgentProfile of the playbook "+pb.Name, err)
	}
	return p.Spec.Runner.Type == configv1alpha1.RunnerInteractive, nil
}
