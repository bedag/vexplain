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
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/ask"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/selection"
	"github.com/bedag/vexplain/internal/playbook"
)

// The tool with which a person decides cases. It writes a Verdict in the person's name, after their yes in their own
// client: vexplain-mcp has no right of its own to write Verdicts, and the API server checks the person's.
const toolRecordVerdict = "record_verdict"

const (
	// maxVerdictCases is the most cases that one record_verdict decides, before it asks for a narrower choice.
	maxVerdictCases = 100
	// verdictsResource is the resource of the Verdicts, which a person's rights are asked for.
	verdictsResource = "verdicts"
)

// recordArg is the schema of record_verdict's arguments.
const recordArg = `{"type": "object", "additionalProperties": false, "required": ["outcome", "reason"], "properties": {
  "value": {"type": "string", "minLength": 1, "maxLength": 1024, "description": "A value that find_cases found, such as a CVE's ID: whole, upper and lower case as written. Give it with proposal, or give assessments."},
  "playbook": {"type": "string", "minLength": 1, "maxLength": 253, "description": "With a value: the name of a Playbook, whose cases alone are decided."},
  "proposal": {"type": "string", "enum": ["Pass", "Fail", "Warn", "Skip"], "description": "With a value: the agent's proposal whose cases are decided."},
  "assessments": {"type": "array", "minItems": 1, "maxItems": 100, "items": {"type": "string", "minLength": 1, "maxLength": 253}, "description": "Instead of a value: the names of the Assessments to decide, which hold one proposal."},
  "outcome": {"type": "string", "enum": ["Pass", "Fail", "Warn", "Skip"], "description": "What counts for the cases: the proposal to confirm it, another outcome to overrule it."},
  "reason": {"type": "string", "minLength": 1, "maxLength": 1024, "description": "Why, in the person's words: the Verdict's message."},
  "later": {"type": "boolean", "description": "With a value: also every later case of the value in its playbook that the agent proposes the same for."}}}`

// verdictOutcomes are the outcomes that a proposal and a Verdict of record_verdict can have.
var verdictOutcomes = []triagev1alpha1.Outcome{triagev1alpha1.OutcomePass, triagev1alpha1.OutcomeFail,
	triagev1alpha1.OutcomeWarn, triagev1alpha1.OutcomeSkip}

// recordArgs are the arguments of record_verdict.
type recordArgs struct {
	Value       string   `json:"value"`
	Playbook    string   `json:"playbook"`
	Proposal    string   `json:"proposal"`
	Assessments []string `json:"assessments"`
	Outcome     string   `json:"outcome"`
	Reason      string   `json:"reason"`
	Later       bool     `json:"later"`
}

// verdictTools returns the tools that decide cases, and take a decision back.
func (s *Server) verdictTools() []personTool {
	return []personTool{
		inPersonsName(toolRecordVerdict, "Decide cases with a Verdict: confirm the agent's proposal for them, or "+
			"overrule it with another outcome. The cases are those of a value that find_cases found whose proposal is "+
			"the one given, or the Assessments named, which hold one proposal; with later, also every later case of the "+
			"value that the agent proposes the same for. It asks the person in their client first, so don't ask in the "+
			"chat; it writes in their name after a yes.", recordArg, adds, s.recordVerdict),
		inPersonsName(toolWithdrawVerdict, "Take a Verdict back, also a colleague's: what it decided counts as without "+
			"it, the agent's fail, another Verdict's decision, or a wait for a person. It asks the person in their "+
			"client first, with the Verdict's author, so don't ask in the chat; it deletes the Verdict in their name "+
			"after a yes.", withdrawArg, takesAway, s.withdrawVerdict),
	}
}

// decided is a case that a Verdict decides, and its Assessment.
type decided struct {
	c cases.Case
	a *triagev1alpha1.Assessment
}

// plannedVerdict is what record_verdict writes, and what it asks about.
type plannedVerdict struct {
	verdict  *triagev1alpha1.Verdict
	manifest string
	question ask.Question
	// settled counts the value's other cases, which rules settle, and which stay as they are.
	settled int
}

// recordVerdict asks the person's rights, picks the cases, and refuses where none is there to decide. Otherwise it
// writes the Verdict as a dry run in the person's name, asks them, and after a yes writes it.
func (s *Server) recordVerdict(ctx context.Context, call *mcp.CallToolRequest, who identity.Caller,
	args recordArgs) (any, error) {
	switch {
	case (args.Value == "") == (len(args.Assessments) == 0):
		return nil, gateway.Refuse("give a value with its proposal, or the names of Assessments, and not both")
	case args.Value != "" && args.Proposal == "":
		return nil, gateway.Refuse("give the agent's proposal whose cases of the value are decided")
	case args.Value == "" && (args.Proposal != "" || args.Playbook != "" || args.Later):
		return nil, gateway.Refuse("proposal, playbook and later go with a value: named Assessments carry their own " +
			"proposal and playbook, and later ones have no value to be selected by")
	case strings.TrimSpace(args.Reason) == "":
		return nil, gateway.Refuse("the reason is only spaces: give one")
	}
	// The question counts the cases' results, Assessments and Verdicts, also of named Assessments.
	if err := s.mayAll(ctx, who, "recording a Verdict needs"+nothingWritten,
		access{right: decides},
		access{right: right{verbList, triageGroup, assessments}}, access{right: right{verbList, fleetGroup, results}},
		access{right: right{verbList, triageGroup, verdictsResource}},
	); err != nil {
		return nil, err
	}
	acting, err := s.actingFor(who)
	if err != nil {
		return nil, err
	}
	// As start_investigation's, a call that answers is planned, and refused, by the question alone.
	fresh := !answers(call)
	var planned plannedVerdict
	if fresh {
		if planned, err = s.planVerdict(ctx, who, args); err != nil {
			return nil, err
		}
	}
	question := func(ctx context.Context) (ask.Question, error) {
		if fresh {
			fresh = false
			return planned.question, nil
		}
		latest, err := s.planVerdict(ctx, who, args)
		if err != nil {
			return ask.Question{}, err
		}
		planned = latest
		return planned.question, nil
	}
	try := func(ctx context.Context) (attempt, error) {
		if planned.verdict == nil { // nothing was asked yet, for a client that can't ask
			latest, err := s.planVerdict(ctx, who, args)
			if err != nil {
				return attempt{}, err
			}
			planned = latest
		}
		return s.dryRun(ctx, func() error {
			return acting.Create(ctx, planned.verdict.DeepCopy(), client.DryRunAll)
		}, planned.manifest, startCommand)
	}
	write := func(ctx context.Context) (any, error) {
		created := planned.verdict.DeepCopy()
		if err := acting.Create(ctx, created); err != nil {
			return nil, s.writeFailed(ctx, "create the Verdict", err, nil)
		}
		return struct {
			Written bool   `json:"written"`
			Name    string `json:"name"`
			Note    string `json:"note"`
		}{true, created.Name, "list_verdicts tells what it decides, once the hub has seen it."}, nil
	}
	return s.asking(ctx, call, who, toolRecordVerdict, question, try, write)
}

// planVerdict returns the Verdict that the arguments write, its manifest, and the question about it, which binds the
// very cases and their attempts.
func (s *Server) planVerdict(ctx context.Context, who identity.Caller, args recordArgs) (plannedVerdict, error) {
	var chosen []decided
	var proposal triagev1alpha1.Outcome
	var fields map[string]string
	var settled int
	var err error
	value := strings.TrimSpace(args.Value)
	if args.Value != "" {
		proposal = triagev1alpha1.Outcome(args.Proposal)
		chosen, fields, settled, err = s.casesProposed(ctx, value, args.Playbook, proposal)
	} else {
		chosen, proposal, err = s.assessmentsNamed(ctx, args.Assessments)
	}
	if err != nil {
		return plannedVerdict{}, err
	}
	if len(chosen) > maxVerdictCases {
		return plannedVerdict{}, gateway.Refuse("%d cases hold the agent's proposal of %s, more than the %d that one "+
			"Verdict decides: name the Assessments, or narrow by playbook; nobody was asked", len(chosen), proposal,
			maxVerdictCases)
	}
	playbooks := slices.Compact(slices.Sorted(func(yield func(string) bool) {
		for _, d := range chosen {
			if !yield(d.c.Playbook) {
				return
			}
		}
	}))
	of := cmp.Or(value, strings.Join(playbooks, ", "))
	var selector metav1.LabelSelector
	if args.Later {
		if len(playbooks) > 1 {
			return plannedVerdict{}, gateway.Refuse("the cases are in the playbooks %s, and later ones are selected in "+
				"one playbook: name it; nobody was asked", strings.Join(playbooks, ", "))
		}
		byFinding := fleetv1alpha1.FindingLabels(map[string]string{fields[playbooks[0]]: value})
		if len(byFinding) == 0 {
			return plannedVerdict{}, gateway.Refuse("the field %s of the finding makes no label, so later cases can't be "+
				"selected by it: leave later out; nobody was asked", fields[playbooks[0]])
		}
		selector.MatchLabels = map[string]string{triagev1alpha1.LabelPlaybook: playbooks[0],
			triagev1alpha1.LabelOutcome: string(proposal)}
		maps.Copy(selector.MatchLabels, byFinding)
	} else {
		digests := make([]string, 0, len(chosen))
		for _, d := range chosen {
			digests = append(digests, triagev1alpha1.CaseDigest(d.c.Playbook, d.c.Subject, d.c.FindingKey))
		}
		slices.Sort(digests)
		selector = metav1.LabelSelector{MatchLabels: map[string]string{triagev1alpha1.LabelOutcome: string(proposal)},
			MatchExpressions: []metav1.LabelSelectorRequirement{{Key: triagev1alpha1.LabelCase,
				Operator: metav1.LabelSelectorOpIn, Values: digests}}}
	}
	name := namePart(value)
	if value == "" {
		name = namePart(playbooks[0])
	}
	v := &triagev1alpha1.Verdict{
		TypeMeta:   metav1.TypeMeta{APIVersion: triagev1alpha1.GroupVersion.String(), Kind: "Verdict"},
		ObjectMeta: metav1.ObjectMeta{GenerateName: cmp.Or(name, "verdict") + "-"},
		Spec: triagev1alpha1.VerdictSpec{AssessmentSelector: selector, Outcome: triagev1alpha1.Outcome(args.Outcome),
			Message: args.Reason},
	}
	raw, err := yaml.Marshal(manifestFrom(v.TypeMeta, map[string]any{"generateName": v.GenerateName}, v.Spec))
	if err != nil {
		return plannedVerdict{}, s.unavailable(ctx, "write the manifest", err)
	}
	planned := plannedVerdict{verdict: v, manifest: string(raw), settled: settled}
	planned.question, err = s.verdictQuestion(ctx, who, chosen, proposal, v.Spec.Outcome, of, args.Later, planned)
	return planned, err
}

// proposes says whether the Assessment is judged, isn't being deleted, and carries the label of the proposal.
func proposes(a *triagev1alpha1.Assessment, proposal triagev1alpha1.Outcome) bool {
	return a != nil && a.DeletionTimestamp.IsZero() && slices.Contains(verdictOutcomes, proposal) &&
		reasonOf(a.Status.Conditions, configv1alpha1.ConditionReady) == triagev1alpha1.ReasonJudged &&
		a.Labels[triagev1alpha1.LabelOutcome] == string(proposal)
}

// casesProposed returns the value's cases, in each playbook with a findings line or in the one named, whose judged
// Assessment carries the proposal, for each playbook the field of the findings key where the value was found, and how
// many of the value's other cases rules settle. Where there is none, it refuses, and names the rules that settle the
// value's cases that no Assessment reaches.
func (s *Server) casesProposed(ctx context.Context, value, named string, proposal triagev1alpha1.Outcome) (
	[]decided, map[string]string, int, error) {
	if value == "" {
		return nil, nil, 0, gateway.Refuse("the value is only spaces: give one, such as a CVE's ID")
	}
	var list configv1alpha1.PlaybookList
	if err := s.o.Client.List(ctx, &list); err != nil {
		return nil, nil, 0, s.unavailable(ctx, "list the Playbooks", err)
	}
	playbooks := slices.DeleteFunc(list.Items, func(p configv1alpha1.Playbook) bool {
		return p.Spec.Findings == nil || named != "" && p.Name != named
	})
	if named != "" && len(playbooks) == 0 {
		return nil, nil, 0, gateway.Refuse("there is no Playbook %q with a findings line", named)
	}
	slices.SortFunc(playbooks, func(a, b configv1alpha1.Playbook) int { return cmp.Compare(a.Name, b.Name) })
	var chosen []decided
	fields := map[string]string{}
	settledBy, settled, otherProposals := sets.New[string](), 0, false
	for i := range playbooks {
		groups, sides, in, _, err := s.casesOf(ctx, &playbooks[i], value)
		if err != nil {
			return nil, nil, 0, err
		}
		all := groups.Cases()
		byName, err := s.assessmentsOf(ctx, all)
		if err != nil {
			return nil, nil, 0, err
		}
		for _, c := range all {
			a := byName[c.Name()]
			switch {
			case proposes(a, proposal):
				chosen, fields[c.Playbook] = append(chosen, decided{c, a}), in[0]
			case a != nil && proposes(a, triagev1alpha1.Outcome(a.Labels[triagev1alpha1.LabelOutcome])):
				otherProposals = true
			case cases.StateOf(c, a) == cases.Settled:
				settled++
				if rule := sides[c.Name()].rule; rule != "" {
					settledBy.Insert(rule)
				}
			}
		}
	}
	switch {
	case len(chosen) > 0:
		return chosen, fields, settled, nil
	case settledBy.Len() > 0 && !otherProposals:
		return nil, nil, 0, gateway.Refuse("no case of %s holds the agent's proposal of %s, so nobody was asked: the rules "+
			"%s settle its findings themselves, and a Verdict reaches only what the rules leave open", value, proposal,
			strings.Join(sets.List(settledBy), ", "))
	}
	return nil, nil, 0, gateway.Refuse("no case of %s holds the agent's proposal of %s, so nobody was asked: find_cases "+
		"says where its cases stand", value, proposal)
}

// assessmentsNamed returns the cases of the Assessments, each read without a cache, and the one proposal that they
// hold. It refuses a missing Assessment, one without a proposal that a Verdict decides, and a mix of proposals.
func (s *Server) assessmentsNamed(ctx context.Context, names []string) ([]decided, triagev1alpha1.Outcome, error) {
	byProposal := map[string][]string{}
	var chosen []decided
	for _, name := range slices.Compact(slices.Sorted(slices.Values(names))) {
		var a triagev1alpha1.Assessment
		switch err := s.o.Reader.Get(ctx, client.ObjectKey{Name: name}, &a); {
		case apierrors.IsNotFound(err):
			return nil, "", gateway.Refuse("there is no Assessment %s, so nobody was asked", name)
		case err != nil:
			return nil, "", s.unavailable(ctx, "read the Assessment "+name, err)
		}
		proposal := a.Labels[triagev1alpha1.LabelOutcome]
		if !proposes(&a, triagev1alpha1.Outcome(proposal)) {
			return nil, "", gateway.Refuse("the Assessment %s holds no proposal that a Verdict decides: its run isn't "+
				"judged, or ended without one; nobody was asked", name)
		}
		byProposal[proposal] = append(byProposal[proposal], name)
		chosen = append(chosen, decided{cases.Case{Playbook: a.Spec.PlaybookRef.Name, Subject: a.Spec.Subject,
			FindingKey: a.Spec.FindingKey}, &a})
	}
	if len(byProposal) > 1 {
		each := make([]string, 0, len(byProposal))
		for _, p := range slices.Sorted(maps.Keys(byProposal)) {
			each = append(each, p+" for "+strings.Join(byProposal[p], ", "))
		}
		return nil, "", gateway.Refuse("the Assessments hold more than one proposal, %s: a Verdict decides one "+
			"proposal, so record one for each; nobody was asked", strings.Join(each, "; "))
	}
	for p := range byProposal {
		return chosen, triagev1alpha1.Outcome(p), nil
	}
	return nil, "", gateway.Refuse("name at least one Assessment")
}

// ranks is the order of a playbook's rules, by name, and the place of its triage rule in it, -1 without one.
type ranks struct {
	order  map[string]int
	triage int
}

// triageRule returns the name of the triage rule, "" without one.
func (r ranks) triageRule() string {
	for rule, at := range r.order {
		if at == r.triage {
			return rule
		}
	}
	return ""
}

// ranksOf returns the order of the playbook's rules, in which they judge a finding, and the place of its triage rule:
// the first rule whose inputs read what the triage plane decides. A playbook that is gone has none.
func (s *Server) ranksOf(ctx context.Context, name string) (ranks, error) {
	r := ranks{order: map[string]int{}, triage: -1}
	var pb configv1alpha1.Playbook
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Name: name}, &pb); {
	case apierrors.IsNotFound(err):
		return r, nil
	case err != nil:
		return r, s.unavailable(ctx, "read the Playbook "+name, err)
	}
	for i, entry := range playbook.Ordered(pb.Spec.Rules) {
		r.order[entry.Rule] = i
		if r.triage >= 0 {
			continue
		}
		var rule configv1alpha1.Rule
		switch err := s.o.Client.Get(ctx, client.ObjectKey{Name: entry.Rule}, &rule); {
		case apierrors.IsNotFound(err):
			continue
		case err != nil:
			return r, s.unavailable(ctx, "read the Rule "+entry.Rule, err)
		}
		if slices.ContainsFunc(rule.Spec.Inputs, func(in configv1alpha1.RuleInput) bool {
			return in.Type == triagev1alpha1.TriageType
		}) {
			r.triage = i
		}
	}
	return r, nil
}

// wouldToo says what a workload that a rule fails today does once the Verdict's outcome counts.
var wouldToo = map[triagev1alpha1.Outcome]string{triagev1alpha1.OutcomePass: "pass",
	triagev1alpha1.OutcomeSkip: "be skipped", triagev1alpha1.OutcomeWarn: "stay open"}

// reach is what a Verdict's cases reach: their workloads, those that a rule fails today and the decision takes along,
// and those that leave the list of what needs action, each counted once, and the playbooks without a triage rule, whose
// results the decision never reaches.
type reach struct {
	workloads, takenAlong, leaving int
	untold                         []string
}

// reachOf counts what the cases reach, for a Verdict of the outcome. A rule ranked after the triage rule gives way to
// what the triage plane decides: its fail goes along unless the outcome is a fail, and a pass or a skip takes off the
// list what it, the triage rule, or no rule put there. A case that kept names stays as it is, so it takes nothing
// along.
func (s *Server) reachOf(ctx context.Context, chosen []decided, outcome triagev1alpha1.Outcome,
	kept sets.Set[string]) (reach, error) {
	byPlaybook := map[string]ranks{}
	var untold []string
	workloads, takenAlong, leaving := sets.New[string](), sets.New[string](), sets.New[string]()
	lifts := outcome == triagev1alpha1.OutcomePass || outcome == triagev1alpha1.OutcomeSkip
	for _, d := range chosen {
		r, known := byPlaybook[d.c.Playbook]
		if !known {
			var err error
			if r, err = s.ranksOf(ctx, d.c.Playbook); err != nil {
				return reach{}, err
			}
			byPlaybook[d.c.Playbook] = r
			if r.triage < 0 {
				untold = append(untold, d.c.Playbook)
			}
		}
		if err := selection.ReadResults(ctx, s.o.Hub, d.c, func(page []fleetv1alpha1.Result) {
			for _, result := range page {
				resource := result.Resource.LabelValue()
				workloads.Insert(resource)
				if r.triage < 0 || kept.Has(d.c.Name()) {
					continue
				}
				rule := ptr.Deref(result.Rule, "")
				at, ranked := r.order[rule]
				if outcome != triagev1alpha1.OutcomeFail && result.Outcome == fleetv1alpha1.OutcomeFail &&
					ranked && at > r.triage {
					takenAlong.Insert(resource)
				}
				if _, needs := result.Labels[fleetv1alpha1.LabelNeedsAction]; needs && lifts &&
					(rule == "" || ranked && at >= r.triage) {
					leaving.Insert(resource)
				}
			}
		}); err != nil {
			return reach{}, s.unavailable(ctx, "read the results of the cases", err)
		}
	}
	return reach{workloads.Len(), takenAlong.Len(), leaving.Len(), untold}, nil
}

// selectedOf returns the cases, by name, that a Verdict which counts and is more cautious than the outcome keeps, as
// the triage controller decides them, and counts the others that a Verdict selects already. It returns, besides, each
// case's Assessment with its UID, its attempt and the Verdicts that select it, for the question's About.
func (s *Server) selectedOf(ctx context.Context, chosen []decided, outcome triagev1alpha1.Outcome) (
	kept sets.Set[string], already int, about string, err error) {
	// Read without a cache: the Verdict that the last yes wrote must count at once.
	var list triagev1alpha1.VerdictList
	if err := s.o.Reader.List(ctx, &list); err != nil {
		return nil, 0, "", s.unavailable(ctx, "list the Verdicts", err)
	}
	kept = sets.New[string]()
	var b strings.Builder
	for _, d := range chosen {
		var selecting []string
		keeps := false
		for i := range list.Items {
			v := &list.Items[i]
			if sel, err := metav1.LabelSelectorAsSelector(&v.Spec.AssessmentSelector); err == nil &&
				sel.Matches(labels.Set(d.a.Labels)) {
				selecting = append(selecting, v.Name)
				keeps = keeps || v.Counts() && triagev1alpha1.Caution(v.Spec.Outcome) < triagev1alpha1.Caution(outcome)
			}
		}
		switch {
		case keeps:
			kept.Insert(d.c.Name())
		case len(selecting) > 0:
			already++
		}
		fmt.Fprintf(&b, "%s %s %d %s\n", d.a.Name, d.a.UID, ptr.Deref(d.a.Status.Attempt, 0),
			strings.Join(selecting, ","))
	}
	return kept, already, b.String(), nil
}

// verdictQuestion returns what the person is asked before the Verdict is written: whether it confirms or overrules,
// for how many cases on how many workloads, and, the gravest first, the workloads that a rule fails today and the
// decision takes along, those that leave the list of what needs action, and the cases that a more cautious Verdict
// keeps, the value's other findings that rules settle, and the cases that a Verdict selects already; then the
// reason. Its About binds the manifest, the very cases with their
// Assessments' UIDs and attempts and the Verdicts that select them, and the lines, so that another case behind the
// same numbers, or the Verdict that a yes wrote, asks again.
//
// shortcut: one list of results per case and one list of every Verdict, for at most a hundred cases; count from an
// index of the Verdicts' selectors when the Verdicts number in the thousands.
func (s *Server) verdictQuestion(ctx context.Context, who identity.Caller, chosen []decided, proposal,
	outcome triagev1alpha1.Outcome, of string, later bool, planned plannedVerdict) (ask.Question, error) {
	keeping, already, about, err := s.selectedOf(ctx, chosen, outcome)
	if err != nil {
		return ask.Question{}, err
	}
	reached, err := s.reachOf(ctx, chosen, outcome, keeping)
	if err != nil {
		return ask.Question{}, err
	}
	first := fmt.Sprintf("Confirm the agent's %s", proposal)
	if outcome != proposal {
		first = fmt.Sprintf("Overrule the agent's %s with %s", proposal, outcome)
	}
	first += fmt.Sprintf(" for %s of %s on %s, in the name of %s", counted(len(chosen), "case"), of,
		counted(reached.workloads, "workload"), who.Name)
	if later {
		first += ", and every later one that the agent proposes as " + string(proposal)
	}
	var out []string
	for _, p := range reached.untold {
		out = append(out, p+" has no triage rule, so its reports won't show the decision.")
	}
	if n := reached.takenAlong; n > 0 {
		out = append(out, fmt.Sprintf("A rule fails %d of these workloads today, and %s would %s too.", n,
			pick(n, "it", "they"), cmp.Or(wouldToo[outcome], "stay open")))
	}
	if n := reached.leaving; n > 0 {
		out = append(out, fmt.Sprintf("%d %s the list of what needs action.", n, pick(n, "leaves", "leave")))
	}
	if kept := keeping.Len(); kept > 0 {
		out = append(out, fmt.Sprintf("%d of the cases %s, since a more cautious Verdict decides %s.", kept,
			pick(kept, "stays as it is", "stay as they are"), pick(kept, "it", "them")))
	}
	if n := planned.settled; n > 0 {
		out = append(out, fmt.Sprintf("Rules settle %d more %s of %s, which %s.", n, pick(n, "finding", "findings"), of,
			pick(n, "stays as it is", "stay as they are")))
	}
	if already > 0 {
		out = append(out, fmt.Sprintf("%d of the cases %s a Verdict already.", already, pick(already, "has", "have")))
	}
	if len(out) == 0 {
		out = append(out, "Nothing else stands out.")
	}
	lines := [3]string{first + ".", strings.Join(out, " "), "Reason: " + startOf(planned.verdict.Spec.Message)}
	return ask.Question{Lines: lines,
		About: fmt.Appendf([]byte(planned.manifest), "\n%s%s\n%s", about, lines[0], lines[1])}, nil
}

// counted returns n and the noun, in the plural unless n is 1.
func counted(n int, noun string) string { return fmt.Sprintf("%d %s", n, pick(n, noun, noun+"s")) }

// pick returns one where n is 1, and more otherwise.
func pick(n int, one, more string) string {
	if n == 1 {
		return one
	}
	return more
}

// The tool with which a person takes a decision back: it deletes a Verdict in the person's name, after their yes.
const toolWithdrawVerdict = "withdraw_verdict"

// withdrawArg is the schema of withdraw_verdict's arguments.
const withdrawArg = `{"type": "object", "additionalProperties": false, "required": ["name"], "properties": {
  "name": {"type": "string", "minLength": 1, "maxLength": 253, "description": "The name of the Verdict, as list_verdicts gives it."}}}`

// withdrawArgs name one Verdict.
type withdrawArgs struct {
	Name string `json:"name"`
}

// authorOf returns who wrote the Verdict, as the API server recorded it, or unknown.
func authorOf(v *triagev1alpha1.Verdict) string {
	return cmp.Or(v.Annotations[triagev1alpha1.AnnotationAuthor], "unknown")
}

// withdrawn counts what counts without a Verdict for the Assessments that it decides: another Verdict's decision, the
// agent's fail, or a wait for a person, as the triage controller decides them.
type withdrawn struct {
	decided, agentsFail, waiting int
	// byOther counts the cases that another Verdict decides, by the outcome that it states.
	byOther map[triagev1alpha1.Outcome]int
}

// others says how many cases another Verdict decides, by its outcome, the most cautious first, so that a withdrawal
// that hands cases to a pass shows it.
func (w withdrawn) others() string {
	if len(w.byOther) == 0 {
		return "0 as another Verdict's"
	}
	outcomes := slices.SortedFunc(maps.Keys(w.byOther), func(a, b triagev1alpha1.Outcome) int {
		return cmp.Or(cmp.Compare(triagev1alpha1.Caution(a), triagev1alpha1.Caution(b)), cmp.Compare(a, b))
	})
	each := make([]string, 0, len(outcomes))
	for _, o := range outcomes {
		each = append(each, fmt.Sprintf("%d as another Verdict's %s", w.byOther[o], o))
	}
	return strings.Join(each, ", ")
}

// withdrawCounts counts what counts without v for the Assessments that it selects and decides, read without a cache.
// One that another Verdict which counts selects is that one's; otherwise a proposed fail counts, and anything else
// waits.
func (s *Server) withdrawCounts(ctx context.Context, v *triagev1alpha1.Verdict) (withdrawn, error) {
	w := withdrawn{byOther: map[triagev1alpha1.Outcome]int{}}
	selector, err := metav1.LabelSelectorAsSelector(&v.Spec.AssessmentSelector)
	if err != nil {
		return w, nil // a selector that doesn't convert selects nothing
	}
	var verdicts triagev1alpha1.VerdictList
	if err := s.o.Reader.List(ctx, &verdicts); err != nil {
		return w, s.unavailable(ctx, "list the Verdicts", err)
	}
	var list triagev1alpha1.AssessmentList
	if err := s.o.Reader.List(ctx, &list, client.MatchingLabelsSelector{Selector: selector}); err != nil {
		return w, s.unavailable(ctx, "list the Assessments that the Verdict selects", err)
	}
	for _, a := range list.Items {
		if a.Status.Verdict == nil || a.Status.Verdict.Name != v.Name {
			continue
		}
		w.decided++
		// The other Verdict that decides, as the triage controller picks it: the most cautious, then the first by name.
		var deciding *triagev1alpha1.Verdict
		for i := range verdicts.Items {
			o := &verdicts.Items[i]
			sel, err := metav1.LabelSelectorAsSelector(&o.Spec.AssessmentSelector)
			if o.Name == v.Name || !o.Counts() || err != nil || !sel.Matches(labels.Set(a.Labels)) {
				continue
			}
			if deciding == nil || cmp.Or(cmp.Compare(triagev1alpha1.Caution(o.Spec.Outcome),
				triagev1alpha1.Caution(deciding.Spec.Outcome)), cmp.Compare(o.Name, deciding.Name)) < 0 {
				deciding = o
			}
		}
		switch {
		case deciding != nil:
			w.byOther[deciding.Spec.Outcome]++
		case a.Status.Proposal != nil && a.Status.Proposal.Outcome == triagev1alpha1.OutcomeFail:
			w.agentsFail++
		default:
			w.waiting++
		}
	}
	return w, nil
}

// The Verdict that a person takes back is read by its name, without a cache.
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=verdicts,verbs=get

// withdrawVerdict asks the person's rights, tries the delete as a dry run in their name, asks them with the Verdict's
// author and what counts without it, and after a yes deletes it. The yes holds for the Verdict as it was asked about,
// by its UID and generation: an edit, or another Verdict under its name, asks again.
func (s *Server) withdrawVerdict(ctx context.Context, call *mcp.CallToolRequest, who identity.Caller,
	args withdrawArgs) (any, error) {
	if err := s.mayAll(ctx, who, "taking a Verdict back needs"+nothingWritten,
		access{right: right{"delete", triageGroup, verdictsResource}, name: args.Name},
		// The question counts what counts without it.
		access{right: right{verbList, triageGroup, verdictsResource}},
		access{right: right{verbList, triageGroup, assessments}},
	); err != nil {
		return nil, err
	}
	acting, err := s.actingFor(who)
	if err != nil {
		return nil, err
	}
	// The Verdict as it is now, read without a cache: there is none to take back when it is gone or going.
	current := func(ctx context.Context) (*triagev1alpha1.Verdict, error) {
		var v triagev1alpha1.Verdict
		switch err := s.o.Reader.Get(ctx, client.ObjectKey{Name: args.Name}, &v); {
		case apierrors.IsNotFound(err):
			return nil, gateway.Refuse("there is no Verdict %s: it was taken back already, or never written", args.Name)
		case err != nil:
			return nil, s.unavailable(ctx, "read the Verdict", err)
		case !v.DeletionTimestamp.IsZero():
			return nil, gateway.Refuse("the Verdict %s is being taken back already", args.Name)
		}
		return &v, nil
	}
	// The Verdict that the question was last asked about. As stop_investigation's, a call that answers is refused by
	// the question alone, after a spent answer.
	var asked *triagev1alpha1.Verdict
	command := fmt.Sprintf("kubectl delete verdicts.%s %s", triageGroup, args.Name)
	deleting := func(ctx context.Context, opts ...client.DeleteOption) error {
		uid := asked.UID
		return acting.Delete(ctx, &triagev1alpha1.Verdict{ObjectMeta: metav1.ObjectMeta{Name: args.Name}},
			append(opts, client.Preconditions{UID: &uid})...)
	}
	try := func(ctx context.Context) (attempt, error) {
		if asked == nil { // nothing was asked yet
			v, err := current(ctx)
			if err != nil {
				return attempt{}, err
			}
			asked = v
		}
		raw, err := yaml.Marshal(manifestFrom(metav1.TypeMeta{APIVersion: triagev1alpha1.GroupVersion.String(),
			Kind: "Verdict"}, map[string]any{"name": asked.Name, "uid": asked.UID}, asked.Spec))
		if err != nil {
			return attempt{}, s.unavailable(ctx, "write the manifest", err)
		}
		return s.dryRun(ctx, func() error { return deleting(ctx, client.DryRunAll) }, string(raw), command)
	}
	question := func(ctx context.Context) (ask.Question, error) {
		v, err := current(ctx)
		if err != nil {
			return ask.Question{}, err
		}
		w, err := s.withdrawCounts(ctx, v)
		if err != nil {
			return ask.Question{}, err
		}
		asked = v
		lines := [3]string{
			fmt.Sprintf("Take back the Verdict %s of %s, in the name of %s: it decides %s as %s.", v.Name, authorOf(v),
				who.Name, counted(w.decided, "case"), v.Spec.Outcome),
			fmt.Sprintf("Then %d %s as the agent's fail, %s, and %d %s for a decision again.", w.agentsFail,
				pick(w.agentsFail, "counts", "count"), w.others(), w.waiting, pick(w.waiting, "waits", "wait")),
			"Its message: " + startOf(v.Spec.Message),
		}
		return ask.Question{Lines: lines, About: fmt.Appendf(nil, "%s %s %d\n%s", v.Name, v.UID, v.Generation,
			strings.Join(lines[:], "\n"))}, nil
	}
	write := func(ctx context.Context) (any, error) {
		// Read again just before the delete: only the Verdict that the yes was about goes.
		v, err := current(ctx)
		if err != nil {
			return nil, err
		}
		if v.UID != asked.UID || v.Generation != asked.Generation {
			return nil, gateway.Refuse("the Verdict %s changed since the person was asked, so nothing was taken back: "+
				"ask again", args.Name)
		}
		if err := deleting(ctx); err != nil {
			return nil, s.writeFailed(ctx, "take back the Verdict "+args.Name, err, nil)
		}
		return struct {
			Written bool   `json:"written"`
			Name    string `json:"name"`
			Note    string `json:"note"`
		}{true, args.Name, "What counts without it counts once the hub has seen it gone."}, nil
	}
	return s.asking(ctx, call, who, toolWithdrawVerdict, question, try, write)
}
