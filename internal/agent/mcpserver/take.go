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
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/agent/selection"
	"github.com/bedag/vexplain/internal/text"
)

// A person's own agent takes a case of an Interactive profile with take_case, works it with the case tools as any
// runner does, and ends it with a submission, or gives it back with return_case. vexplain-mcp writes the run's first
// entry, a Start that names the person, and the triage controller hands the case out to that person: it stays the
// one that hands cases out.
const (
	toolTakeCase   = "take_case"
	toolReturnCase = "return_case"
)

// The schemas of take_case's and return_case's arguments.
const (
	takeCaseArg = `{"type": "object", "additionalProperties": false, "minProperties": 1, "maxProperties": 1, "properties": {
  "investigation": {"type": "object", "additionalProperties": false, "required": ["namespace", "name"], "description": "The Investigation whose next waiting case to take, in the hub's order.", "properties": {
    "namespace": {"type": "string", "minLength": 1, "maxLength": 63},
    "name": {"type": "string", "minLength": 1, "maxLength": 253}}},
  "assessment": {"type": "string", "minLength": 1, "maxLength": 253, "description": "Instead: the name of the Assessment of the one case to take, also one that you gave back."}}}`
	returnCaseArg = `{"type": "object", "additionalProperties": false, "required": ["case"], "properties": ` + caseArg + `}`
)

// takePoll is how often take_case looks whether the triage controller handed its case out.
var takePoll = time.Second

// takeSlack is how much longer than ledger.StartStands take_case waits for the hand-out, for a controller whose clock
// is a little behind vexplain-mcp's.
const takeSlack = 5 * time.Second

// maxClientChars is the most characters of the client's name that a Start keeps.
const maxClientChars = 128

// takeArgs are take_case's arguments: an Investigation or an Assessment.
type takeArgs struct {
	Investigation *struct {
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
	} `json:"investigation"`
	Assessment string `json:"assessment"`
}

// takingTools returns take_case and return_case, which a person's server offers while an Interactive profile exists.
func (s *Server) takingTools() []personTool {
	take := compile(toolTakeCase, json.RawMessage(takeCaseArg))
	give := compile(toolReturnCase, json.RawMessage(returnCaseArg))
	return []personTool{{
		definition: &mcp.Tool{Name: toolTakeCase, Description: "Take a case for your own agent to work with the case " +
			"tools: the next one that waits in an Investigation, in the hub's order, or the one named. It waits up to a " +
			"minute until the case is handed to you, and answers its handle and what get_case gives. It takes the " +
			"rights to create Investigations in the Investigation's namespace, and to list the hub's evidence and results.",
			InputSchema: json.RawMessage(takeCaseArg), Annotations: adds},
		serve: func(ctx context.Context, call *mcp.CallToolRequest, who identity.Caller) (any, error) {
			arguments, err := checked(take, toolTakeCase, call.Params.Arguments)
			if err != nil {
				return nil, err
			}
			var args takeArgs
			if err := json.Unmarshal(arguments, &args); err != nil {
				return nil, errArguments
			}
			name := ""
			if info := call.ClientInfo(); info != nil {
				name = info.Name
			}
			return s.takeCase(ctx, who, text.Required(name, maxClientChars), args)
		},
	}, {
		definition: &mcp.Tool{Name: toolReturnCase, Description: "Give a case back before it is done, such as at the " +
			"end of the day: its run ends, and the case waits in its queue again. Your next take_case passes over it, " +
			"unless it names it. To say that the evidence can't settle the case, call submit_no_verdict instead.",
			InputSchema: json.RawMessage(returnCaseArg), Annotations: takesAway},
		serve: func(ctx context.Context, call *mcp.CallToolRequest, who identity.Caller) (any, error) {
			arguments, err := checked(give, toolReturnCase, call.Params.Arguments)
			if err != nil {
				return nil, err
			}
			var named struct {
				Case string `json:"case"`
			}
			if err := json.Unmarshal(arguments, &named); err != nil {
				return nil, errArguments
			}
			return s.returnCase(ctx, who, named.Case)
		},
	}}
}

// mayWork returns nil when the caller may do all that working a case of an Investigation in the namespace takes: create
// Investigations there, as the one that handed the case out was, and list the hub's evidence and its results, since the
// agent reads whatever the case holds and what its results say. A refusal names the namespace when told is.
func (s *Server) mayWork(ctx context.Context, who identity.Caller, namespace string, told bool) error {
	return s.mayAll(ctx, who, "working a case takes",
		access{right: right{verbCreate, triageGroup, investigationsResource}, namespace: namespace, untold: !told},
		access{right: right{verbList, fleetGroup, evidences}}, access{right: right{verbList, fleetGroup, results}})
}

// takeCase takes a case for the caller's agent and answers it once the triage controller handed it out. In order:
// the agent's switch, the caller's rights, a case that the caller holds already and asks for again, the caller's
// free place, and then the Investigation's waiting cases in the hub's order, or the one named, as takeNext takes them.
func (s *Server) takeCase(ctx context.Context, who identity.Caller, clientName string, args takeArgs) (any, error) {
	// A name that takenBy can't take would never be handed the case.
	if utf8.RuneCountInString(who.Name) > ledger.MaxPersonChars {
		return nil, gateway.Refuse("the caller's name is longer than the %d characters that a case can name",
			ledger.MaxPersonChars)
	}
	switch disabled, err := s.o.Disabled(ctx); {
	case err != nil:
		return nil, s.unavailable(ctx, "read whether the agent is disabled", err)
	case disabled:
		return nil, refusal(answerDisabled)
	}
	t, err := s.scopeOf(ctx, who, args)
	if err != nil {
		return nil, err
	}
	var list triagev1alpha1.AssessmentList
	if err := s.o.Reader.List(ctx, &list); err != nil {
		return nil, s.unavailable(ctx, "list the Assessments", err)
	}
	var held, queued []*triagev1alpha1.Assessment
	for i := range list.Items {
		a := &list.Items[i]
		switch {
		case runningFor(a, who.Name) && ptr.Deref(a.Status.AgentProfile, "") == t.profile.Name:
			held = append(held, a)
		case waiting(a) && a.Status.InvestigationRef.UID == string(t.investigation.UID):
			queued = append(queued, a)
		}
	}
	// A case that the caller holds is answered again when it is named, or while its run holds only what take_case
	// wrote, its Start and the case: a client that gave up waiting asks again, and gets the case that its person holds
	// without knowing, which the detached call may have handed over meanwhile.
	for _, a := range held {
		mine := t.named != nil && a.Name == t.named.Name
		if ref := a.Status.InvestigationRef; t.named == nil && ref != nil && ref.UID == string(t.investigation.UID) {
			entries, err := s.o.Ledger.Entries(ctx, a.Name, ptr.Deref(a.Status.Attempt, 0))
			if err != nil {
				return nil, s.unavailable(ctx, "read the ledger", err)
			}
			mine = !slices.ContainsFunc(entries, func(e ledger.Entry) bool {
				return e.Tool != toolTakeCase && e.Tool != toolGetCase
			})
		}
		if mine {
			return s.serve(ctx, who, handleOf(a))
		}
	}
	if places := profile.LimitsOf(t.profile.Spec.Limits).MaxConcurrentCases; len(held) >= places {
		handles := make([]string, 0, len(held))
		for _, a := range held {
			handles = append(handles, handleOf(a))
		}
		return nil, gateway.Refuse("the caller has no free place: a person has at most %d cases of the AgentProfile %s "+
			"at a time. Go on with %s, or give one back with %s", places, t.profile.Name, strings.Join(handles, ", "),
			toolReturnCase)
	}
	// A person holds one young Start at a time: one of an earlier call, whose client gave up, is waited on again.
	now := s.o.Clock.Now()
	starts := make(map[string]start, len(queued))
	for _, a := range queued {
		free, attempt, person, err := ledger.Starts(ctx, s.o.Ledger, a.Name, ptr.Deref(a.Status.Attempt, 0), now)
		if err != nil {
			return nil, s.unavailable(ctx, "read the ledger", err)
		}
		if person != who.Name {
			starts[a.Name] = start{free: free, person: person}
			continue
		}
		if t.named != nil && a.Name != t.named.Name {
			return nil, gateway.Refuse("the caller's agent is taking the case %q already: call %s for it", a.Name,
				toolTakeCase)
		}
		entries, err := s.o.Ledger.Entries(ctx, a.Name, attempt)
		if err != nil {
			return nil, s.unavailable(ctx, "read the ledger", err)
		}
		return s.handedOut(ctx, who, a, attempt, entries[0].Time)
	}
	if t.named == nil {
		if queued, err = s.ordered(ctx, queued); err != nil {
			return nil, err
		}
	} else {
		i := slices.IndexFunc(queued, func(a *triagev1alpha1.Assessment) bool { return a.Name == t.named.Name })
		if i < 0 {
			return nil, gateway.Refuse("the case %q doesn't wait for a person's agent", t.named.Name)
		}
		queued = queued[i : i+1]
	}
	return s.takeNext(ctx, who, clientName, t, queued, starts)
}

// start is what the runs of a waiting case after its attempt hold: the next attempt, free, and the person of a young
// Start, "" for none.
type start struct {
	free   int32
	person string
}

// taking is what a call of take_case takes from: the case named, nil for the next one, the Investigation, and its
// playbook and AgentProfile.
type taking struct {
	named         *triagev1alpha1.Assessment
	investigation *triagev1alpha1.Investigation
	playbook      *configv1beta1.Playbook
	profile       *configv1alpha1.AgentProfile
}

// scopeOf returns what the call takes from, once the caller's rights in the Investigation's namespace are asked.
// The Investigation must hand cases out, and its playbook leave them to people's agents.
func (s *Server) scopeOf(ctx context.Context, who identity.Caller, args takeArgs) (taking, error) {
	var t taking
	var namespace, name string
	if args.Investigation != nil {
		namespace, name = args.Investigation.Namespace, args.Investigation.Name
	} else {
		// Whether a case exists tells which subject has which open finding, which only who may read the evidence
		// learns. Both rights to read are asked first, so that one refusal names them, and the right to create in the
		// namespace of the Investigation that handed the case out, which only the case says.
		if err := s.mayRead(ctx, who, []right{{verbList, fleetGroup, evidences}, {verbList, fleetGroup, results}},
			""); err != nil {
			return t, err
		}
		// A name that no object can have is never sent to the API server.
		if len(validation.IsDNS1123Subdomain(args.Assessment)) > 0 {
			return t, gateway.Refuse("there is no case %q", args.Assessment)
		}
		t.named = &triagev1alpha1.Assessment{}
		switch err := s.o.Reader.Get(ctx, client.ObjectKey{Name: args.Assessment}, t.named); {
		case apierrors.IsNotFound(err):
			return t, gateway.Refuse("there is no case %q", args.Assessment)
		case err != nil:
			return t, s.unavailable(ctx, readTheCase, err)
		case t.named.Status.InvestigationRef == nil:
			return t, gateway.Refuse("no Investigation handed the case %q out, so nobody's agent takes it", t.named.Name)
		}
		namespace, name = t.named.Status.InvestigationRef.Namespace, t.named.Status.InvestigationRef.Name
	}
	// Of a case named, a caller without the rights isn't told where its Investigation is.
	if err := s.mayWork(ctx, who, namespace, t.named == nil); err != nil {
		return t, err
	}
	t.investigation = &triagev1alpha1.Investigation{}
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, t.investigation); {
	case apierrors.IsNotFound(err):
		return t, gateway.Refuse("there is no Investigation %s/%s", namespace, name)
	case err != nil:
		return t, s.unavailable(ctx, "read the Investigation", err)
	case t.named != nil && string(t.investigation.UID) != t.named.Status.InvestigationRef.UID:
		return t, gateway.Refuse("the Investigation that handed the case %q out is gone", t.named.Name)
	case !t.investigation.DeletionTimestamp.IsZero() || ptr.Deref(t.investigation.Spec.State,
		triagev1alpha1.InvestigationEnabled) != triagev1alpha1.InvestigationEnabled:
		return t, gateway.Refuse("the Investigation %s/%s is stopped, so none of its cases is handed out", namespace, name)
	}
	var err error
	t.playbook, t.profile, err = s.interactiveOf(ctx, t.investigation.Spec.PlaybookRef.Name)
	return t, err
}

// takeNext takes the first of the waiting cases that is left once it passes over a case that another person's agent
// is taking, one that the caller gave back unless it is named, and one whose evidence can't be handed over now: it
// writes the Start of the case's next attempt, and waits for the hand-out. Of two callers that write it at once, the
// second goes on to the next case.
func (s *Server) takeNext(ctx context.Context, who identity.Caller, clientName string, t taking,
	waitingCases []*triagev1alpha1.Assessment, starts map[string]start) (any, error) {
	inv := t.investigation
	var why error // why the first case that couldn't be handed over couldn't
	for _, a := range waitingCases {
		free, person := starts[a.Name].free, starts[a.Name].person
		switch {
		case person != "" && t.named != nil:
			return nil, gateway.Refuse("another person's agent is taking the case %q", a.Name)
		case person != "":
			continue
		}
		if t.named == nil {
			switch back, err := s.gaveBack(ctx, a, who.Name); {
			case err != nil:
				return nil, err
			case back:
				continue
			}
		}
		if err := s.whole(ctx, t.playbook, a); err != nil {
			if t.named != nil {
				return nil, err
			}
			why = cmp.Or(why, err)
			continue
		}
		start, _ := json.Marshal(map[string]string{"person": who.Name, "client": clientName}) // strings can't fail
		// The Start's minute runs from when it is written, after the reads of the hub that came before.
		began := s.o.Clock.Now()
		switch _, err := s.o.Ledger.Begin(ctx, a.Name, free, ledger.Entry{Kind: fleetv1alpha1.LedgerEntryStart,
			Tool: toolTakeCase, OK: true, Output: start, Time: began}); {
		case errors.Is(err, ledger.ErrTaken) && t.named != nil:
			return nil, gateway.Refuse("another person's agent took the case %q a moment ago", a.Name)
		case errors.Is(err, ledger.ErrTaken):
			continue
		case err != nil:
			return nil, s.unavailable(ctx, "write the case's start", err)
		}
		return s.handedOut(ctx, who, a, free, began)
	}
	if why != nil {
		return nil, fmt.Errorf("no case of the Investigation %s/%s can be taken now: %w", inv.Namespace, inv.Name, why)
	}
	return nil, gateway.Refuse("no case of the Investigation %s/%s waits for a person's agent", inv.Namespace, inv.Name)
}

// interactiveOf returns the playbook of the name, whose triage section must be valid, and the AgentProfile that it
// names, which must leave its cases to people's agents and be ready: a case that the triage controller wouldn't hand
// out is never taken.
func (s *Server) interactiveOf(ctx context.Context, name string) (*configv1beta1.Playbook,
	*configv1alpha1.AgentProfile, error) {
	pb := &configv1beta1.Playbook{}
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Name: name}, pb); {
	case apierrors.IsNotFound(err):
		return nil, nil, gateway.Refuse("the Playbook %s doesn't exist", name)
	case err != nil:
		return nil, nil, s.unavailable(ctx, "read the Playbook", err)
	case pb.Spec.Triage == nil:
		return nil, nil, gateway.Refuse("the Playbook %s has no triage section, so its cases go to no agent", name)
	}
	if err := sectionValid(pb); err != nil {
		return nil, nil, err
	}
	p := &configv1alpha1.AgentProfile{}
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Name: pb.Spec.Triage.AgentProfileRef.Name}, p); {
	case apierrors.IsNotFound(err):
		return nil, nil, gateway.Refuse("the AgentProfile %s doesn't exist", pb.Spec.Triage.AgentProfileRef.Name)
	case err != nil:
		return nil, nil, s.unavailable(ctx, "read the AgentProfile", err)
	case p.Spec.Runner.Type != configv1alpha1.RunnerInteractive:
		return nil, nil, gateway.Refuse("the Playbook %s leaves its cases to the runner of the AgentProfile %s, and "+
			"no person's agent takes them", name, p.Name)
	case !meta.IsStatusConditionTrue(p.Status.Conditions, configv1beta1.ConditionReady):
		return nil, nil, gateway.Refuse("the AgentProfile %s isn't ready, so none of its cases is handed out", p.Name)
	}
	return pb, p, nil
}

// waiting says whether a is a queued case that an Investigation handed out.
func waiting(a *triagev1alpha1.Assessment) bool {
	ready := meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady)
	return a.DeletionTimestamp.IsZero() && a.Status.InvestigationRef != nil &&
		(ready == nil || ready.Reason == triagev1alpha1.ReasonQueued)
}

// runningFor says whether a is a running case that the person's agent took. takenBy alone says nothing of that: it
// stays after the run was judged.
func runningFor(a *triagev1alpha1.Assessment, person string) bool {
	return a.DeletionTimestamp.IsZero() && reasonOf(a.Status.Conditions, configv1beta1.ConditionReady) ==
		triagev1alpha1.ReasonRunning && ptr.Deref(a.Status.TakenBy, "") == person
}

// handleOf returns the handle of a's current attempt.
func handleOf(a *triagev1alpha1.Assessment) string {
	return cases.Handle(a.Name, a.UID, ptr.Deref(a.Status.Attempt, 0))
}

// ordered returns the queued cases in the hub's order, cases.Order, by their counts as the hub's results give them now.
// A case without results goes last among those with warns, and is passed over by whole.
//
// shortcut: one list of results for each waiting case of the Investigation at each call; keep the counts when a long
// queue shows in the time of a call.
func (s *Server) ordered(ctx context.Context, queued []*triagev1alpha1.Assessment) ([]*triagev1alpha1.Assessment,
	error) {
	byName := make(map[string]*triagev1alpha1.Assessment, len(queued))
	order := make([]cases.Case, 0, len(queued))
	for _, a := range queued {
		byName[a.Name] = a
		c := cases.Case{Playbook: a.Spec.PlaybookRef.Name, Subject: a.Spec.Subject, FindingKey: a.Spec.FindingKey}
		groups := cases.NewGroups(c.Playbook)
		if err := selection.ReadCase(ctx, s.o.Hub, groups, c); err != nil {
			return nil, s.unavailable(ctx, "read the results of the cases", err)
		}
		for _, read := range groups.Cases() {
			if read.Name() == a.Name {
				c = read
			}
		}
		order = append(order, c)
	}
	cases.Order(order)
	out := make([]*triagev1alpha1.Assessment, 0, len(order))
	for _, c := range order {
		out = append(out, byName[c.Name()])
	}
	return out, nil
}

// gaveBack says whether the person gave the queued case a's last run back: its submission says so, and its Start
// names the person.
func (s *Server) gaveBack(ctx context.Context, a *triagev1alpha1.Assessment, person string) (bool, error) {
	last := ptr.Deref(a.Status.Attempt, 0)
	if last == 0 {
		return false, nil
	}
	submitted, err := s.o.Ledger.Submission(ctx, a.Name, last)
	if err != nil {
		return false, s.unavailable(ctx, "read the ledger", err)
	}
	if submitted == nil || !submitted.Returned {
		return false, nil
	}
	entries, err := s.o.Ledger.Entries(ctx, a.Name, last)
	if err != nil {
		return false, s.unavailable(ctx, "read the ledger", err)
	}
	return len(entries) > 0 && ledger.PersonOf(entries[0]) == person, nil
}

// whole returns why the case a of the playbook can't be handed over now, nil when it can: it has no results, or its
// finding or a record that it includes is missing or stale. A case that couldn't be handed over would hold a place of
// the person's until its time is up.
func (s *Server) whole(ctx context.Context, pb *configv1beta1.Playbook, a *triagev1alpha1.Assessment) error {
	c, _, err := s.counted(ctx, &run{assessment: a, playbook: pb})
	if err != nil {
		return err
	}
	_, err = s.caseEntries(ctx, pb, c, "")
	return err
}

// handedOut waits until the triage controller hands the attempt of the case a to the caller, and answers the case as
// get_case does, with its handle. A Start that the controller didn't act on within ledger.StartStands counts for
// nothing, to the controller and to this wait, which looks takeSlack longer, since the Start's time is vexplain-mcp's.
// The wait ends with the call's context too: the client asks again, and gets the case once it is the caller's.
func (s *Server) handedOut(ctx context.Context, who identity.Caller, a *triagev1alpha1.Assessment, attempt int32,
	started time.Time) (any, error) {
	until := started.Add(ledger.StartStands + takeSlack)
	for {
		var now triagev1alpha1.Assessment
		switch err := s.o.Reader.Get(ctx, client.ObjectKey{Name: a.Name}, &now); {
		case apierrors.IsNotFound(err):
			return nil, gateway.Refuse("the case %q is gone", a.Name)
		case err != nil:
			return nil, s.unavailable(ctx, readTheCase, err)
		}
		if now.UID == a.UID && runningFor(&now, who.Name) && ptr.Deref(now.Status.Attempt, 0) == attempt {
			return s.serve(ctx, who, handleOf(&now))
		}
		if s.o.Clock.Now().After(until) {
			return nil, gateway.Refuse("the triage controller didn't hand the case %q out within a minute, so the take "+
				"counts for nothing: call %s again", a.Name, toolTakeCase)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("the call ended before the case %q was handed out: call %s again, which answers it "+
				"once it is the caller's", a.Name, toolTakeCase)
		case <-time.After(takePoll):
		}
	}
}

// serve answers the case of the handle, which the caller runs, as get_case does, with its handle.
func (s *Server) serve(ctx context.Context, who identity.Caller, handle string) (any, error) {
	r, unlock, err := s.gated(ctx, who, handle)
	if err != nil {
		return nil, err
	}
	defer unlock()
	answer, err := s.getCase(ctx, r, nil)
	if err != nil {
		return nil, err
	}
	file := answer.(caseFile)
	file.Handle = handle
	return file, nil
}

// returnCase ends the caller's run of the case with a submission that gives the case back: nothing is judged, and the
// case waits in its queue again.
func (s *Server) returnCase(ctx context.Context, who identity.Caller, handle string) (any, error) {
	r, unlock, err := s.gated(ctx, who, handle)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Only a person's case goes back: a runner's run that ended so would be judged as its runner's failure.
	if !r.interactive {
		return nil, notHandedOut(handle)
	}
	if _, err := s.end(ctx, r, toolReturnCase, ledger.Submission{Returned: true}, ended{}); err != nil {
		return nil, err
	}
	return struct {
		Returned bool `json:"returned"`
	}{true}, nil
}
