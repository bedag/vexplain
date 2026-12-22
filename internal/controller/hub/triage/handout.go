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

package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/a2a"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/ledger"
	agentprofile "github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/agent/selection"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/settings"
	"github.com/bedag/vexplain/internal/text"
)

// handouts holds the Send calls that are still open, by handle, so that one case is sent once.
type handouts struct {
	mu   sync.Mutex
	open map[string]context.CancelFunc
}

func newHandouts() *handouts { return &handouts{open: map[string]context.CancelFunc{}} }

// Start calls send in a goroutine of its own, unless a call of the handle is open, and then done with what it returned,
// unless Cancel cancelled the call first. The call outlives the reconcile that starts it: a runner may hold it until
// the agent is done.
func (h *handouts) Start(handle string, send func(ctx context.Context) (taskID, contextID string, err error),
	done func(taskID, contextID string, err error)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, open := h.open[handle]; open {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.open[handle] = cancel
	go func() {
		defer cancel()
		taskID, contextID, err := send(ctx)
		h.mu.Lock()
		_, still := h.open[handle]
		delete(h.open, handle)
		h.mu.Unlock()
		if still {
			done(taskID, contextID, err)
		}
	}()
}

// Open says whether the call of the handle is open.
func (h *handouts) Open(handle string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, open := h.open[handle]
	return open
}

// Cancel ends the call of the handle, if one is open; its done is then never called.
func (h *handouts) Cancel(handle string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if cancel, open := h.open[handle]; open {
		cancel()
		delete(h.open, handle)
	}
}

// sendResult is what a Send of a handle returned, and when.
type sendResult struct {
	taskID, contextID string
	err               error
	at                time.Time
}

// dispatch hands out queued cases of the profile while fewer than its maxConcurrentCases run, in the order of
// cases.Order: the agent and the profile must be enabled and ready, the runner reachable as configured, each case's
// Investigation must want it, and a case whose last hand-out failed must be due. An Interactive profile's cases go to
// people instead, as toPeople says. Every queued case of the profile that
// isn't handed out says why in its Ready condition. It returns when the first case that waits for its pause is due, or
// the zero time. The Assessments are listed from the API server, not the cache, since a cached list that lags behind
// the last hand-out would count one running case too few, and the controller reconciles one Assessment at a time, so
// that no two dispatches count at once. A running case that is being deleted counts until it is gone, so that its place
// isn't given away before its run is cancelled.
//
// shortcut: each dispatch lists every Assessment from the API server, and the results of each queued playbook when the
// queue is longer than the room; keep the counts in memory when the number of Assessments shows in the API server's load.
func (r *assessments) dispatch(ctx context.Context, profileName string, now time.Time) (time.Time, error) {
	if profileName == "" {
		return time.Time{}, nil
	}
	var list triagev1alpha1.AssessmentList
	if err := r.reader.List(ctx, &list); err != nil {
		return time.Time{}, fmt.Errorf("list the Assessments: %w", err)
	}
	var running, queued []*triagev1alpha1.Assessment
	for i := range list.Items {
		a := &list.Items[i]
		switch {
		case readyReason(a) == triagev1alpha1.ReasonRunning && ptr.Deref(a.Status.AgentProfile, "") == profileName &&
			controllerutil.ContainsFinalizer(a, ledgerFinalizer):
			running = append(running, a)
		case phaseOf(a) == queuedPhase && a.Status.InvestigationRef != nil:
			name, err := r.profileNameOf(ctx, a)
			if err != nil {
				return time.Time{}, err
			}
			if name == profileName {
				queued = append(queued, a)
			}
		}
	}
	if len(queued) == 0 {
		return time.Time{}, nil
	}
	p, why, err := r.ready(ctx, profileName)
	if err != nil {
		return time.Time{}, err
	}
	var target a2a.Target
	if why == "" {
		if target, why, err = r.target(ctx, p); err != nil {
			return time.Time{}, err
		}
	}
	if why != "" {
		for _, a := range queued {
			if err := r.wait(ctx, a, why); err != nil {
				return time.Time{}, err
			}
		}
		return time.Time{}, nil
	}
	if p.Spec.Runner.Type == configv1alpha1.RunnerInteractive {
		return time.Time{}, r.toPeople(ctx, p, queued, running, now)
	}
	free := agentprofile.LimitsOf(p.Spec.Limits).MaxConcurrentCases - len(running)
	if len(queued) > free {
		if queued, err = r.ordered(ctx, queued); err != nil {
			return time.Time{}, err
		}
	}
	var next time.Time
	for _, a := range queued {
		inv, err := r.investigationOf(ctx, a)
		if err != nil {
			return time.Time{}, err
		}
		switch due := dueOf(a); {
		case inv == nil || !enabled(inv):
			// Its withdrawal is its own reconcile's.
		case now.Before(due):
			// Its Ready message says when it is due, since its failed hand-out.
			if next.IsZero() || due.Before(next) {
				next = due
			}
		case free <= 0:
			err = r.wait(ctx, a, fmt.Sprintf("Waiting for a free place among the running cases of the AgentProfile %s.",
				p.Name))
		default:
			err = r.handOut(ctx, a, p, target, now)
			free--
		}
		if err != nil {
			return time.Time{}, err
		}
	}
	return next, nil
}

// ready returns the profile of the name, and why it can't take cases now, if it can't: the agent is disabled, or the
// profile doesn't exist or isn't ready.
func (r *assessments) ready(ctx context.Context, profileName string) (*configv1alpha1.AgentProfile, string, error) {
	effective, err := settings.Load(ctx, r.Client)
	if err != nil {
		return nil, "", err
	}
	if effective.AgentDisabled {
		return nil, "The agent is disabled in the OperatorConfig, so no case is handed out.", nil
	}
	p, err := r.profile(ctx, profileName)
	switch {
	case err != nil:
		return nil, "", err
	case p == nil:
		return nil, fmt.Sprintf("The AgentProfile %s doesn't exist.", profileName), nil
	}
	if ready := meta.FindStatusCondition(p.Status.Conditions, configv1alpha1.ConditionReady); ready == nil ||
		ready.Status != metav1.ConditionTrue {
		message := "it has no Ready condition yet"
		if ready != nil {
			message = ready.Message
		}
		return nil, text.CutChars(fmt.Sprintf("The AgentProfile %s isn't ready: %s", profileName, message),
			maxMessageChars), nil
	}
	return p, "", nil
}

// ordered returns the queued Assessments in the order of cases.Order, by their cases as the hub's results count them
// now. A case that has no results left counts none, and goes last among those with warns.
//
// shortcut: one list of results per queued case, none of any other subject's; a queue of thousands of cases costs as
// many lists each time the queue is longer than the room, so cache the counts when that shows in the hub's load.
func (r *assessments) ordered(ctx context.Context, queued []*triagev1alpha1.Assessment) (
	[]*triagev1alpha1.Assessment, error) {
	byName := make(map[string]cases.Case, len(queued))
	for _, a := range queued {
		c := cases.Case{Playbook: a.Spec.PlaybookRef.Name, Subject: a.Spec.Subject, FindingKey: a.Spec.FindingKey}
		groups := cases.NewGroups(c.Playbook)
		if err := selection.ReadCase(ctx, r.opts.Hub, groups, c); err != nil {
			return nil, err
		}
		for _, read := range groups.Cases() {
			byName[read.Name()] = read
		}
	}
	held := make(map[string]*triagev1alpha1.Assessment, len(queued))
	order := make([]cases.Case, 0, len(queued))
	for _, a := range queued {
		held[a.Name] = a
		c, ok := byName[a.Name]
		if !ok {
			c = cases.Case{Playbook: a.Spec.PlaybookRef.Name, Subject: a.Spec.Subject, FindingKey: a.Spec.FindingKey}
		}
		order = append(order, c)
	}
	cases.Order(order)
	out := make([]*triagev1alpha1.Assessment, 0, len(order))
	for _, c := range order {
		out = append(out, held[c.Name()])
	}
	return out, nil
}

// handOut hands the queued Assessment a to the profile's runner at target: it starts the next attempt's run, and sends
// the case only once the run's status is written.
func (r *assessments) handOut(ctx context.Context, a *triagev1alpha1.Assessment, p *configv1alpha1.AgentProfile,
	target a2a.Target, now time.Time) error {
	// The attempt is above every attempt of the case's ledger too: an entry that a deleted Assessment of the same name
	// appended after its finalizer's last list is never read as this run's.
	entries, err := r.ledgerOf(ctx, a)
	if err != nil {
		return err
	}
	last := ptr.Deref(a.Status.Attempt, 0)
	for _, e := range entries {
		if n, err := strconv.ParseInt(e.Labels[fleetv1alpha1.LabelAttempt], 10, 32); err == nil {
			last = max(last, int32(n))
		}
	}
	attempt := last + 1
	if err := r.startRun(ctx, a, p, attempt, nil,
		fmt.Sprintf("Attempt %d is handed to the runner of the AgentProfile %s.", attempt, p.Name), now); err != nil {
		return err
	}
	name, handle, mcpURL, send := a.Name, cases.Handle(a.Name, a.UID, attempt), r.opts.MCPURL, r.opts.A2A.Send
	r.handouts.Start(handle,
		func(ctx context.Context) (string, string, error) { return send(ctx, target, handle, mcpURL) },
		func(taskID, contextID string, err error) {
			r.sent.Store(handle, sendResult{taskID: taskID, contextID: contextID, err: err, at: r.opts.Clock.Now()})
			r.wake(name)
		})
	return nil
}

// startRun writes the status of the attempt's run of the queued Assessment a: the attempt, its start, the profile, the
// person whose agent took it or none, and Ready False with the reason Running and the message, which vexplain-mcp's
// gate binds the run to. The earlier run's result and its outcome label go, since the status holds the latest run, and
// a run handed out again must not show what an attempt with another ledger found.
func (r *assessments) startRun(ctx context.Context, a *triagev1alpha1.Assessment, p *configv1alpha1.AgentProfile,
	attempt int32, takenBy *string, message string, now time.Time) error {
	if ptr.Deref(a.Status.FailedAttempts, 0) == 0 {
		// A new run: what this manager saw of an earlier run's failed hand-outs is no longer the case's.
		r.failures.Delete(a.Name)
	}
	st := &a.Status
	st.Attempt, st.StartTime, st.AgentProfile, st.TakenBy = &attempt, &metav1.Time{Time: now}, &p.Name, takenBy
	st.Task, st.CompletionTime, st.InputHash, st.Proposal, st.NoVerdict = nil, nil, nil, nil, nil
	st.Repairs, st.Model, st.Usage, st.Verdict = nil, nil, nil, nil
	meta.RemoveStatusCondition(&st.Conditions, triagev1alpha1.ConditionInForce)
	conditions.SetReady(&st.Conditions, metav1.Condition{Status: metav1.ConditionFalse, Reason: triagev1alpha1.ReasonRunning,
		Message: message, ObservedGeneration: a.Generation}, conditions.Reconciling)
	conditions.Observe(&st.ObservedGeneration, a.Generation)
	if err := r.Status().Update(ctx, a); err != nil {
		return fmt.Errorf("hand out the Assessment %s: %w", a.Name, err)
	}
	// The run has started: a label that fails to follow is set again by the next look.
	if err := r.syncLabel(ctx, a); err != nil {
		logf.FromContext(ctx).Error(err, "Could not take the outcome label off a case handed out again",
			"handle", handleOf(a))
	}
	return nil
}

// waitsForAPerson is the Ready message of a queued case of an Interactive profile that no person's agent has taken.
const waitsForAPerson = "Waits for a person's agent."

// startsFor is how long a Start stands: one that the controller couldn't hand out within it counts for nothing, as it
// does to vexplain-mcp.
const startsFor = time.Minute

// maxPersonChars is the longest name of a person that status.takenBy takes.
const maxPersonChars = 253

// toPeople hands each queued case of the Interactive profile p, whose Investigation wants it, to the person whose agent
// took it through a young Start, at the Start's attempt and without sending it anywhere, while that person has fewer
// than maxConcurrentCases of the profile's running cases. Every other case waits for a person's agent.
func (r *assessments) toPeople(ctx context.Context, p *configv1alpha1.AgentProfile,
	queued, running []*triagev1alpha1.Assessment, now time.Time) error {
	places := agentprofile.LimitsOf(p.Spec.Limits).MaxConcurrentCases
	taken := map[string]int{}
	for _, a := range running {
		if a.Status.TakenBy != nil {
			taken[*a.Status.TakenBy]++
		}
	}
	for _, a := range queued {
		inv, err := r.investigationOf(ctx, a)
		if err != nil {
			return err
		}
		if inv == nil || !enabled(inv) {
			// Its withdrawal is its own reconcile's.
			continue
		}
		attempt, person, err := r.startOf(ctx, a, now)
		switch {
		case err != nil:
		case person == "" || taken[person] >= places:
			err = r.wait(ctx, a, waitsForAPerson)
		default:
			err = r.startRun(ctx, a, p, attempt, &person, fmt.Sprintf("Attempt %d is taken by a person's agent.", attempt),
				now)
			taken[person]++
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// startOf returns the attempt and the person of the queued case's young Start: the first entry of a run after the
// case's attempt, a Start that names a person and is younger than startsFor. It reads the runs from the case's attempt
// on, up to the first that holds nothing, and the latest young Start among them counts.
//
// shortcut: every hand-out of a person's profile reads the ledger of each of its queued cases, one list per run up to
// the first empty one, stale Starts included; keep the young Starts that the watch sees in memory when the queues of
// people's profiles show in the hub API server's load.
func (r *assessments) startOf(ctx context.Context, a *triagev1alpha1.Assessment, now time.Time) (int32, string, error) {
	var attempt int32
	person := ""
	for n := ptr.Deref(a.Status.Attempt, 0) + 1; ; n++ {
		entries, err := r.opts.Ledger.Entries(ctx, a.Name, n)
		if err != nil {
			return 0, "", fmt.Errorf("read the ledger of %s: %w", cases.Handle(a.Name, a.UID, n), err)
		}
		if len(entries) == 0 {
			return attempt, person, nil
		}
		if who := personOf(entries[0]); who != "" && entries[0].Time.After(now.Add(-startsFor)) {
			attempt, person = n, who
		}
	}
}

// personOf returns the person that the Start e names, "" for any other entry, or one whose name the status can't take.
func personOf(e ledger.Entry) string {
	var start struct {
		Person string `json:"person"`
	}
	if e.Kind != fleetv1alpha1.LedgerEntryStart || !e.OK || json.Unmarshal(e.Output, &start) != nil ||
		utf8.RuneCountInString(start.Person) > maxPersonChars {
		return ""
	}
	return start.Person
}

// wait says in the queued Assessment's Ready condition why its case waits, unless it says so already.
func (r *assessments) wait(ctx context.Context, a *triagev1alpha1.Assessment, why string) error {
	if !conditions.SetReady(&a.Status.Conditions, metav1.Condition{Status: metav1.ConditionFalse,
		Reason: triagev1alpha1.ReasonQueued, Message: text.CutChars(text.Printable(why), maxMessageChars),
		ObservedGeneration: a.Generation}, conditions.Reconciling) {
		return nil
	}
	if err := r.Status().Update(ctx, a); err != nil {
		return fmt.Errorf("say why the Assessment %s waits: %w", a.Name, err)
	}
	return nil
}

// The check of an External runner's audience reviews the manager's token for it, before the token is first sent.
// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=create

// target is the one place that decides where the profile's cases go: vexplain-agent, with vexplain's own authority's
// current bundle, for a Builtin runner, and the profile's agent, with its caBundle or else the client's roots, for an
// External one. An Interactive profile's cases go nowhere, and the target is empty. When they can't go anywhere as
// configured, it says why instead, as the Ready message of a case that waits for it: so does an External audience whose
// token would reach vexplain's own servers or the Kubernetes API as the manager.
func (r *assessments) target(ctx context.Context, p *configv1alpha1.AgentProfile) (a2a.Target, string, error) {
	cannot := func(format string, args ...any) (a2a.Target, string, error) {
		return a2a.Target{}, "Waiting for the agent: " + fmt.Sprintf(format, args...), nil
	}
	switch runner := p.Spec.Runner; {
	case runner.Type == configv1alpha1.RunnerInteractive:
		// People's agents take its cases themselves: nothing is sent.
		return a2a.Target{}, "", nil
	case r.opts.MCPURL == "":
		return cannot("the manager runs without --mcp-url, so no case of the AgentProfile %s can be handed out.", p.Name)
	case runner.Type == configv1alpha1.RunnerBuiltin && r.opts.AgentURL == "":
		return cannot("the manager runs without --agent-url, so no case of the AgentProfile %s can be handed out.", p.Name)
	case runner.Type == configv1alpha1.RunnerBuiltin:
		t := a2a.Target{URL: r.opts.AgentURL, Audience: identity.AudienceAgent}
		if r.opts.AgentCABundle != nil {
			bundle, err := r.opts.AgentCABundle(ctx)
			if err != nil {
				return a2a.Target{}, "", fmt.Errorf("read the authority's bundle for vexplain-agent: %w", err)
			}
			t.CABundle = bundle
		}
		return t, "", nil
	case runner.Type == configv1alpha1.RunnerExternal && runner.External != nil:
		audience := runner.External.Audience
		if audience == identity.AudienceMCP || audience == identity.AudienceAgent {
			return cannot("the AgentProfile %s names the audience %s, whose token reaches vexplain's own servers as the "+
				"manager, so no case of it is handed out.", p.Name, audience)
		}
		if r.opts.Audience != nil {
			switch err := r.opts.Audience(ctx, audience); {
			case errors.Is(err, identity.ErrAPIAudience):
				return cannot("the AgentProfile %s can't be handed cases: %v.", p.Name, err)
			case err != nil:
				return a2a.Target{}, "", fmt.Errorf("check the audience of the AgentProfile %s: %w", p.Name, err)
			}
		}
		return a2a.Target{URL: runner.External.URL, Audience: audience, CABundle: runner.External.CABundle}, "", nil
	case runner.Type == configv1alpha1.RunnerExternal:
		return cannot("the AgentProfile %s names an External runner without its settings.", p.Name)
	}
	return cannot("the AgentProfile %s names a runner of the type %q, which this version doesn't know.", p.Name,
		p.Spec.Runner.Type)
}
