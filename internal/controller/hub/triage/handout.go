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
	"fmt"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/a2a"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/identity"
	agentprofile "github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/settings"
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
// cases.Order: the agent and the profile must be enabled and ready, and each case's Investigation must want it. The
// Assessments are listed from the API server, not the cache, since a cached list that lags behind the last hand-out
// would count one running case too few, and the controller reconciles one Assessment at a time, so that no two
// dispatches count at once.
//
// shortcut: each dispatch lists every Assessment from the API server, and the results of each queued playbook when the
// queue is longer than the room; keep the counts in memory when the number of Assessments shows in the API server's load.
func (r *assessments) dispatch(ctx context.Context, profileName string, now time.Time) error {
	if profileName == "" {
		return nil
	}
	effective, err := settings.Load(ctx, r.Client)
	if err != nil || effective.AgentDisabled {
		return err
	}
	p, err := r.profile(ctx, profileName)
	if err != nil || p == nil {
		return err
	}
	if ready := meta.FindStatusCondition(p.Status.Conditions, configv1alpha1.ConditionReady); ready == nil ||
		ready.Status != metav1.ConditionTrue {
		return nil
	}
	var list triagev1alpha1.AssessmentList
	if err := r.reader.List(ctx, &list); err != nil {
		return fmt.Errorf("list the Assessments: %w", err)
	}
	free := agentprofile.LimitsOf(p.Spec.Limits).MaxConcurrentCases
	var queued []*triagev1alpha1.Assessment
	for i := range list.Items {
		a := &list.Items[i]
		switch {
		case running(a) && ptr.Deref(a.Status.AgentProfile, "") == profileName:
			free--
		case phaseOf(a) == queuedPhase && a.Status.InvestigationRef != nil:
			name, err := r.profileNameOf(ctx, a)
			if err != nil {
				return err
			}
			if name == profileName {
				queued = append(queued, a)
			}
		}
	}
	if free <= 0 || len(queued) == 0 {
		return nil
	}
	if len(queued) > free {
		if queued, err = r.ordered(ctx, queued); err != nil {
			return err
		}
	}
	for _, a := range queued {
		if free == 0 {
			return nil
		}
		inv, err := r.investigationOf(ctx, a)
		if err != nil {
			return err
		}
		if inv == nil || !enabled(inv) {
			continue
		}
		handed, err := r.handOut(ctx, a, p, now)
		if err != nil {
			return err
		}
		if handed {
			free--
		}
	}
	return nil
}

// ordered returns the queued Assessments in the order of cases.Order, by their cases as the hub's results count them
// now. A case that has no results left counts none, and goes last among those with warns.
func (r *assessments) ordered(ctx context.Context, queued []*triagev1alpha1.Assessment) (
	[]*triagev1alpha1.Assessment, error) {
	byName := make(map[string]cases.Case, len(queued))
	read := map[string]bool{}
	for _, a := range queued {
		pb := a.Spec.PlaybookRef.Name
		if read[pb] {
			continue
		}
		read[pb] = true
		var results fleetv1alpha1.ResultList
		if err := r.opts.Hub.List(ctx, &results, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: pb}); err != nil {
			return nil, fmt.Errorf("list the results of the playbook %s: %w", pb, err)
		}
		for _, c := range cases.Group(pb, results.Items) {
			byName[c.Name()] = c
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

// handOut hands the queued Assessment a to the profile's runner: it writes the run's status first, the next attempt,
// its start, the profile and Ready False with the reason Running, which vexplain-mcp's gate binds the run to, and sends
// the case only once that write succeeded. The earlier run's result and its outcome label go, since the status holds the
// latest run, and a run handed out again must not show what an attempt with another ledger found. It
// says whether it handed the case out: a profile whose runner can't be reached as configured holds its cases.
func (r *assessments) handOut(ctx context.Context, a *triagev1alpha1.Assessment, p *configv1alpha1.AgentProfile,
	now time.Time) (bool, error) {
	if flag := r.missingAddress(p); flag != "" {
		return false, r.wait(ctx, a, fmt.Sprintf("Waiting for the agent: the manager runs without %s, so no case of "+
			"the AgentProfile %s can be handed out.", flag, p.Name))
	}
	target, ok, err := r.target(ctx, p)
	if err != nil || !ok {
		return false, err
	}
	attempt := ptr.Deref(a.Status.Attempt, 0) + 1
	st := &a.Status
	st.Attempt, st.StartTime, st.AgentProfile = &attempt, &metav1.Time{Time: now}, &p.Name
	st.Task, st.CompletionTime, st.InputHash, st.Proposal, st.NoVerdict = nil, nil, nil, nil, nil
	st.Repairs, st.Model, st.Usage = nil, nil, nil
	conditions.SetReady(&st.Conditions, metav1.Condition{Status: metav1.ConditionFalse, Reason: triagev1alpha1.ReasonRunning,
		Message:            fmt.Sprintf("Attempt %d is handed to the runner of the AgentProfile %s.", attempt, p.Name),
		ObservedGeneration: a.Generation}, conditions.Reconciling)
	conditions.Observe(&st.ObservedGeneration, a.Generation)
	if err := r.write(ctx, a); err != nil {
		return false, fmt.Errorf("hand out: %w", err)
	}
	name, handle, mcpURL, send := a.Name, cases.Handle(a.Name, attempt), r.opts.MCPURL, r.opts.A2A.Send
	r.handouts.Start(handle,
		func(ctx context.Context) (string, string, error) { return send(ctx, target, handle, mcpURL) },
		func(taskID, contextID string, err error) {
			r.sent.Store(handle, sendResult{taskID: taskID, contextID: contextID, err: err, at: r.opts.Clock.Now()})
			r.wake(name)
		})
	return true, nil
}

// missingAddress names the flag of the address that a hand-out to the profile needs and the manager runs without: the
// address of vexplain-mcp, which every runner reads its case from, and for vexplain's own runner the address of
// vexplain-agent. It is "" when nothing is missing.
func (r *assessments) missingAddress(p *configv1alpha1.AgentProfile) string {
	switch {
	case r.opts.MCPURL == "":
		return "--mcp-url"
	case p.Spec.Runner.Type == configv1alpha1.RunnerBuiltin && r.opts.AgentURL == "":
		return "--agent-url"
	}
	return ""
}

// wait says in the queued Assessment's Ready condition why its case waits, unless it says so already.
func (r *assessments) wait(ctx context.Context, a *triagev1alpha1.Assessment, why string) error {
	if !conditions.SetReady(&a.Status.Conditions, metav1.Condition{Status: metav1.ConditionFalse,
		Reason: triagev1alpha1.ReasonQueued, Message: why, ObservedGeneration: a.Generation}, conditions.Reconciling) {
		return nil
	}
	if err := r.Status().Update(ctx, a); err != nil {
		return fmt.Errorf("say why the Assessment %s waits: %w", a.Name, err)
	}
	return nil
}

// target returns the runner of the profile: vexplain-agent, with vexplain's own authority's current bundle, for a
// Builtin runner, and the profile's agent, with its caBundle or else the client's roots, for an External one. It is not
// ok for a runner that can't be reached as configured, nor without the address of vexplain-mcp, which the runner reads
// its case from: the case waits.
func (r *assessments) target(ctx context.Context, p *configv1alpha1.AgentProfile) (a2a.Target, bool, error) {
	switch runner := p.Spec.Runner; {
	case r.opts.MCPURL == "":
	case runner.Type == configv1alpha1.RunnerBuiltin && r.opts.AgentURL != "":
		t := a2a.Target{URL: r.opts.AgentURL, Audience: identity.AudienceAgent}
		if r.opts.AgentCABundle != nil {
			bundle, err := r.opts.AgentCABundle(ctx)
			if err != nil {
				return a2a.Target{}, false, fmt.Errorf("read the authority's bundle for vexplain-agent: %w", err)
			}
			t.CABundle = bundle
		}
		return t, true, nil
	case runner.Type == configv1alpha1.RunnerExternal && runner.External != nil:
		return a2a.Target{URL: runner.External.URL, Audience: runner.External.Audience,
			CABundle: runner.External.CABundle}, true, nil
	}
	return a2a.Target{}, false, nil
}
