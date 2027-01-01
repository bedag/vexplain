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

package triage_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/proposal"
	"github.com/bedag/vexplain/internal/settings"
)

// waitsForAPerson is the Ready message of a queued case of an Interactive profile.
const waitsForAPerson = "Waits for a person's agent."

// alice and bob are people as their identity provider's tokens name them.
const (
	alice = "idp:alice"
	bob   = "idp:bob"
)

// interactive makes the profile of newRuns one whose cases people's agents take, two at a time for each person.
func interactive(s *runsSetup) {
	s.profile.Spec.Runner = configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerInteractive}
}

// startBy is a Start by the person, at the time, as take_case writes it.
func startBy(person string, at time.Time) ledger.Entry {
	out, _ := json.Marshal(map[string]string{"person": person, "client": "agent-a"}) // strings can't fail to marshal
	return ledger.Entry{Kind: fleetv1alpha1.LedgerEntryStart, Tool: "take_case", OK: true, Output: out, Time: at}
}

// take writes a Start of the attempt of the case of the name into the ledger, by the person, at the time.
func take(t *testing.T, l ledger.Ledger, name string, attempt int32, person string, at time.Time) {
	t.Helper()
	_, err := l.Begin(t.Context(), name, attempt, startBy(person, at))
	require.NoError(t, err)
}

// waitsForAPersonsAgent checks that the case is queued for a person's agent, taken by nobody, at the attempt.
func waitsForAPersonsAgent(t *testing.T, a *triagev1alpha1.Assessment, attempt int32) {
	t.Helper()
	ready := readyOf(a)
	require.Equal(t, triagev1alpha1.ReasonQueued, ready.Reason)
	require.Equal(t, waitsForAPerson, ready.Message)
	require.Nil(t, a.Status.TakenBy)
	require.Nil(t, a.Status.StartTime)
	require.Equal(t, attempt, ptr.Deref(a.Status.Attempt, 0))
	require.Nil(t, a.Status.FailedAttempts, "no failed hand-out is counted")
	require.Nil(t, a.Status.NoVerdict)
	require.Nil(t, a.Status.Proposal)
}

// takenBy checks that the case runs its attempt for the person, handed out now and sent to nobody.
func takenBy(t *testing.T, r *runs, person string, attempt int32) {
	t.Helper()
	a := r.get(t)
	ready := readyOf(a)
	require.Equal(t, triagev1alpha1.ReasonRunning, ready.Reason)
	require.NotContains(t, ready.Message, person, "a status names nobody but in takenBy")
	require.Equal(t, ptr.To(person), a.Status.TakenBy)
	require.Equal(t, ptr.To(attempt), a.Status.Attempt)
	require.Equal(t, ptr.To("default"), a.Status.AgentProfile)
	require.NotNil(t, a.Status.StartTime)
	require.WithinDuration(t, r.clock.Now(), a.Status.StartTime.Time, time.Second)
	require.Empty(t, r.runner.handles(), "a person's case is sent to no runner")
}

// A queued case of an Interactive profile is sent to nobody and waits; a Start of its next attempt hands it to the
// person that it names.
func TestAStartHandsTheCaseToItsPerson(t *testing.T) {
	r := newRuns(t, queuedBy, interactive)
	r.reconcile(t)
	waitsForAPersonsAgent(t, r.get(t), 0)
	require.Empty(t, r.runner.handles())

	take(t, r.ledger, r.name, 1, alice, r.clock.Now())
	r.reconcile(t)
	takenBy(t, r, alice, 1)
	require.Equal(t, "Attempt 1 is taken by a person's agent.", readyOf(r.get(t)).Message)

	// A later look leaves the run as it is.
	before := r.get(t).ResourceVersion
	r.reconcile(t)
	require.Equal(t, before, r.get(t).ResourceVersion)
}

// A Start that the controller couldn't act on within a minute counts for nothing, and so does one that names nobody;
// a young Start behind it, of a later attempt, still hands the case out.
func TestAnOldStartCountsForNothing(t *testing.T) {
	r := newRuns(t, queuedBy, interactive)
	take(t, r.ledger, r.name, 1, alice, r.clock.Now().Add(-61*time.Second))
	r.reconcile(t)
	waitsForAPersonsAgent(t, r.get(t), 0)

	nobody := startBy("", r.clock.Now())
	nobody.Output = []byte(`{"client":"agent-a"}`)
	_, err := r.ledger.Begin(t.Context(), r.name, 2, nobody)
	require.NoError(t, err)
	r.reconcile(t)
	waitsForAPersonsAgent(t, r.get(t), 0)

	take(t, r.ledger, r.name, 3, bob, r.clock.Now())
	r.reconcile(t)
	takenBy(t, r, bob, 3)
}

// A Start of an attempt that the case had already is no new take: it hands nothing out.
func TestAStartOfAnEarlierAttemptCountsForNothing(t *testing.T) {
	r := newRuns(t, func(inv *triagev1alpha1.Investigation, now time.Time) triagev1alpha1.AssessmentStatus {
		st := queuedBy(inv, now)
		st.Attempt = ptr.To[int32](2)
		return st
	}, interactive)
	take(t, r.ledger, r.name, 2, alice, r.clock.Now())
	r.reconcile(t)
	waitsForAPersonsAgent(t, r.get(t), 2)
}

// peoplesCase is the Assessment of the image's case under the playbook of newRuns, whose status status gives it.
func peoplesCase(image string, status triagev1alpha1.AssessmentStatus) *triagev1alpha1.Assessment {
	subject := triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: image}
	return &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: triagev1alpha1.CaseName(playbookName, subject, nil),
			UID:    types.UID("uid-" + image),
			Labels: map[string]string{triagev1alpha1.LabelPlaybook: playbookName}, Finalizers: []string{ledgerFinalizer}},
		Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbookName},
			Subject: subject},
		Status: status,
	}
}

// alicesRun is the status of a case of the profile default that alice's agent took a moment ago.
func alicesRun(inv *triagev1alpha1.Investigation) triagev1alpha1.AssessmentStatus {
	st := runStatus("default", inv, time.Now())
	st.TakenBy = ptr.To(alice)
	return st
}

// Each person has maxConcurrentCases places of their own: alice, whose two are full, gets no third case, while bob's
// Start beside hers is handed out.
func TestEachPersonHasPlacesOfTheirOwn(t *testing.T) {
	// The Investigation of newRuns, as its cases name it.
	inv := investigationWith(10, nil)
	inv.UID = runInvestigationUID
	bobs := peoplesCase("d", queuedBy(inv, time.Time{}))
	r := newRuns(t, queuedBy, interactive, func(s *runsSetup) {
		s.objects = append(s.objects, peoplesCase("b", alicesRun(inv)), peoplesCase("c", alicesRun(inv)),
			bobs)
	})
	take(t, r.ledger, r.name, 1, alice, r.clock.Now())
	take(t, r.ledger, bobs.Name, 1, bob, r.clock.Now())

	r.reconcile(t)
	waitsForAPersonsAgent(t, r.get(t), 0)
	var got triagev1alpha1.Assessment
	require.NoError(t, r.c.Get(t.Context(), client.ObjectKeyFromObject(bobs), &got))
	require.Equal(t, triagev1alpha1.ReasonRunning, readyOf(&got).Reason)
	require.Equal(t, ptr.To(bob), got.Status.TakenBy)
	require.Equal(t, ptr.To[int32](1), got.Status.Attempt)
}

// A case that its person's agent gives back waits in its queue again at once, with no failed hand-out, and the next
// Start takes it as its next attempt.
func TestAReturnedCaseWaitsAgainWithoutAFailure(t *testing.T) {
	r := newRuns(t, queuedBy, interactive)
	take(t, r.ledger, r.name, 1, alice, r.clock.Now())
	r.reconcile(t)
	takenBy(t, r, alice, 1)

	require.NoError(t, submit(r.ledger, r.name, 1, ledger.Submission{Returned: true}))
	r.reconcile(t)
	waitsForAPersonsAgent(t, r.get(t), 1)
	require.NotContains(t, r.get(t).Labels, triagev1alpha1.LabelOutcome)

	take(t, r.ledger, r.name, 2, bob, r.clock.Now())
	r.reconcile(t)
	takenBy(t, r, bob, 2)
}

// A person's run past the profile's time limit goes back into its queue, with no failed hand-out, however often that
// happens: a case can't run out of hand-outs because people went home.
func TestTheTimeLimitIsNoFailure(t *testing.T) {
	r := newRuns(t, queuedBy, interactive)
	for attempt := int32(1); attempt <= 6; attempt++ {
		take(t, r.ledger, r.name, attempt, alice, r.clock.Now())
		r.reconcile(t)
		takenBy(t, r, alice, attempt)

		r.clock.Step(59 * time.Second)
		r.reconcile(t)
		require.Equal(t, triagev1alpha1.ReasonRunning, readyOf(r.get(t)).Reason)
		r.clock.Step(2 * time.Second)
		r.reconcile(t)
		waitsForAPersonsAgent(t, r.get(t), attempt)
	}
}

// The agent's switch stops people's runs as it stops a runner's: the case waits again, taken by nobody and with no
// failure, and a Start while the switch is off hands nothing out.
func TestTheAgentsSwitchStopsPeoplesRuns(t *testing.T) {
	disabled := &configv1beta1.OperatorConfig{ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName},
		Spec: configv1beta1.OperatorConfigSpec{Agent: &configv1beta1.AgentSettings{
			State: ptr.To(configv1beta1.AgentStateDisabled)}}}
	r := newRuns(t, func(inv *triagev1alpha1.Investigation, _ time.Time) triagev1alpha1.AssessmentStatus {
		return alicesRun(inv)
	}, interactive, func(s *runsSetup) { s.objects = append(s.objects, disabled) })

	r.reconcile(t)
	got := r.get(t)
	require.Equal(t, triagev1alpha1.ReasonQueued, readyOf(got).Reason)
	require.Nil(t, got.Status.TakenBy)
	require.Nil(t, got.Status.StartTime)
	require.Nil(t, got.Status.FailedAttempts)
	require.Nil(t, got.Status.NoVerdict)

	take(t, r.ledger, r.name, 2, alice, r.clock.Now())
	r.reconcile(t)
	got = r.get(t)
	require.Equal(t, triagev1alpha1.ReasonQueued, readyOf(got).Reason)
	require.Contains(t, readyOf(got).Message, "The agent is disabled")
	require.Nil(t, got.Status.TakenBy)
}

// interactiveProfile is a ready profile of the name whose cases people's agents take.
func interactiveProfile(name string) *configv1alpha1.AgentProfile {
	p := agentProfile(name, 2, 3600)
	p.Spec.Runner = configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerInteractive}
	return p
}

// queueIn creates the Assessment of the image's case of the world's playbook, queued by the Investigation, with the
// earlier run that status holds besides.
func queueIn(t *testing.T, w *world, inv *triagev1alpha1.Investigation, image string,
	status triagev1alpha1.AssessmentStatus) *triagev1alpha1.Assessment {
	t.Helper()
	subject := triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: image}
	a := &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: triagev1alpha1.CaseName(reservedPlaybook, subject, nil),
			Labels: map[string]string{triagev1alpha1.LabelPlaybook: reservedPlaybook}, Finalizers: []string{ledgerFinalizer}},
		Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: reservedPlaybook},
			Subject: subject},
	}
	require.NoError(t, w.c.Create(t.Context(), a))
	a.Status = status
	a.Status.InvestigationRef = &triagev1alpha1.InvestigationReference{Namespace: inv.Namespace, Name: inv.Name,
		UID: string(inv.UID)}
	a.Status.Conditions = append(a.Status.Conditions, metav1.Condition{Type: configv1beta1.ConditionReady,
		Status: metav1.ConditionFalse, Reason: triagev1alpha1.ReasonQueued, Message: waitsForAPerson,
		LastTransitionTime: metav1.Now()})
	require.NoError(t, w.c.Status().Update(t.Context(), a))
	return a
}

// A queued case of an Interactive profile that is no longer open leaves the queue when its Investigation is next
// looked at: an Assessment without an earlier run goes, and one with an earlier run is as it was. A case that is still
// open stays, and so does one that the pass can't tell, since the finding's record that a condition reads is gone,
// while a case without a warn leaves all the same. Under a model's profile, the case would be handed out soon, and
// stays.
func TestASettledCaseLeavesTheQueue(t *testing.T) {
	earlier := triagev1alpha1.AssessmentStatus{Attempt: ptr.To[int32](1), InputHash: ptr.To(hash),
		Proposal: &triagev1alpha1.Proposal{Outcome: triagev1alpha1.OutcomeFail, Message: "Reachable.", Summary: "Reachable."}}
	for _, tc := range []struct {
		name    string
		profile *configv1alpha1.AgentProfile
		before  triagev1alpha1.AssessmentStatus
		// unread makes the playbook's findings unreadable to a condition of the Investigation.
		unread bool
		// leaves says that the settled case leaves the queue.
		leaves bool
	}{
		{name: "without an earlier Assessment", profile: interactiveProfile("default"), leaves: true},
		{name: "with an earlier Assessment", profile: interactiveProfile("default"), before: earlier, leaves: true},
		{name: "while the findings can't be read", profile: interactiveProfile("default"), unread: true, leaves: true},
		{name: "under a model's profile", profile: agentProfile("default", 2, 60)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := investigationWith(10, nil)
			var changes []func(*configv1beta1.Playbook)
			if tc.unread {
				inv.Spec.MatchConditions = []configv1beta1.MatchCondition{{Name: "exploited",
					Expression: "case.finding.knownExploited"}}
				changes = append(changes, func(pb *configv1beta1.Playbook) {
					pb.Spec.Findings = &configv1beta1.PlaybookFindings{Type: findingsType, Each: vulnerabilities,
						Key: []string{idField}}
				})
			}
			w := newWorld(t, inv, interceptor.Funcs{}, changes...)
			require.NoError(t, w.c.Create(t.Context(), tc.profile))
			// The case of d is settled: its one result passes.
			res := resultOf(reservedPlaybook, imageRef("d"), nil, workload("d"), fleetv1beta1.OutcomePass)
			res.Name, res.Labels = fleetv1beta1.ResultName(res.Playbook, res.Subject, res.Finding, res.Resource),
				res.DerivedLabels()
			require.NoError(t, w.c.Create(t.Context(), &res))
			settled := queueIn(t, w, inv, "d", *tc.before.DeepCopy())
			open := queueIn(t, w, inv, "a", triagev1alpha1.AssessmentStatus{})

			require.NoError(t, w.reconcile(t))
			if tc.unread {
				// The open case is neither selected nor waiting: nothing tells whether its condition holds.
				counts := w.investigation(t).Status.Cases
				require.Equal(t, ptr.To[int32](0), counts.Matched)
			}

			var kept triagev1alpha1.Assessment
			require.NoError(t, w.c.Get(t.Context(), client.ObjectKeyFromObject(open), &kept))
			require.Nil(t, kept.DeletionTimestamp, "an open case stays in its queue")
			require.Equal(t, triagev1alpha1.ReasonQueued, readyOf(&kept).Reason, "an open case stays in its queue")
			require.NotNil(t, kept.Status.InvestigationRef)

			var got triagev1alpha1.Assessment
			err := w.c.Get(t.Context(), client.ObjectKeyFromObject(settled), &got)
			switch {
			case !tc.leaves:
				require.NoError(t, err)
				require.Nil(t, got.DeletionTimestamp)
				require.Equal(t, triagev1alpha1.ReasonQueued, readyOf(&got).Reason)
				require.NotNil(t, got.Status.InvestigationRef)
			case tc.before.Attempt == nil:
				// It goes once the controller has deleted its ledger.
				require.NoError(t, err)
				require.NotNil(t, got.DeletionTimestamp)
			default:
				require.NoError(t, err)
				ready := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady)
				require.Equal(t, triagev1alpha1.ReasonJudged, ready.Reason)
				require.Nil(t, got.Status.InvestigationRef)
				require.Equal(t, earlier.Proposal, got.Status.Proposal)
				require.Equal(t, earlier.Attempt, got.Status.Attempt)
			}
		})
	}
}

// rescan is a world whose Once Investigation queued the case of the finding cve1 of the image d, which its playbook
// lists: found is the finding's result, a warn, and own the image's own, a pass.
type rescan struct {
	*world
	own, found *fleetv1beta1.Result
}

func newRescan(t *testing.T, profile *configv1alpha1.AgentProfile, funcs interceptor.Funcs) *rescan {
	t.Helper()
	w := newWorld(t, investigationWith(10, nil), funcs, func(pb *configv1beta1.Playbook) {
		pb.Spec.Findings = &configv1beta1.PlaybookFindings{Type: findingsType, Each: vulnerabilities,
			Key: []string{idField}}
		pb.Spec.Triage.MatchConditions = []configv1beta1.MatchCondition{{Name: "findings",
			Expression: `case.finding.vulnerabilityID != ""`}}
	})
	require.NoError(t, w.c.Create(t.Context(), profile))
	w.evidence.Serve(findingsType, evidence.Type{Subjects: []schema.GroupKind{{Group: subjectGroup, Kind: subjectKind}}})
	w.evidence.Put(findingsRecord(imageRef("d"), map[string]any{idField: cve1}))
	r := &rescan{world: w}
	r.own = r.create(t, nil, "d", fleetv1beta1.OutcomePass)
	r.found = r.create(t, map[string]string{idField: cve1}, "d", warn)
	require.NoError(t, r.reconcile(t))
	r.requireQueued(t, 1, 1)
	return r
}

// create stores the result of the image d and the finding of the key, or the image's own for a nil key, on a workload.
func (r *rescan) create(t *testing.T, key map[string]string, on string,
	outcome fleetv1beta1.Outcome) *fleetv1beta1.Result {
	t.Helper()
	res := resultOf(reservedPlaybook, imageRef("d"), key, workload(on), outcome)
	res.Name, res.Labels = fleetv1beta1.ResultName(res.Playbook, res.Subject, res.Finding, res.Resource),
		res.DerivedLabels()
	require.NoError(t, r.c.Create(t.Context(), &res))
	return &res
}

// become gives the stored result the outcome.
func (r *rescan) become(t *testing.T, res *fleetv1beta1.Result, outcome fleetv1beta1.Outcome) {
	t.Helper()
	res.Outcome, res.Properties = outcome, nil
	require.NoError(t, r.c.Update(t.Context(), res))
}

// begin takes the finding's result away and makes the image's own an error, as when the image is scanned again.
func (r *rescan) begin(t *testing.T) {
	t.Helper()
	r.own.Outcome = fleetv1beta1.OutcomeError
	r.own.Properties = map[string]string{fleetv1beta1.PropertyReason: fleetv1beta1.ReasonFindingsMissing}
	require.NoError(t, r.c.Update(t.Context(), r.own))
	require.NoError(t, r.c.Delete(t.Context(), r.found))
}

// requireQueued checks that the Investigation's queued cases wait in the queue, queued of them, of which the last pass
// matched the number matched, that the Investigation counts them all and says how many it didn't match, and that it
// isn't complete.
func (w *world) requireQueued(t *testing.T, matched, queued int32) {
	t.Helper()
	var list triagev1alpha1.AssessmentList
	require.NoError(t, w.c.List(t.Context(), &list))
	require.Len(t, list.Items, int(queued))
	for i := range list.Items {
		require.Nil(t, list.Items[i].DeletionTimestamp, "a case leaves the queue")
		require.Equal(t, triagev1alpha1.ReasonQueued, readyOf(&list.Items[i]).Reason)
	}
	inv := w.investigation(t)
	require.Nil(t, inv.Status.CompletionTime, "the Investigation is complete")
	require.Equal(t, matched, ptr.Deref(inv.Status.Cases.Matched, -1), "matched")
	require.Equal(t, queued, ptr.Deref(inv.Status.Cases.Queued, -1), "queued")
	message := meta.FindStatusCondition(inv.Status.Conditions, configv1beta1.ConditionReady).Message
	require.Contains(t, message, fmt.Sprintf("%d cases matched: %d queued", matched, matched))
	if queued > matched {
		require.Contains(t, message, fmt.Sprintf("; %d more queued, but not matched now", queued-matched))
	} else {
		require.NotContains(t, message, "not matched now")
	}
}

// requireDone checks that no case is left in the queue, and that the Investigation is complete.
func (w *world) requireDone(t *testing.T) {
	t.Helper()
	var list triagev1alpha1.AssessmentList
	require.NoError(t, w.c.List(t.Context(), &list))
	for i := range list.Items { // it goes once the controller has deleted its ledger
		require.NotNil(t, list.Items[i].DeletionTimestamp, "a settled case stays in the queue")
	}
	inv := w.investigation(t)
	require.NotNil(t, inv.Status.CompletionTime, "the Investigation isn't complete")
	require.Equal(t, ptr.To[int32](0), inv.Status.Cases.Queued)
}

// A queued case whose finding has no result any more waits while the image's own result is an error, as while the image
// is scanned again: nothing then says that the finding is gone, and the Once Investigation that queued the case isn't
// complete, and counts it. Once the findings are listed without it, or no result is left of the image, a case of
// people's agents leaves the queue, and the Investigation completes. A model's runner finds out by itself that its case
// is settled.
func TestAQueuedCaseWaitsWhileItsFindingsCantBeListed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile *configv1alpha1.AgentProfile
		// then is the outcome of the image's own result once the findings are listed again; "": the image has none.
		then   fleetv1beta1.Outcome
		leaves bool
	}{
		{name: "people's agents, then a pass", profile: interactiveProfile("default"),
			then: fleetv1beta1.OutcomePass, leaves: true},
		{name: "people's agents, then a low coverage", profile: interactiveProfile("default"), then: warn, leaves: true},
		{name: "people's agents, then the image is gone", profile: interactiveProfile("default"), leaves: true},
		{name: "a model's runner", profile: agentProfile("default", 2, 60), then: fleetv1beta1.OutcomePass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRescan(t, tc.profile, interceptor.Funcs{})
			r.begin(t)
			require.NoError(t, r.reconcile(t))
			r.requireQueued(t, 0, 1)

			if tc.then == "" {
				require.NoError(t, r.c.Delete(t.Context(), r.own))
			} else {
				r.become(t, r.own, tc.then)
			}
			require.NoError(t, r.reconcile(t))
			if tc.leaves {
				r.requireDone(t)
			} else {
				r.requireQueued(t, 0, 1)
			}
		})
	}
}

// A finding's results on other workloads don't close its queued case while the image's own result is an error, whether
// they are new ones, written before the rest, or stored ones of a workload that isn't judged for now: the finding may
// still be a warn elsewhere. Once the findings are listed and none of its results is a warn, the case leaves.
func TestAQueuedCaseWaitsForTheResultsOnEveryWorkload(t *testing.T) {
	for _, tc := range []struct{ other, then fleetv1beta1.Outcome }{
		{other: fleetv1beta1.OutcomePass, then: fleetv1beta1.OutcomePass},
		{other: fleetv1beta1.OutcomeFail, then: warn}, // the image's own warn, for a low coverage
	} {
		t.Run(string(tc.other)+" elsewhere", func(t *testing.T) {
			r := newRescan(t, interactiveProfile("default"), interceptor.Funcs{})
			r.begin(t)
			r.create(t, r.found.Finding, "e", tc.other)
			require.NoError(t, r.reconcile(t))
			r.requireQueued(t, 0, 1)

			r.become(t, r.own, tc.then)
			require.NoError(t, r.reconcile(t))
			r.requireDone(t)
		})
	}
}

// A queued case whose finding's result is an error, as when its rule fails or hits a limit, waits, though the image's
// own result is a pass: an error settles nothing. It leaves once the rule answers.
func TestAQueuedCaseWaitsWhileTheResultOfItsFindingIsAnError(t *testing.T) {
	r := newRescan(t, interactiveProfile("default"), interceptor.Funcs{})
	r.become(t, r.found, fleetv1beta1.OutcomeError)
	require.NoError(t, r.reconcile(t))
	r.requireQueued(t, 0, 1)

	r.become(t, r.found, fleetv1beta1.OutcomeFail)
	require.NoError(t, r.reconcile(t))
	r.requireDone(t)
}

// The scan of an image can end while a pass looks at its queued case: the results are written after the pass listed
// those of the finding, none or a pass on another workload, and before it reads the image's own, which is then a pass.
// The finding is still a warn, so the case stays, and the next pass matches it and charges nothing. It stays as well
// when the finding's new result is an error.
func TestAQueuedCaseStaysWhenItsScanEndsDuringAPass(t *testing.T) {
	for _, tc := range []struct {
		name      string
		elsewhere bool // the finding has a pass on another workload already
		found     fleetv1beta1.Outcome
		matched   int32
	}{
		{name: "with a warn", found: warn, matched: 1},
		{name: "with a warn beside a pass", elsewhere: true, found: warn, matched: 1},
		{name: "with an error", found: fleetv1beta1.OutcomeError},
	} {
		t.Run(tc.name, func(t *testing.T) { requireStaysWhenTheScanEnds(t, tc.elsewhere, tc.found, tc.matched) })
	}
}

func requireStaysWhenTheScanEnds(t *testing.T, elsewhere bool, found fleetv1beta1.Outcome, matched int32) {
	t.Helper()
	var r *rescan
	ends := false // the scan ends after the next list of the finding's results
	r = newRescan(t, interactiveProfile("default"), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if err := c.List(ctx, list, opts...); err != nil {
				return err
			}
			selector := (&client.ListOptions{}).ApplyOptions(opts).LabelSelector
			if _, results := list.(*fleetv1beta1.ResultList); !ends || !results ||
				!strings.Contains(selector.String(), cve1) {
				return nil
			}
			ends = false
			r.found.ResourceVersion, r.found.Outcome = "", found
			r.own.Outcome, r.own.Properties = fleetv1beta1.OutcomePass, nil
			return errors.Join(c.Create(ctx, r.found), c.Update(ctx, r.own))
		},
	})
	r.begin(t)
	if elsewhere {
		r.create(t, r.found.Finding, "e", fleetv1beta1.OutcomePass)
	}
	ends = true

	require.NoError(t, r.reconcile(t))
	require.False(t, ends, "the scan didn't end during the pass")
	r.requireQueued(t, 0, 1)

	require.NoError(t, r.reconcile(t))
	r.requireQueued(t, matched, 1)
	require.Equal(t, ptr.To[int32](1), r.investigation(t).Status.Cases.Charged)
}

// A queued case about the subject itself, under a playbook without findings, waits while the subject's result is an
// error, as while the playbook isn't Ready, and leaves once the result is a pass.
func TestAQueuedCaseOfASubjectWaitsWhileItsResultIsAnError(t *testing.T) {
	w := newWorld(t, investigationWith(10, nil), interceptor.Funcs{})
	require.NoError(t, w.c.Create(t.Context(), interactiveProfile("default")))
	require.NoError(t, w.reconcile(t))
	w.requireQueued(t, 3, 3)
	become := func(outcome fleetv1beta1.Outcome) {
		var list fleetv1beta1.ResultList
		require.NoError(t, w.c.List(t.Context(), &list))
		for i := range list.Items {
			list.Items[i].Outcome = outcome
			require.NoError(t, w.c.Update(t.Context(), &list.Items[i]))
		}
	}

	become(fleetv1beta1.OutcomeError)
	require.NoError(t, w.reconcile(t))
	w.requireQueued(t, 0, 3)

	become(fleetv1beta1.OutcomePass)
	require.NoError(t, w.reconcile(t))
	w.requireDone(t)
}

// Only a person's agent gives a case back: a runner's submission that says so is no decision, whatever it proposes,
// and ends the case without a verdict.
func TestARunnerCantGiveACaseBack(t *testing.T) {
	r := newRuns(t, runningDefault)
	require.NoError(t, submit(r.ledger, r.name, 1, ledger.Submission{Returned: true, InputHash: hash,
		Proposal: &proposal.Proposal{Outcome: "Pass", Message: "Patched.", Summary: "The fix is in."}}))
	r.reconcile(t)
	got := r.get(t)
	require.Equal(t, triagev1alpha1.ReasonJudged, readyOf(got).Reason)
	require.Nil(t, got.Status.Proposal)
	require.NotNil(t, got.Status.NoVerdict)
	require.Equal(t, triagev1alpha1.NoVerdictRunnerError, got.Status.NoVerdict.Reason)
	require.Contains(t, got.Status.NoVerdict.Message, "only a person's agent can")
}

// A person with one free place whose agent took two cases at once gets one of them: the hand-outs of one look count
// the places that they fill.
func TestOneFreePlaceTakesOneCase(t *testing.T) {
	inv := investigationWith(10, nil)
	inv.UID = runInvestigationUID
	other := peoplesCase("d", queuedBy(inv, time.Time{}))
	r := newRuns(t, queuedBy, interactive, func(s *runsSetup) {
		s.objects = append(s.objects, peoplesCase("b", alicesRun(inv)), other)
	})
	take(t, r.ledger, r.name, 1, alice, r.clock.Now())
	take(t, r.ledger, other.Name, 1, alice, r.clock.Now())

	r.reconcile(t)
	var list triagev1alpha1.AssessmentList
	require.NoError(t, r.c.List(t.Context(), &list))
	running := 0
	for i := range list.Items {
		if readyOf(&list.Items[i]).Reason == triagev1alpha1.ReasonRunning {
			require.Equal(t, ptr.To(alice), list.Items[i].Status.TakenBy)
			running++
		}
	}
	require.Equal(t, 2, running, "alice's earlier case and one of the two")
}

var _ = Describe("The Assessment controller's watch of the Starts", func() {
	It("hands a case to its person as soon as the Start is in the ledger", func() {
		p := interactiveProfile(apiName("people"))
		ready := p.Status
		createObject(p)
		p.Status = ready
		Expect(k8sClient.Status().Update(ctx, p)).To(Succeed())
		s := newScene(handedTo(p.Name), sbomType)
		s.open("a", 1)
		s.investigate(5)
		name := s.caseName("a", nil)
		Eventually(func(g Gomega) {
			g.Expect(readyOf(assessment(g, name))).To(HaveField("Message", waitsForAPerson))
		}, waiting, polling).Should(Succeed())

		// Nothing else looks at the case: the clock stands, so the ticker doesn't tick.
		_, err := hubLedger.Begin(ctx, name, 1, startBy(alice, fakeClock.Now()))
		Expect(err).NotTo(HaveOccurred())

		Eventually(func(g Gomega) {
			got := assessment(g, name)
			g.Expect(readyOf(got).Reason).To(Equal(triagev1alpha1.ReasonRunning))
			g.Expect(got.Status.TakenBy).To(HaveValue(Equal(alice)))
			g.Expect(got.Status.Attempt).To(HaveValue(BeEquivalentTo(1)))
		}, waiting, polling).Should(Succeed())
		// Other specs' cases may still reach the shared runner; this one never does.
		Expect(runner.handles()).NotTo(ContainElement(handleOf(name, 1)))
	})
})
