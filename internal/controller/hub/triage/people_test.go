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
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/settings"
)

// waitsForAPerson is the Ready message of a queued case of an Interactive profile.
const waitsForAPerson = "Waits for a person's agent."

// interactive makes the profile of newRuns one whose cases people's agents take, two at a time for each person.
func interactive(s *runsSetup) {
	s.profile.Spec.Runner = configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerInteractive}
}

// take writes a Start of the attempt of the case of the name into the ledger, by the person, at the time.
func take(t *testing.T, l ledger.Ledger, name string, attempt int32, person string, at time.Time) {
	t.Helper()
	out, err := json.Marshal(map[string]string{"person": person, "client": "agent-a"})
	require.NoError(t, err)
	_, err = l.Begin(t.Context(), name, attempt, ledger.Entry{Kind: fleetv1alpha1.LedgerEntryStart, Tool: "take_case",
		OK: true, Output: out, Time: at})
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

	take(t, r.ledger, r.name, 1, "alice", r.clock.Now())
	r.reconcile(t)
	takenBy(t, r, "alice", 1)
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
	take(t, r.ledger, r.name, 1, "alice", r.clock.Now().Add(-61*time.Second))
	r.reconcile(t)
	waitsForAPersonsAgent(t, r.get(t), 0)

	_, err := r.ledger.Begin(t.Context(), r.name, 2, ledger.Entry{Kind: fleetv1alpha1.LedgerEntryStart,
		Tool: "take_case", OK: true, Output: []byte(`{"client":"agent-a"}`), Time: r.clock.Now()})
	require.NoError(t, err)
	r.reconcile(t)
	waitsForAPersonsAgent(t, r.get(t), 0)

	take(t, r.ledger, r.name, 3, "bob", r.clock.Now())
	r.reconcile(t)
	takenBy(t, r, "bob", 3)
}

// A Start of an attempt that the case had already is no new take: it hands nothing out.
func TestAStartOfAnEarlierAttemptCountsForNothing(t *testing.T) {
	r := newRuns(t, func(inv *triagev1alpha1.Investigation, now time.Time) triagev1alpha1.AssessmentStatus {
		st := queuedBy(inv, now)
		st.Attempt = ptr.To[int32](2)
		return st
	}, interactive)
	take(t, r.ledger, r.name, 2, "alice", r.clock.Now())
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

// runningFor is the status of a case of the profile default that the person's agent took a moment ago.
func runningFor(person string, inv *triagev1alpha1.Investigation) triagev1alpha1.AssessmentStatus {
	st := runStatus("default", inv, time.Now())
	st.TakenBy = &person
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
		s.objects = append(s.objects, peoplesCase("b", runningFor("alice", inv)), peoplesCase("c", runningFor("alice", inv)),
			bobs)
	})
	take(t, r.ledger, r.name, 1, "alice", r.clock.Now())
	take(t, r.ledger, bobs.Name, 1, "bob", r.clock.Now())

	r.reconcile(t)
	waitsForAPersonsAgent(t, r.get(t), 0)
	var got triagev1alpha1.Assessment
	require.NoError(t, r.c.Get(t.Context(), client.ObjectKeyFromObject(bobs), &got))
	require.Equal(t, triagev1alpha1.ReasonRunning, readyOf(&got).Reason)
	require.Equal(t, ptr.To("bob"), got.Status.TakenBy)
	require.Equal(t, ptr.To[int32](1), got.Status.Attempt)
}

// A case that its person's agent gives back waits in its queue again at once, with no failed hand-out, and the next
// Start takes it as its next attempt.
func TestAReturnedCaseWaitsAgainWithoutAFailure(t *testing.T) {
	r := newRuns(t, queuedBy, interactive)
	take(t, r.ledger, r.name, 1, "alice", r.clock.Now())
	r.reconcile(t)
	takenBy(t, r, "alice", 1)

	require.NoError(t, submit(r.ledger, r.name, 1, ledger.Submission{Returned: true}))
	r.reconcile(t)
	waitsForAPersonsAgent(t, r.get(t), 1)
	require.NotContains(t, r.get(t).Labels, triagev1alpha1.LabelOutcome)

	take(t, r.ledger, r.name, 2, "bob", r.clock.Now())
	r.reconcile(t)
	takenBy(t, r, "bob", 2)
}

// A person's run past the profile's time limit goes back into its queue, with no failed hand-out, however often that
// happens: a case can't run out of hand-outs because people went home.
func TestTheTimeLimitIsNoFailure(t *testing.T) {
	r := newRuns(t, queuedBy, interactive)
	for attempt := int32(1); attempt <= 6; attempt++ {
		take(t, r.ledger, r.name, attempt, "alice", r.clock.Now())
		r.reconcile(t)
		takenBy(t, r, "alice", attempt)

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
	disabled := &configv1alpha1.OperatorConfig{ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName},
		Spec: configv1alpha1.OperatorConfigSpec{Agent: &configv1alpha1.AgentSettings{
			State: ptr.To(configv1alpha1.AgentStateDisabled)}}}
	r := newRuns(t, func(inv *triagev1alpha1.Investigation, _ time.Time) triagev1alpha1.AssessmentStatus {
		return runningFor("alice", inv)
	}, interactive, func(s *runsSetup) { s.objects = append(s.objects, disabled) })

	r.reconcile(t)
	got := r.get(t)
	require.Equal(t, triagev1alpha1.ReasonQueued, readyOf(got).Reason)
	require.Nil(t, got.Status.TakenBy)
	require.Nil(t, got.Status.StartTime)
	require.Nil(t, got.Status.FailedAttempts)
	require.Nil(t, got.Status.NoVerdict)

	take(t, r.ledger, r.name, 2, "alice", r.clock.Now())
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
	a.Status.Conditions = append(a.Status.Conditions, metav1.Condition{Type: configv1alpha1.ConditionReady,
		Status: metav1.ConditionFalse, Reason: triagev1alpha1.ReasonQueued, Message: waitsForAPerson,
		LastTransitionTime: metav1.Now()})
	require.NoError(t, w.c.Status().Update(t.Context(), a))
	return a
}

// A queued case of an Interactive profile that is no longer open leaves the queue when its Investigation is next
// looked at: an Assessment without an earlier run goes, and one with an earlier run is as it was. A case that is still
// open stays, and so does one that the pass can't tell, since the finding's record that a condition reads is gone.
// Under a model's profile, the case would be handed out soon, and stays as well.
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
		{name: "while the findings can't be read", profile: interactiveProfile("default"), unread: true},
		{name: "under a model's profile", profile: agentProfile("default", 2, 60)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := investigationWith(10, nil)
			var changes []func(*configv1alpha1.Playbook)
			if tc.unread {
				inv.Spec.MatchConditions = []configv1alpha1.MatchCondition{{Name: "exploited",
					Expression: "case.finding.knownExploited"}}
				changes = append(changes, func(pb *configv1alpha1.Playbook) {
					pb.Spec.Findings = &configv1alpha1.PlaybookFindings{Type: findingsType, Each: vulnerabilities,
						Key: []string{idField}}
				})
			}
			w := newWorld(t, inv, interceptor.Funcs{}, changes...)
			require.NoError(t, w.c.Create(t.Context(), tc.profile))
			// The case of d is settled: its one result passes.
			res := resultOf(reservedPlaybook, imageRef("d"), nil, workload("d"), fleetv1alpha1.OutcomePass)
			res.Name, res.Labels = fleetv1alpha1.ResultName(res.Playbook, res.Subject, res.Finding, res.Resource),
				res.DerivedLabels()
			require.NoError(t, w.c.Create(t.Context(), &res))
			settled := queueIn(t, w, inv, "d", *tc.before.DeepCopy())
			open := queueIn(t, w, inv, "a", triagev1alpha1.AssessmentStatus{})

			require.NoError(t, w.reconcile(t))

			var got triagev1alpha1.Assessment
			require.NoError(t, w.c.Get(t.Context(), client.ObjectKeyFromObject(open), &got))
			require.Equal(t, triagev1alpha1.ReasonQueued, readyOf(&got).Reason, "an open case stays in its queue")

			err := w.c.Get(t.Context(), client.ObjectKeyFromObject(settled), &got)
			switch {
			case !tc.leaves:
				require.NoError(t, err)
				require.Equal(t, triagev1alpha1.ReasonQueued, readyOf(&got).Reason)
				require.NotNil(t, got.Status.InvestigationRef)
			case tc.before.Attempt == nil:
				// It goes once the controller has deleted its ledger.
				require.NoError(t, err)
				require.NotNil(t, got.DeletionTimestamp)
			default:
				require.NoError(t, err)
				ready := meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionReady)
				require.Equal(t, triagev1alpha1.ReasonJudged, ready.Reason)
				require.Nil(t, got.Status.InvestigationRef)
				require.Equal(t, earlier.Proposal, got.Status.Proposal)
				require.Equal(t, earlier.Attempt, got.Status.Attempt)
			}
		})
	}
}
