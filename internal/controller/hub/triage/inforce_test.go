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
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/controller/hub/triage"
)

const (
	// judgedMessage and proposedMessage are the messages of a judged case and of its proposal.
	judgedMessage   = "Judged."
	proposedMessage = "Proposed."
	// vexStatus is a property that a proposal and a Verdict state, and statusFixed the value that a proposal gives it.
	vexStatus   = "vex.status"
	statusFixed = "fixed"

	outcomePass = triagev1alpha1.OutcomePass
	outcomeFail = triagev1alpha1.OutcomeFail
	outcomeWarn = triagev1alpha1.OutcomeWarn
	outcomeSkip = triagev1alpha1.OutcomeSkip
)

// judgedWith returns an Assessment that the agent judged: its proposal's outcome, or a no-verdict for "".
func judgedWith(outcome triagev1alpha1.Outcome) *triagev1alpha1.Assessment {
	a := &triagev1alpha1.Assessment{ObjectMeta: metav1.ObjectMeta{Name: "a", Generation: 1}}
	a.Status.Conditions = []metav1.Condition{{Type: configv1alpha1.ConditionReady, Status: metav1.ConditionTrue,
		Reason: triagev1alpha1.ReasonJudged, Message: judgedMessage}}
	if outcome == "" {
		a.Status.NoVerdict = &triagev1alpha1.NoVerdict{Reason: triagev1alpha1.NoVerdictGaveUp, Message: "Gave up."}
	} else {
		a.Status.Proposal = &triagev1alpha1.Proposal{Outcome: outcome, Message: proposedMessage, Summary: proposedMessage}
	}
	return a
}

// verdictOf returns a Verdict of the outcome, whose generation the controller has seen.
func verdictOf(name string, outcome triagev1alpha1.Outcome) triagev1alpha1.Verdict {
	return triagev1alpha1.Verdict{
		ObjectMeta: metav1.ObjectMeta{Name: name, Generation: 1},
		Spec:       triagev1alpha1.VerdictSpec{Outcome: outcome, Message: "Decided."},
		Status:     triagev1alpha1.VerdictStatus{ObservedGeneration: ptr.To[int64](1)},
	}
}

func TestAProposedFailCountsWithoutAVerdict(t *testing.T) {
	require.Equal(t, triage.Decision{InForce: true, Reason: triagev1alpha1.ReasonProposedFail, Outcome: outcomeFail},
		triage.Decide(judgedWith(outcomeFail), nil, true))
}

func TestAProposedPassWaits(t *testing.T) {
	for _, outcome := range []triagev1alpha1.Outcome{outcomePass, outcomeSkip, outcomeWarn} {
		require.Equal(t, triage.Decision{Reason: triagev1alpha1.ReasonAwaitingVerdict}, triage.Decide(judgedWith(outcome), nil, true),
			string(outcome))
	}
	require.Equal(t, triage.Decision{Reason: triagev1alpha1.ReasonNoProposal}, triage.Decide(judgedWith(""), nil, true))

	// Only a judged Assessment gets a decision: a queued or running one holds no run that could count, whatever its
	// status still says of an earlier one.
	for _, reason := range []string{triagev1alpha1.ReasonQueued, triagev1alpha1.ReasonRunning} {
		a := judgedWith(outcomeFail)
		a.Status.Conditions[0].Status, a.Status.Conditions[0].Reason = metav1.ConditionFalse, reason
		require.Equal(t, triage.Decision{}, triage.Decide(a, []triagev1alpha1.Verdict{verdictOf("v", outcomePass)}, true), reason)
	}
	deleting := judgedWith(outcomeFail)
	deleting.DeletionTimestamp = ptr.To(metav1.Now())
	require.Equal(t, triage.Decision{}, triage.Decide(deleting, nil, true))
}

func TestAVerdictThatConfirmsCounts(t *testing.T) {
	for _, outcome := range []triagev1alpha1.Outcome{outcomePass, outcomeFail, outcomeWarn, outcomeSkip} {
		require.Equal(t, triage.Decision{InForce: true, Reason: triagev1alpha1.ReasonVerdict, Verdict: "v", Outcome: outcome},
			triage.Decide(judgedWith(outcome), []triagev1alpha1.Verdict{verdictOf("v", outcome)}, true), string(outcome))
	}
}

func TestAVerdictOverrulesInBothDirections(t *testing.T) {
	for name, tc := range map[string]struct{ proposed, stated triagev1alpha1.Outcome }{
		"a pass over a proposed fail": {outcomeFail, outcomePass},
		"a skip over a proposed fail": {outcomeFail, outcomeSkip},
		"a warn over a proposed pass": {outcomePass, outcomeWarn},
		"a fail over a proposed pass": {outcomePass, outcomeFail},
		"a pass over no verdict":      {"", outcomePass},
		"a fail over no verdict":      {"", outcomeFail},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, triage.Decision{InForce: true, Reason: triagev1alpha1.ReasonVerdict, Verdict: "v",
				Outcome: tc.stated, Overruled: true},
				triage.Decide(judgedWith(tc.proposed), []triagev1alpha1.Verdict{verdictOf("v", tc.stated)}, true))
		})
	}
}

func TestWhenVerdictsDisagreeTheMoreCautiousCounts(t *testing.T) {
	passing, failing := verdictOf("a-pass", outcomePass), verdictOf("z-fail", outcomeFail)
	want := triage.Decision{InForce: true, Reason: triagev1alpha1.ReasonVerdict, Verdict: "z-fail", Outcome: outcomeFail,
		Overruled: true, Conflicting: []string{"a-pass"}}
	require.Equal(t, want, triage.Decide(judgedWith(outcomePass), []triagev1alpha1.Verdict{passing, failing}, true))
	require.Equal(t, want, triage.Decide(judgedWith(outcomePass), []triagev1alpha1.Verdict{failing, passing}, true))

	// Among Verdicts of the same outcome, the first by name decides, and none conflicts.
	require.Equal(t, triage.Decision{InForce: true, Reason: triagev1alpha1.ReasonVerdict, Verdict: "b", Outcome: outcomeSkip,
		Overruled: true}, triage.Decide(judgedWith(outcomePass), []triagev1alpha1.Verdict{verdictOf("c", outcomeSkip), verdictOf("b", outcomeSkip)}, true))

	// Fail, then warn, then skip, then pass.
	order := []triagev1alpha1.Outcome{outcomeFail, outcomeWarn, outcomeSkip, outcomePass}
	for i := range order {
		for j := range order {
			require.Equal(t, i < j, triage.Cautious(order[i], order[j]) < 0, "%s before %s", order[i], order[j])
			require.Equal(t, i == j, triage.Cautious(order[i], order[j]) == 0, "%s and %s", order[i], order[j])
		}
	}
}

func TestNothingCountsOnChangedEvidence(t *testing.T) {
	require.Equal(t, triage.Decision{Reason: triagev1alpha1.ReasonSuperseded}, triage.Decide(judgedWith(outcomeFail), nil, false))
	require.Equal(t, triage.Decision{Reason: triagev1alpha1.ReasonSuperseded},
		triage.Decide(judgedWith(outcomePass), []triagev1alpha1.Verdict{verdictOf("v", outcomePass)}, false))
	require.Equal(t, triage.Decision{Reason: triagev1alpha1.ReasonSuperseded},
		triage.Decide(judgedWith(""), []triagev1alpha1.Verdict{verdictOf("v", outcomeFail)}, false))
}

func TestAVerdictTheControllerHasntSeenDoesntCount(t *testing.T) {
	unseen := verdictOf("v", outcomePass)
	unseen.Generation = 2
	require.Equal(t, triage.Decision{Reason: triagev1alpha1.ReasonAwaitingVerdict},
		triage.Decide(judgedWith(outcomePass), []triagev1alpha1.Verdict{unseen}, true))
	require.Equal(t, triage.Decision{InForce: true, Reason: triagev1alpha1.ReasonProposedFail, Outcome: outcomeFail},
		triage.Decide(judgedWith(outcomeFail), []triagev1alpha1.Verdict{unseen}, true), "an unseen pass overrules nothing")

	never := verdictOf("v", outcomePass)
	never.Status.ObservedGeneration = nil
	require.Equal(t, triage.Decision{Reason: triagev1alpha1.ReasonAwaitingVerdict},
		triage.Decide(judgedWith(outcomePass), []triagev1alpha1.Verdict{never}, true))

	deleted := verdictOf("v", outcomePass)
	deleted.DeletionTimestamp = ptr.To(metav1.Now())
	require.Equal(t, triage.Decision{Reason: triagev1alpha1.ReasonAwaitingVerdict},
		triage.Decide(judgedWith(outcomePass), []triagev1alpha1.Verdict{deleted}, true))

	// An unseen Verdict neither decides nor conflicts.
	require.Equal(t, triage.Decision{InForce: true, Reason: triagev1alpha1.ReasonVerdict, Verdict: "seen", Outcome: outcomePass},
		triage.Decide(judgedWith(outcomePass), []triagev1alpha1.Verdict{verdictOf("seen", outcomePass), func() triagev1alpha1.Verdict {
			v := verdictOf("unseen", outcomeFail)
			v.Generation = 2
			return v
		}()}, true))
}

func TestAnUnknownOutcomeNeverPasses(t *testing.T) {
	const unknown = triagev1alpha1.Outcome("Fine")
	require.Equal(t, triage.Decision{InForce: true, Reason: triagev1alpha1.ReasonVerdict, Verdict: "v", Outcome: outcomeWarn,
		Overruled: true}, triage.Decide(judgedWith(outcomePass), []triagev1alpha1.Verdict{verdictOf("v", unknown)}, true))
	require.Equal(t, triage.Decision{InForce: true, Reason: triagev1alpha1.ReasonVerdict, Verdict: "v", Outcome: outcomeWarn,
		Overruled: true}, triage.Decide(judgedWith(outcomePass), []triagev1alpha1.Verdict{verdictOf("v", "")}, true))

	// It is a warn among other Verdicts too: more cautious than a pass, less than a fail.
	require.Equal(t, triage.Decision{InForce: true, Reason: triagev1alpha1.ReasonVerdict, Verdict: "v", Outcome: outcomeWarn,
		Overruled: true, Conflicting: []string{"a"}},
		triage.Decide(judgedWith(outcomePass), []triagev1alpha1.Verdict{verdictOf("a", outcomePass), verdictOf("v", unknown)}, true))
	require.Negative(t, triage.Cautious(unknown, outcomePass))
	require.Negative(t, triage.Cautious(unknown, outcomeSkip))
	require.Zero(t, triage.Cautious(unknown, outcomeWarn))
	require.Positive(t, triage.Cautious(unknown, outcomeFail))
}

func TestTheDecidingVerdictsMessageAndPropertiesAreWritten(t *testing.T) {
	a, v := judgedWith(outcomePass), verdictOf("v", outcomeFail)
	v.Spec.Message, v.Spec.Properties = "m", map[string]string{"a": "b"}
	require.True(t, triage.Apply(a, []triagev1alpha1.Verdict{v}, true))
	require.Equal(t, &triagev1alpha1.DecidingVerdict{Name: "v", Outcome: outcomeFail, Message: "m",
		Properties: map[string]string{"a": "b"}}, a.Status.Verdict)
}

func TestAConfirmingVerdictWithoutPropertiesKeepsTheProposals(t *testing.T) {
	fixed := map[string]string{vexStatus: statusFixed}
	a := judgedWith(outcomePass)
	a.Status.Proposal.Properties = fixed
	require.True(t, triage.Apply(a, []triagev1alpha1.Verdict{verdictOf("v", outcomePass)}, true))
	require.Equal(t, fixed, a.Status.Verdict.Properties)

	// A Verdict that overrules the proposal doesn't carry its facts.
	a = judgedWith(outcomeFail)
	a.Status.Proposal.Properties = fixed
	require.True(t, triage.Apply(a, []triagev1alpha1.Verdict{verdictOf("v", outcomePass)}, true))
	require.Empty(t, a.Status.Verdict.Properties)
}

func TestAConfirmingVerdictsOwnPropertiesWin(t *testing.T) {
	a, v := judgedWith(outcomeFail), verdictOf("v", outcomeFail)
	a.Status.Proposal.Properties = map[string]string{vexStatus: statusFixed, "vex.action": "none"}
	v.Spec.Properties = map[string]string{vexStatus: "affected"}
	require.True(t, triage.Apply(a, []triagev1alpha1.Verdict{v}, true))
	// The Verdict's properties replace the proposal's: nothing of the proposal's stays beside them.
	require.Equal(t, map[string]string{vexStatus: "affected"}, a.Status.Verdict.Properties)
}

func TestAChangedMessageIsWrittenAgain(t *testing.T) {
	a, v := judgedWith(outcomePass), verdictOf("v", outcomePass)
	require.True(t, triage.Apply(a, []triagev1alpha1.Verdict{v}, true))
	require.False(t, triage.Apply(a, []triagev1alpha1.Verdict{v}, true))
	v.Spec.Message = "Changed."
	require.True(t, triage.Apply(a, []triagev1alpha1.Verdict{v}, true))
	require.Equal(t, "Changed.", a.Status.Verdict.Message)
}
