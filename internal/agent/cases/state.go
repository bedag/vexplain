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

package cases

import (
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
)

// State says where a case stands: what is decided about it, or what it waits for.
type State string

const (
	// Decided: a proposed fail or a Verdict is in force.
	Decided State = "Decided"
	// AwaitingVerdict: the case is open, and the proposal waits for a person's Verdict.
	AwaitingVerdict State = "AwaitingVerdict"
	// NoVerdict: the case is open, and the run ended without a proposal that a Verdict could decide.
	NoVerdict State = "NoVerdict"
	// Superseded: the case is open, and its evidence moved on from what the Assessment was made on.
	Superseded State = "Superseded"
	// Investigating: the case is open, and the agent has it queued or at work.
	Investigating State = "Investigating"
	// Open: the case has a warn that nothing yet decides.
	Open State = "Open"
	// WaitingForEvidence: every warn waits for missing or stale evidence, and passes or fails once it is back.
	WaitingForEvidence State = "WaitingForEvidence"
	// NotJudged: no warn remains, but a rule errored on some result.
	NotJudged State = "NotJudged"
	// Settled: nothing is left to decide.
	Settled State = "Settled"
)

// StateOf returns the first state that holds for the case, whose Assessment is a, or nil when it has none. The case
// must carry the counts of its results: one without any reads as Settled.
func StateOf(c Case, a *triagev1alpha1.Assessment) State {
	var inForce, ready string
	var inForceStatus metav1.ConditionStatus
	if a != nil && a.DeletionTimestamp.IsZero() { // one being deleted decides nothing
		if cond := meta.FindStatusCondition(a.Status.Conditions, triagev1alpha1.ConditionInForce); cond != nil {
			inForce, inForceStatus = cond.Reason, cond.Status
		}
		ready = reasonOf(a.Status.Conditions, configv1alpha1.ConditionReady)
	}
	switch {
	case inForceStatus == metav1.ConditionTrue &&
		(inForce == triagev1alpha1.ReasonProposedFail || inForce == triagev1alpha1.ReasonVerdict):
		return Decided
	case !c.Open():
	case inForceStatus == metav1.ConditionFalse && inForce == triagev1alpha1.ReasonAwaitingVerdict:
		return AwaitingVerdict
	case inForceStatus == metav1.ConditionFalse && inForce == triagev1alpha1.ReasonNoProposal:
		return NoVerdict
	case inForceStatus == metav1.ConditionFalse && inForce == triagev1alpha1.ReasonSuperseded:
		return Superseded
	case ready == triagev1alpha1.ReasonQueued || ready == triagev1alpha1.ReasonRunning:
		return Investigating
	default:
		return Open
	}
	switch {
	case c.Results.Warn > 0: // not open, so every warn waits for evidence
		return WaitingForEvidence
	case c.Results.Error > 0:
		return NotJudged
	}
	return Settled
}

func reasonOf(conditions []metav1.Condition, kind string) string {
	if c := meta.FindStatusCondition(conditions, kind); c != nil {
		return c.Reason
	}
	return ""
}
