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

package cases_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
)

// assessment returns an Assessment whose InForce and Ready conditions have the given reasons and InForce the status;
// a reason of "" leaves the condition out.
func assessment(inForce metav1.ConditionStatus, inForceReason, readyReason string) *triagev1alpha1.Assessment {
	a := &triagev1alpha1.Assessment{}
	if inForceReason != "" {
		a.Status.Conditions = append(a.Status.Conditions, metav1.Condition{
			Type: triagev1alpha1.ConditionInForce, Status: inForce, Reason: inForceReason})
	}
	if readyReason != "" {
		a.Status.Conditions = append(a.Status.Conditions, metav1.Condition{
			Type: configv1alpha1.ConditionReady, Status: metav1.ConditionFalse, Reason: readyReason})
	}
	return a
}

func TestTheFirstStateThatHoldsCounts(t *testing.T) {
	open := cases.Case{Results: cases.Results{Warn: 2, WaitingForEvidence: 1}}
	waiting := cases.Case{Results: cases.Results{Warn: 2, WaitingForEvidence: 2}}
	failing := cases.Case{Results: cases.Results{Fail: 1, Warn: 1}}
	errored := cases.Case{Results: cases.Results{Pass: 3, Error: 1}}
	passing := cases.Case{Results: cases.Results{Pass: 3}}
	deleted := assessment(metav1.ConditionTrue, triagev1alpha1.ReasonVerdict, "")
	deleted.DeletionTimestamp = &metav1.Time{Time: start}

	for name, tc := range map[string]struct {
		c    cases.Case
		a    *triagev1alpha1.Assessment
		want cases.State
	}{
		"a proposed fail is in force": {open, assessment(metav1.ConditionTrue, triagev1alpha1.ReasonProposedFail, ""),
			cases.Decided},
		"a Verdict is in force": {open, assessment(metav1.ConditionTrue, triagev1alpha1.ReasonVerdict, ""),
			cases.Decided},
		"an agent's fail on a case that a rule fails as well": {failing,
			assessment(metav1.ConditionTrue, triagev1alpha1.ReasonProposedFail, ""), cases.Decided},
		"a proposal waits for a person": {open, assessment(metav1.ConditionFalse, triagev1alpha1.ReasonAwaitingVerdict,
			""), cases.AwaitingVerdict},
		"a run ended without a proposal": {open, assessment(metav1.ConditionFalse, triagev1alpha1.ReasonNoProposal, ""),
			cases.NoVerdict},
		"the evidence moved on": {open, assessment(metav1.ConditionFalse, triagev1alpha1.ReasonSuperseded, ""),
			cases.Superseded},
		"queued":  {open, assessment(metav1.ConditionFalse, "", triagev1alpha1.ReasonQueued), cases.Investigating},
		"running": {open, assessment(metav1.ConditionFalse, "", triagev1alpha1.ReasonRunning), cases.Investigating},
		"judged, without a proposal in force": {open, assessment(metav1.ConditionFalse, "", triagev1alpha1.ReasonJudged),
			cases.Open},
		"open without an Assessment": {open, nil, cases.Open},
		"a proposal on a case that only waits for evidence now": {waiting,
			assessment(metav1.ConditionFalse, triagev1alpha1.ReasonAwaitingVerdict, ""), cases.WaitingForEvidence},
		"only waiting for evidence": {waiting, nil, cases.WaitingForEvidence},
		"an error":                  {errored, nil, cases.NotJudged},
		"a pass":                    {passing, nil, cases.Settled},
		"an Assessment being deleted doesn't count": {open, deleted, cases.Open},
	} {
		t.Run(name, func(t *testing.T) { require.Equal(t, tc.want, cases.StateOf(tc.c, tc.a)) })
	}
}
