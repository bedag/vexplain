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

package mcpserver_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// The tool that records a Verdict, and what it takes.
const (
	recordVerdict   = "record_verdict"
	withdrawVerdict = "withdraw_verdict"

	argProposal    = "proposal"
	argOutcome     = "outcome"
	argReason      = "reason"
	argLater       = "later"
	argAssessments = "assessments"

	// verbCreate is the verb that writing a Verdict needs.
	verbCreate = "create"

	// exposedInShop is the message of a Verdict of Fail.
	exposedInShop = "Exposed in the shop."
	// moduleOff is the reason of the tests.
	moduleOff = "the affected module is not enabled in these images."
	// The rules of the playbook of these tests, in their order: exposed, the triage rule, known-exploited and
	// fix-available.
	triageRule = "container-cves-triage"
	exposed    = "exposed"
	exploited  = "known-exploited"
)

// withRules gives the default playbook its rules, the triage rule ranked after exposed and before the others.
func withRules(c *mcpservertest.Setup) {
	c.Playbook.Spec.Rules = []configv1alpha1.PlaybookRule{{Rule: fixAvailable},
		{Rule: exploited, Priority: ptr.To(int32(20))}, {Rule: triageRule, Priority: ptr.To(int32(30))},
		{Rule: exposed, Priority: ptr.To(int32(40))}}
	rule := func(name, evidenceType string) *configv1alpha1.Rule {
		return &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: configv1alpha1.RuleSpec{
			Inputs: []configv1alpha1.RuleInput{{Name: "input", Type: evidenceType}}}}
	}
	c.Objects = append(c.Objects, rule(triageRule, triagev1alpha1.TriageType),
		rule(exposed, mcpservertest.PresenceType), rule(exploited, mcpservertest.FindingsType),
		rule(fixAvailable, mcpservertest.FindingsType))
}

// proposedFor returns the judged Assessment of the default playbook's case on the image for lookedUp, labelled as the
// triage controller labels it, whose proposal waits for a Verdict.
func proposedFor(imageName string, outcome triagev1alpha1.Outcome) *triagev1alpha1.Assessment {
	subject, key := imageSubject(imageName), keyOf(lookedUp)
	labels := fleetv1alpha1.FindingLabels(key)
	labels[triagev1alpha1.LabelPlaybook] = mcpservertest.Playbook
	labels[triagev1alpha1.LabelSubject] = cases.Ref(subject).LabelValue()
	labels[triagev1alpha1.LabelCase] = triagev1alpha1.CaseDigest(mcpservertest.Playbook, subject, key)
	labels[triagev1alpha1.LabelOutcome] = string(outcome)
	at := metav1.NewTime(mcpservertest.Start)
	return &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: triagev1alpha1.CaseName(mcpservertest.Playbook, subject, key), Labels: labels},
		Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: mcpservertest.Playbook},
			Subject: subject, FindingKey: key},
		Status: triagev1alpha1.AssessmentStatus{Attempt: ptr.To(int32(1)),
			Proposal: &triagev1alpha1.Proposal{Outcome: outcome, Message: "Proposed."},
			Conditions: []metav1.Condition{
				{Type: configv1alpha1.ConditionReady, Status: metav1.ConditionTrue, Reason: triagev1alpha1.ReasonJudged,
					LastTransitionTime: at},
				{Type: triagev1alpha1.ConditionInForce, Status: metav1.ConditionFalse,
					Reason: triagev1alpha1.ReasonAwaitingVerdict, LastTransitionTime: at}}},
	}
}

// threeProposed adds three cases of lookedUp on five workloads whose proposal of Pass waits: a rule after the triage
// rule fails one of the workloads, and another needs action at once. Beside them is a case whose proposal is Skip.
func threeProposed(c *mcpservertest.Setup) {
	key := keyOf(lookedUp)
	now := map[string]string{fleetv1alpha1.PropertyUrgency: string(configv1alpha1.RuleUrgencyImmediate)}
	c.Objects = append(c.Objects,
		found(mcpservertest.Playbook, "sha256:0001", key, fleetv1alpha1.OutcomeWarn, "web", now),
		found(mcpservertest.Playbook, "sha256:0001", key, fleetv1alpha1.OutcomeWarn, "api", nil),
		found(mcpservertest.Playbook, "sha256:0002", key, fleetv1alpha1.OutcomeWarn, "shop", nil),
		ruled(found(mcpservertest.Playbook, "sha256:0002", key, fleetv1alpha1.OutcomeFail, "cart", nil), fixAvailable),
		found(mcpservertest.Playbook, "sha256:0003", key, fleetv1alpha1.OutcomeWarn, "search", nil),
		proposedFor("sha256:0001", triagev1alpha1.OutcomePass), proposedFor("sha256:0002", triagev1alpha1.OutcomePass),
		proposedFor("sha256:0003", triagev1alpha1.OutcomePass),
		found(mcpservertest.Playbook, "sha256:0005", key, fleetv1alpha1.OutcomeWarn, "web", nil),
		proposedFor("sha256:0005", triagev1alpha1.OutcomeSkip))
}

// verdictsOf lets the SOC record, list and take back Verdicts and look values up, serves vexplain-mcp writing as the
// component's user, and takes the test's Verdicts away when it ends: they are cluster-scoped, and the API server is
// shared.
func verdictsOf(t *testing.T, prepare ...func(*mcpservertest.Setup)) *mcpservertest.Served {
	t.Helper()
	api := apiServer(t)
	grant(t, rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: soc},
		append([]right{{verbCreate, triageGroup, resVerdicts}, {"delete", triageGroup, resVerdicts},
			{verbList, triageGroup, resVerdicts}}, lookupRights...)...)
	t.Cleanup(func() { require.NoError(t, api.DeleteAllOf(context.Background(), &triagev1alpha1.Verdict{})) })
	return persons(t, append([]func(*mcpservertest.Setup){writesAs(cluster.mcp, ""), withRules}, prepare...)...)
}

// verdictsIn returns the Verdicts as the API server holds them.
func verdictsIn(t *testing.T) []triagev1alpha1.Verdict {
	t.Helper()
	var list triagev1alpha1.VerdictList
	require.NoError(t, apiServer(t).List(t.Context(), &list))
	return list.Items
}

// digestsOf returns the case digests of the default playbook's cases on the images for lookedUp, sorted.
func digestsOf(images ...string) []string {
	out := make([]string, 0, len(images))
	for _, image := range images {
		out = append(out, triagev1alpha1.CaseDigest(mcpservertest.Playbook, imageSubject(image), keyOf(lookedUp)))
	}
	slices.Sort(out)
	return out
}

// confirmPass returns the arguments that confirm the agent's Pass for lookedUp.
func confirmPass() map[string]any {
	return map[string]any{argValue: lookedUp, argProposal: pass, argOutcome: pass, argReason: moduleOff}
}

// Section 3's example: the analyst confirms the agent's Pass for three cases on five workloads. The question says what
// the decision takes along, and after the yes the Verdict selects those three cases by their digests and the proposal,
// in the analyst's name. The Verdict that it wrote shows in the next question.
func TestConfirmThreeCases(t *testing.T) {
	s := verdictsOf(t, threeProposed)
	session := asks(t, s, alice, accept, "", nil)
	args := confirmPass()

	message, state := askedFor(t, session, recordVerdict, args)
	require.Equal(t, "Confirm the agent's Pass for 3 cases of CVE-2026-0009 on 5 workloads, in the name of idp:alice.\n"+
		"A rule fails 1 of these workloads today, and it would pass too. 1 leaves the list of what needs action.\n"+
		"Reason: "+moduleOff, message)
	require.Empty(t, verdictsIn(t), "the dry run and the question write nothing")
	text := answeredFor(t, session, recordVerdict, args, state)

	written := verdictsIn(t)
	require.Len(t, written, 1)
	v := written[0]
	require.Contains(t, text, v.Name)
	require.True(t, strings.HasPrefix(v.Name, "cve-2026-0009-"), v.Name)
	require.Equal(t, alice, v.Annotations[authorKey])
	require.Equal(t, triagev1alpha1.VerdictSpec{
		AssessmentSelector: metav1.LabelSelector{
			MatchLabels: map[string]string{triagev1alpha1.LabelOutcome: pass},
			MatchExpressions: []metav1.LabelSelectorRequirement{{Key: triagev1alpha1.LabelCase,
				Operator: metav1.LabelSelectorOpIn, Values: digestsOf("sha256:0001", "sha256:0002", "sha256:0003")}}},
		Outcome: triagev1alpha1.OutcomePass,
		Message: moduleOff,
	}, v.Spec)

	require.Equal(t, text, answeredFor(t, session, recordVerdict, args, state), "a repeat of the yes writes once")
	again, _ := askedFor(t, session, recordVerdict, args)
	require.Contains(t, again, "3 of the cases have a Verdict already.")
	require.Len(t, verdictsIn(t), 1)
}

// A workload that a rule after the triage rule fails today is taken along by a pass, and the second line says so; one
// that a rule before it fails keeps its fail, and isn't counted.
func TestARuleFailIsTakenAlong(t *testing.T) {
	key := keyOf(lookedUp)
	s := verdictsOf(t, func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects,
			found(mcpservertest.Playbook, "sha256:0001", key, fleetv1alpha1.OutcomeWarn, "web", nil),
			ruled(found(mcpservertest.Playbook, "sha256:0001", key, fleetv1alpha1.OutcomeFail, "api", nil), fixAvailable),
			found(mcpservertest.Playbook, "sha256:0002", key, fleetv1alpha1.OutcomeWarn, "shop", nil),
			ruled(found(mcpservertest.Playbook, "sha256:0002", key, fleetv1alpha1.OutcomeFail, "cart", nil), exposed),
			found(mcpservertest.Playbook, "sha256:0003", key, fleetv1alpha1.OutcomeWarn, "search", nil),
			proposedFor("sha256:0001", triagev1alpha1.OutcomePass), proposedFor("sha256:0002", triagev1alpha1.OutcomePass),
			proposedFor("sha256:0003", triagev1alpha1.OutcomePass))
	})
	session := asks(t, s, alice, accept, "", nil)

	message, _ := askedFor(t, session, recordVerdict, confirmPass())
	lines := strings.Split(message, "\n")
	require.Len(t, lines, 3)
	require.Equal(t, "Confirm the agent's Pass for 3 cases of CVE-2026-0009 on 5 workloads, in the name of idp:alice.",
		lines[0])
	require.Equal(t, "A rule fails 1 of these workloads today, and it would pass too.", lines[1])
}

// With later, the question says that later cases are decided too, and the Verdict selects by the playbook, the
// finding and the proposal instead of the cases.
func TestLaterOnesWhenAsked(t *testing.T) {
	s := verdictsOf(t, threeProposed)
	session := asks(t, s, alice, accept, "", nil)
	args := confirmPass()
	args[argLater] = true

	message, state := askedFor(t, session, recordVerdict, args)
	require.True(t, strings.HasPrefix(message, "Confirm the agent's Pass for 3 cases of CVE-2026-0009 on 5 workloads, "+
		"in the name of idp:alice, and every later one that the agent proposes as Pass.\n"), message)
	answeredFor(t, session, recordVerdict, args, state)

	written := verdictsIn(t)
	require.Len(t, written, 1)
	require.Equal(t, metav1.LabelSelector{MatchLabels: map[string]string{
		triagev1alpha1.LabelPlaybook:                       mcpservertest.Playbook,
		triagev1alpha1.LabelOutcome:                        pass,
		fleetv1alpha1.FindingLabelPrefix + vulnerabilityID: lookedUp,
	}}, written[0].Spec.AssessmentSelector)

	require.Contains(t, refused(t, session, recordVerdict, map[string]any{argAssessments: []any{"a"}, argLater: true,
		argOutcome: pass, argReason: moduleOff}), "later")
}

// Assessments of more than one proposal are refused, with the proposals named, and nobody is asked: one Verdict names
// the one proposal that it is about.
func TestAMixIsRefused(t *testing.T) {
	s := verdictsOf(t, threeProposed)
	session := asks(t, s, alice, accept, "", nil)
	passed := proposedFor("sha256:0001", triagev1alpha1.OutcomePass).Name
	skipped := proposedFor("sha256:0005", triagev1alpha1.OutcomeSkip).Name

	text := refused(t, session, recordVerdict, map[string]any{argAssessments: []any{passed, skipped},
		argOutcome: pass, argReason: moduleOff})
	require.Contains(t, text, "Pass for "+passed)
	require.Contains(t, text, "Skip for "+skipped)
	require.Empty(t, verdictsIn(t))
}

// A case that a more cautious Verdict decides stays as it is, and the second line counts it.
func TestAMoreCautiousVerdictKeepsSome(t *testing.T) {
	s := verdictsOf(t, threeProposed)
	api := apiServer(t)
	failed := &triagev1alpha1.Verdict{ObjectMeta: metav1.ObjectMeta{Name: "exposed-in-shop"},
		Spec: triagev1alpha1.VerdictSpec{AssessmentSelector: metav1.LabelSelector{MatchLabels: map[string]string{
			triagev1alpha1.LabelCase: digestsOf("sha256:0002")[0]}},
			Outcome: triagev1alpha1.OutcomeFail, Message: exposedInShop}}
	require.NoError(t, api.Create(t.Context(), failed))
	failed.Status.ObservedGeneration = ptr.To(failed.Generation)
	require.NoError(t, api.Status().Update(t.Context(), failed))
	session := asks(t, s, alice, accept, "", nil)

	message, _ := askedFor(t, session, recordVerdict, confirmPass())
	require.Equal(t, "1 leaves the list of what needs action. 1 of the cases stays as it is, since a more cautious "+
		"Verdict decides it.", strings.Split(message, "\n")[1], "the kept case's rule fail isn't taken along")
}

// Where some cases hold the proposal, the findings of the value that rules settle stay as they are, and the second
// line says how many.
func TestRuleSettledFindingsStay(t *testing.T) {
	s := verdictsOf(t, threeProposed, settledOnly)
	session := asks(t, s, alice, accept, "", nil)

	message, _ := askedFor(t, session, recordVerdict, confirmPass())
	require.Equal(t, "A rule fails 1 of these workloads today, and it would pass too. 1 leaves the list of what needs "+
		"action. Rules settle 1 more finding of CVE-2026-0009, which stays as it is.", strings.Split(message, "\n")[1])
}

// The question counts the cases' results, so recording needs the right to list them, also for named Assessments:
// somebody without it is told so, and is never asked.
func TestRecordingNeedsTheRightToListResults(t *testing.T) {
	s := verdictsOf(t, threeProposed)
	grant(t, user(t), right{verbCreate, triageGroup, resVerdicts}, right{verbList, triageGroup, resAssessments})
	session := s.Session(t, userOf(t))

	text := refused(t, session, recordVerdict, map[string]any{argOutcome: pass, argReason: moduleOff,
		argAssessments: []any{proposedFor("sha256:0001", triagev1alpha1.OutcomePass).Name}})
	require.Contains(t, text, "list results")
	require.Contains(t, text, "list verdicts")
	require.NotContains(t, text, "create verdicts")
	require.Empty(t, verdictsIn(t))
}

// A value that only rules settle has no case that a Verdict reaches: it is refused with the rule's name, and nobody is
// asked.
func TestARulesFindingIsRefused(t *testing.T) {
	s := verdictsOf(t, settledOnly)
	session := asks(t, s, alice, accept, "", nil)

	require.Contains(t, refused(t, session, recordVerdict, confirmPass()), fixAvailable)
	require.Empty(t, verdictsIn(t))
}

// Where a case of the value holds another proposal, the refusal points to find_cases rather than to the rules, which
// don't explain why nothing holds the proposal asked for.
func TestAnotherProposalPointsToTheLookup(t *testing.T) {
	s := verdictsOf(t, settledOnly, func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects, warns("sha256:0005", lookedUp, "web")...)
		c.Objects = append(c.Objects, proposedFor("sha256:0005", triagev1alpha1.OutcomeSkip))
	})
	session := asks(t, s, alice, accept, "", nil)

	text := refused(t, session, recordVerdict, confirmPass())
	require.Contains(t, text, "find_cases")
	require.NotContains(t, text, fixAvailable)
}

// A case that replaces another between the question and the yes, with the same numbers, asks again: the yes binds the
// very cases, and nothing is written.
func TestAnotherCaseBehindTheSameNumberAsksAgain(t *testing.T) {
	s := verdictsOf(t, threeProposed)
	session := asks(t, s, alice, accept, "", nil)
	args := confirmPass()
	message, state := askedFor(t, session, recordVerdict, args)

	require.NoError(t, s.Client.Delete(t.Context(), proposedFor("sha256:0003", triagev1alpha1.OutcomePass)))
	for _, o := range []client.Object{
		found(mcpservertest.Playbook, "sha256:0006", keyOf(lookedUp), fleetv1alpha1.OutcomeWarn, "search", nil),
		proposedFor("sha256:0006", triagev1alpha1.OutcomePass),
	} {
		require.NoError(t, s.Client.Create(t.Context(), o))
	}

	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: recordVerdict, Arguments: args,
		RequestState: state, InputResponses: mcp.InputResponseMap{confirmKey: &mcp.ElicitResult{Action: accept}}})
	require.NoError(t, err)
	require.True(t, result.NeedsInput(), "the yes is asked again")
	require.Equal(t, message, result.InputRequests[confirmKey].(*mcp.ElicitParams).Message, "with the same numbers")
	require.Empty(t, verdictsIn(t))
}

// The yes binds the very attempts of the cases: once the same case's Assessment is at a new attempt, or is deleted and
// created again, with the same proposal and labels, the yes is asked again and nothing is written.
func TestAnotherAttemptOfTheSameCaseAsksAgain(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, s *mcpservertest.Served){
		"a new attempt": func(t *testing.T, s *mcpservertest.Served) {
			a := proposedFor("sha256:0003", triagev1alpha1.OutcomePass)
			require.NoError(t, s.Client.Get(t.Context(), client.ObjectKeyFromObject(a), a))
			a.Status.Attempt = ptr.To(int32(2))
			require.NoError(t, s.Client.Update(t.Context(), a))
		},
		"created again": func(t *testing.T, s *mcpservertest.Served) {
			a := proposedFor("sha256:0003", triagev1alpha1.OutcomePass)
			require.NoError(t, s.Client.Delete(t.Context(), a))
			a.UID = "created-again"
			require.NoError(t, s.Client.Create(t.Context(), a))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := verdictsOf(t, threeProposed)
			session := asks(t, s, alice, accept, "", nil)
			args := confirmPass()
			message, state := askedFor(t, session, recordVerdict, args)

			change(t, s)

			result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: recordVerdict, Arguments: args,
				RequestState: state, InputResponses: mcp.InputResponseMap{confirmKey: &mcp.ElicitResult{Action: accept}}})
			require.NoError(t, err)
			require.True(t, result.NeedsInput(), "the yes is asked again")
			require.Equal(t, message, result.InputRequests[confirmKey].(*mcp.ElicitParams).Message)
			require.Empty(t, verdictsIn(t))
		})
	}
}

// bob is a colleague of alice's in the SOC.
const bob = "idp:bob"

// asPerson returns a client of the API server that writes as the person of the SOC, as kubectl would.
func asPerson(t *testing.T, person string) client.Client {
	t.Helper()
	api := apiServer(t)
	c, err := client.New(identity.Impersonating(cluster.env.Config, identity.Caller{Name: person, Groups: []string{soc}}),
		client.Options{Scheme: api.Scheme(), Mapper: cluster.mapper})
	require.NoError(t, err)
	return c
}

// decidedBy returns the judged Assessment of the default playbook's case on the image for lookedUp, with the proposal,
// which the Verdict of the name decides.
func decidedBy(imageName string, proposal triagev1alpha1.Outcome, verdict string) *triagev1alpha1.Assessment {
	a := proposedFor(imageName, proposal)
	a.Status.Verdict = &triagev1alpha1.DecidingVerdict{Name: verdict, Outcome: triagev1alpha1.OutcomePass,
		Message: "Checked."}
	a.Status.Conditions[1].Status, a.Status.Conditions[1].Reason = metav1.ConditionTrue, triagev1alpha1.ReasonVerdict
	return a
}

// counting creates the Verdict as bob, and marks it seen, as the triage controller does.
func counting(t *testing.T, v *triagev1alpha1.Verdict) {
	t.Helper()
	require.NoError(t, asPerson(t, bob).Create(t.Context(), v))
	v.Status.ObservedGeneration = ptr.To(v.Generation)
	require.NoError(t, apiServer(t).Status().Update(t.Context(), v))
}

// alice takes back bob's Verdict. The question names bob, and counts what counts without it: a proposed fail, another
// Verdict's decision, and a case that waits again. A yes holds for the Verdict as asked about: once it is edited, or
// deleted and written again under its name, alice is asked again and nothing goes. After a yes to it as it is, it is
// gone in alice's name, and the other Verdict stays.
func TestWithdrawAColleaguesVerdict(t *testing.T) {
	const bobs, other, passing = "bobs-pass", "exposed-in-search", "fine-in-api"
	s := verdictsOf(t, func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects, decidedBy("sha256:0001", triagev1alpha1.OutcomePass, bobs),
			decidedBy("sha256:0002", triagev1alpha1.OutcomeFail, bobs),
			decidedBy("sha256:0003", triagev1alpha1.OutcomePass, bobs),
			decidedBy("sha256:0004", triagev1alpha1.OutcomePass, bobs),
			decidedBy("sha256:0005", triagev1alpha1.OutcomeSkip, other))
	})
	grant(t, rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: bob},
		right{verbGet, triageGroup, resVerdicts}, right{"update", triageGroup, resVerdicts},
		right{"delete", triageGroup, resVerdicts})
	bobsVerdict := func() *triagev1alpha1.Verdict {
		return &triagev1alpha1.Verdict{ObjectMeta: metav1.ObjectMeta{Name: bobs},
			Spec: triagev1alpha1.VerdictSpec{AssessmentSelector: metav1.LabelSelector{MatchExpressions: []metav1.
				LabelSelectorRequirement{{Key: triagev1alpha1.LabelCase, Operator: metav1.LabelSelectorOpIn,
				Values: digestsOf("sha256:0001", "sha256:0002", "sha256:0003", "sha256:0004")}}},
				// Text that a question must not pass on: a right-to-left override and a zero-width space.
				Outcome: triagev1alpha1.OutcomePass, Message: "Checked\u202e by\u200b bob."}}
	}
	counting(t, bobsVerdict())
	counting(t, &triagev1alpha1.Verdict{ObjectMeta: metav1.ObjectMeta{Name: other},
		Spec: triagev1alpha1.VerdictSpec{AssessmentSelector: metav1.LabelSelector{MatchLabels: map[string]string{
			triagev1alpha1.LabelCase: digestsOf("sha256:0003")[0]}},
			Outcome: triagev1alpha1.OutcomeFail, Message: exposedInShop}})
	// A less cautious Verdict that keeps a case is named with its outcome, and loses where the Fail selects too.
	counting(t, &triagev1alpha1.Verdict{ObjectMeta: metav1.ObjectMeta{Name: passing},
		Spec: triagev1alpha1.VerdictSpec{AssessmentSelector: metav1.LabelSelector{MatchExpressions: []metav1.
			LabelSelectorRequirement{{Key: triagev1alpha1.LabelCase, Operator: metav1.LabelSelectorOpIn,
			Values: digestsOf("sha256:0003", "sha256:0004")}}},
			Outcome: triagev1alpha1.OutcomePass, Message: "Not reached."}})
	session := asks(t, s, alice, accept, "", nil)
	args := map[string]any{argName: bobs}
	yes := func(state string) *mcp.CallToolResult {
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: withdrawVerdict, Arguments: args,
			RequestState: state, InputResponses: mcp.InputResponseMap{confirmKey: &mcp.ElicitResult{Action: accept}}})
		require.NoError(t, err)
		return result
	}
	exists := func(name string) bool {
		return apiServer(t).Get(t.Context(), client.ObjectKey{Name: name}, &triagev1alpha1.Verdict{}) == nil
	}

	message, state := askedFor(t, session, withdrawVerdict, args)
	require.Equal(t, "Take back the Verdict bobs-pass of idp:bob, in the name of idp:alice: it decides 4 cases as Pass.\n"+
		"Then 1 counts as the agent's fail, 1 as another Verdict's Fail, 1 as another Verdict's Pass, and 1 waits for "+
		"a decision again.\n"+
		"Its message: Checked by bob.", message)

	// Edits that the question doesn't show: properties, and the same Verdict written again.
	asBob := asPerson(t, bob)
	edited := &triagev1alpha1.Verdict{}
	require.NoError(t, asBob.Get(t.Context(), client.ObjectKey{Name: bobs}, edited))
	edited.Spec.Properties = map[string]string{"ticket": "sec-1"}
	require.NoError(t, asBob.Update(t.Context(), edited))
	require.True(t, yes(state).NeedsInput(), "an edited Verdict is asked about again")
	require.True(t, exists(bobs))

	again, state := askedFor(t, session, withdrawVerdict, args)
	require.Equal(t, message, again)
	require.NoError(t, asBob.Delete(t.Context(), edited))
	require.Eventually(t, func() bool { return !exists(bobs) }, wait, tick)
	counting(t, bobsVerdict())
	require.True(t, yes(state).NeedsInput(), "a Verdict written again under its name is asked about again")
	require.True(t, exists(bobs))

	_, state = askedFor(t, session, withdrawVerdict, args)
	result := yes(state)
	require.False(t, result.NeedsInput())
	require.Len(t, result.Content, 1)
	text := result.Content[0].(*mcp.TextContent).Text
	require.False(t, result.IsError, text)
	require.Contains(t, text, `"written":true`)
	require.False(t, exists(bobs))
	require.True(t, exists(other))
}

// list_verdicts names each Verdict's author, and unknown where none is recorded.
func TestListVerdictsNamesTheirAuthors(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects,
			&triagev1alpha1.Verdict{ObjectMeta: metav1.ObjectMeta{Name: "by-bob",
				Annotations: map[string]string{triagev1alpha1.AnnotationAuthor: bob}},
				Spec: triagev1alpha1.VerdictSpec{Outcome: triagev1alpha1.OutcomePass, Message: "Checked."}},
			&triagev1alpha1.Verdict{ObjectMeta: metav1.ObjectMeta{Name: "from-before"},
				Spec: triagev1alpha1.VerdictSpec{Outcome: triagev1alpha1.OutcomeFail, Message: exposedInShop}})
	})
	grant(t, user(t), right{verbList, triageGroup, resVerdicts})

	authors := map[string]any{}
	for _, row := range answer(t, s.Session(t, userOf(t)), listVerdicts, nil)["verdicts"].([]any) {
		authors[row.(map[string]any)["name"].(string)] = row.(map[string]any)["author"]
	}
	require.Equal(t, map[string]any{"by-bob": bob, "from-before": "unknown"}, authors)
}
