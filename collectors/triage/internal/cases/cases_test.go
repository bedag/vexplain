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
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/sdk/collector"
)

const (
	a1          = "a-1"
	outcomePass = "Pass"
)

var image = collector.Ref{Group: "vexplain.bedag.ch", Kind: "Image", Name: "sha256:aa11"}

func assessment(name, ready, inForce string) Assessment {
	return Assessment{
		Name: name, Playbook: "container-cves", Subject: image,
		FindingKey: map[string]string{"vulnerabilityID": "CVE-2026-0001", "packageID": "pkg:deb/debian/libbrotli1@1.0.9"},
		Ready:      ready, InForce: Condition{Status: "True", Reason: inForce},
	}
}

func only(t *testing.T, as ...Assessment) Case {
	t.Helper()
	d := Of(as, image)
	require.Len(t, d.Cases, 1)
	return d.Cases[0]
}

func TestAQueuedOrRunningCaseIsInvestigating(t *testing.T) {
	for _, ready := range []string{"Queued", "Running"} {
		c := only(t, assessment(a1, ready, ""))
		require.Equal(t, "Investigating", c.State)
		require.Empty(t, c.Outcome)
		require.Equal(t, "the agent is investigating the case", c.Message)
		require.Equal(t, map[string]string{keyState: "Investigating", keyAssessment: a1}, c.Properties)
	}
}

// A case that waits for a person's agent says so, by the triage controller's Ready message, which names nobody; one
// that a person's agent took is under investigation as any other.
func TestACaseThatWaitsForAPersonSaysSo(t *testing.T) {
	a := assessment(a1, "Queued", "")
	a.ReadyMessage = "Waits for a person's agent."
	c := only(t, a)
	require.Equal(t, "Investigating", c.State)
	require.Equal(t, "the case waits for a person's agent", c.Message)
	require.Equal(t, map[string]string{keyState: "Investigating", keyAssessment: a1}, c.Properties)

	a = assessment(a1, "Running", "")
	a.ReadyMessage = "Attempt 1 is taken by a person's agent."
	require.Equal(t, "the agent is investigating the case", only(t, a).Message)
}

func TestAProposedFailIsDecidedByTheAgent(t *testing.T) {
	a := assessment(a1, "Judged", "ProposedFail")
	a.Proposal = &Decision{Outcome: outcomeFail, Message: "reachable", Properties: map[string]string{"cvss": "9.8"}}
	c := only(t, a)
	require.Equal(t, "Decided", c.State)
	require.Equal(t, outcomeFail, c.Outcome)
	require.Equal(t, "reachable", c.Message)
	require.Equal(t, map[string]string{
		keyState: "Decided", keyAssessment: a1, keyDecidedBy: byAgent, "cvss": "9.8",
	}, c.Properties)
}

func TestAVerdictDecides(t *testing.T) {
	a := assessment(a1, "Judged", "Verdict")
	a.Proposal = &Decision{Outcome: outcomeFail, Message: "reachable"}
	a.Verdict = &Verdict{Name: "fixed", Outcome: outcomePass, Message: "holds the fix",
		Properties: map[string]string{"vex.status": "not_affected"}}
	c := only(t, a)
	require.Equal(t, "Decided", c.State)
	require.Equal(t, outcomePass, c.Outcome)
	require.Equal(t, "holds the fix", c.Message)
	require.Equal(t, map[string]string{
		keyState: "Decided", keyAssessment: a1, keyDecidedBy: byVerdict,
		"triage.verdict": "fixed", "triage.proposal": outcomeFail, "vex.status": "not_affected",
	}, c.Properties)

	a.Proposal = nil
	require.NotContains(t, only(t, a).Properties, "triage.proposal")
}

func TestAProposedPassAwaitsAVerdict(t *testing.T) {
	a := assessment(a1, "Judged", "AwaitingVerdict")
	a.Proposal = &Decision{Outcome: outcomePass, Message: "fixed upstream"}
	c := only(t, a)
	require.Equal(t, "AwaitingVerdict", c.State)
	require.Empty(t, c.Outcome)
	require.Equal(t, "fixed upstream", c.Message)
	require.Equal(t, outcomePass, c.Properties["triage.proposal"])
}

func TestARunWithoutAProposalHasNoVerdict(t *testing.T) {
	a := assessment(a1, "Judged", "NoProposal")
	a.NoVerdict = &NoVerdict{Reason: "MaxSteps", Message: "out of steps"}
	c := only(t, a)
	require.Equal(t, "NoVerdict", c.State)
	require.Empty(t, c.Outcome)
	require.Equal(t, "out of steps", c.Message)
	require.Equal(t, "MaxSteps", c.Properties["triage.reason"])
}

func TestASupersededCaseCountsForNothing(t *testing.T) {
	a := assessment(a1, "Judged", "Superseded")
	a.Proposal = &Decision{Outcome: outcomePass, Message: "old"}
	c := only(t, a)
	require.Equal(t, "Superseded", c.State)
	require.Empty(t, c.Outcome)
	require.Equal(t, "the evidence changed since the agent judged the case", c.Message)
	require.Equal(t, outcomePass, c.Properties["triage.proposal"])

	a.Proposal = nil
	require.NotContains(t, only(t, a).Properties, "triage.proposal")
}

func TestTheCollectorsKeysWin(t *testing.T) {
	a := assessment(a1, "Judged", "Verdict")
	props := map[string]string{
		keyDecidedBy: "x", keyState: "x", keyAssessment: "x", "triage.verdict": "x",
	}
	for i := len(props); i < 16; i++ {
		props[fmt.Sprintf("p%d", i)] = "v"
	}
	a.Verdict = &Verdict{Name: "v", Outcome: outcomePass, Message: "m", Properties: props}
	a.Proposal = &Decision{Outcome: outcomeFail, Message: "m"}
	c := only(t, a)
	require.Equal(t, byVerdict, c.Properties[keyDecidedBy])
	require.Equal(t, "Decided", c.Properties[keyState])
	require.Equal(t, a1, c.Properties[keyAssessment])
	require.Equal(t, "v", c.Properties["triage.verdict"])
	require.Len(t, c.Properties, 17) // 12 of the decision's, and the collector's five
	require.LessOrEqual(t, len(c.Properties), 32)

	a.Verdict.Properties = map[string]string{}
	for i := range 16 {
		a.Verdict.Properties[fmt.Sprintf("p%d", i)] = "v"
	}
	require.Len(t, only(t, a).Properties, 16+5) // state, assessment, decided-by, verdict, proposal
}

func TestADecisionsOwnTriageKeysAreDropped(t *testing.T) {
	proposed := assessment(a1, "Judged", "ProposedFail")
	proposed.Proposal = &Decision{Outcome: outcomeFail, Message: "m",
		Properties: map[string]string{keyVerdict: "x", keyProposal: outcomePass, "exploit": "public"}}
	decided := assessment(a1, "Judged", "Verdict")
	decided.Verdict = &Verdict{Name: "v", Outcome: outcomePass, Message: "m",
		Properties: map[string]string{keyReason: "x", "author": "SOC team"}}
	cased := assessment(a1, "Judged", "Verdict")
	cased.Verdict = &Verdict{Name: "v", Outcome: outcomePass, Message: "m",
		Properties: map[string]string{"Triage.verdict": "x", "TRIAGE.reason": "x", "ticket": "T-1"}}
	for name, tc := range map[string]struct {
		a    Assessment
		want map[string]string
	}{
		"a proposed fail's": {proposed, map[string]string{
			keyState: StateDecided, keyAssessment: a1, keyDecidedBy: byAgent, "exploit": "public",
		}},
		"a Verdict's": {decided, map[string]string{
			keyState: StateDecided, keyAssessment: a1, keyDecidedBy: byVerdict, keyVerdict: "v", "author": "SOC team",
		}},
		"a Verdict's, in another case": {cased, map[string]string{
			keyState: StateDecided, keyAssessment: a1, keyDecidedBy: byVerdict, keyVerdict: "v", "ticket": "T-1",
		}},
	} {
		require.Equal(t, tc.want, only(t, tc.a).Properties, name)
	}
}

func TestAJudgedInForceCountsOnlyWhileJudged(t *testing.T) {
	a := assessment(a1, "Queued", "ProposedFail")
	a.Proposal = &Decision{Outcome: outcomeFail, Message: "m"}
	require.Equal(t, "Investigating", only(t, a).State)

	b := assessment("a-2", "Judged", "ProposedFail")
	b.Proposal = &Decision{Outcome: outcomeFail, Message: "m"}
	b.Deleting = true
	require.Empty(t, Of([]Assessment{b}, image).Cases)
}

func TestASubjectWithoutCasesGetsAnEmptyList(t *testing.T) {
	raw, err := json.Marshal(Of(nil, image))
	require.NoError(t, err)
	require.JSONEq(t, `{"cases":[]}`, string(raw))
}

func TestOnlyTheSubjectsAssessmentsCount(t *testing.T) {
	role := collector.Ref{
		Group: "rbac.authorization.k8s.io", Kind: "Role", Cluster: "cluster-a", Namespace: "team-a", Name: "sha256:aa11",
	}
	mine := assessment("mine", "Queued", "")
	mine.Subject = role
	for name, mod := range map[string]func(*collector.Ref){
		"cluster":   func(r *collector.Ref) { r.Cluster = "cluster-b" },
		"group":     func(r *collector.Ref) { r.Group = "x" },
		"kind":      func(r *collector.Ref) { r.Kind = "ClusterRole" },
		"namespace": func(r *collector.Ref) { r.Namespace = "team-b" },
		"name":      func(r *collector.Ref) { r.Name = "other" },
	} {
		other := assessment(name, "Queued", "")
		other.Subject = role
		mod(&other.Subject)
		d := Of([]Assessment{other, mine, assessment("image", "Queued", "")}, role)
		require.Len(t, d.Cases, 1, name)
		require.Equal(t, "mine", d.Cases[0].Properties[keyAssessment])
	}
}

func TestCasesAreSortedByPlaybookThenKey(t *testing.T) {
	mk := func(name, playbook, id string) Assessment {
		a := assessment(name, "Queued", "")
		a.Playbook, a.FindingKey = playbook, map[string]string{"id": id}
		return a
	}
	d := Of([]Assessment{mk("3", "b", "1"), mk("2", "a", "2"), mk("1", "a", "1")}, image)
	got := make([]string, 0, len(d.Cases))
	for _, c := range d.Cases {
		got = append(got, c.Properties[keyAssessment])
	}
	require.Equal(t, []string{"1", "2", "3"}, got)
}

func TestDecodeReadsAnAssessmentsJSON(t *testing.T) {
	a, err := Decode([]byte(`{"metadata":{"name":"a-1","deletionTimestamp":"2026-12-13T10:00:00Z"},
	"spec":{"playbookRef":{"name":"container-cves"},"subject":{"group":"g","kind":"Role","cluster":"cluster-a",
	"namespace":"team-a","name":"n"},"findingKey":{"k":"v"}},
	"status":{"conditions":[{"type":"Ready","status":"True","reason":"Judged","message":"Attempt 1 proposed Fail."},
	{"type":"InForce","status":"True","reason":"Verdict"}],
	"proposal":{"outcome":"Fail","message":"p"},"noVerdict":{"reason":"MaxSteps","message":"n"},
	"verdict":{"name":"v","outcome":"Pass","message":"m","properties":{"a":"b"}}}}`))
	require.NoError(t, err)
	require.Equal(t, Assessment{
		Name: "a-1", Deleting: true, Playbook: "container-cves",
		Subject:    collector.Ref{Group: "g", Kind: "Role", Cluster: "cluster-a", Namespace: "team-a", Name: "n"},
		FindingKey: map[string]string{"k": "v"}, Ready: "Judged", ReadyMessage: "Attempt 1 proposed Fail.",
		InForce:   Condition{"True", "Verdict"},
		Proposal:  &Decision{Outcome: outcomeFail, Message: "p"},
		NoVerdict: &NoVerdict{Reason: "MaxSteps", Message: "n"},
		Verdict:   &Verdict{Name: "v", Outcome: outcomePass, Message: "m", Properties: map[string]string{"a": "b"}},
	}, a)
}

func TestAnAssessmentWithoutWhatItsReasonNeedsIsLeftOut(t *testing.T) {
	// A Verdict's case, the only one that can pass, needs InForce True: the collector is an image of its own, whose
	// version can differ from the operator's, so it doesn't take the reason alone for what counts.
	verdictWith := func(status string) Assessment {
		a := assessment("a", "Judged", "Verdict")
		a.InForce.Status = status
		a.Verdict = &Verdict{Name: "v", Outcome: outcomePass, Message: "m"}
		return a
	}
	for name, a := range map[string]Assessment{
		"judged, no InForce reason":    assessment("a", "Judged", ""),
		"judged, unknown reason":       assessment("a", "Judged", "Other"),
		"ProposedFail, no proposal":    assessment("a", "Judged", "ProposedFail"),
		"AwaitingVerdict, no proposal": assessment("a", "Judged", "AwaitingVerdict"),
		"NoProposal, no noVerdict":     assessment("a", "Judged", "NoProposal"),
		"Verdict, no verdict":          assessment("a", "Judged", "Verdict"),
		"Verdict, InForce False":       verdictWith("False"),
		"Verdict, InForce no status":   verdictWith(""),
	} {
		require.Empty(t, Of([]Assessment{a}, image).Cases, name)
	}
}

func TestAProposedFailCountsAsAFailWhateverTheProposalSays(t *testing.T) {
	a := assessment("a", "Judged", "ProposedFail")
	a.Proposal = &Decision{Outcome: outcomePass, Message: "m"}
	c := only(t, a)
	require.Equal(t, "Decided", c.State)
	require.Equal(t, outcomeFail, c.Outcome)
}
