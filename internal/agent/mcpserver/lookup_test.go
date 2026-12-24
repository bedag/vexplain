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
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

const (
	argValue = "value"
	// referencesField is where the presence type of these tests keeps an image's references.
	referencesField = "references"
	// lookupNote is what every answer of find_cases says of the value.
	lookupNote = "Whole values only, upper and lower case as given. Another ID, or a package's name, finds nothing " +
		"here. A workload can stand in two groups, as when its image has the value in two packages, one settled and one " +
		"open. No answer names who owns a workload: the fleet view does."
	// fixAvailable is a rule that settles a finding.
	fixAvailable = "fix-available"
	// lookedUp is the value that most lookups here look up, and defaultCVE the one of the default case.
	lookedUp   = "CVE-2026-0009"
	defaultCVE = "CVE-2026-0001"
	// quotedKey is the key of a quoted text.
	quotedKey = "quoted"
	// The keys of a group of what needs action, and the urgencies that it lists.
	keyUrgency, keyRules, keyCases, keyResources, keyByState = "urgency", "rules", "cases", "resources", "resultsByState"
	immediate, outOfCycle                                    = "Immediate", "OutOfCycle"
	// Two of the counts of keyByState.
	countSettled, countOpen = "settled", "open"
	kindConfigMap           = "ConfigMap"
)

// lookupRights are what find_cases needs of its caller.
var lookupRights = []right{{verbList, fleetGroup, resResults}, {verbList, triageGroup, resAssessments}}

// keyOf returns the key of a finding of one field.
func keyOf(id string) map[string]string { return map[string]string{vulnerabilityID: id} }

// found returns a Result of the playbook about the image, for the finding, on the Deployment of cluster-a/shop, with
// the outcome, and with the properties when there are any.
func found(playbook, imageName string, key map[string]string, outcome fleetv1alpha1.Outcome, deployment string,
	properties map[string]string) *fleetv1alpha1.Result {
	r := &fleetv1alpha1.Result{
		Playbook: playbook, Subject: cases.Ref(imageSubject(imageName)), Finding: key, Outcome: outcome,
		Time: metav1.NewTime(mcpservertest.Start), Properties: properties,
		Resource: fleetv1alpha1.ObjectRef{Cluster: ptr.To("cluster-a"), Group: ptr.To("apps"), Kind: "Deployment",
			Namespace: ptr.To("shop"), Name: deployment},
	}
	r.Name = fleetv1alpha1.ResultName(r.Playbook, r.Subject, key, r.Resource)
	r.Labels = r.DerivedLabels()
	return r
}

// ruled returns r, judged by the rule.
func ruled(r *fleetv1alpha1.Result, rule string) *fleetv1alpha1.Result {
	r.Rule = ptr.To(rule)
	return r
}

// warns returns a warn Result of the default playbook about the image, for the vulnerability, on each Deployment.
func warns(imageName, id string, deployments ...string) []client.Object {
	out := make([]client.Object, 0, len(deployments))
	for _, d := range deployments {
		out = append(out, found(mcpservertest.Playbook, imageName, keyOf(id), fleetv1alpha1.OutcomeWarn, d, nil))
	}
	return out
}

// imageSubject returns an image as an Assessment names it.
func imageSubject(name string) triagev1alpha1.Subject {
	return triagev1alpha1.Subject{Group: imageGroup, Kind: imageKind, Name: name}
}

// assessed returns the Assessment of the default playbook's case on the image for lookedUp, labelled as the triage
// controller labels it, with the condition and the status that set changes.
func assessed(imageName string, condition metav1.Condition, set func(*triagev1alpha1.AssessmentStatus)) client.Object {
	subject, key := imageSubject(imageName), keyOf(lookedUp)
	condition.LastTransitionTime = metav1.NewTime(mcpservertest.Start)
	a := &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: triagev1alpha1.CaseName(mcpservertest.Playbook, subject, key),
			Labels: map[string]string{
				triagev1alpha1.LabelCase: triagev1alpha1.CaseDigest(mcpservertest.Playbook, subject, key)}},
		Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: mcpservertest.Playbook},
			Subject: subject, FindingKey: key},
		Status: triagev1alpha1.AssessmentStatus{Conditions: []metav1.Condition{condition}},
	}
	if set != nil {
		set(&a.Status)
	}
	return a
}

// inForce returns InForce with the status and the reason.
func inForce(status metav1.ConditionStatus, reason string) metav1.Condition {
	return metav1.Condition{Type: triagev1alpha1.ConditionInForce, Status: status, Reason: reason}
}

// lookup is find_cases' answer.
type lookup struct {
	Value     string `json:"value"`
	Playbooks []struct {
		Playbook         string           `json:"playbook"`
		Field            string           `json:"field"`
		Evidence         string           `json:"evidence"`
		RuleDescriptions map[string]any   `json:"ruleDescriptions"`
		Groups           []map[string]any `json:"groups"`
		GroupsLeft       int              `json:"groupsLeft"`
		DetailsLeft      int              `json:"detailsLeft"`
		CannotTell       map[string]any   `json:"cannotTell"`
	} `json:"playbooks"`
	Note string `json:"note"`
}

// lookUp calls find_cases as a person who may, with the arguments, and returns its answer and its text.
func lookUp(t *testing.T, s *mcpservertest.Served, args map[string]any) (lookup, string) {
	t.Helper()
	text, isError := call(t, s.Session(t, userOf(t)), findCases, args)
	require.False(t, isError, text)
	require.LessOrEqual(t, len(text), maxAnswer)
	var got lookup
	require.NoError(t, json.Unmarshal([]byte(text), &got))
	require.Equal(t, lookupNote, got.Note)
	return got, text
}

// statesOf returns the state of each group, in order.
func statesOf(groups []map[string]any) []string {
	out := make([]string, len(groups))
	for i, g := range groups {
		out[i] = g["state"].(string)
	}
	return out
}

func TestFindCasesGroupsByState(t *testing.T) {
	needs := func(urgency configv1alpha1.RuleUrgency) map[string]string {
		return map[string]string{fleetv1alpha1.PropertyUrgency: string(urgency)}
	}
	key := keyOf(lookedUp)
	s := persons(t, func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects,
			// Open, with a workload that needs action at once.
			found(mcpservertest.Playbook, "sha256:0001", key, fleetv1alpha1.OutcomeWarn, "web",
				needs(configv1alpha1.RuleUrgencyImmediate)),
			found(mcpservertest.Playbook, "sha256:0001", key, fleetv1alpha1.OutcomeWarn, "api", nil),
			found(mcpservertest.Playbook, "sha256:0001", key, fleetv1alpha1.OutcomeWarn, "jobs", nil),
			// Awaiting a Verdict on a proposed pass, with a workload that needs action out of cycle.
			found(mcpservertest.Playbook, "sha256:0002", key, fleetv1alpha1.OutcomeWarn, "web",
				needs(configv1alpha1.RuleUrgencyOutOfCycle)),
			found(mcpservertest.Playbook, "sha256:0002", key, fleetv1alpha1.OutcomeWarn, "api", nil),
			assessed("sha256:0002", inForce(metav1.ConditionFalse, triagev1alpha1.ReasonAwaitingVerdict),
				func(st *triagev1alpha1.AssessmentStatus) {
					st.Proposal = &triagev1alpha1.Proposal{Outcome: triagev1alpha1.Outcome(pass), Message: "not loaded"}
				}),
			// Settled by a rule's fail, beside two passes of another rule.
			ruled(found(mcpservertest.Playbook, "sha256:0003", key, fleetv1alpha1.OutcomeFail, "web", nil), fixAvailable),
			ruled(found(mcpservertest.Playbook, "sha256:0003", key, fleetv1alpha1.OutcomePass, "api", nil), "base-image"),
			ruled(found(mcpservertest.Playbook, "sha256:0003", key, fleetv1alpha1.OutcomePass, "jobs", nil), "base-image"),
			// Decided by a Verdict.
			found(mcpservertest.Playbook, "sha256:0004", key, fleetv1alpha1.OutcomeWarn, "web", nil),
			found(mcpservertest.Playbook, "sha256:0004", key, fleetv1alpha1.OutcomeWarn, "api", nil),
			assessed("sha256:0004", inForce(metav1.ConditionTrue, triagev1alpha1.ReasonVerdict),
				func(st *triagev1alpha1.AssessmentStatus) {
					st.Verdict = &triagev1alpha1.DecidingVerdict{Name: "cve-2026-0009-x7k2p",
						Outcome: triagev1alpha1.Outcome(pass), Message: "The module is off."}
				}),
			// Decided by a proposed fail, which counts at once.
			found(mcpservertest.Playbook, "sha256:0005", key, fleetv1alpha1.OutcomeWarn, "web", nil),
			assessed("sha256:0005", inForce(metav1.ConditionTrue, triagev1alpha1.ReasonProposedFail), nil),
			found(mcpservertest.Playbook, "sha256:0006", key, fleetv1alpha1.OutcomeWarn, "web", nil),
			assessed("sha256:0006", inForce(metav1.ConditionFalse, triagev1alpha1.ReasonNoProposal), nil),
			found(mcpservertest.Playbook, "sha256:0007", key, fleetv1alpha1.OutcomeWarn, "web", nil),
			assessed("sha256:0007", inForce(metav1.ConditionFalse, triagev1alpha1.ReasonSuperseded), nil),
			found(mcpservertest.Playbook, "sha256:0008", key, fleetv1alpha1.OutcomeWarn, "web", nil),
			assessed("sha256:0008", metav1.Condition{Type: configv1alpha1.ConditionReady,
				Status: metav1.ConditionFalse, Reason: triagev1alpha1.ReasonRunning}, nil),
			found(mcpservertest.Playbook, "sha256:0009", key, fleetv1alpha1.OutcomeWarn, "web",
				map[string]string{fleetv1alpha1.PropertyMissingEvidence: mcpservertest.SBOMType}),
			found(mcpservertest.Playbook, "sha256:0010", key, fleetv1alpha1.OutcomeError, "web", nil),
		)
	})
	grant(t, user(t), lookupRights...)

	got, _ := lookUp(t, s, map[string]any{argValue: lookedUp})
	require.Equal(t, lookedUp, got.Value)
	require.Len(t, got.Playbooks, 1)
	entry := got.Playbooks[0]
	require.Equal(t, mcpservertest.Playbook, entry.Playbook)
	require.Equal(t, vulnerabilityID, entry.Field)
	require.Equal(t, mcpservertest.FindingsType, entry.Evidence)
	// What needs action first, at once before out of cycle, then the most results, then the states in their order.
	require.Equal(t, []string{"Open", "AwaitingVerdict", "Settled", "Decided", "Decided", "NoVerdict", "Superseded",
		"Investigating", "WaitingForEvidence", "NotJudged"}, statesOf(entry.Groups))

	open := entry.Groups[0]
	require.Equal(t, map[string]any{"Immediate": float64(1)}, open["needsAction"])
	require.Equal(t, map[string]any{string(fleetv1alpha1.OutcomeWarn): float64(3)}, open["results"])
	require.Equal(t, []any{float64(1), float64(3), float64(1)}, []any{open["subjects"], open["resources"], open["cases"]})
	examples := open["examples"].([]any)
	require.Len(t, examples, 3)
	require.Equal(t, map[string]any{"resource": "cluster-a/shop/Deployment/api",
		"subject": map[string]any{"group": imageGroup, "kind": imageKind, argName: "sha256:0001"}}, examples[0])

	awaiting := entry.Groups[1]
	require.Equal(t, pass, awaiting["proposal"])
	require.Equal(t, map[string]any{"OutOfCycle": float64(1)}, awaiting["needsAction"])
	require.Equal(t, map[string]any{string(fleetv1alpha1.OutcomeWarn): float64(2)}, awaiting["results"])

	settled := entry.Groups[2]
	require.Equal(t, fixAvailable, settled["rule"])
	require.Equal(t, map[string]any{"fail": float64(1), "pass": float64(2)}, settled["results"])

	verdict := entry.Groups[3]
	require.Equal(t, pass, verdict["outcome"])
	require.Equal(t, "cve-2026-0009-x7k2p", verdict["verdict"])
	require.Equal(t, map[string]any{quotedKey: "The module is off."}, verdict["message"])
	require.NotContains(t, verdict, "author", "a Verdict names its author once it carries one")
	require.Equal(t, "Fail", entry.Groups[4]["proposal"])
	for _, g := range entry.Groups[5:] {
		require.Equal(t, float64(1), g["cases"], g["state"])
		require.NotContains(t, g, "needsAction", g["state"])
	}
}

func TestAVulnerabilityInTwoPackagesOfAnImage(t *testing.T) {
	inPackage := func(purl string) map[string]string {
		return map[string]string{vulnerabilityID: lookedUp, "packageID": purl}
	}
	first, second := inPackage("pkg:deb/debian/libssl3@3.0.11"), inPackage("pkg:deb/debian/openssl@3.0.11")
	both := func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects,
			found(mcpservertest.Playbook, "sha256:bb22", first, fleetv1alpha1.OutcomeWarn, "web", nil),
			found(mcpservertest.Playbook, "sha256:bb22", second, fleetv1alpha1.OutcomeWarn, "web", nil))
	}

	s := persons(t, both)
	grant(t, user(t), lookupRights...)
	got, _ := lookUp(t, s, map[string]any{argValue: lookedUp})
	groups := got.Playbooks[0].Groups
	require.Len(t, groups, 1)
	require.Equal(t, []any{float64(1), float64(1), float64(2)},
		[]any{groups[0]["subjects"], groups[0]["resources"], groups[0]["cases"]}, "one image, one workload, two cases")
	require.Len(t, groups[0]["examples"], 1, "the workload shows once, not once for each case")

	// Once one of them is with the agent, the image stands in two groups.
	subject := imageSubject("sha256:bb22")
	running := &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: triagev1alpha1.CaseName(mcpservertest.Playbook, subject, second),
			Labels: map[string]string{
				triagev1alpha1.LabelCase: triagev1alpha1.CaseDigest(mcpservertest.Playbook, subject, second)}},
		Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: mcpservertest.Playbook},
			Subject: subject, FindingKey: second},
		Status: triagev1alpha1.AssessmentStatus{Conditions: []metav1.Condition{{Type: configv1alpha1.ConditionReady,
			Status: metav1.ConditionFalse, Reason: triagev1alpha1.ReasonQueued,
			LastTransitionTime: metav1.NewTime(mcpservertest.Start)}}},
	}
	require.NoError(t, s.Client.Create(t.Context(), running))
	got, _ = lookUp(t, s, map[string]any{argValue: lookedUp})
	groups = got.Playbooks[0].Groups
	require.Equal(t, []string{"Investigating", "Open"}, statesOf(groups))
	for _, g := range groups {
		require.Equal(t, float64(1), g["subjects"])
		require.Equal(t, float64(1), g["cases"])
	}
}

func TestAValueInTwoPlaybooks(t *testing.T) {
	const imageCVEs = "image-cves"
	s := persons(t, func(c *mcpservertest.Setup) {
		other := c.Playbook.DeepCopy()
		other.Name = imageCVEs
		other.Spec.Findings.Key = []string{vulnerabilityID}
		other.Spec.Triage = nil
		without := c.Playbook.DeepCopy()
		without.Name = "no-findings"
		without.Spec.Findings = nil
		c.Objects = append(c.Objects, other, without,
			found(imageCVEs, "sha256:aa11", keyOf(defaultCVE), fleetv1alpha1.OutcomeWarn, "web", nil))
	})
	grant(t, user(t), lookupRights...)

	got, _ := lookUp(t, s, map[string]any{argValue: defaultCVE})
	require.Len(t, got.Playbooks, 2, "a playbook without a findings line has nothing to look in")
	require.Equal(t, []string{mcpservertest.Playbook, imageCVEs},
		[]string{got.Playbooks[0].Playbook, got.Playbooks[1].Playbook})
	for _, p := range got.Playbooks {
		require.Len(t, p.Groups, 1, p.Playbook)
		require.NotNil(t, p.CannotTell, p.Playbook)
	}

	got, _ = lookUp(t, s, map[string]any{argValue: defaultCVE, argPlaybook: imageCVEs})
	require.Len(t, got.Playbooks, 1)
	require.Equal(t, imageCVEs, got.Playbooks[0].Playbook)
	require.Contains(t, refused(t, s.Session(t, userOf(t)), findCases,
		map[string]any{argValue: defaultCVE, argPlaybook: "no-findings"}), "no-findings")
}

func TestAValueAsPeopleTypeIt(t *testing.T) {
	s := persons(t)
	grant(t, user(t), lookupRights...)

	got, _ := lookUp(t, s, map[string]any{argValue: " CVE-2026-0001 "})
	require.Equal(t, defaultCVE, got.Value)
	require.Equal(t, vulnerabilityID, got.Playbooks[0].Field)
	require.Len(t, got.Playbooks[0].Groups, 1)
	require.Equal(t, float64(2), got.Playbooks[0].Groups[0]["resources"])

	got, _ = lookUp(t, s, map[string]any{argValue: "cve-2026-0001"})
	require.Len(t, got.Playbooks, 1, "a playbook that finds nothing still answers")
	require.Empty(t, got.Playbooks[0].Groups)
	require.Equal(t, vulnerabilityID, got.Playbooks[0].Field, "the key's first field, when the value is found nowhere")

	// A purl is no label value: its results are found by the digest that their label holds.
	got, _ = lookUp(t, s, map[string]any{argValue: mcpservertest.FindingKey()["packageID"]})
	require.Equal(t, "packageID", got.Playbooks[0].Field)
	require.Len(t, got.Playbooks[0].Groups, 1)

	person := s.Session(t, userOf(t))
	require.Contains(t, refused(t, person, findCases, map[string]any{argValue: "   "}), "value")
	require.NotContains(t, answer(t, person, findCases, map[string]any{}), "value", "no value lists what needs action")
	require.Contains(t, refused(t, person, findCases, map[string]any{argValue: strings.Repeat("x", 1025)}), "schema")
}

// No answer names who owns a workload. A value's says where a person finds it, with a link when one is set up, in which
// the value is escaped for a path and a query alike. A value that a path reads as a step gets none.
func TestAValueLinksToItsOwners(t *testing.T) {
	linked := func(link string) *mcp.ClientSession {
		s := persons(t, func(c *mcpservertest.Setup) {
			previous := c.Options
			c.Options = func(o *mcpserver.Options) { previous(o); o.OwnerLink = link }
		})
		return s.Session(t, userOf(t))
	}
	grant(t, user(t), lookupRights...)
	session := linked("https://grafana.example/d/a/{value}?var-vulnerability={value}")
	for value, escaped := range map[string]string{defaultCVE: defaultCVE, "a b&c=d/e+f": "a%20b%26c%3Dd%2Fe%2Bf"} {
		got := answer(t, session, findCases, map[string]any{argValue: value})
		require.Equal(t, "https://grafana.example/d/a/"+escaped+"?var-vulnerability="+escaped, got["ownerLink"])
		require.Contains(t, got["note"], "ownerLink opens this installation's table of owners, for a person.")
		require.Contains(t, got["note"], "An empty table there doesn't mean that no workload is affected")
	}
	require.NotContains(t, answer(t, session, findCases, map[string]any{}), "ownerLink", "a list without a value")
	// No escape keeps a browser from resolving these in a path.
	for _, step := range []string{".", ".."} {
		require.NotContains(t, answer(t, session, findCases, map[string]any{argValue: step}), "ownerLink", step)
	}

	got := answer(t, linked(""), findCases, map[string]any{argValue: defaultCVE})
	require.NotContains(t, got, "ownerLink")
	require.Contains(t, got["note"], "the fleet view does.")
}

func TestAResultOfARulesFailNeverHides(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects, warns("sha256:cc33", "CVE-2026-0003", "web", "api", "jobs", "cron")...)
		c.Objects = append(c.Objects, ruled(found(mcpservertest.Playbook, "sha256:cc33", keyOf("CVE-2026-0003"),
			fleetv1alpha1.OutcomeFail, "worker", nil), fixAvailable))
	})
	grant(t, user(t), lookupRights...)

	got, _ := lookUp(t, s, map[string]any{argValue: "CVE-2026-0003"})
	groups := got.Playbooks[0].Groups
	require.Len(t, groups, 1)
	require.Equal(t, map[string]any{string(fleetv1alpha1.OutcomeWarn): float64(4), "fail": float64(1)}, groups[0]["results"])
}

func TestFindCasesNeedsTheRightToListResults(t *testing.T) {
	s := persons(t)
	args := map[string]any{argValue: defaultCVE}

	text := refused(t, s.Session(t, userOf(t)), findCases, args)
	require.Contains(t, text, "list results")
	require.Contains(t, text, "list assessments", "every missing right is named")

	grant(t, user(t), right{verbList, triageGroup, resAssessments})
	text = refused(t, s.Session(t, userOf(t)), findCases, args)
	require.Contains(t, text, "list results")
	require.NotContains(t, text, "list assessments")
	require.NotContains(t, text, mcpservertest.Playbook, "and no playbook's answer")

	// A refusal names no image either, though every image has a name to give.
	named := persons(t, namingImages(map[string]string{"sha256:ff66": "artifacts.example/other:2.0"}))
	text = refused(t, named.Session(t, userOf(t)), findCases, args)
	for _, leaked := range []string{"artifacts.example", "sha256:"} {
		require.NotContains(t, text, leaked)
	}
}

// An image is named by what its presence record calls it, quoted, beside its digest, which get_evidence takes.
func TestAnImageIsNamedByItsReference(t *testing.T) {
	const reference = "artifacts.example/shop:1.0"
	s := persons(t, func(c *mcpservertest.Setup) {
		presence := c.Types[mcpservertest.PresenceType]
		presence.SubjectName = []string{referencesField}
		c.Types[mcpservertest.PresenceType] = presence
		withData(mcpservertest.PresenceType, json.RawMessage(
			`{"references":["`+reference+`"],"workloads":[{"namespace":"shop","name":"web"}]}`))(c)
	})
	grant(t, user(t), lookupRights...)

	got, _ := lookUp(t, s, map[string]any{argValue: defaultCVE})
	example := got.Playbooks[0].Groups[0]["examples"].([]any)[0].(map[string]any)
	require.Equal(t, map[string]any{quotedKey: reference}, example[argName])
	require.Equal(t, "sha256:aa11", example[argSubject].(map[string]any)[argName])
}

// namingImages makes the presence type name images by their references, and adds a presence record for each image, so
// that every one of them has a name to give.
func namingImages(references map[string]string) func(*mcpservertest.Setup) {
	return func(c *mcpservertest.Setup) {
		presence := c.Types[mcpservertest.PresenceType]
		presence.SubjectName = []string{referencesField}
		c.Types[mcpservertest.PresenceType] = presence
		withData(mcpservertest.PresenceType, json.RawMessage(`{"references":["artifacts.example/shop:1.0"]}`))(c)
		for digest, reference := range references {
			c.Records = append(c.Records, evidence.Record{Name: "presence", Type: mcpservertest.PresenceType,
				Source: "workloads", Cluster: ptr.To("cluster-a"), Subject: cases.Ref(imageSubject(digest)),
				Time: mcpservertest.Start, Data: json.RawMessage(`{"references":["` + reference + `"]}`)})
		}
	}
}

// An example names only the image of a result the lookup found, however many other images have a name.
func TestFindCasesNamesOnlyTheImagesOfWhatItFound(t *testing.T) {
	const (
		imageCVEs = "image-cves"
		shown     = "artifacts.example/shop:1.0"
		otherCVE  = "artifacts.example/other-value:2.0"
		otherBook = "artifacts.example/other-playbook:3.0"
		// wrongValue has results, but for another value; wrongBook has the value, but in a playbook that isn't looked in.
		wrongValue, wrongBook = "sha256:ee55", "sha256:cc33"
	)
	s := persons(t, namingImages(map[string]string{wrongValue: otherCVE, wrongBook: otherBook}),
		func(c *mcpservertest.Setup) {
			other := c.Playbook.DeepCopy()
			other.Name = imageCVEs
			other.Spec.Findings.Key = []string{vulnerabilityID}
			other.Spec.Triage = nil
			c.Objects = append(c.Objects, other,
				found(mcpservertest.Playbook, wrongValue, keyOf("CVE-2026-0002"), fleetv1alpha1.OutcomeWarn, "web", nil),
				found(imageCVEs, wrongBook, keyOf(defaultCVE), fleetv1alpha1.OutcomeWarn, "web", nil))
		})
	grant(t, user(t), lookupRights...)

	got, text := lookUp(t, s, map[string]any{argValue: defaultCVE, argPlaybook: mcpservertest.Playbook})
	require.Len(t, got.Playbooks, 1)
	example := got.Playbooks[0].Groups[0]["examples"].([]any)[0].(map[string]any)
	require.Equal(t, map[string]any{quotedKey: shown}, example[argName], "the image of a found result is named")
	require.Contains(t, text, shown)
	require.NotContains(t, text, otherCVE)
	require.NotContains(t, text, otherBook)
	require.NotContains(t, text, wrongValue)
	require.NotContains(t, text, wrongBook)
}

// The examples name as many images as they can before a second workload of one, and say what they leave out.
func TestExamplesSpreadOverTheImages(t *testing.T) {
	for name, tc := range map[string]struct {
		on                          [][]string // the workloads of each image
		examples                    []int      // how many each image has, those that have some
		subjectsLeft, resourcesLeft any
	}{
		"one of each image, then a second": {[][]string{{"a1", "a2", "a3", "a4"}, {"b1"}, {"c1", "c2"}},
			[]int{1, 2, 2}, nil, float64(2)},
		"more images than examples": {[][]string{{"a"}, {"b"}, {"c"}, {"d"}, {"e"}, {"f"}, {"g"}},
			[]int{1, 1, 1, 1, 1}, float64(2), float64(2)},
		"a workload that runs two images": {[][]string{{"a"}, {"a"}, {"a", "b"}},
			[]int{1, 1, 2}, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			s := persons(t, func(c *mcpservertest.Setup) {
				for i, deployments := range tc.on {
					imageName := fmt.Sprintf("sha256:%d", i)
					c.Objects = append(c.Objects, warns(imageName, lookedUp, deployments...)...)
					// A second case of the image names the same workloads.
					for _, d := range deployments {
						c.Objects = append(c.Objects, found(mcpservertest.Playbook, imageName,
							map[string]string{vulnerabilityID: lookedUp, packageID: "another"}, fleetv1alpha1.OutcomeWarn, d, nil))
					}
				}
			})
			grant(t, user(t), lookupRights...)

			got, _ := lookUp(t, s, map[string]any{argValue: lookedUp})
			require.Len(t, got.Playbooks[0].Groups, 1)
			group := got.Playbooks[0].Groups[0]
			of, seen := map[any]int{}, map[string]bool{}
			for _, e := range group["examples"].([]any) {
				shown := fmt.Sprint(e)
				require.False(t, seen[shown], "an example stands twice: %s", shown)
				seen[shown] = true
				of[e.(map[string]any)["subject"].(map[string]any)[argName]]++
			}
			require.Equal(t, tc.examples, slices.Sorted(maps.Values(of)))
			require.Equal(t, tc.subjectsLeft, group["subjectsLeft"])
			require.Equal(t, tc.resourcesLeft, group["resourcesLeft"])
		})
	}
}

// Groups fit an answer whole, and the answer counts those it leaves out.
func TestFindCasesFitsItsGroups(t *testing.T) {
	const n = 60
	s := persons(t, func(c *mcpservertest.Setup) {
		for i := range n {
			imageName := fmt.Sprintf("sha256:%04d", i)
			c.Objects = append(c.Objects, warns(imageName, lookedUp, "web")...)
			c.Objects = append(c.Objects, assessed(imageName,
				inForce(metav1.ConditionTrue, triagev1alpha1.ReasonVerdict), func(st *triagev1alpha1.AssessmentStatus) {
					st.Verdict = &triagev1alpha1.DecidingVerdict{Name: fmt.Sprintf("accepted-%d", i),
						Outcome: triagev1alpha1.Outcome(pass), Message: strings.Repeat("m", 1000)}
				}))
		}
	})
	grant(t, user(t), lookupRights...)

	got, _ := lookUp(t, s, map[string]any{argValue: lookedUp})
	entry := got.Playbooks[0]
	require.Positive(t, entry.GroupsLeft)
	require.NotEmpty(t, entry.Groups)
	require.Equal(t, n, len(entry.Groups)+entry.GroupsLeft)
}

// needsAction is find_cases' answer without a value.
type needsAction struct {
	Value     *string `json:"value"`
	Playbooks []struct {
		Playbook         string           `json:"playbook"`
		Field            string           `json:"field"`
		EvidenceTypes    []string         `json:"evidenceTypes"`
		RuleDescriptions map[string]any   `json:"ruleDescriptions"`
		Groups           []map[string]any `json:"groups"`
		GroupsLeft       int              `json:"groupsLeft"`
		DetailsLeft      int              `json:"detailsLeft"`
		Cut              bool             `json:"cut"`
		CannotTell       map[string]any   `json:"cannotTell"`
	} `json:"playbooks"`
	WaitingForPeople *int   `json:"waitingForPeople"`
	Note             string `json:"note"`
}

// listNeedsAction calls find_cases without a value as a person who may, and returns its answer and its text.
func listNeedsAction(t *testing.T, s *mcpservertest.Served) (needsAction, string) {
	t.Helper()
	text, isError := call(t, s.Session(t, userOf(t)), findCases, map[string]any{})
	require.False(t, isError, text)
	require.LessOrEqual(t, len(text), maxAnswer)
	var got needsAction
	require.NoError(t, json.Unmarshal([]byte(text), &got))
	return got, text
}

// urgent returns the properties of a result that needs action, rated by the rule.
func urgent(urgency configv1alpha1.RuleUrgency, rule string, more map[string]string) map[string]string {
	p := map[string]string{fleetv1alpha1.PropertyUrgency: string(urgency), fleetv1alpha1.PropertyUrgencyRule: rule}
	maps.Copy(p, more)
	return p
}

func TestWithoutAValueComesWhatNeedsAction(t *testing.T) {
	const rated = "exposed-and-fixable"
	s := persons(t, func(c *mcpservertest.Setup) {
		out, now := configv1alpha1.RuleUrgencyOutOfCycle, configv1alpha1.RuleUrgencyImmediate
		c.Objects = append(c.Objects,
			// 0002 is out of cycle on one image and at once on another, which are two groups.
			found(mcpservertest.Playbook, "sha256:0001", keyOf("CVE-2026-0002"), fleetv1alpha1.OutcomeWarn, "web",
				urgent(out, "base-image", nil)),
			found(mcpservertest.Playbook, "sha256:0002", keyOf("CVE-2026-0002"), fleetv1alpha1.OutcomeFail, "web",
				urgent(now, rated, nil)),
			found(mcpservertest.Playbook, "sha256:0002", keyOf("CVE-2026-0002"), fleetv1alpha1.OutcomeFail, "api",
				urgent(now, "reachable", nil)),
			// 0003's urgency is assumed, since evidence that an earlier rule wanted was missing.
			found(mcpservertest.Playbook, "sha256:0003", keyOf("CVE-2026-0003"), fleetv1alpha1.OutcomeWarn, "web",
				urgent(out, "base-image", map[string]string{fleetv1alpha1.PropertyUrgencyMissingEvidence: "x.v1"})),
			// Scheduled needs no action, and 0001 of the default case has no urgency at all.
			found(mcpservertest.Playbook, "sha256:0004", keyOf("CVE-2026-0005"), fleetv1alpha1.OutcomeWarn, "web",
				urgent(configv1alpha1.RuleUrgencyScheduled, "base-image", nil)))
	})
	grant(t, user(t), lookupRights...)

	got, text := listNeedsAction(t, s)
	require.Nil(t, got.Value)
	require.Len(t, got.Playbooks, 1)
	entry := got.Playbooks[0]
	require.Equal(t, mcpservertest.Playbook, entry.Playbook)
	require.Equal(t, vulnerabilityID, entry.Field)
	for _, g := range entry.Groups {
		require.Contains(t, g, "properties")
		delete(g, "properties") // which the tests of the texts look at
	}
	require.Equal(t, []map[string]any{
		{argValue: map[string]any{quotedKey: "CVE-2026-0002"}, keyUrgency: immediate, keyRules: []any{rated, "reachable"},
			keyResources: float64(2), keyCases: float64(1), keyByState: map[string]any{countSettled: float64(2)}},
		{argValue: map[string]any{quotedKey: "CVE-2026-0002"}, keyUrgency: outOfCycle, keyRules: []any{"base-image"},
			keyResources: float64(1), keyCases: float64(1), keyByState: map[string]any{countOpen: float64(1)}},
		{argValue: map[string]any{quotedKey: "CVE-2026-0003"}, keyUrgency: outOfCycle, keyRules: []any{"base-image"},
			"assumed": true, keyResources: float64(1), keyCases: float64(1), keyByState: map[string]any{countOpen: float64(1)}},
	}, entry.Groups, "Immediate first, and each group says its rules and whether the urgency is assumed")
	require.False(t, entry.Cut)
	require.Contains(t, entry.CannotTell, "notReady", "cannotTell stands beside the playbook")
	require.NotContains(t, text, "CVE-2026-0005")
}

// Each result of a group counts once, by where it stands, so that nobody has to look every value up to tell what a rule
// settled from what is open and from what waits for a person.
func TestTheListCountsWhereResultsStand(t *testing.T) {
	awaiting, decided := string(cases.AwaitingVerdict), string(cases.Decided)
	state := func(s string) map[string]string { return map[string]string{"triage.state": s} }
	waits := map[string]string{fleetv1alpha1.PropertyMissingEvidence: mcpservertest.SBOMType}
	s := persons(t, withRules, func(c *mcpservertest.Setup) {
		for i, tc := range []struct {
			outcome fleetv1alpha1.Outcome
			rule    string
			more    map[string]string
		}{
			{fleetv1alpha1.OutcomeWarn, "", waits},                              // waitingForEvidence
			{fleetv1alpha1.OutcomeFail, triageRule, state(decided)},             // decided: an agent's fail
			{fleetv1alpha1.OutcomeWarn, triageRule, state(decided)},             // decided: a Verdict's warn
			{fleetv1alpha1.OutcomeFail, fixAvailable, state(awaiting)},          // settled, though a proposal waits
			{fleetv1alpha1.OutcomeFail, fixAvailable, nil},                      // settled
			{fleetv1alpha1.OutcomeFail, fixAvailable, waits},                    // settled: only a warn is held open
			{fleetv1alpha1.OutcomeWarn, "", state(awaiting)},                    // awaitingVerdict
			{fleetv1alpha1.OutcomeWarn, exploited, state(awaiting)},             // awaitingVerdict
			{fleetv1alpha1.OutcomeWarn, exploited, nil},                         // open
			{fleetv1alpha1.OutcomeError, triageRule, nil},                       // notJudged: a rule that failed decided nothing
			{fleetv1alpha1.OutcomeError, exploited, state(decided)},             // notJudged
			{fleetv1alpha1.Outcome("unheard-of"), fixAvailable, state(decided)}, // notJudged
		} {
			c.Objects = append(c.Objects, ruled(found(mcpservertest.Playbook, "sha256:0001", keyOf(lookedUp), tc.outcome,
				fmt.Sprintf("web-%d", i), urgent(configv1alpha1.RuleUrgencyImmediate, "reachable", tc.more)), tc.rule))
		}
	})
	grant(t, user(t), lookupRights...)

	got, _ := listNeedsAction(t, s)
	require.Len(t, got.Playbooks[0].Groups, 1)
	require.Equal(t, map[string]any{"waitingForEvidence": float64(1), "decided": float64(2), countSettled: float64(3),
		"awaitingVerdict": float64(2), countOpen: float64(1), "notJudged": float64(3)}, got.Playbooks[0].Groups[0][keyByState])
	require.Equal(t, []string{mcpservertest.PresenceType, triagev1alpha1.TriageType}, got.Playbooks[0].EvidenceTypes,
		"the types that its rules read, besides its findings")
}

// secrets is a playbook without a findings line, on ConfigMaps.
const secrets = "config-secrets"

// withSecrets adds that playbook, without a triage section, with a result that needs action on two workloads that read
// one ConfigMap, one on a workload that reads another, and a pass.
func withSecrets(c *mcpservertest.Setup) {
	const knownFormat = "config-secret-known-format"
	pb := c.Playbook.DeepCopy()
	pb.Name, pb.Spec.Findings, pb.Spec.Triage = secrets, nil, nil
	pb.Spec.Subject = configv1alpha1.GroupKind{Kind: kindConfigMap}
	pb.Spec.Rules = []configv1alpha1.PlaybookRule{{Rule: knownFormat}}
	rule := describedRule(knownFormat, "A value of the ConfigMap matches a known credential format.")
	rule.Spec.Inputs = []configv1alpha1.RuleInput{{Name: "found", Type: "example.config-secrets.v1alpha1"}}
	c.Objects = append(c.Objects, pb, rule)
	for _, tc := range []struct {
		configMap, deployment string
		outcome               fleetv1alpha1.Outcome
	}{{"web-config", "api", fleetv1alpha1.OutcomeFail}, {"web-config", "cron", fleetv1alpha1.OutcomeFail},
		{"jobs-config", "jobs", fleetv1alpha1.OutcomeError}, {"plain", "api", fleetv1alpha1.OutcomePass}} {
		r := ruled(said(found(secrets, "", nil, tc.outcome, tc.deployment,
			urgent(configv1alpha1.RuleUrgencyImmediate, knownFormat, nil)), "a value matches: API_TOKEN"), knownFormat)
		r.Subject = fleetv1alpha1.ObjectRef{Cluster: ptr.To("cluster-a"), Kind: kindConfigMap, Namespace: ptr.To("shop"),
			Name: tc.configMap}
		r.Name = fleetv1alpha1.ResultName(r.Playbook, r.Subject, nil, r.Resource)
		r.Labels = r.DerivedLabels()
		c.Objects = append(c.Objects, r)
	}
}

// A playbook without a findings line is on the list, a group for each subject: what the hub rates Immediate is never
// left out without a word.
func TestAPlaybookWithoutAFindingsLineIsOnTheList(t *testing.T) {
	s := persons(t, withSecrets)
	grant(t, user(t), lookupRights...)

	got, text := listNeedsAction(t, s)
	require.Len(t, got.Playbooks, 2)
	entry := got.Playbooks[0]
	require.Equal(t, secrets, entry.Playbook)
	require.Empty(t, entry.Field)
	require.NotContains(t, text, `"field":""`)
	require.NotContains(t, text, `"evidence":""`)
	require.Equal(t, []string{"example.config-secrets.v1alpha1"}, entry.EvidenceTypes)
	require.Len(t, entry.Groups, 2)
	first := entry.Groups[0]
	require.NotContains(t, first, argValue)
	require.Equal(t, "map[cluster:cluster-a kind:ConfigMap name:web-config namespace:shop]", fmt.Sprint(first["subject"]))
	require.Equal(t, []any{float64(2), float64(1), map[string]any{countSettled: float64(2)}},
		[]any{first[keyResources], first[keyCases], first[keyByState]})
	require.Equal(t, map[string]any{"notJudged": float64(1)}, entry.Groups[1][keyByState])
	require.Contains(t, entry.RuleDescriptions[quotedKey], "config-secret-known-format")
	require.NotContains(t, entry.CannotTell, "subjects", "its results are its verdicts, an error too")

	require.Contains(t, answer(t, s.Session(t, userOf(t)), findCases, map[string]any{argPlaybook: secrets}), "playbooks")
	looked, _ := lookUp(t, s, map[string]any{argValue: defaultCVE})
	require.Len(t, looked.Playbooks, 1, "it has no value to look up")
	require.Contains(t, refused(t, s.Session(t, userOf(t)), findCases, map[string]any{argPlaybook: secrets,
		argValue: defaultCVE}), `no Playbook "config-secrets" with a findings line`)
	require.Contains(t, refused(t, s.Session(t, userOf(t)), findCases, map[string]any{argPlaybook: "nope"}),
		`there is no Playbook "nope"`)
}

// Nobody waiting is a count too, and a lookup of a value counts nothing of it.
func TestTheListSaysThatNoCaseWaits(t *testing.T) {
	s := persons(t)
	grant(t, user(t), lookupRights...)
	got, _ := listNeedsAction(t, s)
	require.Equal(t, ptr.To(0), got.WaitingForPeople)
	_, text := lookUp(t, s, map[string]any{argValue: defaultCVE})
	require.NotContains(t, text, "waitingForPeople")
}

func TestAnEmptyListBesideAPlaybookThatIsntReady(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		c.Playbook.Status.Conditions = []metav1.Condition{{Type: configv1alpha1.ConditionReady,
			Status: metav1.ConditionFalse, Reason: configv1alpha1.ReasonRuleNotFound, Message: "the Rule base-image doesn't exist"}}
	})
	grant(t, user(t), lookupRights...)

	got, text := listNeedsAction(t, s)
	require.Len(t, got.Playbooks, 1)
	require.Empty(t, got.Playbooks[0].Groups)
	require.Contains(t, text, `"groups":[]`)
	require.Equal(t, "the Rule base-image doesn't exist", got.Playbooks[0].CannotTell["notReady"])
}

// Only results with an urgency are listed, so an empty list beside a Ready playbook says nothing about the others.
func TestAnEmptyListIsNoAllClear(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		c.Playbook.Spec.Findings = nil
		c.Playbook.Status.Conditions = []metav1.Condition{{Type: configv1alpha1.ConditionReady,
			Status: metav1.ConditionTrue, Reason: "Ready"}}
		for _, name := range []string{"a", "b", "c"} {
			c.Objects = append(c.Objects, found(mcpservertest.Playbook, "sha256:0001", nil,
				fleetv1alpha1.OutcomeError, name, nil))
		}
		c.Objects = append(c.Objects, found(mcpservertest.Playbook, "sha256:0001", nil, fleetv1alpha1.OutcomeWarn, "d",
			map[string]string{fleetv1alpha1.PropertyMissingEvidence: mcpservertest.SBOMType}))
	})
	grant(t, user(t), lookupRights...)

	got, _ := listNeedsAction(t, s)
	require.Len(t, got.Playbooks, 1)
	require.Empty(t, got.Playbooks[0].Groups)
	require.NotContains(t, got.Playbooks[0].CannotTell, "notReady")
	require.Contains(t, got.Note, "can have none, and then no count of this answer holds it")
	require.Contains(t, got.Note, "An empty list is no all-clear.")
}

func TestAListOfOutOfCycleIsCut(t *testing.T) {
	setup := func(c *mcpservertest.Setup) {
		for i := range 8 {
			c.Objects = append(c.Objects, found(mcpservertest.Playbook, "sha256:0001", keyOf(fmt.Sprintf("CVE-2026-1%03d", i)),
				fleetv1alpha1.OutcomeWarn, "web", urgent(configv1alpha1.RuleUrgencyOutOfCycle, "base-image", nil)))
		}
		c.Objects = append(c.Objects, found(mcpservertest.Playbook, "sha256:0002", keyOf("CVE-2026-2000"),
			fleetv1alpha1.OutcomeWarn, "web", urgent(configv1alpha1.RuleUrgencyImmediate, "reachable", nil)))
		c.Options = pagedBy(c.Options)
	}
	for name, tc := range map[string]struct {
		most, groups int
		cut          bool
	}{"past the cap": {5, 6, true}, "within it": {8, 9, false}} {
		t.Run(name, func(t *testing.T) {
			mcpserver.CutOutOfCycleAt(t, tc.most)
			s := persons(t, setup)
			grant(t, user(t), lookupRights...)

			got, _ := listNeedsAction(t, s)
			require.Equal(t, tc.cut, got.Playbooks[0].Cut)
			require.Len(t, got.Playbooks[0].Groups, tc.groups, "what Immediate holds is never cut")
			require.Equal(t, immediate, got.Playbooks[0].Groups[0][keyUrgency])
		})
	}
}

func TestFindCasesWithOnlySpacesStaysRefused(t *testing.T) {
	s := persons(t)
	grant(t, user(t), lookupRights...)
	require.Contains(t, refused(t, s.Session(t, userOf(t)), findCases, map[string]any{argValue: "  "}), "spaces")
}

func TestWhatNeedsActionNeedsTheSameRights(t *testing.T) {
	s := persons(t)
	text := refused(t, s.Session(t, userOf(t)), findCases, map[string]any{})
	require.Contains(t, text, "list results")
	require.Contains(t, text, "list assessments")
}

// pagedBy returns options that make the hub's lists of Results honour a limit and a continue token, which the fake
// client doesn't.
func pagedBy(previous func(*mcpserver.Options)) func(*mcpserver.Options) {
	return func(o *mcpserver.Options) {
		if previous != nil {
			previous(o)
		}
		o.Hub = pages{o.Hub}
	}
}

// pages reads results a page at a time, the continue token being the offset of the next.
type pages struct{ client.Reader }

func (p pages) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if err := p.Reader.List(ctx, list, opts...); err != nil {
		return err
	}
	results, ok := list.(*fleetv1alpha1.ResultList)
	if !ok {
		return nil
	}
	o := (&client.ListOptions{}).ApplyOptions(opts)
	start, _ := strconv.Atoi(o.Continue)
	end := min(len(results.Items), start+int(o.Limit))
	if end < len(results.Items) {
		results.Continue = strconv.Itoa(end)
	}
	results.Items = results.Items[start:end]
	return nil
}

// find_cases and list_assessments look at one case and give it the same state.
func TestFindCasesAndListAssessmentsAgreeOnAState(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		a := assessed("sha256:0002", inForce(metav1.ConditionFalse, triagev1alpha1.ReasonAwaitingVerdict),
			func(st *triagev1alpha1.AssessmentStatus) {
				st.Proposal = &triagev1alpha1.Proposal{Outcome: triagev1alpha1.Outcome(pass), Message: "m"}
			})
		a.SetLabels(map[string]string{teamKey: "a", triagev1alpha1.LabelCase: a.GetLabels()[triagev1alpha1.LabelCase]})
		c.Objects = append(c.Objects, a)
		c.Objects = append(c.Objects, warns("sha256:0002", lookedUp, "web", "api")...)
	})
	grant(t, user(t), lookupRights...)

	got, _ := lookUp(t, s, map[string]any{argValue: lookedUp})
	rows := answer(t, s.Session(t, userOf(t)), listAssessments, map[string]any{argSelector: teamA})["assessments"].([]any)
	require.Len(t, rows, 1)
	require.Equal(t, []string{"AwaitingVerdict"}, statesOf(got.Playbooks[0].Groups))
	require.Equal(t, rows[0].(map[string]any)["state"], got.Playbooks[0].Groups[0]["state"])
}

// A subject's name never comes from a field that its type withholds.
func TestAWithheldNameNeverShowsAsAnExamplesName(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		presence := c.Types[mcpservertest.PresenceType]
		presence.SubjectName = []string{referencesField}
		presence.Withheld = append(presence.Withheld, "/references")
		c.Types[mcpservertest.PresenceType] = presence
		withData(mcpservertest.PresenceType, json.RawMessage(
			`{"references":["artifacts.example/shop:1.0"],"workloads":[{"namespace":"shop","name":"web"}]}`))(c)
	})
	grant(t, user(t), lookupRights...)

	got, text := lookUp(t, s, map[string]any{argValue: defaultCVE})
	require.NotEmpty(t, got.Playbooks[0].Groups)
	require.NotContains(t, text, "artifacts.example/shop")
	for _, e := range got.Playbooks[0].Groups[0]["examples"].([]any) {
		require.NotContains(t, e, argName)
	}
}

// An empty message of a Verdict is quoted as nothing, not as an empty text.
func TestAVerdictWithoutAMessageHasNoMessage(t *testing.T) {
	s := persons(t, func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects, warns("sha256:0004", lookedUp, "web")...)
		c.Objects = append(c.Objects, assessed("sha256:0004", inForce(metav1.ConditionTrue, triagev1alpha1.ReasonVerdict),
			func(st *triagev1alpha1.AssessmentStatus) {
				st.Verdict = &triagev1alpha1.DecidingVerdict{Name: "v", Outcome: triagev1alpha1.Outcome(pass)}
			}))
	})
	grant(t, user(t), lookupRights...)

	got, _ := lookUp(t, s, map[string]any{argValue: lookedUp})
	require.Equal(t, "Decided", got.Playbooks[0].Groups[0]["state"])
	require.NotContains(t, got.Playbooks[0].Groups[0], "message")
}

// Many values that need action fit the answer, and what doesn't is counted.
func TestWhatNeedsActionFitsItsGroups(t *testing.T) {
	const n = 1000
	s := persons(t, func(c *mcpservertest.Setup) {
		for i := range n {
			c.Objects = append(c.Objects, found(mcpservertest.Playbook, "sha256:0001",
				keyOf(fmt.Sprintf("CVE-2026-%04d-%s", i, strings.Repeat("x", 100))), fleetv1alpha1.OutcomeWarn, "web",
				urgent(configv1alpha1.RuleUrgencyImmediate, "reachable", nil)))
		}
		c.Options = pagedBy(c.Options)
	})
	grant(t, user(t), lookupRights...)

	got, text := listNeedsAction(t, s)
	entry := got.Playbooks[0]
	require.Positive(t, entry.GroupsLeft)
	require.Equal(t, n, len(entry.Groups)+entry.GroupsLeft)
	require.LessOrEqual(t, len(text), 40000)
}
