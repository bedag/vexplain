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
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/controller/hub/triage"
)

const (
	cluster1, cluster2 = "cluster-a", "cluster-b"
	findingsType       = "ch.bedag.vexplain.vulnerabilities.v1alpha1"
	sbomType           = "ch.bedag.vexplain.sbom.v1alpha1"
	warn               = fleetv1alpha1.OutcomeWarn
	// What the fixtures name: the subjects' group and kind, the playbook of the unit tests, the source of the records, the
	// list and the fields of the findings record, and a vulnerability.
	subjectGroup    = "vexplain.bedag.ch"
	subjectKind     = "Image"
	playbookName    = "cves"
	scannerSource   = "scanner"
	vulnerabilities = "vulnerabilities"
	idField         = "vulnerabilityID"
	exploitedField  = "knownExploited"
	pathField       = "path"
	idUnderscore    = "_id"
	cve1            = "CVE-2026-0001"
	cve2            = "CVE-2026-0002"
)

// imageRef is the subject of a playbook that judges images, one per name.
func imageRef(name string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{Group: ptr.To(subjectGroup), Kind: subjectKind, Name: name}
}

// workload is a deployment that runs an image, in a cluster and a namespace.
func workload(cluster, namespace, name string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{Cluster: ptr.To(cluster), Group: ptr.To("apps"), Kind: "Deployment",
		Namespace: ptr.To(namespace), Name: name}
}

// resultOf is the result of the playbook on the resource, about the subject and the finding, with the outcome.
func resultOf(playbook string, subject fleetv1alpha1.ObjectRef, finding map[string]string,
	resource fleetv1alpha1.ObjectRef, outcome fleetv1alpha1.Outcome) fleetv1alpha1.Result {
	return fleetv1alpha1.Result{
		Playbook: playbook, Subject: subject, Finding: finding, Resource: resource, Outcome: outcome,
		Time: metav1.Now(),
	}
}

// triagePlaybook is a playbook of the name with a triage section whose match conditions are conditions.
func triagePlaybook(name string, conditions ...configv1alpha1.MatchCondition) *configv1alpha1.Playbook {
	return &configv1alpha1.Playbook{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: configv1alpha1.PlaybookSpec{
			Subject: configv1alpha1.GroupKind{Group: ptr.To(subjectGroup), Kind: subjectKind},
			Triage: &configv1alpha1.PlaybookTriage{
				AgentProfileRef: configv1alpha1.AgentProfileReference{Name: "default"}, MatchConditions: conditions,
			},
		},
	}
}

// investigationOf is an Investigation of the playbook with match conditions conditions.
func investigationOf(conditions ...configv1alpha1.MatchCondition) *triagev1alpha1.Investigation {
	return &triagev1alpha1.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "soc", Name: "look"},
		Spec: triagev1alpha1.InvestigationSpec{
			PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbookName}, MatchConditions: conditions, MaxCases: 10,
		},
	}
}

func condition(name, expression string) configv1alpha1.MatchCondition {
	return configv1alpha1.MatchCondition{Name: name, Expression: expression}
}

// names returns the names of the Assessments of the cases.
func names(cs []cases.Case) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Name()
	}
	return out
}

// nameOfImage is the name of the case of the image in a playbook without a findings line.
func nameOfImage(image string) string {
	return triagev1alpha1.CaseName(playbookName, triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: image}, nil)
}

func TestOnlyOpenCasesAreSelected(t *testing.T) {
	r := []fleetv1alpha1.Result{
		resultOf("cves", imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn),
		resultOf("cves", imageRef("b"), nil, workload(cluster1, "team-a", "shop"), fleetv1alpha1.OutcomePass),
		resultOf("cves", imageRef("c"), nil, workload(cluster1, "team-a", "shop"), fleetv1alpha1.OutcomeFail),
		resultOf("cves", imageRef("d"), nil, workload(cluster1, "team-a", "shop"), fleetv1alpha1.OutcomePass),
		resultOf("cves", imageRef("d"), nil, workload(cluster1, "team-a", "cart"), warn),
		resultOf("cves", imageRef("e"), nil, workload(cluster1, "team-a", "shop"), fleetv1alpha1.OutcomeError),
	}
	got, err := triage.SelectCases(t.Context(), triage.Options{Evidence: &evidence.Fake{}}, triagePlaybook("cves"),
		investigationOf(), r)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{nameOfImage("a"), nameOfImage("d")}, names(got.Matched))
}

func TestBothSetsOfConditionsMustHold(t *testing.T) {
	var r []fleetv1alpha1.Result
	// a has 3 warn resources, b 1 and c 2.
	for image, resources := range map[string][]string{"a": {"x", "y", "z"}, "b": {"x"}, "c": {"x", "y"}} {
		for _, name := range resources {
			r = append(r, resultOf("cves", imageRef(image), nil, workload(cluster1, "team-a", name), warn))
		}
	}
	pb := triagePlaybook("cves", condition("many", "case.results.warn >= 2"))
	inv := investigationOf(condition("not-c", `case.subject.name != "c"`))

	got, err := triage.SelectCases(t.Context(), triage.Options{Evidence: &evidence.Fake{}}, pb, inv, r)
	require.NoError(t, err)
	// b fails the playbook's condition, and c the Investigation's: only a meets both.
	require.Equal(t, []string{nameOfImage("a")}, names(got.Matched))

	// Without the Investigation's, the playbook's alone hold for a and c, and the case of more warn resources goes first.
	got, err = triage.SelectCases(t.Context(), triage.Options{Evidence: &evidence.Fake{}}, pb, investigationOf(), r)
	require.NoError(t, err)
	require.Equal(t, []string{nameOfImage("a"), nameOfImage("c")}, names(got.Matched))
}

// vulnerabilities holds a findings record: the entries of its list, which the key vulnerabilityID names.
func findingsRecord(subject fleetv1alpha1.ObjectRef, entries ...map[string]any) evidence.Record {
	data, _ := json.Marshal(map[string]any{vulnerabilities: entries}) // strings and booleans cannot fail to marshal
	return evidence.Record{Name: "findings", Type: findingsType, Source: scannerSource, Subject: subject, Data: data}
}

func findingsPlaybook(name string, conditions ...configv1alpha1.MatchCondition) *configv1alpha1.Playbook {
	pb := triagePlaybook(name, conditions...)
	pb.Spec.Findings = &configv1alpha1.PlaybookFindings{
		Type: findingsType, Each: vulnerabilities, Key: []string{idField},
	}
	return pb
}

func TestAConditionOnTheFindingReadsTheFindingsRecord(t *testing.T) {
	image := imageRef("a")
	r := make([]fleetv1alpha1.Result, 0, 2)
	for _, id := range []string{cve1, cve2} {
		r = append(r, resultOf("cves", image, map[string]string{idField: id}, workload(cluster1, "team-a", "shop"), warn))
	}
	fake := &evidence.Fake{}
	fake.Serve(findingsType, evidence.Type{})
	fake.Put(findingsRecord(image,
		map[string]any{idField: cve1, exploitedField: true},
		map[string]any{idField: cve2, exploitedField: false}))

	got, err := triage.SelectCases(t.Context(), triage.Options{Evidence: fake}, findingsPlaybook("cves"),
		investigationOf(condition("exploited", "case.finding.knownExploited")), r)
	require.NoError(t, err)
	require.Len(t, got.Matched, 1)
	require.Equal(t, map[string]string{idField: cve1}, got.Matched[0].FindingKey)
	require.Equal(t, true, got.Matched[0].Finding[exploitedField])
}

// A condition that reads a finding can't be decided for a case whose finding's record is gone: nothing says whether it
// holds, so the case isn't selected, and the others are.
func TestACaseWhoseFindingIsGoneIsNotSelected(t *testing.T) {
	image := imageRef("a")
	r := make([]fleetv1alpha1.Result, 0, 2)
	for _, id := range []string{cve1, cve2} {
		r = append(r, resultOf("cves", image, map[string]string{idField: id}, workload(cluster1, "team-a", "shop"), warn))
	}
	fake := &evidence.Fake{}
	fake.Serve(findingsType, evidence.Type{})
	fake.Put(findingsRecord(image, map[string]any{idField: cve2, exploitedField: true}))

	got, err := triage.SelectCases(t.Context(), triage.Options{Evidence: fake}, findingsPlaybook("cves"),
		investigationOf(condition("exploited", "case.finding.knownExploited")), r)
	require.NoError(t, err)
	require.Len(t, got.Matched, 1)
	require.Equal(t, cve2, got.Matched[0].FindingKey[idField])
}

func TestImpactCountsWhatIsBehindTheMatchedCases(t *testing.T) {
	clusterRole := fleetv1alpha1.ObjectRef{Cluster: ptr.To(cluster1), Group: ptr.To("rbac.authorization.k8s.io"),
		Kind: "ClusterRole", Name: "admin"}
	r := []fleetv1alpha1.Result{
		resultOf("cves", imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn),
		resultOf("cves", imageRef("a"), nil, workload(cluster1, "team-b", "shop"), warn),
		resultOf("cves", imageRef("a"), nil, clusterRole, warn),
		// b shares a resource with a, and adds one in the other cluster.
		resultOf("cves", imageRef("b"), nil, workload(cluster1, "team-b", "shop"), warn),
		resultOf("cves", imageRef("b"), nil, workload(cluster2, "team-a", "shop"), warn),
		// c is no match: its resource and cluster count for nothing.
		resultOf("cves", imageRef("c"), nil, workload("cluster-c", "team-c", "shop"), warn),
	}
	got, err := triage.SelectCases(t.Context(), triage.Options{Evidence: &evidence.Fake{}}, triagePlaybook("cves"),
		investigationOf(condition("not-c", `case.subject.name != "c"`)), r)
	require.NoError(t, err)
	require.Len(t, got.Matched, 2)
	// Four resources, three namespaces (a cluster-scoped resource has none), and two clusters.
	require.Equal(t, triagev1alpha1.InvestigationImpact{
		Resources: ptr.To[int32](4), Namespaces: ptr.To[int32](3), Clusters: ptr.To[int32](2),
	}, got.Impact)
}

func TestAConditionThatErrsSelectsNothingAndIsReported(t *testing.T) {
	r := []fleetv1alpha1.Result{
		resultOf("cves", imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn),
		resultOf("cves", imageRef("b"), nil, workload(cluster1, "team-a", "shop"), warn),
	}
	// The case of a playbook without findings has an empty finding, which has no such field.
	got, err := triage.SelectCases(t.Context(), triage.Options{Evidence: &evidence.Fake{}}, triagePlaybook("cves"),
		investigationOf(condition("reads-a-field", `case.finding.vulnerabilityID == cve1`)), r)
	require.ErrorContains(t, err, "reads-a-field")
	require.Empty(t, got.Matched)

	// A condition that doesn't compile is no better: the error names it, and nothing is selected.
	got, err = triage.SelectCases(t.Context(), triage.Options{Evidence: &evidence.Fake{}}, triagePlaybook("cves"),
		investigationOf(condition("broken", "case.results.warn >")), r)
	require.ErrorContains(t, err, "broken")
	require.Empty(t, got.Matched)
}

// A finding's field that is no valid label key gets no label, and a value that doesn't fit one is digested, as
// LabelValue does. The controller says once, for each playbook and field, which field went without a label.
func TestAFindingFieldThatIsNoLabelKeyGetsNoLabel(t *testing.T) {
	var out bytes.Buffer
	log := funcr.New(func(prefix, args string) { out.WriteString(prefix + args + "\n") }, funcr.Options{})
	ctx := logf.IntoContext(t.Context(), log)
	long := strings.Repeat("v", 100)
	c := cases.Case{Playbook: "cves", Subject: triagev1alpha1.Subject{Kind: "Image", Name: "a"},
		FindingKey: map[string]string{"_internal": "x", idField: cve1, pathField: long}}

	labelsOf := triage.Labeller()
	for range 2 {
		got := labelsOf(ctx, c)
		require.Equal(t, map[string]string{
			triagev1alpha1.LabelPlaybook:                  "cves",
			triagev1alpha1.LabelCase:                      triagev1alpha1.CaseDigest("cves", c.Subject, c.FindingKey),
			triagev1alpha1.LabelSubject:                   cases.Ref(c.Subject).LabelValue(),
			triagev1alpha1.FindingLabelPrefix + idField:   cve1,
			triagev1alpha1.FindingLabelPrefix + pathField: triagev1alpha1.LabelValue(long),
		}, got)
	}
	require.NotEqual(t, long, triagev1alpha1.LabelValue(long))
	require.Equal(t, 1, strings.Count(out.String(), "_internal"), out.String())
}

func TestACaseThatOnlyWaitsForEvidenceIsNotHandedOut(t *testing.T) {
	waiting := resultOf("cves", imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn)
	waiting.Properties = map[string]string{fleetv1alpha1.PropertyMissingEvidence: "evidence.example"}
	pb, inv := triagePlaybook("cves"), investigationOf()

	got, err := triage.SelectCases(t.Context(), triage.Options{Evidence: &evidence.Fake{}}, pb, inv,
		[]fleetv1alpha1.Result{waiting})
	require.NoError(t, err)
	require.Empty(t, got.Matched)
	require.Equal(t, 1, got.Waiting)

	// A case that the conditions leave out doesn't wait for this Investigation.
	got, err = triage.SelectCases(t.Context(), triage.Options{Evidence: &evidence.Fake{}}, pb,
		investigationOf(condition("not-a", `case.subject.name != "a"`)), []fleetv1alpha1.Result{waiting})
	require.NoError(t, err)
	require.Zero(t, got.Waiting)

	waiting.Properties = nil
	got, err = triage.SelectCases(t.Context(), triage.Options{Evidence: &evidence.Fake{}}, pb, inv,
		[]fleetv1alpha1.Result{waiting})
	require.NoError(t, err)
	require.Equal(t, []string{nameOfImage("a")}, names(got.Matched))
	require.Zero(t, got.Waiting)
}

func TestAConditionThatCantReadAWaitingCaseLetsItWait(t *testing.T) {
	open := resultOf("cves", imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn)
	open.Properties = map[string]string{"urgency": "high"}
	// A warn held open carries the engine's mark, and not the property that the rule that couldn't run would set.
	waiting := resultOf("cves", imageRef("b"), nil, workload(cluster1, "team-a", "shop"), warn)
	waiting.Properties = map[string]string{fleetv1alpha1.PropertyMissingEvidence: "evidence.example"}
	inv := investigationOf(condition("urgent", `"high" in case.results.propertyValues.urgency`))

	got, err := triage.SelectCases(t.Context(), triage.Options{Evidence: &evidence.Fake{}}, triagePlaybook("cves"), inv,
		[]fleetv1alpha1.Result{open, waiting})
	require.NoError(t, err)
	require.Equal(t, []string{nameOfImage("a")}, names(got.Matched))
	require.Equal(t, 1, got.Waiting)

	// On an open case, the same error still selects nothing.
	open.Properties = nil
	_, err = triage.SelectCases(t.Context(), triage.Options{Evidence: &evidence.Fake{}}, triagePlaybook("cves"), inv,
		[]fleetv1alpha1.Result{open, waiting})
	require.ErrorContains(t, err, "urgent")
}
