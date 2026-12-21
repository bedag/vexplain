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

package selection_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/selection"
)

const (
	cluster1, cluster2 = "cluster-a", "cluster-b"
	findingsType       = "ch.bedag.vexplain.vulnerabilities.v1alpha1"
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
	cve1            = "CVE-2026-0001"
	cve2            = "CVE-2026-0002"
	cve3            = "CVE-2026-0003"
	idUnderscore    = "_id"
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

// resultOf is the result of the playbook playbookName on the resource, about the subject and the finding, with the
// outcome.
func resultOf(subject fleetv1alpha1.ObjectRef, finding map[string]string,
	resource fleetv1alpha1.ObjectRef, outcome fleetv1alpha1.Outcome) fleetv1alpha1.Result {
	return fleetv1alpha1.Result{
		Playbook: playbookName, Subject: subject, Finding: finding, Resource: resource, Outcome: outcome,
		Time: metav1.Now(),
	}
}

// triagePlaybook is the playbook playbookName with a triage section whose match conditions are conditions.
func triagePlaybook(conditions ...configv1alpha1.MatchCondition) *configv1alpha1.Playbook {
	return &configv1alpha1.Playbook{
		ObjectMeta: metav1.ObjectMeta{Name: playbookName},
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
		resultOf(imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn),
		resultOf(imageRef("b"), nil, workload(cluster1, "team-a", "shop"), fleetv1alpha1.OutcomePass),
		resultOf(imageRef("c"), nil, workload(cluster1, "team-a", "shop"), fleetv1alpha1.OutcomeFail),
		resultOf(imageRef("d"), nil, workload(cluster1, "team-a", "shop"), fleetv1alpha1.OutcomePass),
		resultOf(imageRef("d"), nil, workload(cluster1, "team-a", "cart"), warn),
		resultOf(imageRef("e"), nil, workload(cluster1, "team-a", "shop"), fleetv1alpha1.OutcomeError),
	}
	got, err := selection.SelectCases(t.Context(), &evidence.Fake{}, triagePlaybook(),
		investigationOf(), r)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{nameOfImage("a"), nameOfImage("d")}, names(got.Cases))
}

func TestBothSetsOfConditionsMustHold(t *testing.T) {
	var r []fleetv1alpha1.Result
	// a has 3 warn resources, b 1 and c 2.
	for image, resources := range map[string][]string{"a": {"x", "y", "z"}, "b": {"x"}, "c": {"x", "y"}} {
		for _, name := range resources {
			r = append(r, resultOf(imageRef(image), nil, workload(cluster1, "team-a", name), warn))
		}
	}
	pb := triagePlaybook(condition("many", "case.results.warn >= 2"))
	inv := investigationOf(condition("not-c", `case.subject.name != "c"`))

	got, err := selection.SelectCases(t.Context(), &evidence.Fake{}, pb, inv, r)
	require.NoError(t, err)
	// b fails the playbook's condition, and c the Investigation's: only a meets both.
	require.Equal(t, []string{nameOfImage("a")}, names(got.Cases))

	// Without the Investigation's, the playbook's alone hold for a and c, and the case of more warn resources goes first.
	got, err = selection.SelectCases(t.Context(), &evidence.Fake{}, pb, investigationOf(), r)
	require.NoError(t, err)
	require.Equal(t, []string{nameOfImage("a"), nameOfImage("c")}, names(got.Cases))
}

// vulnerabilities holds a findings record: the entries of its list, which the key vulnerabilityID names.
func findingsRecord(subject fleetv1alpha1.ObjectRef, entries ...map[string]any) evidence.Record {
	data, _ := json.Marshal(map[string]any{vulnerabilities: entries}) // strings and booleans cannot fail to marshal
	return evidence.Record{Name: "findings", Type: findingsType, Source: scannerSource, Subject: subject, Data: data}
}

func findingsPlaybook() *configv1alpha1.Playbook {
	pb := triagePlaybook()
	pb.Spec.Findings = &configv1alpha1.PlaybookFindings{
		Type: findingsType, Each: vulnerabilities, Key: []string{idField},
	}
	return pb
}

func TestAConditionOnTheFindingReadsTheFindingsRecord(t *testing.T) {
	image := imageRef("a")
	r := make([]fleetv1alpha1.Result, 0, 2)
	for _, id := range []string{cve1, cve2} {
		r = append(r, resultOf(image, map[string]string{idField: id}, workload(cluster1, "team-a", "shop"), warn))
	}
	records := &evidence.Fake{}
	records.Serve(findingsType, evidence.Type{})
	records.Put(findingsRecord(image,
		map[string]any{idField: cve1, exploitedField: true},
		map[string]any{idField: cve2, exploitedField: false}))

	got, err := selection.SelectCases(t.Context(), records, findingsPlaybook(),
		investigationOf(condition("exploited", "case.finding.knownExploited")), r)
	require.NoError(t, err)
	require.Len(t, got.Cases, 1)
	require.Equal(t, map[string]string{idField: cve1}, got.Cases[0].FindingKey)
	require.Equal(t, true, got.Cases[0].Finding[exploitedField])
}

// A condition that reads a finding can't be decided for a case whose finding's record is gone: nothing says whether it
// holds, so the case isn't selected, and the others are.
func TestACaseWhoseFindingIsGoneIsNotSelected(t *testing.T) {
	image := imageRef("a")
	r := make([]fleetv1alpha1.Result, 0, 2)
	for _, id := range []string{cve1, cve2} {
		r = append(r, resultOf(image, map[string]string{idField: id}, workload(cluster1, "team-a", "shop"), warn))
	}
	records := &evidence.Fake{}
	records.Serve(findingsType, evidence.Type{})
	records.Put(findingsRecord(image, map[string]any{idField: cve2, exploitedField: true}))

	got, err := selection.SelectCases(t.Context(), records, findingsPlaybook(),
		investigationOf(condition("exploited", "case.finding.knownExploited")), r)
	require.NoError(t, err)
	require.Len(t, got.Cases, 1)
	require.Equal(t, cve2, got.Cases[0].FindingKey[idField])
}

func TestImpactCountsWhatIsBehindTheMatchedCases(t *testing.T) {
	clusterRole := fleetv1alpha1.ObjectRef{Cluster: ptr.To(cluster1), Group: ptr.To("rbac.authorization.k8s.io"),
		Kind: "ClusterRole", Name: "admin"}
	r := []fleetv1alpha1.Result{
		resultOf(imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn),
		resultOf(imageRef("a"), nil, workload(cluster1, "team-b", "shop"), warn),
		resultOf(imageRef("a"), nil, clusterRole, warn),
		// b shares a resource with a, and adds one in the other cluster.
		resultOf(imageRef("b"), nil, workload(cluster1, "team-b", "shop"), warn),
		resultOf(imageRef("b"), nil, workload(cluster2, "team-a", "shop"), warn),
		// c is no match: its resource and cluster count for nothing.
		resultOf(imageRef("c"), nil, workload("cluster-c", "team-c", "shop"), warn),
	}
	got, err := selection.SelectCases(t.Context(), &evidence.Fake{}, triagePlaybook(),
		investigationOf(condition("not-c", `case.subject.name != "c"`)), r)
	require.NoError(t, err)
	require.Len(t, got.Cases, 2)
	// Four resources, three namespaces (a cluster-scoped resource has none), and two clusters.
	require.Equal(t, triagev1alpha1.InvestigationImpact{
		Resources: ptr.To[int32](4), Namespaces: ptr.To[int32](3), Clusters: ptr.To[int32](2),
	}, got.Impact)
}

func TestAConditionThatErrsSelectsNothingAndIsReported(t *testing.T) {
	r := []fleetv1alpha1.Result{
		resultOf(imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn),
		resultOf(imageRef("b"), nil, workload(cluster1, "team-a", "shop"), warn),
	}
	// The case of a playbook without findings has an empty finding, which has no such field.
	got, err := selection.SelectCases(t.Context(), &evidence.Fake{}, triagePlaybook(),
		investigationOf(condition("reads-a-field", `case.finding.vulnerabilityID == cve1`)), r)
	require.ErrorContains(t, err, "reads-a-field")
	require.Empty(t, got.Cases)

	// A condition that doesn't compile is no better: the error names it, and nothing is selected.
	got, err = selection.SelectCases(t.Context(), &evidence.Fake{}, triagePlaybook(),
		investigationOf(condition("broken", "case.results.warn >")), r)
	require.ErrorContains(t, err, "broken")
	require.Empty(t, got.Cases)
}

func TestACaseThatOnlyWaitsForEvidenceIsNotHandedOut(t *testing.T) {
	waiting := resultOf(imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn)
	waiting.Properties = map[string]string{fleetv1alpha1.PropertyMissingEvidence: "evidence.example"}
	pb, inv := triagePlaybook(), investigationOf()

	got, err := selection.SelectCases(t.Context(), &evidence.Fake{}, pb, inv,
		[]fleetv1alpha1.Result{waiting})
	require.NoError(t, err)
	require.Empty(t, got.Cases)
	require.Equal(t, []string{nameOfImage("a")}, got.Waiting)

	// A case that the conditions leave out doesn't wait for this Investigation.
	got, err = selection.SelectCases(t.Context(), &evidence.Fake{}, pb,
		investigationOf(condition("not-a", `case.subject.name != "a"`)), []fleetv1alpha1.Result{waiting})
	require.NoError(t, err)
	require.Empty(t, got.Waiting)

	waiting.Properties = nil
	got, err = selection.SelectCases(t.Context(), &evidence.Fake{}, pb, inv,
		[]fleetv1alpha1.Result{waiting})
	require.NoError(t, err)
	require.Equal(t, []string{nameOfImage("a")}, names(got.Cases))
	require.Empty(t, got.Waiting)
}

func TestAConditionThatCantReadAWaitingCaseLetsItWait(t *testing.T) {
	open := resultOf(imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn)
	open.Properties = map[string]string{"urgency": "high"}
	// A warn held open carries the engine's mark, and not the property that the rule that couldn't run would set.
	waiting := resultOf(imageRef("b"), nil, workload(cluster1, "team-a", "shop"), warn)
	waiting.Properties = map[string]string{fleetv1alpha1.PropertyMissingEvidence: "evidence.example"}
	inv := investigationOf(condition("urgent", `"high" in case.results.propertyValues.urgency`))

	got, err := selection.SelectCases(t.Context(), &evidence.Fake{}, triagePlaybook(), inv,
		[]fleetv1alpha1.Result{open, waiting})
	require.NoError(t, err)
	require.Equal(t, []string{nameOfImage("a")}, names(got.Cases))
	require.Equal(t, []string{nameOfImage("b")}, got.Waiting)

	// On an open case, the same error still selects nothing.
	open.Properties = nil
	_, err = selection.SelectCases(t.Context(), &evidence.Fake{}, triagePlaybook(), inv,
		[]fleetv1alpha1.Result{open, waiting})
	require.ErrorContains(t, err, "urgent")
}

// hubOf is a hub that holds the results, and calls list on each list of results that a reader asks for, if given.
func hubOf(t *testing.T, list func(labels.Selector), results ...fleetv1alpha1.Result) client.Reader {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	objects := make([]client.Object, 0, len(results))
	for _, r := range results {
		r.Name, r.Labels = fleetv1alpha1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
		objects = append(objects, &r)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, l client.ObjectList, opts ...client.ListOption) error {
			if list != nil {
				list(new(client.ListOptions).ApplyOptions(opts).LabelSelector)
			}
			return c.List(ctx, l, opts...)
		},
	}).Build()
}

// bySelector is an Investigation of the playbook that picks its results by the labels.
func bySelector(matchLabels map[string]string) *triagev1alpha1.Investigation {
	inv := investigationOf()
	inv.Spec.ResultSelector = &metav1.LabelSelector{MatchLabels: matchLabels}
	return inv
}

// counts returns the cases' names with their counts, which say what a condition and the order see of them.
func counts(cs []cases.Case) map[string]cases.Results {
	out := make(map[string]cases.Results, len(cs))
	for _, c := range cs {
		out[c.Name()] = c.Results
	}
	return out
}

// Three vulnerabilities of two images: the selector of one picks what the condition on it picks, with the same counts.
func TestTheSameCasesAsWithTheCondition(t *testing.T) {
	var r []fleetv1alpha1.Result
	records := &evidence.Fake{}
	records.Serve(findingsType, evidence.Type{})
	for image, resources := range map[string][]string{"a": {"shop", "cart"}, "b": {"shop"}} {
		entries := make([]map[string]any, 0, 3)
		for _, id := range []string{cve1, cve2, cve3} {
			entries = append(entries, map[string]any{idField: id})
			for _, name := range resources {
				r = append(r, resultOf(imageRef(image), map[string]string{idField: id}, workload(cluster1, "team-a", name), warn))
			}
		}
		// A pass on another resource counts as well.
		r = append(r, resultOf(imageRef(image), map[string]string{idField: cve1}, workload(cluster2, "team-a", "shop"),
			fleetv1alpha1.OutcomePass))
		records.Put(findingsRecord(imageRef(image), entries...))
	}
	hub := hubOf(t, nil, r...)

	byCondition, err := selection.Select(t.Context(), hub, records, findingsPlaybook(),
		investigationOf(condition("one", `case.finding.vulnerabilityID == "`+cve1+`"`)))
	require.NoError(t, err)
	byLabel, err := selection.Select(t.Context(), hub, records, findingsPlaybook(),
		bySelector(map[string]string{fleetv1alpha1.FindingLabelPrefix + idField: cve1}))
	require.NoError(t, err)

	require.Len(t, byLabel.Cases, 2)
	require.Equal(t, names(byCondition.Cases), names(byLabel.Cases))
	require.Equal(t, counts(byCondition.Cases), counts(byLabel.Cases))
	require.Equal(t, byCondition.Impact, byLabel.Impact)
	require.Equal(t, 2, byLabel.Cases[0].Results.Clusters)
}

// The label of what needs action is on one of a case's three results: it picks the case, which keeps all three.
func TestALabelOnSomeOfACasesResults(t *testing.T) {
	urgent := resultOf(imageRef("a"), nil, workload(cluster1, "team-a", "x"), warn)
	urgent.Properties = map[string]string{fleetv1alpha1.PropertyUrgency: string(configv1alpha1.RuleUrgencyImmediate)}
	hub := hubOf(t, nil, urgent,
		resultOf(imageRef("a"), nil, workload(cluster1, "team-a", "y"), warn),
		resultOf(imageRef("a"), nil, workload(cluster1, "team-a", "z"), warn),
		resultOf(imageRef("b"), nil, workload(cluster1, "team-a", "x"), warn))

	got, err := selection.Select(t.Context(), hub, &evidence.Fake{}, triagePlaybook(),
		bySelector(map[string]string{fleetv1alpha1.LabelNeedsAction: string(configv1alpha1.RuleUrgencyImmediate)}))
	require.NoError(t, err)
	require.Equal(t, []string{nameOfImage("a")}, names(got.Cases))
	require.Equal(t, 3, got.Cases[0].Results.Warn)
	require.Equal(t, 3, got.Cases[0].Results.Resources)
	require.Equal(t, ptr.To[int32](3), got.Impact.Resources)
}

// A selector reads the results that it picks, and then each picked case by its subject and finding: nothing of
// another finding, subject or playbook.
func TestASelectorReadsNoOtherResults(t *testing.T) {
	var seen []string
	other := resultOf(imageRef("a"), map[string]string{idField: cve1}, workload(cluster1, "team-a", "shop"), warn)
	other.Playbook = "other"
	hub := hubOf(t, func(s labels.Selector) { seen = append(seen, s.String()) }, other,
		resultOf(imageRef("a"), map[string]string{idField: cve1}, workload(cluster1, "team-a", "shop"), warn),
		resultOf(imageRef("a"), map[string]string{idField: cve2}, workload(cluster1, "team-a", "shop"), warn),
		resultOf(imageRef("b"), map[string]string{idField: cve1}, workload(cluster1, "team-a", "shop"), warn),
		resultOf(imageRef("c"), map[string]string{idField: cve2}, workload(cluster1, "team-a", "shop"), warn))

	got, err := selection.Select(t.Context(), hub, &evidence.Fake{}, findingsPlaybook(),
		bySelector(map[string]string{fleetv1alpha1.FindingLabelPrefix + idField: cve1}))
	require.NoError(t, err)
	require.Len(t, got.Cases, 2)
	for _, c := range got.Cases {
		require.Equal(t, map[string]string{idField: cve1}, c.FindingKey)
		require.Equal(t, 1, c.Results.Warn)
	}

	ofCase := func(image string) string {
		return labels.SelectorFromSet(labels.Set{
			fleetv1alpha1.LabelPlaybook:                playbookName,
			fleetv1alpha1.LabelSubject:                 imageRef(image).LabelValue(),
			fleetv1alpha1.FindingLabelPrefix + idField: cve1,
		}).String()
	}
	require.Len(t, seen, 3)
	require.Equal(t, labels.SelectorFromSet(labels.Set{
		fleetv1alpha1.LabelPlaybook: playbookName, fleetv1alpha1.FindingLabelPrefix + idField: cve1,
	}).String(), seen[0])
	require.ElementsMatch(t, []string{ofCase("a"), ofCase("b")}, seen[1:])
}

// A finding's field that makes no label leaves two findings with the same labels: reading one case whole leaves the
// other out.
func TestACaseIsReadWithoutAFindingThatSharesItsLabels(t *testing.T) {
	finding := func(id string) map[string]string { return map[string]string{idField: cve1, idUnderscore: id} }
	urgent := resultOf(imageRef("a"), finding("x"), workload(cluster1, "team-a", "shop"), warn)
	urgent.Properties = map[string]string{fleetv1alpha1.PropertyUrgency: string(configv1alpha1.RuleUrgencyImmediate)}
	hub := hubOf(t, nil, urgent,
		resultOf(imageRef("a"), finding("x"), workload(cluster1, "team-a", "cart"), warn),
		resultOf(imageRef("a"), finding("y"), workload(cluster1, "team-a", "shop"), warn))
	pb := findingsPlaybook()
	pb.Spec.Findings.Key = []string{idField, idUnderscore}

	got, err := selection.Select(t.Context(), hub, &evidence.Fake{}, pb,
		bySelector(map[string]string{fleetv1alpha1.LabelNeedsAction: string(configv1alpha1.RuleUrgencyImmediate)}))
	require.NoError(t, err)
	require.Len(t, got.Cases, 1)
	require.Equal(t, finding("x"), got.Cases[0].FindingKey)
	require.Equal(t, 2, got.Cases[0].Results.Warn)
}

// A selector that doesn't parse, as a label value too long to be one, is an error of its own, and reads nothing.
func TestASelectorThatDoesntParseReadsNothing(t *testing.T) {
	var seen int
	hub := hubOf(t, func(labels.Selector) { seen++ },
		resultOf(imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn))

	_, err := selection.Select(t.Context(), hub, &evidence.Fake{}, triagePlaybook(),
		bySelector(map[string]string{fleetv1alpha1.LabelCluster: strings.Repeat("x", 100)}))
	var invalid selection.SelectorError
	require.ErrorAs(t, err, &invalid)
	require.Zero(t, seen)
}

// A list that fails while a picked case is read is an error, and nothing is selected.
func TestAFailingReadOfAPickedCaseSelectsNothing(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	res := resultOf(imageRef("a"), nil, workload(cluster1, "team-a", "shop"), warn)
	res.Name, res.Labels = fleetv1alpha1.ResultName(res.Playbook, res.Subject, res.Finding, res.Resource), res.DerivedLabels()
	lists := 0
	hub := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&res).WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, l client.ObjectList, opts ...client.ListOption) error {
			if lists++; lists == 2 {
				return errors.New("the hub is away")
			}
			return c.List(ctx, l, opts...)
		},
	}).Build()

	got, err := selection.Select(t.Context(), hub, &evidence.Fake{}, triagePlaybook(),
		bySelector(map[string]string{fleetv1alpha1.LabelCluster: cluster1}))
	require.ErrorContains(t, err, "the hub is away")
	require.Equal(t, selection.Selection{}, got)
	require.Equal(t, 2, lists)
}
