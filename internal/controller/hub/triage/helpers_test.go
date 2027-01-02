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
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/controller/hub/triage"
)

const (
	cluster1     = "cluster-a"
	findingsType = "ch.bedag.vexplain.vulnerabilities.v1alpha1"
	sbomType     = "ch.bedag.vexplain.sbom.v1"
	warn         = fleetv1beta1.OutcomeWarn
	// ledgerFinalizer is the finalizer that keeps an Assessment until its ledger entries are deleted.
	ledgerFinalizer = "triage.vexplain.bedag.ch/ledger"
	// What the fixtures name: the subjects' group and kind, the playbook of the unit tests, the source of the records, the
	// list and the fields of the findings record, and a vulnerability.
	subjectGroup    = "vexplain.bedag.ch"
	subjectKind     = "Image"
	playbookName    = "cves"
	scannerSource   = "scanner"
	vulnerabilities = "vulnerabilities"
	idField         = "vulnerabilityID"
	pathField       = "path"
	idUnderscore    = "_id"
	cve1            = "CVE-2026-0001"
	cve2            = "CVE-2026-0002"
)

// imageRef is the subject of a playbook that judges images, one per name.
func imageRef(name string) fleetv1beta1.ObjectRef {
	return fleetv1beta1.ObjectRef{Group: ptr.To(subjectGroup), Kind: subjectKind, Name: name}
}

// workload is a deployment that runs an image, in the cluster cluster1 and the namespace team-a.
func workload(name string) fleetv1beta1.ObjectRef {
	return fleetv1beta1.ObjectRef{Cluster: ptr.To(cluster1), Group: ptr.To("apps"), Kind: "Deployment",
		Namespace: ptr.To("team-a"), Name: name}
}

// resultOf is the result of the playbook on the resource, about the subject and the finding, with the outcome.
func resultOf(playbook string, subject fleetv1beta1.ObjectRef, finding map[string]string,
	resource fleetv1beta1.ObjectRef, outcome fleetv1beta1.Outcome) fleetv1beta1.Result {
	return fleetv1beta1.Result{
		Playbook: playbook, Subject: subject, Finding: finding, Resource: resource, Outcome: outcome,
		Time: metav1.Now(),
	}
}

// wrongSection is what the Playbook's controller says of a triage section with a wrong name.
const wrongSection = `validations[not-in-shop]: no type under include has the name "sbon" (the names are sbom)`

// triageValid is the condition on a playbook's triage section as its controller writes it for the generation.
func triageValid(status metav1.ConditionStatus, generation int64) metav1.Condition {
	c := metav1.Condition{Type: configv1beta1.ConditionTriageValid, Status: status, Reason: configv1beta1.ReasonInvalid,
		Message: wrongSection, ObservedGeneration: generation, LastTransitionTime: metav1.Now()}
	if status == metav1.ConditionTrue {
		c.Reason, c.Message = configv1beta1.ReasonValid, "The triage section's expressions compile."
	}
	return c
}

// sectionChecks are the states of the condition on a triage section in which nothing of the playbook is handed out, and
// whether the condition says why.
var sectionChecks = map[string]struct {
	change func(*configv1beta1.Playbook)
	says   bool
}{
	"missing": {change: func(pb *configv1beta1.Playbook) { pb.Status.Conditions = nil }},
	"older":   {change: func(pb *configv1beta1.Playbook) { pb.Generation++ }},
	"older and false": {change: func(pb *configv1beta1.Playbook) {
		pb.Status.Conditions = []metav1.Condition{triageValid(metav1.ConditionFalse, pb.Generation)}
		pb.Generation++
	}},
	"false": {says: true, change: func(pb *configv1beta1.Playbook) {
		pb.Status.Conditions = []metav1.Condition{triageValid(metav1.ConditionFalse, pb.Generation)}
	}},
	"unknown": {says: true, change: func(pb *configv1beta1.Playbook) {
		pb.Status.Conditions = []metav1.Condition{triageValid(metav1.ConditionUnknown, pb.Generation)}
	}},
}

// checkedValid makes the playbook's controller have found the section valid as it is now.
func checkedValid(pb *configv1beta1.Playbook) {
	pb.Status.Conditions = []metav1.Condition{triageValid(metav1.ConditionTrue, pb.Generation)}
}

// changePlaybook changes the unit tests' playbook in c, its status too.
func changePlaybook(t *testing.T, c client.Client, change func(*configv1beta1.Playbook)) {
	t.Helper()
	var pb configv1beta1.Playbook
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: playbookName}, &pb))
	change(&pb)
	require.NoError(t, c.Update(t.Context(), &pb))
}

// triagePlaybook is a playbook of the name with a valid triage section without match conditions.
func triagePlaybook(name string) *configv1beta1.Playbook {
	return &configv1beta1.Playbook{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status:     configv1beta1.PlaybookStatus{Conditions: []metav1.Condition{triageValid(metav1.ConditionTrue, 0)}},
		Spec: configv1beta1.PlaybookSpec{
			Subject: configv1beta1.GroupKind{Group: ptr.To(subjectGroup), Kind: subjectKind},
			Triage: &configv1beta1.PlaybookTriage{
				AgentProfileRef: configv1beta1.AgentProfileReference{Name: "default"},
			},
		},
	}
}

// investigationOf is an Investigation of the playbook with match conditions conditions.
func investigationOf(conditions ...configv1beta1.MatchCondition) *triagev1alpha1.Investigation {
	return &triagev1alpha1.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "soc", Name: "look"},
		Spec: triagev1alpha1.InvestigationSpec{
			PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbookName}, MatchConditions: conditions, MaxCases: 10,
		},
	}
}

// vulnerabilities holds a findings record: the entries of its list, which the key vulnerabilityID names.
func findingsRecord(subject fleetv1beta1.ObjectRef, entries ...map[string]any) evidence.Record {
	data, _ := json.Marshal(map[string]any{vulnerabilities: entries}) // strings and booleans cannot fail to marshal
	return evidence.Record{Name: "findings", Type: findingsType, Source: scannerSource, Subject: subject, Data: data}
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
			triagev1alpha1.LabelPlaybook:                "cves",
			triagev1alpha1.LabelCase:                    triagev1alpha1.CaseDigest("cves", c.Subject, c.FindingKey),
			triagev1alpha1.LabelSubject:                 cases.Ref(c.Subject).LabelValue(),
			fleetv1beta1.FindingLabelPrefix + idField:   cve1,
			fleetv1beta1.FindingLabelPrefix + pathField: fleetv1beta1.LabelValue(long),
		}, got)
	}
	require.NotEqual(t, long, fleetv1beta1.LabelValue(long))
	require.Equal(t, 1, strings.Count(out.String(), "_internal"), out.String())
}
