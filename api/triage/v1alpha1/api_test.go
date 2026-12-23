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

package v1alpha1_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	v1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/testenv"
)

// These specs check the schema of the triage plane's records against an API server with the CRDs of
// config/crd/bases. No controller runs: the specs read back what the API server stored.

var (
	ctx = context.Background()
	// k8sClient reads and writes through the API server, without a cache.
	k8sClient client.Client
	// nameCounter numbers the objects that the specs create.
	nameCounter atomic.Int64
)

func TestTriageRecords(t *testing.T) {
	RegisterFailHandler(Fail)

	RunSpecs(t, "Triage Records Suite")
}

var _ = BeforeSuite(func() {
	cfg := testenv.StartAPIServer()
	scheme := runtime.NewScheme()
	Expect(corev1.AddToScheme(scheme)).To(Succeed())
	Expect(v1alpha1.AddToScheme(scheme)).To(Succeed())
	var err error
	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme})
	Expect(err).NotTo(HaveOccurred())
})

// apiName returns a name that no other spec uses, and that every kind accepts.
func apiName(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, nameCounter.Add(1))
}

// createObject creates obj, and deletes it when the spec ends.
func createObject(obj client.Object) {
	GinkgoHelper()
	Expect(k8sClient.Create(ctx, obj)).To(Succeed())
	DeferCleanup(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed())
	})
}

// refusedWith matches the error of a request that the API server refused as invalid, and whose message holds each of
// parts.
func refusedWith(parts ...string) types.GomegaMatcher {
	matchers := make([]types.GomegaMatcher, 0, 1+len(parts))
	matchers = append(matchers, Satisfy(apierrors.IsInvalid))
	for _, part := range parts {
		matchers = append(matchers, MatchError(ContainSubstring(part)))
	}
	return And(matchers...)
}

// fromYAML reads doc into obj, refusing a field that obj doesn't know.
func fromYAML(doc string, obj any) {
	GinkgoHelper()
	Expect(yaml.UnmarshalStrict([]byte(doc), obj)).To(Succeed())
}

// The design's examples, with what it shortens filled in.
const (
	designInvestigation = `
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Investigation
metadata:
  name: cve-2026-0001
  namespace: soc
spec:
  playbookRef: {name: container-cves}
  matchConditions:
  - name: this-cve
    expression: case.finding.vulnerabilityID == "CVE-2026-0001"
  trigger:
    type: Once
  state: Enabled
  maxCases: 50
  context: |
    Only images that serve HTTP/2 are affected.
`
	designAssessment = `
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Assessment
metadata:
  name: container-cves-3f9c8a12
  labels:
    triage.vexplain.bedag.ch/playbook: container-cves
    triage.vexplain.bedag.ch/outcome: Pass
    triage.vexplain.bedag.ch/case: 3f9c8a12
    triage.vexplain.bedag.ch/subject: 5284d4bc
    finding.vexplain.bedag.ch/vulnerabilityID: CVE-2026-0001
spec:
  playbookRef: {name: container-cves}
  subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11"}
  findingKey: {vulnerabilityID: CVE-2026-0001, packageID: "pkg:deb/debian/libbrotli1@1.0.9"}
status:
  observedGeneration: 1
  attempt: 1
  task: {id: task-1, contextID: context-1}
  startTime: "2026-12-04T09:10:00Z"
  completionTime: "2026-12-04T09:12:00Z"
  investigationRef: {namespace: soc, name: cve-2026-0001, uid: 6f1d1a52-2c1b-4f0e-9a43-6b1c1d2e3f40}
  inputHash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  proposal:
    outcome: Pass
    message: "libbrotli1 1.0.9-2+deb12u2 holds the fix for CVE-2026-0001"
    summary: "The image installs the fixed version of libbrotli1."
    claims:
    - text: "The image installs libbrotli1 1.0.9-2+deb12u2 on Debian 12."
      evidenceIDs: [ev-1]
    remediation: "None needed."
    properties: {vex.status: not_affected, vex.justification: vulnerable_code_not_present}
  verdict:
    name: cve-2026-0001-fixed-in-bookworm
    outcome: Pass
    message: "Checked against Debian's advisory: 1.0.9-2+deb12u2 holds the fix."
    properties: {vex.status: not_affected, vex.justification: vulnerable_code_not_present}
  agentProfile: default
  model: model-a
  usage: {steps: 5, inputTokens: 14200, outputTokens: 1850, durationSeconds: 42}
`
	designVerdict = `
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Verdict
metadata:
  name: cve-2026-0001-fixed-in-bookworm
spec:
  assessmentSelector:
    matchLabels:
      triage.vexplain.bedag.ch/playbook: container-cves
      triage.vexplain.bedag.ch/outcome: Pass
      finding.vexplain.bedag.ch/vulnerabilityID: CVE-2026-0001
  outcome: Pass
  message: "Checked against Debian's advisory: 1.0.9-2+deb12u2 holds the fix."
  properties: {vex.status: not_affected, vex.justification: vulnerable_code_not_present}
status:
  observedGeneration: 1
  assessments: {selected: 212, inForce: 209, overruled: 0}
`
)

// assessment returns an Assessment of the design's case, under a name of its own.
func assessment() *v1alpha1.Assessment {
	return &v1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: apiName("container-cves")},
		Spec: v1alpha1.AssessmentSpec{
			PlaybookRef: v1alpha1.PlaybookReference{Name: "container-cves"},
			Subject:     image,
			FindingKey:  finding,
		},
	}
}

// investigation returns an Investigation of the container-cves playbook in the namespace default, with spec's other
// fields.
func investigation(spec v1alpha1.InvestigationSpec) *v1alpha1.Investigation {
	spec.PlaybookRef = v1alpha1.PlaybookReference{Name: "container-cves"}
	spec.MaxCases = 10
	return &v1alpha1.Investigation{
		ObjectMeta: metav1.ObjectMeta{Name: apiName("investigation"), Namespace: "default"},
		Spec:       spec,
	}
}

// verdictWithSelector returns a Verdict, as unstructured, whose assessmentSelector is selector: a typed one would drop
// an empty matchLabels before it reaches the API server.
func verdictWithSelector(selector map[string]any) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": v1alpha1.SchemeGroupVersion.String(),
		"kind":       "Verdict",
		"metadata":   map[string]any{"name": apiName("verdict")},
		"spec": map[string]any{
			"assessmentSelector": selector,
			"outcome":            "Pass",
			"message":            "Checked.",
		},
	}}
	return obj
}

var _ = Describe("The triage plane's records", func() {
	It("takes the three examples of the design", func() {
		createObject(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "soc"}})

		var inv v1alpha1.Investigation
		fromYAML(designInvestigation, &inv)
		want := inv.Spec.DeepCopy()
		createObject(&inv)
		var gotInv v1alpha1.Investigation
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(&inv), &gotInv)).To(Succeed())
		Expect(gotInv.Spec).To(Equal(*want))

		var a v1alpha1.Assessment
		fromYAML(designAssessment, &a)
		status := a.Status.DeepCopy()
		createObject(&a)
		a.Status = *status
		Expect(k8sClient.Status().Update(ctx, &a)).To(Succeed())
		var gotA v1alpha1.Assessment
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(&a), &gotA)).To(Succeed())
		Expect(gotA.Spec.FindingKey).To(HaveKeyWithValue(packageID, libbrotli))
		Expect(gotA.Status).To(Equal(*status))

		var v v1alpha1.Verdict
		fromYAML(designVerdict, &v)
		vStatus := v.Status.DeepCopy()
		createObject(&v)
		v.Status = *vStatus
		Expect(k8sClient.Status().Update(ctx, &v)).To(Succeed())
		var gotV v1alpha1.Verdict
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(&v), &gotV)).To(Succeed())
		Expect(gotV.Status).To(Equal(*vStatus))
		Expect(gotV.Status.Assessments.Overruled).To(Equal(ptr.To[int32](0)))
	})

	It("keeps who has taken a case, and refuses an empty name", func() {
		obj := assessment()
		createObject(obj)
		obj.Status.TakenBy = ptr.To("jane@example.ch")
		Expect(k8sClient.Status().Update(ctx, obj)).To(Succeed())
		var got v1alpha1.Assessment
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), &got)).To(Succeed())
		Expect(got.Status.TakenBy).To(Equal(ptr.To("jane@example.ch")))
		got.Status.TakenBy = ptr.To("")
		Expect(k8sClient.Status().Update(ctx, &got)).To(refusedWith("status.takenBy"))
	})

	DescribeTable("refuses a Verdict whose selector is empty",
		func(selector map[string]any) {
			Expect(k8sClient.Create(ctx, verdictWithSelector(selector))).To(
				refusedWith("spec.assessmentSelector", "a selector names at least one label"))
		},
		Entry("{}", map[string]any{}),
		Entry("matchLabels: {}", map[string]any{"matchLabels": map[string]any{}}),
	)

	It("refuses an Investigation's empty result selector and takes one with a label or none", func() {
		empty := investigation(v1alpha1.InvestigationSpec{ResultSelector: &metav1.LabelSelector{}})
		Expect(k8sClient.Create(ctx, empty)).To(
			refusedWith("spec.resultSelector", "a selector names at least one label"))
		// Unstructured, since a typed matchLabels that is empty never reaches the API server.
		fields, err := runtime.DefaultUnstructuredConverter.ToUnstructured(
			investigation(v1alpha1.InvestigationSpec{ResultSelector: &metav1.LabelSelector{}}))
		Expect(err).NotTo(HaveOccurred())
		emptyLabels := &unstructured.Unstructured{Object: fields}
		Expect(unstructured.SetNestedMap(emptyLabels.Object, map[string]any{}, "spec", "resultSelector", "matchLabels")).
			To(Succeed())
		emptyLabels.SetAPIVersion(v1alpha1.SchemeGroupVersion.String())
		emptyLabels.SetKind("Investigation")
		Expect(k8sClient.Create(ctx, emptyLabels)).To(
			refusedWith("spec.resultSelector", "a selector names at least one label"))
		createObject(investigation(v1alpha1.InvestigationSpec{ResultSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"fleet.vexplain.bedag.ch/cluster": "prod"}}}))
		createObject(investigation(v1alpha1.InvestigationSpec{}))
	})

	It("refuses a change of an Assessment's spec", func() {
		obj := assessment()
		createObject(obj)
		obj.Spec.FindingKey = map[string]string{vulnerabilityID: "CVE-2026-0002"}
		Expect(k8sClient.Update(ctx, obj)).To(refusedWith("spec", "an Assessment's spec never changes"))
	})

	It("refuses a status with a proposal and a no-verdict", func() {
		obj := assessment()
		createObject(obj)
		obj.Status.Proposal = &v1alpha1.Proposal{Outcome: v1alpha1.OutcomeFail, Message: "Affected.", Summary: "Affected."}
		obj.Status.NoVerdict = &v1alpha1.NoVerdict{Reason: v1alpha1.NoVerdictGaveUp, Message: "Gave up."}
		Expect(k8sClient.Status().Update(ctx, obj)).To(
			refusedWith("status", "a status holds a proposal or a noVerdict, not both"))
	})

	It("refuses a schedule without the trigger Schedule", func() {
		once := investigation(v1alpha1.InvestigationSpec{Trigger: &v1alpha1.InvestigationTrigger{
			Type: v1alpha1.TriggerOnce, Schedule: ptr.To("0 6 * * *")}})
		Expect(k8sClient.Create(ctx, once)).To(
			refusedWith("spec.trigger", "a schedule is set with the trigger Schedule, and only with it"))
		bare := investigation(v1alpha1.InvestigationSpec{Trigger: &v1alpha1.InvestigationTrigger{
			Type: v1alpha1.TriggerSchedule}})
		Expect(k8sClient.Create(ctx, bare)).To(
			refusedWith("spec.trigger", "a schedule is set with the trigger Schedule, and only with it"))
		createObject(investigation(v1alpha1.InvestigationSpec{Trigger: &v1alpha1.InvestigationTrigger{
			Type: v1alpha1.TriggerSchedule, Schedule: ptr.To("0 6 * * *")}}))
	})

	It("refuses a change of an Investigation's context", func() {
		obj := investigation(v1alpha1.InvestigationSpec{
			MatchConditions: []configv1alpha1.MatchCondition{{Name: "open", Expression: "case.results.warn > 0"}},
			Context:         ptr.To("Only images that serve HTTP/2 are affected."),
		})
		createObject(obj)

		changed := obj.DeepCopy()
		changed.Spec.Context = ptr.To("Every image is affected.")
		Expect(k8sClient.Update(ctx, changed)).To(refusedWith("spec", "context is immutable"))
		removed := obj.DeepCopy()
		removed.Spec.Context = nil
		Expect(k8sClient.Update(ctx, removed)).To(refusedWith("spec", "context is immutable"))

		disabled := obj.DeepCopy()
		disabled.Spec.State = ptr.To(v1alpha1.InvestigationDisabled)
		Expect(k8sClient.Update(ctx, disabled)).To(Succeed(), "the rest of the spec may change")
	})
})
