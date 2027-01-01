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
	"context"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	testingclock "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/controller/hub/triage"
)

const (
	// vulnerabilityLabel is the label of an Assessment that holds its finding's vulnerability.
	vulnerabilityLabel = fleetv1beta1.FindingLabelPrefix + idField
	// checked is the message of a Verdict, and checkedAgain that of an edited one.
	checked      = "Checked against the advisory."
	checkedAgain = "Checked against the advisory again."
)

// keyOf is the key of the finding of the vulnerability.
func keyOf(vulnerability string) map[string]string { return map[string]string{idField: vulnerability} }

// judgedStatus is the status of a case that the agent judged on the evidence of the hash: its proposal's outcome, or
// a no-verdict for "".
func judgedStatus(hash string, outcome triagev1alpha1.Outcome) triagev1alpha1.AssessmentStatus {
	st := triagev1alpha1.AssessmentStatus{Attempt: ptr.To[int32](1), InputHash: &hash,
		Conditions: []metav1.Condition{{Type: configv1beta1.ConditionReady, Status: metav1.ConditionTrue,
			Reason: triagev1alpha1.ReasonJudged, Message: judgedMessage, LastTransitionTime: metav1.Now()}}}
	if outcome == "" {
		st.NoVerdict = &triagev1alpha1.NoVerdict{Reason: triagev1alpha1.NoVerdictGaveUp, Message: nothingToGoOn}
	} else {
		st.Proposal = &triagev1alpha1.Proposal{Outcome: outcome, Message: proposedMessage, Summary: "What it found."}
	}
	return st
}

// judgedCase creates the Assessment of the image's case of the vulnerability, labelled as the controller labels it,
// which the agent judged with the outcome on the scene's evidence now, and returns its name.
func (s *scene) judgedCase(image, vulnerability string, outcome triagev1alpha1.Outcome) string {
	GinkgoHelper()
	subject := triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: image}
	c := cases.Case{Playbook: s.playbook, Subject: subject, FindingKey: keyOf(vulnerability)}
	a := &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: c.Name(), Labels: triage.Labeller()(ctx, c)},
		Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: s.playbook},
			Subject: subject, FindingKey: c.FindingKey},
	}
	Expect(k8sClient.Create(ctx, a)).To(Succeed())
	hash := s.hashOf(c)
	Eventually(func(g Gomega) {
		got := assessment(g, a.Name)
		got.Status = judgedStatus(hash, outcome)
		g.Expect(k8sClient.Status().Update(ctx, got)).To(Succeed())
	}, waiting, polling).Should(Succeed())
	return a.Name
}

// hashOf is the input hash that get_case gives the case on the scene's evidence now.
func (s *scene) hashOf(c cases.Case) string {
	GinkgoHelper()
	include := make([]configv1beta1.TriageEvidenceType, 0, len(s.types))
	for _, t := range s.types {
		include = append(include, configv1beta1.TriageEvidenceType{Type: t})
	}
	records, err := cases.Included(ctx, s.fake, include, c)
	Expect(err).NotTo(HaveOccurred())
	hash, err := cases.InputHash(c.FindingKey, records)
	Expect(err).NotTo(HaveOccurred())
	return hash
}

// verdict creates a Verdict of the outcome that selects the scene's Assessments that carry the labels.
func (s *scene) verdict(outcome triagev1alpha1.Outcome, labels map[string]string) *triagev1alpha1.Verdict {
	GinkgoHelper()
	matchLabels := map[string]string{triagev1alpha1.LabelPlaybook: s.playbook}
	maps.Copy(matchLabels, labels)
	v := &triagev1alpha1.Verdict{
		ObjectMeta: metav1.ObjectMeta{Name: apiName("verdict")},
		Spec: triagev1alpha1.VerdictSpec{AssessmentSelector: metav1.LabelSelector{MatchLabels: matchLabels},
			Outcome: outcome, Message: checked},
	}
	createObject(v)
	return v
}

// inForce returns the InForce condition of the Assessment.
func inForce(a *triagev1alpha1.Assessment) *metav1.Condition {
	return meta.FindStatusCondition(a.Status.Conditions, triagev1alpha1.ConditionInForce)
}

// countsAs waits until the Assessment's InForce has the reason, and status.verdict is verdict: InForce is True for a
// reason that makes something count, and False for any other.
func countsAs(name, reason string, verdict *triagev1alpha1.DecidingVerdict) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		a := assessment(g, name)
		checkInForce(g, a, reason, verdict)
	}, waiting, polling).Should(Succeed())
}

// checkInForce checks the Assessment's InForce reason, its status, and status.verdict.
func checkInForce(g Gomega, a *triagev1alpha1.Assessment, reason string, verdict *triagev1alpha1.DecidingVerdict) {
	GinkgoHelper()
	c := inForce(a)
	g.Expect(c).NotTo(BeNil(), a.Name)
	g.Expect(c.Reason).To(Equal(reason), a.Name)
	want := metav1.ConditionFalse
	if reason == triagev1alpha1.ReasonVerdict || reason == triagev1alpha1.ReasonProposedFail {
		want = metav1.ConditionTrue
	}
	g.Expect(c.Status).To(Equal(want), a.Name)
	g.Expect(c.ObservedGeneration).To(Equal(a.Generation), a.Name)
	g.Expect(a.Status.Verdict).To(Equal(verdict), a.Name)
}

// decidedBy is what an Assessment that the Verdict decides says of it.
func decidedBy(v *triagev1alpha1.Verdict, outcome triagev1alpha1.Outcome) *triagev1alpha1.DecidingVerdict {
	return &triagev1alpha1.DecidingVerdict{Name: v.Name, Outcome: outcome, Message: v.Spec.Message}
}

// verdictCounts waits until the Verdict's status has seen its generation, is Ready, and counts its Assessments so.
func verdictCounts(v *triagev1alpha1.Verdict, selected, inForce, overruled, conflicting int32) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		var got triagev1alpha1.Verdict
		g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(v), &got)).To(Succeed())
		g.Expect(got.Status.ObservedGeneration).To(HaveValue(Equal(got.Generation)))
		ready := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady)
		g.Expect(ready).NotTo(BeNil())
		g.Expect(ready.Status).To(Equal(metav1.ConditionTrue))
		g.Expect(got.Status.Assessments).To(Equal(&triagev1alpha1.VerdictAssessments{Selected: &selected, InForce: &inForce,
			Overruled: &overruled, Conflicting: &conflicting}))
	}, waiting, polling).Should(Succeed())
}

// changed tells the controller that the image's records changed.
func changed(image string) {
	GinkgoHelper()
	Eventually(recordChanges, waiting).Should(BeSent(imageRef(image).LabelValue()))
}

var _ = Describe("Verdicts", func() {
	It("decides every Assessment that its selector matches", func() {
		s := newScene(nil, sbomType)
		var selected, others []string
		for i, image := range []string{"i1", "i2", "i3", "i4", "i5"} {
			s.record(sbomType, image, `{"packages":["`+image+`"]}`)
			if i < 3 {
				selected = append(selected, s.judgedCase(image, cve1, outcomePass))
			} else {
				others = append(others, s.judgedCase(image, cve2, outcomePass))
			}
		}
		for _, name := range append(selected, others...) {
			countsAs(name, triagev1alpha1.ReasonAwaitingVerdict, nil)
		}

		v := s.verdict(outcomePass, map[string]string{vulnerabilityLabel: cve1})

		for _, name := range selected {
			countsAs(name, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
		}
		verdictCounts(v, 3, 3, 0, 0)
		for _, name := range others {
			countsAs(name, triagev1alpha1.ReasonAwaitingVerdict, nil)
		}
	})

	It("counts what it overrules", func() {
		s := newScene(nil, sbomType)
		names := make([]string, 0, 3)
		for image, outcome := range map[string]triagev1alpha1.Outcome{"a": outcomePass, "b": outcomePass, "c": outcomeFail} {
			s.record(sbomType, image, `{"packages":["`+image+`"]}`)
			names = append(names, s.judgedCase(image, cve1, outcome))
		}

		v := s.verdict(outcomePass, map[string]string{vulnerabilityLabel: cve1})

		for _, name := range names {
			countsAs(name, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
		}
		verdictCounts(v, 3, 3, 1, 0)
		Eventually(func(g Gomega) {
			g.Expect(inForce(assessment(g, s.caseName("c", keyOf(cve1)))).Message).To(ContainSubstring("overrules"))
		}, waiting, polling).Should(Succeed())
	})

	It("decides an Assessment that matches later", func() {
		s := newScene(nil, sbomType)
		v := s.verdict(outcomeSkip, map[string]string{vulnerabilityLabel: cve1})
		verdictCounts(v, 0, 0, 0, 0)

		s.record(sbomType, "a", `{"packages":["a"]}`)
		name := s.judgedCase("a", cve1, outcomeFail)

		countsAs(name, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomeSkip))
		verdictCounts(v, 1, 1, 1, 0)
	})

	It("reports a conflict on both Verdicts", func() {
		s := newScene(nil, sbomType)
		s.record(sbomType, "a", `{"packages":["a"]}`)
		name := s.judgedCase("a", cve1, outcomePass)

		passing := s.verdict(outcomePass, map[string]string{vulnerabilityLabel: cve1})
		failing := s.verdict(outcomeFail, map[string]string{vulnerabilityLabel: cve1})

		countsAs(name, triagev1alpha1.ReasonVerdict, decidedBy(failing, outcomeFail))
		verdictCounts(passing, 1, 0, 0, 1)
		verdictCounts(failing, 1, 1, 1, 1)
		Expect(inForce(assessment(Default, name)).Message).To(ContainSubstring(passing.Name))
	})

	It("supersedes an Assessment when its evidence changes, and counts it again when the evidence is back", func() {
		s := newScene(nil, sbomType)
		s.record(sbomType, "a", `{"packages":["a"]}`)
		s.record(sbomType, "b", `{"packages":["b"]}`)
		failing := s.judgedCase("a", cve1, outcomeFail)
		passing := s.judgedCase("b", cve1, outcomePass)
		v := s.verdict(outcomePass, map[string]string{triagev1alpha1.LabelOutcome: string(outcomePass)})
		countsAs(failing, triagev1alpha1.ReasonProposedFail, nil)
		countsAs(passing, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
		verdictCounts(v, 1, 1, 0, 0)

		By("changing both images' records")
		s.reset()
		s.record(sbomType, "a", `{"packages":["a","another"]}`)
		s.record(sbomType, "b", `{"packages":["b","another"]}`)
		changed("a")
		changed("b")
		countsAs(failing, triagev1alpha1.ReasonSuperseded, nil)
		countsAs(passing, triagev1alpha1.ReasonSuperseded, nil)
		verdictCounts(v, 1, 0, 0, 0)

		By("putting the records back")
		s.reset()
		s.record(sbomType, "a", `{"packages":["a"]}`)
		s.record(sbomType, "b", `{"packages":["b"]}`)
		changed("a")
		changed("b")
		countsAs(failing, triagev1alpha1.ReasonProposedFail, nil)
		countsAs(passing, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
		verdictCounts(v, 1, 1, 0, 0)
	})

	It("decides a playbook's Assessments again when its triage section changes", func() {
		s := newScene(nil, sbomType)
		s.record(sbomType, "a", `{"packages":["a"]}`)
		name := s.judgedCase("a", cve1, outcomePass)
		v := s.verdict(outcomePass, map[string]string{vulnerabilityLabel: cve1})
		countsAs(name, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
		before := assessment(Default, name).Status

		editPlaybook := func(edit func(*configv1beta1.Playbook)) {
			GinkgoHelper()
			Eventually(func(g Gomega) {
				var pb configv1beta1.Playbook
				g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: s.playbook}, &pb)).To(Succeed())
				edit(&pb)
				g.Expect(k8sClient.Update(ctx, &pb)).To(Succeed())
			}, waiting, polling).Should(Succeed())
		}

		By("editing the playbook outside its triage section")
		editPlaybook(func(pb *configv1beta1.Playbook) {
			pb.Spec.Rules = append(pb.Spec.Rules, configv1beta1.PlaybookRule{Rule: "another-rule"})
		})
		Consistently(func(g Gomega) {
			g.Expect(assessment(g, name).Status).To(Equal(before))
		}, 2*time.Second, polling).Should(Succeed())

		By("including one more type, whose record the case's hash doesn't cover")
		s.fake.Serve(findingsType, evidence.Type{Subjects: []schema.GroupKind{{Group: subjectGroup, Kind: subjectKind}}})
		s.record(findingsType, "a", `{"vulnerabilities":[]}`)
		editPlaybook(func(pb *configv1beta1.Playbook) {
			pb.Spec.Triage.Evidence.Include = append(pb.Spec.Triage.Evidence.Include,
				configv1beta1.TriageEvidenceType{Type: findingsType})
		})
		countsAs(name, triagev1alpha1.ReasonSuperseded, nil)
		Expect(inForce(assessment(Default, name)).Message).To(ContainSubstring("changed"))
	})

	It("counts an Assessment again when a collector is back, though no record changed", func() {
		s := newScene(nil, sbomType)
		s.record(sbomType, "a", `{"packages":["a"]}`)
		name := s.judgedCase("a", cve1, outcomePass)
		v := s.verdict(outcomePass, map[string]string{vulnerabilityLabel: cve1})
		countsAs(name, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))

		s.reset()
		changed("a")
		countsAs(name, triagev1alpha1.ReasonSuperseded, nil)

		s.reset()
		s.record(sbomType, "a", `{"packages":["a"]}`)
		Eventually(recordChanges, waiting).Should(BeSent(""))
		countsAs(name, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
	})

	It("refuses to count while an included record is stale", func() {
		s := newScene(nil, sbomType)
		s.record(sbomType, "a", `{"packages":["a"]}`)
		name := s.judgedCase("a", cve1, outcomePass)
		v := s.verdict(outcomePass, map[string]string{vulnerabilityLabel: cve1})
		countsAs(name, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))

		// The same data, but stale: the hash would be the same, and still nothing counts.
		s.reset()
		since := time.Now().Add(-time.Hour)
		s.fake.Put(evidence.Record{Name: "a", Type: sbomType, Source: scannerSource, Subject: imageRef("a"), Time: since,
			StaleSince: &since, Data: json.RawMessage(`{"packages":["a"]}`)})
		changed("a")
		countsAs(name, triagev1alpha1.ReasonSuperseded, nil)
		Expect(inForce(assessment(Default, name)).Message).To(ContainSubstring("stale"))

		s.reset()
		s.record(sbomType, "a", `{"packages":["a"]}`)
		changed("a")
		countsAs(name, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
	})

	It("writes the status of a Verdict whose selector's error is longer than a condition's message may be", func() {
		// A label value of 40000 characters is no label value, and the error quotes it in full.
		v := &triagev1alpha1.Verdict{
			ObjectMeta: metav1.ObjectMeta{Name: apiName("verdict")},
			Spec: triagev1alpha1.VerdictSpec{AssessmentSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{vulnerabilityLabel: strings.Repeat("x", 40000)}},
				Outcome: outcomePass, Message: checked},
		}
		createObject(v)

		Eventually(func(g Gomega) {
			var got triagev1alpha1.Verdict
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(v), &got)).To(Succeed())
			g.Expect(got.Status.ObservedGeneration).To(HaveValue(Equal(got.Generation)))
			ready := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(ready.Reason).To(Equal(configv1beta1.ReasonInvalid))
			g.Expect(ready.Message).To(HavePrefix("The selector selects nothing"))
			g.Expect(utf8.RuneCountInString(ready.Message)).To(BeNumerically("<=", triage.MaxMessageChars))
		}, waiting, polling).Should(Succeed())
	})
})

// unreadable is an evidence reader whose reads of records fail while it is told to.
type unreadable struct {
	*evidence.Fake
	failing atomic.Bool
}

func (u *unreadable) Records(ctx context.Context, evidenceType string, subject fleetv1beta1.ObjectRef) (
	[]evidence.Record, error) {
	if u.failing.Load() {
		return nil, errors.New("the hub API server doesn't answer")
	}
	return u.Fake.Records(ctx, evidenceType, subject)
}

// verdictWorld is the Assessment and Verdict reconcilers over a fake API server, which stands for the cluster's API
// server and the manager's cache alike, with Assessments of the vulnerability cve1 that the agent judged on the evidence
// that the controller reads now.
type verdictWorld struct {
	c           client.WithWatch
	assessments reconcile.Reconciler
	verdicts    reconcile.Reconciler
	evidence    *unreadable
	hubDown     atomic.Bool       // the hub API server, which holds the ledger, doesn't answer
	names       map[string]string // the Assessments' names, by image
}

// newVerdictWorld returns a world with an Assessment of each image, which proposes the outcome, and whose playbook
// includes the image's SBOM.
func newVerdictWorld(t *testing.T, proposed map[string]triagev1alpha1.Outcome) *verdictWorld {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		configv1alpha1.AddToScheme, configv1beta1.AddToScheme, triagev1alpha1.AddToScheme, fleetv1alpha1.AddToScheme, fleetv1beta1.AddToScheme,
	} {
		require.NoError(t, add(scheme))
	}
	w := &verdictWorld{names: map[string]string{}, evidence: &unreadable{Fake: &evidence.Fake{}}}
	w.evidence.Serve(sbomType, evidence.Type{Subjects: []schema.GroupKind{{Group: subjectGroup, Kind: subjectKind}}})
	pb := triagePlaybook(playbookName)
	include := []configv1beta1.TriageEvidenceType{{Type: sbomType}}
	pb.Spec.Triage.Evidence = &configv1beta1.TriageEvidence{Include: include}
	objects := make([]client.Object, 0, 1+len(proposed))
	objects = append(objects, pb)
	for image, outcome := range proposed {
		subject := triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: image}
		c := cases.Case{Playbook: playbookName, Subject: subject, FindingKey: keyOf(cve1)}
		w.evidence.Put(evidence.Record{Name: image, Type: sbomType, Source: scannerSource, Subject: imageRef(image),
			Time: time.Now(), Data: json.RawMessage(`{"packages":["` + image + `"]}`)})
		records, err := cases.Included(t.Context(), w.evidence, include, c)
		require.NoError(t, err)
		hash, err := cases.InputHash(c.FindingKey, records)
		require.NoError(t, err)
		labels := triage.Labeller()(t.Context(), c)
		labels[triagev1alpha1.LabelOutcome] = string(outcome)
		w.names[image] = c.Name()
		objects = append(objects, &triagev1alpha1.Assessment{
			ObjectMeta: metav1.ObjectMeta{Name: c.Name(), Labels: labels},
			Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbookName},
				Subject: subject, FindingKey: c.FindingKey},
			Status: judgedStatus(hash, outcome),
		})
	}
	w.c = fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).
		WithStatusSubresource(&triagev1alpha1.Assessment{}, &triagev1alpha1.Verdict{}).
		WithIndex(&triagev1alpha1.Assessment{}, triage.VerdictIndex, triage.DecidingVerdictOf).Build()
	hub := interceptor.NewClient(w.c, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if w.hubDown.Load() {
				return errors.New("the hub API server doesn't answer")
			}
			return c.List(ctx, list, opts...)
		},
	})
	w.assessments = triage.NewAssessmentReconciler(w.c, triage.Options{
		Hub: hub, Evidence: w.evidence, Ledger: ledger.NewMemory(), A2A: &fakeRunner{},
		OperatorNamespace: operatorNamespace, Clock: testingclock.NewFakeClock(time.Now()),
	}, func(string) {})
	w.verdicts = triage.NewVerdictReconciler(w.c)
	return w
}

// sees is the Verdict controller's reconcile of the Verdict of the name, which writes the generation that it has seen.
func (w *verdictWorld) sees(t *testing.T, name string) {
	t.Helper()
	_, err := w.verdicts.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKey{Name: name}})
	require.NoError(t, err)
}

// pass is one pass of the controller over a change of a Verdict, whose objects are given: the Verdict's reconcile, and
// then the reconcile of each Assessment that the change asks for, and of no other.
func (w *verdictWorld) pass(t *testing.T, name string, verdicts ...client.Object) {
	t.Helper()
	w.sees(t, name)
	for _, req := range triage.AssessmentsOfVerdicts(w.assessments, verdicts...) {
		_, err := w.assessments.Reconcile(t.Context(), req)
		require.NoError(t, err)
	}
}

// look is one reconcile of the Assessment of the image.
func (w *verdictWorld) look(t *testing.T, image string) error {
	t.Helper()
	_, err := w.assessments.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKey{Name: w.names[image]}})
	return err
}

// edit writes the Verdict's change, with the generation that the API server gives it, which the controller hasn't seen.
func (w *verdictWorld) edit(t *testing.T, v *triagev1alpha1.Verdict) {
	t.Helper()
	v.Generation++ // the fake API server leaves the generation as it is given
	require.NoError(t, w.c.Update(t.Context(), v))
}

// get reads the Assessment of the image.
func (w *verdictWorld) get(t *testing.T, image string) *triagev1alpha1.Assessment {
	t.Helper()
	var a triagev1alpha1.Assessment
	require.NoError(t, w.c.Get(t.Context(), client.ObjectKey{Name: w.names[image]}, &a))
	return &a
}

// verdict reads the Verdict of the name.
func (w *verdictWorld) verdict(t *testing.T, name string) *triagev1alpha1.Verdict {
	t.Helper()
	var v triagev1alpha1.Verdict
	require.NoError(t, w.c.Get(t.Context(), client.ObjectKey{Name: name}, &v))
	return &v
}

// decides creates a Verdict of Pass over every Assessment of cve1, and makes one pass over it.
func (w *verdictWorld) decides(t *testing.T) *triagev1alpha1.Verdict {
	t.Helper()
	return w.decidesAs(t, "fixed-in-bookworm", outcomePass)
}

// decidesAs creates a Verdict of the name and outcome over every Assessment of cve1, and makes one pass over it.
func (w *verdictWorld) decidesAs(t *testing.T, name string, outcome triagev1alpha1.Outcome) *triagev1alpha1.Verdict {
	t.Helper()
	v := w.creates(t, name, outcome)
	w.pass(t, v.Name, v)
	return w.verdict(t, v.Name)
}

// creates creates a Verdict of the name and outcome over every Assessment of cve1, which the controller hasn't seen.
func (w *verdictWorld) creates(t *testing.T, name string, outcome triagev1alpha1.Outcome) *triagev1alpha1.Verdict {
	t.Helper()
	v := &triagev1alpha1.Verdict{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: triagev1alpha1.VerdictSpec{AssessmentSelector: metav1.LabelSelector{MatchLabels: map[string]string{
			triagev1alpha1.LabelPlaybook: playbookName, vulnerabilityLabel: cve1}},
			Outcome: outcome, Message: checked},
	}
	require.NoError(t, w.c.Create(t.Context(), v))
	return v
}

// requireInForce checks the Assessment of the image as checkInForce does.
func (w *verdictWorld) requireInForce(t *testing.T, image, reason string, verdict *triagev1alpha1.DecidingVerdict) {
	t.Helper()
	checkInForce(NewWithT(t), w.get(t, image), reason, verdict)
}

// requireCounts checks the Verdict's counts.
func (w *verdictWorld) requireCounts(t *testing.T, name string, selected, inForce, overruled, conflicting int32) {
	t.Helper()
	require.Equal(t, &triagev1alpha1.VerdictAssessments{Selected: &selected, InForce: &inForce, Overruled: &overruled,
		Conflicting: &conflicting}, w.verdict(t, name).Status.Assessments)
}

func TestNarrowingASelectorTakesTheDecisionBack(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomePass, "b": outcomePass, "c": outcomeFail})
	v := w.decides(t)
	for _, image := range []string{"a", "b", "c"} {
		w.requireInForce(t, image, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
	}
	w.requireCounts(t, v.Name, 3, 3, 1, 0)

	// The selector gains the outcome label: the Verdict confirms the passes, and lets the proposed fail go. The change is
	// given as its new object alone, so that the Assessments that it decided are found by the index, not by the old
	// selector.
	v.Spec.AssessmentSelector.MatchLabels[triagev1alpha1.LabelOutcome] = string(outcomePass)
	require.NoError(t, w.c.Update(t.Context(), v))
	w.pass(t, v.Name, v)

	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
	w.requireInForce(t, "b", triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
	w.requireInForce(t, "c", triagev1alpha1.ReasonProposedFail, nil)
	w.requireCounts(t, v.Name, 2, 2, 0, 0)

	// Narrowed to none: nothing is left decided.
	v = w.verdict(t, v.Name)
	v.Spec.AssessmentSelector.MatchLabels[vulnerabilityLabel] = cve2
	require.NoError(t, w.c.Update(t.Context(), v))
	w.pass(t, v.Name, v)

	w.requireInForce(t, "a", triagev1alpha1.ReasonAwaitingVerdict, nil)
	w.requireInForce(t, "b", triagev1alpha1.ReasonAwaitingVerdict, nil)
	w.requireInForce(t, "c", triagev1alpha1.ReasonProposedFail, nil)
	w.requireCounts(t, v.Name, 0, 0, 0, 0)
}

func TestDeletingAVerdictLeavesNoPass(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{
		"a": outcomePass, "b": outcomePass, "c": outcomeFail, "d": outcomeSkip,
	})
	v := w.decides(t)
	for _, image := range []string{"a", "b", "c", "d"} {
		w.requireInForce(t, image, triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
	}

	require.NoError(t, w.c.Delete(t.Context(), v))
	w.pass(t, v.Name, v)

	w.requireInForce(t, "a", triagev1alpha1.ReasonAwaitingVerdict, nil)
	w.requireInForce(t, "b", triagev1alpha1.ReasonAwaitingVerdict, nil)
	w.requireInForce(t, "c", triagev1alpha1.ReasonProposedFail, nil)
	w.requireInForce(t, "d", triagev1alpha1.ReasonAwaitingVerdict, nil)
}

// A deleted Assessment counts nothing while it waits for its ledger to be released: the Pass of the Verdict that decided
// it goes at once, whether or not the hub answers, and whether or not that Verdict still exists.
func TestADeletedAssessmentCountsNothingWhileItsLedgerCantBeReleased(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomePass})
	v := w.decides(t)
	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
	require.Contains(t, w.get(t, "a").Finalizers, ledgerFinalizer)

	w.hubDown.Store(true)
	require.NoError(t, w.c.Delete(t.Context(), w.get(t, "a")))
	require.NoError(t, w.c.Delete(t.Context(), v))
	_, err := w.assessments.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKey{Name: w.names["a"]}})
	require.ErrorContains(t, err, "doesn't answer")

	a := w.get(t, "a")
	require.False(t, a.DeletionTimestamp.IsZero())
	require.Nil(t, inForce(a))
	require.Nil(t, a.Status.Verdict)
}

// Only an update of a Verdict that can change a decision wakes its Assessments: a new generation, the generation that
// the controller has seen, or a deletion. Its counts and its Ready message change none.
func TestOnlyAVerdictChangeThatCanDecideWakesItsAssessments(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomePass})
	before := w.decides(t)

	counts := before.DeepCopy()
	counts.Status.Assessments.Selected = ptr.To[int32](7)
	counts.Status.Conditions[0].Message = "The Verdict selects 7 Assessments, and decides 7."
	require.False(t, triage.VerdictUpdateDecides(before, counts))

	edited := before.DeepCopy()
	edited.Generation++
	require.True(t, triage.VerdictUpdateDecides(before, edited))

	seen := before.DeepCopy()
	seen.Status.ObservedGeneration = ptr.To(before.Generation + 1)
	require.True(t, triage.VerdictUpdateDecides(before, seen))

	deleting := before.DeepCopy()
	deleting.DeletionTimestamp = ptr.To(metav1.Now())
	require.True(t, triage.VerdictUpdateDecides(before, deleting))
}

// A Verdict counts as overruled every judged Assessment that it selects whose proposal differs from its outcome, also
// one that a more cautious Verdict decides.
func TestAVerdictThatLosesStillCountsWhatItOverrules(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomeFail, "b": outcomeFail})
	passing := w.decidesAs(t, "a-pass", outcomePass)
	failing := w.decidesAs(t, "z-fail", outcomeFail)
	w.pass(t, passing.Name, passing)

	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(failing, outcomeFail))
	w.requireCounts(t, passing.Name, 2, 0, 2, 2)
	w.requireCounts(t, failing.Name, 2, 2, 0, 2)
}

// While the evidence can't be read, a decision stays only where current evidence would give the same one: a deleted
// Verdict's pass doesn't wait for the hub, and the reconcile fails, to come back once it answers.
func TestAVerdictDeletedWhileTheEvidenceCantBeReadLeavesNoPass(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomePass, "b": outcomeFail})
	v := w.decides(t)
	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
	w.requireInForce(t, "b", triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))

	w.evidence.failing.Store(true)
	before := w.get(t, "a").Status
	require.Error(t, w.look(t, "a"))
	require.Equal(t, before, w.get(t, "a").Status, "a decision that the read couldn't change stays")

	require.NoError(t, w.c.Delete(t.Context(), v))
	for _, req := range triage.AssessmentsOfVerdicts(w.assessments, v) {
		_, err := w.assessments.Reconcile(t.Context(), req)
		require.Error(t, err)
	}
	for _, image := range []string{"a", "b"} {
		w.requireInForce(t, image, triagev1alpha1.ReasonSuperseded, nil)
		require.Contains(t, inForce(w.get(t, image)).Message, "can't be read")
	}

	w.evidence.failing.Store(false)
	require.NoError(t, w.look(t, "a"))
	require.NoError(t, w.look(t, "b"))
	w.requireInForce(t, "a", triagev1alpha1.ReasonAwaitingVerdict, nil)
	w.requireInForce(t, "b", triagev1alpha1.ReasonProposedFail, nil)
}

// While the controller hasn't seen an edit of the Fail Verdict that decides, the Pass of a Verdict that selects the
// case too isn't written, as it is less cautious than the fail that is written. Once the edit is seen, the Fail
// Verdict decides again, with its new message.
func TestAnUnseenEditKeepsAFailFromALessCautiousVerdict(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomeFail})
	w.decidesAs(t, "a-pass", outcomePass)
	failing := w.decidesAs(t, "z-fail", outcomeFail)
	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(failing, outcomeFail))
	before := w.get(t, "a").Status

	failing.Spec.Message = checkedAgain
	w.edit(t, failing)
	require.NoError(t, w.look(t, "a"))
	require.Equal(t, before, w.get(t, "a").Status)

	w.pass(t, failing.Name, failing)
	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(w.verdict(t, failing.Name), outcomeFail))
}

// The deciding Fail Verdict that an unseen edit takes out of the case's selector is read by the name that
// status.verdict holds, so another Verdict's Pass waits for that edit too; once it is seen, the Pass decides.
func TestAFailVerdictEditedAwayKeepsItsFailUntilTheEditIsSeen(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomeFail})
	passing := w.decidesAs(t, "a-pass", outcomePass)
	failing := w.decidesAs(t, "z-fail", outcomeFail)
	before := w.get(t, "a").Status

	failing.Spec.AssessmentSelector.MatchLabels[vulnerabilityLabel] = cve2
	w.edit(t, failing)
	require.NoError(t, w.look(t, "a"))
	require.Equal(t, before, w.get(t, "a").Status)

	w.pass(t, failing.Name, failing)
	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(passing, outcomePass))
}

// An unseen edit of the deciding Pass Verdict lets what counts without it show at once, as it is more cautious: the
// agent's fail, and a proposed pass that waits. Once the edit is seen, the Pass decides again.
func TestAnUnseenEditOfTheDecidingPassFallsBackAtOnce(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomeFail, "b": outcomePass})
	v := w.decides(t)

	v.Spec.Message = checkedAgain
	w.edit(t, v)
	require.NoError(t, w.look(t, "a"))
	require.NoError(t, w.look(t, "b"))
	w.requireInForce(t, "a", triagev1alpha1.ReasonProposedFail, nil)
	w.requireInForce(t, "b", triagev1alpha1.ReasonAwaitingVerdict, nil)

	w.pass(t, v.Name, v)
	v = w.verdict(t, v.Name)
	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
	w.requireInForce(t, "b", triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))
}

// A first decision, with no InForce yet, shows the agent's fail at once beside a Pass Verdict that the controller
// hasn't seen.
func TestAFirstDecisionShowsAProposedFailBesideAnUnseenPassVerdict(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomeFail})
	w.creates(t, "fixed-in-bookworm", outcomePass)
	require.Nil(t, inForce(w.get(t, "a")))

	require.NoError(t, w.look(t, "a"))
	w.requireInForce(t, "a", triagev1alpha1.ReasonProposedFail, nil)
}

// A first decision that a seen Pass Verdict would give isn't written while a Fail Verdict that selects the case too is
// unseen; once it is seen, the Fail Verdict decides.
func TestAFirstDecisionWaitsForAnUnseenFailVerdict(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomePass})
	w.creates(t, "a-pass", outcomePass)
	w.sees(t, "a-pass")
	failing := w.creates(t, "z-fail", outcomeFail)
	before := w.get(t, "a").Status

	require.NoError(t, w.look(t, "a"))
	require.Equal(t, before, w.get(t, "a").Status)

	w.pass(t, failing.Name, failing)
	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(w.verdict(t, failing.Name), outcomeFail))
}

// While the evidence can't be read, an unseen edit of the deciding Fail Verdict keeps its fail too: superseding the
// Assessment, which counts nothing, is less cautious, though what current evidence would give without the edited
// Verdict, another Verdict's pass, isn't what is written. The reconcile fails, to come back once the evidence can be
// read; then the edit, once seen, decides.
func TestAnUnseenEditKeepsAFailWhileTheEvidenceCantBeRead(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomeFail})
	w.decidesAs(t, "a-pass", outcomePass)
	failing := w.decidesAs(t, "z-fail", outcomeFail)
	before := w.get(t, "a").Status

	failing.Spec.Message = checkedAgain
	w.edit(t, failing)
	w.evidence.failing.Store(true)
	require.ErrorContains(t, w.look(t, "a"), "doesn't answer")
	require.Equal(t, before, w.get(t, "a").Status)

	w.evidence.failing.Store(false)
	w.pass(t, failing.Name, failing)
	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(w.verdict(t, failing.Name), outcomeFail))
}

// While the evidence can't be read, a pass that an unseen edit of its Verdict may take back is superseded at once, as
// counting nothing is more cautious, and the reconcile fails, to come back once the evidence can be read.
func TestAnUnseenEditSupersedesAPassWhileTheEvidenceCantBeRead(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomeFail})
	v := w.decides(t)
	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(v, outcomePass))

	v.Spec.Message = checkedAgain
	w.edit(t, v)
	w.evidence.failing.Store(true)
	require.ErrorContains(t, w.look(t, "a"), "doesn't answer")
	w.requireInForce(t, "a", triagev1alpha1.ReasonSuperseded, nil)
	require.Contains(t, inForce(w.get(t, "a")).Message, "can't be read")
}

// A Verdict that is being deleted restricts nothing, though the controller never sees its last generation: once the
// Fail Verdict that decided is being deleted, the Pass of the Verdict that selects the case too is written.
func TestAVerdictBeingDeletedRestrictsNothing(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomePass})
	passing := w.decidesAs(t, "a-pass", outcomePass)
	failing := w.decidesAs(t, "z-fail", outcomeFail)
	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(failing, outcomeFail))

	// A finalizer keeps the Verdict while it is deleted, at a generation that the controller doesn't see, as the API
	// server raises it when it marks the deletion.
	failing.Finalizers = []string{"example.com/keep"}
	w.edit(t, failing)
	require.NoError(t, w.c.Delete(t.Context(), failing))
	require.False(t, w.verdict(t, failing.Name).DeletionTimestamp.IsZero())
	w.pass(t, failing.Name, failing)

	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(passing, outcomePass))
}

// An Assessment whose evidence changed is superseded at once, also while an edit of the Fail Verdict that decides it is
// unseen, though a superseded case counts nothing, which is less cautious than the fail that is written.
func TestAnAssessmentWhoseEvidenceChangedIsSupersededWhileAVerdictIsUnseen(t *testing.T) {
	w := newVerdictWorld(t, map[string]triagev1alpha1.Outcome{"a": outcomePass})
	v := w.decidesAs(t, "z-fail", outcomeFail)
	w.requireInForce(t, "a", triagev1alpha1.ReasonVerdict, decidedBy(v, outcomeFail))

	v.Spec.Message = checkedAgain
	w.edit(t, v)
	w.evidence.Put(evidence.Record{Name: "a-again", Type: sbomType, Source: scannerSource, Subject: imageRef("a"),
		Time: time.Now(), Data: json.RawMessage(`{"packages":["a","another"]}`)})
	require.NoError(t, w.look(t, "a"))

	w.requireInForce(t, "a", triagev1alpha1.ReasonSuperseded, nil)
	require.Contains(t, inForce(w.get(t, "a")).Message, "changed")
}
