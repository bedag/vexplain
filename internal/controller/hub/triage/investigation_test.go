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
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/controller/hub/triage"
	"github.com/bedag/vexplain/internal/settings"
)

const (
	waiting  = 15 * time.Second
	polling  = 100 * time.Millisecond
	tickEach = time.Minute
)

// scene is the playbook of a spec, with the hub's results and the evidence that the controller reads for it.
type scene struct {
	playbook string
	fake     *evidence.Fake
	types    []string // the types that the playbook includes
}

// entry is an entry under evidence for the type, named by the last part of the type's name before its version.
func entry(t string) configv1beta1.TriageEvidenceType {
	parts := strings.Split(t, ".")
	return configv1beta1.TriageEvidenceType{Name: parts[len(parts)-2], Type: t}
}

// newScene creates a playbook that includes the types, serves them, and removes what the spec leaves behind.
func newScene(configure func(*configv1beta1.Playbook), types ...string) *scene {
	GinkgoHelper()
	s := &scene{playbook: apiName("cves"), fake: &evidence.Fake{}, types: types}
	pb := triagePlaybook(s.playbook)
	pb.Spec.Report = []configv1beta1.GroupKind{{Group: ptr.To("apps"), Kind: "Deployment"}}
	pb.Spec.Rules = []configv1beta1.PlaybookRule{{Rule: "some-rule"}}
	if len(types) > 0 {
		pb.Spec.Triage.Evidence = &configv1beta1.TriageEvidence{}
		for _, t := range types {
			pb.Spec.Triage.Evidence.Include = append(pb.Spec.Triage.Evidence.Include, entry(t))
			s.fake.Serve(t, evidence.Type{Subjects: []schema.GroupKind{{Group: subjectGroup, Kind: subjectKind}}})
		}
	}
	if configure != nil {
		configure(pb)
	}
	reader.set(s.fake)
	createObject(pb)
	if pb.Spec.Triage != nil {
		// Nothing of a playbook is handed out before its triage section is checked.
		Eventually(func(g Gomega) {
			var got configv1beta1.Playbook
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: s.playbook}, &got)).To(Succeed())
			g.Expect(conditions.At(got.Status.Conditions, configv1beta1.ConditionTriageValid, got.Generation)).NotTo(BeNil())
		}, waiting, polling).Should(Succeed())
	}
	DeferCleanup(func() {
		var results fleetv1beta1.ResultList
		Expect(hub.List(ctx, &results, client.MatchingLabels{fleetv1beta1.LabelPlaybook: s.playbook})).To(Succeed())
		for i := range results.Items {
			Expect(client.IgnoreNotFound(hub.Delete(ctx, &results.Items[i]))).To(Succeed())
		}
		var assessments triagev1alpha1.AssessmentList
		Expect(k8sClient.List(ctx, &assessments, client.MatchingLabels{triagev1alpha1.LabelPlaybook: s.playbook})).To(Succeed())
		for i := range assessments.Items {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &assessments.Items[i]))).To(Succeed())
		}
	})
	return s
}

// editPlaybook changes the scene's playbook.
func (s *scene) editPlaybook(edit func(*configv1beta1.Playbook)) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		var pb configv1beta1.Playbook
		g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: s.playbook}, &pb)).To(Succeed())
		edit(&pb)
		g.Expect(k8sClient.Update(ctx, &pb)).To(Succeed())
	}, waiting, polling).Should(Succeed())
}

// breakSection gives the playbook a validation that reads a name that isn't under include.
func breakSection(pb *configv1beta1.Playbook) {
	pb.Spec.Triage.Validations = []configv1beta1.TriageValidation{{Name: "not-in-shop",
		Expression: `evidence.sbon.size() == 0`, Message: "The image runs in the shop."}}
}

// reset replaces the scene's evidence by a catalog that serves its types and holds no record, which the spec then
// fills with record.
func (s *scene) reset() {
	s.fake = &evidence.Fake{}
	for _, t := range s.types {
		s.fake.Serve(t, evidence.Type{Subjects: []schema.GroupKind{{Group: subjectGroup, Kind: subjectKind}}})
	}
	reader.set(s.fake)
}

// open makes the image's case open on n workloads, and gives each included type a record about the image.
func (s *scene) open(image string, n int) {
	GinkgoHelper()
	for i := range n {
		s.result(image, nil, workload(fmt.Sprintf("%s-w%d", image, i)), fleetv1beta1.OutcomeWarn)
	}
	for _, t := range s.types {
		s.record(t, image, fmt.Sprintf(`{"packages":["%s"]}`, image))
	}
}

// result stores a result of the scene's playbook in the hub, as the engine writes it.
func (s *scene) result(image string, finding map[string]string, resource fleetv1beta1.ObjectRef,
	outcome fleetv1beta1.Outcome) {
	GinkgoHelper()
	r := resultOf(s.playbook, imageRef(image), finding, resource, outcome)
	r.Name, r.Labels = fleetv1beta1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
	Expect(hub.Create(ctx, &r)).To(Succeed())
}

// record puts a record of the type about the image into the scene's evidence.
func (s *scene) record(evidenceType, image, data string) {
	s.fake.Put(evidence.Record{Name: image, Type: evidenceType, Source: scannerSource, Subject: imageRef(image),
		Time: time.Now(), Data: json.RawMessage(data)})
}

// caseName is the name of the Assessment of the image's case.
func (s *scene) caseName(image string, finding map[string]string) string {
	return triagev1alpha1.CaseName(s.playbook, triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: image},
		finding)
}

// hash is the input hash that get_case gives the case of the image on the evidence that the controller reads now: the
// records that vexplain-mcp reads for it, by cases.Included, which it calls, hashed with cases.InputHash.
func (s *scene) hash(image string) string {
	GinkgoHelper()
	include := make([]configv1beta1.TriageEvidenceType, 0, len(s.types))
	for _, t := range s.types {
		include = append(include, entry(t))
	}
	c := cases.Case{Playbook: s.playbook, Subject: triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: image}}
	records, err := cases.Included(ctx, s.fake, include, c)
	Expect(err).NotTo(HaveOccurred())
	hash, err := cases.InputHash(nil, records)
	Expect(err).NotTo(HaveOccurred())
	return hash
}

// assessments returns the Assessments of the scene's playbook, by name.
func (s *scene) assessments() map[string]triagev1alpha1.Assessment {
	GinkgoHelper()
	var list triagev1alpha1.AssessmentList
	Expect(k8sClient.List(ctx, &list, client.MatchingLabels{triagev1alpha1.LabelPlaybook: s.playbook})).To(Succeed())
	byName := map[string]triagev1alpha1.Assessment{}
	for _, a := range list.Items {
		byName[a.Name] = a
	}
	return byName
}

// judged marks the Assessment as the agent's finished run on the evidence with the hash would, which Task 17's
// controller does: Ready is True with the reason Judged.
func judged(name, hash string) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		var a triagev1alpha1.Assessment
		g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &a)).To(Succeed())
		a.Status.Attempt, a.Status.InputHash = ptr.To[int32](1), &hash
		a.Status.Proposal = &triagev1alpha1.Proposal{Outcome: triagev1alpha1.OutcomeFail,
			Message: "The fix isn't installed.", Summary: "The package is older than the fix."}
		meta.SetStatusCondition(&a.Status.Conditions, metav1.Condition{Type: configv1beta1.ConditionReady,
			Status: metav1.ConditionTrue, Reason: triagev1alpha1.ReasonJudged, Message: "Judged.", ObservedGeneration: a.Generation})
		g.Expect(k8sClient.Status().Update(ctx, &a)).To(Succeed())
	}, waiting, polling).Should(Succeed())
	// The controller labels a judged Assessment with its outcome after the status, as this does.
	Eventually(func(g Gomega) {
		var a triagev1alpha1.Assessment
		g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &a)).To(Succeed())
		if a.Labels[triagev1alpha1.LabelOutcome] == string(triagev1alpha1.OutcomeFail) {
			return
		}
		a.Labels[triagev1alpha1.LabelOutcome] = string(triagev1alpha1.OutcomeFail)
		g.Expect(k8sClient.Update(ctx, &a)).To(Succeed())
	}, waiting, polling).Should(Succeed())
}

// investigate creates an Investigation of the scene's playbook that hands out at most maxCases, changed by configure.
func (s *scene) investigate(maxCases int32, configure ...func(*triagev1alpha1.Investigation)) *triagev1alpha1.Investigation {
	GinkgoHelper()
	inv := &triagev1alpha1.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: investigationNamespace, Name: apiName("look")},
		Spec: triagev1alpha1.InvestigationSpec{
			PlaybookRef: triagev1alpha1.PlaybookReference{Name: s.playbook}, MaxCases: maxCases,
		},
	}
	for _, f := range configure {
		f(inv)
	}
	createObject(inv)
	return inv
}

// continuous makes the Investigation select again at every tick, so that a spec that changes the world sees its
// Investigation follow.
func continuous(inv *triagev1alpha1.Investigation) {
	inv.Spec.Trigger = &triagev1alpha1.InvestigationTrigger{Type: triagev1alpha1.TriggerContinuous}
}

// status reads the Investigation anew, until check holds for it.
func status(inv *triagev1alpha1.Investigation, check func(Gomega, *triagev1alpha1.Investigation)) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		var got triagev1alpha1.Investigation
		g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(inv), &got)).To(Succeed())
		check(g, &got)
	}, waiting, polling).Should(Succeed())
}

// counted checks the Investigation's counts of cases.
func counted(g Gomega, got *triagev1alpha1.Investigation, matched, queued, reused, charged int32) {
	GinkgoHelper()
	g.Expect(got.Status.Cases).NotTo(BeNil())
	g.Expect(got.Status.Cases.Matched).To(HaveValue(Equal(matched)), "matched")
	g.Expect(got.Status.Cases.Queued).To(HaveValue(Equal(queued)), "queued")
	g.Expect(got.Status.Cases.Reused).To(HaveValue(Equal(reused)), "reused")
	g.Expect(got.Status.Cases.Charged).To(HaveValue(Equal(charged)), "charged")
}

// notReady checks that the Investigation is Ready=False for the reason, with a message that holds text.
func notReady(g Gomega, got *triagev1alpha1.Investigation, reason, text string) {
	GinkgoHelper()
	ready := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady)
	g.Expect(ready).NotTo(BeNil())
	g.Expect(ready.Status).To(Equal(metav1.ConditionFalse))
	g.Expect(ready.Reason).To(Equal(reason))
	g.Expect(ready.Message).To(ContainSubstring(text))
}

// tick moves the controller's clock by d, once its ticker waits for it, so that the controller looks at everything
// again, as it does every minute.
func tick(d time.Duration) {
	GinkgoHelper()
	Eventually(fakeClock.HasWaiters, waiting, polling).Should(BeTrue())
	fakeClock.Step(d)
}

var _ = Describe("The Investigation controller", func() {
	It("queues at most maxCases, in the fixed order", func() {
		s := newScene(nil, sbomType)
		// The images' warn resources: i1 has 1, i2 has 5, i3 has 3, i4 has 2 and i5 has 4.
		for i, n := range []int{1, 5, 3, 2, 4} {
			s.open(fmt.Sprintf("i%d", i+1), n)
		}
		inv := s.investigate(2)

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			counted(g, got, 5, 2, 0, 2)
			g.Expect(got.Status.Impact).To(Equal(&triagev1alpha1.InvestigationImpact{
				Resources: ptr.To[int32](15), Namespaces: ptr.To[int32](1), Clusters: ptr.To[int32](1)}))
			g.Expect(got.Status.StartTime).NotTo(BeNil())
			g.Expect(got.Status.ObservedGeneration).To(HaveValue(Equal(got.Generation)))
		})
		got := s.assessments()
		Expect(got).To(HaveLen(2))
		for _, image := range []string{"i2", "i5"} {
			a, ok := got[s.caseName(image, nil)]
			Expect(ok).To(BeTrue(), image)
			Expect(a.Spec.PlaybookRef.Name).To(Equal(s.playbook))
			Expect(a.Spec.Subject).To(Equal(triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: image}))
			Expect(a.Labels).To(Equal(map[string]string{
				triagev1alpha1.LabelPlaybook: s.playbook,
				triagev1alpha1.LabelCase:     triagev1alpha1.CaseDigest(s.playbook, a.Spec.Subject, nil),
				triagev1alpha1.LabelSubject:  cases.Ref(a.Spec.Subject).LabelValue(),
			}))
			ready := meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady)
			Expect(ready).NotTo(BeNil())
			Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			Expect(ready.Reason).To(Equal(triagev1alpha1.ReasonQueued))
			Expect(a.Status.InvestigationRef).To(Equal(&triagev1alpha1.InvestigationReference{
				Namespace: inv.Namespace, Name: inv.Name, UID: string(inv.UID)}))
		}

		// Nothing more follows while the two wait: the cap is reached, and each pass leaves the counts as they are.
		tick(tickEach)
		Consistently(func() int { return len(s.assessments()) }, 2*time.Second, polling).Should(Equal(2))
	})

	It("queues a case again once its evidence changed", func() {
		s := newScene(nil, sbomType)
		s.open("a", 2)
		inv := s.investigate(5, continuous)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 1, 0, 1) })
		name := s.caseName("a", nil)
		judged(name, s.hash("a"))
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 0, 1, 1) })

		// The SBOM changes, so the Assessment no longer counts for the case.
		s.reset()
		s.record(sbomType, "a", `{"packages":["a","another"]}`)
		tick(tickEach)

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 1, 0, 2) })
		Expect(s.assessments()).To(HaveLen(1))
		a := s.assessments()[name]
		ready := meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady)
		Expect(ready.Status).To(Equal(metav1.ConditionFalse))
		Expect(ready.Reason).To(Equal(triagev1alpha1.ReasonQueued))
		// The attempt stays what the earlier run made it: the hand-out of the next run counts it.
		Expect(a.Status.Attempt).To(HaveValue(BeEquivalentTo(1)))
	})

	It("skips a case whose included record is stale", func() {
		s := newScene(nil, sbomType)
		s.open("a", 2)
		s.open("b", 1)
		// The record of b is stale.
		s.reset()
		s.record(sbomType, "a", `{"packages":["a"]}`)
		since := time.Now().Add(-time.Hour)
		s.fake.Put(evidence.Record{Name: "b", Type: sbomType, Source: scannerSource, Subject: imageRef("b"), Time: since,
			StaleSince: &since, Data: json.RawMessage(`{"packages":["b"]}`)})
		inv := s.investigate(5, continuous)

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			counted(g, got, 2, 1, 0, 1)
			ready := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Message).To(ContainSubstring("1 skipped"))
			g.Expect(ready.Message).To(ContainSubstring("1 for missing or stale evidence"))
		})
		Expect(s.assessments()).To(HaveKey(s.caseName("a", nil)))
		Expect(s.assessments()).To(HaveLen(1))

		// Once the record is fresh again, the case is handed out.
		s.reset()
		s.record(sbomType, "a", `{"packages":["a"]}`)
		s.record(sbomType, "b", `{"packages":["b"]}`)
		tick(tickEach)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 2, 2, 0, 2) })
	})

	It("stays open while a case waits for evidence, and hands it out once the evidence is back", func() {
		s := newScene(nil, sbomType)
		s.record(sbomType, "a", `{"packages":["a"]}`)
		// The engine holds the case's one warn open for a record that a rule reads and that is missing.
		r := resultOf(s.playbook, imageRef("a"), nil, workload("shop"), fleetv1beta1.OutcomeWarn)
		r.Name, r.Labels = fleetv1beta1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
		r.Properties = map[string]string{fleetv1beta1.PropertyMissingEvidence: "ch.bedag.vexplain.presence.v1"}
		Expect(hub.Create(ctx, &r)).To(Succeed())
		inv := s.investigate(5)

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			counted(g, got, 0, 0, 0, 0)
			g.Expect(got.Status.CompletionTime).To(BeNil())
			ready := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Message).To(ContainSubstring("1 wait for evidence"))
		})
		Expect(s.assessments()).To(BeEmpty())

		// The record is back, and the warn no longer waits for it.
		r.Properties = nil
		Expect(hub.Update(ctx, &r)).To(Succeed())
		tick(tickEach)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			counted(g, got, 1, 1, 0, 1)
			g.Expect(got.Status.CompletionTime).To(BeNil())
		})
		Expect(s.assessments()).To(HaveKey(s.caseName("a", nil)))
	})

	It("skips a case whose included record is too large for a case, and charges nothing for it", func() {
		s := newScene(nil, sbomType)
		s.open("a", 2)
		s.open("b", 1)
		// The record of b is larger than the ledger takes, so a run would fail at its first call of get_case.
		s.reset()
		s.record(sbomType, "a", `{"packages":["a"]}`)
		s.record(sbomType, "b", strings.Repeat("x", ledger.MaxOutputBytes+1))
		inv := s.investigate(5, continuous)

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			counted(g, got, 2, 1, 0, 1)
			ready := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Message).To(ContainSubstring("1 skipped"))
			g.Expect(ready.Message).To(ContainSubstring("1 for a record too large for a case"))
		})
		Expect(s.assessments()).To(HaveLen(1))
		Expect(s.assessments()).To(HaveKey(s.caseName("a", nil)))
	})

	It("is not Ready for a playbook without a triage section", func() {
		s := newScene(func(pb *configv1beta1.Playbook) { pb.Spec.Triage = nil })
		s.open("a", 1)
		inv := s.investigate(5)

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			notReady(g, got, triagev1alpha1.ReasonTriageNotEnabled, s.playbook)
		})
		Expect(s.assessments()).To(BeEmpty())
	})

	// heldBySection checks that the Investigation is held, and says what is wrong with the playbook's triage section.
	heldBySection := func(s *scene) func(Gomega, *triagev1alpha1.Investigation) {
		return func(g Gomega, got *triagev1alpha1.Investigation) {
			notReady(g, got, configv1beta1.ReasonInvalid, "The triage section of the Playbook "+s.playbook+
				" isn't valid, so nothing is handed out: validations[not-in-shop]: ")
			g.Expect(meta.IsStatusConditionTrue(got.Status.Conditions, configv1beta1.ConditionStalled)).To(BeTrue())
			g.Expect(got.Status.ObservedGeneration).To(HaveValue(Equal(got.Generation)))
		}
	}

	It("holds an Investigation while the playbook's triage section is wrong", func() {
		s := newScene(breakSection, sbomType)
		s.open("a", 1)
		inv := s.investigate(5)

		status(inv, heldBySection(s))
		Expect(s.assessments()).To(BeEmpty())
	})

	It("hands out again once the section is mended", func() {
		s := newScene(nil, sbomType)
		inv := s.investigate(5, continuous)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 0, 0, 0, 0) })

		s.editPlaybook(breakSection)
		status(inv, heldBySection(s))
		s.open("a", 1)

		// The clock stands still, so no tick looks at the Investigation, and no Assessment is there whose write would: the
		// edit, or the look that follows it, must do.
		s.editPlaybook(func(pb *configv1beta1.Playbook) { pb.Spec.Triage.Validations = nil })
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 1, 0, 1) })
		Expect(s.assessments()).To(HaveKey(s.caseName("a", nil)))
	})

	It("waits, saying nothing, until the hub's evidence is read", func() {
		s := newScene(nil, sbomType)
		s.open("a", 1)
		reader.unsynced.Store(true)
		DeferCleanup(func() { reader.unsynced.Store(false) })
		inv := s.investigate(5, continuous)

		Consistently(func(g Gomega) {
			var got triagev1alpha1.Investigation
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(inv), &got)).To(Succeed())
			g.Expect(got.Status.Conditions).To(BeEmpty())
		}, "1s", polling).Should(Succeed())
		Expect(s.assessments()).To(BeEmpty())

		reader.unsynced.Store(false)
		tick(tickEach)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 1, 0, 1) })
	})

	It("names a type that nothing serves", func() {
		s := newScene(nil, sbomType)
		s.open("a", 1)
		// The catalog serves no type now.
		reader.set(&evidence.Fake{})
		inv := s.investigate(5, continuous)

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			notReady(g, got, triagev1alpha1.ReasonEvidenceTypeNotServed, sbomType)
		})
		Expect(s.assessments()).To(BeEmpty())

		// A producer appears, and the Investigation goes on.
		reader.set(s.fake)
		tick(tickEach)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 1, 0, 1) })
	})

	It("creates nothing while it is disabled, and still counts", func() {
		s := newScene(nil, sbomType)
		s.open("a", 2)
		s.open("b", 1)
		inv := s.investigate(5, func(inv *triagev1alpha1.Investigation) {
			inv.Spec.State = ptr.To(triagev1alpha1.InvestigationDisabled)
		})

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			counted(g, got, 2, 0, 0, 0)
			notReady(g, got, "Disabled", "disabled")
			g.Expect(got.Status.Impact).NotTo(BeNil())
			g.Expect(got.Status.Impact.Resources).To(HaveValue(BeEquivalentTo(3)))
		})
		Consistently(func() int { return len(s.assessments()) }, 2*time.Second, polling).Should(BeZero())

		// Enabled, it hands the cases out.
		Eventually(func(g Gomega) {
			var got triagev1alpha1.Investigation
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(inv), &got)).To(Succeed())
			got.Spec.State = ptr.To(triagev1alpha1.InvestigationEnabled)
			g.Expect(k8sClient.Update(ctx, &got)).To(Succeed())
		}, waiting, polling).Should(Succeed())
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 2, 2, 0, 2) })
	})

	It("creates nothing while the agent is disabled, and still counts", func() {
		s := newScene(nil, sbomType)
		s.open("a", 2)
		s.open("b", 1)
		config := &configv1beta1.OperatorConfig{
			ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName},
			Spec: configv1beta1.OperatorConfigSpec{Agent: &configv1beta1.AgentSettings{
				State: ptr.To(configv1beta1.AgentStateDisabled)}},
		}
		createObject(config)
		inv := s.investigate(5, continuous)

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			counted(g, got, 2, 0, 0, 0)
			notReady(g, got, triagev1alpha1.ReasonAgentDisabled, "agent")
			g.Expect(got.Status.Impact).NotTo(BeNil())
		})
		Consistently(func() int { return len(s.assessments()) }, 2*time.Second, polling).Should(BeZero())

		Eventually(func(g Gomega) {
			var got configv1beta1.OperatorConfig
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(config), &got)).To(Succeed())
			got.Spec.Agent.State = ptr.To(configv1beta1.AgentStateEnabled)
			g.Expect(k8sClient.Update(ctx, &got)).To(Succeed())
		}, waiting, polling).Should(Succeed())
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 2, 2, 0, 2) })
	})

	It("runs again at its schedule", func() {
		s := newScene(nil, sbomType)
		s.open("a", 3)
		s.open("b", 2)
		s.open("c", 1)
		// A yearly schedule, so that its times lie days apart whatever the time of day that the spec runs at, and the clock,
		// which earlier specs have moved, is never at one of them by chance.
		inv := s.investigate(1, func(inv *triagev1alpha1.Investigation) {
			inv.Spec.Trigger = &triagev1alpha1.InvestigationTrigger{
				Type: triagev1alpha1.TriggerSchedule, Schedule: ptr.To("0 0 1 1 *")}
		})

		// It selects at the times of its schedule alone: nothing happens before the first.
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			ready := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Status).To(Equal(metav1.ConditionTrue))
		})
		Expect(s.assessments()).To(BeEmpty())

		const year = 400 * 24 * time.Hour
		tick(year)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			counted(g, got, 3, 1, 0, 1)
			g.Expect(got.Status.LastScheduleTime).NotTo(BeNil())
		})
		Expect(s.assessments()).To(HaveKey(s.caseName("a", nil)))
		first := s.assessments()
		Expect(first).To(HaveLen(1))

		// The agent judges the case. The next time of the schedule has not come, so nothing else is handed out.
		judged(s.caseName("a", nil), s.hash("a"))
		tick(time.Minute)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 3, 0, 1, 1) })
		Consistently(func() int { return len(s.assessments()) }, 2*time.Second, polling).Should(Equal(1))

		// At the next time, the count of the run starts again, so that the next case follows.
		tick(year)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 3, 1, 1, 1) })
		Expect(s.assessments()).To(HaveLen(2))
		Expect(s.assessments()).To(HaveKey(s.caseName("b", nil)))
	})

	It("is not Ready for a schedule that the parser refuses", func() {
		s := newScene(nil, sbomType)
		s.open("a", 1)
		for _, schedule := range []string{"0 0 * * *\t1", "99 * * * *", "0 0 * * *\n1"} {
			inv := s.investigate(5, func(inv *triagev1alpha1.Investigation) {
				inv.Spec.Trigger = &triagev1alpha1.InvestigationTrigger{
					Type: triagev1alpha1.TriggerSchedule, Schedule: ptr.To(schedule)}
			})
			status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
				notReady(g, got, "InvalidSchedule", "schedule")
			})
		}
		tick(tickEach)
		Consistently(func() int { return len(s.assessments()) }, 2*time.Second, polling).Should(BeZero())
	})

	It("hands out only the cases of the results that its selector picks", func() {
		s := newScene(nil, sbomType)
		s.open("a", 2)
		s.open("b", 1)
		inv := s.investigate(5, func(inv *triagev1alpha1.Investigation) {
			inv.Spec.ResultSelector = &metav1.LabelSelector{
				MatchLabels: map[string]string{fleetv1beta1.LabelSubject: imageRef("a").LabelValue()}}
		})

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			counted(g, got, 1, 1, 0, 1)
			g.Expect(got.Status.Impact.Resources).To(HaveValue(Equal(int32(2))))
		})
		Expect(s.assessments()).To(HaveKey(s.caseName("a", nil)))
		Expect(s.assessments()).NotTo(HaveKey(s.caseName("b", nil)))
	})

	It("is not Ready for a selector that doesn't parse, and says so within a condition's length", func() {
		s := newScene(nil, sbomType)
		s.open("a", 1)
		// A label value of 40000 characters is no label value, and the error quotes it in full.
		inv := s.investigate(5, func(inv *triagev1alpha1.Investigation) {
			inv.Spec.ResultSelector = &metav1.LabelSelector{
				MatchLabels: map[string]string{fleetv1beta1.LabelCluster: strings.Repeat("x", 40000)}}
		})

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			notReady(g, got, configv1beta1.ReasonInvalid, "The selector selects nothing")
			g.Expect(meta.IsStatusConditionTrue(got.Status.Conditions, configv1beta1.ConditionStalled)).To(BeTrue())
			g.Expect(utf8.RuneCountInString(meta.FindStatusCondition(got.Status.Conditions,
				configv1beta1.ConditionReady).Message)).To(BeNumerically("<=", triage.MaxMessageChars))
		})
		Expect(s.assessments()).To(BeEmpty())
	})

	It("completes a Once Investigation when what it handed out is judged", func() {
		s := newScene(nil, sbomType)
		s.open("a", 1)
		inv := s.investigate(5)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			counted(g, got, 1, 1, 0, 1)
			g.Expect(got.Status.CompletionTime).To(BeNil())
		})

		judged(s.caseName("a", nil), s.hash("a"))
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			counted(g, got, 1, 0, 1, 1)
			g.Expect(got.Status.CompletionTime).NotTo(BeNil())
			ready := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady)
			g.Expect(ready.Status).To(Equal(metav1.ConditionTrue))
		})

		// It selects no more: a case that opens later is left alone.
		s.open("b", 3)
		tick(tickEach)
		Consistently(func() int { return len(s.assessments()) }, 2*time.Second, polling).Should(Equal(1))
	})

	It("withdraws its queued cases when it is deleted", func() {
		s := newScene(nil, sbomType)
		s.open("a", 2)
		s.open("b", 1)
		inv := s.investigate(5)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 2, 2, 0, 2) })

		Expect(k8sClient.Delete(ctx, inv)).To(Succeed())

		Eventually(s.assessments, waiting, polling).Should(BeEmpty())
		Eventually(func() error {
			return k8sClient.Get(ctx, client.ObjectKeyFromObject(inv), &triagev1alpha1.Investigation{})
		}, waiting, polling).ShouldNot(Succeed())
	})

	It("withdraws its queued cases when it is disabled", func() {
		s := newScene(nil, sbomType)
		s.open("a", 2)
		inv := s.investigate(5)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 1, 0, 1) })

		Eventually(func(g Gomega) {
			var got triagev1alpha1.Investigation
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(inv), &got)).To(Succeed())
			got.Spec.State = ptr.To(triagev1alpha1.InvestigationDisabled)
			g.Expect(k8sClient.Update(ctx, &got)).To(Succeed())
		}, waiting, polling).Should(Succeed())

		Eventually(s.assessments, waiting, polling).Should(BeEmpty())
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 0, 0, 1) })
	})

	It("gives an earlier judgement back when it withdraws, and deletes what it alone queued", func() {
		s := newScene(nil, sbomType)
		s.open("a", 2)
		s.open("b", 1)
		inv := s.investigate(5, continuous)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 2, 2, 0, 2) })
		// The agent judged a, and a's evidence then changed, so the Investigation queued it again; b has had no run.
		aName := s.caseName("a", nil)
		judged(aName, s.hash("a"))
		s.reset()
		s.record(sbomType, "a", `{"packages":["a","another"]}`)
		s.record(sbomType, "b", `{"packages":["b"]}`)
		tick(tickEach)
		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 2, 2, 0, 3) })

		Eventually(func(g Gomega) {
			var got triagev1alpha1.Investigation
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(inv), &got)).To(Succeed())
			got.Spec.State = ptr.To(triagev1alpha1.InvestigationDisabled)
			g.Expect(k8sClient.Update(ctx, &got)).To(Succeed())
		}, waiting, polling).Should(Succeed())

		// b goes, and a is what the agent judged: its run, its proposal and its attempt stay, and no Investigation names it.
		Eventually(func(g Gomega) {
			held := s.assessments()
			g.Expect(held).To(HaveLen(1))
			a, ok := held[aName]
			g.Expect(ok).To(BeTrue())
			ready := meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(ready.Reason).To(Equal(triagev1alpha1.ReasonJudged))
			g.Expect(a.Status.InvestigationRef).To(BeNil())
			g.Expect(a.Status.Attempt).To(HaveValue(BeEquivalentTo(1)))
			g.Expect(a.Status.Proposal).NotTo(BeNil())
			g.Expect(a.Status.Proposal.Outcome).To(Equal(triagev1alpha1.OutcomeFail))
		}, waiting, polling).Should(Succeed())
	})

	It("leaves a case that it withdrew to another Investigation's own pass", func() {
		s := newScene(nil, sbomType)
		s.open("a", 2)
		first := s.investigate(5)
		status(first, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 1, 0, 1) })
		// The second one finds the case queued already, and charges itself nothing for it.
		second := s.investigate(5, continuous)
		status(second, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 1, 0, 0) })

		Expect(k8sClient.Delete(ctx, first)).To(Succeed())
		Eventually(s.assessments, waiting, polling).Should(BeEmpty())

		// It queues the case as its own hand-out, and charges it, when its tick comes.
		tick(tickEach)
		status(second, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 1, 0, 1) })
		a, ok := s.assessments()[s.caseName("a", nil)]
		Expect(ok).To(BeTrue())
		Expect(a.Status.InvestigationRef).NotTo(BeNil())
		Expect(a.Status.InvestigationRef.Name).To(Equal(second.Name))
	})

	It("doesn't queue a withdrawn case for another Investigation that is at its cap", func() {
		s := newScene(nil, sbomType)
		s.open("a", 3)
		s.open("b", 1)
		first := s.investigate(1)
		status(first, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 2, 1, 0, 1) })
		// The second one finds a queued, and spends its one hand-out on b.
		second := s.investigate(1, continuous)
		status(second, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 2, 2, 0, 1) })

		Expect(k8sClient.Delete(ctx, first)).To(Succeed())
		Eventually(func() []string {
			held := s.assessments()
			names := make([]string, 0, len(held))
			for name := range held {
				names = append(names, name)
			}
			return names
		}, waiting, polling).Should(ConsistOf(s.caseName("b", nil)))

		tick(tickEach)
		Consistently(func() int { return len(s.assessments()) }, 2*time.Second, polling).Should(Equal(1))
		status(second, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 2, 1, 0, 1) })
	})

	It("names a match condition that fails in its status, and quotes no finding", func() {
		const secret = "AKIA-not-for-a-model"
		s := newScene(func(pb *configv1beta1.Playbook) {
			pb.Spec.Findings = &configv1beta1.PlaybookFindings{Type: findingsType, Each: vulnerabilities,
				Key: []string{idField}}
			pb.Spec.Triage.MatchConditions = []configv1beta1.MatchCondition{
				{Name: "ours", Expression: "ip(case.finding.match).family() == 4"}}
		})
		s.fake.Serve(findingsType, evidence.Type{Withheld: []string{"/vulnerabilities/*/match"}})
		s.result("a", map[string]string{idField: cve1}, workload("shop"), fleetv1beta1.OutcomeWarn)
		s.fake.Put(findingsRecord(imageRef("a"), map[string]any{idField: cve1, "match": secret}))
		inv := s.investigate(5)

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) {
			notReady(g, got, "InvalidMatchConditions", "matchConditions[ours]: failed")
			g.Expect(meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady).Message).NotTo(
				ContainSubstring(secret))
		})
	})

	It("creates the Assessment of a finding whose field is no label key", func() {
		long := strings.Repeat("p", 100)
		s := newScene(func(pb *configv1beta1.Playbook) {
			pb.Spec.Findings = &configv1beta1.PlaybookFindings{Type: findingsType, Each: vulnerabilities,
				Key: []string{idUnderscore, pathField, idField}}
		})
		s.fake.Serve(findingsType, evidence.Type{})
		finding := map[string]string{idUnderscore: "x", "path": long, idField: cve1}
		s.result("a", finding, workload("shop"), fleetv1beta1.OutcomeWarn)
		s.fake.Put(findingsRecord(imageRef("a"), map[string]any{
			idUnderscore: "x", "path": long, idField: cve1}))
		inv := s.investigate(5)

		status(inv, func(g Gomega, got *triagev1alpha1.Investigation) { counted(g, got, 1, 1, 0, 1) })
		a := s.assessments()[s.caseName("a", finding)]
		Expect(a.Spec.FindingKey).To(Equal(finding))
		Expect(a.Labels).To(HaveKeyWithValue(fleetv1beta1.FindingLabelPrefix+idField, cve1))
		Expect(a.Labels).To(HaveKeyWithValue(fleetv1beta1.FindingLabelPrefix+"path", fleetv1beta1.LabelValue(long)))
		Expect(a.Labels).NotTo(HaveKey(fleetv1beta1.FindingLabelPrefix + idUnderscore))
	})
})
