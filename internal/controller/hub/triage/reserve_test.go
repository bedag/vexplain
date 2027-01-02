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
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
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
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/controller/hub/triage"
)

// A pass over a fake API server, which a test makes fail where it wants: the cost bound of an Investigation, maxCases,
// must hold whatever fails.

const reservedPlaybook = "cves"

// world is a fake API server that holds a playbook of three open cases, the Investigation under test, and the hub's
// results of the playbook. The tests set what fails through funcs.
type world struct {
	c          client.WithWatch
	reconciler reconcile.Reconciler
	key        client.ObjectKey
	clock      *testingclock.FakeClock
	evidence   *evidence.Fake
}

func newWorld(t *testing.T, investigation *triagev1alpha1.Investigation, funcs interceptor.Funcs,
	changes ...func(*configv1beta1.Playbook)) *world {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		configv1alpha1.AddToScheme, configv1beta1.AddToScheme, triagev1alpha1.AddToScheme, fleetv1alpha1.AddToScheme, fleetv1beta1.AddToScheme,
	} {
		require.NoError(t, add(scheme))
	}
	pb := triagePlaybook(reservedPlaybook)
	for _, change := range changes {
		change(pb)
	}
	objects := make([]client.Object, 0, 5)
	objects = append(objects, pb, investigation)
	for _, image := range []string{"a", "b", "c"} {
		r := resultOf(reservedPlaybook, imageRef(image), nil, workload(image), warn)
		r.Name, r.Labels = fleetv1beta1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
		objects = append(objects, &r)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).
		WithStatusSubresource(&triagev1alpha1.Investigation{}, &triagev1alpha1.Assessment{}).
		WithInterceptorFuncs(funcs).Build()
	w := &world{c: c, key: client.ObjectKeyFromObject(investigation), clock: testingclock.NewFakeClock(time.Now()),
		evidence: &evidence.Fake{}}
	w.reconciler = triage.NewReconciler(c, triage.Options{
		Hub: c, Evidence: w.evidence, OperatorNamespace: "vexplain-system", Clock: w.clock,
	})
	return w
}

func investigationWith(maxCases int32, trigger *triagev1alpha1.InvestigationTrigger) *triagev1alpha1.Investigation {
	inv := investigationOf()
	inv.UID = "5b0c1f8e-0000-4000-8000-000000000001"
	inv.Spec.PlaybookRef.Name = reservedPlaybook
	inv.Spec.MaxCases, inv.Spec.Trigger = maxCases, trigger
	inv.CreationTimestamp = metav1.NewTime(time.Now().Add(-time.Hour))
	return inv
}

// reconcile runs one pass, and returns its error.
func (w *world) reconcile(t *testing.T) error {
	t.Helper()
	return w.reconcileIn(t.Context())
}

// reconcileIn runs one pass with ctx, whose logger the pass logs to.
func (w *world) reconcileIn(ctx context.Context) error {
	_, err := w.reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: w.key})
	return err
}

func (w *world) investigation(t *testing.T) triagev1alpha1.Investigation {
	t.Helper()
	var inv triagev1alpha1.Investigation
	require.NoError(t, w.c.Get(t.Context(), w.key, &inv))
	return inv
}

func (w *world) assessments(t *testing.T) int {
	t.Helper()
	var list triagev1alpha1.AssessmentList
	require.NoError(t, w.c.List(t.Context(), &list))
	return len(list.Items)
}

// A create that fails after the charge was written leaves the charge spent: the bound under-spends after a failure, and
// the next pass hands out no more than maxCases allows.
func TestACreateThatFailsAfterTheReservationLeavesTheChargeSpent(t *testing.T) {
	creates := 0
	w := newWorld(t, investigationWith(3, nil), interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, isAssessment := obj.(*triagev1alpha1.Assessment); isAssessment {
				if creates++; creates == 2 {
					return errors.New("the API server is away")
				}
			}
			return c.Create(ctx, obj, opts...)
		},
	})

	require.ErrorContains(t, w.reconcile(t), "the API server is away")
	inv := w.investigation(t)
	require.NotNil(t, inv.Status.Cases)
	require.Equal(t, ptr.To[int32](3), inv.Status.Cases.Charged, "the three hand-outs were paid for before the first was made")
	require.Equal(t, 1, w.assessments(t))

	// The retry finds the cap reached: it makes no hand-out that the failure left, and no more than maxCases allows.
	require.NoError(t, w.reconcile(t))
	require.Equal(t, 1, w.assessments(t))
	require.Equal(t, ptr.To[int32](3), w.investigation(t).Status.Cases.Charged)
}

// A conflict on the write of the charge, which any other write to the Investigation causes, is read again and written
// again, and the pass goes on.
func TestAConflictOnTheChargeIsRetried(t *testing.T) {
	conflicts := 0
	w := newWorld(t, investigationWith(2, nil), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption) error {
			if _, isInvestigation := obj.(*triagev1alpha1.Investigation); isInvestigation && conflicts == 0 {
				conflicts++
				return apierrors.NewConflict(schema.GroupResource{Group: "triage.vexplain.bedag.ch", Resource: "investigations"},
					obj.GetName(), fmt.Errorf("the object has been modified"))
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})

	require.NoError(t, w.reconcile(t))
	require.Equal(t, 1, conflicts)
	require.Equal(t, 2, w.assessments(t))
	inv := w.investigation(t)
	require.Equal(t, ptr.To[int32](2), inv.Status.Cases.Charged)
	require.Equal(t, ptr.To[int32](2), inv.Status.Cases.Queued)
}

// A Schedule's run is saved with its charge, so that a failure doesn't leave the run due again with the count reset.
func TestAScheduleSavesItsRunWithTheCharge(t *testing.T) {
	failing := true
	inv := investigationWith(2, &triagev1alpha1.InvestigationTrigger{Type: triagev1alpha1.TriggerSchedule,
		Schedule: ptr.To("0 0 1 1 *")})
	w := newWorld(t, inv, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if _, isAssessment := obj.(*triagev1alpha1.Assessment); isAssessment && failing {
				return errors.New("the API server is away")
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	// The clock is past the first time of the schedule.
	w.clock.SetTime(time.Now().Add(400 * 24 * time.Hour))

	require.Error(t, w.reconcile(t))
	got := w.investigation(t)
	require.NotNil(t, got.Status.LastScheduleTime, "the run was not saved")
	require.Equal(t, ptr.To[int32](2), got.Status.Cases.Charged)
	require.Zero(t, w.assessments(t))

	// The retry is not due again: it makes no hand-out of this run, so the run charged what it was allowed.
	failing = false
	require.NoError(t, w.reconcile(t))
	require.Zero(t, w.assessments(t))
	require.Equal(t, ptr.To[int32](2), w.investigation(t).Status.Cases.Charged)
}

// A case that can't be given its records because a key of the playbook fails is skipped and not charged. The condition
// counts the skipped cases by their reason, so that a broken key doesn't read as an outage of the evidence, and the
// controller logs the refusal's cause once for the pass, however many cases it touches.
func TestARefusalIsCountedByItsReasonAndLoggedOncePerPass(t *testing.T) {
	var out strings.Builder
	log := funcr.New(func(prefix, args string) { out.WriteString(prefix + args + "\n") }, funcr.Options{})
	w := newWorld(t, investigationWith(3, nil), interceptor.Funcs{}, func(pb *configv1beta1.Playbook) {
		pb.Spec.Triage.Evidence = &configv1beta1.TriageEvidence{Include: []configv1beta1.TriageEvidenceType{
			{Name: "sbom", Type: sbomType, Key: ptr.To("case.subject.name.(")}}}
	})
	w.evidence.Serve(sbomType, evidence.Type{Subjects: []schema.GroupKind{{Group: subjectGroup, Kind: subjectKind}}})

	require.NoError(t, w.reconcileIn(logf.IntoContext(t.Context(), log)))

	require.Zero(t, w.assessments(t))
	inv := w.investigation(t)
	require.Equal(t, ptr.To[int32](0), inv.Status.Cases.Charged)
	ready := inv.Status.Conditions[0]
	require.Contains(t, ready.Message, "3 skipped")
	require.Contains(t, ready.Message, "3 for a key that fails")
	require.NotContains(t, ready.Message, "missing or stale")
	require.Equal(t, 1, strings.Count(out.String(), "\n"), out.String())
	require.Contains(t, out.String(), sbomType)
}

// Every path of an Investigation's pass that writes its status writes the sums of its cases too: a completed Once
// Investigation's as well, which selects no more.
func TestACompletedInvestigationKeepsItsSums(t *testing.T) {
	inv := investigationWith(3, nil)
	inv.Status.CompletionTime = &metav1.Time{Time: time.Now()}
	w := newWorld(t, inv, interceptor.Funcs{})
	subject := triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: "a"}
	a := &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: triagev1alpha1.CaseName(reservedPlaybook, subject, nil),
			Labels: map[string]string{triagev1alpha1.LabelPlaybook: reservedPlaybook}},
		Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: reservedPlaybook},
			Subject: subject},
	}
	require.NoError(t, w.c.Create(t.Context(), a))
	a.Status = triagev1alpha1.AssessmentStatus{
		Attempt: ptr.To[int32](1),
		InvestigationRef: &triagev1alpha1.InvestigationReference{Namespace: inv.Namespace, Name: inv.Name,
			UID: string(inv.UID)},
		Conditions: []metav1.Condition{{Type: configv1beta1.ConditionReady, Status: metav1.ConditionTrue,
			Reason: triagev1alpha1.ReasonJudged, Message: "Judged.", LastTransitionTime: metav1.Now()}},
		Usage: &triagev1alpha1.AssessmentUsage{InputTokens: ptr.To[int64](100), OutputTokens: ptr.To[int64](10)},
	}
	require.NoError(t, w.c.Status().Update(t.Context(), a))

	require.NoError(t, w.reconcile(t))
	got := w.investigation(t)
	require.NotNil(t, got.Status.Cases)
	require.Equal(t, ptr.To[int32](1), got.Status.Cases.Judged)
	require.Equal(t, ptr.To[int32](0), got.Status.Cases.Running)
	require.Equal(t, &triagev1alpha1.Usage{InputTokens: ptr.To[int64](100), OutputTokens: ptr.To[int64](10)}, got.Status.Usage)
}

// A judged case that is queued again for new evidence says in the same write that nothing of it counts: a queued
// Assessment never says that it counts, nor which Verdict decided it.
func TestACaseQueuedAgainCountsNothing(t *testing.T) {
	inv := investigationWith(3, nil)
	w := newWorld(t, inv, interceptor.Funcs{})
	subject := triagev1alpha1.Subject{Group: subjectGroup, Kind: subjectKind, Name: "a"}
	a := &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: triagev1alpha1.CaseName(reservedPlaybook, subject, nil),
			Labels: map[string]string{triagev1alpha1.LabelPlaybook: reservedPlaybook}},
		Spec: triagev1alpha1.AssessmentSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: reservedPlaybook},
			Subject: subject},
	}
	require.NoError(t, w.c.Create(t.Context(), a))
	// Judged on evidence that is no longer the case's, and decided by a Verdict's pass.
	a.Status = triagev1alpha1.AssessmentStatus{
		Attempt: ptr.To[int32](1), InputHash: ptr.To(hash),
		Proposal: &triagev1alpha1.Proposal{Outcome: triagev1alpha1.OutcomePass, Message: "Fixed.", Summary: "Fixed."},
		Verdict: &triagev1alpha1.DecidingVerdict{Name: "fixed", Outcome: triagev1alpha1.OutcomePass,
			Message: "Checked."},
		Conditions: []metav1.Condition{
			{Type: configv1beta1.ConditionReady, Status: metav1.ConditionTrue, Reason: triagev1alpha1.ReasonJudged,
				Message: judgedMessage, LastTransitionTime: metav1.Now()},
			{Type: triagev1alpha1.ConditionInForce, Status: metav1.ConditionTrue, Reason: triagev1alpha1.ReasonVerdict,
				Message: "The Verdict fixed decides Pass.", LastTransitionTime: metav1.Now()},
		},
	}
	require.NoError(t, w.c.Status().Update(t.Context(), a))

	require.NoError(t, w.reconcile(t))

	var got triagev1alpha1.Assessment
	require.NoError(t, w.c.Get(t.Context(), client.ObjectKeyFromObject(a), &got))
	require.Equal(t, triagev1alpha1.ReasonQueued,
		meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady).Reason)
	require.Nil(t, meta.FindStatusCondition(got.Status.Conditions, triagev1alpha1.ConditionInForce))
	require.Nil(t, got.Status.Verdict)
}

// A conflict on the queueing of a case, which the Assessment controller's own writes of the case can cause, reads the
// case again and queues it: a hand-out that was paid for is made.
func TestAConflictOnTheQueueOfACaseIsRetried(t *testing.T) {
	conflicts := 0
	w := newWorld(t, investigationWith(3, nil), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object,
			opts ...client.SubResourceUpdateOption) error {
			if _, isAssessment := obj.(*triagev1alpha1.Assessment); isAssessment && conflicts == 0 {
				conflicts++
				return apierrors.NewConflict(schema.GroupResource{Group: "triage.vexplain.bedag.ch", Resource: "assessments"},
					obj.GetName(), errors.New("the object has been modified"))
			}
			return c.SubResource(sub).Update(ctx, obj, opts...)
		},
	})

	require.NoError(t, w.reconcile(t))
	require.Equal(t, 1, conflicts)
	var list triagev1alpha1.AssessmentList
	require.NoError(t, w.c.List(t.Context(), &list))
	require.Len(t, list.Items, 3)
	for _, a := range list.Items {
		ready := meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady)
		require.NotNil(t, ready, a.Name)
		require.Equal(t, triagev1alpha1.ReasonQueued, ready.Reason, a.Name)
	}
	require.Equal(t, ptr.To[int32](3), w.investigation(t).Status.Cases.Charged)
}

// While the playbook's controller hasn't checked the triage section as it is now, an Investigation hands out nothing,
// keeps its status, and looks again within seconds. While the section isn't valid, it says so. Once the section is
// valid, the next look hands out.
func TestAnInvestigationWaitsForThePlaybooksCheck(t *testing.T) {
	for name, tc := range sectionChecks {
		t.Run(name, func(t *testing.T) {
			inv := investigationWith(3, nil)
			inv.Finalizers = []string{"triage.vexplain.bedag.ch/investigation"}
			w := newWorld(t, inv, interceptor.Funcs{}, tc.change)
			before := w.investigation(t)

			result, err := w.reconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: w.key})
			require.NoError(t, err)
			require.Zero(t, w.assessments(t))
			got := w.investigation(t)
			if tc.says {
				require.Zero(t, result)
				ready := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionReady)
				require.NotNil(t, ready)
				require.Equal(t, metav1.ConditionFalse, ready.Status)
				require.Equal(t, configv1beta1.ReasonInvalid, ready.Reason)
				require.Equal(t, "The triage section of the Playbook cves isn't valid, so nothing is handed out: "+
					wrongSection, ready.Message)
				require.True(t, meta.IsStatusConditionTrue(got.Status.Conditions, configv1beta1.ConditionStalled))
			} else {
				require.Equal(t, ctrl.Result{RequeueAfter: 5 * time.Second}, result)
				require.Equal(t, before, got)
			}

			changePlaybook(t, w.c, checkedValid)
			require.NoError(t, w.reconcile(t))
			require.Equal(t, 3, w.assessments(t))
		})
	}
}
