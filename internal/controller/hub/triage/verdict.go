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

package triage

import (
	"context"
	"fmt"
	"slices"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/text"
)

// verdictIndex indexes the Assessments by the name of the Verdict that decides them, so that a Verdict whose selector
// no longer matches them still finds them.
const verdictIndex = "status.verdict.name"

// The controller reads the Verdicts, and writes their status; the Assessment controller reads them to decide.
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=verdicts,verbs=get;list;watch
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=verdicts/status,verbs=update

// decisive passes the changes of a Verdict that can change a decision: its creation and deletion, and an update of its
// generation, of the generation that the controller has seen, or of its deletion. Its counts and its Ready message
// change none, and passing them would make each Assessment that it selects read its evidence again.
var decisive = predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
	before, after := e.ObjectOld.(*triagev1alpha1.Verdict), e.ObjectNew.(*triagev1alpha1.Verdict)
	return before.Generation != after.Generation ||
		ptr.Deref(before.Status.ObservedGeneration, -1) != ptr.Deref(after.Status.ObservedGeneration, -1) ||
		before.DeletionTimestamp.IsZero() != after.DeletionTimestamp.IsZero()
}}

// decidingVerdictOf returns the name of the Verdict that decides the Assessment, its value in verdictIndex.
func decidingVerdictOf(obj client.Object) []string {
	if v := obj.(*triagev1alpha1.Assessment).Status.Verdict; v != nil {
		return []string{v.Name}
	}
	return nil
}

// verdicts reconciles the Verdicts: it counts what each decides, in its status.
type verdicts struct {
	// Client reads from the manager's cache, and writes.
	client.Client
}

// registerVerdicts sets up the Verdict controller with the manager, and the field index of the Assessments by the
// Verdict that decides them.
func registerVerdicts(mgr ctrl.Manager, q *queues) error {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &triagev1alpha1.Assessment{}, verdictIndex,
		decidingVerdictOf); err != nil {
		return fmt.Errorf("index the Assessments by the Verdict that decides them: %w", err)
	}
	r := &verdicts{Client: mgr.GetClient()}
	return ctrl.NewControllerManagedBy(mgr).
		// The controller's own status writes start no reconcile.
		For(&triagev1alpha1.Verdict{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// An Assessment that comes, goes, or changes its labels or what counts of it changes the counts of the Verdicts
		// that select it, before the change and after it.
		Watches(&triagev1alpha1.Assessment{}, both(r.verdictsOfAssessments)).
		WithOptions(controller.Options{NewQueue: q.newQueue}).
		Named(verdictController).
		Complete(r)
}

// Reconcile counts the Assessments that the Verdict selects: those it decides, the judged ones whose proposal differs
// from its outcome, which it overrules whether or not it decides them, and those where another Verdict states
// otherwise, as the Assessments are decided once the Verdict's generation is seen; and it writes that generation, from
// which on the Verdict counts.
func (r *verdicts) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var v triagev1alpha1.Verdict
	if err := r.Get(ctx, req.NamespacedName, &v); err != nil || deleting(&v) {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	conditions.Observe(&v.Status.ObservedGeneration, v.Generation)
	selector, err := metav1.LabelSelectorAsSelector(&v.Spec.AssessmentSelector)
	if err != nil {
		v.Status.Assessments = nil
		// The error quotes the selector's keys and values, whose length nothing limits, so it is cut as the controller's
		// other condition messages are: a status that the API server refuses would leave the generation unseen for good.
		conditions.SetReady(&v.Status.Conditions, metav1.Condition{Status: metav1.ConditionFalse,
			Reason: configv1alpha1.ReasonInvalid, Message: text.CutChars(text.Printable(
				fmt.Sprintf("The selector selects nothing: %v", err)), maxMessageChars),
			ObservedGeneration: v.Generation}, conditions.Stalled)
		return ctrl.Result{}, r.writeStatus(ctx, &v)
	}
	var selected triagev1alpha1.AssessmentList
	if err := r.List(ctx, &selected, client.MatchingLabelsSelector{Selector: selector}); err != nil {
		return ctrl.Result{}, fmt.Errorf("list the Assessments of the Verdict %s: %w", v.Name, err)
	}
	var all triagev1alpha1.VerdictList
	if err := r.List(ctx, &all); err != nil {
		return ctrl.Result{}, fmt.Errorf("list the Verdicts: %w", err)
	}
	// The Verdict counts as it is now, with the generation that this reconcile sees.
	others := make([]triagev1alpha1.Verdict, 0, len(all.Items)+1)
	for _, other := range all.Items {
		if other.Name != v.Name {
			others = append(others, other)
		}
	}
	others = append(others, v)

	var inForce, overruled, conflicting int32
	for i := range selected.Items {
		a := &selected.Items[i]
		// The Verdict overrules every judged proposal that differs from its outcome, also where another decides.
		if phaseOf(a) == judgedPhase && (a.Status.Proposal == nil || a.Status.Proposal.Outcome != counted(v.Spec.Outcome)) {
			overruled++
		}
		d := decide(a, selectingOf(others, a.Labels), !superseded(a))
		switch {
		case d.verdict != nil && d.verdict.Name == v.Name:
			inForce++
			if len(d.conflicting) > 0 {
				conflicting++
			}
		case slices.Contains(d.conflicting, v.Name):
			conflicting++
		}
	}
	total := int32(len(selected.Items))
	v.Status.Assessments = &triagev1alpha1.VerdictAssessments{Selected: &total, InForce: &inForce, Overruled: &overruled,
		Conflicting: &conflicting}
	conditions.SetReady(&v.Status.Conditions, metav1.Condition{Status: metav1.ConditionTrue,
		Reason: configv1alpha1.ReasonValid, Message: fmt.Sprintf("The Verdict selects %d Assessments, and decides %d.",
			total, inForce), ObservedGeneration: v.Generation}, conditions.None)
	return ctrl.Result{}, r.writeStatus(ctx, &v)
}

// writeStatus writes the Verdict's status.
func (r *verdicts) writeStatus(ctx context.Context, v *triagev1alpha1.Verdict) error {
	if err := r.Status().Update(ctx, v); err != nil {
		return fmt.Errorf("write the status of the Verdict %s: %w", v.Name, err)
	}
	return nil
}

// superseded says whether the Assessment's own status says that its evidence is no longer current, which only the
// Assessment controller knows, since it reads the evidence.
func superseded(a *triagev1alpha1.Assessment) bool {
	c := meta.FindStatusCondition(a.Status.Conditions, triagev1alpha1.ConditionInForce)
	return c != nil && c.Reason == triagev1alpha1.ReasonSuperseded
}

// verdictsOfAssessments returns the requests of the Verdicts whose selector matches one of the Assessments' labels.
// A list that fails is logged and its requests dropped, as a map function can do nothing else: a list from the
// manager's cache fails only while the cache isn't synced, and the Verdict's counts follow at the next event of one of
// its Assessments, or at the latest at the manager's resync of its cache.
func (r *verdicts) verdictsOfAssessments(ctx context.Context, objs ...client.Object) []reconcile.Request {
	var list triagev1alpha1.VerdictList
	if err := r.List(ctx, &list); err != nil {
		logf.FromContext(ctx).Error(err, "Could not list the Verdicts that a change of an Assessment concerns")
		return nil
	}
	names := sets.New[string]()
	for _, obj := range objs {
		for _, v := range selectingOf(list.Items, obj.GetLabels()) {
			names.Insert(v.Name)
		}
	}
	return requestsOf(names)
}

// assessmentsOfVerdicts returns the requests of the Assessments that a change of the Verdicts concerns: those that
// their selectors match, and those that they decide, which a narrowed selector or a deletion lets go. A list that fails
// is logged and its requests dropped, as a map function can do nothing else: a list from the manager's cache fails only
// while the cache isn't synced, and an Assessment that it misses is decided again at its own next event, or at the
// latest at the manager's resync of its cache.
func (r *assessments) assessmentsOfVerdicts(ctx context.Context, objs ...client.Object) []reconcile.Request {
	log := logf.FromContext(ctx)
	names := sets.New[string]()
	add := func(list *triagev1alpha1.AssessmentList) {
		for _, a := range list.Items {
			names.Insert(a.Name)
		}
	}
	for _, obj := range objs {
		v := obj.(*triagev1alpha1.Verdict)
		if selector, err := metav1.LabelSelectorAsSelector(&v.Spec.AssessmentSelector); err == nil {
			var matched triagev1alpha1.AssessmentList
			if err := r.List(ctx, &matched, client.MatchingLabelsSelector{Selector: selector}); err != nil {
				log.Error(err, "Could not list the Assessments that a Verdict selects", "verdict", v.Name)
			}
			add(&matched)
		}
		var decided triagev1alpha1.AssessmentList
		if err := r.List(ctx, &decided, client.MatchingFields{verdictIndex: v.Name}); err != nil {
			log.Error(err, "Could not list the Assessments that a Verdict decides", "verdict", v.Name)
		}
		add(&decided)
	}
	return requestsOf(names)
}

// requestsOf returns the requests of the cluster-scoped objects of the names.
func requestsOf(names sets.Set[string]) []reconcile.Request {
	requests := make([]reconcile.Request, 0, names.Len())
	for _, name := range sets.List(names) {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKey{Name: name}})
	}
	return requests
}

// both returns the handler that enqueues what requests returns for the object of each event, and for an update for
// the object before it and after it.
func both(requests func(ctx context.Context, objs ...client.Object) []reconcile.Request) handler.EventHandler {
	enqueue := func(q workqueue.TypedRateLimitingInterface[reconcile.Request], rs []reconcile.Request) {
		for _, r := range rs {
			q.Add(r)
		}
	}
	return handler.Funcs{
		CreateFunc: func(ctx context.Context, e event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, requests(ctx, e.Object))
		},
		UpdateFunc: func(ctx context.Context, e event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, requests(ctx, e.ObjectOld, e.ObjectNew))
		},
		DeleteFunc: func(ctx context.Context, e event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, requests(ctx, e.Object))
		},
		GenericFunc: func(ctx context.Context, e event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, requests(ctx, e.Object))
		},
	}
}
