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

package config

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/text"
)

const (
	// catalogWait is how long the controller waits before it compiles a playbook again, while the catalog hasn't
	// loaded, or after the catalog changed during a compile.
	catalogWait = 5 * time.Second
	// kindWait is how long the controller waits before it compiles again a playbook that names a kind which isn't
	// found. Nothing else compiles it again when a CRD that serves the kind is installed, and the manager's RESTMapper
	// discovers a group again when it misses a kind.
	kindWait = time.Minute
)

const (
	// eventReasonPlaybookTriageInvalid is the reason of the event of a playbook whose triage section turns wrong.
	eventReasonPlaybookTriageInvalid = "PlaybookTriageInvalid"
	// eventActionReconcile is what the controller was doing when it recorded an event, which the events API requires.
	eventActionReconcile = "Reconcile"
)

// ruleIndex is the field index of the playbooks by the Rules that they name, through which a Rule's change reaches the
// playbooks that name it.
const ruleIndex = "spec.rules.rule"

// PlanSink takes each playbook's plan as the Playbook controller compiles it.
type PlanSink interface {
	SetPlan(p *playbook.Plan)
	DeletePlan(name string)
	// CatalogGeneration returns a number that moves with each change of the catalog that can change a plan: a plan
	// compiled at one generation and set at another may have missed a change.
	CatalogGeneration() uint64
}

// PlaybookReconciler compiles a Playbook with the Rules that it names into a plan, records in the Playbook's status
// whether the plan can run, and hands the plan to Plans.
type PlaybookReconciler struct {
	client.Client
	Scheme  *runtime.Scheme
	Catalog playbook.Catalog
	Kinds   playbook.Kinds
	Plans   PlanSink
	// Triage returns what is wrong with a playbook's triage section. It is the triage plane's check, which the manager's
	// setup hands in; nil: nothing checks the section, and no condition is written.
	Triage   func(*configv1beta1.PlaybookTriage) error
	Recorder events.EventRecorder
	Changes  <-chan event.GenericEvent // playbooks to compile again, since the catalog changed; nil: none
	// Clusters receives when the clusters whose discovery Kinds knows changed, which can change any playbook's kinds:
	// every playbook compiles again then; nil: never.
	Clusters <-chan struct{}
}

// The controller reads Playbooks and the Rules that they name, and writes only the Playbooks' status and events, which
// manager-role grants.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=playbooks,verbs=get;list;watch
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=playbooks/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=rules,verbs=get;list;watch

// Reconcile checks the Playbook's triage section, then compiles the Playbook. The section comes first, since the check
// needs the Playbook's text alone: a catalog that hasn't loaded, or a cluster out of reach, doesn't hold it up. Its
// error doesn't hold up the rules either: the plan reaches the engine all the same, unless the catalog or a cluster
// isn't read yet, when the next try follows the back-off. A Playbook that is gone withdraws its plan.
func (r *PlaybookReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var pb configv1beta1.Playbook
	if err := r.Get(ctx, req.NamespacedName, &pb); err != nil {
		if apierrors.IsNotFound(err) {
			r.Plans.DeletePlan(req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	triageErr := r.checkTriage(ctx, &pb)
	result, err := r.compile(ctx, &pb)
	if err := errors.Join(triageErr, err); err != nil {
		return ctrl.Result{}, err
	}
	return result, nil
}

// checkTriage writes into the Playbook's status whether its triage section is valid, and removes the condition of a
// Playbook without the section. Once the status is written, it records an event when the condition turned False.
//
// It sets the condition in a copy, which pb becomes once it is written. So after a write that failed, the write of Ready
// that follows doesn't store the condition without its event, and after one that succeeded, it doesn't conflict.
func (r *PlaybookReconciler) checkTriage(ctx context.Context, pb *configv1beta1.Playbook) error {
	if r.Triage == nil {
		return nil
	}
	next := pb.DeepCopy()
	var changed, turnedFalse bool
	if pb.Spec.Triage == nil {
		changed = meta.RemoveStatusCondition(&next.Status.Conditions, configv1beta1.ConditionTriageValid)
	} else {
		valid := metav1.Condition{Type: configv1beta1.ConditionTriageValid, Status: metav1.ConditionTrue,
			Reason: configv1beta1.ReasonValid, Message: "The triage section's expressions compile.",
			ObservedGeneration: pb.Generation}
		if err := r.Triage(pb.Spec.Triage); err != nil {
			valid.Status, valid.Reason = metav1.ConditionFalse, configv1beta1.ReasonInvalid
			valid.Message = text.TruncateChars(err.Error())
			turnedFalse = !meta.IsStatusConditionFalse(pb.Status.Conditions, configv1beta1.ConditionTriageValid)
		}
		changed = meta.SetStatusCondition(&next.Status.Conditions, valid)
	}
	if !changed {
		return nil
	}
	if err := r.Status().Update(ctx, next); err != nil {
		return client.IgnoreNotFound(err)
	}
	*pb = *next
	if turnedFalse {
		// The events API limits a note in bytes, and the condition's message is cut in characters.
		message := meta.FindStatusCondition(pb.Status.Conditions, configv1beta1.ConditionTriageValid).Message
		r.Recorder.Eventf(pb, nil, corev1.EventTypeWarning, eventReasonPlaybookTriageInvalid, eventActionReconcile, "%s",
			text.TruncateBytes(message))
	}
	return nil
}

// compile compiles the Playbook with the Rules that it names, as the cache holds them, and hands the plan to Plans,
// Ready or not, so that the results of a playbook that can't run say why, in place of what they last said. The
// status gets the plan's readiness: Ready True with reason Valid, or False, and Stalled, with the plan's reason and
// message, cut in characters, as the engine cuts the results that repeat it; the rules that nothing feeds, in
// unfedRules; and the generation. A playbook that names a kind which isn't found is compiled again after kindWait.
//
// Until the catalog has loaded, it compiles nothing and looks again after catalogWait, since a type that the catalog
// doesn't know yet reads as one that nothing produces. Meanwhile a Playbook without a status gets Ready Unknown, with
// reason CatalogLoading, and Reconciling, since kstatus reads an object without a status as current; one that has a
// status keeps it, so that a start of the manager changes no status. While Kinds can't say yet whether a kind exists,
// since the hub hasn't read yet what a Spoke's cluster serves, it sets no plan and looks again after kindWait, alike,
// with reason ClustersLoading and the clusters' names. Another error of Kinds, such as a failed discovery of a
// cluster's API, says nothing of the kinds, so it is returned, and the playbook compiled again; one that says that the
// hub has no Spoke makes a plan that isn't Ready, which says so.
func (r *PlaybookReconciler) compile(ctx context.Context, pb *configv1beta1.Playbook) (ctrl.Result, error) {
	if !r.Catalog.Synced() {
		return r.wait(ctx, pb, configv1beta1.ReasonCatalogLoading, "the engine hasn't loaded the hub's evidence yet",
			catalogWait)
	}
	generation := r.Plans.CatalogGeneration()
	byName := make(map[string]*configv1beta1.Rule, len(pb.Spec.Rules))
	for _, entry := range pb.Spec.Rules {
		var rule configv1beta1.Rule
		switch err := r.Get(ctx, client.ObjectKey{Name: entry.Rule}, &rule); {
		case err == nil:
			byName[entry.Rule] = &rule
		case !apierrors.IsNotFound(err): // a missing Rule is the plan's RuleNotFound
			return ctrl.Result{}, err
		}
	}
	plan, err := playbook.Compile(pb, byName, r.Catalog, generation, r.Kinds)
	if errors.Is(err, playbook.ErrUnread) {
		// A Spoke that is never Ready leaves its cluster unread for as long.
		return r.wait(ctx, pb, configv1beta1.ReasonClustersLoading, err.Error(), kindWait)
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	// The engine takes the plan before the status is written, so that a write that fails never leaves it running the
	// last plan.
	r.Plans.SetPlan(plan)

	readiness := plan.Readiness()
	ready := metav1.Condition{
		Status: metav1.ConditionFalse, Reason: readiness.Reason, Message: text.TruncateChars(readiness.Message),
		ObservedGeneration: pb.Generation,
	}
	if readiness.Ready {
		ready.Status = metav1.ConditionTrue
	}
	unfedChanged := !slices.Equal(pb.Status.UnfedRules, readiness.Unfed)
	pb.Status.UnfedRules = readiness.Unfed
	// A playbook that isn't Ready can't run until it, a Rule that it names or the collectors change: the controller is
	// stalled.
	if err := conditions.WriteReady(ctx, r.Client, pb, &pb.Status.Conditions, &pb.Status.ObservedGeneration,
		pb.Generation, ready, conditions.Stalled, unfedChanged); err != nil {
		return ctrl.Result{}, err
	}
	var wait time.Duration
	if readiness.Reason == configv1beta1.ReasonKindNotFound {
		wait = kindWait
	}
	// A type or a kind that changed since the generation was read may be missing from the plan, and Changes names only
	// the playbooks whose plans the sink held at the change. catalogWait is the shorter wait, so it wins.
	if r.Plans.CatalogGeneration() != generation {
		wait = catalogWait
	}
	return ctrl.Result{RequeueAfter: wait}, nil
}

// wait gives a Playbook without a status Ready Unknown, with reason and message, and Reconciling, while the controller
// can't compile it yet, and looks again after the time given.
func (r *PlaybookReconciler) wait(ctx context.Context, pb *configv1beta1.Playbook, reason, message string,
	after time.Duration) (ctrl.Result, error) {
	if pb.Status.ObservedGeneration == nil {
		waiting := metav1.Condition{Status: metav1.ConditionUnknown, Reason: reason,
			Message: text.TruncateChars(message), ObservedGeneration: pb.Generation}
		if err := conditions.WriteReady(ctx, r.Client, pb, &pb.Status.Conditions, &pb.Status.ObservedGeneration,
			pb.Generation, waiting, conditions.Reconciling, false); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{RequeueAfter: after}, nil
}

// playbooksNaming maps a Rule to the playbooks that name it.
func (r *PlaybookReconciler) playbooksNaming(ctx context.Context, rule client.Object) []reconcile.Request {
	var list configv1beta1.PlaybookList
	if err := r.List(ctx, &list, client.MatchingFields{ruleIndex: rule.GetName()}); err != nil {
		logf.FromContext(ctx).Error(err, "Could not list the Playbooks that name a Rule", "rule", rule.GetName())
		return nil
	}
	requests := make([]reconcile.Request, len(list.Items))
	for i := range list.Items {
		requests[i] = reconcile.Request{NamespacedName: client.ObjectKey{Name: list.Items[i].Name}}
	}
	return requests
}

// rulesNamed returns the names of the Rules that a Playbook names: its values in ruleIndex.
func rulesNamed(obj client.Object) []string {
	pb := obj.(*configv1beta1.Playbook)
	names := make([]string, len(pb.Spec.Rules))
	for i, entry := range pb.Spec.Rules {
		names[i] = entry.Rule
	}
	return names
}

// SetupWithManager sets up the controller with the Manager, and the field index of its watch of Rules.
func (r *PlaybookReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &configv1beta1.Playbook{}, ruleIndex,
		rulesNamed); err != nil {
		return fmt.Errorf("index the Playbooks by the Rules that they name: %w", err)
	}
	b := ctrl.NewControllerManagedBy(mgr).
		// Only a new object or a changed spec needs a reconcile. The controller's own status writes must not start
		// another one.
		For(&configv1beta1.Playbook{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// A Rule that appears, goes or changes its spec changes the plans that name it. Its status changes none.
		Watches(&configv1beta1.Rule{}, handler.EnqueueRequestsFromMapFunc(r.playbooksNaming),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("config-playbook")
	if r.Changes != nil {
		b = b.WatchesRawSource(source.Channel(r.Changes, &handler.EnqueueRequestForObject{}))
	}
	if r.Clusters != nil {
		b = b.WatchesRawSource(source.Func(r.watchClusters))
	}
	return b.Complete(r)
}

// watchClusters queues every Playbook into q each time Clusters receives, until ctx ends. A playbook under way when it
// receives is compiled again after, so none keeps kinds read before the change.
func (r *PlaybookReconciler) watchClusters(ctx context.Context,
	q workqueue.TypedRateLimitingInterface[reconcile.Request]) error {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.Clusters:
			}
			var list configv1beta1.PlaybookList
			if err := r.List(ctx, &list); err != nil {
				logf.FromContext(ctx).Error(err, "Could not list the Playbooks to compile again for a change of the clusters")
				continue
			}
			for i := range list.Items {
				q.Add(reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
			}
		}
	}()
	return nil
}
