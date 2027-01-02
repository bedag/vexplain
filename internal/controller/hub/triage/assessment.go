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
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/fleetclient"
)

// ledgerFinalizer keeps an Assessment until the controller has deleted its ledger entries, of every attempt: the ledger
// is kept while its Assessment exists, and nothing else deletes it.
const ledgerFinalizer = "triage.vexplain.bedag.ch/ledger"

// lookEvery is how often the controller looks at every running case again, and at the queue of each playbook.
const lookEvery = 15 * time.Second

// The controller hands out and finalizes the Assessments, and reads each one from the API server; it reads the
// AgentProfile that a case is handed to.
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=assessments,verbs=get;update
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=agentprofiles,verbs=get;list;watch

// It reads a run's submission and watches the submissions in the hub API server, and deletes a deleted Assessment's
// ledger entries.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=ledgerentries,verbs=list;watch;delete

// It hands a case out with a token of the manager's own ServiceAccount.
// +kubebuilder:rbac:groups="",resources=serviceaccounts/token,resourceNames=vexplain-hub-controller-manager,verbs=create,namespace=vexplain-hub

// assessments reconciles the Assessments: it hands queued cases to their runners, and records how each run ends.
type assessments struct {
	// Client reads from the manager's cache, and writes.
	client.Client
	// reader reads from the API server.
	reader   client.Reader
	opts     Options
	handouts *handouts
	// sent holds what each Send returned, by handle; answers the runner's last answer about each task; finished when the
	// controller first saw a task completed; calls the keys of the runner calls that run outside the reconcile; and
	// failures how the failed hand-outs of each case's current run ended, by attempt, as far as this manager saw them.
	sent, answers, finished, calls, failures sync.Map
	// wake asks for the Assessment of the name to be reconciled.
	wake func(name string)
}

// registerAssessments sets up the Assessment controller with the manager, its look at the running and queued cases
// every lookEvery, and its watches of the submissions and the Starts in the hub API server.
func registerAssessments(mgr ctrl.Manager, o Options, q *queues) error {
	events := make(chan event.GenericEvent)
	r := &assessments{Client: mgr.GetClient(), reader: mgr.GetAPIReader(), opts: o, handouts: newHandouts()}
	var untilStopped manager.Runnable
	r.wake, untilStopped = wakeOver(events)
	if err := mgr.Add(untilStopped); err != nil {
		return fmt.Errorf("add the end of the wakes: %w", err)
	}
	if err := mgr.Add(r.ticker(events)); err != nil {
		return fmt.Errorf("add the look at the running cases: %w", err)
	}
	for _, label := range []string{fleetv1alpha1.LabelSubmission, fleetv1alpha1.LabelStart} {
		if err := mgr.Add(&submissions{hub: o.Hub, wake: r.wake, label: label}); err != nil {
			return fmt.Errorf("add the watch of the ledger's entries labelled %s: %w", label, err)
		}
	}
	if err := mgr.Add(&superseder{changes: o.RecordChanges, reader: mgr.GetClient(), wake: r.wake}); err != nil {
		return fmt.Errorf("add the look at the cases whose records changed: %w", err)
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&triagev1alpha1.Assessment{}).
		// The agent's switch, and a profile that becomes ready, concern the running and queued cases.
		Watches(&configv1beta1.OperatorConfig{}, handler.EnqueueRequestsFromMapFunc(r.looks),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&configv1alpha1.AgentProfile{}, handler.EnqueueRequestsFromMapFunc(r.looks)).
		// An Investigation that is disabled or deleted no longer wants its cases.
		Watches(&triagev1alpha1.Investigation{}, handler.EnqueueRequestsFromMapFunc(r.assessmentsOf),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// A Verdict that comes, goes or changes, its status too, which says from when on it counts, changes what counts
		// of the Assessments that it selects or decided, before the change and after it.
		Watches(&triagev1alpha1.Verdict{}, both(r.assessmentsOfVerdicts), builder.WithPredicates(decisive)).
		// A playbook's triage section says what a case's current evidence is, so its change decides each of the
		// playbook's Assessments again.
		Watches(&configv1beta1.Playbook{}, handler.EnqueueRequestsFromMapFunc(r.assessmentsOfPlaybook),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		WatchesRawSource(source.Channel(events, &handler.EnqueueRequestForObject{})).
		// One Assessment at a time, so that two hand-outs never count the running cases at once. The worker never waits
		// on a runner: every call to one runs outside the reconcile.
		WithOptions(controller.Options{MaxConcurrentReconciles: 1, NewQueue: q.newQueue}).
		Named(assessmentController).
		Complete(r)
}

// wakeOver returns a wake that sends on events, and the runnable that ends it with the manager: nothing reads events
// once the controller has stopped, and a wake that waited on would hold the manager's stop.
func wakeOver(events chan<- event.GenericEvent) (wake func(name string), untilStopped manager.Runnable) {
	stopped := make(chan struct{})
	return func(name string) {
			select {
			case events <- event.GenericEvent{Object: &triagev1alpha1.Assessment{ObjectMeta: metav1.ObjectMeta{Name: name}}}:
			case <-stopped:
			}
		}, manager.RunnableFunc(func(ctx context.Context) error {
			<-ctx.Done()
			close(stopped)
			return nil
		})
}

// ticker returns the runnable that, every lookEvery of the clock, asks for the looks.
func (r *assessments) ticker(events chan<- event.GenericEvent) manager.Runnable {
	return manager.RunnableFunc(func(ctx context.Context) error {
		ticker := r.opts.Clock.NewTicker(lookEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C():
			}
			for _, req := range r.looks(ctx, nil) {
				select {
				case <-ctx.Done():
					return nil
				case events <- event.GenericEvent{Object: &triagev1alpha1.Assessment{
					ObjectMeta: metav1.ObjectMeta{Name: req.Name}}}:
				}
			}
		}
	})
}

// looks returns the requests of every running Assessment, and of one queued Assessment of each playbook, whose
// reconcile hands out the playbook's queue in its order. A queued Assessment that no Investigation names yet is still
// being queued, and hands out nothing.
func (r *assessments) looks(ctx context.Context, _ client.Object) []reconcile.Request {
	var list triagev1alpha1.AssessmentList
	if err := r.List(ctx, &list); err != nil {
		logf.FromContext(ctx).Error(err, "Could not list the Assessments to look at them again")
		return nil
	}
	var requests []reconcile.Request
	queues := map[string]bool{}
	for i := range list.Items {
		a := &list.Items[i]
		switch {
		case running(a):
		case phaseOf(a) == queuedPhase && a.Status.InvestigationRef != nil && !queues[a.Spec.PlaybookRef.Name]:
			queues[a.Spec.PlaybookRef.Name] = true
		default:
			continue
		}
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(a)})
	}
	return requests
}

// assessmentsOf returns the requests of the Assessments that the Investigation obj handed out.
func (r *assessments) assessmentsOf(ctx context.Context, obj client.Object) []reconcile.Request {
	var list triagev1alpha1.AssessmentList
	if err := r.List(ctx, &list); err != nil {
		logf.FromContext(ctx).Error(err, "Could not list the Assessments of an Investigation")
		return nil
	}
	var requests []reconcile.Request
	for i := range list.Items {
		if ref := list.Items[i].Status.InvestigationRef; ref != nil && ref.UID == string(obj.GetUID()) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return requests
}

// assessmentsOfPlaybook returns the requests of the Assessments of the playbook obj. A list that fails is logged and its
// requests dropped, as a map function can do nothing else: a list from the manager's cache fails only while the cache
// isn't synced, and an Assessment that it misses is decided again at its own next event, or at the latest at the
// manager's resync of its cache.
func (r *assessments) assessmentsOfPlaybook(ctx context.Context, obj client.Object) []reconcile.Request {
	var list triagev1alpha1.AssessmentList
	if err := r.List(ctx, &list, client.MatchingLabels{triagev1alpha1.LabelPlaybook: obj.GetName()}); err != nil {
		logf.FromContext(ctx).Error(err, "Could not list the Assessments of a playbook", "playbook", obj.GetName())
		return nil
	}
	requests := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	return requests
}

// Reconcile says what counts of the Assessment, hands a queued case out when its profile has room, records how a running
// case ends, and lets a deleted Assessment go once its ledger entries are gone. The Assessment is read from the API
// server: a cached copy that lags behind the last write would hand a case out twice. A NotFound is dropped only when it
// is the Assessment's own.
func (r *assessments) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	now := r.opts.Clock.Now()
	var a triagev1alpha1.Assessment
	if err := r.reader.Get(ctx, req.NamespacedName, &a); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !a.DeletionTimestamp.IsZero() {
		// A deleted Assessment counts nothing from the start, however long its ledger takes to release.
		if err := r.inForce(ctx, &a); err != nil {
			return ctrl.Result{}, r.unlessGone(ctx, req.NamespacedName, err)
		}
		return ctrl.Result{}, r.unlessGone(ctx, req.NamespacedName, r.release(ctx, &a, now))
	}
	if controllerutil.AddFinalizer(&a, ledgerFinalizer) {
		if err := r.Update(ctx, &a); err != nil {
			return ctrl.Result{}, r.unlessGone(ctx, req.NamespacedName, err)
		}
	}
	// A label that didn't follow its status's last write follows it now.
	if err := r.syncLabel(ctx, &a); err != nil {
		return ctrl.Result{}, r.unlessGone(ctx, req.NamespacedName, err)
	}
	// What counts goes first, so that an Assessment that is no longer judged counts nothing before it is handed out.
	if err := r.inForce(ctx, &a); err != nil {
		return ctrl.Result{}, r.unlessGone(ctx, req.NamespacedName, err)
	}
	var result ctrl.Result
	var err error
	switch {
	case running(&a):
		err = r.check(ctx, &a, now)
		// A run that this look recorded counts as it ends.
		if err == nil && phaseOf(&a) == judgedPhase {
			err = r.inForce(ctx, &a)
		}
	case phaseOf(&a) == queuedPhase:
		result, err = r.queued(ctx, &a, now)
	}
	return result, r.unlessGone(ctx, req.NamespacedName, err)
}

// unlessGone returns err, unless it is a NotFound and the Assessment of the key is gone: a NotFound of another object,
// such as the hub API server's, is the reconcile's error.
func (r *assessments) unlessGone(ctx context.Context, key client.ObjectKey, err error) error {
	if !apierrors.IsNotFound(err) {
		return err
	}
	if apierrors.IsNotFound(r.reader.Get(ctx, key, &triagev1alpha1.Assessment{})) {
		return nil
	}
	return err
}

// running says whether the agent works on the Assessment's case: its Ready has the reason Running.
func running(a *triagev1alpha1.Assessment) bool {
	return a.DeletionTimestamp.IsZero() && readyReason(a) == triagev1alpha1.ReasonRunning
}

// queued hands out the queue of the case's profile, which this case is in, unless the Investigation that queued the case
// no longer wants it: then the case is withdrawn, as the Investigation's own withdrawal does. A case without an
// Investigation yet is one that the Investigation is still queueing. The reconcile comes back when the first case of
// the queue that waits after a failed hand-out is due.
func (r *assessments) queued(ctx context.Context, a *triagev1alpha1.Assessment, now time.Time) (ctrl.Result, error) {
	if a.Status.InvestigationRef == nil {
		return ctrl.Result{}, nil
	}
	inv, err := r.investigationOf(ctx, a)
	if err != nil {
		return ctrl.Result{}, err
	}
	if inv == nil || !enabled(inv) {
		return ctrl.Result{}, withdrawOne(ctx, r.Client, a)
	}
	profileName, _, err := r.profileNameOf(ctx, a)
	if err != nil {
		return ctrl.Result{}, err
	}
	if profileName == "" {
		return ctrl.Result{}, r.wait(ctx, a, fmt.Sprintf("The playbook %s doesn't exist or has no triage section, so "+
			"no AgentProfile takes the case.", a.Spec.PlaybookRef.Name))
	}
	next, err := r.dispatch(ctx, profileName, now)
	if err != nil || next.IsZero() {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: next.Sub(now)}, nil
}

// release lets a deleted Assessment go once its run is cancelled and its ledger entries, of every attempt, are deleted:
// it lists them until a list finds none, so that no entry written before vexplain-mcp's gate saw the deletion outlives
// it. A running case's place goes to the next in its profile's queue.
func (r *assessments) release(ctx context.Context, a *triagev1alpha1.Assessment, now time.Time) error {
	if !controllerutil.ContainsFinalizer(a, ledgerFinalizer) {
		return nil
	}
	// One list a look: a list that found entries comes back through the queue, after its pause, so that a stream of new
	// entries never holds the controller's only worker. vexplain-mcp's gate takes no call of a deleted Assessment, so
	// the run is cancelled once, by the look whose list found none.
	switch deleted, err := r.deleteEntries(ctx, a); {
	case err != nil:
		return err
	case deleted > 0:
		return fmt.Errorf("deleted %d ledger entries of the Assessment %s, which are listed again before it goes",
			deleted, a.Name)
	}
	wasRunning := readyReason(a) == triagev1alpha1.ReasonRunning
	if wasRunning {
		r.stop(ctx, a)
	}
	controllerutil.RemoveFinalizer(a, ledgerFinalizer)
	if err := r.Update(ctx, a); err != nil {
		return err
	}
	r.forget(handleOf(a))
	r.failures.Delete(a.Name)
	if wasRunning {
		_, err := r.dispatch(ctx, ptr.Deref(a.Status.AgentProfile, ""), now)
		return err
	}
	return nil
}

// deleteEntries deletes the ledger entries of the Assessment, of every attempt, that a list finds, and returns how many.
func (r *assessments) deleteEntries(ctx context.Context, a *triagev1alpha1.Assessment) (int, error) {
	entries, err := r.ledgerOf(ctx, a)
	if err != nil {
		return 0, err
	}
	for _, e := range entries {
		entry := &fleetv1alpha1.LedgerEntry{ObjectMeta: metav1.ObjectMeta{Name: e.Name}}
		if err := r.opts.Hub.Delete(ctx, entry); client.IgnoreNotFound(err) != nil {
			return 0, fmt.Errorf("delete the ledger entry %s: %w", e.Name, err)
		}
	}
	return len(entries), nil
}

// ledgerOf lists the metadata of the ledger entries of the Assessment's case, of every attempt, from the hub API server.
// The ledger names a case by its digest, so the entries of a deleted Assessment of the same name are among them.
func (r *assessments) ledgerOf(ctx context.Context, a *triagev1alpha1.Assessment) ([]metav1.PartialObjectMetadata, error) {
	entries := &metav1.PartialObjectMetadataList{}
	entries.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("LedgerEntryList"))
	run := fleetv1alpha1.LedgerEntry{Assessment: a.Name}.DerivedLabels()
	if err := fleetclient.List(ctx, r.opts.Hub, entries,
		client.MatchingLabels{fleetv1alpha1.LabelAssessment: run[fleetv1alpha1.LabelAssessment]}); err != nil {
		return nil, fmt.Errorf("list the ledger entries of the Assessment %s: %w", a.Name, err)
	}
	return entries.Items, nil
}

// investigationOf returns the Investigation that handed the case out, nil when it is gone, being deleted, or another of
// the same name.
func (r *assessments) investigationOf(ctx context.Context, a *triagev1alpha1.Assessment) (
	*triagev1alpha1.Investigation, error) {
	ref := a.Status.InvestigationRef
	if ref == nil {
		return nil, nil
	}
	var inv triagev1alpha1.Investigation
	switch err := r.Get(ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, &inv); {
	case apierrors.IsNotFound(err):
		return nil, nil
	case err != nil:
		return nil, err
	}
	if string(inv.UID) != ref.UID || !inv.DeletionTimestamp.IsZero() {
		return nil, nil
	}
	return &inv, nil
}

// profile returns the AgentProfile of the name, nil when it doesn't exist.
func (r *assessments) profile(ctx context.Context, name string) (*configv1alpha1.AgentProfile, error) {
	var p configv1alpha1.AgentProfile
	switch err := r.Get(ctx, client.ObjectKey{Name: name}, &p); {
	case apierrors.IsNotFound(err):
		return nil, nil
	case err != nil:
		return nil, err
	}
	return &p, nil
}

// profileNameOf returns the name of the AgentProfile that the case's playbook hands its cases to, and the playbook's
// condition on its triage section, nil while the section isn't checked as it is now; "" when the playbook is gone or
// has no triage section. Both are of one read, so that the check holds for the name.
func (r *assessments) profileNameOf(ctx context.Context, a *triagev1alpha1.Assessment) (string, *metav1.Condition,
	error) {
	var pb configv1beta1.Playbook
	switch err := r.Get(ctx, client.ObjectKey{Name: a.Spec.PlaybookRef.Name}, &pb); {
	case apierrors.IsNotFound(err):
		return "", nil, nil
	case err != nil:
		return "", nil, err
	}
	if pb.Spec.Triage == nil {
		return "", nil, nil
	}
	return pb.Spec.Triage.AgentProfileRef.Name,
		conditions.At(pb.Status.Conditions, configv1beta1.ConditionTriageValid, pb.Generation), nil
}

// handleOf returns the handle of the Assessment's current attempt.
func handleOf(a *triagev1alpha1.Assessment) string {
	return cases.Handle(a.Name, a.UID, ptr.Deref(a.Status.Attempt, 0))
}
