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

package workers

import (
	"context"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/source"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	"github.com/bedag/vexplain/internal/remote"
)

// Finalizer holds a Spoke until the workers controller has cleaned up after its cluster.
const Finalizer = "vexplain.bedag.ch/spoke-workers"

const (
	// notStarted is how soon a Spoke is reconciled again that came before Start.
	notStarted = time.Second
	// identityRetry is how soon a Spoke is tried again whose cluster isn't the one it recorded, or can't say.
	identityRetry = time.Minute
	// The back-off of a Spoke whose set ended with a worker's error.
	firstRetry, lastRetry = time.Second, 5 * time.Minute
)

// The controller holds each Spoke with its finalizer, reads the admin's Secret of each spoke and the hub's own through
// the API reader, and deletes a cluster's copies and heartbeats on the hub. Markers generate no bindings:
// config/rbac/hub/role_binding.yaml binds the Role.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=spokes,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=spokes/finalizers,verbs=update
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=hubevidences;collectorheartbeats,verbs=get;list;delete
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get,namespace=vexplain-hub

// Reconciler is the workers controller: it runs a set of workers for each Ready Spoke, on the hub's leader. It holds the
// Spoke with Finalizer, starts its set when the Spoke is Ready, stops the set when it isn't, and starts it again when
// the Spoke's credential changes; it cleans up after a deleted Spoke, and sweeps the copies of clusters that no Spoke
// names.
type Reconciler struct {
	client.Client                   // the hub's cluster: Spokes, from the cache
	APIReader         client.Reader // the hub's Secrets
	OperatorNamespace string
	// Hub is the hub API server: one client and connection for every set, with no client-side limit of its own.
	Hub client.WithWatch
	// Local gives the hub's own in-cluster config, for the Spoke of the hub's own cluster. Nil means
	// rest.InClusterConfig.
	Local func() (*rest.Config, error)
	// Connect builds a Spoke's clients; nil: remote.Config or remote.InClusterConfig, then remote.NewClients.
	Connect func(ctx context.Context, spoke *configv1alpha1.Spoke) (remote.Clients, error)
	// Registry keeps what each set last read of its cluster, its namespaces and its discovery, also while its Spoke
	// isn't Ready; the clean-up of a deleted Spoke forgets it.
	Registry *clusters.Registry
	// NamespacesChanged hears of each change of the labels of a cluster's namespaces, its set's first read of them
	// included.
	NamespacesChanged func(cluster string)
	// newWorkers gives a set's workers; nil: workersOf's. A test hands in its own.
	newWorkers func(cluster string, clients remote.Clients) []worker

	mu      sync.Mutex
	parent  context.Context         // the manager's, from Start on: every set's context derives from it
	sets    map[string]*set         // by Spoke
	ended   chan event.GenericEvent // the Spokes whose set a worker's error ended, after their back-off
	backoff workqueue.TypedRateLimiter[string]
}

// SetupWithManager registers the controller and adds the Reconciler as a runnable of the leader, whose Start gives the
// sets their context.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.sets = map[string]*set{}
	r.ended = make(chan event.GenericEvent)
	r.backoff = workqueue.NewTypedItemExponentialFailureRateLimiter[string](firstRetry, lastRetry)
	if err := mgr.Add(r); err != nil {
		return err
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&configv1alpha1.Spoke{}).
		WatchesRawSource(source.Channel(r.ended, &handler.EnqueueRequestForObject{})).
		Named("spoke-workers").
		WithOptions(controller.Options{MaxConcurrentReconciles: 4}).
		Complete(r)
}

// NeedLeaderElection says that the Reconciler runs on the leader only, as its controller does: two would copy every
// record twice.
func (r *Reconciler) NeedLeaderElection() bool { return true }

// Start keeps ctx as the parent of every set, sweeps once the cache has synced and then every sweepEvery, and stops
// every set once ctx ends.
func (r *Reconciler) Start(ctx context.Context) error {
	r.mu.Lock()
	r.parent = ctx
	r.mu.Unlock()
	// The sweep lists the Spokes from the cache, which waits for the cache to sync.
	wait.UntilWithContext(ctx, r.sweep, sweepEvery)
	r.stopAll(ctx)
	return nil
}

// Reconcile adds Finalizer to a Spoke that lacks it. It cleans up after a Spoke that is being deleted, keeps the set of
// a Ready one running with its credential, and stops the set of any other. It returns the errors of the hub's API
// servers, so that the request is tried again.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	r.mu.Lock()
	parent := r.parent
	r.mu.Unlock()
	if parent == nil {
		return ctrl.Result{RequeueAfter: notStarted}, nil
	}
	var spoke configv1alpha1.Spoke
	switch err := r.Get(ctx, req.NamespacedName, &spoke); {
	case apierrors.IsNotFound(err):
		// Someone removed the finalizer by hand.
		r.backoff.Forget(req.Name)
		r.stop(ctx, req.Name)
		r.Registry.Forget(req.Name)
		return ctrl.Result{}, nil
	case err != nil:
		return ctrl.Result{}, err
	}
	if !spoke.DeletionTimestamp.IsZero() {
		if !controllerutil.ContainsFinalizer(&spoke, Finalizer) {
			r.backoff.Forget(spoke.Name)
			r.stop(ctx, spoke.Name)
			r.Registry.Forget(spoke.Name)
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, r.cleanUp(ctx, &spoke)
	}
	if !controllerutil.ContainsFinalizer(&spoke, Finalizer) {
		before := spoke.DeepCopy()
		controllerutil.AddFinalizer(&spoke, Finalizer)
		if err := r.Patch(ctx, &spoke, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}
	r.Registry.See(spoke.Name)
	if !meta.IsStatusConditionTrue(spoke.Status.Conditions, configv1alpha1.ConditionReady) {
		r.backoff.Forget(spoke.Name)
		r.stop(ctx, spoke.Name)
		return ctrl.Result{}, nil
	}
	return r.run(ctx, parent, &spoke)
}

// connect builds the Spoke's clients through Connect, or else through the one seam of a Spoke's credential.
func (r *Reconciler) connect(ctx context.Context, spoke *configv1alpha1.Spoke) (remote.Clients, error) {
	if r.Connect != nil {
		return r.Connect(ctx, spoke)
	}
	local := r.Local
	if local == nil {
		local = rest.InClusterConfig
	}
	cfg, err := remote.SpokeConfig(ctx, r.APIReader, r.OperatorNamespace, spoke, local)
	if err != nil {
		return remote.Clients{}, err
	}
	return remote.NewClients(cfg)
}

// withheld returns the text of err, a cluster's, without any token that the hub holds for the Spoke's cluster: a
// cluster's text can echo what the hub sent.
func (r *Reconciler) withheld(ctx context.Context, spoke *configv1alpha1.Spoke, err error) string {
	tokens, _ := remote.Tokens(ctx, r.APIReader, r.OperatorNamespace, spoke)
	return remote.Withhold(err.Error(), tokens)
}
