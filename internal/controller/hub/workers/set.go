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
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	"github.com/bedag/vexplain/internal/controller/hub/copier"
	"github.com/bedag/vexplain/internal/controller/hub/heartbeats"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
	"github.com/bedag/vexplain/internal/ctrlutil"
	"github.com/bedag/vexplain/internal/remote"
	"github.com/bedag/vexplain/internal/settings"
)

// stopWait is how long a set's stop waits for its workers to return.
const stopWait = 30 * time.Second

// credential is what of its Spoke a set started with: a set starts again when it changes. A change of the Spoke's labels
// alone keeps it running.
type credential struct {
	secret    string
	inCluster configv1alpha1.ServiceAccountReference
	expires   int64 // status.tokenExpirationTime in Unix seconds, which the API keeps whole; 0 where it is absent
	clusterID string
}

// credentialOf returns the credential of spoke.
func credentialOf(spoke *configv1alpha1.Spoke) credential {
	c := credential{secret: spoke.Spec.CredentialsSecretRef.Name, inCluster: spoke.Spec.InCluster.ServiceAccountRef,
		clusterID: ptr.Deref(spoke.Status.ClusterID, "")}
	if t := spoke.Status.TokenExpirationTime; t != nil {
		c.expires = t.Unix()
	}
	return c
}

// worker is a worker of a set, by its name, with the part of the cluster that it keeps up to date, empty for none.
type worker struct {
	name string
	part clusters.Part
	run  interface{ Start(context.Context) error }
}

// upToDate is a worker that says when its part was last up to date, zero while it can't say.
type upToDate interface{ UpToDate() time.Time }

// earliest returns the earliest time of ws, and zero when one of them is zero.
func earliest(ws []upToDate) time.Time {
	var at time.Time
	for i, w := range ws {
		t := w.UpToDate()
		if t.IsZero() {
			return time.Time{}
		}
		if i == 0 || t.Before(at) {
			at = t
		}
	}
	return at
}

// set is the workers of one Spoke's cluster, under a context of their own.
type set struct {
	credential credential
	ctx        context.Context
	cancel     context.CancelFunc
	done       chan struct{} // closed once every worker has returned

	mu      sync.Mutex
	started time.Time       // when the set started
	running map[string]bool // the workers that haven't returned
}

// workersOf returns the workers of the cluster named, which reach it through clients and the hub through the hub
// client: the copier of its records, the builder of its reports, the writer of its Spoke-role Collectors' heartbeats,
// and the readers of its Namespaces and of its discovery into the registry.
func (r *Reconciler) workersOf(name string, clients remote.Clients) []worker {
	if r.newWorkers != nil {
		return r.newWorkers(name, clients)
	}
	return []worker{
		{"copier", clusters.PartEvidence, copier.New(copier.Options{Spoke: clients.Cluster, Hub: r.Hub, HubReader: r.Hub,
			Cluster: name, Refused: func(source string) { r.Registry.Refuse(name, source) }})},
		{"reports", clusters.PartReports, reports.New(reports.Options{Results: r.Hub, Cluster: name,
			Client: clients.Cluster})},
		{"heartbeats", "", heartbeats.New(heartbeats.Options{Collectors: clients.Kube, Hub: r.Hub, HubReader: r.Hub,
			Cluster: func(context.Context) (string, error) { return name, nil }, Role: configv1alpha1.CollectorRoleSpoke,
			Note: func(cluster, collector string, c *configv1alpha1.Collector) {
				r.Registry.SetCollector(cluster, configv1alpha1.CollectorRoleSpoke, collector, c)
			},
			Queue: "heartbeats-" + name})},
		{"namespaces", clusters.PartEvidence, &namespaces{cluster: name, kube: clients.Kube, registry: r.Registry,
			changed: r.NamespacesChanged}},
		{"discovery", "", discoveryReader{cluster: name, discovery: clients.Discovery, registry: r.Registry}},
	}
}

// run keeps the set of spoke's cluster running with its credential: it leaves a set that runs with it as it is, and
// otherwise stops the set, and starts one once the cluster proves to be the one that the Spoke recorded. A set reads the
// Spoke's Secrets anew, which can reach another cluster by now: it doesn't start then, and the Spoke is tried again
// after identityRetry, by when its own check has found the other cluster and turned it IdentityChanged.
func (r *Reconciler) run(ctx, parent context.Context, spoke *configv1alpha1.Spoke) (ctrl.Result, error) {
	key := credentialOf(spoke)
	r.mu.Lock()
	s := r.sets[spoke.Name]
	r.mu.Unlock()
	if s != nil && s.credential == key && s.ctx.Err() == nil {
		return ctrl.Result{}, nil
	}
	r.stop(ctx, spoke.Name)
	clients, err := r.connect(ctx, spoke)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("build the clients of the Spoke's cluster: %w", err)
	}
	if err := sameCluster(ctx, clients.Kube, spoke); err != nil {
		logf.FromContext(ctx).Info("Not starting the workers of the Spoke's cluster yet", "reason", r.withheld(ctx, spoke, err))
		return ctrl.Result{RequeueAfter: identityRetry}, nil
	}
	tokens, err := remote.Tokens(ctx, r.APIReader, r.OperatorNamespace, spoke)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("read the Spoke's tokens, which its workers' logs withhold: %w", err)
	}
	r.start(parent, spoke.Name, key, tokens, r.workersOf(spoke.Name, clients))
	return ctrl.Result{}, nil
}

// sameCluster says, with an error, when the cluster that kube reaches isn't the one that spoke recorded at its first
// contact, by the UID of its kube-system namespace, or can't say which it is.
func sameCluster(ctx context.Context, kube client.Reader, spoke *configv1alpha1.Spoke) error {
	id, err := ctrlutil.Within(remote.Quiet(ctx), func(ctx context.Context) (string, error) {
		return settings.ClusterID(ctx, kube)
	})
	switch {
	case err != nil:
		return fmt.Errorf("read the cluster's identity: %w", err)
	case id != ptr.Deref(spoke.Status.ClusterID, ""):
		return errors.New("the cluster that the Spoke's credential reaches isn't the one that the Spoke recorded")
	}
	return nil
}

// start runs the workers of the cluster of the Spoke named under a context of their own that parent's end ends too,
// made quiet, since a call's debug lines can carry what the hub sent, and with tokens withheld from every line, since a
// cluster's errors can echo them. The registry follows the earliest time of each part's workers from before the first
// worker starts, since one that fails at once stops the following. A worker whose Start returns an error ends the set;
// the Spoke is queued again after its back-off, which a set that ran longer than the last retry interval starts anew,
// and no error reaches the manager.
func (r *Reconciler) start(parent context.Context, name string, key credential, tokens []string, workers []worker) {
	ctx, cancel := context.WithCancel(remote.Quiet(remote.WithholdLogs(logf.IntoContext(parent,
		logf.FromContext(parent).WithName("spoke-workers").WithValues("spoke", name)), tokens)))
	log := logf.FromContext(ctx)
	s := &set{credential: key, ctx: ctx, cancel: cancel, done: make(chan struct{}), started: time.Now(),
		running: map[string]bool{}}
	byPart := map[clusters.Part][]upToDate{}
	for _, w := range workers {
		s.running[w.name] = true // all before the first starts, since one can return and take itself out at once
		if u, ok := w.run.(upToDate); ok && w.part != "" {
			byPart[w.part] = append(byPart[w.part], u)
		}
	}
	live := map[clusters.Part]func() time.Time{}
	for part, ws := range byPart {
		live[part] = func() time.Time { return earliest(ws) }
	}
	r.Registry.Follow(name, live)
	// Before any worker starts, so that the end of a set whose workers all return at once finds it.
	r.mu.Lock()
	r.sets[name] = s
	r.mu.Unlock()
	var running sync.WaitGroup
	for _, w := range workers {
		running.Go(func() {
			err := w.run.Start(ctx)
			s.mu.Lock()
			delete(s.running, w.name)
			healthy := time.Since(s.started) > lastRetry
			s.mu.Unlock()
			if err != nil && ctx.Err() == nil {
				log.Error(err, "A worker of the cluster failed; its set stops, and starts again after a back-off",
					"worker", w.name)
				r.Registry.Stopped(name) // before the cancel, which lets the copier drain its queue
				cancel()
				if healthy {
					r.backoff.Forget(name)
				}
				go r.retry(parent, name, r.backoff.When(name))
			}
		})
	}
	go func() {
		running.Wait()
		// Once the workers have ended after a worker's error, again, so that a note still in flight can't put a
		// Collector back, unless a stop took the set over, which does the same. Its next set waits for done.
		r.mu.Lock()
		own := r.sets[name] == s
		r.mu.Unlock()
		if own {
			r.Registry.Stopped(name)
		}
		close(s.done)
	}()
	// The line says when a cluster's set starts, as on a renewed token, which nothing else shows.
	log.Info("Started the workers of the Spoke's cluster")
}

// retry queues the Spoke named again once delay, its back-off, has passed, unless parent ends first.
func (r *Reconciler) retry(parent context.Context, name string, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-parent.Done():
		return
	}
	select {
	case r.ended <- event.GenericEvent{Object: &configv1alpha1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: name}}}:
	case <-parent.Done():
	}
}

// stop stops the set of the Spoke named, if one runs.
func (r *Reconciler) stop(ctx context.Context, name string) {
	r.mu.Lock()
	s := r.sets[name]
	delete(r.sets, name)
	r.mu.Unlock()
	if s != nil {
		// Before the workers are told to stop, as a stopped copier drains its queue and would seem to have caught up,
		// and again after they end, so that a note still in flight can't put a Collector back.
		r.Registry.Stopped(name)
		s.stop(ctx)
		r.Registry.Stopped(name)
	}
}

// stopAll stops every set at once.
func (r *Reconciler) stopAll(ctx context.Context) {
	r.mu.Lock()
	sets := r.sets
	r.sets = map[string]*set{}
	r.mu.Unlock()
	var stopping sync.WaitGroup
	for _, s := range sets {
		stopping.Go(func() { s.stop(ctx) })
	}
	stopping.Wait()
}

// stop cancels the set's context and waits for its workers for at most stopWait, then logs those left and goes on.
func (s *set) stop(ctx context.Context) {
	s.cancel()
	timer := time.NewTimer(stopWait)
	defer timer.Stop()
	select {
	case <-s.done:
	case <-timer.C:
		s.mu.Lock()
		left := slices.Sorted(maps.Keys(s.running))
		s.mu.Unlock()
		logf.FromContext(ctx).Info("Workers of the cluster still run after their stop; going on without them",
			"workers", left)
	}
}
