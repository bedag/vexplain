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

package heartbeats

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/fleetclient"
)

// The heartbeats are written into the hub API server, which only the hub holds.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=collectorheartbeats,verbs=get;list;watch;create;update;delete

// sweepRetry is how long the start-up sweep waits before it tries again, while the hub API server doesn't answer.
const sweepRetry = 10 * time.Second

// defaultResync is how often every Collector is looked at though it didn't change. The status of one that isn't Ready can
// stay as it is for days, and without this, the hub would hold no heartbeat of it from when its store was emptied.
const defaultResync = 10 * time.Minute

// Options are what a Writer needs.
type Options struct {
	Collectors client.WithWatch // the cluster's Collectors, listed and watched
	Hub        client.Client    // writes the hub API server
	// HubReader reads it uncached, so that each write starts from what the hub API server holds, and not from a cache
	// that may lag behind the writer's own last write.
	HubReader client.Reader
	// Cluster is the cluster's name.
	Cluster func(ctx context.Context) (string, error)
	// Role is the role of the Collectors whose heartbeats the writer writes and deletes: each Collector has the one
	// writer of its role, and a Collector of another role is left alone.
	Role configv1alpha1.CollectorRole
	// Note hears of each Collector as reconcile reads it, before the heartbeat is written, so that a hub API server
	// that is down hides nothing: nil when the Collector is gone or has another role. Optional.
	Note func(cluster, name string, c *configv1alpha1.Collector)
	// Queue is the work queue's name, which tells the writers' metrics apart.
	Queue string
	// Resync is how often it writes each heartbeat that differs or is missing, though its Collector didn't change; 0:
	// 10 minutes.
	Resync time.Duration
}

// Writer writes a CollectorHeartbeat for each Collector of a cluster that has its Role: its status, with the grace and
// the maximum ages that its spec gives, as the engine's catalog and the readers of the triage plane need them. It
// deletes the heartbeat of a Collector that is gone.
type Writer struct {
	opts  Options
	queue workqueue.TypedRateLimitingInterface[string] // the names of the Collectors to write
}

// New returns a Writer of opts.
func New(opts Options) *Writer {
	opts.Resync = cmp.Or(opts.Resync, defaultResync)
	return &Writer{opts: opts, queue: workqueue.NewTypedRateLimitingQueueWithConfig(
		workqueue.DefaultTypedControllerRateLimiter[string](),
		workqueue.TypedRateLimitingQueueConfig[string]{Name: opts.Queue})}
}

// NeedLeaderElection says that the Writer runs on the leader only: two would write each heartbeat twice.
func (w *Writer) NeedLeaderElection() bool { return true }

// Start queues each Collector on every change of it, its status included, since each renewal of a stream is one, and
// every Resync, and writes them one at a time. Once the informer holds the Collectors it sweeps, until the hub API
// server answers. It returns nil when ctx ends.
func (w *Writer) Start(ctx context.Context) error {
	ctx = logf.IntoContext(ctx, logf.FromContext(ctx).WithName("collector-heartbeats"))
	var running sync.WaitGroup
	defer running.Wait()
	defer w.queue.ShutDown()
	informer := cache.NewSharedIndexInformer(w.listWatch(), &configv1alpha1.Collector{}, w.opts.Resync, cache.Indexers{})
	enqueue := func(obj any) {
		if c, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = c.Obj
		}
		if o, ok := obj.(client.Object); ok {
			w.queue.Add(o.GetName())
		}
	}
	if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: enqueue, UpdateFunc: func(_, obj any) { enqueue(obj) }, DeleteFunc: enqueue,
	}); err != nil {
		return fmt.Errorf("watch the Collectors: %w", err)
	}
	running.Go(func() { informer.RunWithContext(ctx) })
	running.Go(func() { w.work(ctx) })
	if cache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		_ = wait.PollUntilContextCancel(ctx, sweepRetry, true, func(ctx context.Context) (bool, error) {
			err := w.Sweep(ctx)
			if err != nil {
				logf.FromContext(ctx).Error(err, "Sweeping the heartbeats of Collectors that are gone failed; trying again")
			}
			return err == nil, nil
		})
	}
	<-ctx.Done()
	return nil
}

// listWatch lists and watches the cluster's Collectors. A list carries the reflector's limit and continue token as its
// own, since a client's list options would otherwise replace them with none.
func (w *Writer) listWatch() *cache.ListWatch {
	return &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			list := &configv1alpha1.CollectorList{}
			err := w.opts.Collectors.List(ctx, list, &client.ListOptions{Raw: &options, Limit: options.Limit,
				Continue: options.Continue})
			return list, err
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			return w.opts.Collectors.Watch(ctx, &configv1alpha1.CollectorList{}, &client.ListOptions{Raw: &options})
		},
	}
}

// work writes each queued Collector until the queue shuts down, and queues one whose write failed again, after a
// back-off.
func (w *Writer) work(ctx context.Context) {
	for {
		name, shutdown := w.queue.Get()
		if shutdown {
			return
		}
		if err := w.reconcile(ctx, name); err != nil && ctx.Err() == nil {
			logf.FromContext(ctx).Error(err, "Writing the heartbeat failed; trying again", "collector", name)
			w.queue.AddRateLimited(name)
		} else {
			w.queue.Forget(name)
		}
		w.queue.Done(name)
	}
}

// reconcile makes the heartbeat of the Collector name equal to the Collector, or deletes it once the Collector is gone.
// It reads the Collector anew: the informer's event says that it changed, and one read of the cluster is cheap beside
// the write.
func (w *Writer) reconcile(ctx context.Context, name string) error {
	cluster, err := w.opts.Cluster(ctx)
	if err != nil {
		return fmt.Errorf("name the cluster: %w", err)
	}
	hb := fleetv1alpha1.HeartbeatName(cluster, name)
	var c configv1alpha1.Collector
	switch err := w.opts.Collectors.Get(ctx, client.ObjectKey{Name: name}, &c); {
	case apierrors.IsNotFound(err):
		w.note(cluster, name, nil)
		return w.deleteManaged(ctx, hb, cluster)
	case err != nil:
		return fmt.Errorf("read the Collector: %w", err)
	case c.Role() != w.opts.Role:
		w.note(cluster, name, nil)
		return nil
	}
	w.note(cluster, name, &c)
	var have fleetv1alpha1.CollectorHeartbeat
	switch err := w.opts.HubReader.Get(ctx, client.ObjectKey{Name: hb}, &have); {
	case apierrors.IsNotFound(err):
		return w.opts.Hub.Create(ctx, heartbeatOf(&c, cluster, nil))
	case err != nil:
		return fmt.Errorf("read the heartbeat %s: %w", hb, err)
	}
	want := heartbeatOf(&c, cluster, &have)
	// An unlabelled heartbeat of the name that the hub needs is taken over, as the report builder takes over a report.
	maps.Copy(want.Labels, labelsWithout(have.Labels, want.Labels))
	if equality.Semantic.DeepEqual(have.Labels, want.Labels) && equality.Semantic.DeepEqual(contentOf(&have), contentOf(want)) {
		return nil
	}
	want.ResourceVersion = have.ResourceVersion
	return w.opts.Hub.Update(ctx, want)
}

func (w *Writer) note(cluster, name string, c *configv1alpha1.Collector) {
	if w.opts.Note != nil {
		w.opts.Note(cluster, name, c)
	}
}

// Sweep deletes the heartbeats of this cluster and Role that the hub wrote for Collectors that are gone, which a hub
// that was down when a Collector went missed. It deletes only what carries the hub's labels of that role, so that the
// heartbeat of another role and one that someone else wrote stay, and of another cluster too, but for the Role Hub:
// the hub is one, so its heartbeats of that role under another cluster name are left from before a rename.
func (w *Writer) Sweep(ctx context.Context) error {
	cluster, err := w.opts.Cluster(ctx)
	if err != nil {
		return fmt.Errorf("name the cluster: %w", err)
	}
	var collectors configv1alpha1.CollectorList
	if err := w.opts.Collectors.List(ctx, &collectors); err != nil {
		return fmt.Errorf("list the Collectors: %w", err)
	}
	live := map[string]bool{}
	for _, c := range collectors.Items {
		live[fleetv1alpha1.HeartbeatName(cluster, c.Name)] = true
	}
	matching := managedLabels(cluster, w.opts.Role)
	if w.opts.Role == configv1alpha1.CollectorRoleHub {
		delete(matching, fleetv1alpha1.LabelCluster)
	}
	return deleteWhere(ctx, w.opts.Hub, w.opts.HubReader, matching,
		func(h *fleetv1alpha1.CollectorHeartbeat) (bool, error) { return !live[h.Name], nil })
}

// DeleteCluster deletes the heartbeats that the hub wrote for cluster's Collectors of role.
func DeleteCluster(ctx context.Context, hub client.Client, hubReader client.Reader, cluster string,
	role configv1alpha1.CollectorRole) error {
	return deleteWhere(ctx, hub, hubReader, managedLabels(cluster, role),
		func(*fleetv1alpha1.CollectorHeartbeat) (bool, error) { return true, nil })
}

// DeleteGone deletes the heartbeats that the hub wrote for Collectors of role of each cluster that gone says is gone.
func DeleteGone(ctx context.Context, hub client.Client, hubReader client.Reader, role configv1alpha1.CollectorRole,
	gone func(cluster string) (bool, error)) error {
	matching := managedLabels("", role)
	delete(matching, fleetv1alpha1.LabelCluster)
	return deleteWhere(ctx, hub, hubReader, matching, func(h *fleetv1alpha1.CollectorHeartbeat) (bool, error) {
		return gone(h.Labels[fleetv1alpha1.LabelCluster])
	})
}

// deleteWhere deletes the heartbeats that carry the labels matching, and that want says. It reads them in pages: those
// of every cluster, which DeleteGone reads, can pass what the hub API server answers to a list without a limit, since
// each carries its collector's declaration with the schemas of its types.
func deleteWhere(ctx context.Context, hub client.Client, hubReader client.Reader, matching map[string]string,
	want func(*fleetv1alpha1.CollectorHeartbeat) (bool, error)) error {
	var held fleetv1alpha1.CollectorHeartbeatList
	if err := fleetclient.List(ctx, hubReader, &held, client.MatchingLabels(matching)); err != nil {
		return fmt.Errorf("list the heartbeats: %w", err)
	}
	for _, h := range held.Items {
		switch ok, err := want(&h); {
		case err != nil:
			return err
		case ok:
			if err := client.IgnoreNotFound(hub.Delete(ctx, &h)); err != nil {
				return fmt.Errorf("delete the heartbeat %s: %w", h.Name, err)
			}
		}
	}
	return nil
}

// deleteManaged deletes the heartbeat name when it carries the hub's labels of cluster and the Writer's role.
func (w *Writer) deleteManaged(ctx context.Context, name, cluster string) error {
	var h fleetv1alpha1.CollectorHeartbeat
	switch err := w.opts.HubReader.Get(ctx, client.ObjectKey{Name: name}, &h); {
	case apierrors.IsNotFound(err):
		return nil
	case err != nil:
		return fmt.Errorf("read the heartbeat %s: %w", name, err)
	}
	for k, v := range managedLabels(cluster, w.opts.Role) {
		if h.Labels[k] != v {
			return nil
		}
	}
	return client.IgnoreNotFound(w.opts.Hub.Delete(ctx, &h))
}

// managedLabels are the labels that mark the heartbeats of cluster and role that the hub wrote.
func managedLabels(cluster string, role configv1alpha1.CollectorRole) map[string]string {
	return map[string]string{reports.ManagedByLabel: reports.ManagedBy, fleetv1alpha1.LabelCluster: cluster,
		fleetv1alpha1.LabelRole: string(role)}
}

// labelsWithout returns the labels of have whose keys want doesn't set, which the hub leaves as they are.
func labelsWithout(have, want map[string]string) map[string]string {
	out := maps.Clone(have)
	for k := range want {
		delete(out, k)
	}
	return out
}

// content is what a heartbeat holds besides its metadata.
type content struct {
	Cluster, Collector string
	Version            *string
	GraceSeconds       int32
	Declaration        *configv1alpha1.CollectorCapabilities
	Feeds              []configv1alpha1.CollectorFeed
	Streams            []configv1alpha1.CollectorStream
}

func contentOf(h *fleetv1alpha1.CollectorHeartbeat) content {
	return content{h.Cluster, h.Collector, h.Version, h.GraceSeconds, h.Declaration, h.Feeds, h.Streams}
}

// heartbeatOf returns the heartbeat that the Collector c of cluster gives, where the hub holds held, or nil for none.
//
// The status takes a new version's declaration at once, while its streams keep the old version's last renewal until
// the new version's worker renews. So the version, the declaration and the feeds of held stand until the status brings a
// renewal newer than any that held has, or no stream at all: the old version's records aren't judged by the new
// declaration meanwhile. The streams are the status's as they are.
func heartbeatOf(c *configv1alpha1.Collector, cluster string, held *fleetv1alpha1.CollectorHeartbeat) *fleetv1alpha1.CollectorHeartbeat {
	labels := managedLabels(cluster, c.Role())
	labels[fleetv1alpha1.LabelSource] = c.Name
	h := &fleetv1alpha1.CollectorHeartbeat{}
	h.Name, h.Labels = fleetv1alpha1.HeartbeatName(cluster, c.Name), labels
	h.Cluster, h.Collector = cluster, c.Name
	version, declaration, feeds := c.Status.Version, c.Status.Capabilities, c.Status.Feeds
	if held != nil && len(c.Status.Streams) > 0 && !lastRenewal(c.Status.Streams).After(lastRenewal(held.Streams)) {
		version, declaration, feeds = held.Version, held.Declaration, held.Feeds
	}
	h.Version = version
	h.GraceSeconds = records.DefaultGraceSeconds
	if c.Spec.GraceSeconds != nil {
		h.GraceSeconds = *c.Spec.GraceSeconds
	}
	if declaration != nil {
		h.Declaration = currentTypes(declaration)
		// Only a shorter age, or one where none is declared: an operator that stays behind lets a longer one through. The
		// type can have its former name on either side, while the cluster or its admin is behind.
		for i := range h.Declaration.Produces {
			p := &h.Declaration.Produces[i]
			for _, o := range c.Spec.Produces {
				if evidenceschema.CurrentType(o.Type) == p.Type &&
					(p.MaxAgeSeconds == nil || o.MaxAgeSeconds < *p.MaxAgeSeconds) {
					p.MaxAgeSeconds = ptr.To(o.MaxAgeSeconds)
				}
			}
		}
	}
	for _, f := range feeds {
		h.Feeds = append(h.Feeds, *f.DeepCopy())
	}
	for _, s := range c.Status.Streams {
		h.Streams = append(h.Streams, *s.DeepCopy())
	}
	return h
}

// currentTypes returns a copy of d that names each type as it is named now: a cluster that stays behind declares the
// former names.
func currentTypes(d *configv1alpha1.CollectorCapabilities) *configv1alpha1.CollectorCapabilities {
	d = d.DeepCopy()
	for i := range d.Produces {
		d.Produces[i].Type = evidenceschema.CurrentType(d.Produces[i].Type)
	}
	for _, o := range d.Operations {
		for i := range o.Produces {
			o.Produces[i] = evidenceschema.CurrentType(o.Produces[i])
		}
		for i := range o.Consumes {
			o.Consumes[i].Type = evidenceschema.CurrentType(o.Consumes[i].Type)
		}
	}
	return d
}

// lastRenewal returns the newest renewal of streams, or the zero time for none.
func lastRenewal(streams []configv1alpha1.CollectorStream) time.Time {
	var last time.Time
	for _, s := range streams {
		if s.RenewTime.After(last) {
			last = s.RenewTime.Time
		}
	}
	return last
}
