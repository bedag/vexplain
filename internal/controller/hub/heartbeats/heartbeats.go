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
	"context"
	"fmt"
	"maps"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/wait"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
)

// The heartbeats are written into the hub API server, which only the hub holds.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=collectorheartbeats,verbs=get;list;watch;create;update;delete

// sweepRetry is how long the start-up sweep waits before it tries again, while the hub API server doesn't answer.
const sweepRetry = 10 * time.Second

// Reconciler writes a CollectorHeartbeat for each Collector of the hub's own cluster: its status, with the grace and
// the maximum ages that its spec gives, as the engine's catalog and the readers of the triage plane need them. It
// deletes the heartbeat of a Collector that is gone.
type Reconciler struct {
	Collectors client.Reader // the hub's own cluster's Collectors, from the manager's cache
	Hub        client.Client // writes the hub API server
	// HubReader reads it uncached, so that each write starts from what the hub API server holds, and not from a cache
	// that may lag behind the writer's own last write.
	HubReader client.Reader
	// Cluster is the hub's own cluster's name, as clusters.Local gives it.
	Cluster func(ctx context.Context) (string, error)
}

// Reconcile makes the heartbeat of the Collector in req equal to the Collector, or deletes it once the Collector is
// gone.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	cluster, err := r.Cluster(ctx)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("name the hub's own cluster: %w", err)
	}
	name := fleetv1alpha1.HeartbeatName(cluster, req.Name)
	var c configv1alpha1.Collector
	switch err := r.Collectors.Get(ctx, req.NamespacedName, &c); {
	case apierrors.IsNotFound(err):
		return ctrl.Result{}, r.deleteManaged(ctx, name, cluster)
	case err != nil:
		return ctrl.Result{}, fmt.Errorf("read the Collector: %w", err)
	}
	var have fleetv1alpha1.CollectorHeartbeat
	switch err := r.HubReader.Get(ctx, client.ObjectKey{Name: name}, &have); {
	case apierrors.IsNotFound(err):
		return ctrl.Result{}, r.Hub.Create(ctx, heartbeatOf(&c, cluster, nil))
	case err != nil:
		return ctrl.Result{}, fmt.Errorf("read the heartbeat %s: %w", name, err)
	}
	want := heartbeatOf(&c, cluster, &have)
	// An unlabelled heartbeat of the name that the hub needs is taken over, as the report builder takes over a report.
	maps.Copy(want.Labels, labelsWithout(have.Labels, want.Labels))
	if equality.Semantic.DeepEqual(have.Labels, want.Labels) && equality.Semantic.DeepEqual(contentOf(&have), contentOf(want)) {
		return ctrl.Result{}, nil
	}
	want.ResourceVersion = have.ResourceVersion
	return ctrl.Result{}, r.Hub.Update(ctx, want)
}

// Sweep deletes the heartbeats of this cluster that the hub wrote for Collectors that are gone, which a hub that was down
// when a Collector went missed. It deletes only what carries the hub's labels, so that the heartbeat of another cluster
// and one that someone else wrote stay.
func (r *Reconciler) Sweep(ctx context.Context) error {
	cluster, err := r.Cluster(ctx)
	if err != nil {
		return fmt.Errorf("name the hub's own cluster: %w", err)
	}
	var collectors configv1alpha1.CollectorList
	if err := r.Collectors.List(ctx, &collectors); err != nil {
		return fmt.Errorf("list the Collectors: %w", err)
	}
	live := map[string]bool{}
	for _, c := range collectors.Items {
		live[fleetv1alpha1.HeartbeatName(cluster, c.Name)] = true
	}
	var held fleetv1alpha1.CollectorHeartbeatList
	if err := r.HubReader.List(ctx, &held, client.MatchingLabels(managedLabels(cluster))); err != nil {
		return fmt.Errorf("list the heartbeats: %w", err)
	}
	for _, h := range held.Items {
		if !live[h.Name] {
			if err := client.IgnoreNotFound(r.Hub.Delete(ctx, &h)); err != nil {
				return fmt.Errorf("delete the heartbeat %s: %w", h.Name, err)
			}
		}
	}
	return nil
}

// SetupWithManager reconciles each Collector, on every change of it, its status included, since each renewal of a
// stream is one. It also sweeps once the cache holds the Collectors, until the hub API server answers.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		if !mgr.GetCache().WaitForCacheSync(ctx) {
			return nil
		}
		return wait.PollUntilContextCancel(ctx, sweepRetry, true, func(ctx context.Context) (bool, error) {
			err := r.Sweep(ctx)
			if err != nil {
				logf.FromContext(ctx).Error(err, "Sweeping the heartbeats of Collectors that are gone failed; trying again")
			}
			return err == nil, nil
		})
	})); err != nil {
		return fmt.Errorf("add the sweep of the heartbeats: %w", err)
	}
	return ctrl.NewControllerManagedBy(mgr).For(&configv1alpha1.Collector{}).Named("hub-collector-heartbeats").Complete(r)
}

// deleteManaged deletes the heartbeat name when it carries the hub's labels of cluster.
func (r *Reconciler) deleteManaged(ctx context.Context, name, cluster string) error {
	var h fleetv1alpha1.CollectorHeartbeat
	switch err := r.HubReader.Get(ctx, client.ObjectKey{Name: name}, &h); {
	case apierrors.IsNotFound(err):
		return nil
	case err != nil:
		return fmt.Errorf("read the heartbeat %s: %w", name, err)
	}
	for k, v := range managedLabels(cluster) {
		if h.Labels[k] != v {
			return nil
		}
	}
	return client.IgnoreNotFound(r.Hub.Delete(ctx, &h))
}

// managedLabels are the labels that mark the heartbeats of cluster that the hub wrote.
func managedLabels(cluster string) map[string]string {
	return map[string]string{reports.ManagedByLabel: reports.ManagedBy, fleetv1alpha1.LabelCluster: cluster}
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
	labels := managedLabels(cluster)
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
		h.Declaration = declaration.DeepCopy()
		for i, p := range h.Declaration.Produces {
			for _, o := range c.Spec.Produces {
				if o.Type == p.Type {
					seconds := o.MaxAgeSeconds
					h.Declaration.Produces[i].MaxAgeSeconds = &seconds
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
