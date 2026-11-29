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

package reports

import (
	"context"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// The builder reads the hub's results, the OperatorConfig, which names the hub's own cluster, and that cluster's reports,
// which it writes with the manager's credential.
// +kubebuilder:rbac:groups=cluster.vexplain.bedag.ch,resources=resourcereports;clusterresourcereports,verbs=get;list;create;update;delete
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=results,verbs=get;list;watch
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=operatorconfigs,verbs=get;list;watch

// NeedLeaderElection says that the Builder runs on the leader only, since two would write every report twice.
func (b *Builder) NeedLeaderElection() bool { return true }

// Start keeps the reports equal to the hub's results until ctx ends, and returns nil then, also while it waits for the
// hub API server: the manager never exits for a hub API server that doesn't serve yet, as on a fresh install, whose
// certificate the manager issues. Once the server answers, it watches the results and compares a cluster once its
// results have settled, and it checks each cluster's reports for drift, at once and then every Drift. One worker makes
// the comparisons.
func (b *Builder) Start(ctx context.Context) error {
	ctx = logf.IntoContext(ctx, logf.FromContext(ctx).WithName("report-builder"))
	var workers sync.WaitGroup
	defer workers.Wait()
	defer b.queue.ShutDown()
	if !b.probed(ctx) {
		return nil
	}
	informer, err := b.watch()
	if err != nil {
		return err
	}
	workers.Go(func() { informer.RunWithContext(ctx) })
	workers.Go(func() {
		wait.UntilWithContext(ctx, func(ctx context.Context) {
			for _, cluster := range b.drifted(ctx) {
				b.queue.Add(cluster)
			}
		}, b.opts.Drift)
	})
	workers.Go(func() { b.work(ctx) })
	<-ctx.Done()
	return nil
}

// probed lists one result every APIPoll until the hub API server answers, and logs once while it waits; false when ctx
// ends first.
func (b *Builder) probed(ctx context.Context) bool {
	logged := false
	return wait.PollUntilContextCancel(ctx, b.opts.APIPoll, true, func(ctx context.Context) (bool, error) {
		err := b.opts.Results.List(ctx, &fleetv1alpha1.ResultList{}, client.Limit(1))
		if err != nil && !logged {
			logf.FromContext(ctx).Info("Waiting for the hub API server", "err", err)
			logged = true
		}
		return err == nil, nil
	}) == nil
}

// watch returns the informer of the hub's results, b's from then on, which records each change of a cluster's results.
// Between its lists, it keeps of each result what trim leaves.
//
// shortcut: the informer streams a watch-list, whose store trims each Result as it comes; on the list fallback, each list and relist holds every Result whole until the transform trims it, as a comparison's list does, and a relist at a known version can come whole, in one response, since client-go turns paging off unless the first list came paged; list smaller pages, or watch metadata alone, when a live run shows it
func (b *Builder) watch() (cache.SharedIndexInformer, error) {
	informer := cache.NewSharedIndexInformer(b.listWatch(), &fleetv1alpha1.Result{}, 0, cache.Indexers{})
	if err := informer.SetTransform(trim); err != nil {
		return nil, err
	}
	if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: b.changed, UpdateFunc: func(_, obj any) { b.changed(obj) }, DeleteFunc: b.changed,
	}); err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.informer = informer
	b.mu.Unlock()
	return informer, nil
}

// listWatch lists and watches the hub's results through Results. A list carries the reflector's limit and continue
// token as its own, since a client's list options would otherwise replace them with none, and read every result at once.
func (b *Builder) listWatch() *cache.ListWatch {
	return &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			list := &fleetv1alpha1.ResultList{}
			err := b.opts.Results.List(ctx, list, &client.ListOptions{Raw: &options, Limit: options.Limit, Continue: options.Continue})
			return list, err
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			return b.opts.Results.Watch(ctx, &fleetv1alpha1.ResultList{}, &client.ListOptions{Raw: &options})
		},
	}
}

// trim keeps of a Result what tells which cluster it changed: its name, its version and its resource's cluster. A
// trimmed Result stays as it is, since a watch-list's store trims what it streams before the informer's queue does.
func trim(obj any) (any, error) {
	r, ok := obj.(*fleetv1alpha1.Result)
	if !ok {
		return obj, nil
	}
	return &fleetv1alpha1.Result{
		ObjectMeta: metav1.ObjectMeta{Name: r.Name, ResourceVersion: r.ResourceVersion},
		Resource:   fleetv1alpha1.ObjectRef{Cluster: r.Resource.Cluster},
	}, nil
}

// changed records a change of the results of the cluster of obj, a result or the tombstone of one, and queues the
// cluster once they have been quiet.
func (b *Builder) changed(obj any) {
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	r, ok := obj.(*fleetv1alpha1.Result)
	if !ok {
		return
	}
	cluster, now := ptr.Deref(r.Resource.Cluster, ""), time.Now()
	b.mu.Lock()
	s, held := b.changes[cluster]
	if !held {
		s.first = now
	}
	s.last = now
	b.changes[cluster] = s
	b.mu.Unlock()
	b.queue.AddAfter(cluster, b.opts.Quiet)
}

// work hands each queued cluster to process until the queue shuts down, or ctx ends, after which a comparison would only
// fail, as the builder stops.
func (b *Builder) work(ctx context.Context) {
	for {
		cluster, shutdown := b.queue.Get()
		if shutdown {
			return
		}
		if ctx.Err() != nil {
			b.queue.Done(cluster)
			return
		}
		b.process(ctx, cluster)
		b.queue.Done(cluster)
	}
}

// process compares cluster once its changes have settled, and until then queues it again for when they are due. A
// comparison that fails is logged, and comes again after the rate limiter's wait; one that the end of ctx cut short, as
// the builder stops, is neither, since it would only fail again.
func (b *Builder) process(ctx context.Context, cluster string) {
	if after := b.untilSettled(cluster); after > 0 {
		b.queue.AddAfter(cluster, after)
		return
	}
	err := b.compare(ctx, cluster)
	switch {
	case err == nil:
		b.queue.Forget(cluster)
	case ctx.Err() == nil:
		logf.FromContext(ctx).Error(err, "Could not compare the cluster's reports, trying again", "cluster", cluster)
		b.queue.AddRateLimited(cluster)
	}
}

// untilSettled returns how long the comparison of cluster still waits for the changes of its results to settle. At 0,
// it drops them, so that a change during the comparison starts a new burst.
func (b *Builder) untilSettled(cluster string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.changes[cluster]
	if !ok {
		return 0
	}
	if after := due(time.Now(), s.first, s.last, b.opts.Quiet, b.opts.MaxWait); after > 0 {
		return after
	}
	delete(b.changes, cluster)
	return 0
}

// due says how long a comparison of a cluster still waits: 0 once its results have stayed unchanged for quiet since
// last, or once maxWait has passed since first, the oldest change not yet compared.
func due(now, first, last time.Time, quiet, maxWait time.Duration) time.Duration {
	return max(0, min(last.Add(quiet).Sub(now), first.Add(maxWait).Sub(now)))
}
