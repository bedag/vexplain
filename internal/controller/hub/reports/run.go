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
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// The builder reads the hub's results. It writes a cluster's reports through the client that its set gives it, with the
// hub's credential on that cluster, so the manager holds no right on the reports.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=results,verbs=get;list;watch

// NeedLeaderElection says that the Builder runs on the leader only, since two would write every report twice.
func (b *Builder) NeedLeaderElection() bool { return true }

// Start keeps the cluster's reports equal to the hub's results until ctx ends, and returns nil then, also while it waits
// for the hub API server: the manager never exits for a hub API server that doesn't serve yet, as on a fresh install,
// whose certificate the manager issues. Once the server answers, it watches the cluster's results and compares once
// they have settled, and it checks the cluster's reports for drift, at once and then every Drift. One worker makes the
// comparisons.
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
			if b.drifted(ctx) {
				b.queue.Add(b.opts.Cluster)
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

// watch returns the informer of the cluster's results in the hub, b's from then on, which records each change of them.
// It keeps of each result what trim leaves, as its lists and its watch-list's store do.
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

// listWatch lists and watches the hub's results of the cluster through Results, by their cluster label. A list reads
// them in pages and answers them whole, each trimmed as its page comes, whatever limit the reflector asks for: client-go
// asks for none on a relist at a known version, unless its first list came paged, and after a continue token expired,
// and takes the answer as the whole list, while the hub API server builds a list without a limit whole in its memory.
// The answer has the first page's version, as client-go's pages do: a watch from it sees every change since.
func (b *Builder) listWatch() *cache.ListWatch {
	selector := labels.SelectorFromSet(labels.Set{fleetv1alpha1.LabelCluster: b.opts.Cluster})
	return &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			whole := &fleetv1alpha1.ResultList{}
			for next := ""; ; {
				page := &fleetv1alpha1.ResultList{}
				if err := b.opts.Results.List(ctx, page, &client.ListOptions{Raw: &options, LabelSelector: selector,
					Limit: resultPage, Continue: next}); err != nil {
					return nil, err
				}
				if whole.ResourceVersion == "" {
					whole.ResourceVersion = page.ResourceVersion
				}
				for i := range page.Items {
					whole.Items = append(whole.Items, *trimmed(&page.Items[i]))
				}
				if next = page.Continue; next == "" {
					return whole, nil
				}
				// The server refuses a version beside a continue token, which carries the first page's.
				options.ResourceVersion, options.ResourceVersionMatch = "", ""
			}
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			return b.opts.Results.Watch(ctx, &fleetv1alpha1.ResultList{},
				&client.ListOptions{Raw: &options, LabelSelector: selector})
		},
	}
}

// trim keeps of a Result what tells that the cluster's results changed: its name and its version. A trimmed Result
// stays as it is, since a watch-list's store trims what it streams before the informer's queue does.
func trim(obj any) (any, error) {
	if r, ok := obj.(*fleetv1alpha1.Result); ok {
		return trimmed(r), nil
	}
	return obj, nil
}

// trimmed returns what trim keeps of r.
func trimmed(r *fleetv1alpha1.Result) *fleetv1alpha1.Result {
	return &fleetv1alpha1.Result{ObjectMeta: metav1.ObjectMeta{Name: r.Name, ResourceVersion: r.ResourceVersion}}
}

// changed records a change of the cluster's results, and queues the cluster once they have been quiet.
func (b *Builder) changed(any) {
	now := time.Now()
	b.mu.Lock()
	if b.changes == nil {
		b.changes = &span{first: now}
	}
	b.changes.last = now
	b.mu.Unlock()
	b.queue.AddAfter(b.opts.Cluster, b.opts.Quiet)
}

// work hands each queueing of the cluster to process until the queue shuts down, or ctx ends, after which a comparison
// would only fail, as the builder stops.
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
		b.process(ctx)
		b.queue.Done(cluster)
	}
}

// process compares the cluster's reports once the changes of its results have settled, and until then queues it again
// for when they are due. A comparison that fails is logged, and comes again after the rate limiter's wait; one that the
// end of ctx cut short, as the builder stops, is neither, since it would only fail again.
func (b *Builder) process(ctx context.Context) {
	cluster := b.opts.Cluster
	if after := b.untilSettled(); after > 0 {
		b.queue.AddAfter(cluster, after)
		return
	}
	err := b.compare(ctx)
	switch {
	case err == nil:
		b.queue.Forget(cluster)
	case ctx.Err() == nil:
		logf.FromContext(ctx).Error(err, "Could not compare the cluster's reports, trying again", "cluster", cluster)
		b.queue.AddRateLimited(cluster)
	}
}

// untilSettled returns how long the comparison still waits for the changes of the cluster's results to settle. At 0, it
// drops them, so that a change during the comparison starts a new burst.
func (b *Builder) untilSettled() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.changes == nil {
		return 0
	}
	if after := due(time.Now(), b.changes.first, b.changes.last, b.opts.Quiet, b.opts.MaxWait); after > 0 {
		return after
	}
	b.changes = nil
	return 0
}

// due says how long a comparison of a cluster still waits: 0 once its results have stayed unchanged for quiet since
// last, or once maxWait has passed since first, the oldest change not yet compared.
func due(now, first, last time.Time, quiet, maxWait time.Duration) time.Duration {
	return max(0, min(last.Add(quiet).Sub(now), first.Add(maxWait).Sub(now)))
}
