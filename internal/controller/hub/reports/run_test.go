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
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/fleetclient"
)

func TestAComparisonWaitsForTheResultsToSettle(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	for _, tc := range []struct {
		name        string
		first, last time.Time
		want        time.Duration
	}{
		{"changed a second ago", ago(time.Second), ago(time.Second), 4 * time.Second},
		{"quiet for longer than quiet", ago(6 * time.Second), ago(6 * time.Second), 0},
		{"changing for a second less than the longest wait", ago(59 * time.Second), now, time.Second},
		{"changing for longer than the longest wait", ago(61 * time.Second), now, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, due(now, tc.first, tc.last, 5*time.Second, time.Minute))
		})
	}
}

func TestTheBuilderFollowsTheResults(t *testing.T) {
	hub, spoke := servers(t)
	stop := start(t.Context(), t, New(Options{Results: hub, Cluster: clusterA, Client: spoke,
		APIPoll: 10 * time.Millisecond, Quiet: 50 * time.Millisecond, MaxWait: time.Second, Drift: 100 * time.Millisecond}))

	put(t, hub, fixtures()...)
	requireReports(t, spoke, adminKey, shopKey, viewerKey)

	change(t, hub, ruled(result(cves, image, cve1, pass), "mitigated-by-config"))
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		_, c, err := get(t.Context(), spoke, shopKey)
		if assert.NoError(collect, err) {
			assert.Equal(collect, summary(2, 0, 0, 0, 0), c.Summary)
		}
	}, 10*time.Second, 10*time.Millisecond, "CVE-2026-1111 passed")

	remove(t, hub, viewerPassed)
	requireReports(t, spoke, adminKey, shopKey)

	require.NoError(t, spoke.Delete(t.Context(), &clusterv1alpha1.ResourceReport{
		ObjectMeta: metav1.ObjectMeta{Namespace: shopKey.Namespace, Name: shopKey.Name},
	}))
	requireReports(t, spoke, adminKey, shopKey)
	require.NoError(t, stop(), "Start returns nil once its context ends")
}

// The manager issues the hub API server's certificate on a fresh install, so the server can come after the manager: the
// builder waits for it, logs once while it waits, and neither stops the manager nor fills its log.
func TestTheBuilderWaitsForTheHubAPIServer(t *testing.T) {
	hub, spoke := servers(t)
	unavailable := errors.New("the hub API server doesn't serve yet")
	failing := func(fails int32) (client.WithWatch, *atomic.Int32) {
		var lists atomic.Int32
		return interceptor.NewClient(hub, interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if lists.Add(1) <= fails {
					return unavailable
				}
				return c.List(ctx, list, opts...)
			},
		}), &lists
	}
	t.Run("a context that ends while it waits ends it without an error", func(t *testing.T) {
		results, _ := failing(1 << 30)
		b := New(Options{Results: results, Cluster: clusterA, Client: spoke, APIPoll: 10 * time.Millisecond})
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		require.NoError(t, b.Start(ctx))
	})

	results, lists := failing(3)
	var waits, failures atomic.Int32
	logger := funcr.New(func(_, args string) {
		if strings.Contains(args, "Waiting for the hub API server") {
			waits.Add(1)
		}
		if strings.Contains(args, `"error"=`) {
			failures.Add(1)
		}
	}, funcr.Options{})
	start(logf.IntoContext(t.Context(), logger), t, New(Options{Results: results, Cluster: clusterA, Client: spoke,
		APIPoll: 10 * time.Millisecond, Quiet: 50 * time.Millisecond}))
	require.Eventually(t, func() bool { return lists.Load() > 3 }, 10*time.Second, 5*time.Millisecond,
		"three lists that fail, and one that answers")
	put(t, hub, fixtures()...)
	requireReports(t, spoke, adminKey, shopKey, viewerKey)
	require.EqualValues(t, 1, waits.Load(), "it logs once while it waits")
	require.Zero(t, failures.Load(), "nothing fails while it waits")
}

// A run writes its results one at a time, a large one for minutes: their burst becomes one write of each report, once
// the results have settled.
func TestABurstOfChangesWritesEachReportOnce(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := New(Options{Results: hub, Cluster: clusterA, Client: spoke,
		APIPoll: 10 * time.Millisecond, Quiet: 200 * time.Millisecond, MaxWait: 5 * time.Second, Drift: time.Hour})
	start(t.Context(), t, b)
	requireReports(t, spoke, adminKey, shopKey, viewerKey)
	var report clusterv1alpha1.ResourceReport
	require.NoError(t, spoke.Get(t.Context(), shopKey, &report))
	w, err := spoke.Watch(t.Context(), &clusterv1alpha1.ResourceReportList{}, &client.ListOptions{
		Namespace: shopKey.Namespace, Raw: &metav1.ListOptions{ResourceVersion: report.ResourceVersion},
	})
	require.NoError(t, err)
	defer w.Stop()

	burst := shopFailed
	for i := range 20 {
		burst.Message = ptr.To(fmt.Sprintf("change %d", i))
		change(t, hub, burst)
		time.Sleep(20 * time.Millisecond)
	}
	modified, settled := 0, time.After(2*time.Second)
watching:
	for {
		select {
		case e := <-w.ResultChan():
			if r, ok := e.Object.(*clusterv1alpha1.ResourceReport); ok && e.Type == watch.Modified && client.ObjectKeyFromObject(r) == shopKey {
				modified++
			}
		case <-settled:
			break watching
		}
	}
	require.Equal(t, 1, modified)
	_, c := reportAt(t, spoke, shopKey)
	require.Equal(t, ptr.To("change 19"), c.Results[1].Message, "the one write holds the last change")
	b.mu.Lock()
	defer b.mu.Unlock()
	require.Empty(t, b.changes, "a comparison drops the changes before it, so that the next starts a burst of its own")
}

// A comparison that fails, as while the spoke API server is away, is logged and comes again after the rate limiter's
// wait, with no change of results and no drift check to queue it.
func TestAFailedComparisonComesAgain(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	var lists atomic.Int32
	away := interceptor.NewClient(spoke, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, reports := list.(*clusterv1alpha1.ResourceReportList); reports && lists.Add(1) <= 2 {
				return errors.New("the spoke API server is away")
			}
			return c.List(ctx, list, opts...)
		},
	})
	var failures atomic.Int32
	logger := funcr.New(func(_, args string) {
		if strings.Contains(args, "Could not compare the cluster's reports") {
			failures.Add(1)
		}
	}, funcr.Options{})
	start(logf.IntoContext(t.Context(), logger), t, New(Options{Results: hub, Cluster: clusterA, Client: away,
		APIPoll: 10 * time.Millisecond, Quiet: 50 * time.Millisecond, Drift: time.Hour}))
	requireReports(t, spoke, adminKey, shopKey, viewerKey)
	require.EqualValues(t, 2, failures.Load(), "each failed comparison is logged")
}

// A worker whose context ended compares no more: each comparison would only fail, as the builder stops.
func TestTheWorkerStopsQuietlyOnceTheContextEnds(t *testing.T) {
	b := newBuilder(t, nil, nil)
	b.queue.Add(clusterA)
	b.queue.ShutDown() // it still hands out what it holds
	var logged atomic.Int32
	ctx, cancel := context.WithCancel(logf.IntoContext(t.Context(), funcr.New(func(string, string) { logged.Add(1) }, funcr.Options{})))
	cancel()
	b.work(ctx)
	require.Zero(t, logged.Load())
}

// A comparison that the end of its context cuts short, as the builder stops, would only fail again: it is neither
// logged nor queued again.
func TestAComparisonCutShortAsTheBuilderStopsIsNeitherLoggedNorQueued(t *testing.T) {
	hub, spoke := servers(t)
	var logged atomic.Int32
	ctx, cancel := context.WithCancel(logf.IntoContext(t.Context(), funcr.New(func(_, args string) {
		if strings.Contains(args, "Could not compare the cluster's reports") {
			logged.Add(1)
		}
	}, funcr.Options{})))
	defer cancel()
	stopping := interceptor.NewClient(hub, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			cancel() // the builder stops while the comparison lists the results
			return c.List(ctx, list, opts...)
		},
	})
	b := newBuilder(t, stopping, spoke)
	b.process(ctx)
	require.Zero(t, logged.Load())
	require.Zero(t, b.queue.NumRequeues(clusterA), "not queued again")
	require.Zero(t, b.queue.Len())
}

// An informer that missed a delete, as over a watch that broke, hands its handler a tombstone, which is a change of the
// cluster's results as any other.
func TestATombstoneQueuesTheCluster(t *testing.T) {
	b := newBuilder(t, nil, nil)
	b.opts.Quiet = 10 * time.Millisecond
	held, err := trim(shopFailed.DeepCopy())
	require.NoError(t, err)
	b.changed(cache.DeletedFinalStateUnknown{Key: nameOf(shopFailed), Obj: held})
	require.Equal(t, clusterA, queued(t, b))
}

// The builder watches its own cluster's results alone, and between its lists keeps of each only its name and version,
// so that the results don't stay in the manager's memory whole.
func TestTheInformerKeepsNoResultBody(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	b := New(Options{Results: hub, Cluster: clusterA, Client: spoke, APIPoll: 10 * time.Millisecond})
	start(t.Context(), t, b)
	store := func() []any {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.informer == nil {
			return nil
		}
		return b.informer.GetStore().List()
	}
	require.Eventually(t, func() bool { return len(store()) == len(ofClusterA()) }, 10*time.Second, 10*time.Millisecond)

	held := store()
	names := make([]string, 0, len(held))
	for _, obj := range held {
		r := obj.(*fleetv1alpha1.Result)
		require.NotEmpty(t, r.ResourceVersion, r.Name)
		require.Equal(t, fleetv1alpha1.Result{ObjectMeta: metav1.ObjectMeta{Name: r.Name, ResourceVersion: r.ResourceVersion}},
			*r, "no playbook, subject, resource, outcome, message or properties")
		names = append(names, r.Name)
	}
	require.ElementsMatch(t, ofClusterA(), names, "cluster-b's result stays out")
}

// ofClusterA returns the names of the fixtures' results of cluster-a.
func ofClusterA() []string {
	names := make([]string, 0, len(fixtures()))
	for _, r := range fixtures() {
		if ptr.Deref(r.Resource.Cluster, "") == clusterA {
			names = append(names, nameOf(r))
		}
	}
	return names
}

// The informer's list reads the cluster's results in pages, and answers them whole and trimmed, whatever limit the
// reflector asks for: client-go asks for none on a relist at a known version, unless its first list took more than one
// page, and after a continue token expired, and takes the answer as the whole list. The hub API server would refuse a
// list without a limit that doesn't fit in one page of its own.
func TestTheInformersListReadsInPagesAndAnswersWhole(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	more := make([]fleetv1alpha1.Result, fleetclient.PageSize)
	for i := range more {
		deployment := *shop.DeepCopy()
		deployment.Name = fmt.Sprintf("shop-%03d", i)
		more[i] = on(deployment, shopPassed)
	}
	put(t, hub, more...)
	want := ofClusterA()
	for _, r := range more {
		want = append(want, nameOf(r))
	}
	lw := cache.ToListerWithContext(newBuilder(t, hub, spoke).listWatch())

	first, err := lw.ListWithContext(t.Context(), metav1.ListOptions{ResourceVersion: "0", Limit: 2})
	require.NoError(t, err)
	version := first.(*fleetv1alpha1.ResultList).ResourceVersion
	for _, options := range []metav1.ListOptions{
		{ResourceVersion: "0", Limit: 2}, // the first list, which the reflector pages
		{ResourceVersion: version},       // a relist at a known version
		{},                               // the fallback after an expired continue token, and a relist after it
	} {
		got, err := lw.ListWithContext(t.Context(), options)
		require.NoError(t, err, "%+v", options)
		list := got.(*fleetv1alpha1.ResultList)
		require.Empty(t, list.Continue, "%+v: whole", options)
		require.NotEmpty(t, list.ResourceVersion, "%+v", options)
		names := make([]string, 0, len(list.Items))
		for _, r := range list.Items {
			require.Equal(t, fleetv1alpha1.Result{ObjectMeta: metav1.ObjectMeta{Name: r.Name, ResourceVersion: r.ResourceVersion}},
				r, "%+v: trimmed", options)
			names = append(names, r.Name)
		}
		require.ElementsMatch(t, want, names, "%+v: each of the cluster's results once", options)
	}
}

// The reports are up to date as of the start of the last comparison that wrote them, since a result that changed
// during it isn't in them yet, and with nothing to write, as of the start of each look for drift that finds none.
func TestTheReportsAreUpToDateAfterALook(t *testing.T) {
	hub, spoke := servers(t)
	put(t, hub, fixtures()...)
	var firstWrite atomic.Pointer[time.Time]
	writes := interceptor.NewClient(spoke, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			firstWrite.CompareAndSwap(nil, ptr.To(time.Now()))
			return c.Create(ctx, obj, opts...)
		},
	})
	b := New(Options{Results: hub, Cluster: clusterA, Client: writes,
		APIPoll: 10 * time.Millisecond, Quiet: 50 * time.Millisecond, Drift: time.Hour})
	require.True(t, b.UpToDate().IsZero(), "nothing compared yet")
	before := time.Now()
	start(t.Context(), t, b)
	requireReports(t, spoke, adminKey, shopKey, viewerKey)
	require.Eventually(t, func() bool { return !b.UpToDate().IsZero() }, 10*time.Second, 5*time.Millisecond)
	at := b.UpToDate()
	require.True(t, at.After(before) && !at.After(*firstWrite.Load()),
		"the start of the first comparison, before its first write: %v", at)

	for range 2 {
		require.Eventually(t, func() bool {
			look := time.Now()
			return !b.drifted(t.Context()) && !b.UpToDate().Before(look)
		}, 10*time.Second, 10*time.Millisecond, "the start of the look")
	}
}

// While the cluster's reports can't be written or listed, or the hub's results can't be read, the time stands, though
// the looks for drift go on.
func TestReportsThatCantBeWrittenAreBehind(t *testing.T) {
	for _, tc := range []struct {
		name string
		// breaks returns hub and spoke, of which one fails while f is broken.
		breaks func(hub, spoke client.WithWatch, f *fault) (client.WithWatch, client.WithWatch)
	}{{
		name: "a spoke that answers 503 to every write",
		breaks: func(hub, spoke client.WithWatch, f *fault) (client.WithWatch, client.WithWatch) {
			unavailable := apierrors.NewServiceUnavailable("the spoke API server is overloaded")
			return hub, interceptor.NewClient(spoke, interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					return f.fail(unavailable, func() error { return c.Create(ctx, obj, opts...) })
				},
				Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
					return f.fail(unavailable, func() error { return c.Update(ctx, obj, opts...) })
				},
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					return f.fail(unavailable, func() error { return c.Delete(ctx, obj, opts...) })
				},
			})
		},
	}, {
		name: "a spoke whose reports can't be listed",
		breaks: func(hub, spoke client.WithWatch, f *fault) (client.WithWatch, client.WithWatch) {
			return hub, interceptor.NewClient(spoke, interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					return f.fail(errors.New("the spoke API server is away"),
						func() error { return c.List(ctx, list, opts...) })
				},
			})
		},
	}, {
		name: "a hub whose list of results hangs",
		breaks: func(hub, spoke client.WithWatch, f *fault) (client.WithWatch, client.WithWatch) {
			return interceptor.NewClient(hub, interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if _, results := list.(*fleetv1alpha1.ResultList); results && f.broken.Load() {
						f.failed.Add(1)
						<-ctx.Done()
						return ctx.Err()
					}
					return c.List(ctx, list, opts...)
				},
			}), spoke
		},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			hub, spoke := servers(t)
			put(t, hub, fixtures()...)
			var f fault
			var looks atomic.Int32
			results, reports := tc.breaks(hub, spoke, &f)
			looking := interceptor.NewClient(reports, interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if _, metadata := list.(*metav1.PartialObjectMetadataList); metadata {
						looks.Add(1)
					}
					return c.List(ctx, list, opts...)
				},
			})
			b := New(Options{Results: results, Cluster: clusterA, Client: looking,
				APIPoll: 10 * time.Millisecond, Quiet: 20 * time.Millisecond, Drift: 20 * time.Millisecond})
			start(t.Context(), t, b)
			requireReports(t, spoke, adminKey, shopKey, viewerKey)
			require.Eventually(t, func() bool { return !b.UpToDate().IsZero() }, 10*time.Second, 5*time.Millisecond)

			f.broken.Store(true)
			change(t, hub, ruled(result(cves, image, cve1, pass), "mitigated-by-config"))
			require.Eventually(t, func() bool { return f.failed.Load() > 0 }, 10*time.Second, 5*time.Millisecond)
			// Two more looks, so that none that started before the break is still under way.
			after := looks.Load()
			require.Eventually(t, func() bool { return looks.Load() >= after+2 }, 10*time.Second, 5*time.Millisecond)
			at, after := b.UpToDate(), looks.Load()
			require.Never(t, func() bool { return !b.UpToDate().Equal(at) }, 300*time.Millisecond, 10*time.Millisecond)
			require.Greater(t, looks.Load(), after+5, "the looks for drift go on")
		})
	}
}

// fault breaks a client of a test while broken is set, and counts each call that it fails.
type fault struct {
	broken atomic.Bool
	failed atomic.Int32
}

// fail returns err and counts the call while f is broken, and else makes the call.
func (f *fault) fail(err error, call func() error) error {
	if !f.broken.Load() {
		return call()
	}
	f.failed.Add(1)
	return err
}

// start runs b until the test ends, or until stop, which returns what Start returned; ctx gives Start its logger.
func start(ctx context.Context, t *testing.T, b *Builder) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	stopped := make(chan error, 1)
	go func() { stopped <- b.Start(ctx) }()
	stop = sync.OnceValue(func() error {
		cancel()
		return <-stopped
	})
	t.Cleanup(func() { require.NoError(t, stop(), "Start returns nil once its context ends") })
	return stop
}

// requireReports waits until c holds the reports of keys, with the label or without, and no other.
func requireReports(t *testing.T, c client.Reader, keys ...client.ObjectKey) {
	t.Helper()
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		var namespaced clusterv1alpha1.ResourceReportList
		var clustered clusterv1alpha1.ClusterResourceReportList
		if !assert.NoError(collect, c.List(t.Context(), &namespaced)) || !assert.NoError(collect, c.List(t.Context(), &clustered)) {
			return
		}
		held := make([]client.ObjectKey, 0, len(namespaced.Items)+len(clustered.Items))
		for _, r := range namespaced.Items {
			held = append(held, client.ObjectKeyFromObject(&r))
		}
		for _, r := range clustered.Items {
			held = append(held, client.ObjectKeyFromObject(&r))
		}
		assert.ElementsMatch(collect, keys, held)
	}, 10*time.Second, 10*time.Millisecond)
}
