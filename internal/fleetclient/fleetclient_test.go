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

package fleetclient

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apitest"
)

// playbookName is the playbook of the results that hubWith holds.
const playbookName = "cves"

// hubWith starts a hub API server that holds n warn results of the playbook cves, and returns a client of it, whose
// lists of Results must be paged, and the results' names.
func hubWith(t *testing.T, n int) (client.WithWatch, []string) {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	require.NoError(t, fleetv1beta1.AddToScheme(scheme))
	c, err := client.NewWithWatch(servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100})),
		client.Options{Scheme: scheme})
	require.NoError(t, err)
	image := fleetv1beta1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	names := make([]string, n)
	for i := range names {
		r := fleetv1beta1.Result{
			Playbook: playbookName, Subject: image, Finding: map[string]string{"vulnerabilityID": fmt.Sprintf("CVE-2026-%05d", i)},
			Resource: fleetv1beta1.ObjectRef{Cluster: ptr.To("cluster-a"), Group: ptr.To("apps"), Kind: "Deployment",
				Namespace: ptr.To("team-a"), Name: "shop"},
			Outcome: fleetv1beta1.OutcomeWarn, Time: metav1.NewTime(time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)),
		}
		r.Name, r.Labels = fleetv1beta1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
		require.NoError(t, c.Create(t.Context(), &r))
		names[i] = r.Name
	}
	return apitest.Paged(c), names
}

// ListResults reads a playbook's results in pages, and hands each page on as it comes: one more result than a page
// holds takes two.
func TestListResultsReadsInPages(t *testing.T) {
	hub, want := hubWith(t, PageSize+1)
	var pages []int
	var got []string
	require.NoError(t, ListResults(t.Context(), hub, func(page []fleetv1beta1.Result) {
		pages = append(pages, len(page))
		for _, r := range page {
			got = append(got, r.Name)
		}
	}, client.MatchingLabels{fleetv1beta1.LabelPlaybook: playbookName}))
	require.Equal(t, []int{PageSize, 1}, pages)
	require.ElementsMatch(t, want, got)
}

// ListResultsUpTo stops at the most results it was given, and says so only when more were there.
func TestListResultsUpToCutsWhereAskedTo(t *testing.T) {
	hub, _ := hubWith(t, PageSize+1)
	opts := client.MatchingLabels{fleetv1beta1.LabelPlaybook: playbookName}
	for name, tc := range map[string]struct {
		most, want int
		cut        bool
	}{
		"within a page":    {most: 3, want: 3, cut: true},
		"on a page's edge": {most: PageSize, want: PageSize, cut: true},
		"exactly all":      {most: PageSize + 1, want: PageSize + 1},
		"more than all":    {most: PageSize + 50, want: PageSize + 1},
		"no cap":           {most: 0, want: PageSize + 1},
	} {
		t.Run(name, func(t *testing.T) {
			n := 0
			cut, err := ListResultsUpTo(t.Context(), hub, func(page []fleetv1beta1.Result) { n += len(page) }, tc.most, opts)
			require.NoError(t, err)
			require.Equal(t, tc.want, n)
			require.Equal(t, tc.cut, cut)
		})
	}
}

// List reads in pages and answers whole, a list of metadata as well: one more result than a page holds takes two.
func TestListReadsInPagesAndAnswersWhole(t *testing.T) {
	hub, want := hubWith(t, PageSize+1)
	var whole fleetv1beta1.ResultList
	require.NoError(t, List(t.Context(), hub, &whole, client.MatchingLabels{fleetv1beta1.LabelPlaybook: playbookName}))
	got := make([]string, 0, len(whole.Items))
	for _, r := range whole.Items {
		got = append(got, r.Name)
	}
	require.ElementsMatch(t, want, got)

	names := &metav1.PartialObjectMetadataList{}
	names.SetGroupVersionKind(fleetv1beta1.SchemeGroupVersion.WithKind("ResultList"))
	require.NoError(t, List(t.Context(), hub, names))
	require.Len(t, names.Items, PageSize+1)
}

// recorder lists and watches the hub's results, and records the lists that it sends: their options, and the errors of
// those that the hub refuses. Its first watch fails when failWatch is set, which makes an informer list again at the
// version it knows, and its first list with a continue token fails as expired when expire is set, as one does after
// the server restarted.
type recorder struct {
	hub       client.WithWatch
	failWatch bool
	expire    bool

	mu      sync.Mutex
	lists   []metav1.ListOptions
	failed  []error
	watches []metav1.ListOptions
}

func (r *recorder) listWatch() *cache.ListWatch {
	return &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			r.mu.Lock()
			r.lists = append(r.lists, options)
			expire := r.expire && options.Continue != ""
			if expire {
				r.expire = false
			}
			r.mu.Unlock()
			if expire {
				return nil, apierrors.NewResourceExpired("the continue token is older than the server")
			}
			list := &fleetv1beta1.ResultList{}
			err := r.hub.List(ctx, list, &client.ListOptions{Raw: &options, Limit: options.Limit, Continue: options.Continue})
			if err != nil {
				r.mu.Lock()
				r.failed = append(r.failed, err)
				r.mu.Unlock()
			}
			return list, err
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			r.mu.Lock()
			r.watches = append(r.watches, options)
			fail := r.failWatch && len(r.watches) == 1
			r.mu.Unlock()
			if fail {
				return nil, errors.New("the first watch fails, so that the informer lists again")
			}
			return r.hub.Watch(ctx, &fleetv1beta1.ResultList{}, &client.ListOptions{Raw: &options})
		},
	}
}

// run runs an informer of the hub's results through lw until the test ends.
func run(t *testing.T, lw cache.ListerWatcher) cache.SharedIndexInformer {
	t.Helper()
	informer := cache.NewSharedIndexInformer(lw, &fleetv1beta1.Result{}, 0, cache.Indexers{})
	go informer.RunWithContext(t.Context())
	return informer
}

// watchedAgain waits until r's informer has listed again and watches again, or until the hub refused a list.
func (r *recorder) watchedAgain(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.watches) > 1 || len(r.failed) > 0
	}, 30*time.Second, 50*time.Millisecond, "the informer watches again after it listed again")
}

// relisted says whether one of lists, after the first, lists again at a version that the informer knows, in pages.
func relisted(lists []metav1.ListOptions) bool {
	return slices.ContainsFunc(lists[1:], func(o metav1.ListOptions) bool {
		return o.ResourceVersion != "" && o.ResourceVersion != "0" && o.Limit == PageSize
	})
}

// With the watch-list off, an informer starts with a list in pages, not with a watch that sends the initial events,
// and once that list took more than one page, client-go lists again at a version it knows in pages too.
func TestAnInformerWithoutTheWatchListListsAgainInPages(t *testing.T) {
	NoWatchList()
	hub, want := hubWith(t, PageSize+1)
	r := &recorder{hub: hub, failWatch: true}
	informer := run(t, r.listWatch())

	r.watchedAgain(t)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, options := range r.watches {
		require.False(t, ptr.Deref(options.SendInitialEvents, false), "a watch-list: %+v", options)
	}
	require.Empty(t, r.failed, "every list carries a limit")
	require.Equal(t, metav1.ListOptions{ResourceVersion: "0", Limit: PageSize}, r.lists[0], "the first list")
	require.True(t, relisted(r.lists), "a list again at the version it knows, in pages: %+v", r.lists)
	require.ElementsMatch(t, want, informer.GetStore().ListKeys())
}

// An informer whose first list took one page lists again at a version it knows in pages through InPages, where
// client-go asks for no limit.
func TestInPagesListsAgainInPagesAfterAFirstListOfOnePage(t *testing.T) {
	NoWatchList()
	hub, want := hubWith(t, 3)
	r := &recorder{hub: hub, failWatch: true}
	informer := run(t, InPages(r.listWatch()))

	r.watchedAgain(t)
	r.mu.Lock()
	defer r.mu.Unlock()
	require.Empty(t, r.failed, "every list carries a limit")
	require.True(t, relisted(r.lists), "a list again at the version it knows, in pages: %+v", r.lists)
	require.ElementsMatch(t, want, informer.GetStore().ListKeys())
}

// A continue token that expires in the middle of a list fails that list through InPages, and the informer lists again
// from the newest version, in pages: client-go's pager would fall back to a list without a limit.
func TestInPagesListsAgainInPagesAfterAContinueTokenExpired(t *testing.T) {
	NoWatchList()
	hub, want := hubWith(t, PageSize+1)
	r := &recorder{hub: hub, expire: true}
	informer := run(t, InPages(r.listWatch()))

	require.True(t, cache.WaitForCacheSync(t.Context().Done(), informer.HasSynced))
	r.mu.Lock()
	defer r.mu.Unlock()
	require.False(t, r.expire, "a continue token expired")
	require.Empty(t, r.failed, "every list carries a limit")
	require.True(t, slices.ContainsFunc(r.lists[1:], func(o metav1.ListOptions) bool {
		return o.ResourceVersion == "" && o.Continue == "" && o.Limit == PageSize
	}), "a list again from the newest version, in pages: %+v", r.lists)
	require.ElementsMatch(t, want, informer.GetStore().ListKeys())
}

// Heard hears an answer of the server alone: a list that works, once after its last page, and each event of a watch but
// an error, a bookmark among them. Every event still reaches the watcher.
func TestOnlyAnAnswerIsHeard(t *testing.T) {
	var heard atomic.Int32
	var refuse atomic.Bool // the list's second page is refused
	page := func(next string) *fleetv1beta1.ResultList {
		return &fleetv1beta1.ResultList{ListMeta: metav1.ListMeta{ResourceVersion: "7", Continue: next},
			Items: []fleetv1beta1.Result{{ObjectMeta: metav1.ObjectMeta{Name: "r-" + next}}}}
	}
	var lists atomic.Int32
	events := watch.NewFakeWithChanSize(3, false)
	lw := cache.ToListerWatcherWithContext(Heard(InPages(&cache.ListWatch{
		ListWithContextFunc: func(_ context.Context, options metav1.ListOptions) (runtime.Object, error) {
			lists.Add(1)
			if options.Continue == "" {
				return page("next"), nil
			}
			if refuse.Load() {
				return nil, apierrors.NewServiceUnavailable("the second page is refused")
			}
			return page(""), nil
		},
		WatchFuncWithContext: func(context.Context, metav1.ListOptions) (watch.Interface, error) {
			return events, nil
		},
	}), func() { heard.Add(1) }))

	_, err := lw.ListWithContext(t.Context(), metav1.ListOptions{})
	require.NoError(t, err)
	require.EqualValues(t, 2, lists.Load(), "the list took two pages")
	require.EqualValues(t, 1, heard.Load(), "a list is heard once")
	refuse.Store(true)
	_, err = lw.ListWithContext(t.Context(), metav1.ListOptions{})
	require.Error(t, err)
	require.EqualValues(t, 1, heard.Load(), "a list that is refused isn't heard")

	w, err := lw.WatchWithContext(t.Context(), metav1.ListOptions{})
	require.NoError(t, err)
	defer w.Stop()
	events.Add(page(""))
	events.Action(watch.Bookmark, page(""))
	events.Error(&metav1.Status{Status: metav1.StatusFailure, Code: 410, Reason: metav1.StatusReasonGone})
	var types []watch.EventType
	for range 3 {
		select {
		case e := <-w.ResultChan():
			types = append(types, e.Type)
		case <-time.After(10 * time.Second):
			require.FailNow(t, "an event didn't reach the watcher")
		}
	}
	require.Equal(t, []watch.EventType{watch.Added, watch.Bookmark, watch.Error}, types)
	require.EqualValues(t, 3, heard.Load(), "the event and the bookmark are heard, the error isn't")
}
