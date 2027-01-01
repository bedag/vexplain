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

// Package fleetclient builds the client of the hub API server, and reads the hub's Results through it in pages, for the
// hub's manager and for vexplain-mcp. For the informers of the processes that read vexplain's API servers, it turns
// client-go's watch-list off, and reads their lists in pages. It lives apart from both, so that neither imports the
// other's packages for it.
package fleetclient

import (
	"context"
	"errors"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	clientfeatures "k8s.io/client-go/features"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
)

// New returns an uncached client of the API at config, with mapper as its RESTMapper, whose scheme holds the kinds of
// the fleet group alone, each at its own version: the report builder and the copier read and write the Results, the
// reports and the heartbeats through it, and vexplain-mcp reads the evidence, the heartbeats and the ledger. The API
// server's own scheme also holds the internal version, from which a typed client can't tell an object's version.
func New(config *rest.Config, mapper meta.RESTMapper) (client.WithWatch, error) {
	scheme := runtime.NewScheme()
	if err := errors.Join(fleetv1alpha1.AddToScheme(scheme), fleetv1beta1.AddToScheme(scheme)); err != nil {
		return nil, err
	}
	return client.NewWithWatch(config, client.Options{Scheme: scheme, Mapper: mapper})
}

// PageSize is the most objects that one page of a list reads.
const PageSize = 500

// ListResults lists the hub's Results that opts select, in pages, and hands each page to f as it comes. The hub API
// server answers a list without a limit only when it fits in one page of its own, so that a playbook's results on a
// fleet are read only in pages, and folded into what the caller keeps of them.
func ListResults(ctx context.Context, r client.Reader, f func([]fleetv1beta1.Result), opts ...client.ListOption) error {
	_, err := ListResultsUpTo(ctx, r, f, 0, opts...)
	return err
}

// ListResultsUpTo is ListResults that reads at most most results, none meaning no cap. It says cut when the hub holds
// more than it read: a list that ends on the cap with a next page counts as cut, though that page may turn out empty.
func ListResultsUpTo(ctx context.Context, r client.Reader, f func([]fleetv1beta1.Result), most int,
	opts ...client.ListOption) (cut bool, err error) {
	var next string
	for read := 0; ; {
		limit := int64(PageSize)
		if most > 0 {
			limit = min(limit, int64(most-read))
		}
		var page fleetv1beta1.ResultList
		if err := r.List(ctx, &page, append(slices.Clip(opts), client.Limit(limit), client.Continue(next))...); err != nil {
			return false, err
		}
		f(page.Items)
		read += len(page.Items)
		if next = page.Continue; next == "" {
			return false, nil
		}
		if most > 0 && read >= most {
			return true, nil
		}
	}
}

// List lists what opts select into list, in pages of PageSize, and answers whole: the hub API server answers a list
// without a limit only when it fits in one page of its own, which a few ledger entries can fill.
func List(ctx context.Context, r client.Reader, list client.ObjectList, opts ...client.ListOption) error {
	var items []runtime.Object
	for next := ""; ; {
		page := list.DeepCopyObject().(client.ObjectList) // keeps the kind of a list of metadata
		if err := r.List(ctx, page, append(slices.Clip(opts), client.Limit(PageSize), client.Continue(next))...); err != nil {
			return err
		}
		some, err := meta.ExtractList(page)
		if err != nil {
			return err
		}
		items = append(items, some...)
		if next = page.GetContinue(); next == "" {
			return meta.SetList(list, items)
		}
	}
}

// NoWatchList turns client-go's watch-list off in this process, for every informer made after it, so that each starts
// with a list, which InPages reads in pages: vexplain's API servers keep no watch cache, and a watch-list that fails
// falls back to a list that, at a version the informer knows, carries no limit.
func NoWatchList() {
	clientfeatures.ReplaceFeatureGates(noWatchList{clientfeatures.FeatureGates()})
}

// noWatchList are client-go's gates, but for its watch-list, which is off.
type noWatchList struct{ clientfeatures.Gates }

// Enabled implements clientfeatures.Gates.
func (g noWatchList) Enabled(key clientfeatures.Feature) bool {
	return key != clientfeatures.WatchListClient && g.Gates.Enabled(key)
}

// InPages returns lw, whose lists read lw's in pages of PageSize, whatever limit they are asked for, and answer whole.
// An informer asks for none when it lists again at a version it knows, unless its first list took more than one page,
// and its pager falls back to a list without one when a continue token expires, which vexplain's API servers refuse
// with 410 once it doesn't fit in one page of theirs. The answer has the first page's version, from which a watch sees
// every change since, and no continue token, so that the pager never falls back: a continue token that expires fails
// the list, and the informer lists again from the newest version. A version still means at least as new, as it does
// without a limit: an informer whose watch is too old lists again at the version it knows, to catch up.
func InPages(lw toolscache.ListerWatcher) toolscache.ListerWatcher {
	return inPages{toolscache.ToListerWatcherWithContext(lw)}
}

// NewInformer returns an informer whose lists read lw's as InPages does: the NewInformer of a controller-runtime cache.
func NewInformer(lw toolscache.ListerWatcher, obj runtime.Object, resync time.Duration,
	indexers toolscache.Indexers) toolscache.SharedIndexInformer {
	return toolscache.NewSharedIndexInformer(InPages(lw), obj, resync, indexers)
}

type inPages struct {
	lw toolscache.ListerWatcherWithContext
}

// ListWithContext implements toolscache.ListerWithContext.
func (p inPages) ListWithContext(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
	options.Limit = PageSize
	if options.ResourceVersion != "" && options.ResourceVersionMatch == "" {
		// Beside a limit, the API reads a version without a match as exactly that one: the same old list, for minutes.
		options.ResourceVersionMatch = metav1.ResourceVersionMatchNotOlderThan
	}
	var (
		whole runtime.Object
		first metav1.ListInterface
		items []runtime.Object
	)
	for {
		page, err := p.lw.ListWithContext(ctx, options)
		if err != nil {
			return nil, err
		}
		m, err := meta.ListAccessor(page)
		if err != nil {
			return nil, err
		}
		next := m.GetContinue()
		if whole == nil && next == "" {
			return page, nil
		}
		some, err := meta.ExtractList(page)
		if err != nil {
			return nil, err
		}
		items = append(items, some...)
		if whole == nil {
			whole, first = page, m
		}
		if next == "" {
			first.SetContinue("")
			first.SetRemainingItemCount(nil)
			return whole, meta.SetList(whole, items)
		}
		options.Continue = next
		// The server refuses a version beside a continue token, which carries the first page's.
		options.ResourceVersion, options.ResourceVersionMatch = "", ""
	}
}

// List implements toolscache.Lister.
func (p inPages) List(options metav1.ListOptions) (runtime.Object, error) {
	return p.ListWithContext(context.Background(), options)
}

// WatchWithContext implements toolscache.WatcherWithContext.
func (p inPages) WatchWithContext(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
	return p.lw.WatchWithContext(ctx, options)
}

// Watch implements toolscache.Watcher.
func (p inPages) Watch(options metav1.ListOptions) (watch.Interface, error) {
	return p.lw.WatchWithContext(context.Background(), options)
}

// Heard returns lw, which calls heard whenever its server says something: a list that succeeded, and each event of a
// watch but an error. A bookmark is one too, which an API server sends every minute over a watch without changes.
// Around InPages, a list is heard once, after its last page.
func Heard(lw toolscache.ListerWatcher, heard func()) toolscache.ListerWatcher {
	inner := toolscache.ToListerWatcherWithContext(lw)
	return &toolscache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			list, err := inner.ListWithContext(ctx, options)
			if err == nil {
				heard()
			}
			return list, err
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			w, err := inner.WatchWithContext(ctx, options)
			if err != nil {
				return nil, err
			}
			return watch.Filter(w, func(e watch.Event) (watch.Event, bool) {
				if e.Type != watch.Error {
					heard()
				}
				return e, true
			}), nil
		},
	}
}
