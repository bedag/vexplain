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

// Package kubeaccess checks whether a collector can read the Kubernetes objects that it watches.
package kubeaccess

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
)

// nextTry is how long after a failed request the check waits for the informer's next one. An informer waits for up to
// a minute between two tries, or for as long as the failed answer's Retry-After says besides, and a try can take 30
// seconds to fail. One that was stopped never asks again.
const nextTry = 90 * time.Second

// metadataOnly asks for a list of objects without what they hold, which may be a secret.
const metadataOnly = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"

// Check returns the CheckSource of a collector that watches Kubernetes objects. The collector builds its clients from
// cfg after this call, since Check follows what their informers list and watch.
//
// At each call, CheckSource reads one object of each kind that the informers asked for, in the namespace and by the
// selectors that they asked with, and only its metadata. It returns the first error. After a request of an informer
// failed, it also fails until the informer has asked again, since the collector holds its old state until then. A path
// that answers 404 is left out once no informer asks for it any more: until then, the collector holds its old objects.
//
// It is meant for a collector whose informers stay the same. A path that no informer asks for any more is read until
// the cluster answers 404, so a permission that is taken away for it later fails the check. A get of a single object
// with a resourceVersion would count as a list.
func Check(cfg *rest.Config) func(context.Context) error {
	// Both are made before cfg gets the transport that follows the informers, so the check doesn't follow itself.
	own := metadata.ConfigFor(cfg)
	// With client-go's default limit, the check of a collector that watches many kinds would take too long.
	own.QPS, own.RateLimiter = -1, nil
	client, err := rest.UnversionedRESTClientFor(own)

	f := &followed{lists: map[list]*outcome{}}
	cfg.Wrap(func(next http.RoundTripper) http.RoundTripper { return &follower{next: next, followed: f} })
	return func(ctx context.Context) error {
		if err != nil {
			return err
		}
		return f.check(ctx, client)
	}
}

// list is what an informer asks for: the path, and the query that reads one object of it by the informer's selectors.
type list struct{ path, query string }

// listOf returns what a request lists or watches, and whether it asks as client-go's informers do: a list with a
// resource version, or a watch.
func listOf(u *url.URL) (list, bool) {
	query := u.Query()
	if !query.Has("resourceVersion") && !query.Has("watch") {
		return list{}, false
	}
	one := url.Values{"limit": {"1"}}
	for _, selector := range []string{"fieldSelector", "labelSelector"} {
		if query.Has(selector) {
			one.Set(selector, query.Get(selector))
		}
	}
	return list{path: u.Path, query: one.Encode()}, true
}

// outcome is how the last request for a list ended: what it failed with, and until when the informer must have asked
// again unless it was stopped, or an empty failure.
type outcome struct {
	failure string
	until   time.Time
}

// pending says whether the last request failed and the informer may still ask again.
func (o *outcome) pending() bool { return o != nil && o.failure != "" && time.Now().Before(o.until) }

// followed are the lists that the informers asked for. Each has the outcome of its last request, which is never
// changed but replaced, so that an outcome that is still there shows that no other request has ended since.
type followed struct {
	mu    sync.Mutex
	lists map[list]*outcome
}

// asked notes that an informer asks for l.
func (f *followed) asked(l list) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lists[l] == nil {
		f.lists[l] = &outcome{}
	}
}

// ended notes how a request for l ended, and for how long the answer has the informer wait before it asks again.
func (f *followed) ended(l list, failure string, wait time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Two steps, since the sum of the durations could overflow.
	f.lists[l] = &outcome{failure: failure, until: time.Now().Add(nextTry).Add(wait)}
}

// last returns the outcome of the last request for l.
func (f *followed) last(l list) *outcome {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lists[l]
}

// forget leaves l out, unless a request for it has ended since the outcome seen.
func (f *followed) forget(l list, seen *outcome) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lists[l] == seen {
		delete(f.lists, l)
	}
}

// sorted returns the lists in the order of their paths, so that of several failures each check names the same one.
func (f *followed) sorted() []list {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.SortedFunc(maps.Keys(f.lists), func(a, b list) int {
		return strings.Compare(a.path+"?"+a.query, b.path+"?"+b.query)
	})
}

// check reads one object of each list, and returns the first error. Where that works and the last request of an
// informer failed, it fails until the informer has asked again.
func (f *followed) check(ctx context.Context, client *rest.RESTClient) error {
	// The paths of the requests hold the path of the cluster's address, which the client adds again.
	root := client.Get().AbsPath("/").URL().Path
	for _, l := range f.sorted() {
		seen := f.last(l)
		uri := url.URL{Path: strings.TrimPrefix(l.path, root), RawQuery: l.query}
		err := client.Get().RequestURI(uri.String()).SetHeader("Accept", metadataOnly).Do(ctx).Error()
		// Asked once: a failure that ran out between two looks would let an error pass.
		last := f.last(l)
		pending := last.pending()
		if apierrors.IsNotFound(err) && !pending {
			f.forget(l, seen)
			continue
		}
		// The read waits for a Retry-After too, and its deadline alone wouldn't say what is wrong.
		if pending && (err == nil || errors.Is(err, context.DeadlineExceeded)) {
			return fmt.Errorf("the watch of %s failed (%s) and hasn't started again yet", l.path, last.failure)
		}
		if failed := (*url.Error)(nil); errors.As(err, &failed) {
			// The address that it names has the selectors, which can name an object.
			err = failed.Err
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", l.path, err)
		}
	}
	return nil
}

// follower is the transport of the collector's clients. It notes what the informers ask for and how that ends, and
// changes neither the requests nor the responses.
type follower struct {
	next     http.RoundTripper
	followed *followed
}

func (f *follower) RoundTrip(req *http.Request) (*http.Response, error) {
	l, ok := listOf(req.URL)
	if !ok {
		return f.next.RoundTrip(req)
	}
	f.followed.asked(l)
	resp, err := f.next.RoundTrip(req)
	switch {
	case err != nil && errors.Is(req.Context().Err(), context.Canceled):
		// The collector stopped asking, which says nothing about its source.
	case err != nil:
		f.followed.ended(l, err.Error(), 0)
	case resp.StatusCode != http.StatusOK:
		f.followed.ended(l, resp.Status, retryAfter(resp))
	default:
		f.followed.ended(l, "", 0)
	}
	return resp, err
}

// retryAfter is how long client-go waits before it sends the request again that got resp: the seconds of Retry-After,
// for a 429 and from 500 on. It reads no date, and doesn't wait for a negative time, which a huge number can overflow
// to.
func retryAfter(resp *http.Response) time.Duration {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < http.StatusInternalServerError {
		return 0
	}
	seconds, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil {
		return 0
	}
	return max(0, time.Duration(seconds)*time.Second)
}
