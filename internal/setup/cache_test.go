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

package setup_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/setup"
)

// roundTripper is a function that serves as an http.RoundTripper.
type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// The manager's cache reads its lists in pages, as the engine's watch of the hub's records needs: an informer whose
// first list took one page lists again at the version it knows in pages, where client-go asks for no limit. The cache
// lists through client-go's REST clients, so the test reads the requests on their way to the hub API server.
func TestTheCachesInformersListInPages(t *testing.T) {
	fleetclient.NoWatchList()
	config := servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100}))
	scheme := runtime.NewScheme()
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	require.NoError(t, fleetv1beta1.AddToScheme(scheme))
	c, err := client.New(config, client.Options{Scheme: scheme})
	require.NoError(t, err)
	image := fleetv1beta1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	for i := range 3 {
		r := fleetv1beta1.Result{
			Playbook: "cves", Subject: image, Finding: map[string]string{"vulnerabilityID": fmt.Sprintf("CVE-2026-%05d", i)},
			Resource: fleetv1beta1.ObjectRef{Cluster: ptr.To("cluster-a"), Group: ptr.To("apps"), Kind: "Deployment",
				Namespace: ptr.To("team-a"), Name: "shop"},
			Outcome: fleetv1beta1.OutcomeWarn, Time: metav1.NewTime(time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)),
		}
		r.Name, r.Labels = fleetv1beta1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
		require.NoError(t, c.Create(t.Context(), &r))
	}

	var (
		mu      sync.Mutex
		lists   []url.Values
		watches int
	)
	watched := rest.CopyConfig(config)
	watched.Wrap(func(next http.RoundTripper) http.RoundTripper {
		return roundTripper(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/results") {
				query := req.URL.Query()
				mu.Lock()
				first := false
				if query.Has("watch") {
					watches++
					first = watches == 1
				} else {
					lists = append(lists, query)
				}
				mu.Unlock()
				if first {
					return nil, errors.New("the first watch fails, so that the cache lists again")
				}
			}
			return next.RoundTrip(req)
		})
	})
	informers, err := cache.New(watched, cache.Options{Scheme: scheme,
		NewInformer: setup.CacheOptions("vexplain-system").NewInformer})
	require.NoError(t, err)
	go func() { _ = informers.Start(t.Context()) }()
	_, err = informers.GetInformer(t.Context(), &fleetv1beta1.Result{})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return watches > 1
	}, 30*time.Second, 50*time.Millisecond, "the cache watches again after it listed again")
	mu.Lock()
	defer mu.Unlock()
	for _, query := range lists {
		require.Equal(t, fmt.Sprint(fleetclient.PageSize), query.Get("limit"), "a list in pages: %v", query)
	}
	require.True(t, slices.ContainsFunc(lists[1:], func(query url.Values) bool {
		return query.Get("resourceVersion") != "" && query.Get("resourceVersion") != "0"
	}), "a list again at the version it knows: %v", lists)
}

// An informer whose list is older than the changes that the server still holds for a watch catches up as soon as it
// lists again: its watch is refused as too old, and the version that it lists again at must mean at least as new, in
// pages too. The first list, the one at version 0, is answered here at the version before any write, as a busy API
// server answers one before it watches the kind itself.
func TestTheCachesInformersCatchUpFromAnOldList(t *testing.T) {
	fleetclient.NoWatchList()
	apiServer(t)
	missed := verdict("missed-by-the-first-list")
	create(t, clientOf(t, cluster.admin, ""), missed)

	behind := rest.CopyConfig(cluster.admin)
	behind.Wrap(func(next http.RoundTripper) http.RoundTripper {
		return roundTripper(func(req *http.Request) (*http.Response, error) {
			if query := req.URL.Query(); query.Get("resourceVersion") == "0" {
				query.Set("resourceVersion", "1")
				query.Set("resourceVersionMatch", string(metav1.ResourceVersionMatchExact))
				req = req.Clone(req.Context())
				req.URL.RawQuery = query.Encode()
			}
			return next.RoundTrip(req)
		})
	})
	informers, err := cache.New(behind, cache.Options{Scheme: scheme,
		NewInformer: setup.CacheOptions("vexplain-system").NewInformer})
	require.NoError(t, err)
	go func() { _ = informers.Start(t.Context()) }()

	require.Eventually(t, func() bool {
		return informers.Get(t.Context(), client.ObjectKeyFromObject(missed), &triagev1alpha1.Verdict{}) == nil
	}, 30*time.Second, 50*time.Millisecond, "the cache holds what its first list missed")
}
