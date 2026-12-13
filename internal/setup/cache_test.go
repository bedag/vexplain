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
	c, err := client.New(config, client.Options{Scheme: scheme})
	require.NoError(t, err)
	image := fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	for i := range 3 {
		r := fleetv1alpha1.Result{
			Playbook: "cves", Subject: image, Finding: map[string]string{"vulnerabilityID": fmt.Sprintf("CVE-2026-%05d", i)},
			Resource: fleetv1alpha1.ObjectRef{Cluster: ptr.To("cluster-a"), Group: ptr.To("apps"), Kind: "Deployment",
				Namespace: ptr.To("team-a"), Name: "shop"},
			Outcome: fleetv1alpha1.OutcomeWarn, Time: metav1.NewTime(time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)),
		}
		r.Name, r.Labels = fleetv1alpha1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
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
	_, err = informers.GetInformer(t.Context(), &fleetv1alpha1.Result{})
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
