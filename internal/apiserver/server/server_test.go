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

package server_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/admission/plugin/namespace/lifecycle"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	clusterv1beta1 "github.com/bedag/vexplain/api/cluster/v1beta1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/sqlstore"
	"github.com/bedag/vexplain/internal/apiserver/store"
)

const (
	teamA, teamB, shop, cart = "team-a", "team-b", "shop", "cart"
	clusterA                 = "cluster-a"
	nameField                = "metadata.name"
	spokeEvidences           = "spokeevidences"
	resourceReports          = "resourcereports"
	clusterResourceReports   = "clusterresourcereports"
	results                  = "results"
	hubEvidences             = "hubevidences"
	evidenceRows             = "evidencerows"
	heartbeats               = "collectorheartbeats"
	verbGet, verbList        = "get", "list"
	argHub, rowsFlag         = "--mode=hub", "--rows-sqlite-path"
	waitFlag                 = "--rows-wait"
	deployment               = "Deployment"
	appLabel                 = "app"
	big                      = "big" // the name of the large Evidence
	module                   = "github.com/bedag/vexplain"
	fieldOwner               = client.FieldOwner("test")
	// argSpoke, argStore and argRows are the flags of a valid mode, store and file of rows.
	argSpoke, argStore, argRows = "--mode=spoke", "--sqlite-path=store.db", rowsFlag + "=rows.db"
)

var (
	opts = store.Options{History: 100, Buffer: 100}
	// scheme is a client's: each kind at v1alpha1 alone. The server's scheme also holds each kind at the internal
	// version, and a typed client can't tell from it which version an object is.
	scheme = runtime.NewScheme()
	// databases opens a store in each database: SQLite, and the PostgreSQL of make test-postgres, without which the
	// test skips.
	databases = []struct {
		name string
		open func(t *testing.T) store.Store
	}{{"SQLite", newSQLite}, {"PostgreSQL", newPostgres}}
	// modes are the two servers, each with the resource of its group's Evidence and a valid one.
	modes = []struct {
		mode     server.Mode
		resource schema.GroupResource
		evidence func(name string, data []byte) client.Object
		list     func() client.ObjectList
	}{
		{server.ModeSpoke, schema.GroupResource{Group: clusterv1beta1.SchemeGroupVersion.Group, Resource: spokeEvidences},
			func(name string, data []byte) client.Object { return clusterEvidence(name, data) },
			func() client.ObjectList { return &clusterv1beta1.SpokeEvidenceList{} }},
		{server.ModeHub, schema.GroupResource{Group: fleetv1beta1.SchemeGroupVersion.Group, Resource: hubEvidences},
			func(name string, data []byte) client.Object { return fleetEvidence(name, data) },
			func() client.ObjectList { return &fleetv1beta1.HubEvidenceList{} }},
	}
)

func init() {
	utilruntime.Must(clusterv1beta1.AddToScheme(scheme))
	utilruntime.Must(fleetv1alpha1.AddToScheme(scheme))
	utilruntime.Must(fleetv1beta1.AddToScheme(scheme))
}

func TestTheSpokeServesTheClusterGroup(t *testing.T) {
	_, config := start(t, server.ModeSpoke, newSQLite(t))
	for _, version := range []string{alpha, beta} {
		requireServes(t, config, schema.GroupVersion{Group: clusterv1beta1.SchemeGroupVersion.Group, Version: version},
			map[string]bool{spokeEvidences: false, resourceReports: true, clusterResourceReports: false}, nil,
			fleetv1beta1.SchemeGroupVersion.Group)
	}
}

func TestTheHubServesTheFleetGroup(t *testing.T) {
	_, config := start(t, server.ModeHub, newSQLite(t))
	for version, resources := range map[string]map[string]bool{
		alpha: {hubEvidences: false, results: false, "ledgerentries": false, heartbeats: false, evidenceRows: false},
		// The ledger belongs to the preview, and only vexplain reads the heartbeats.
		beta: {hubEvidences: false, results: false, evidenceRows: false},
	} {
		requireServes(t, config, schema.GroupVersion{Group: fleetv1beta1.SchemeGroupVersion.Group, Version: version},
			resources, map[string][]string{evidenceRows: {verbGet, verbList}}, clusterv1beta1.SchemeGroupVersion.Group)
	}

	// Nobody writes a row.
	c, err := rest.HTTPClientFor(config)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		config.Host+"/apis/"+fleetv1beta1.SchemeGroupVersion.String()+"/"+evidenceRows,
		strings.NewReader(`{"apiVersion":"fleet.vexplain.bedag.ch/v1alpha1","kind":"EvidenceRow","metadata":{"name":"x"},"type":"x"}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestA5MiBEvidenceRoundTrips(t *testing.T) {
	data := sbom(5 << 20)
	for _, db := range databases {
		t.Run(db.name, func(t *testing.T) {
			for _, m := range modes {
				t.Run(string(m.mode), func(t *testing.T) {
					c, _ := start(t, m.mode, db.open(t))
					sent := m.evidence(big, data)
					w, err := c.Watch(t.Context(), m.list(), client.MatchingFields{nameField: sent.GetName()})
					require.NoError(t, err)
					defer w.Stop()
					require.NoError(t, c.Create(t.Context(), sent))
					got := m.evidence("", nil)
					require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: sent.GetName()}, got))
					require.True(t, bytes.Equal(data, dataOf(got)), "the data that Get returns differs")
					e := next(t, w)
					require.Equal(t, watch.Added, e.Type)
					require.True(t, bytes.Equal(data, dataOf(e.Object)), "the data that the watch sends differs")
				})
			}
		})
	}
}

// Large writes that don't fit the write budget together still all succeed, one after the other: the budget sits in the
// server's handler chain, beside the refusal of server-side apply on Evidence.
func TestLargeWritesBeyondTheBudgetAllSucceed(t *testing.T) {
	c, _ := start(t, server.ModeHub, newSQLite(t), func(o *server.Options) { o.MaxMutatingBytesInFlight = 6 << 20 })
	errs := make(chan error, 3)
	for i := range 3 {
		go func() {
			errs <- c.Create(t.Context(), modes[1].evidence(fmt.Sprintf("big-%d", i), sbom(5<<20)))
		}()
	}
	for range 3 {
		require.NoError(t, <-errs)
	}
}

func TestAnObjectAboveTheRequestLimitIsRefusedWhole(t *testing.T) {
	// A limit of 1 MiB keeps the test cheap; TestTheLimitsComeFromTheirFlags pins the default.
	c, _ := start(t, server.ModeSpoke, newSQLite(t), func(o *server.Options) { o.MaxRequestBytes = 1 << 20 })
	err := c.Create(t.Context(), clusterEvidence(big, sbom(1<<20)))
	require.True(t, apierrors.IsRequestEntityTooLargeError(err), "%v", err)
	require.ErrorContains(t, err, "limit is 1048576")
	var list clusterv1beta1.SpokeEvidenceList
	require.NoError(t, c.List(t.Context(), &list))
	require.Empty(t, list.Items)
}

// Each request of a patch fits the limit, but the object that it would make doesn't.
func TestAPatchThatWouldGrowAnObjectPastTheRequestLimitIsRefused(t *testing.T) {
	c, _ := start(t, server.ModeSpoke, newSQLite(t), func(o *server.Options) { o.MaxRequestBytes = 1 << 20 })
	e := clusterEvidence(big, sbom(600<<10))
	require.NoError(t, c.Create(t.Context(), e))
	var before, after clusterv1beta1.SpokeEvidence
	require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(e), &before))

	grow := client.RawPatch(types.MergePatchType, fmt.Appendf(nil, `{"data":{"more":"%s"}}`, strings.Repeat("x", 600<<10)))
	err := c.Patch(t.Context(), e, grow)
	require.True(t, apierrors.IsRequestEntityTooLargeError(err), "%v", err)
	require.ErrorContains(t, err, "limit is 1048576")
	require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(e), &after))
	require.Equal(t, before.ResourceVersion, after.ResourceVersion)
	require.True(t, bytes.Equal(before.Data.Raw, after.Data.Raw), "the data changed")
}

// noWatchList is a ListerWatcher whose reflector lists rather than streams its state: client-go does so when its
// watch-list is off, as in vexplain's manager, in clients before 1.35, and when a watch-list fails.
type noWatchList struct{ *cache.ListWatch }

func (noWatchList) IsWatchListSemanticsUnSupported() bool { return true }

// An informer of client-go whose first list took one page lists again without a limit, at the version that it knows,
// once its watch can't go on, as after a restart of the server. When the objects no longer fit in one answer, the server
// refuses that list with 410, and the informer lists again in pages, from the newest version, and holds every object.
// It is a metadata informer, as kube-controller-manager's garbage collector and quota controller run on every kind.
func TestAnInformerListsAgainInPagesWhenTheObjectsNoLongerFitInOneAnswer(t *testing.T) {
	c, config := start(t, server.ModeHub, newSQLite(t))
	m, err := metadata.NewForConfig(config)
	require.NoError(t, err)
	evidence := m.Resource(fleetv1beta1.SchemeGroupVersion.WithResource(hubEvidences))
	require.NoError(t, c.Create(t.Context(), fleetEvidence("first", sbom(1<<20))))

	var (
		mu      sync.Mutex
		lists   []string // each list's limit, version and answer
		watches = make(chan watch.Interface, 10)
		expire  atomic.Bool
	)
	lw := &cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, o metav1.ListOptions) (runtime.Object, error) {
			l, err := evidence.List(ctx, o)
			answer := "ok"
			if err != nil {
				answer = string(apierrors.ReasonForError(err))
			}
			mu.Lock()
			defer mu.Unlock()
			lists = append(lists, fmt.Sprintf("limit=%d version=%q continue=%t: %s", o.Limit, o.ResourceVersion,
				o.Continue != "", answer))
			return l, err
		},
		WatchFuncWithContext: func(ctx context.Context, o metav1.ListOptions) (watch.Interface, error) {
			if expire.Swap(false) {
				return nil, apierrors.NewResourceExpired("too old resource version, as after a restart of the server")
			}
			w, err := evidence.Watch(ctx, o)
			if err == nil {
				watches <- w
			}
			return w, err
		},
	}
	held := cache.NewStore(cache.MetaNamespaceKeyFunc)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go cache.NewReflector(noWatchList{lw}, &metav1.PartialObjectMetadata{}, held, 0).RunWithContext(ctx)
	first := <-watches
	require.Eventually(t, func() bool { return len(held.ListKeys()) == 1 }, 30*time.Second, 20*time.Millisecond)

	for _, name := range []string{"second", "third", "fourth", "fifth"} {
		require.NoError(t, c.Create(t.Context(), fleetEvidence(name, sbom(1<<20))))
	}
	require.Eventually(t, func() bool { return len(held.ListKeys()) == 5 }, 30*time.Second, 20*time.Millisecond)
	expire.Store(true)
	first.Stop()
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(lists) > 0 && strings.HasPrefix(lists[len(lists)-1], "limit=500 version=\"\" continue=true: ok")
	}, 30*time.Second, 20*time.Millisecond, "the informer lists again in pages")
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, lists, 5, "the lists that the informer sent: %q", lists)
	require.Equal(t, `limit=500 version="0" continue=false: ok`, lists[0], "the first list, one page")
	require.Regexp(t, `^limit=0 version="[1-9][0-9]*" continue=false: Expired$`, lists[1],
		"again without a limit, at the version that it knows")
	require.Equal(t, []string{
		`limit=0 version="" continue=false: Expired`, // client-go's retry at once, still without a limit
		`limit=500 version="" continue=false: ok`,    // after its backoff, in pages from the newest version
		`limit=500 version="" continue=true: ok`,
	}, lists[2:])
	require.Len(t, held.ListKeys(), 5, "the informer holds every object")
}

func TestListsAndWatchesSelectByLabelAndName(t *testing.T) {
	for _, db := range databases {
		t.Run(db.name, func(t *testing.T) {
			c, _ := start(t, server.ModeSpoke, db.open(t))
			w, err := c.Watch(t.Context(), &clusterv1beta1.ResourceReportList{}, client.InNamespace(teamA),
				client.MatchingLabels{appLabel: shop})
			require.NoError(t, err)
			defer w.Stop()
			for _, r := range []*clusterv1beta1.ResourceReport{report(teamA, cart), report(teamB, shop), report(teamA, shop)} {
				require.NoError(t, c.Create(t.Context(), r))
			}
			// The report created last is the only one that the watch selects, and its first event: none of the others
			// came before it.
			e := next(t, w)
			require.Equal(t, watch.Added, e.Type)
			require.Equal(t, teamA+"/deployment-shop", key(e.Object.(client.Object)))

			var selected, named clusterv1beta1.ResourceReportList
			require.NoError(t, c.List(t.Context(), &selected, client.InNamespace(teamA), client.MatchingLabels{appLabel: shop}))
			require.Equal(t, []string{teamA + "/deployment-shop"}, keys(selected.Items))
			require.NoError(t, c.List(t.Context(), &named, client.MatchingFields{nameField: "deployment-shop"}))
			require.Equal(t, []string{teamA + "/deployment-shop", teamB + "/deployment-shop"}, keys(named.Items))
		})
	}
}

func TestListsAndWatchesSelectReportsByTheKindAndNameOfTheirResource(t *testing.T) {
	for _, db := range databases {
		t.Run(db.name, func(t *testing.T) {
			c, _ := start(t, server.ModeSpoke, db.open(t))
			shopSet := report(teamA, shop)
			shopSet.Name, shopSet.Scope.Kind = "statefulset-shop", "StatefulSet"
			selector := client.MatchingFields{"scope.kind": deployment, "scope.name": shop}
			w, err := c.Watch(t.Context(), &clusterv1beta1.ResourceReportList{}, client.InNamespace(teamA), selector)
			require.NoError(t, err)
			defer w.Stop()
			for _, r := range []*clusterv1beta1.ResourceReport{report(teamA, cart), shopSet, report(teamB, shop), report(teamA, shop)} {
				require.NoError(t, c.Create(t.Context(), r))
			}
			// The Deployment of team-a is the only report that the watch selects, and its first event.
			e := next(t, w)
			require.Equal(t, watch.Added, e.Type)
			require.Equal(t, teamA+"/deployment-shop", key(e.Object.(client.Object)))

			var selected, byName, all clusterv1beta1.ResourceReportList
			require.NoError(t, c.List(t.Context(), &selected, client.InNamespace(teamA), selector))
			require.Equal(t, []string{teamA + "/deployment-shop"}, keys(selected.Items))
			require.NoError(t, c.List(t.Context(), &all, selector))
			require.Equal(t, []string{teamA + "/deployment-shop", teamB + "/deployment-shop"}, keys(all.Items))
			require.NoError(t, c.List(t.Context(), &byName, client.InNamespace(teamA),
				client.MatchingFields{nameField: "statefulset-shop"}))
			require.Equal(t, []string{teamA + "/statefulset-shop"}, keys(byName.Items))

			var unknown clusterv1beta1.ResourceReportList
			err = c.List(t.Context(), &unknown, client.MatchingFields{"scope.apiVersion": "apps/v1"})
			require.True(t, apierrors.IsBadRequest(err), "%v", err)

			// ClusterReports select alike: of a ClusterRole, another of its kind and another of its name, only the first.
			for _, r := range []*clusterv1beta1.ClusterResourceReport{
				clusterReport("ClusterRole", "admin"), clusterReport("ClusterRole", "view"),
				clusterReport("ClusterRoleBinding", "admin"),
			} {
				require.NoError(t, c.Create(t.Context(), r))
			}
			var clusterReports clusterv1beta1.ClusterResourceReportList
			require.NoError(t, c.List(t.Context(), &clusterReports,
				client.MatchingFields{"scope.kind": "ClusterRole", "scope.name": "admin"}))
			require.Len(t, clusterReports.Items, 1)
			require.Equal(t, "clusterrole-admin", clusterReports.Items[0].Name)
		})
	}
}

// The strategies refuse an object that breaks an invariant on every path that writes it: a create, a server-side
// apply, and a patch.
func TestTheServerRefusesWhatItsStrategyRefuses(t *testing.T) {
	for _, db := range databases {
		t.Run(db.name, func(t *testing.T) {
			spoke, _ := start(t, server.ModeSpoke, db.open(t))
			hub, _ := start(t, server.ModeHub, db.open(t))

			elsewhere := report(teamA, shop)
			elsewhere.Scope.Namespace = ptr.To(teamB)
			requireInvalid(t, spoke.Create(t.Context(), elsewhere.DeepCopy()), "scope.namespace")
			requireInvalid(t, spoke.Apply(t.Context(), applyConfiguration(t, elsewhere), fieldOwner), "scope.namespace")

			e := fleetEvidence("shop-sbom", []byte(`{"packages":[]}`))
			require.NoError(t, hub.Create(t.Context(), e))
			moved := client.RawPatch(types.JSONPatchType, []byte(`[{"op":"replace","path":"/subject/cluster","value":"cluster-b"}]`))
			requireInvalid(t, hub.Patch(t.Context(), e, moved), "subject.cluster")
		})
	}
}

func TestServerSideApply(t *testing.T) {
	c, _ := start(t, server.ModeSpoke, newSQLite(t))

	t.Run("of the same object again writes nothing", func(t *testing.T) {
		r := report(teamA, shop)
		require.NoError(t, c.Apply(t.Context(), applyConfiguration(t, r), fieldOwner))
		var first, second clusterv1beta1.ResourceReport
		require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(r), &first))
		w, err := c.Watch(t.Context(), &clusterv1beta1.ResourceReportList{}, client.InNamespace(teamA),
			&client.ListOptions{Raw: &metav1.ListOptions{ResourceVersion: first.ResourceVersion}})
		require.NoError(t, err)
		defer w.Stop()

		require.NoError(t, c.Apply(t.Context(), applyConfiguration(t, r), fieldOwner))
		require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(r), &second))
		require.Equal(t, first.ResourceVersion, second.ResourceVersion)
		// A report created after the second apply is the watch's first event: the apply sent none.
		require.NoError(t, c.Create(t.Context(), report(teamA, cart)))
		require.Equal(t, teamA+"/deployment-cart", key(next(t, w).Object.(client.Object)))
	})
}

// Evidence takes create and update: a server-side apply would track every field of a record that can be tens of MiB,
// and the field manager runs before the strategy, so the handler chain is where it is refused.
func TestEvidenceRefusesServerSideApply(t *testing.T) {
	for _, m := range modes {
		t.Run(string(m.mode), func(t *testing.T) {
			c, _ := start(t, m.mode, newSQLite(t))
			e := m.evidence("shop-sbom", []byte(`{"packages":[]}`))
			err := c.Apply(t.Context(), applyConfiguration(t, e), fieldOwner)
			require.Error(t, err)
			require.True(t, apierrors.ReasonForError(err) == metav1.StatusReasonUnsupportedMediaType, "%v", err)
			require.Contains(t, err.Error(), "create or update")

			require.NoError(t, c.Create(t.Context(), e))
			patch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"labels":{"patched":"yes"}}}`))
			require.NoError(t, c.Patch(t.Context(), e, patch))
		})
	}
	t.Run("a report and a result still take it", func(t *testing.T) {
		spoke, _ := start(t, server.ModeSpoke, newSQLite(t))
		require.NoError(t, spoke.Apply(t.Context(), applyConfiguration(t, report(teamA, shop)), fieldOwner))
		hub, _ := start(t, server.ModeHub, newSQLite(t))
		require.NoError(t, hub.Apply(t.Context(), applyConfiguration(t, result()), fieldOwner))
	})
}

// A result has one writer, so the hub keeps no record of which program set which field of it.
func TestAResultKeepsNoManagedFields(t *testing.T) {
	c, _ := start(t, server.ModeHub, newSQLite(t))
	r := result()
	stored := func() []metav1.ManagedFieldsEntry {
		var got fleetv1beta1.Result
		require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(r), &got))
		return got.ManagedFields
	}
	require.NoError(t, c.Create(t.Context(), r))
	require.Empty(t, stored())
	r.Message = ptr.To("changed")
	require.NoError(t, c.Update(t.Context(), r))
	require.Empty(t, stored())
}

// The ledger can't be rebuilt, so it lives in the kept store, and a wipe of the server's store, the data plane's,
// leaves it.
func TestAWipeOfTheStoreLeavesTheLedger(t *testing.T) {
	dir := t.TempDir()
	storePath, keptPath := filepath.Join(dir, "store.db"), filepath.Join(dir, "kept.db")
	serve := func(t *testing.T) client.WithWatch {
		t.Helper()
		config := servertest.StartWithKept(t, server.ModeHub, openSQLite(t, storePath), openSQLite(t, keptPath))
		c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
		require.NoError(t, err)
		return c
	}
	e := ledgerEntry(fleetv1alpha1.LedgerEntryToolResult, 1)
	t.Run("before the wipe", func(t *testing.T) {
		c := serve(t)
		require.NoError(t, c.Create(t.Context(), fleetEvidence("shop-sbom", []byte(`{"packages":[]}`))))
		require.NoError(t, c.Create(t.Context(), e.DeepCopy()))
	})
	files, err := filepath.Glob(storePath + "*") // the database, and its write-ahead log and shared memory
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, f := range files {
		require.NoError(t, os.Remove(f))
	}
	t.Run("after the wipe", func(t *testing.T) {
		c := serve(t)
		var entries fleetv1alpha1.LedgerEntryList
		require.NoError(t, c.List(t.Context(), &entries))
		require.Len(t, entries.Items, 1)
		require.Equal(t, e.Name, entries.Items[0].Name)
		var records fleetv1beta1.HubEvidenceList
		require.NoError(t, c.List(t.Context(), &records))
		require.Empty(t, records.Items)
	})
}

// The hub keeps the ledger, so it doesn't start without the kept store.
func TestTheHubNeedsAKeptStore(t *testing.T) {
	config, err := servertest.Options(t).Config()
	require.NoError(t, err)
	_, err = server.New(server.ModeHub, config, 4<<20, newSQLite(t), nil, nil)
	require.ErrorContains(t, err, "--kept-sqlite-path")
}

// The spoke keeps nothing that can't be rebuilt, so it takes no kept store.
func TestASpokeTakesNoKeptStore(t *testing.T) {
	require.ErrorContains(t, errors.Join(validate(t, argSpoke, argStore, "--kept-sqlite-path=x")...), "--kept-sqlite-path")
	require.Empty(t, validate(t, argHub, argStore, "--kept-sqlite-path=kept.db", argRows))
	config, err := servertest.Options(t).Config()
	require.NoError(t, err)
	_, err = server.New(server.ModeSpoke, config, 4<<20, newSQLite(t), store.NewMemory(opts), nil)
	require.ErrorContains(t, err, "--kept-sqlite-path")
}

// An entry is written once: a second create, an update, a patch and a server-side apply are refused, and it takes no
// finalizer and no owner reference, which only an update could take away again. A delete still works, whatever its
// propagation. Its output reaches the cap, 4 MiB, within the server's default limits.
func TestALedgerEntryIsWrittenOnce(t *testing.T) {
	c, _ := start(t, server.ModeHub, newSQLite(t))
	e := ledgerEntry(fleetv1alpha1.LedgerEntryToolResult, 1)
	e.Output = make([]byte, 4<<20)
	_, _ = rand.NewChaCha8([32]byte{}).Read(e.Output) // incompressible, as gzipped output is; never fails
	require.NoError(t, c.Create(t.Context(), e.DeepCopy()))
	var got fleetv1alpha1.LedgerEntry
	require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(e), &got))
	require.True(t, bytes.Equal(e.Output, got.Output), "the output that Get returns differs")
	require.Empty(t, got.ManagedFields)
	require.True(t, apierrors.IsAlreadyExists(c.Create(t.Context(), e.DeepCopy())))
	past := ledgerEntry(fleetv1alpha1.LedgerEntryToolResult, 2)
	past.Output = append(slices.Clone(e.Output), 0)
	requireInvalid(t, c.Create(t.Context(), past), "output")

	small := ledgerEntry(fleetv1alpha1.LedgerEntryToolResult, 3)
	require.NoError(t, c.Create(t.Context(), small))
	labelled := ledgerEntry(fleetv1alpha1.LedgerEntryToolResult, 3)
	labelled.Labels["patched"] = "yes"
	updated := small.DeepCopy()
	updated.Labels = labelled.Labels
	for path, err := range map[string]error{
		"update": c.Update(t.Context(), updated),
		"patch": c.Patch(t.Context(), small.DeepCopy(),
			client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"labels":{"patched":"yes"}}}`))),
		"apply": c.Apply(t.Context(), applyConfiguration(t, labelled), fieldOwner),
	} {
		require.True(t, apierrors.IsInvalid(err), "%s: %v", path, err)
		require.ErrorContains(t, err, "is written once", path)
	}

	for _, policy := range []client.PropagationPolicy{
		client.PropagationPolicy(metav1.DeletePropagationOrphan), client.PropagationPolicy(metav1.DeletePropagationForeground),
	} {
		require.NoError(t, c.Delete(t.Context(), small, policy))
		require.True(t, apierrors.IsNotFound(c.Get(t.Context(), client.ObjectKeyFromObject(small), &fleetv1alpha1.LedgerEntry{})))
		small = ledgerEntry(fleetv1alpha1.LedgerEntryToolResult, 3)
		require.NoError(t, c.Create(t.Context(), small))
	}
	require.NoError(t, c.Delete(t.Context(), small))
}

// A run's last entry is its submission, and the triage controller learns that a run ended by a watch of the submission
// label.
func TestSubmissionsAreWatchedByTheirLabel(t *testing.T) {
	c, _ := start(t, server.ModeHub, newSQLite(t))
	w, err := c.Watch(t.Context(), &fleetv1alpha1.LedgerEntryList{},
		client.MatchingLabels{fleetv1alpha1.LabelSubmission: "true"})
	require.NoError(t, err)
	defer w.Stop()
	run := []*fleetv1alpha1.LedgerEntry{
		ledgerEntry(fleetv1alpha1.LedgerEntryContext, 1), ledgerEntry(fleetv1alpha1.LedgerEntryEvidence, 2),
		ledgerEntry(fleetv1alpha1.LedgerEntryToolResult, 3), ledgerEntry(fleetv1alpha1.LedgerEntrySubmission, 4),
	}
	for _, e := range run {
		require.NoError(t, c.Create(t.Context(), e))
	}
	// The submission, created last, is the watch's first event: none of the run's other entries came before it.
	e := next(t, w)
	require.Equal(t, watch.Added, e.Type)
	require.Equal(t, run[3].Name, e.Object.(client.Object).GetName())

	var entries fleetv1alpha1.LedgerEntryList
	require.NoError(t, c.List(t.Context(), &entries, client.MatchingLabels{
		fleetv1alpha1.LabelAssessment: strings.Repeat("ab", 20), fleetv1alpha1.LabelAttempt: "1",
	}))
	require.Len(t, entries.Items, len(run))
}

// ledgerEntry returns a valid ledger entry of kind, the nth of the first attempt of a case of container-cves.
func ledgerEntry(kind fleetv1alpha1.LedgerEntryKind, n int) *fleetv1alpha1.LedgerEntry {
	e := &fleetv1alpha1.LedgerEntry{
		Assessment: "container-cves-" + strings.Repeat("ab", 20), Attempt: 1, ID: fmt.Sprintf("ev-%d", n), EntryKind: kind,
		CallResult: fleetv1alpha1.CallSucceeded, Output: []byte(`{}`),
		Time: metav1.NewTime(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
	}
	e.Identify()
	return e
}

// result returns a valid Result about the Deployment shop in team-a of cluster-a.
func result() *fleetv1beta1.Result {
	subject := fleetv1beta1.ObjectRef{Group: ptr.To("apps"), Kind: deployment, Namespace: ptr.To(teamA), Name: shop}
	resource := subject
	resource.Cluster = ptr.To(clusterA)
	r := &fleetv1beta1.Result{
		Playbook: "cves", Subject: subject, Resource: resource, Outcome: fleetv1beta1.Outcome("pass"),
		Time: metav1.NewTime(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
	}
	r.Name, r.Labels = fleetv1beta1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
	return r
}

// A Result's finding is found by the label of each of its fields, and one without a finding by the label that says so.
func TestAFindingsLabelFindsItsResults(t *testing.T) {
	for _, db := range databases {
		t.Run(db.name, func(t *testing.T) {
			c, _ := start(t, server.ModeHub, db.open(t))
			const id = "vulnerabilityID"
			about := func(shopName string, finding map[string]string) *fleetv1beta1.Result {
				r := result()
				r.Resource.Name, r.Finding = shopName, finding
				r.Name, r.Labels = fleetv1beta1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource), r.DerivedLabels()
				return r
			}
			for _, r := range []*fleetv1beta1.Result{
				about("a", map[string]string{id: "CVE-1"}), about("b", map[string]string{id: "CVE-1"}),
				about("c", map[string]string{id: "CVE-2"}), about("d", nil),
			} {
				require.NoError(t, c.Create(t.Context(), r))
			}
			resourcesOf := func(key, value string) []string {
				var list fleetv1beta1.ResultList
				require.NoError(t, c.List(t.Context(), &list, client.MatchingLabels{key: value}))
				names := make([]string, 0, len(list.Items))
				for _, r := range list.Items {
					names = append(names, r.Resource.Name)
				}
				slices.Sort(names)
				return names
			}
			require.Equal(t, []string{"a", "b"}, resourcesOf(fleetv1beta1.FindingLabelPrefix+id, "CVE-1"))
			require.Equal(t, []string{"d"}, resourcesOf(fleetv1beta1.LabelFinding, fleetv1beta1.FindingNone))
		})
	}
}

// Evidence keeps no managed fields, so the field manager, which skips an object without them, never walks the data of
// an update or a patch: that walk allocates many times the data's size on each write. A create still walks it, and its
// bound pins that it does so once.
func TestTheFieldManagerWalksALargeEvidenceOnce(t *testing.T) {
	data := sbom(8 << 20)
	for _, m := range modes {
		t.Run(string(m.mode), func(t *testing.T) {
			c, _ := start(t, m.mode, newSQLite(t))
			e := m.evidence(big, data)
			requireAllocatesLess(t, 50*len(data), "a create", func() error { return c.Create(t.Context(), e) })
			// An update sends back what the create returned, as a client does that reads before it writes.
			e.SetLabels(map[string]string{"updated": "yes"}) // Identify below sets the derived labels back
			if i, ok := e.(interface{ Identify() }); ok {
				i.Identify()
			}
			requireAllocatesLess(t, 35*len(data), "an update", func() error { return c.Update(t.Context(), e) })
			patch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"labels":{"patched":"yes"}}}`))
			requireAllocatesLess(t, 35*len(data), "a merge patch", func() error { return c.Patch(t.Context(), e, patch) })
			require.Empty(t, e.GetManagedFields())
		})
	}
}

// The kinds have no protobuf encoding, and the cluster's controllers ask for protobuf first: the namespace controller
// lists and deletes what a namespace holds with client-go's metadata client. A list of metadata is protobuf either way,
// but a DeleteCollection answers with the deleted objects themselves: the server answers it in JSON, or it fails the
// request, and no namespace of the cluster can be deleted.
func TestTheServerAnswersAClientThatPrefersProtobuf(t *testing.T) {
	c, config := start(t, server.ModeSpoke, newSQLite(t))
	for _, name := range []string{shop, cart} {
		require.NoError(t, c.Create(t.Context(), report(teamA, name)))
	}
	m, err := metadata.NewForConfig(config)
	require.NoError(t, err)
	reports := m.Resource(clusterv1beta1.SchemeGroupVersion.WithResource("resourcereports")).Namespace(teamA)
	listed, err := reports.List(t.Context(), metav1.ListOptions{})
	require.NoError(t, err)
	require.Len(t, listed.Items, 2)
	require.NoError(t, reports.DeleteCollection(t.Context(), metav1.DeleteOptions{}, metav1.ListOptions{}))
	var left clusterv1beta1.ResourceReportList
	require.NoError(t, c.List(t.Context(), &left, client.InNamespace(teamA)))
	require.Empty(t, left.Items)
}

func TestTheServerServesItsOpenAPI(t *testing.T) {
	_, config := start(t, server.ModeSpoke, newSQLite(t))
	type definition struct {
		Properties map[string]struct {
			MaxLength *int64 `json:"maxLength"`
		} `json:"properties"`
	}
	var v2 struct {
		Definitions map[string]definition `json:"definitions"`
	}
	require.NoError(t, json.Unmarshal(read(t, config, "/openapi/v2"), &v2))
	name := clusterv1beta1.SpokeEvidence{}.OpenAPIModelName()
	require.Equal(t, ptr.To[int64](63), v2.Definitions[name].Properties["source"].MaxLength)
	for _, version := range []string{alpha, beta} {
		var v3 struct {
			Components struct {
				Schemas map[string]definition `json:"schemas"`
			} `json:"components"`
		}
		require.NoError(t, json.Unmarshal(read(t, config, "/openapi/v3/apis/cluster.vexplain.bedag.ch/"+version), &v3))
		require.Equal(t, ptr.To[int64](63), v3.Components.Schemas[name].Properties["source"].MaxLength, version)
	}
}

// A store that refuses writes does so until it is opened again: the server is neither ready nor live, so that its pod
// is restarted.
func TestTheServerIsNeitherReadyNorLiveWhileItsStoreRefusesWrites(t *testing.T) {
	s := &refusingStore{Store: store.NewMemory(opts)}
	_, config := start(t, server.ModeSpoke, s)
	s.refuses.Store(true)
	for _, path := range []string{"/readyz", "/livez"} {
		code, body, err := get(t.Context(), config, path)
		require.NoError(t, err)
		require.Equal(t, http.StatusInternalServerError, code, path)
		require.Contains(t, string(body), "[-]store failed", path)
	}
}

func TestEachBinaryLinksOnlyItsOwnCode(t *testing.T) {
	for binary, others := range map[string][]string{
		module + "/cmd/apiserver": {module + "/internal/controller", module + "/internal/setup", module + "/internal/collector"},
		module + "/cmd":           {module + "/internal/apiserver"},
	} {
		packages := deps(t, binary)
		require.Contains(t, packages, binary)
		for _, p := range packages {
			if p == module+"/internal/collector/records" {
				continue // the records as vexplain stores them, which the rows read the collectors' declarations by
			}
			for _, other := range others {
				require.False(t, p == other || strings.HasPrefix(p, other+"/"), "%s links %s", binary, p)
			}
		}
	}
}

func TestOptionsRefuseAModeStoreOrRequestLimitThatIsNotOne(t *testing.T) {
	for _, tc := range []struct {
		args []string
		flag string
	}{
		{[]string{"--mode=both", argStore}, "--mode"},
		{[]string{argSpoke}, "--sqlite-path"},
		{[]string{argHub, argStore, "--kept-sqlite-path=store.db", argRows}, "--kept-sqlite-path"},
		{[]string{argHub, argStore}, rowsFlag},
		{[]string{argSpoke, argStore, argRows}, rowsFlag},
		{[]string{argHub, argStore, rowsFlag + "=store.db"}, rowsFlag},
		{[]string{argHub, argStore, "--kept-sqlite-path=kept.db", rowsFlag + "=kept.db"}, rowsFlag},
		{[]string{argHub, argStore, argRows, "--rows-max-bytes=0"}, "--rows-max-bytes"},
		{[]string{argHub, argStore, argRows, waitFlag + "=0"}, waitFlag},
		{[]string{argHub, argStore, argRows, waitFlag + "=-1s"}, waitFlag},
		{[]string{argHub, argStore, argRows, waitFlag + "=3001ms"}, waitFlag},
		{[]string{argSpoke, argStore, "--max-request-bytes=0"}, "--max-request-bytes"},
		{[]string{argSpoke, argStore, "--max-request-bytes=-1"}, "--max-request-bytes"},
		{[]string{argSpoke, argStore, "--max-list-bytes=0"}, "--max-list-bytes"},
		{[]string{argSpoke, argStore, "--max-requests-inflight=-1"}, "--max-requests-inflight"},
		{[]string{argSpoke, argStore, "--max-mutating-requests-inflight=-1"}, "--max-mutating-requests-inflight"},
		{[]string{argSpoke, argStore, "--max-mutating-bytes-inflight=-1"}, "--max-mutating-bytes-inflight"},
		{[]string{argSpoke, argStore, "--inflight-wait=-1s"}, "--inflight-wait"},
	} {
		require.ErrorContains(t, errors.Join(validate(t, tc.args...)...), tc.flag, tc.args)
	}
}

func TestOptionsAcceptAModeAndAStore(t *testing.T) {
	require.Empty(t, validate(t, argSpoke, argStore))
	require.Empty(t, validate(t, argHub, argStore, argRows, waitFlag+"=3s"))
}

// The tests run without admission, which reads the cluster; this pins the plugins that a server in a cluster runs.
func TestAdmissionRunsNamespaceLifecycleAlone(t *testing.T) {
	a := server.NewOptions().Recommended.Admission
	require.Equal(t, []string{lifecycle.PluginName},
		slices.DeleteFunc(slices.Clone(a.RecommendedPluginOrder), a.DefaultOffPlugins.Has))
}

// The request limit defaults to 64 MiB, and the requests in flight to the generic server's 400 and 200 mutating; an
// install sets the values of its mode. The generic server bounds the writes alone, and the read budget the reads. Both
// budgets wait 5 seconds for room unless --inflight-wait says otherwise, and a list waits 1 second for the rows before
// it needs a place unless --rows-wait does.
func TestTheLimitsComeFromTheirFlags(t *testing.T) {
	for _, tc := range []struct {
		args                       []string
		bytes, listBytes           int64
		inFlight, mutatingInFlight int
		wait, rowsWait             time.Duration
	}{
		{nil, 67108864, 4194304, 400, 200, 5 * time.Second, time.Second},
		{[]string{"--max-request-bytes=1024", "--max-requests-inflight=8", "--max-mutating-requests-inflight=2",
			"--max-list-bytes=1048576", "--inflight-wait=2s", waitFlag + "=250ms"}, 1024, 1048576, 8, 2,
			2 * time.Second, 250 * time.Millisecond},
	} {
		o := servertest.Options(t)
		fs := pflag.NewFlagSet("apiserver", pflag.ContinueOnError)
		o.AddFlags(fs)
		require.NoError(t, fs.Parse(tc.args))
		config, err := o.Config()
		require.NoError(t, err)
		require.Equal(t, tc.bytes, config.MaxRequestBodyBytes, tc.args)
		require.Equal(t, tc.bytes, config.JSONPatchMaxCopyBytes, tc.args)
		require.Equal(t, tc.listBytes, o.MaxListBytes, tc.args)
		require.Equal(t, tc.inFlight, o.MaxRequestsInFlight, tc.args)
		require.Zero(t, config.MaxRequestsInFlight, tc.args)
		require.Equal(t, tc.mutatingInFlight, config.MaxMutatingRequestsInFlight, tc.args)
		require.Equal(t, tc.wait, o.InflightWait, tc.args)
		require.Equal(t, tc.rowsWait, o.RowsWait, tc.args)
	}
}

// start runs a server as servertest.Start does, and returns a client of it over scheme, and its loopback configuration.
func start(t *testing.T, mode server.Mode, s store.Store, configure ...func(*server.Options)) (client.WithWatch, *rest.Config) {
	t.Helper()
	config := servertest.Start(t, mode, s, configure...)
	c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	require.NoError(t, err)
	return c, config
}

// validate returns what Validate finds wrong with NewOptions once args are parsed.
func validate(t *testing.T, args ...string) []error {
	t.Helper()
	o := server.NewOptions()
	fs := pflag.NewFlagSet("apiserver", pflag.ContinueOnError)
	o.AddFlags(fs)
	require.NoError(t, fs.Parse(args))
	return o.Validate()
}

// newSQLite returns a store in a new SQLite file.
func newSQLite(t *testing.T) store.Store {
	return openSQLite(t, filepath.Join(t.TempDir(), "store.db"))
}

// openSQLite returns the store in the SQLite file at path, which it creates when it is missing, and closes it when t
// ends.
func openSQLite(t *testing.T, path string) store.Store {
	s, err := sqlstore.OpenSQLite(t.Context(), path, opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

// newPostgres returns a store in a new schema of the PostgreSQL server that make test-postgres starts, which it drops
// afterwards, and skips t without that server.
func newPostgres(t *testing.T) store.Store {
	dsn := os.Getenv("VEXPLAIN_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("make test-postgres sets VEXPLAIN_TEST_POSTGRES_DSN")
	}
	admin, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	name := fmt.Sprintf("server_%016x", rand.Uint64())
	_, err = admin.ExecContext(t.Context(), "CREATE SCHEMA "+name)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec("DROP SCHEMA " + name + " CASCADE") // without t.Context(), which has ended by now
		require.NoError(t, err)
		require.NoError(t, admin.Close())
	})
	s, err := sqlstore.OpenPostgres(t.Context(), dsn+"&search_path="+name, opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

// refusingStore is a store whose Err reports an error once refuses is set, as the SQL store's does once it refuses
// writes.
type refusingStore struct {
	store.Store
	refuses atomic.Bool
}

func (s *refusingStore) Err() error {
	if s.refuses.Load() {
		return errors.New("the store refuses writes")
	}
	return nil
}

// requireServes checks that the server of config serves gv with resources, each namespaced or not, with the verbs that
// verbs gives, and every verb of the generic registry where it gives none, and that it doesn't serve the group other.
func requireServes(t *testing.T, config *rest.Config, gv schema.GroupVersion, resources map[string]bool,
	verbs map[string][]string, other string) {
	t.Helper()
	d, err := discovery.NewDiscoveryClientForConfig(config)
	require.NoError(t, err)
	list, err := d.ServerResourcesForGroupVersion(gv.String())
	require.NoError(t, err)
	served := map[string]bool{}
	for _, r := range list.APIResources {
		served[r.Name] = r.Namespaced
		want, ok := verbs[r.Name]
		if !ok {
			want = []string{"create", "get", "list", "watch", "update", "patch", "delete", "deletecollection"}
		}
		require.ElementsMatch(t, want, []string(r.Verbs), r.Name)
	}
	require.Equal(t, resources, served)
	groups, err := d.ServerGroups()
	require.NoError(t, err)
	for _, g := range groups.Groups {
		require.NotEqual(t, other, g.Name)
	}
}

// requireInvalid checks that err refuses an object as invalid, with 422, at field.
func requireInvalid(t *testing.T, err error, field string) {
	t.Helper()
	require.True(t, apierrors.IsInvalid(err), "%v", err)
	require.ErrorContains(t, err, field)
}

// applyConfiguration returns obj as the configuration that server-side apply sends: the fields that obj sets, with its
// apiVersion and kind.
func applyConfiguration(t *testing.T, obj client.Object) runtime.ApplyConfiguration {
	t.Helper()
	gvk, err := apiutil.GVKForObject(obj, scheme)
	require.NoError(t, err)
	fields, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	require.NoError(t, err)
	u := &unstructured.Unstructured{Object: fields}
	u.SetGroupVersionKind(gvk)
	return client.ApplyConfigurationFromUnstructured(u)
}

// next returns w's next event.
func next(t *testing.T, w watch.Interface) watch.Event {
	t.Helper()
	select {
	case e, ok := <-w.ResultChan():
		require.True(t, ok, "the watch ended")
		return e
	case <-time.After(30 * time.Second):
		require.FailNow(t, "no event within 30 seconds")
		return watch.Event{}
	}
}

// requireAllocatesLess checks that write succeeds, and allocates fewer than limit bytes in the process meanwhile, the
// client's share included.
func requireAllocatesLess(t *testing.T, limit int, what string, write func() error) {
	t.Helper()
	var before, after goruntime.MemStats
	goruntime.ReadMemStats(&before)
	require.NoError(t, write(), what)
	goruntime.ReadMemStats(&after)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(limit), "%s allocated", what)
}

// get sends GET path to the server of config, and returns the response's status code and body.
func get(ctx context.Context, config *rest.Config, path string) (int, []byte, error) {
	c, err := rest.HTTPClientFor(config)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, config.Host+path, nil)
	if err != nil {
		return 0, nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

// read returns the body of GET path from the server of config, which answers 200.
func read(t *testing.T, config *rest.Config, path string) []byte {
	t.Helper()
	code, body, err := get(t.Context(), config, path)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code, "%s", body)
	return body
}

// deps returns the packages that the binary pkg links, as go list names them in the module's root.
func deps(t *testing.T, pkg string) []string {
	t.Helper()
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	require.NoError(t, err)
	list := exec.Command("go", "list", "-deps", pkg)
	list.Dir = filepath.Dir(strings.TrimSpace(string(gomod)))
	out, err := list.Output()
	require.NoError(t, err)
	return strings.Fields(string(out))
}

// sbom returns the data of an Evidence of more than size bytes: an object of many keys, as an SBOM's packages are, so
// that managed fields that tracked each key would be large.
func sbom(size int) []byte {
	b := []byte("{")
	for i := 0; len(b) < size; i++ {
		b = fmt.Appendf(b, `"package-%07d":"%0100d",`, i, i)
	}
	b[len(b)-1] = '}'
	return b
}

// clusterEvidence returns a valid Evidence of the cluster group about the Deployment called subject in team-a. Its name
// is the one that its fields give.
func clusterEvidence(subject string, data []byte) *clusterv1beta1.SpokeEvidence {
	e := &clusterv1beta1.SpokeEvidence{
		Type:    "example.sbom.v1alpha1",
		Source:  "workloads",
		Time:    metav1.NewTime(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
		Subject: clusterv1beta1.ObjectRef{Group: ptr.To("apps"), Kind: deployment, Namespace: ptr.To(teamA), Name: subject},
		Data:    runtime.RawExtension{Raw: data},
	}
	e.Identify()
	return e
}

// fleetEvidence returns a valid Evidence of the fleet group from cluster-a about the Deployment called subject in team-a
// there. Its name is the one that its fields give.
func fleetEvidence(subject string, data []byte) *fleetv1beta1.HubEvidence {
	c := clusterEvidence(subject, data)
	e := &fleetv1beta1.HubEvidence{
		Cluster: ptr.To(clusterA),
		Type:    c.Type,
		Source:  c.Source,
		Time:    c.Time,
		Subject: fleetv1beta1.ObjectRef{
			Cluster: ptr.To(clusterA), Group: c.Subject.Group, Kind: c.Subject.Kind, Namespace: c.Subject.Namespace, Name: c.Subject.Name,
		},
		Data: c.Data,
	}
	e.Identify()
	return e
}

// dataOf returns the data of an Evidence of either group.
func dataOf(obj runtime.Object) []byte {
	switch e := obj.(type) {
	case *clusterv1beta1.SpokeEvidence:
		return e.Data.Raw
	case *fleetv1beta1.HubEvidence:
		return e.Data.Raw
	}
	return nil
}

// report returns a valid Report deployment-<app> in namespace, labelled app=<app>, about the Deployment app
// there.
func report(namespace, app string) *clusterv1beta1.ResourceReport {
	zero := ptr.To[int32](0)
	return &clusterv1beta1.ResourceReport{
		ObjectMeta: metav1.ObjectMeta{Name: "deployment-" + app, Namespace: namespace, Labels: map[string]string{appLabel: app}},
		Scope:      clusterv1beta1.ReportScope{APIVersion: "apps/v1", Kind: deployment, Namespace: ptr.To(namespace), Name: app},
		Summary:    clusterv1beta1.ReportSummary{Pass: zero, Fail: zero, Warn: zero, Error: zero, Skip: zero},
	}
}

// clusterReport returns a valid ClusterReport <kind>-<name>, lowercased, about the RBAC resource of kind and name.
func clusterReport(kind, name string) *clusterv1beta1.ClusterResourceReport {
	zero := ptr.To[int32](0)
	return &clusterv1beta1.ClusterResourceReport{
		ObjectMeta: metav1.ObjectMeta{Name: strings.ToLower(kind) + "-" + name},
		Scope:      clusterv1beta1.ReportScope{APIVersion: "rbac.authorization.k8s.io/v1", Kind: kind, Name: name},
		Summary:    clusterv1beta1.ReportSummary{Pass: zero, Fail: zero, Warn: zero, Error: zero, Skip: zero},
	}
}

// key returns obj's namespace and name, as namespace/name.
func key(obj client.Object) string {
	return client.ObjectKeyFromObject(obj).String()
}

// keys returns the key of each report.
func keys(reports []clusterv1beta1.ResourceReport) []string {
	k := make([]string, 0, len(reports))
	for i := range reports {
		k = append(k, key(&reports[i]))
	}
	return k
}

// An empty list carries its items as an empty array: kubectl takes a list without them for one nameless object, and
// kubectl delete with a label selector that matches nothing fails with "resource name may not be empty".
func TestAnEmptyListHasItsItems(t *testing.T) {
	for mode, paths := range map[server.Mode][]string{
		server.ModeSpoke: {spokeEvidences, resourceReports, clusterResourceReports},
		server.ModeHub:   {hubEvidences, results, evidenceRows},
	} {
		_, config := start(t, mode, newSQLite(t))
		group := clusterv1beta1.SchemeGroupVersion
		if mode == server.ModeHub {
			group = fleetv1beta1.SchemeGroupVersion
		}
		for _, resource := range paths {
			var list map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(read(t, config, "/apis/"+group.String()+"/"+resource), &list))
			require.JSONEq(t, `[]`, string(list["items"]), "%s of %s", resource, mode)
		}
	}
}

// exampleType is the type of fleetEvidence's records.
const exampleType = "example.sbom.v1alpha1"

// heartbeat returns the heartbeat of cluster-a's workloads collector, renewed now, which streams exampleType about
// Deployments.
func heartbeat() *fleetv1alpha1.CollectorHeartbeat {
	now := metav1.Now()
	return &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: fleetv1alpha1.HeartbeatName(clusterA, "workloads")},
		Cluster:    clusterA, Collector: "workloads", GraceSeconds: 300,
		Declaration: &configv1beta1.CollectorCapabilities{Watch: configv1beta1.CollectorWatchSupported,
			Produces: []configv1beta1.ProducedType{{Type: exampleType,
				Subjects: []configv1beta1.GroupKind{{Group: ptr.To("apps"), Kind: deployment}}}}},
		Streams: []configv1beta1.CollectorStream{{Role: configv1beta1.CollectorRoleSpoke,
			State: configv1beta1.CollectorStreamLive, Since: now, RenewTime: now}},
	}
}

// A list holds every write that came before it: after each create, update and delete of a record, the next list
// counts it.
func TestRowsHoldWhatWasWrittenBefore(t *testing.T) {
	for _, db := range databases {
		t.Run(db.name, func(t *testing.T) {
			c, _ := start(t, server.ModeHub, db.open(t))
			ctx := t.Context()
			require.NoError(t, c.Create(ctx, heartbeat()))
			counts := func() []int32 {
				var rows fleetv1beta1.EvidenceRowList
				require.NoError(t, c.List(ctx, &rows))
				require.Len(t, rows.Items, 1)
				s := rows.Items[0].Summary
				return []int32{*s.Current, *s.Partial, *s.Stale, *s.Missing}
			}
			require.Equal(t, []int32{0, 0, 0, 0}, counts())
			shopRecord, cartRecord := fleetEvidence(shop, []byte("{}")), fleetEvidence(cart, []byte("{}"))
			require.NoError(t, c.Create(ctx, shopRecord))
			require.Equal(t, []int32{1, 0, 0, 0}, counts())
			require.NoError(t, c.Create(ctx, cartRecord))
			require.Equal(t, []int32{2, 0, 0, 0}, counts())
			shopRecord.CoveragePercent = ptr.To[int32](50)
			require.NoError(t, c.Update(ctx, shopRecord))
			require.Equal(t, []int32{1, 1, 0, 0}, counts())
			require.NoError(t, c.Delete(ctx, cartRecord))
			require.Equal(t, []int32{0, 1, 0, 0}, counts())
		})
	}
}

// hangingStore is a store whose Get of a record hangs until the caller gives up.
type hangingStore struct{ store.Store }

func (s hangingStore) Get(ctx context.Context, key store.Key) (store.Object, error) {
	if key.Resource.Resource == hubEvidences {
		<-ctx.Done()
		return store.Object{}, ctx.Err()
	}
	return s.Store.Get(ctx, key)
}

// Half of the reads that the server lets in may wait for the rows for longer than RowsWait, and the others find room
// meanwhile.
func TestWaitingListsLeaveRoom(t *testing.T) {
	const rowsWait = 100 * time.Millisecond
	s := hangingStore{store.NewMemory(opts)}
	_, config := start(t, server.ModeHub, s, func(o *server.Options) {
		o.MaxRequestsInFlight, o.RowsWait = 4, rowsWait
	})
	rows := "/apis/" + fleetv1beta1.SchemeGroupVersion.String() + "/" + evidenceRows
	read(t, config, rows) // the rows are made, and lack only what comes from here on
	record := fleetEvidence(shop, []byte("{}"))
	data, err := json.Marshal(record)
	require.NoError(t, err)
	_, err = s.Create(t.Context(), store.Object{Key: store.Key{
		Resource: schema.GroupResource{Group: fleetv1beta1.SchemeGroupVersion.Group, Resource: hubEvidences},
		Name:     record.Name}, Data: data})
	require.NoError(t, err)

	type answer struct {
		code       int
		retryAfter string
		took       time.Duration
	}
	httpClient, err := rest.HTTPClientFor(config)
	require.NoError(t, err)
	answers := make(chan answer, 8)
	began := time.Now()
	for range 8 {
		go func() {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, config.Host+rows, nil)
			if !assert.NoError(t, err) {
				return
			}
			resp, err := httpClient.Do(req)
			if !assert.NoError(t, err) {
				return
			}
			_ = resp.Body.Close()
			answers <- answer{resp.StatusCode, resp.Header.Get("Retry-After"), time.Since(began)}
		}()
	}
	time.Sleep(100 * time.Millisecond)
	reading := time.Now()
	read(t, config, "/apis/"+fleetv1beta1.SchemeGroupVersion.String()+"/"+results)
	require.Less(t, time.Since(reading), 2*time.Second, "a result waited as long as the lists that go on waiting")

	var waited int
	for range 8 {
		a := <-answers
		if a.code == http.StatusGatewayTimeout {
			waited++
			continue
		}
		require.Equal(t, http.StatusTooManyRequests, a.code)
		require.Equal(t, "1", a.retryAfter)
		require.GreaterOrEqual(t, a.took, rowsWait)
		require.Less(t, a.took, 2*time.Second)
	}
	require.Equal(t, 2, waited)
}

// Of 4 reads, one may be a list that counts or searches by a part: of three such lists, one has the place, and two get
// 429, which says why. A selector that can't be parsed gets its 400 meanwhile.
func TestCountsLeaveRoomForTheOtherReads(t *testing.T) {
	const inflightWait = 100 * time.Millisecond
	s := hangingStore{store.NewMemory(opts)}
	record := fleetEvidence(shop, []byte("{}"))
	data, err := json.Marshal(record)
	require.NoError(t, err)
	_, err = s.Create(t.Context(), store.Object{Key: store.Key{
		Resource: schema.GroupResource{Group: fleetv1beta1.SchemeGroupVersion.Group, Resource: hubEvidences},
		Name:     record.Name}, Data: data})
	require.NoError(t, err)
	_, config := start(t, server.ModeHub, s, func(o *server.Options) {
		o.MaxRequestsInFlight, o.InflightWait = 4, inflightWait
	})
	httpClient, err := rest.HTTPClientFor(config)
	require.NoError(t, err)
	group := "/apis/" + fleetv1beta1.SchemeGroupVersion.String() + "/"

	type answer struct {
		code             int
		retryAfter, body string
		took             time.Duration
	}
	list := func(selector string) (a answer) {
		began := time.Now()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
			config.Host+group+evidenceRows+"?fieldSelector="+url.QueryEscape(selector), nil)
		if !assert.NoError(t, err) {
			return a
		}
		resp, err := httpClient.Do(req)
		if !assert.NoError(t, err) {
			return a
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		assert.NoError(t, err)
		return answer{resp.StatusCode, resp.Header.Get("Retry-After"), string(body), time.Since(began)}
	}
	answers := make(chan answer, 3)
	for range 3 {
		go func() { answers <- list("type=a,contains.c=x") }()
	}
	time.Sleep(inflightWait / 2)
	unparsed := list("type=a,contains.c")
	require.Equal(t, http.StatusBadRequest, unparsed.code, unparsed.body)
	read(t, config, group+results)

	for range 2 {
		a := <-answers
		require.Equal(t, http.StatusTooManyRequests, a.code, a.body)
		require.Equal(t, "1", a.retryAfter)
		require.Contains(t, a.body, "as many lists count or search by a part as may; retry in 1 s")
		require.GreaterOrEqual(t, a.took, inflightWait)
		require.Less(t, a.took, 2*time.Second)
	}
	a := <-answers
	require.Equal(t, http.StatusGatewayTimeout, a.code, "the one with the place waits for the rows: %s", a.body)
}

// A list of one type's rows that waits too long asks to try again in a second, whatever its choice.
func TestAListOfRowsSaysWhenToTryAgain(t *testing.T) {
	s := hangingStore{store.NewMemory(opts)}
	group := fleetv1beta1.SchemeGroupVersion.Group
	put := func(resource, name string, o any) {
		data, err := json.Marshal(o)
		require.NoError(t, err)
		_, err = s.Create(t.Context(), store.Object{Key: store.Key{
			Resource: schema.GroupResource{Group: group, Resource: resource}, Name: name}, Data: data})
		require.NoError(t, err)
	}
	beat, record := heartbeat(), fleetEvidence(shop, []byte("{}"))
	put(heartbeats, beat.Name, beat)
	put(hubEvidences, record.Name, record)
	_, config := start(t, server.ModeHub, s)
	httpClient, err := rest.HTTPClientFor(config)
	require.NoError(t, err)
	get := func(selector string) *http.Response {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, config.Host+"/apis/"+
			fleetv1beta1.SchemeGroupVersion.String()+"/"+evidenceRows+"?fieldSelector="+url.QueryEscape(selector), nil)
		require.NoError(t, err)
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp
	}
	// The very first answer asks to try again: the choice is read once the rows have caught up with the heartbeat, so
	// the type is never unknown to a list right after a write.
	resp := get("type=" + exampleType)
	require.Equal(t, http.StatusGatewayTimeout, resp.StatusCode)
	require.Equal(t, "1", resp.Header.Get("Retry-After"))
}

// A field that no row has is a BadRequest that names those that there are, through the server too.
func TestAMisspeltFieldNamesTheOthers(t *testing.T) {
	_, config := start(t, server.ModeHub, store.NewMemory(opts))
	httpClient, err := rest.HTTPClientFor(config)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, config.Host+"/apis/"+
		fleetv1beta1.SchemeGroupVersion.String()+"/"+evidenceRows+"?fieldSelector=stat%3DCurrent", nil)
	require.NoError(t, err)
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(body))
	require.Contains(t, string(body), "there is no field")
	require.Contains(t, string(body), "subject.name")
}

// A file of rows that can't be opened stops nothing: the hub gets ready and takes records and results, and a list of
// rows says why it fails.
func TestAFileThatCantBeOpenedStopsNothing(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "rows.db")
	require.NoError(t, os.Mkdir(folder, 0o755))
	c, _ := start(t, server.ModeHub, newSQLite(t), func(o *server.Options) { o.RowsSQLitePath = folder })
	ctx := t.Context()
	require.NoError(t, c.Create(ctx, fleetEvidence(shop, []byte("{}"))))
	require.NoError(t, c.Create(ctx, result()))
	require.EventuallyWithT(t, func(c2 *assert.CollectT) {
		err := c.List(ctx, &fleetv1beta1.EvidenceRowList{})
		assert.True(c2, apierrors.IsServiceUnavailable(err), "%v", err)
		assert.ErrorContains(c2, err, folder)
	}, 30*time.Second, 100*time.Millisecond)
}

// A value with a comma, an equals sign or a backslash takes a backslash before it, which the field selector's parser
// says nothing about: the hub says it, with the value that most often needs it.
func TestASelectorThatDoesntParse(t *testing.T) {
	_, config := start(t, server.ModeHub, newSQLite(t))
	c, err := rest.HTTPClientFor(config)
	require.NoError(t, err)
	get := func(selector string) (int, string) {
		u := config.Host + "/apis/" + fleetv1beta1.SchemeGroupVersion.String() + "/" + evidenceRows + "?" +
			url.Values{"fieldSelector": {selector}}.Encode()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
		require.NoError(t, err)
		resp, err := c.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(body)
	}
	status, body := get("data.packages.purl=pkg:deb/debian/openssl@3.0.13?arch=amd64")
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Contains(t, body, "a comma, an equals sign and a backslash in a value take a backslash before them")
	require.Contains(t, body, `arch\\=amd64`)

	// The hub of this test declares no type, so the escaped value goes to a field that needs none: the list answers.
	status, body = get(`subject.name=pkg:deb/debian/openssl@3.0.13?arch\=amd64`)
	require.Equal(t, http.StatusOK, status, body)
}

// A list of counted values that is asked for as a table, as kubectl asks, has the columns of what it counts by: the
// request's selector is there when the table is made.
func TestTheTableOfValuesOverHTTP(t *testing.T) {
	c, config := start(t, server.ModeHub, store.NewMemory(opts))
	beat := heartbeat()
	beat.Declaration.Produces[0].Schema = ptr.To(
		`{"type":"object","properties":{"zone":{"title":"Zone","type":"string"}}}`)
	require.NoError(t, c.Create(t.Context(), beat))
	require.NoError(t, c.Create(t.Context(), fleetEvidence(shop, []byte(`{"zone":"eu"}`))))

	httpClient, err := rest.HTTPClientFor(config)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, config.Host+"/apis/"+
		fleetv1beta1.SchemeGroupVersion.String()+"/"+evidenceRows+"?fieldSelector="+
		url.QueryEscape("type="+exampleType+",by=zone"), nil)
	require.NoError(t, err)
	req.Header.Set("Accept", "application/json;as=Table;v=v1;g=meta.k8s.io")
	resp, err := httpClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var table metav1.Table
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&table))
	heads := make([]string, 0, len(table.ColumnDefinitions))
	for _, col := range table.ColumnDefinitions {
		heads = append(heads, col.Name)
	}
	require.Equal(t, []string{"Name", "Subjects", "Zone", "Values"}, heads)
	require.Len(t, table.Rows, 1)
	require.Equal(t, []any{float64(1), "eu", nil}, table.Rows[0].Cells[1:])
}
