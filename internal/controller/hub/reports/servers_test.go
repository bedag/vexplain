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
	"cmp"
	"context"
	"maps"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apitest"
	"github.com/bedag/vexplain/internal/fleetclient"
)

const (
	clusterB   = "cluster-b"
	viewerName = "viewer" // the name of the Role viewer
)

var (
	// The versions of the groups that mapper serves, beside the cluster and fleet groups.
	appsV1    = schema.GroupVersion{Group: "apps", Version: "v1"}
	exampleV1 = schema.GroupVersion{Group: "example.com", Version: "v1"}
	rbacV1    = schema.GroupVersion{Group: "rbac.authorization.k8s.io", Version: "v1"}
	// role is viewer's kind, which is namespaced.
	role = rbacV1.WithKind("Role")

	viewer = fleetv1alpha1.ObjectRef{
		Cluster: ptr.To(clusterA), Group: ptr.To(role.Group), Kind: role.Kind, Namespace: ptr.To("team-a"), Name: viewerName,
	}
	shopB = fleetv1alpha1.ObjectRef{
		Cluster: ptr.To(clusterB), Group: ptr.To(appsV1.Group), Kind: shop.Kind, Namespace: ptr.To("team-a"), Name: shop.Name,
	}
	// shopScope is the scope of shop's report: the version that mapper gives shop's kind, and shop.
	shopScope = clusterv1alpha1.ReportScope{APIVersion: appsV1.String(), Kind: shop.Kind, Namespace: shop.Namespace, Name: shop.Name}

	// The results of the fixtures: of cves on shop, its own pass and the fail of CVE-2026-1111 by affected; of
	// role-review on viewer, a pass by read-only, and on admin, a warn; and of cves on shopB, a fail.
	shopPassed   = result(cves, image, "", pass)
	shopFailed   = ruled(result(cves, image, cve1, fail), "affected")
	viewerPassed = ruled(on(viewer, result(roleReview, viewer, "", pass)), "read-only")
	adminWarned  = on(admin, result(roleReview, admin, "", warn))
	shopBFailed  = on(shopB, result(cves, image, "", fail))

	// The keys of the reports of shop, viewer and admin.
	shopKey   = client.ObjectKey{Namespace: *shop.Namespace, Name: "deployment-shop-821af51496"}
	viewerKey = client.ObjectKey{Namespace: *viewer.Namespace, Name: "role-viewer-89c90ab50b"}
	adminKey  = client.ObjectKey{Name: "clusterrole-admin-c67de78663"}
)

// TestMain discards the builder's log and the klog of the in-process API servers, so that the tests' output is theirs
// alone.
func TestMain(m *testing.M) {
	logf.SetLogger(logr.Discard())
	klog.SetLogger(logr.Discard())
	os.Exit(m.Run())
}

// fixtures returns the results of the fixtures.
func fixtures() []fleetv1alpha1.Result {
	return []fleetv1alpha1.Result{shopPassed, shopFailed, viewerPassed, adminWarned, shopBFailed}
}

// servers starts a hub and a spoke API server in the process, each over a memory store, the spoke with the 44 MiB that
// its install allows a request, and returns a client of each over mapper(). They run until the test ends.
func servers(t *testing.T) (hub, spoke client.WithWatch) {
	t.Helper()
	newStore := func() store.Store { return store.NewMemory(store.Options{History: 100, Buffer: 100}) }
	hub, err := fleetclient.New(servertest.Start(t, server.ModeHub, newStore()), mapper())
	require.NoError(t, err)
	spoke, err = spokeClient(servertest.Start(t, server.ModeSpoke, newStore(), func(o *server.Options) {
		o.MaxRequestBytes = 44 << 20
	}), mapper())
	require.NoError(t, err)
	return hub, spoke
}

// mapper knows fleet Results and the two report kinds; apps/v1 Deployments and StatefulSets and example.com/v1
// Deployments, which are namespaced; and the rbac.authorization.k8s.io/v1 Roles, namespaced, and ClusterRoles,
// cluster-scoped. As a cluster's discovery does, it gives the version of a kind that it isn't asked for.
func mapper() *meta.DefaultRESTMapper {
	m := meta.NewDefaultRESTMapper([]schema.GroupVersion{
		fleetv1alpha1.SchemeGroupVersion, clusterv1alpha1.SchemeGroupVersion, appsV1, exampleV1, rbacV1,
	})
	m.Add(fleetv1alpha1.SchemeGroupVersion.WithKind("Result"), meta.RESTScopeRoot)
	m.Add(clusterv1alpha1.SchemeGroupVersion.WithKind("ResourceReport"), meta.RESTScopeNamespace)
	m.Add(clusterv1alpha1.SchemeGroupVersion.WithKind("ClusterResourceReport"), meta.RESTScopeRoot)
	m.Add(appsV1.WithKind("Deployment"), meta.RESTScopeNamespace)
	m.Add(appsV1.WithKind("StatefulSet"), meta.RESTScopeNamespace)
	m.Add(exampleV1.WithKind("Deployment"), meta.RESTScopeNamespace)
	m.Add(role, meta.RESTScopeNamespace)
	m.Add(rbacV1.WithKind("ClusterRole"), meta.RESTScopeRoot)
	return m
}

// mapped is a client whose RESTMapper, which the builder asks for a cluster's discovery, is mapper. The client's own
// requests keep its own.
type mapped struct {
	client.Client
	mapper meta.RESTMapper
}

func (m mapped) RESTMapper() meta.RESTMapper { return m.mapper }

// asking answers as its RESTMapper does, but for a group that failing holds an error for, which it returns, and counts
// the mappings it is asked for, by kind.
type asking struct {
	meta.RESTMapper
	failing map[string]error
	asked   map[schema.GroupKind]int
}

func (a *asking) RESTMapping(gk schema.GroupKind, versions ...string) (*meta.RESTMapping, error) {
	if a.asked == nil {
		a.asked = map[schema.GroupKind]int{}
	}
	a.asked[gk]++
	if err := a.failing[gk.Group]; err != nil {
		return nil, err
	}
	return a.RESTMapper.RESTMapping(gk, versions...)
}

// counting returns a client of c that counts its creates, updates and deletes in *writes. A version can't show every
// write, since the server takes an update that changes nothing as none, after it has decoded and checked the report.
func counting(c client.WithWatch, writes *int) client.WithWatch {
	return interceptor.NewClient(c, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			*writes++
			return c.Create(ctx, obj, opts...)
		},
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			*writes++
			return c.Update(ctx, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			*writes++
			return c.Delete(ctx, obj, opts...)
		},
	})
}

// newBuilder returns a builder of the hub's results of cluster-a and of its reports, which c reaches, whose queue shuts
// down when the test ends, and whose lists of the hub's results must be paged.
func newBuilder(t *testing.T, hub client.WithWatch, c client.Client) *Builder {
	t.Helper()
	b := New(Options{Results: apitest.Paged(hub), Cluster: clusterA, Client: c})
	t.Cleanup(b.queue.ShutDown)
	return b
}

// on returns r on resource.
func on(resource fleetv1alpha1.ObjectRef, r fleetv1alpha1.Result) fleetv1alpha1.Result {
	r.Resource = resource
	return r
}

// ruled returns r as the rule that settled it writes it.
func ruled(r fleetv1alpha1.Result, rule string) fleetv1alpha1.Result {
	r.Rule = &rule
	return r
}

// nameOf is the name of r: its own, or else the engine's.
func nameOf(r fleetv1alpha1.Result) string {
	return cmp.Or(r.Name, fleetv1alpha1.ResultName(r.Playbook, r.Subject, r.Finding, r.Resource))
}

// put stores results in the hub, each under nameOf and with the labels of its fields, as the engine writes them.
func put(t *testing.T, hub client.Client, results ...fleetv1alpha1.Result) {
	t.Helper()
	for _, r := range results {
		stored := r.DeepCopy()
		stored.Name, stored.Labels = nameOf(r), r.DerivedLabels()
		require.NoError(t, hub.Create(t.Context(), stored))
	}
}

// change writes r over the stored result of its name, with the labels of its fields, as the engine writes it.
func change(t *testing.T, hub client.Client, r fleetv1alpha1.Result) {
	t.Helper()
	var stored fleetv1alpha1.Result
	require.NoError(t, hub.Get(t.Context(), client.ObjectKey{Name: nameOf(r)}, &stored))
	changed := r.DeepCopy()
	changed.ObjectMeta, changed.Labels = stored.ObjectMeta, r.DerivedLabels()
	require.NoError(t, hub.Update(t.Context(), changed))
}

// remove deletes the stored result of r's name.
func remove(t *testing.T, hub client.Client, r fleetv1alpha1.Result) {
	t.Helper()
	require.NoError(t, hub.Delete(t.Context(), &fleetv1alpha1.Result{ObjectMeta: metav1.ObjectMeta{Name: nameOf(r)}}))
}

// versionsOn returns the version of each report that c holds, with the label or without, by key.
func versionsOn(t *testing.T, c client.Reader) map[client.ObjectKey]string {
	t.Helper()
	held := map[client.ObjectKey]string{}
	var namespaced clusterv1alpha1.ResourceReportList
	require.NoError(t, c.List(t.Context(), &namespaced))
	for _, r := range namespaced.Items {
		held[client.ObjectKeyFromObject(&r)] = r.ResourceVersion
	}
	var clustered clusterv1alpha1.ClusterResourceReportList
	require.NoError(t, c.List(t.Context(), &clustered))
	for _, r := range clustered.Items {
		held[client.ObjectKeyFromObject(&r)] = r.ResourceVersion
	}
	return held
}

// keysOn returns the key of each report that c holds, sorted.
func keysOn(t *testing.T, c client.Reader) []client.ObjectKey {
	t.Helper()
	return slices.SortedFunc(maps.Keys(versionsOn(t, c)), compareKeys)
}

// queued waits for b's queue to hold a cluster, and returns it.
func queued(t *testing.T, b *Builder) string {
	t.Helper()
	require.Eventually(t, func() bool { return b.queue.Len() > 0 }, 10*time.Second, 5*time.Millisecond, "nothing was queued")
	cluster, _ := b.queue.Get()
	b.queue.Done(cluster)
	return cluster
}

// spokeClient returns an uncached client of the spoke API server at config, whose scheme holds the cluster group alone.
func spokeClient(config *rest.Config, mapper meta.RESTMapper) (client.WithWatch, error) {
	scheme := runtime.NewScheme()
	if err := clusterv1alpha1.AddToScheme(scheme); err != nil {
		return nil, err
	}
	return client.NewWithWatch(config, client.Options{Scheme: scheme, Mapper: mapper})
}
