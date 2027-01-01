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

package clusters

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	fakediscovery "k8s.io/client-go/discovery/fake"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/playbook"
)

const (
	clusterA = "cluster-a"
	clusterB = "cluster-b"
	teamA    = "team-a"
	teamB    = "team-b"
)

var (
	// role and deployment are kinds of the fixtures' clusters, both namespaced; widget is a kind that none of them
	// serves.
	role       = schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "Role"}
	deployment = schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}
	widget     = schema.GroupKind{Group: "example.com", Kind: "Widget"}

	// prod is the label of the fixtures' production namespaces.
	prod = labels.Set{"env": "prod"}

	// errDiscovery is the error of a cluster whose discovery of its API fails.
	errDiscovery = errors.New("the discovery of the API failed")
)

// A cluster's namespaces and discovery stay in the registry, whatever becomes of its set, until its Spoke goes and the
// registry forgets it; forgetting one cluster leaves the others.
func TestTheRegistryKeepsAClusterUntilItIsForgotten(t *testing.T) {
	r := NewRegistry()
	r.SetNamespaces(clusterB, map[string]map[string]string{teamA: prod})
	r.SetNamespace(clusterB, teamB, nil)
	r.SetMapper(clusterB, mapperOf(deployment))
	r.SetNamespaces(clusterA, map[string]map[string]string{teamA: nil})
	r.SetMapper(clusterA, mapperOf(role))

	set, known := r.NamespaceLabels(clusterB, teamA)
	require.True(t, known)
	require.Equal(t, prod, set)
	set, known = r.NamespaceLabels(clusterB, teamB)
	require.True(t, known, "a namespace without labels")
	require.Empty(t, set)
	_, known = r.NamespaceLabels(clusterB, "gone")
	require.False(t, known, "a namespace that the cluster lacks")
	_, known = r.NamespaceLabels("cluster-c", teamA)
	require.False(t, known, "a cluster that the registry hasn't read")

	r.DeleteNamespace(clusterB, teamB)
	_, known = r.NamespaceLabels(clusterB, teamB)
	require.False(t, known, "a deleted namespace")

	r.Forget(clusterB)
	_, known = r.NamespaceLabels(clusterB, teamA)
	require.False(t, known, "a forgotten cluster's namespace")
	require.Equal(t, []string{clusterA}, slices.Collect(maps.Keys(r.Mappers())), "a forgotten cluster's discovery")
	_, known = r.NamespaceLabels(clusterA, teamA)
	require.True(t, known, "another cluster")
}

// A cluster's set reads its whole list of namespaces when it starts, so the namespaces deleted while it was out of
// reach go; the cluster's discovery, and the other clusters, stay.
func TestSetNamespacesDropsTheNamespacesThatAreGone(t *testing.T) {
	r := NewRegistry()
	r.SetNamespaces(clusterB, map[string]map[string]string{teamA: prod, teamB: nil})
	r.SetMapper(clusterB, mapperOf(deployment))
	r.SetNamespaces(clusterA, map[string]map[string]string{teamB: nil})

	r.SetNamespaces(clusterB, map[string]map[string]string{teamA: nil})
	set, known := r.NamespaceLabels(clusterB, teamA)
	require.True(t, known)
	require.Empty(t, set, "the labels that it lists now")
	_, known = r.NamespaceLabels(clusterB, teamB)
	require.False(t, known, "a namespace that it no longer lists")
	require.Contains(t, r.Mappers(), clusterB)
	_, known = r.NamespaceLabels(clusterA, teamB)
	require.True(t, known, "another cluster's namespace")
}

// Kinds answers from the snapshot of each cluster's discovery that the registry holds, so it asks no cluster, also not
// one whose set stopped. A hub with no Spoke has no cluster to ask, whatever the registry holds.
func TestKindsAsksTheLastKnownDiscoveryOfEveryCluster(t *testing.T) {
	d := discoveryOf(deployment)
	snapshot, err := Snapshot(t.Context(), d)
	require.NoError(t, err)
	r := NewRegistry()
	r.SetMapper(clusterB, snapshot)
	calls := len(d.Actions())
	kinds := Kinds(r, spokesOf(t, clusterB))

	ok, err := kinds.Kubernetes(deployment.GroupKind())
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = kinds.Kubernetes(widget)
	require.NoError(t, err)
	require.False(t, ok)
	require.Len(t, d.Actions(), calls, "Kinds called the cluster")

	for _, held := range []*Registry{NewRegistry(), r} {
		ok, err := Kinds(held, spokesOf(t)).Kubernetes(deployment.GroupKind())
		require.ErrorIs(t, err, playbook.ErrNoCluster)
		require.ErrorContains(t, err, "no cluster serves the kind")
		require.False(t, ok)
	}
}

// A Spoke whose discovery the registry hasn't read since the hub started, as right after a restart, or because its
// cluster has been out of reach since, says nothing of a kind: the kind is one when another cluster serves it, and else
// Kubernetes returns an error that wraps playbook.ErrUnread and names the clusters unread, never false, and never that
// the hub has no cluster. A failed discovery of a cluster that was read is the error then, since it is a failure.
func TestASpokeNotReadYetSaysNothingOfAKind(t *testing.T) {
	r := NewRegistry()
	kinds := Kinds(r, spokesOf(t, clusterB, clusterA))
	_, err := kinds.Kubernetes(role.GroupKind())
	require.ErrorIs(t, err, playbook.ErrUnread, "a fresh registry")
	require.ErrorContains(t, err, ": "+clusterA+", "+clusterB+", which may serve the kind Role.rbac.authorization.k8s.io")
	require.NotErrorIs(t, err, playbook.ErrNoCluster)

	r.SetMapper(clusterA, mapperOf(role))
	ok, err := kinds.Kubernetes(role.GroupKind())
	require.NoError(t, err)
	require.True(t, ok, "a cluster that the registry read serves it")
	_, err = kinds.Kubernetes(deployment.GroupKind())
	require.ErrorIs(t, err, playbook.ErrUnread, "only the cluster not read yet could serve it")
	require.ErrorContains(t, err, ": "+clusterB+", which may")
	require.NotErrorIs(t, err, playbook.ErrNoCluster)

	r.SetMapper(clusterA, failingMapper{err: errDiscovery})
	_, err = kinds.Kubernetes(deployment.GroupKind())
	require.ErrorIs(t, err, errDiscovery, "a failed discovery, beside a cluster not read yet")
	require.NotErrorIs(t, err, playbook.ErrUnread)
	r.SetMapper(clusterA, mapperOf(role))

	r.SetMapper(clusterB, mapperOf(deployment))
	ok, err = kinds.Kubernetes(deployment.GroupKind())
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = kinds.Kubernetes(widget)
	require.NoError(t, err)
	require.False(t, ok, "every cluster read, and none serves it")

	failing := interceptor.NewClient(spokesOf(t, clusterA), interceptor.Funcs{
		List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
			return errDiscovery
		},
	})
	_, err = Kinds(r, failing).Kubernetes(role.GroupKind())
	require.ErrorIs(t, err, errDiscovery, "Spokes that can't be listed")
}

// The kinds that the hub knows change when a cluster's first snapshot comes, or a cluster is forgotten with its Spoke:
// the registry signals then, once for any number of changes until the signal is taken, and not for a snapshot that only
// replaces another, nor for the namespaces.
func TestTheRegistrySignalsWhenAClustersDiscoveryComesOrGoes(t *testing.T) {
	r := NewRegistry()
	signalled := func() bool {
		select {
		case <-r.Changed():
			return true
		default:
			return false
		}
	}
	r.SetNamespaces(clusterB, map[string]map[string]string{teamA: prod})
	require.False(t, signalled(), "namespaces")

	r.SetMapper(clusterA, mapperOf(role))
	r.SetMapper(clusterB, mapperOf(deployment))
	require.True(t, signalled(), "the first snapshots")
	require.False(t, signalled(), "one signal for both")

	r.SetMapper(clusterB, mapperOf(deployment, role))
	require.False(t, signalled(), "a snapshot that replaces another")

	r.Forget(clusterB)
	require.True(t, signalled(), "a snapshot that goes")
	r.Forget("cluster-c")
	require.True(t, signalled(), "a cluster that goes before it was read, as its Spoke went")
}

// A kind is a Kubernetes kind when the API of at least one of the hub's clusters serves it, not necessarily the hub's
// own. A cluster whose discovery fails says nothing of a kind: the kind is one all the same when another cluster serves
// it, and else Kubernetes returns the error, since the kind isn't known to be missing. A failed discovery can unwrap to
// a NoMatch, as for an aggregated API that is restarting: it says nothing either.
func TestAKindIsAKubernetesKindWhenOneOfTheClustersServesIt(t *testing.T) {
	r := NewRegistry()
	r.SetMapper(clusterA, mapperOf(role))
	r.SetMapper(clusterB, mapperOf(deployment))
	kinds := Kinds(r, spokesOf(t, clusterA, clusterB))
	for _, gvk := range []schema.GroupVersionKind{role, deployment} {
		ok, err := kinds.Kubernetes(gvk.GroupKind())
		require.NoError(t, err)
		require.True(t, ok, "one cluster serves %s", gvk.Kind)
	}
	ok, err := kinds.Kubernetes(widget)
	require.NoError(t, err)
	require.False(t, ok, "no cluster serves it")

	notFound := apierrors.NewNotFound(schema.GroupResource{Group: widget.Group}, "")
	for _, failure := range []error{
		errDiscovery, &apiutil.ErrResourceDiscoveryFailed{{Group: widget.Group, Version: "v1"}: notFound},
	} {
		r.SetMapper(clusterB, failingMapper{err: failure})

		ok, err := kinds.Kubernetes(role.GroupKind())
		require.NoError(t, err)
		require.True(t, ok, "a cluster serves it, whatever the other's discovery")

		_, err = kinds.Kubernetes(widget)
		require.ErrorIs(t, err, failure, "no cluster serves it, and one can't say")
	}
}

// A discovery that fails for some groups gives a snapshot of the others: a kind of a group that failed is neither
// mapped nor missing, so that a spoke API server that restarts while its cluster's discovery is read never makes its
// report kinds look missing. Aggregated discovery leaves the failed version out of its group, and the legacy one lists
// it without resources; both say which failed in their error alone. A discovery that fails whole gives no snapshot.
func TestASnapshotSaysNothingOfTheGroupsWhoseDiscoveryFailed(t *testing.T) {
	for _, aggregated := range []bool{true, false} {
		snapshot, err := Snapshot(t.Context(), partialDiscovery{FakeDiscovery: discoveryOf(role, deployment),
			failed: deployment.GroupVersion(), aggregated: aggregated})
		require.NoError(t, err)
		r := NewRegistry()
		r.SetMapper(clusterB, snapshot)
		kinds := Kinds(r, spokesOf(t, clusterB))

		ok, err := kinds.Kubernetes(role.GroupKind())
		require.NoError(t, err)
		require.True(t, ok, "a group that the discovery read")
		ok, err = kinds.Kubernetes(widget)
		require.NoError(t, err)
		require.False(t, ok, "a group that the cluster doesn't serve")
		_, err = kinds.Kubernetes(deployment.GroupKind())
		require.ErrorAs(t, err, new(*apiutil.ErrResourceDiscoveryFailed), "aggregated: %t", aggregated)
		require.ErrorContains(t, err, "the aggregated API server is restarting", "the failure's own cause")
	}

	failing := discoveryOf(role)
	failing.PrependReactor("get", "group", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errDiscovery
	})
	_, err := Snapshot(t.Context(), failing)
	require.ErrorIs(t, err, errDiscovery)
}

// discoveryOf returns a discovery of a cluster that serves kinds, as namespaced resources, and counts its calls.
func discoveryOf(kinds ...schema.GroupVersionKind) *fakediscovery.FakeDiscovery {
	served := &clienttesting.Fake{}
	for _, kind := range kinds {
		served.Resources = append(served.Resources, &metav1.APIResourceList{GroupVersion: kind.GroupVersion().String(),
			APIResources: []metav1.APIResource{{Name: "x" + kind.Kind, Kind: kind.Kind, Namespaced: true,
				Verbs: metav1.Verbs{"get", "list"}}}})
	}
	return &fakediscovery.FakeDiscovery{Fake: served}
}

// partialDiscovery is a discovery that fails to read the resources of the group version failed, as a cluster's
// discovery does while an aggregated API server doesn't answer: aggregated discovery leaves the version out of its
// group, and a group without a version out of the list; the legacy discovery lists it without resources.
type partialDiscovery struct {
	*fakediscovery.FakeDiscovery
	failed     schema.GroupVersion
	aggregated bool
}

func (p partialDiscovery) ServerGroupsAndResourcesWithContext(ctx context.Context) ([]*metav1.APIGroup,
	[]*metav1.APIResourceList, error) {
	groups, resources, err := p.FakeDiscovery.ServerGroupsAndResourcesWithContext(ctx)
	if err != nil {
		return nil, nil, err
	}
	resources = slices.DeleteFunc(slices.Clone(resources), func(l *metav1.APIResourceList) bool {
		return l.GroupVersion == p.failed.String()
	})
	if p.aggregated {
		for _, g := range groups {
			g.Versions = slices.DeleteFunc(g.Versions, func(v metav1.GroupVersionForDiscovery) bool {
				return v.GroupVersion == p.failed.String()
			})
		}
		groups = slices.DeleteFunc(groups, func(g *metav1.APIGroup) bool { return len(g.Versions) == 0 })
	}
	return groups, resources, &discovery.ErrGroupDiscoveryFailed{Groups: map[schema.GroupVersion]error{
		p.failed: apierrors.NewServiceUnavailable("the aggregated API server is restarting")}}
}

// mapperOf returns a RESTMapper that maps kinds, as namespaced kinds, and no other.
func mapperOf(kinds ...schema.GroupVersionKind) meta.RESTMapper {
	versions := make([]schema.GroupVersion, len(kinds))
	for i, kind := range kinds {
		versions[i] = kind.GroupVersion()
	}
	m := meta.NewDefaultRESTMapper(versions)
	for _, kind := range kinds {
		m.Add(kind, meta.RESTScopeNamespace)
	}
	return m
}

// failingMapper is a RESTMapper whose every mapping fails with err.
type failingMapper struct {
	meta.RESTMapper
	err error
}

func (f failingMapper) RESTMapping(schema.GroupKind, ...string) (*meta.RESTMapping, error) {
	return nil, f.err
}

// spokesOf returns the manager's cache as it holds the Spokes of clusters.
func spokesOf(t *testing.T, clusters ...string) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	require.NoError(t, configv1beta1.AddToScheme(scheme))
	b := fake.NewClientBuilder().WithScheme(scheme)
	for _, name := range clusters {
		b = b.WithObjects(&configv1beta1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: name}})
	}
	return b.Build()
}

// collectorOf returns a Collector whose status counts refused, Ready at its generation.
func collectorOf(name string, refused int64) *configv1beta1.Collector {
	c := &configv1beta1.Collector{ObjectMeta: metav1.ObjectMeta{Name: name, Generation: 1}}
	c.Status.ObservedGeneration = ptr.To[int64](1)
	c.Status.Conditions = []metav1.Condition{{Type: configv1beta1.ConditionReady, Status: metav1.ConditionTrue}}
	c.Status.Refusals = []configv1beta1.RefusedType{{Type: "t", Count: refused, LastReason: "TooLarge"}}
	return c
}

const bScanner = "cluster-b/scanner"

func TestTheCollectorsOfAStoppedClusterAreUnknown(t *testing.T) {
	r := NewRegistry()
	spoke, hub := configv1beta1.CollectorRoleSpoke, configv1beta1.CollectorRoleHub
	r.SetCollector(clusterA, spoke, "workloads", collectorOf("workloads", 0))
	r.SetCollector(clusterB, spoke, "workloads", collectorOf("workloads", 0))
	r.SetCollector(clusterB, hub, "scanner", collectorOf("scanner", 0))
	names := func() []string {
		out := make([]string, 0, 3)
		for _, c := range r.Collectors() {
			out = append(out, c.Cluster+"/"+c.Name)
		}
		return out
	}
	require.Equal(t, []string{"cluster-a/workloads", bScanner, "cluster-b/workloads"}, names())
	r.Stopped(clusterB)
	require.Equal(t, []string{"cluster-a/workloads", bScanner}, names())
	r.SetCollector(clusterA, spoke, "workloads", nil)
	require.Equal(t, []string{bScanner}, names())
	r.Forget(clusterB)
	require.Empty(t, r.Collectors())
}

func TestTheRefusedRecordsOnlyGrow(t *testing.T) {
	r := NewRegistry()
	spoke := configv1beta1.CollectorRoleSpoke
	refused := func() int64 { return r.Collectors()[0].Refused }
	r.SetCollector(clusterB, spoke, "workloads", collectorOf("workloads", 5))
	require.EqualValues(t, 5, refused())
	r.Refuse(clusterB, "workloads")
	require.EqualValues(t, 6, refused())
	r.SetCollector(clusterB, spoke, "workloads", collectorOf("workloads", 0)) // its manager restarted
	require.EqualValues(t, 6, refused())
	r.Stopped(clusterB)
	r.SetCollector(clusterB, spoke, "workloads", collectorOf("workloads", 2))
	require.EqualValues(t, 8, refused())
}

func TestACollectorHeldUnderBothRolesShowsOnce(t *testing.T) {
	r := NewRegistry()
	r.SetCollector(clusterA, configv1beta1.CollectorRoleSpoke, "workloads", collectorOf("workloads", 0))
	stale := collectorOf("workloads", 0)
	stale.Status.Conditions = nil
	r.SetCollector(clusterA, configv1beta1.CollectorRoleHub, "workloads", stale)
	got := r.Collectors()
	require.Len(t, got, 1)
	require.True(t, got[0].Ready)
}

// A cluster's times are the latest of when the hub first knew of it, what its workers say, and what they said when
// they stopped: a set that starts again and isn't through yet takes nothing back.
func TestAClustersTimesOutliveItsWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := NewRegistry()
		times := func(evidence, reports time.Time) map[string]map[Part]time.Time {
			return map[string]map[Part]time.Time{clusterB: {PartEvidence: evidence, PartReports: reports}}
		}
		seen := time.Now()
		r.See(clusterB)
		time.Sleep(time.Minute)
		r.See(clusterB)
		require.Equal(t, times(seen, seen), r.UpToDate(), "only seen")

		var mu sync.Mutex
		evidence, reports := time.Now(), time.Time{}
		r.Follow(clusterB, map[Part]func() time.Time{
			PartEvidence: func() time.Time { mu.Lock(); defer mu.Unlock(); return evidence },
			PartReports:  func() time.Time { mu.Lock(); defer mu.Unlock(); return reports },
		})
		require.Equal(t, times(evidence, seen), r.UpToDate(), "what live says, and seen for a part it can't tell")
		time.Sleep(time.Minute)
		mu.Lock()
		reports = time.Now()
		said := times(evidence, reports)
		mu.Unlock()
		r.Stopped(clusterB)
		time.Sleep(time.Minute)
		mu.Lock()
		evidence, reports = time.Now(), time.Now()
		mu.Unlock()
		require.Equal(t, said, r.UpToDate(), "what live last said before Stopped")

		earlier := said[clusterB][PartReports].Add(-30 * time.Second)
		r.Follow(clusterB, map[Part]func() time.Time{
			PartEvidence: func() time.Time { return time.Time{} },
			PartReports:  func() time.Time { return earlier },
		})
		require.Equal(t, said, r.UpToDate(), "a new live that says zero or an earlier time")

		r.Forget(clusterB)
		require.Empty(t, r.UpToDate())
	})
}
