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

package heartbeats_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/component-base/metrics/legacyregistry"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apitest"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub/heartbeats"
)

// TestMain turns client-go's watch-list off: the fake client that the Collectors come from doesn't send its bookmark.
func TestMain(m *testing.M) {
	_ = os.Setenv("KUBE_FEATURE_WatchListClient", "false")
	os.Exit(m.Run())
}

const (
	managedBy          = "app.kubernetes.io/managed-by"
	vexplain           = "vexplain"
	workloadsHeartbeat = "cluster-a.workloads"
	goneHub            = "cluster-a.gone-hub"
	clusterA           = "cluster-a"
	presenceType       = "ch.bedag.vexplain.presence.v1alpha1"
)

// env is a reconciler of the Collectors of a fake cluster, writing a hub API server.
type env struct {
	t          *testing.T
	collectors client.Client // the hub's own cluster
	hub        client.Client // the hub API server
	r          *heartbeats.Writer
}

func newEnv(t *testing.T) *env {
	t.Helper()
	cfgScheme, hubScheme := runtime.NewScheme(), runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(cfgScheme))
	require.NoError(t, fleetv1alpha1.AddToScheme(hubScheme))
	config := servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100}))
	c, err := client.NewWithWatch(config, client.Options{Scheme: hubScheme})
	require.NoError(t, err)
	hub := apitest.Paged(c) // the writer pages every list of the hub's kinds
	collectors := fake.NewClientBuilder().WithScheme(cfgScheme).Build()
	return &env{t: t, collectors: collectors, hub: hub, r: writer(collectors, hub, clusterA,
		configv1alpha1.CollectorRoleSpoke, "heartbeats-"+clusterA)}
}

// writer returns the writer of the Collectors of role in collectors, as cluster.
func writer(collectors client.WithWatch, hub client.Client, cluster string, role configv1alpha1.CollectorRole,
	queue string) *heartbeats.Writer {
	return heartbeats.New(heartbeats.Options{Collectors: collectors, Hub: hub, HubReader: hub, Role: role, Queue: queue,
		Cluster: func(context.Context) (string, error) { return cluster, nil }})
}

var renewed = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

// collector puts the Collector name, with a declaration and a stream renewed at renew, into the cluster.
func (e *env) collector(name string, renew time.Time) *configv1alpha1.Collector {
	e.t.Helper()
	c := &configv1alpha1.Collector{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: configv1alpha1.CollectorSpec{
			Produces: []configv1alpha1.ProducedTypeOverride{{Type: presenceType, MaxAgeSeconds: 600}},
		},
	}
	require.NoError(e.t, e.collectors.Create(e.t.Context(), c))
	e.setStatus(c, renew)
	return c
}

var subjects = []configv1alpha1.GroupKind{{Kind: "Image"}}

func (e *env) setStatus(c *configv1alpha1.Collector, renew time.Time) {
	e.t.Helper()
	c.Status.Version = ptr.To("0.3.1")
	c.Status.Capabilities = &configv1alpha1.CollectorCapabilities{
		Watch: configv1alpha1.CollectorWatchSupported,
		Produces: []configv1alpha1.ProducedType{
			{Type: presenceType, Subjects: subjects, Schema: ptr.To("{}"), MaxAgeSeconds: ptr.To[int64](60)},
			{Type: "ch.bedag.vexplain.other.v1alpha1", Subjects: subjects, MaxAgeSeconds: ptr.To[int64](90)},
		},
	}
	c.Status.Feeds = []configv1alpha1.CollectorFeed{{Name: "db", Version: "7"}}
	c.Status.Streams = []configv1alpha1.CollectorStream{{
		Role: configv1alpha1.CollectorRoleSpoke, State: configv1alpha1.CollectorStreamLive,
		Since: metav1.NewTime(renewed.Add(-time.Hour)), RenewTime: metav1.NewTime(renew),
	}}
	require.NoError(e.t, e.collectors.Update(e.t.Context(), c))
}

func (e *env) reconcile(name string) {
	e.t.Helper()
	require.NoError(e.t, e.r.Reconcile(e.t.Context(), name))
}

func (e *env) heartbeat(name string) (*fleetv1alpha1.CollectorHeartbeat, error) {
	var h fleetv1alpha1.CollectorHeartbeat
	err := e.hub.Get(e.t.Context(), client.ObjectKey{Name: name}, &h)
	return &h, err
}

func TestWriterMirrorsEachCollector(t *testing.T) {
	e := newEnv(t)
	workloads := e.collector("workloads", renewed)
	e.collector("scanner", renewed)
	e.reconcile("workloads")
	e.reconcile("scanner")

	h, err := e.heartbeat(workloadsHeartbeat)
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		fleetv1alpha1.LabelCluster: clusterA, fleetv1alpha1.LabelSource: "workloads", managedBy: vexplain,
		fleetv1alpha1.LabelRole: "Spoke",
	}, h.Labels)
	require.Equal(t, clusterA, h.Cluster)
	require.Equal(t, "workloads", h.Collector)
	require.Equal(t, "0.3.1", *h.Version)
	require.EqualValues(t, records.DefaultGraceSeconds, h.GraceSeconds)
	require.True(t, equality.Semantic.DeepEqual(workloads.Status.Feeds, h.Feeds))
	require.True(t, equality.Semantic.DeepEqual(workloads.Status.Streams, h.Streams), "%v", h.Streams) // times differ in zone alone
	// The Collector's own maximum age replaces the declared one of its type, and no other.
	require.EqualValues(t, 600, *h.Declaration.Produces[0].MaxAgeSeconds)
	require.EqualValues(t, 90, *h.Declaration.Produces[1].MaxAgeSeconds)
	require.EqualValues(t, 60, *workloads.Status.Capabilities.Produces[0].MaxAgeSeconds, "the status stays as it was")
	_, err = e.heartbeat("cluster-a.scanner")
	require.NoError(t, err)

	// A renewal and a grace of the spec rewrite the heartbeat.
	workloads.Spec.GraceSeconds = ptr.To[int32](120)
	require.NoError(t, e.collectors.Update(t.Context(), workloads))
	e.setStatus(workloads, renewed.Add(time.Minute))
	e.reconcile("workloads")
	h, err = e.heartbeat(workloadsHeartbeat)
	require.NoError(t, err)
	require.EqualValues(t, 120, h.GraceSeconds)
	require.True(t, h.Streams[0].RenewTime.Equal(&metav1.Time{Time: renewed.Add(time.Minute)}))
}

// After a package change the deployer records the new version's declaration at once, while the status keeps the old
// version's last renewal until the new version's worker renews: the heartbeat keeps the version, the declaration and the
// feeds that the renewal it holds belongs to, and copies the streams as they are. A later renewal brings the new ones,
// and so does a status without streams, which has no renewal to pair them with.
func TestWriterPairsADeclarationWithItsRenewal(t *testing.T) {
	e := newEnv(t)
	c := e.collector("workloads", renewed)
	e.reconcile("workloads")
	c.Status.Version = ptr.To("0.4.0")
	c.Status.Capabilities.Produces = c.Status.Capabilities.Produces[:1]
	c.Status.Feeds = []configv1alpha1.CollectorFeed{{Name: "db", Version: "8"}}
	c.Status.Streams[0].State = configv1alpha1.CollectorStreamDown
	require.NoError(t, e.collectors.Update(t.Context(), c))

	e.reconcile("workloads")

	h, err := e.heartbeat(workloadsHeartbeat)
	require.NoError(t, err)
	require.Equal(t, "0.3.1", *h.Version, "the renewal is still the old version's")
	require.Len(t, h.Declaration.Produces, 2)
	require.Equal(t, "7", h.Feeds[0].Version)
	require.Equal(t, configv1alpha1.CollectorStreamDown, h.Streams[0].State, "the streams are copied as they are")

	c.Status.Streams[0].RenewTime = metav1.NewTime(renewed.Add(time.Minute))
	require.NoError(t, e.collectors.Update(t.Context(), c))
	e.reconcile("workloads")

	h, err = e.heartbeat(workloadsHeartbeat)
	require.NoError(t, err)
	require.Equal(t, "0.4.0", *h.Version)
	require.Len(t, h.Declaration.Produces, 1)
	require.Equal(t, "8", h.Feeds[0].Version)

	c.Status.Version = ptr.To("0.5.0")
	c.Status.Streams = nil
	require.NoError(t, e.collectors.Update(t.Context(), c))
	e.reconcile("workloads")

	h, err = e.heartbeat(workloadsHeartbeat)
	require.NoError(t, err)
	require.Equal(t, "0.5.0", *h.Version)
	require.Empty(t, h.Streams)
}

func TestWriterWritesOnlyWhatDiffers(t *testing.T) {
	e := newEnv(t)
	e.collector("workloads", renewed)
	e.reconcile("workloads")
	before, err := e.heartbeat(workloadsHeartbeat)
	require.NoError(t, err)
	e.reconcile("workloads")
	after, err := e.heartbeat(workloadsHeartbeat)
	require.NoError(t, err)
	require.Equal(t, before.ResourceVersion, after.ResourceVersion)
}

func TestWriterWritesACollectorWithoutStatus(t *testing.T) {
	e := newEnv(t)
	require.NoError(t, e.collectors.Create(t.Context(), &configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: "new"}}))
	e.reconcile("new")
	h, err := e.heartbeat("cluster-a.new")
	require.NoError(t, err)
	require.Nil(t, h.Declaration)
	require.Empty(t, h.Streams)
	require.EqualValues(t, records.DefaultGraceSeconds, h.GraceSeconds)
}

func TestWriterAdoptsAnUnlabelledHeartbeatOfItsName(t *testing.T) {
	e := newEnv(t)
	e.collector("workloads", renewed)
	require.NoError(t, e.hub.Create(t.Context(), &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: workloadsHeartbeat}, Cluster: clusterA, Collector: "workloads", GraceSeconds: 1,
	}))
	e.reconcile("workloads")
	h, err := e.heartbeat(workloadsHeartbeat)
	require.NoError(t, err)
	require.Equal(t, "vexplain", h.Labels[managedBy])
	require.EqualValues(t, records.DefaultGraceSeconds, h.GraceSeconds)
}

func TestWriterDeletesWithTheCollector(t *testing.T) {
	e := newEnv(t)
	c := e.collector("workloads", renewed)
	e.reconcile("workloads")
	require.NoError(t, e.collectors.Delete(t.Context(), c))
	e.reconcile("workloads")
	_, err := e.heartbeat(workloadsHeartbeat)
	require.True(t, apierrors.IsNotFound(err), err)
	e.reconcile("workloads") // nothing left to delete
}

func TestWriterCleansUpAtStart(t *testing.T) {
	e := newEnv(t)
	e.collector("kept", renewed)
	e.reconcile("kept")
	managed := func(name, cluster string) *fleetv1alpha1.CollectorHeartbeat {
		return &fleetv1alpha1.CollectorHeartbeat{
			ObjectMeta: metav1.ObjectMeta{Name: cluster + "." + name, Labels: map[string]string{
				fleetv1alpha1.LabelCluster: cluster, fleetv1alpha1.LabelSource: name, managedBy: vexplain,
				fleetv1alpha1.LabelRole: "Spoke"}},
			Cluster: cluster, Collector: name, GraceSeconds: 300,
		}
	}
	require.NoError(t, e.hub.Create(t.Context(), managed("gone", clusterA)))
	require.NoError(t, e.hub.Create(t.Context(), managed("remote", "cluster-b")))
	require.NoError(t, e.hub.Create(t.Context(), &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-a.stand-in"}, Cluster: clusterA, Collector: "stand-in", GraceSeconds: 300,
	}))

	require.NoError(t, e.r.Sweep(t.Context()))
	for name, deleted := range map[string]bool{
		"cluster-a.gone": true, "cluster-a.kept": false, "cluster-b.remote": false, "cluster-a.stand-in": false,
	} {
		_, err := e.heartbeat(name)
		require.Equal(t, deleted, apierrors.IsNotFound(err), name)
	}
}

// hubCollector puts the Hub-role Collector name into the cluster, renewed at renewed.
func (e *env) hubCollector(name string) {
	e.t.Helper()
	c := e.collector(name, renewed)
	c.Spec.Role = configv1alpha1.CollectorRoleHub
	require.NoError(e.t, e.collectors.Update(e.t.Context(), c))
}

func TestTheWriterWritesTheHeartbeatsOfItsRoleAlone(t *testing.T) {
	e := newEnv(t)
	e.hubCollector("scanner")
	e.collector("workloads", renewed)

	e.reconcile("scanner")
	e.reconcile("workloads")
	_, err := e.heartbeat("cluster-a.scanner")
	require.True(t, apierrors.IsNotFound(err), "a Spoke writer leaves a Hub-role Collector alone")
	h, err := e.heartbeat(workloadsHeartbeat)
	require.NoError(t, err)
	require.Equal(t, "Spoke", h.Labels[fleetv1alpha1.LabelRole])

	hubWriter := writer(e.collectors.(client.WithWatch), e.hub, clusterA, configv1alpha1.CollectorRoleHub, "hub-heartbeats")
	require.NoError(t, hubWriter.Reconcile(t.Context(), "scanner"))
	require.NoError(t, hubWriter.Reconcile(t.Context(), "workloads"))
	h, err = e.heartbeat("cluster-a.scanner")
	require.NoError(t, err)
	require.Equal(t, "Hub", h.Labels[fleetv1alpha1.LabelRole])
	h, err = e.heartbeat(workloadsHeartbeat)
	require.NoError(t, err)
	require.Equal(t, "Spoke", h.Labels[fleetv1alpha1.LabelRole], "the Hub writer doesn't touch a Spoke-role heartbeat")
}

func TestTwoWritersOfOneClusterSweepOnlyTheirOwnRole(t *testing.T) {
	e := newEnv(t)
	e.collector("workloads", renewed)
	e.reconcile("workloads")
	for _, name := range []string{goneHub, "cluster-a.gone-spoke"} {
		role := configv1alpha1.CollectorRoleSpoke
		if name == goneHub {
			role = configv1alpha1.CollectorRoleHub
		}
		require.NoError(t, e.hub.Create(t.Context(), &fleetv1alpha1.CollectorHeartbeat{
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{
				fleetv1alpha1.LabelCluster: clusterA, managedBy: vexplain,
				fleetv1alpha1.LabelRole: string(role)}},
			Cluster: clusterA, Collector: name[len("cluster-a."):], GraceSeconds: 300,
		}))
	}

	hubWriter := writer(e.collectors.(client.WithWatch), e.hub, clusterA, configv1alpha1.CollectorRoleHub, "hub-heartbeats")
	require.NoError(t, hubWriter.Sweep(t.Context()))
	for name, deleted := range map[string]bool{goneHub: true, "cluster-a.gone-spoke": false, workloadsHeartbeat: false} {
		_, err := e.heartbeat(name)
		require.Equal(t, deleted, apierrors.IsNotFound(err), name)
	}
}

// The hub is one, so the heartbeats of its own Collectors that it wrote under another cluster name are left from before
// the cluster's rename: its writer's sweep deletes them, and leaves the Spoke-role heartbeats of that name, whose Spoke's
// set or clean-up keeps them, and those that someone else wrote.
func TestTheHubWriterSweepsItsHeartbeatsOfAnotherClusterName(t *testing.T) {
	e := newEnv(t)
	e.hubCollector("scanner")
	hubWriter := writer(e.collectors.(client.WithWatch), e.hub, clusterA, configv1alpha1.CollectorRoleHub, "hub-heartbeats")
	require.NoError(t, hubWriter.Reconcile(t.Context(), "scanner"))
	labelled := func(name, cluster string, role configv1alpha1.CollectorRole) *fleetv1alpha1.CollectorHeartbeat {
		return &fleetv1alpha1.CollectorHeartbeat{
			ObjectMeta: metav1.ObjectMeta{Name: cluster + "." + name, Labels: map[string]string{
				fleetv1alpha1.LabelCluster: cluster, fleetv1alpha1.LabelSource: name, managedBy: vexplain,
				fleetv1alpha1.LabelRole: string(role)}},
			Cluster: cluster, Collector: name, GraceSeconds: 300,
		}
	}
	renamed := labelled("scanner", "cluster-old", configv1alpha1.CollectorRoleHub)
	spokeRole := labelled("workloads", "cluster-old", configv1alpha1.CollectorRoleSpoke)
	foreign := labelled("vulnerabilities", "cluster-old", configv1alpha1.CollectorRoleHub)
	delete(foreign.Labels, managedBy)
	for _, h := range []*fleetv1alpha1.CollectorHeartbeat{renamed, spokeRole, foreign} {
		require.NoError(t, e.hub.Create(t.Context(), h))
	}

	require.NoError(t, hubWriter.Sweep(t.Context()))
	for name, deleted := range map[string]bool{
		"cluster-old.scanner": true, "cluster-a.scanner": false, "cluster-old.workloads": false,
		"cluster-old.vulnerabilities": false,
	} {
		_, err := e.heartbeat(name)
		require.Equal(t, deleted, apierrors.IsNotFound(err), name)
	}

	// A Spoke's writer sweeps its own cluster alone.
	require.NoError(t, e.r.Sweep(t.Context()))
	_, err := e.heartbeat("cluster-old.workloads")
	require.NoError(t, err)
}

func TestDeleteClusterDeletesOnlyThatRolesHeartbeats(t *testing.T) {
	e := newEnv(t)
	e.hubCollector("scanner")
	e.collector("workloads", renewed)
	e.collector("other", renewed)
	hubWriter := writer(e.collectors.(client.WithWatch), e.hub, clusterA, configv1alpha1.CollectorRoleHub, "hub-heartbeats")
	require.NoError(t, hubWriter.Reconcile(t.Context(), "scanner"))
	e.reconcile("workloads")
	remote := writer(e.collectors.(client.WithWatch), e.hub, "cluster-b", configv1alpha1.CollectorRoleSpoke, "x")
	require.NoError(t, remote.Reconcile(t.Context(), "workloads"))

	require.NoError(t, heartbeats.DeleteCluster(t.Context(), e.hub, e.hub, clusterA, configv1alpha1.CollectorRoleSpoke))
	for name, deleted := range map[string]bool{
		workloadsHeartbeat: true, "cluster-a.scanner": false, "cluster-b.workloads": false,
	} {
		_, err := e.heartbeat(name)
		require.Equal(t, deleted, apierrors.IsNotFound(err), name)
	}
}

func TestTheWritersQueueCarriesItsName(t *testing.T) {
	e := newEnv(t)
	e.collector("workloads", renewed)
	w := writer(e.collectors.(client.WithWatch), e.hub, "cluster-b", configv1alpha1.CollectorRoleSpoke, "heartbeats-cluster-b")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- w.Start(ctx) }()
	defer func() { cancel(); require.NoError(t, <-done) }()

	// The informer finds the Collector, and the writer writes its heartbeat under the cluster's name.
	require.Eventually(t, func() bool { _, err := e.heartbeat("cluster-b.workloads"); return err == nil },
		10*time.Second, 50*time.Millisecond)

	// client-go takes one metrics provider for its work queues: controller-runtime's registry, or component-base's, which
	// the in-process API server links too and which can come first.
	require.Eventually(t, func() bool {
		for _, g := range []prometheus.Gatherer{metrics.Registry, legacyregistry.DefaultGatherer} {
			families, err := g.Gather()
			require.NoError(t, err)
			for _, f := range families {
				for _, m := range f.GetMetric() {
					for _, l := range m.GetLabel() {
						if f.GetName() == "workqueue_adds_total" && l.GetName() == "name" &&
							l.GetValue() == "heartbeats-cluster-b" && m.GetCounter().GetValue() > 0 {
							return true
						}
					}
				}
			}
		}
		return false
	}, 10*time.Second, 50*time.Millisecond)
}

// The hub's store can be emptied while the writer runs. A Collector whose status no longer changes, as one that isn't
// Ready, gets its heartbeat back all the same: the copier copies none of its records without it.
func TestTheHeartbeatOfAnUnchangedCollectorComesBack(t *testing.T) {
	e := newEnv(t)
	e.collector("workloads", renewed)
	w := heartbeats.New(heartbeats.Options{Collectors: e.collectors.(client.WithWatch), Hub: e.hub, HubReader: e.hub,
		Role: configv1alpha1.CollectorRoleSpoke, Queue: "heartbeats-resync", Resync: time.Second,
		Cluster: func(context.Context) (string, error) { return clusterA, nil }})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- w.Start(ctx) }()
	defer func() { cancel(); require.NoError(t, <-done) }()
	written := func() bool { _, err := e.heartbeat(workloadsHeartbeat); return err == nil }
	require.Eventually(t, written, 10*time.Second, 50*time.Millisecond)

	require.NoError(t, e.hub.Delete(t.Context(), &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: workloadsHeartbeat}}))
	require.Eventually(t, written, 10*time.Second, 50*time.Millisecond)
}

func TestTheWriterNotesWhatItReads(t *testing.T) {
	e := newEnv(t)
	type note struct {
		name string
		c    *configv1alpha1.Collector
	}
	var notes []note
	e.r = heartbeats.New(heartbeats.Options{Collectors: e.collectors.(client.WithWatch), Hub: failing{e.hub},
		HubReader: e.hub,
		Role:      configv1alpha1.CollectorRoleSpoke, Queue: "heartbeats-notes",
		Cluster: func(context.Context) (string, error) { return clusterA, nil },
		Note: func(cluster, name string, c *configv1alpha1.Collector) {
			require.Equal(t, clusterA, cluster)
			notes = append(notes, note{name, c})
		}})
	c := e.collector("workloads", renewed)
	// The hub API server refuses the write, and the Collector is noted all the same.
	require.Error(t, e.r.Reconcile(t.Context(), "workloads"))
	require.Len(t, notes, 1)
	require.Equal(t, "workloads", notes[0].name)
	require.NotNil(t, notes[0].c)

	// Another role's Collector is noted as nil, and so is a deletion.
	e.hubCollector("hub-one")
	require.NoError(t, e.r.Reconcile(t.Context(), "hub-one"))
	require.NoError(t, e.collectors.Delete(t.Context(), c))
	require.NoError(t, e.r.Reconcile(t.Context(), "workloads"))
	require.Len(t, notes, 3)
	require.Nil(t, notes[1].c)
	require.Nil(t, notes[2].c)
}

// failing is a hub client whose writes fail.
type failing struct{ client.Client }

func (failing) Create(context.Context, client.Object, ...client.CreateOption) error {
	return apierrors.NewServiceUnavailable("down")
}
