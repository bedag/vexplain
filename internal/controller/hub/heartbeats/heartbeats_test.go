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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub/heartbeats"
)

const (
	clusterA     = "cluster-a"
	presenceType = "ch.bedag.vexplain.presence.v1alpha1"
)

// env is a reconciler of the Collectors of a fake cluster, writing a hub API server.
type env struct {
	t          *testing.T
	collectors client.Client // the hub's own cluster
	hub        client.Client // the hub API server
	r          *heartbeats.Reconciler
}

func newEnv(t *testing.T) *env {
	t.Helper()
	cfgScheme, hubScheme := runtime.NewScheme(), runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(cfgScheme))
	require.NoError(t, fleetv1alpha1.AddToScheme(hubScheme))
	config := servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100}))
	hub, err := client.New(config, client.Options{Scheme: hubScheme})
	require.NoError(t, err)
	collectors := fake.NewClientBuilder().WithScheme(cfgScheme).Build()
	return &env{t: t, collectors: collectors, hub: hub, r: &heartbeats.Reconciler{
		Collectors: collectors, Hub: hub, HubReader: hub,
		Cluster: func(context.Context) (string, error) { return clusterA, nil },
	}}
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
	_, err := e.r.Reconcile(e.t.Context(), ctrl.Request{NamespacedName: client.ObjectKey{Name: name}})
	require.NoError(e.t, err)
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

	h, err := e.heartbeat("cluster-a.workloads")
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		fleetv1alpha1.LabelCluster: clusterA, fleetv1alpha1.LabelSource: "workloads", "app.kubernetes.io/managed-by": "vexplain",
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
	h, err = e.heartbeat("cluster-a.workloads")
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

	h, err := e.heartbeat("cluster-a.workloads")
	require.NoError(t, err)
	require.Equal(t, "0.3.1", *h.Version, "the renewal is still the old version's")
	require.Len(t, h.Declaration.Produces, 2)
	require.Equal(t, "7", h.Feeds[0].Version)
	require.Equal(t, configv1alpha1.CollectorStreamDown, h.Streams[0].State, "the streams are copied as they are")

	c.Status.Streams[0].RenewTime = metav1.NewTime(renewed.Add(time.Minute))
	require.NoError(t, e.collectors.Update(t.Context(), c))
	e.reconcile("workloads")

	h, err = e.heartbeat("cluster-a.workloads")
	require.NoError(t, err)
	require.Equal(t, "0.4.0", *h.Version)
	require.Len(t, h.Declaration.Produces, 1)
	require.Equal(t, "8", h.Feeds[0].Version)

	c.Status.Version = ptr.To("0.5.0")
	c.Status.Streams = nil
	require.NoError(t, e.collectors.Update(t.Context(), c))
	e.reconcile("workloads")

	h, err = e.heartbeat("cluster-a.workloads")
	require.NoError(t, err)
	require.Equal(t, "0.5.0", *h.Version)
	require.Empty(t, h.Streams)
}

func TestWriterWritesOnlyWhatDiffers(t *testing.T) {
	e := newEnv(t)
	e.collector("workloads", renewed)
	e.reconcile("workloads")
	before, err := e.heartbeat("cluster-a.workloads")
	require.NoError(t, err)
	e.reconcile("workloads")
	after, err := e.heartbeat("cluster-a.workloads")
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
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-a.workloads"}, Cluster: clusterA, Collector: "workloads", GraceSeconds: 1,
	}))
	e.reconcile("workloads")
	h, err := e.heartbeat("cluster-a.workloads")
	require.NoError(t, err)
	require.Equal(t, "vexplain", h.Labels["app.kubernetes.io/managed-by"])
	require.EqualValues(t, records.DefaultGraceSeconds, h.GraceSeconds)
}

func TestWriterDeletesWithTheCollector(t *testing.T) {
	e := newEnv(t)
	c := e.collector("workloads", renewed)
	e.reconcile("workloads")
	require.NoError(t, e.collectors.Delete(t.Context(), c))
	e.reconcile("workloads")
	_, err := e.heartbeat("cluster-a.workloads")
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
				fleetv1alpha1.LabelCluster: cluster, fleetv1alpha1.LabelSource: name, "app.kubernetes.io/managed-by": "vexplain"}},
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
