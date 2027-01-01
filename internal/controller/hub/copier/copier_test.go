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

package copier_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub/copier"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	appConfig     = "app-config"
	teamA         = "team-a"
	configMapKind = "ConfigMap"
	configSecrets = "config-secrets"
	workloads     = "workloads"
	imageKind     = "Image"
	imageA        = "sha256:aa11"
	imageB        = "sha256:bb22"
	imageAName    = "workloads-949776ef07a81b6f37e152f792c65c1d8af935f0" // the copy of the presence of image A
	cluster       = "local"
	presenceType  = "ch.bedag.vexplain.presence.v1"
	secretsType   = "ch.bedag.vexplain.config-secrets.v1"
)

var (
	made  = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	image = collector.Ref{Group: "vexplain.bedag.ch", Kind: imageKind, Name: imageA}
	shop  = collector.Ref{Group: "apps", Kind: "Deployment", Namespace: teamA, Name: "shop"}
)

// spokeSpy counts the gets of the spoke.
type spokeSpy struct {
	client.WithWatch
	gets   atomic.Int64
	getErr error // what a get answers instead of the record, when set before the copier runs
	// hangWatch has the watches tell nothing more until it closes, when set.
	hangWatch atomic.Pointer[chan struct{}]
	// hangGet has the gets of one record wait until it closes, when set.
	hangGet atomic.Pointer[hangingGet]
}

type hangingGet struct {
	of    string
	until chan struct{}
}

func (s *spokeSpy) Watch(ctx context.Context, list client.ObjectList, opts ...client.ListOption) (watch.Interface, error) {
	w, err := s.WithWatch.Watch(ctx, list, opts...)
	if err != nil {
		return w, err
	}
	return watch.Filter(w, func(e watch.Event) (watch.Event, bool) {
		if hang := s.hangWatch.Load(); hang != nil {
			select {
			case <-*hang:
			case <-ctx.Done():
			}
		}
		return e, true
	}), nil
}

func (s *spokeSpy) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	s.gets.Add(1)
	if s.getErr != nil {
		return s.getErr
	}
	if hang := s.hangGet.Load(); hang != nil && hang.of == key.Name {
		select {
		case <-hang.until:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.WithWatch.Get(ctx, key, obj, opts...)
}

// hubSpy counts the lists of the hub, and notes the names that it is asked to create.
type hubSpy struct {
	client.WithWatch
	lists   atomic.Int64
	mu      sync.Mutex
	created []string
	create  error         // what a create answers instead of the write; set under mu while the copier runs
	hang    chan struct{} // while set, a create waits until it closes
	hangOf  string        // the one record whose copy's create hangs; "": every one
	// hangList is hang for a list, which has read what it answers by then.
	hangList chan struct{}
	// hangGet is hang for a get of the copies' metadata alone, or of whole copies, as hangMetadata says. gets counts those
	// that hang.
	hangGet      chan struct{}
	hangMetadata bool
	gets         atomic.Int64
	// missesDeletes has the watches tell no delete, as one that broke before it and lists again after a new create.
	missesDeletes bool
	// loses is the digest that a copy has at the one write of it, or its delete, whose reply is lost: the write lands, and
	// answers an error once lost closes.
	loses string
	lost  chan struct{}
	late  bool // the reply isn't lost, but only comes once lost closes
}

// reply is what a write of obj that landed answers.
func (h *hubSpy) reply(ctx context.Context, obj client.Object) error {
	h.mu.Lock()
	loses := h.loses != "" && obj.GetAnnotations()[records.AnnotationDigest] == h.loses
	if loses {
		h.loses = ""
	}
	lost, late := h.lost, h.late
	h.mu.Unlock()
	if !loses {
		return nil
	}
	select {
	case <-lost:
		if late {
			return nil
		}
		return errors.New("the reply was lost")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *hubSpy) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if err := h.WithWatch.Update(ctx, obj, opts...); err != nil {
		return err
	}
	return h.reply(ctx, obj)
}

func (h *hubSpy) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if err := h.WithWatch.Delete(ctx, obj, opts...); err != nil {
		return err
	}
	return h.reply(ctx, obj)
}

func (h *hubSpy) Watch(ctx context.Context, list client.ObjectList, opts ...client.ListOption) (watch.Interface, error) {
	w, err := h.WithWatch.Watch(ctx, list, opts...)
	if err != nil || !h.missesDeletes {
		return w, err
	}
	return watch.Filter(w, func(e watch.Event) (watch.Event, bool) { return e, e.Type != watch.Deleted }), nil
}

func (h *hubSpy) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	h.mu.Lock()
	hang := h.hangList
	h.mu.Unlock()
	err := h.WithWatch.List(ctx, list, opts...)
	h.lists.Add(1)
	if hang != nil {
		select {
		case <-hang:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

func (h *hubSpy) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	err := h.WithWatch.Get(ctx, key, obj, opts...)
	h.mu.Lock()
	hang := h.hangGet
	if _, metadata := obj.(*metav1.PartialObjectMetadata); metadata != h.hangMetadata {
		hang = nil
	}
	h.mu.Unlock()
	if hang != nil {
		h.gets.Add(1)
		select {
		case <-hang:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

func (h *hubSpy) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	h.mu.Lock()
	h.created = append(h.created, obj.GetName())
	fail, hang := h.create, h.hang
	if h.hangOf != "" && obj.GetAnnotations()[copier.AnnotationCopyOf] != h.hangOf {
		hang = nil
	}
	h.mu.Unlock()
	if hang != nil {
		select {
		case <-hang:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if fail != nil {
		return fail
	}
	if err := h.WithWatch.Create(ctx, obj, opts...); err != nil {
		return err
	}
	return h.reply(ctx, obj)
}

func (h *hubSpy) wasCreated(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Contains(h.created, name)
}

// env is a copier between a spoke and a hub API server.
type env struct {
	t        *testing.T
	spoke    client.WithWatch // the API server's, for the test
	hub      client.WithWatch
	spokeSpy *spokeSpy     // what the copier reads the spoke through
	hubSpy   *hubSpy       // and writes and lists the hub through
	sweep    time.Duration // the copier's sweep; 0: its default
	refused  chan string   // the sources that the copier reports as refused
	copier   *copier.Copier
}

func newEnv(t *testing.T) *env {
	t.Helper()
	spokeScheme, hubScheme := runtime.NewScheme(), runtime.NewScheme()
	require.NoError(t, clusterv1alpha1.AddToScheme(spokeScheme))
	require.NoError(t, fleetv1alpha1.AddToScheme(hubScheme))
	open := func(mode server.Mode, scheme *runtime.Scheme) client.WithWatch {
		config := servertest.Start(t, mode, store.NewMemory(store.Options{History: 100, Buffer: 100}))
		c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
		require.NoError(t, err)
		return c
	}
	e := &env{t: t, spoke: open(server.ModeSpoke, spokeScheme), hub: open(server.ModeHub, hubScheme),
		refused: make(chan string, 10)}
	e.spokeSpy, e.hubSpy = &spokeSpy{WithWatch: e.spoke}, &hubSpy{WithWatch: e.hub}
	return e
}

// run starts a copier of the cluster, and stops it when the returned function is called, or the test ends.
func (e *env) run() (stop func()) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(e.t.Context())
	done := make(chan error, 1)
	c := copier.New(copier.Options{
		Spoke: e.spokeSpy, Hub: e.hubSpy, HubReader: e.hubSpy, APIPoll: 10 * time.Millisecond, SweepEvery: e.sweep,
		Cluster: cluster, Refused: func(source string) { e.refused <- source },
	})
	e.copier = c
	go func() { done <- c.Start(ctx) }()
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			cancel()
			require.NoError(e.t, <-done)
		}
	}
	e.t.Cleanup(stop)
	return stop
}

// put writes r from source into the spoke, as its stream writes it.
func (e *env) put(source string, r collector.Record) *clusterv1alpha1.SpokeEvidence {
	e.t.Helper()
	ev, err := records.ClusterEvidence(r, source)
	require.NoError(e.t, err)
	return e.store(ev)
}

// store writes ev into the spoke, with Create or Update.
func (e *env) store(ev *clusterv1alpha1.SpokeEvidence) *clusterv1alpha1.SpokeEvidence {
	e.t.Helper()
	var held clusterv1alpha1.SpokeEvidence
	switch err := e.spoke.Get(e.t.Context(), client.ObjectKey{Name: ev.Name}, &held); {
	case err == nil:
		require.NoError(e.t, e.spoke.Update(e.t.Context(), ev))
	case apierrors.IsNotFound(err):
		require.NoError(e.t, e.spoke.Create(e.t.Context(), ev))
	default:
		require.NoError(e.t, err)
	}
	return ev
}

// heartbeat writes the heartbeat of the Collector source of the copier's cluster into the hub, introducing kinds.
func (e *env) heartbeat(source string, kinds ...configv1alpha1.IntroducedKind) {
	e.t.Helper()
	e.heartbeatOf(cluster, source, kinds...)
}

// heartbeatOf writes the heartbeat of the Collector source of the cluster named into the hub, introducing kinds, with
// Create or Update. It carries the cluster's label, by which the copier selects the heartbeats of its cluster.
func (e *env) heartbeatOf(named, source string, kinds ...configv1alpha1.IntroducedKind) {
	e.t.Helper()
	e.beat(named, source, &configv1alpha1.CollectorCapabilities{Kinds: kinds, Watch: configv1alpha1.CollectorWatchSupported})
}

// beat writes the heartbeat of the Collector source of the cluster named into the hub, with what it declares; nil: it
// declares nothing yet.
func (e *env) beat(named, source string, declaration *configv1alpha1.CollectorCapabilities) {
	e.t.Helper()
	h := &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: fleetv1alpha1.HeartbeatName(named, source),
			Labels: map[string]string{fleetv1alpha1.LabelCluster: named}},
		Cluster: named, Collector: source, GraceSeconds: 300, Declaration: declaration,
	}
	var held fleetv1alpha1.CollectorHeartbeat
	switch err := e.hub.Get(e.t.Context(), client.ObjectKeyFromObject(h), &held); {
	case err == nil:
		h.ResourceVersion = held.ResourceVersion
		require.NoError(e.t, e.hub.Update(e.t.Context(), h))
	case apierrors.IsNotFound(err):
		require.NoError(e.t, e.hub.Create(e.t.Context(), h))
	default:
		require.NoError(e.t, err)
	}
}

// silence deletes the heartbeat of the Collector source of the copier's cluster in the hub, and waits until the copier
// has looked at the cluster's records again since.
func (e *env) silence(source string) {
	e.t.Helper()
	gets := e.spokeSpy.gets.Load()
	require.NoError(e.t, e.hub.Delete(e.t.Context(), &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: fleetv1alpha1.HeartbeatName(cluster, source)}}))
	e.looked(gets)
}

// looked waits until the copier has read a record of the spoke since it had read gets.
func (e *env) looked(gets int64) {
	e.t.Helper()
	require.Eventually(e.t, func() bool { return e.spokeSpy.gets.Load() > gets }, 30*time.Second, 10*time.Millisecond,
		"the copier looked at no record")
}

// keepsTo requires that the copier has created want copies in the hub so far, and creates no other for a while.
func (e *env) keepsTo(want int, why string) {
	e.t.Helper()
	require.Never(e.t, func() bool {
		e.hubSpy.mu.Lock()
		defer e.hubSpy.mu.Unlock()
		return len(e.hubSpy.created) != want
	}, 300*time.Millisecond, 10*time.Millisecond, why)
}

// copyOf waits for the hub's copy of the record named name.
func (e *env) copyOf(name string) *fleetv1alpha1.HubEvidence {
	e.t.Helper()
	var got fleetv1alpha1.HubEvidence
	require.Eventually(e.t, func() bool {
		return e.hub.Get(e.t.Context(), client.ObjectKey{Name: name}, &got) == nil
	}, 30*time.Second, 20*time.Millisecond, "the hub holds no %s", name)
	return &got
}

// gone waits until the hub holds no record named name.
func (e *env) gone(name string) {
	e.t.Helper()
	require.Eventually(e.t, func() bool {
		return apierrors.IsNotFound(e.hub.Get(e.t.Context(), client.ObjectKey{Name: name}, &fleetv1alpha1.HubEvidence{}))
	}, 30*time.Second, 20*time.Millisecond, "the hub still holds %s", name)
}

func presence(data string) collector.Record {
	return collector.Record{Type: presenceType, Subject: image, Resources: []collector.Ref{shop}, Time: made,
		Data: json.RawMessage(data)}
}

var fleetImage = configv1alpha1.IntroducedKind{Group: "vexplain.bedag.ch", Kind: imageKind, Key: "digest",
	Scope: configv1alpha1.KindScopeFleet}

// credentials is a record about a ConfigMap, a Kubernetes kind, which names its cluster on the hub.
var credentials = collector.Record{Type: secretsType, Time: made, Data: json.RawMessage(`{}`),
	Subject: collector.Ref{Kind: configMapKind, Namespace: teamA, Name: appConfig}}

const credentialsName = "config-secrets-f876abb2a32dc1134ca230813d2ca058aa48771f" // the copy of credentials

// asCluster is the name of the copy of image A's presence about the image of the copier's cluster, which it has when
// the heartbeats of the cluster don't introduce the images as fleet-wide.
var asCluster = fleetv1alpha1.EvidenceName(presenceType, fleetv1alpha1.ObjectRef{Cluster: ptr.To(cluster),
	Group: ptr.To("vexplain.bedag.ch"), Kind: imageKind, Name: imageA}, workloads, ptr.To(cluster))

func TestTheHubCopiesItsOwnClustersRecords(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	spoke := e.put(workloads, presence(`{"workloads":["shop"]}`))
	e.run()

	got := e.copyOf(imageAName)
	require.Equal(t, ptr.To(cluster), got.Cluster)
	require.Nil(t, got.Subject.Cluster, "an image belongs to no cluster")
	require.Equal(t, "Image", got.Subject.Kind)
	require.Equal(t, []fleetv1alpha1.ObjectRef{{Cluster: ptr.To(cluster), Group: ptr.To("apps"), Kind: "Deployment",
		Namespace: ptr.To(teamA), Name: "shop"}}, got.Resources)
	require.Equal(t, workloads, got.Labels[fleetv1alpha1.LabelSource])
	require.Equal(t, cluster, got.Labels[fleetv1alpha1.LabelCluster])
	require.Equal(t, spoke.Annotations[records.AnnotationDigest], got.Annotations[records.AnnotationDigest])
	require.Equal(t, spoke.Name, got.Annotations[copier.AnnotationCopyOf])
	require.JSONEq(t, `{"workloads":["shop"]}`, string(got.Data.Raw))
	require.Equal(t, presenceType, got.Type)
}

// The kinds that the heartbeats of the copier's own cluster in the hub introduce with scope Fleet are fleet-wide, and
// read before any record is copied: a record about one is copied without its cluster from the first. Another cluster's
// heartbeat says nothing of this one's kinds.
func TestCopierTakesFleetKindsFromHeartbeats(t *testing.T) {
	e := newEnv(t)
	e.heartbeatOf("cluster-b", workloads, fleetImage)
	e.heartbeat(workloads)
	e.put(workloads, presence(`{}`))
	e.run()
	require.Equal(t, ptr.To(cluster), e.copyOf(asCluster).Subject.Cluster)
}

// While the hub holds no heartbeat of a record's collector that says what it declares, the copier can't tell whether the
// record's subject belongs to the cluster: a copy under the wrong subject has the hub's operations asked about it.
func TestARecordWaitsForItsCollectorsHeartbeat(t *testing.T) {
	t.Run("as the copier starts", func(t *testing.T) {
		e := newEnv(t)
		e.put(workloads, presence(`{}`))
		e.run()
		e.looked(0)
		e.keepsTo(0, "no heartbeat")

		gets := e.spokeSpy.gets.Load()
		e.beat("cluster-b", workloads, &configv1alpha1.CollectorCapabilities{
			Watch: configv1alpha1.CollectorWatchSupported, Kinds: []configv1alpha1.IntroducedKind{fleetImage}})
		e.beat(cluster, workloads, nil)
		e.heartbeat(configSecrets) // a change that has every record looked at again
		e.looked(gets)
		e.keepsTo(0, "another cluster's heartbeat, another collector's, and its own without a declaration")

		e.heartbeat(workloads, fleetImage)
		require.Nil(t, e.copyOf(imageAName).Subject.Cluster)
		require.False(t, e.hubSpy.wasCreated(asCluster), "a copy under a name with the cluster")
	})
	t.Run("and is copied when it comes, though no fleet-wide kind comes with it", func(t *testing.T) {
		e := newEnv(t)
		e.heartbeat(workloads, fleetImage)
		e.put(configSecrets, credentials)
		e.run()
		e.looked(0)
		e.keepsTo(0, "no heartbeat")
		e.heartbeat(configSecrets)
		e.copyOf(credentialsName)
	})
}

// The hub's store can be emptied while the copier runs: the heartbeats go with the copies, and come back one by one. The
// copies are written again when the heartbeats are back, not at the next sweep.
func TestAnEmptiedHubGetsItsCopiesBackWithTheHeartbeats(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	e.put(workloads, presence(`{}`))
	e.run()
	e.copyOf(imageAName)

	e.silence(workloads)
	require.NoError(t, e.hub.DeleteAllOf(t.Context(), &fleetv1alpha1.HubEvidence{},
		client.MatchingLabels{fleetv1alpha1.LabelCluster: cluster}))
	e.keepsTo(1, "no heartbeat")

	e.heartbeat(workloads, fleetImage)
	require.Nil(t, e.copyOf(imageAName).Subject.Cluster)
	require.False(t, e.hubSpy.wasCreated(asCluster), "a copy under a name with the cluster")
}

// The copier's watch can miss that the heartbeats were gone, as when they are written again before it is back.
func TestAnEmptiedHubGetsItsCopiesBackThoughTheCopierMissedIt(t *testing.T) {
	e := newEnv(t)
	e.hubSpy.missesDeletes = true
	e.heartbeat(workloads, fleetImage)
	e.put(workloads, presence(`{}`))
	e.run()
	e.copyOf(imageAName)

	require.NoError(t, e.hub.DeleteAllOf(t.Context(), &fleetv1alpha1.HubEvidence{},
		client.MatchingLabels{fleetv1alpha1.LabelCluster: cluster}))
	require.NoError(t, e.hub.DeleteAllOf(t.Context(), &fleetv1alpha1.CollectorHeartbeat{},
		client.MatchingLabels{fleetv1alpha1.LabelCluster: cluster}))
	e.heartbeat(workloads, fleetImage)
	e.copyOf(imageAName)
}

// Without its collector's heartbeat, a record's copy stays as it is, and still goes with its record.
func TestCopiesWithoutAHeartbeatStayUntilTheirRecordGoes(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	spoke := e.put(workloads, presence(`{}`))
	stop := e.run()
	version := e.copyOf(imageAName).ResourceVersion

	e.silence(workloads)
	e.keepsTo(1, "the heartbeat went")
	stop()
	gets := e.spokeSpy.gets.Load()
	e.run()
	e.looked(gets)
	e.keepsTo(1, "a start without the heartbeat")
	require.Equal(t, version, e.copyOf(imageAName).ResourceVersion)

	require.NoError(t, e.spoke.Delete(t.Context(), spoke))
	e.gone(imageAName)
}

// Heartbeats that come while the copier lists its copies give one more listing together.
func TestHeartbeatsThatComeTogetherGiveOneListing(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	e.put(workloads, presence(`{}`))
	e.run()
	e.copyOf(imageAName)

	hang := make(chan struct{})
	e.hubSpy.mu.Lock()
	e.hubSpy.hangList = hang
	e.hubSpy.mu.Unlock()
	before := e.hubSpy.lists.Load()
	e.heartbeat("first")
	require.Eventually(t, func() bool { return e.hubSpy.lists.Load() == before+1 }, 10*time.Second, 10*time.Millisecond)
	for _, source := range []string{"second", "third", "fourth", "fifth"} {
		e.heartbeat(source)
	}
	require.Never(t, func() bool { return e.hubSpy.lists.Load() != before+1 }, 300*time.Millisecond, 10*time.Millisecond,
		"two listings at once")
	close(hang)
	require.Eventually(t, func() bool { return e.hubSpy.lists.Load() >= before+2 }, 10*time.Second, 10*time.Millisecond)
	// On a slow machine a heartbeat can still come after the first listing, and give a third.
	require.Never(t, func() bool { return e.hubSpy.lists.Load() > before+3 }, 300*time.Millisecond, 10*time.Millisecond)
}

// A copy that is written while the copier lists its copies is missing from the list. When the kinds change with it, the
// copy has the wrong subject, and goes at the next sweep, though the right one is there too.
func TestACopyWrittenDuringAListingGoesWhenItsSubjectIsWrong(t *testing.T) {
	e := newEnv(t)
	e.sweep = time.Second
	hangCreate, hangList := make(chan struct{}), make(chan struct{})
	e.hubSpy.hang = hangCreate
	e.heartbeat(workloads)
	e.put(workloads, presence(`{}`))
	e.run()
	require.Eventually(t, func() bool { return e.hubSpy.wasCreated(asCluster) }, 10*time.Second, 10*time.Millisecond)

	lists := e.hubSpy.lists.Load()
	e.hubSpy.mu.Lock()
	e.hubSpy.hangList = hangList
	e.hubSpy.mu.Unlock()
	e.heartbeat(workloads, fleetImage)
	require.Eventually(t, func() bool { return e.hubSpy.lists.Load() > lists }, 10*time.Second, 10*time.Millisecond)
	close(hangCreate)
	e.copyOf(asCluster)
	e.keepsTo(1, "the listing hangs")
	close(hangList)

	e.copyOf(imageAName)
	e.gone(asCluster)
}

func TestAnUnchangedRecordIsNotCopiedAgain(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	e.put(workloads, presence(`{"v":1}`))
	e.run()
	name := imageAName
	before := e.copyOf(name).ResourceVersion

	later := presence(`{"v":1}`)
	later.Time = made.Add(time.Hour)
	e.put(workloads, later)
	// A record that is copied after the update has been looked at, as the queue hands the names out in order.
	other := presence(`{"v":1}`)
	other.Subject.Name = imageB
	e.put(workloads, other)
	e.copyOf(fleetv1alpha1.EvidenceName(presenceType, fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"),
		Kind: imageKind, Name: imageB}, workloads, ptr.To(cluster)))
	require.Equal(t, before, e.copyOf(name).ResourceVersion, "a new time alone writes nothing")
}

func TestCopiesOfRecordsThatWentWhileTheCopierWasDownGo(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	kept := presence(`{"v":1}`)
	kept.Subject.Name = imageB
	e.put(workloads, presence(`{"v":1}`))
	e.put(workloads, kept)
	stop := e.run()
	name := imageAName
	e.copyOf(name)
	keptName := e.copyOf(fleetv1alpha1.EvidenceName(presenceType, fleetv1alpha1.ObjectRef{
		Group: ptr.To("vexplain.bedag.ch"), Kind: imageKind, Name: imageB}, workloads, ptr.To(cluster))).Name
	stop()

	spokeName := clusterv1alpha1.EvidenceName(presenceType, clusterv1alpha1.ObjectRef{
		Group: ptr.To("vexplain.bedag.ch"), Kind: imageKind, Name: imageA}, workloads)
	require.NoError(t, e.spoke.Delete(t.Context(), &clusterv1alpha1.SpokeEvidence{ObjectMeta: metav1.ObjectMeta{Name: spokeName}}))
	// A copy that names no record at all is a stray of the cluster as well.
	stray := &fleetv1alpha1.HubEvidence{Cluster: ptr.To(cluster), Type: presenceType, Source: workloads, Time: metav1.Now(),
		Subject: fleetv1alpha1.ObjectRef{Cluster: ptr.To(cluster), Kind: "Pod", Name: "stray"},
		Data:    runtime.RawExtension{Raw: []byte(`{}`)}}
	stray.Identify()
	require.NoError(t, e.hub.Create(t.Context(), stray))

	e.run()
	e.gone(name)
	e.gone(stray.Name)
	e.copyOf(keptName)
}

func TestAGzippedRecordIsCopiedAsItIs(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	big, err := json.Marshal(map[string]string{"padding": strings.Repeat("abcdefgh", collector.CompressAbove/4)})
	require.NoError(t, err)
	spoke := e.put(workloads, presence(string(big)))
	require.NotEmpty(t, spoke.BinaryData)
	e.run()

	got := e.copyOf(imageAName)
	require.Equal(t, spoke.BinaryData, got.BinaryData)
	require.Equal(t, ptr.To(fleetv1alpha1.DataContentEncodingGzip), got.DataContentEncoding)
	require.Empty(t, got.Data.Raw)
}

func TestOtherClustersAndTheHubsOwnRecordsAreLeftAlone(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	other, err := records.FleetEvidence(presence(`{}`), workloads, "cluster-b")
	require.NoError(t, err)
	own, err := records.FleetEvidence(presence(`{}`), workloads, "")
	require.NoError(t, err)
	require.NoError(t, e.hub.Create(t.Context(), other))
	require.NoError(t, e.hub.Create(t.Context(), own))
	e.put(workloads, presence(`{}`))
	e.run()
	// The first sweep has run once the record's copy is there.
	e.copyOf(imageAName)

	for _, want := range []*fleetv1alpha1.HubEvidence{other, own} {
		got := e.copyOf(want.Name)
		require.NotEmpty(t, got.ResourceVersion)
	}
	var list fleetv1alpha1.HubEvidenceList
	require.NoError(t, e.hub.List(t.Context(), &list))
	require.Len(t, list.Items, 3, "the copier adds the record's copy alone")
}

func TestAKindThatBecomesFleetWideIsCopiedAgain(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads)
	e.put(workloads, presence(`{}`))
	e.run()
	require.Equal(t, ptr.To(cluster), e.copyOf(asCluster).Subject.Cluster)

	e.heartbeat(workloads, fleetImage)
	got := e.copyOf(imageAName)
	require.Nil(t, got.Subject.Cluster)
	e.gone(asCluster)
}

// A record that the hub refuses, or that doesn't decode, is no longer what the copy says: the copy of its earlier
// version goes, as the stream runtime deletes the record that it can't store.
func TestACopyOfAnEarlierVersionGoesWithARecordThatDoesNotDecode(t *testing.T) {
	e := newEnv(t)
	e.heartbeat("workloads", fleetImage)
	spoke := e.put("workloads", presence(`{"v":1}`))
	e.run()
	e.copyOf(imageAName)

	var held clusterv1alpha1.SpokeEvidence
	require.NoError(t, e.spoke.Get(t.Context(), client.ObjectKey{Name: spoke.Name}, &held))
	held.Annotations, held.Data = nil, runtime.RawExtension{}
	held.BinaryData, held.DataContentEncoding = []byte("not gzip"), ptr.To(clusterv1alpha1.DataContentEncodingGzip)
	require.NoError(t, e.spoke.Update(t.Context(), &held))
	e.gone(imageAName)
}

// A periodic sweep over unchanged records reads no record's body, and still repairs a copy that went.
func TestASweepOverUnchangedRecordsReadsNoBodyAndRepairsAMissingCopy(t *testing.T) {
	e := newEnv(t)
	e.sweep = 50 * time.Millisecond
	e.heartbeat(workloads, fleetImage)
	e.put(workloads, presence(`{}`))
	e.run()
	e.copyOf(imageAName)

	// The start's pass has run once the copy is held, and the periodic ones list the copies.
	sweeps := func(n int64) {
		want := e.hubSpy.lists.Load() + n
		require.Eventually(t, func() bool { return e.hubSpy.lists.Load() >= want }, 30*time.Second, 10*time.Millisecond)
	}
	sweeps(3) // whatever the start queued has been read by now
	gets := e.spokeSpy.gets.Load()
	sweeps(3)
	require.Equal(t, gets, e.spokeSpy.gets.Load(), "a sweep read a record")

	require.NoError(t, e.hub.Delete(t.Context(), &fleetv1alpha1.HubEvidence{ObjectMeta: metav1.ObjectMeta{Name: imageAName}}))
	e.copyOf(imageAName)
}

func TestARefusedRecordIsCountedOfItsSource(t *testing.T) {
	// A record that the hub finds too large.
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	e.hubSpy.create = apierrors.NewRequestEntityTooLargeError("too large")
	e.put(workloads, presence(`{"v":1}`))
	e.run()
	require.Equal(t, workloads, recv(t, e.refused))

	// A record that doesn't decode.
	e = newEnv(t)
	e.heartbeat(workloads, fleetImage)
	spoke := e.put(workloads, presence(`{"v":1}`))
	spoke.Annotations, spoke.Data = nil, runtime.RawExtension{}
	spoke.BinaryData, spoke.DataContentEncoding = []byte("not gzip"), ptr.To(clusterv1alpha1.DataContentEncodingGzip)
	require.NoError(t, e.spoke.Update(t.Context(), spoke))
	e.run()
	require.Equal(t, workloads, recv(t, e.refused))
}

func TestASpokeThatDoesNotAnswerRefusesNothing(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	e.put(workloads, presence(`{"v":1}`))
	e.spokeSpy.getErr = apierrors.NewServiceUnavailable("down")
	e.run()
	require.Eventually(t, func() bool { return e.spokeSpy.gets.Load() > 0 }, 10*time.Second, 10*time.Millisecond)
	require.Empty(t, e.refused)
}

func recv(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		require.FailNow(t, "nothing came")
		return ""
	}
}

// The copier is up to date once it has heard of the cluster's records and nothing of them is left to copy. A write
// that hangs, or that the hub fails again and again, and a record that waits for its collector's heartbeat hold the
// time, though other records go through; a record that the hub refuses for good doesn't.
func TestTheCopierIsUpToDateOnceNothingIsLeftToCopy(t *testing.T) {
	imageBName := fleetv1alpha1.EvidenceName(presenceType, fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"),
		Kind: imageKind, Name: imageB}, workloads, ptr.To(cluster))
	// through starts a copier that has copied a record, and returns its env.
	through := func(t *testing.T) *env {
		e := newEnv(t)
		e.heartbeat(workloads, fleetImage)
		require.Zero(t, copier.New(copier.Options{Cluster: cluster}).UpToDate(), "before the first sweep")
		e.put(workloads, presence(`{"v":0}`))
		e.run()
		e.copyOf(imageAName)
		require.Eventually(t, func() bool { return !e.copier.UpToDate().IsZero() }, 10*time.Second, 10*time.Millisecond)
		return e
	}
	// changeA changes the record about image A, which the copier hears of, and waits for its copy, and returns the time
	// before the change.
	changeA := func(t *testing.T, e *env, v string) time.Time {
		before := time.Now()
		e.put(workloads, presence(`{"v":`+v+`}`))
		require.Eventually(t, func() bool {
			var got fleetv1alpha1.HubEvidence
			return e.hub.Get(t.Context(), client.ObjectKey{Name: imageAName}, &got) == nil &&
				strings.Contains(string(got.Data.Raw), v)
		}, 10*time.Second, 10*time.Millisecond)
		return before
	}
	putB := func(t *testing.T, e *env) {
		other := presence(`{}`)
		other.Subject.Name = imageB
		e.put(workloads, other)
		require.Eventually(t, func() bool { return e.hubSpy.wasCreated(imageBName) }, 10*time.Second, 10*time.Millisecond)
	}
	// stands puts a record into the spoke with put, which waits until the copier has looked at it, and has another
	// record go through; the time stays from before.
	stands := func(t *testing.T, e *env, put func(*testing.T, *env)) time.Time {
		put(t, e)
		before := changeA(t, e, "1")
		stood := e.copier.UpToDate()
		require.True(t, stood.Before(before), "%v isn't before %v", stood, before)
		require.Never(t, func() bool { return !e.copier.UpToDate().Equal(stood) }, 500*time.Millisecond,
			10*time.Millisecond, "the time moved")
		return stood
	}
	// moves has the copier hear of a change, and waits until its time is after the change.
	moves := func(t *testing.T, e *env) {
		before := changeA(t, e, "2")
		require.Eventually(t, func() bool { return e.copier.UpToDate().After(before) }, 10*time.Second,
			10*time.Millisecond)
	}
	set := func(e *env, create error, hang chan struct{}) {
		e.hubSpy.mu.Lock()
		defer e.hubSpy.mu.Unlock()
		e.hubSpy.create, e.hubSpy.hang = create, hang
	}

	t.Run("a write that hangs", func(t *testing.T) {
		e := through(t)
		hang := make(chan struct{})
		set(e, nil, hang)
		stands(t, e, putB)
		close(hang)
		e.copyOf(imageBName)
		moves(t, e)
	})
	t.Run("a write that fails", func(t *testing.T) {
		e := through(t)
		set(e, apierrors.NewInternalError(errors.New("the hub broke")), nil)
		stands(t, e, putB)
		set(e, nil, nil)
		e.copyOf(imageBName)
		moves(t, e)
	})
	t.Run("a record without its collector's heartbeat", func(t *testing.T) {
		e := through(t)
		stands(t, e, func(_ *testing.T, e *env) {
			gets := e.spokeSpy.gets.Load()
			e.put(configSecrets, credentials)
			e.looked(gets)
		})
		e.heartbeat(configSecrets)
		e.copyOf(credentialsName)
		moves(t, e)
	})
	t.Run("a record that the hub refuses for good", func(t *testing.T) {
		e := through(t)
		set(e, apierrors.NewRequestEntityTooLargeError("too large"), nil)
		putB(t, e)
		require.Equal(t, workloads, recv(t, e.refused))
		moves(t, e)
	})
}
