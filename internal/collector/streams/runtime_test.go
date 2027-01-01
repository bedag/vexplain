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

package streams_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/klog/v2"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/collector/certs"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/collector/streams"
	"github.com/bedag/vexplain/internal/collectorclient"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
)

// These tests run the runtime against a spoke API server in the test's process, over a memory store, on a fake clock.
// A fake Watcher hands the runtime streams that each test scripts, as a collector without the SDK could send them; one
// test streams from a collector that the SDK serves, through the deployer's pool.

const (
	// scan is the collector of the tests, which streams the number of keys of ConfigMaps as keysType.
	scan     = "config-scan"
	keysType = "com.example.keys.v1alpha1"
	// keysSchema is the schema of keysType.
	keysSchema = `{"type": "object", "properties": {"keys": {"type": "integer"}}}`
	// wait bounds how long a test waits for what must happen, and poll is how often it looks: a record of 40 MiB takes
	// a while under the race detector.
	wait = 2 * time.Minute
	poll = 10 * time.Millisecond
	// namespace is the operator's, and teamA the namespace of the ConfigMaps whose keys the collector counts.
	namespace = "vexplain-system"
	teamA     = "team-a"
	configMap = "ConfigMap"
)

// t0 is when the clock of the tests starts, in whole seconds, which a stored time keeps.
var t0 = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

// TestMain discards the logs of the runtime, of the API servers in the process and of the SDK's server, so that the
// tests' output is theirs alone.
func TestMain(m *testing.M) {
	logf.SetLogger(logr.Discard())
	klog.SetLogger(logr.Discard())
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

// spokeAPI starts a spoke API server over a memory store, which runs until the test ends, and returns a client of it.
func spokeAPI(t *testing.T) client.WithWatch {
	t.Helper()
	config := servertest.Start(t, server.ModeSpoke, store.NewMemory(store.Options{History: 100, Buffer: 100}))
	scheme := runtime.NewScheme()
	require.NoError(t, clusterv1alpha1.AddToScheme(scheme))
	c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	require.NoError(t, err)
	return c
}

// env is a runtime that writes into a spoke API server, on a fake clock, which runs until the test ends.
type env struct {
	t       *testing.T
	api     client.WithWatch
	store   *failingStore
	watcher *fakeWatcher
	clock   *clocktesting.FakeClock
	runtime *streams.Runtime
	// cluster is what the runtime's Context answers, and contexts counts its calls.
	cluster  atomic.Pointer[collectorv1beta1.Context]
	contexts atomic.Int64

	mu  sync.Mutex
	fed []feedCall // what Feeds was told, in order
}

// feedCall is a call of Feeds.
type feedCall struct {
	source   string
	feed     collector.Feed
	subjects []collector.Ref
}

// newEnv returns an env whose runtime streams through the fake Watcher.
func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, nil)
}

// newEnvWith returns an env whose runtime streams through pool, or through the fake Watcher when pool is nil.
func newEnvWith(t *testing.T, pool streams.Watcher) *env {
	t.Helper()
	api := spokeAPI(t)
	e := &env{t: t, api: api, store: &failingStore{Store: streams.SpokeStore(api, api)}, watcher: &fakeWatcher{},
		clock: clocktesting.NewFakeClock(t0)}
	if pool == nil {
		pool = e.watcher
	}
	e.cluster.Store(&collectorv1beta1.Context{Cluster: "cluster-a", OperatorNamespace: namespace})
	e.runtime = streams.New(streams.Options{
		Pool: pool,
		// The hub's role has a store as well, to show that a Collector of the spoke role doesn't run a stream of it.
		Stores: map[configv1alpha1.CollectorRole]streams.Store{
			configv1alpha1.CollectorRoleSpoke: e.store, configv1alpha1.CollectorRoleHub: e.store},
		Context: func(context.Context) (*collectorv1beta1.Context, error) {
			e.contexts.Add(1)
			return e.cluster.Load(), nil
		},
		Feeds: func(source string, feed collector.Feed, subjects []collector.Ref) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.fed = append(e.fed, feedCall{source: source, feed: feed, subjects: subjects})
		},
		Clock: e.clock,
	})
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- e.runtime.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-stopped)
	})
	return e
}

// failingStore is a store that fails each delete while failDeletes holds, as an API server that doesn't answer, and
// counts the deletes that failed.
type failingStore struct {
	streams.Store
	failDeletes atomic.Bool
	failed      atomic.Int64
}

func (s *failingStore) Delete(ctx context.Context, name string) error {
	if s.failDeletes.Load() {
		s.failed.Add(1)
		return status.Error(codes.Unavailable, "the API server doesn't answer")
	}
	return s.Store.Delete(ctx, name)
}

// waitFailedDeletes waits until n deletes have failed.
func (e *env) waitFailedDeletes(n int64) {
	e.t.Helper()
	require.Eventually(e.t, func() bool { return e.store.failed.Load() >= n }, wait, poll, "no delete failed")
}

// fakeWatcher opens a fakeStream for each Watch, and keeps them in order.
type fakeWatcher struct {
	mu      sync.Mutex
	streams []*fakeStream
}

func (w *fakeWatcher) Watch(ctx context.Context, name string, req *collectorv1beta1.WatchRequest) (
	grpc.ServerStreamingClient[collectorv1beta1.WatchResponse], error) {
	s := &fakeStream{ctx: ctx, collector: name, req: req, events: make(chan *collectorv1beta1.WatchResponse),
		ended: make(chan error, 1)}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.streams = append(w.streams, s)
	return s, nil
}

// opened returns how many streams the runtime opened.
func (w *fakeWatcher) opened() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.streams)
}

// stream waits until the runtime has opened the stream i, counted from 0, and returns it.
func (w *fakeWatcher) stream(t *testing.T, i int) *fakeStream {
	t.Helper()
	require.Eventually(t, func() bool { return w.opened() > i }, wait, poll, "the runtime opens no stream %d", i)
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.streams[i]
}

// fakeStream is a stream whose events the test sends, one at a time, until it ends the stream or the runtime closes it.
type fakeStream struct {
	grpc.ClientStream // the runtime calls Recv alone
	ctx               context.Context
	collector         string
	req               *collectorv1beta1.WatchRequest
	events            chan *collectorv1beta1.WatchResponse
	ended             chan error
	// receives counts the calls of Recv, and sent the events that the test sent.
	receives atomic.Int64
	sent     int64
}

func (s *fakeStream) Recv() (*collectorv1beta1.WatchResponse, error) {
	s.receives.Add(1)
	select {
	case resp := <-s.events:
		return resp, nil
	case err := <-s.ended:
		return nil, err
	case <-s.ctx.Done():
		return nil, status.FromContextError(s.ctx.Err()).Err()
	}
}

// send hands the runtime each event in turn, and returns once it has handled the last: when it asks for the next.
func (s *fakeStream) send(t *testing.T, events ...*collectorv1beta1.WatchResponse) {
	t.Helper()
	for _, event := range events {
		select {
		case s.events <- event:
			s.sent++
		case <-time.After(wait):
			t.Fatal("the runtime reads no more of the stream")
		}
	}
	sent := s.sent
	require.Eventually(t, func() bool { return s.receives.Load() > sent }, wait, poll,
		"the runtime doesn't handle what the stream sent")
}

// sendLast hands the runtime an item, and waits until the runtime closes the stream over it.
func (s *fakeStream) sendLast(t *testing.T, item *collectorv1beta1.WatchResponse) {
	t.Helper()
	select {
	case s.events <- item:
	case <-time.After(wait):
		t.Fatal("the runtime reads no more of the stream")
	}
	waitDone(t, s.ctx)
}

// end ends the stream with err, as a collector that goes away does.
func (s *fakeStream) end(err error) { s.ended <- err }

// waitDone waits until ctx ends.
func waitDone(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-ctx.Done():
	case <-time.After(wait):
		t.Fatal("the runtime doesn't close the stream")
	}
}

// collectorNamed returns the Collector of the name, without settings.
func collectorNamed(name string) *configv1alpha1.Collector {
	return &configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: configv1alpha1.CollectorSpec{Package: "artifacts.example/collectors/" + name + ":1.0.0"}}
}

// declared returns what a collector of the spoke role declares: keysType about ConfigMaps, and whether it watches.
func declared(watches bool) *records.Declared {
	return &records.Declared{Version: "1.0.0", Capabilities: collector.Capabilities{
		Roles: []collector.Role{collector.RoleSpoke},
		Produces: []collector.EvidenceType{
			{Type: keysType, Subjects: []schema.GroupKind{{Kind: configMap}}, Schema: []byte(keysSchema)},
		},
		Watches: watches,
	}}
}

// keys returns the record of keysType about the ConfigMap team-a/name, which has n keys. Its data is compact JSON, as
// the API server keeps it.
func keys(name string, n int) collector.Record {
	return collector.Record{
		Type: keysType, Subject: collector.Ref{Kind: configMap, Namespace: teamA, Name: name}, Time: t0,
		Data: json.RawMessage(fmt.Sprintf(`{"keys":%d}`, n)),
	}
}

// event returns the event of the type about r, as the SDK sends it: its data gzipped above the threshold.
func event(t *testing.T, kind collectorv1beta1.EventType, r collector.Record) *collectorv1beta1.WatchResponse {
	t.Helper()
	p, err := r.Proto()
	require.NoError(t, err)
	return eventOf(kind, p, false)
}

func eventOf(kind collectorv1beta1.EventType, p *collectorv1beta1.Record,
	initialEnd bool) *collectorv1beta1.WatchResponse {
	return &collectorv1beta1.WatchResponse{Item: &collectorv1beta1.WatchResponse_Event{
		Event: &collectorv1beta1.WatchEvent{Type: kind, Record: p, InitialEventsEnd: initialEnd},
	}}
}

func added(t *testing.T, r collector.Record) *collectorv1beta1.WatchResponse {
	t.Helper()
	return event(t, collectorv1beta1.EventType_EVENT_TYPE_ADDED, r)
}

func modified(t *testing.T, r collector.Record) *collectorv1beta1.WatchResponse {
	t.Helper()
	return event(t, collectorv1beta1.EventType_EVENT_TYPE_MODIFIED, r)
}

// deleted is the DELETED event of r's type and subject.
func deleted(t *testing.T, r collector.Record) *collectorv1beta1.WatchResponse {
	t.Helper()
	return event(t, collectorv1beta1.EventType_EVENT_TYPE_DELETED, collector.Record{Type: r.Type, Subject: r.Subject})
}

// plain is the event of the type about r with its data plain, however large, as a collector without the SDK may send
// it.
func plain(t *testing.T, kind collectorv1beta1.EventType, r collector.Record) *collectorv1beta1.WatchResponse {
	t.Helper()
	p, err := collector.Record{Type: r.Type, Subject: r.Subject, Time: r.Time}.Proto()
	require.NoError(t, err)
	p.Data = r.Data
	return eventOf(kind, p, false)
}

// synced is the bookmark that ends the initial events, and bookmark a bookmark that says that the stream is alive.
func synced() *collectorv1beta1.WatchResponse {
	return eventOf(collectorv1beta1.EventType_EVENT_TYPE_BOOKMARK, nil, true)
}

func bookmark() *collectorv1beta1.WatchResponse {
	return eventOf(collectorv1beta1.EventType_EVENT_TYPE_BOOKMARK, nil, false)
}

// feedChanged says that the feed changed for the subjects.
func feedChanged(feed collector.Feed, subjects ...collector.Ref) *collectorv1beta1.WatchResponse {
	change := &collectorv1beta1.FeedChange{Feed: &collectorv1beta1.Feed{Name: feed.Name, Version: feed.Version}}
	if !feed.BuiltTime.IsZero() {
		change.Feed.BuiltTime = timestamppb.New(feed.BuiltTime)
	}
	for _, subject := range subjects {
		p, _ := collector.Record{Subject: subject}.Proto() // a record without data always converts
		change.Subjects = append(change.Subjects, p.GetSubject())
	}
	return &collectorv1beta1.WatchResponse{Item: &collectorv1beta1.WatchResponse_FeedChange{FeedChange: change}}
}

// nameOf returns the name of r in the store, from scan.
func (e *env) nameOf(r collector.Record) string { return e.store.Name(scan, r.Type, r.Subject) }

// evidenceOf returns the records of source that the spoke API server holds, by name.
func (e *env) evidenceOf(source string) map[string]clusterv1alpha1.SpokeEvidence {
	e.t.Helper()
	var list clusterv1alpha1.SpokeEvidenceList
	require.NoError(e.t, e.api.List(e.t.Context(), &list, client.MatchingLabels{clusterv1alpha1.LabelSource: source}))
	held := map[string]clusterv1alpha1.SpokeEvidence{}
	for _, item := range list.Items {
		held[item.Name] = item
	}
	return held
}

// data returns the data of each record of keysType from scan, by name.
func (e *env) data() map[string]string {
	e.t.Helper()
	held := map[string]string{}
	for name, item := range e.evidenceOf(scan) {
		if item.Type == keysType {
			data, err := records.Data(item.Data, item.BinaryData, string(ptr.Deref(item.DataContentEncoding, "")))
			require.NoError(e.t, err)
			held[name] = string(data)
		}
	}
	return held
}

// versions returns the resource version of each record of keysType from scan, by name.
func (e *env) versions() map[string]string {
	e.t.Helper()
	held := map[string]string{}
	for name, item := range e.evidenceOf(scan) {
		if item.Type == keysType {
			held[name] = item.ResourceVersion
		}
	}
	return held
}

// waitStream waits until the runtime reports the collector's stream of the spoke role in the state, since the time
// since, and renewed last at the time at.
func (e *env) waitStream(name string, state configv1alpha1.CollectorStreamState, since, at time.Time) {
	e.t.Helper()
	require.EventuallyWithT(e.t, func(c *assert.CollectT) {
		reported := e.runtime.Streams(name)
		require.Len(c, reported, 1)
		assert.Equal(c, configv1alpha1.CollectorRoleSpoke, reported[0].Role)
		assert.Equal(c, state, reported[0].State)
		assert.True(c, reported[0].Since.Time.Equal(since), "since %s, not %s", reported[0].Since.Time, since)
		assert.True(c, reported[0].RenewTime.Time.Equal(at), "renewed %s, not %s", reported[0].RenewTime.Time, at)
	}, wait, poll)
}

// tick steps the clock by d to the next renewal, and waits until the worker of the collector's open stream has read
// the context of the cluster for it, which it does before it renews: a renewal is done once the worker has read the
// context for the next.
func (e *env) tick(d time.Duration) {
	e.t.Helper()
	read := e.contexts.Load()
	e.clock.Step(d)
	require.Eventually(e.t, func() bool { return e.contexts.Load() > read }, wait, poll, "no renewal came")
}

// asked returns the names of the Collectors that the runtime asked the deployer to reconcile since the last call, in
// order.
func (e *env) asked() []string {
	var names []string
	for {
		select {
		case ev := <-e.runtime.Events():
			names = append(names, ev.Object.GetName())
		default:
			return names
		}
	}
}

// waitAsked waits for the runtime's next request to reconcile a Collector, and returns the Collector's name.
func (e *env) waitAsked() string {
	e.t.Helper()
	select {
	case ev := <-e.runtime.Events():
		return ev.Object.GetName()
	case <-time.After(wait):
		e.t.Fatal("the runtime asks for no reconcile")
		return ""
	}
}

// requireStream requires the runtime to report the collector's stream of the spoke role in the state, since the time
// since, and renewed last at the time at, as it is now.
func (e *env) requireStream(name string, state configv1alpha1.CollectorStreamState, since, at time.Time) {
	e.t.Helper()
	reported := e.runtime.Streams(name)
	require.Len(e.t, reported, 1)
	require.Equal(e.t, state, reported[0].State)
	require.True(e.t, reported[0].Since.Time.Equal(since), "since %s, not %s", reported[0].Since.Time, since)
	require.True(e.t, reported[0].RenewTime.Time.Equal(at), "renewed %s, not %s", reported[0].RenewTime.Time, at)
}

// waitRetry waits until a broken stream waits to open again: the clock has its ticker of renewals, and its timer.
func (e *env) waitRetry() {
	e.t.Helper()
	require.Eventually(e.t, func() bool { return e.clock.Waiters() == 2 }, wait, poll, "the stream doesn't wait to open")
}

// A stream writes the records of its initial events, and then deletes those of the collector that they left out, as an
// informer's relist does: those of an earlier stream that are gone.
func TestAStreamWritesItsRecordsAndDeletesWhatItsInitialEventsLeftOut(t *testing.T) {
	e := newEnv(t)
	for _, r := range []collector.Record{keys("a", 1), keys("b", 2)} {
		_, _, err := e.store.Put(t.Context(), scan, r, "", nil)
		require.NoError(t, err)
	}
	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)
	require.Equal(t, scan, s.collector)

	s.send(t, added(t, keys("a", 3)), added(t, keys("c", 4)), synced())

	e.waitStream(scan, "Live", t0, t0)
	require.Equal(t, map[string]string{
		e.nameOf(keys("a", 0)): string(keys("a", 3).Data),
		e.nameOf(keys("c", 0)): string(keys("c", 4).Data),
	}, e.data())
	require.Len(t, e.evidenceOf(scan), 2, "the records alone")
}

func TestACollectorRunsNoStreamOfARoleItDoesntName(t *testing.T) {
	e := newEnv(t)
	both := declared(true)
	both.Capabilities.Roles = []collector.Role{collector.RoleSpoke, collector.RoleHub}

	e.runtime.Sync(collectorNamed(scan), both)
	e.watcher.stream(t, 0).send(t, synced())

	e.waitStream(scan, "Live", t0, t0)
	require.Len(t, e.runtime.Streams(scan), 1, "the stream of the spoke role alone")
	require.Never(t, func() bool { return len(e.runtime.Streams(scan)) > 1 }, 200*time.Millisecond, poll)

	hub := collectorNamed(scan + "-hub")
	hub.Spec.Role = configv1alpha1.CollectorRoleHub
	e.runtime.Sync(hub, both)
	e.watcher.stream(t, 1).send(t, synced())
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		reported := e.runtime.Streams(scan + "-hub")
		require.Len(c, reported, 1)
		assert.Equal(c, configv1alpha1.CollectorRoleHub, reported[0].Role)
	}, wait, poll)
}

// A new stream sends every record again, as after the collector restarted: what didn't change isn't written again, so
// that no run and no report follows.
func TestAReconnectWritesNothingThatDidntChange(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	first := e.watcher.stream(t, 0)
	first.send(t, added(t, keys("a", 1)), added(t, keys("b", 2)), synced())
	before := e.versions()
	require.Len(t, before, 2)

	first.end(status.Error(codes.Unavailable, "the collector restarts"))
	e.waitRetry()
	e.clock.Step(time.Second)
	second := e.watcher.stream(t, 1)
	// A later time, as a restarted collector sends: an update of an unchanged object is a no-op for the API server.
	a, b := keys("a", 1), keys("b", 2)
	a.Time, b.Time = t0.Add(time.Hour), t0.Add(time.Hour)
	second.send(t, added(t, a), added(t, b), synced())

	require.Equal(t, before, e.versions())
}

// A DELETED event deletes the record.
func TestADeletedEventDeletes(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)
	s.send(t, added(t, keys("a", 1)), added(t, keys("b", 2)), synced())

	s.send(t, deleted(t, keys("a", 0)))

	require.Equal(t, map[string]string{e.nameOf(keys("b", 0)): string(keys("b", 2).Data)}, e.data())
}

// A record that breaks its type's schema is refused and counted, with the reason and the time, and the store's earlier
// record of its type and subject goes, so that its subject reads as missing, never as what it was.
func TestARefusedRecordIsCountedAndItsOldRecordGoes(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)
	s.send(t, added(t, keys("a", 1)), added(t, keys("b", 2)), synced())
	broken := keys("a", 0)
	broken.Data = json.RawMessage(`{"keys": "many"}`)

	s.send(t, modified(t, broken))

	require.Equal(t, map[string]string{e.nameOf(keys("b", 0)): string(keys("b", 2).Data)}, e.data())
	refused := e.runtime.Refused(scan)
	require.Len(t, refused, 1)
	require.Equal(t, keysType, refused[0].Type)
	require.Equal(t, int64(1), refused[0].Count)
	require.Equal(t, collector.ReasonSchemaViolation, refused[0].LastReason)
	require.Contains(t, refused[0].LastMessage, "/keys")
	require.True(t, refused[0].LastTime.Time.Equal(t0))
}

// A record of a type with a maximum age that is dated more than 5 minutes ahead of the clock of the manager that takes
// it is refused, and the store's earlier record of its type and subject goes. One that is dated less far ahead is
// written, and so is one of a type without a maximum age, whatever its date.
func TestARecordFromTheFutureIsRefusedAndItsOldRecordGoes(t *testing.T) {
	const ageless = "com.example.ageless.v1alpha1"
	e := newEnv(t)
	d := declared(true)
	d.Capabilities.Produces[0].MaxAge = 24 * time.Hour
	d.Capabilities.Produces = append(d.Capabilities.Produces,
		collector.EvidenceType{Type: ageless, Subjects: []schema.GroupKind{{Kind: configMap}}})
	e.runtime.Sync(collectorNamed(scan), d)
	s := e.watcher.stream(t, 0)
	s.send(t, added(t, keys("a", 1)), added(t, keys("b", 2)), synced())
	anHour, fourMinutes := keys("a", 3), keys("b", 4)
	anHour.Time, fourMinutes.Time = t0.Add(time.Hour), t0.Add(4*time.Minute)
	taken := anHour
	taken.Type = ageless

	s.send(t, modified(t, anHour), modified(t, fourMinutes), added(t, taken))

	require.Equal(t, map[string]string{e.nameOf(keys("b", 0)): string(fourMinutes.Data)}, e.data())
	require.Contains(t, e.evidenceOf(scan), e.nameOf(taken))
	refused := e.runtime.Refused(scan)
	require.Len(t, refused, 1)
	require.Equal(t, keysType, refused[0].Type)
	require.Equal(t, int64(1), refused[0].Count)
	require.Equal(t, collector.ReasonMalformed, refused[0].LastReason)
	require.Contains(t, refused[0].LastMessage, "future")
}

// The manager's clock is 6 minutes behind the collector's, whose type has no maximum age, as the built-in ones: each
// record is stored, and one that is held already stays. Refusing them would empty the cluster for one wrong clock.
func TestAClockBehindTheCollectorsTakesNoRecordWithoutAMaximumAgeAway(t *testing.T) {
	e := newEnv(t)
	_, _, err := e.store.Put(t.Context(), scan, keys("a", 1), "", nil)
	require.NoError(t, err)
	held := e.versions()
	e.runtime.Sync(collectorNamed(scan), declared(true))
	a, b, c := keys("a", 1), keys("b", 2), keys("c", 3)
	a.Time, b.Time, c.Time = t0.Add(6*time.Minute), t0.Add(6*time.Minute), t0.Add(6*time.Minute)

	e.watcher.stream(t, 0).send(t, added(t, a), added(t, b), synced(), added(t, c))

	require.Equal(t, map[string]string{
		e.nameOf(a): string(a.Data), e.nameOf(b): string(b.Data), e.nameOf(c): string(c.Data),
	}, e.data())
	require.Equal(t, held[e.nameOf(a)], e.versions()[e.nameOf(a)], "the record held already is written again")
	require.Empty(t, e.runtime.Refused(scan))
}

// A record that is larger than the spoke API server takes, once stored, is refused whole, never cut, and the subject's
// earlier record goes.
func TestARecordTooLargeForTheSpokeIsRefusedAndItsOldRecordGoes(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)
	s.send(t, added(t, keys("a", 1)), synced())
	// 48 MiB of random base64 gzip to about 36 MiB: above the spoke's 32 MiB as the SDK measures a record. The data
	// comes plain, as a collector without the SDK may send it.
	random := make([]byte, 36<<20)
	_, err := rand.Read(random)
	require.NoError(t, err)
	large := keys("a", 0)
	large.Data = json.RawMessage(`{"blob": "` + base64.StdEncoding.EncodeToString(random) + `"}`)

	s.send(t, plain(t, collectorv1beta1.EventType_EVENT_TYPE_MODIFIED, large))

	require.Empty(t, e.data())
	refused := e.runtime.Refused(scan)
	require.Len(t, refused, 1)
	require.Equal(t, collector.ReasonTooLarge, refused[0].LastReason)
}

// While the stream is Live and sends its bookmarks, each minute renews the worker's entry of the role: its renewal time
// is the clock's now. A stream that breaks is Down, and its entry keeps the time of its last renewal.
func TestWorkerRenewsOnceATick(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)
	s.send(t, synced())
	e.waitStream(scan, "Live", t0, t0)

	for minute := range 3 {
		s.send(t, bookmark())
		e.clock.Step(time.Minute)
		e.waitStream(scan, "Live", t0, t0.Add(time.Duration(minute+1)*time.Minute))
	}

	renewed := t0.Add(3 * time.Minute)
	e.clock.Step(30 * time.Second) // short of the next renewal
	s.end(status.Error(codes.Unavailable, "the collector went away"))
	e.waitStream(scan, "Down", renewed.Add(30*time.Second), renewed)
}

// A worker reports its role's stream only once it has renewed it: a stream that hasn't ended its initial events is
// Starting, which no renewal renews, and the runtime reports nothing of it, so that the deployer keeps what the status
// holds of the role.
func TestWorkerReportsNothingBeforeItsFirstRenewal(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)

	e.tick(time.Minute)
	e.tick(time.Minute) // the first renewal is done

	require.Empty(t, e.runtime.Streams(scan))
	s.send(t, synced())
	e.waitStream(scan, "Live", t0.Add(2*time.Minute), t0.Add(2*time.Minute))
}

// A stream that sends no bookmark for longer than a minute is renewed no more, so that the hub counts the collector's
// records stale after its grace, and they stop settling findings. Once the stream breaks, its entry says Down, at the
// time of its last renewal still.
func TestAStreamThatStopsSendingBookmarksIsRenewedNoMore(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)
	s.send(t, synced())
	e.waitStream(scan, "Live", t0, t0)

	e.tick(61 * time.Second)
	e.tick(time.Minute) // the first renewal is done
	e.waitStream(scan, "Live", t0, t0)

	s.end(status.Error(codes.Unavailable, "the collector went away"))
	e.waitStream(scan, "Down", t0.Add(121*time.Second), t0)
}

// Each change of a role's report, a renewal or a change of its stream's state, asks the deployer at once to reconcile
// the Collector, which writes the report into its status: the report is made before the runtime asks. A beat that
// changes nothing asks for nothing.
func TestEachChangeOfAReportAsksTheDeployer(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)
	s.send(t, synced())

	require.Equal(t, scan, e.waitAsked())
	e.requireStream(scan, "Live", t0, t0)

	s.send(t, bookmark())
	e.clock.Step(time.Minute)
	require.Equal(t, scan, e.waitAsked())
	e.requireStream(scan, "Live", t0, t0.Add(time.Minute))

	e.tick(61 * time.Second) // the bookmark is too old: no renewal
	e.tick(time.Minute)      // the beat of the tick before is done
	require.Empty(t, e.asked(), "nothing changed")

	s.end(status.Error(codes.Unavailable, "the collector went away"))
	require.Equal(t, scan, e.waitAsked())
	down := t0.Add(time.Minute + 61*time.Second + time.Minute)
	e.requireStream(scan, "Down", down, t0.Add(time.Minute))
}

// A deployer that doesn't read the runtime's requests never holds a worker up: a request that finds the channel full is
// dropped, since the deployer's resync writes the report all the same, and the worker renews on.
func TestAFullChannelOfRequestsHoldsNoWorkerUp(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed(scan), declared(false))
	e.waitStream(scan, "None", t0, t0)
	pending := cap(e.runtime.Events())

	for minute := 1; minute <= pending+5; minute++ {
		e.clock.Step(time.Minute)
		e.waitStream(scan, "None", t0, t0.Add(time.Duration(minute)*time.Minute))
	}

	require.Len(t, e.asked(), pending)
}

// A collector that stops watching, as a new version that doesn't, keeps none of its streams' records: under its
// renewals, which go on, they would stay current, and a stream that stopped would keep its records alive. So does a
// manager that starts with a collector that doesn't watch, whose stream wrote records before.
func TestACollectorThatStopsWatchingDropsItsStreamsRecords(t *testing.T) {
	t.Run("a new version that doesn't watch", func(t *testing.T) {
		e := newEnv(t)
		e.runtime.Sync(collectorNamed(scan), declared(true))
		s := e.watcher.stream(t, 0)
		s.send(t, added(t, keys("a", 1)), synced())
		e.waitStream(scan, "Live", t0, t0)
		d := declared(false)
		d.Version = "2.0.0"

		e.runtime.Sync(collectorNamed(scan), d)

		waitDone(t, s.ctx)
		e.waitStream(scan, "None", t0, t0)
		require.Empty(t, e.data())
	})
	t.Run("a manager that starts with a collector that doesn't watch", func(t *testing.T) {
		e := newEnv(t)
		_, _, err := e.store.Put(t.Context(), scan, keys("a", 1), "", nil) // a stream's, before the start
		require.NoError(t, err)

		e.runtime.Sync(collectorNamed(scan), declared(false))

		e.waitStream(scan, "None", t0, t0)
		require.Empty(t, e.data())
	})
}

// A drop of the records of a stream that stopped, which failed, doesn't run once the collector watches again: what the
// new stream writes stays, also at the renewals after. Deletes fail until the new stream is Live, and then work, so
// that a drop that still ran would run after the stream wrote, and succeed. While the drop fails, nothing renews the
// collector's stream.
func TestAFailedDropLeavesTheRecordsOfAStreamThatRunsAgain(t *testing.T) {
	e := newEnv(t)
	_, _, err := e.store.Put(t.Context(), scan, keys("a", 1), "", nil) // a stream's, from before
	require.NoError(t, err)
	e.store.failDeletes.Store(true)
	e.runtime.Sync(collectorNamed(scan), declared(false))
	e.waitFailedDeletes(1)
	e.clock.Step(time.Minute)
	e.waitFailedDeletes(2) // the renewal tried again, so the beat after the first try is done
	require.Empty(t, e.runtime.Streams(scan), "no renewal while the drop fails")
	require.Len(t, e.data(), 1, "the drop failed")

	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)
	s.send(t, added(t, keys("a", 1)), added(t, keys("b", 2)), synced())
	opened := t0.Add(time.Minute)
	e.waitStream(scan, "Live", opened, opened)
	e.store.failDeletes.Store(false)
	s.send(t, bookmark())
	e.clock.Step(time.Minute)

	e.waitStream(scan, "Live", opened, opened.Add(time.Minute))
	require.Equal(t, map[string]string{
		e.nameOf(keys("a", 0)): string(keys("a", 1).Data),
		e.nameOf(keys("b", 0)): string(keys("b", 2).Data),
	}, e.data())
}

// While the records of a collector's earlier streams wait to be deleted, nothing renews its stream, whose report keeps
// its last renewal: under renewals, the records would stay current on the hub for as long as the deletes fail. The
// renewal at which the drop gets through renews it again.
func TestNoRenewalWhileTheRecordsOfAnEarlierStreamWaitToBeDeleted(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)
	s.send(t, added(t, keys("a", 1)), synced())
	e.waitStream(scan, "Live", t0, t0)
	e.store.failDeletes.Store(true)
	e.clock.Step(30 * time.Second) // short of the next renewal
	stopped := t0.Add(30 * time.Second)
	d := declared(false)
	d.Version = "2.0.0"

	e.runtime.Sync(collectorNamed(scan), d)
	e.waitStream(scan, "None", stopped, t0)
	e.clock.Step(30 * time.Second)
	e.waitFailedDeletes(2) // the renewal tried again, so the beat after the first try is done
	e.waitStream(scan, "None", stopped, t0)
	require.Len(t, e.data(), 1, "the drop failed")

	e.store.failDeletes.Store(false)
	e.clock.Step(time.Minute)

	e.waitStream(scan, "None", stopped, t0.Add(2*time.Minute))
	require.Empty(t, e.data())
}

// A Collector that isn't Ready has no stream, and no worker that renews it: the runtime reports nothing of one that
// never was Ready, nor of one that stops being Ready, whose status keeps its last renewal, which goes stale on the hub.
func TestACollectorThatIsntReadyHasNoStreamAndNoRenewal(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed("never-ready"), nil)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)
	s.send(t, synced())
	e.waitStream(scan, "Live", t0, t0)

	e.runtime.Sync(collectorNamed(scan), nil)
	waitDone(t, s.ctx)
	// A collector that doesn't watch is renewed at each renewal, as any other would be: once it was, twice, the others
	// had theirs.
	e.runtime.Sync(collectorNamed("steady"), declared(false))
	e.waitStream("steady", "None", t0, t0)
	for minute := range 2 {
		e.clock.Step(time.Minute)
		e.waitStream("steady", "None", t0, t0.Add(time.Duration(minute+1)*time.Minute))
	}

	require.Empty(t, e.runtime.Streams(scan))
	require.Empty(t, e.runtime.Streams("never-ready"))
	require.Equal(t, 1, e.watcher.opened())
}

// A change of the collector's settings, of what it declares, or of the context of the cluster, which the runtime reads
// again at each renewal, closes the stream and opens a new one with it.
func TestAChangedDeclarationSettingsOrContextStartsANewStream(t *testing.T) {
	e := newEnv(t)
	c, d := collectorNamed(scan), declared(true)
	e.runtime.Sync(c, d)
	first := e.watcher.stream(t, 0)
	require.Equal(t, collectorv1beta1.Role_ROLE_SPOKE, first.req.GetRole())
	require.JSONEq(t, `{}`, string(first.req.GetSettings()), "no settings")
	require.Equal(t, "cluster-a", first.req.GetContext().GetCluster())

	c = c.DeepCopy()
	c.Spec.Settings = &runtime.RawExtension{Raw: []byte(`{"namespaces": ["team-a"]}`)}
	e.runtime.Sync(c, d)
	second := e.watcher.stream(t, 1)
	waitDone(t, first.ctx)
	require.JSONEq(t, `{"namespaces": ["team-a"]}`, string(second.req.GetSettings()))

	values := collector.Record{Type: "com.example.values.v1alpha1",
		Subject: collector.Ref{Kind: configMap, Namespace: teamA, Name: "a"}, Time: t0, Data: json.RawMessage(`{}`)}
	d = declared(true)
	d.Capabilities.Produces = append(d.Capabilities.Produces,
		collector.EvidenceType{Type: values.Type, Subjects: []schema.GroupKind{{Kind: configMap}}})
	e.runtime.Sync(c, d)
	third := e.watcher.stream(t, 2)
	waitDone(t, second.ctx)
	third.send(t, added(t, values), synced())
	require.Contains(t, e.evidenceOf(scan), e.nameOf(values), "the new stream takes the new type")

	e.cluster.Store(&collectorv1beta1.Context{Cluster: "cluster-b", OperatorNamespace: namespace})
	e.clock.Step(time.Minute)
	fourth := e.watcher.stream(t, 3)
	waitDone(t, third.ctx)
	require.Equal(t, "cluster-b", fourth.req.GetContext().GetCluster())
	require.Equal(t, 4, e.watcher.opened())
}

// A stream that breaks opens again after a second, twice as long after each break that follows, and a minute at most;
// after a stream that got Live, a second again.
func TestABrokenStreamOpensAgainWithBackoff(t *testing.T) {
	e := newEnv(t)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	broken := status.Error(codes.Unavailable, "the collector is down")

	for i, seconds := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		e.watcher.stream(t, i).end(broken)
		e.waitRetry()
		e.clock.Step(seconds*time.Second - time.Millisecond)
		require.Equal(t, 2, e.clock.Waiters(), "the stream opens before %s", seconds*time.Second)
		require.Equal(t, i+1, e.watcher.opened())
		e.clock.Step(time.Millisecond)
		e.watcher.stream(t, i+1)
	}

	live := e.watcher.stream(t, 8)
	live.send(t, synced())
	live.end(broken)
	e.waitRetry()
	e.clock.Step(time.Second - time.Millisecond)
	require.Equal(t, 2, e.clock.Waiters(), "the stream opens before a second")
	e.clock.Step(time.Millisecond)
	e.watcher.stream(t, 9)
}

// An item of a stream that vexplain doesn't know may be a change, which would be lost if the stream went on: the old
// record would stand, and a pass could stand on it. So the item ends the stream, and the next one brings the current
// record.
func TestAnItemThatVexplainDoesntKnowEndsTheStream(t *testing.T) {
	const laterType = collectorv1beta1.EventType(99)
	changed := event(t, laterType, keys("a", 2))
	for name, item := range map[string]*collectorv1beta1.WatchResponse{
		"an event of a later type": changed,
		"an event without a type":  event(t, collectorv1beta1.EventType_EVENT_TYPE_UNSPECIFIED, keys("a", 2)),
		// A later kind of item is a field that this version's message doesn't have, so it reads as none.
		"neither an event nor a feed change": {},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.runtime.Sync(collectorNamed(scan), declared(true))
			first := e.watcher.stream(t, 0)
			first.send(t, added(t, keys("a", 1)), synced())
			e.waitStream(scan, "Live", t0, t0)

			first.sendLast(t, item)

			e.waitStream(scan, "Down", t0, t0)
			e.waitRetry()
			e.clock.Step(time.Second)
			e.watcher.stream(t, 1).send(t, added(t, keys("a", 2)), synced())
			e.waitStream(scan, "Live", t0.Add(time.Second), t0.Add(time.Second))
			require.Equal(t, map[string]string{e.nameOf(keys("a", 0)): string(keys("a", 2).Data)}, e.data())
		})
	}

	t.Run("among the initial events", func(t *testing.T) {
		e := newEnv(t)
		_, _, err := e.store.Put(t.Context(), scan, keys("a", 1), "", nil)
		require.NoError(t, err)
		e.runtime.Sync(collectorNamed(scan), declared(true))

		e.watcher.stream(t, 0).sendLast(t, changed)

		e.waitRetry()
		require.Empty(t, e.runtime.Streams(scan), "the stream never got Live")
		require.Equal(t, map[string]string{e.nameOf(keys("a", 0)): string(keys("a", 1).Data)}, e.data(),
			"nothing goes as left out before the initial events ended")
		e.clock.Step(time.Second)
		e.watcher.stream(t, 1).send(t, added(t, keys("a", 2)), synced())
		e.waitStream(scan, "Live", t0.Add(time.Second), t0.Add(time.Second))
		require.Equal(t, map[string]string{e.nameOf(keys("a", 0)): string(keys("a", 2).Data)}, e.data())
	})
}

// Forget stops the collector's stream, deletes each of its records, and forgets what it refused. Another collector's
// records stay.
func TestForgetDeletesEveryRecordOfTheCollector(t *testing.T) {
	e := newEnv(t)
	_, _, err := e.store.Put(t.Context(), "other", keys("a", 1), "", nil)
	require.NoError(t, err)
	e.runtime.Sync(collectorNamed(scan), declared(true))
	s := e.watcher.stream(t, 0)
	broken := keys("x", 0)
	broken.Data = json.RawMessage(`{"keys": "many"}`)
	s.send(t, added(t, keys("a", 1)), added(t, keys("b", 2)), added(t, broken), synced())
	e.waitStream(scan, "Live", t0, t0)
	require.Len(t, e.evidenceOf(scan), 2)
	require.Len(t, e.runtime.Refused(scan), 1)

	require.NoError(t, e.runtime.Forget(t.Context(), scan))

	require.Error(t, s.ctx.Err(), "the stream goes on")
	require.Empty(t, e.evidenceOf(scan))
	require.Len(t, e.evidenceOf("other"), 1)
	require.Empty(t, e.runtime.Refused(scan))
}

// unlisted is a store whose list fails with its error.
type unlisted struct {
	streams.Store
	err error
}

func (s unlisted) Held(context.Context, string) (map[string]string, error) { return nil, s.err }

// A store of an API that the cluster doesn't serve, as where no API server of vexplain is registered, holds nothing,
// and Forget lets the collector go. One whose discovery failed, as of an API server that restarts, may hold records:
// Forget fails, and is tried again.
func TestForgetPassesAStoreWhoseAPIIsntServed(t *testing.T) {
	evidenceKind := schema.GroupKind{Group: clusterv1alpha1.SchemeGroupVersion.Group, Kind: "SpokeEvidence"}
	notServed := &meta.NoKindMatchError{GroupKind: evidenceKind, SearchedVersions: []string{"v1alpha1"}}
	failed := &apiutil.ErrResourceDiscoveryFailed{
		clusterv1alpha1.SchemeGroupVersion: &meta.NoResourceMatchError{
			PartialResource: clusterv1alpha1.SchemeGroupVersion.WithResource("spokeevidences")},
	}
	for err, forgets := range map[error]bool{notServed: true, failed: false} {
		rt := streams.New(streams.Options{
			Stores: map[configv1alpha1.CollectorRole]streams.Store{configv1alpha1.CollectorRoleSpoke: unlisted{err: err}},
		})
		require.Equal(t, forgets, rt.Forget(t.Context(), scan) == nil, "%v", err)
	}
}

// A feed change on the stream reaches Feeds, with the subjects that it names. A change of a feed that the collector
// didn't declare is ignored.
func TestAFeedChangeReachesTheCallback(t *testing.T) {
	e := newEnv(t)
	d := declared(true)
	d.Feeds = []collector.Feed{{Name: "word-list", Version: "1", BuiltTime: t0.Add(-time.Hour)}}
	e.runtime.Sync(collectorNamed(scan), d)
	s := e.watcher.stream(t, 0)
	s.send(t, synced())
	e.waitStream(scan, "Live", t0, t0)
	subject := collector.Ref{Kind: configMap, Namespace: teamA, Name: "a"}

	s.send(t, feedChanged(collector.Feed{Name: "undeclared", Version: "2"}),
		feedChanged(collector.Feed{Name: "word-list", Version: "2", BuiltTime: t0}, subject))

	e.mu.Lock()
	fed := e.fed
	e.mu.Unlock()
	require.Len(t, fed, 1)
	require.Equal(t, scan, fed[0].source)
	require.Equal(t, "2", fed[0].feed.Version)
	require.True(t, fed[0].feed.BuiltTime.Equal(t0))
	require.Equal(t, []collector.Ref{subject}, fed[0].subjects)
}

// keysCollector is a collector that the SDK serves: it streams two records of keysType, and then its bookmarks.
type keysCollector struct{}

func (keysCollector) Info() collector.Info { return collector.Info{Name: scan, Version: "1.0.0"} }

func (keysCollector) Capabilities() collector.Capabilities { return declared(true).Capabilities }

func (keysCollector) Watch(ctx context.Context, _ collector.WatchRequest, sink collector.Sink) error {
	for _, r := range []collector.Record{keys("a", 1), keys("b", 2)} {
		if err := sink.Put(r); err != nil {
			return err
		}
	}
	if err := sink.Synced(); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

// A collector that the SDK serves over mutual TLS, with a certificate of the operator's authority, streams through the
// deployer's pool: its records land in the spoke API server.
func TestASDKCollectorStreamsThroughThePool(t *testing.T) {
	api := fake.NewClientBuilder().Build()
	authority := certs.NewAuthority(api, api, namespace, certs.CASecretName, time.Now)
	_, err := authority.EnsureServer(t.Context(), scan)
	require.NoError(t, err)
	var secret corev1.Secret
	require.NoError(t, api.Get(t.Context(), client.ObjectKey{Namespace: namespace, Name: certs.SecretName(scan)}, &secret))
	dir := t.TempDir()
	for _, file := range []string{"tls.crt", "tls.key", "ca.crt"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, file), secret.Data[file], 0o600))
	}
	var config net.ListenConfig
	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	health, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- collector.Serve(ctx, keysCollector{},
			collector.Options{TLSDir: dir, GRPCListener: listener, HealthListener: health})
	}()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-served)
	})
	pool := collectorclient.NewPool(authority.ClientTLS, namespace)
	pool.Dialer = func(ctx context.Context, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "tcp", listener.Addr().String())
	}
	t.Cleanup(func() { pool.Forget(scan) })
	e := newEnvWith(t, pool)

	e.runtime.Sync(collectorNamed(scan), declared(true))

	e.waitStream(scan, "Live", t0, t0)
	require.Equal(t, map[string]string{
		e.nameOf(keys("a", 0)): string(keys("a", 1).Data),
		e.nameOf(keys("b", 0)): string(keys("b", 2).Data),
	}, e.data())
}
