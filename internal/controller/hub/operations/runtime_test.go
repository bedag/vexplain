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

package operations_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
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
	"google.golang.org/protobuf/proto"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"
	"k8s.io/utils/clock"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/collector/streams"
	"github.com/bedag/vexplain/internal/controller/hub"
	"github.com/bedag/vexplain/internal/controller/hub/operations"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
)

// These tests run the runtime against a hub API server in the test's process, over a memory store, on a fake clock. A
// fake Invoker hands the runtime the answers that each test scripts, and an index of the hub's records tells the runtime
// of each change, as the Hub's index does. The tests with startHub run the Hub itself, on the real clock.

// The collectors of the tests: workloads says in the cluster local where each image runs; on the hub, the scanner scans
// each image that runs into its SBOM, and vulnerabilities matches each SBOM with a database of its own.
const (
	workloads       = "workloads"
	scanner         = "scanner"
	vulnerabilities = "vulnerabilities"
	scan            = "scan"
	match           = "match"
	local           = "local"
)

// The types of the tests, and the schema of an SBOM: the packages that the image holds.
const (
	presence           = "ch.bedag.vexplain.presence.v1"
	sbom               = "ch.bedag.vexplain.sbom.v1"
	vulnerablePackages = "ch.bedag.vexplain.vulnerable-packages.v1"
	droppedType        = "com.example.dropped.v1" // that no collector gives any more
	sbomSchema         = `{"type": "object", "required": ["packages"],
		"properties": {"packages": {"type": "array", "items": {"type": "string"}}}}`
)

const (
	// wait bounds how long a test waits for what must happen, poll is how often it looks, and quiet how long it watches
	// for what must not happen.
	wait  = time.Minute
	poll  = 10 * time.Millisecond
	quiet = 300 * time.Millisecond
	// grace keeps the heartbeats of the tests fresh for as long as their clock runs: 30 days.
	grace = 30 * 24 * 60 * 60
)

var (
	imageKind      = schema.GroupKind{Group: "vexplain.bedag.ch", Kind: "Image"}
	deploymentKind = schema.GroupKind{Group: "apps", Kind: "Deployment"}
	// image is the image of the tests; a test that needs more takes them by their number.
	image = imageOf(0)
	// shop is the Deployment that runs the images.
	shop = collector.Ref{Cluster: local, Group: deploymentKind.Group, Kind: deploymentKind.Kind, Namespace: "team-a",
		Name: "shop"}
	// t0 is when the clock of the tests starts, in whole seconds, which a stored time keeps.
	t0 = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	// clusterContext is what the runtime's Context answers.
	clusterContext = &collectorv1beta1.Context{Cluster: local, OperatorNamespace: "vexplain-system"}
	// unavailable is how an ask fails where a test needs it to.
	unavailable = status.Error(codes.Unavailable, "the registry doesn't answer")
)

// TestMain discards the logs of the runtime, of the Hub and of the API servers in the process, so that the tests'
// output is theirs alone.
func TestMain(m *testing.M) {
	logf.SetLogger(logr.Discard())
	klog.SetLogger(logr.Discard())
	os.Exit(m.Run())
}

// imageOf returns the image of number i, the first of which is sha256:aa11.
func imageOf(i int) playbook.Ref {
	return playbook.Ref{Group: imageKind.Group, Kind: imageKind.Kind, Name: fmt.Sprintf("sha256:%x", 0xaa11+i)}
}

// declaredBy returns what a collector of version 1.0.0 declares with capabilities and feeds.
func declaredBy(capabilities collector.Capabilities, feeds ...collector.Feed) *records.Declared {
	return &records.Declared{Version: "1.0.0", Feeds: feeds, Capabilities: capabilities}
}

// workloadsDeclared is what workloads declares: the images, and presence about each, which names the Deployments that
// run it, current until replaced.
func workloadsDeclared() *records.Declared {
	return declaredBy(collector.Capabilities{
		Roles: []collector.Role{collector.RoleSpoke}, Watches: true,
		Kinds: []collector.Kind{{GroupKind: imageKind, Key: "digest", Scope: collector.KindScopeFleet}},
		Produces: []collector.EvidenceType{{Type: presence, Subjects: []schema.GroupKind{imageKind},
			Resources: []schema.GroupKind{deploymentKind}}},
	})
}

// scannerDeclared is what the scanner declares: scan, for every image that runs, reads its presence, whose change asks
// nothing again, and answers its SBOM, current until replaced.
func scannerDeclared() *records.Declared {
	return declaredBy(collector.Capabilities{
		Roles:    []collector.Role{collector.RoleHub},
		Produces: []collector.EvidenceType{{Type: sbom, Subjects: []schema.GroupKind{imageKind}, Schema: []byte(sbomSchema)}},
		Operations: []collector.Operation{{Name: scan, Subject: imageKind, Produces: []string{sbom},
			Consumes: []collector.Consumed{{Type: presence, OnChange: collector.OnChangeIgnore}},
			When:     collector.WhenEverySubject}},
	})
}

// licenses is a type of the scanner of the tests that need an answer of two records: the licenses of an image's
// packages.
const licenses = "com.example.licenses.v1alpha1"

// licensing returns d, whose operation also answers the licenses of the image.
func licensing(d *records.Declared) *records.Declared {
	d.Capabilities.Produces = append(d.Capabilities.Produces,
		collector.EvidenceType{Type: licenses, Subjects: []schema.GroupKind{imageKind}})
	d.Capabilities.Operations[0].Produces = []string{sbom, licenses}
	return d
}

// licensesOf returns the licenses of subject's packages: names.
func licensesOf(subject playbook.Ref, names ...string) collector.Record {
	data, _ := json.Marshal(map[string][]string{"licenses": append([]string{}, names...)}) // strings always encode
	return collector.Record{Type: licenses, Subject: collector.Ref(subject), Time: t0, Data: data}
}

// vulnerabilitiesDeclared is what vulnerabilities declares: match, for every image, reads its SBOM, whose change asks
// again, and answers its vulnerable packages, by the database that is its feed.
func vulnerabilitiesDeclared() *records.Declared {
	return declaredBy(collector.Capabilities{
		Roles: []collector.Role{collector.RoleHub}, Watches: true,
		Produces: []collector.EvidenceType{{Type: vulnerablePackages, Subjects: []schema.GroupKind{imageKind}}},
		Operations: []collector.Operation{{Name: match, Subject: imageKind, Produces: []string{vulnerablePackages},
			Consumes: []collector.Consumed{{Type: sbom, OnChange: collector.OnChangeAsk}}, When: collector.WhenEverySubject}},
	}, collector.Feed{Name: "vulnerability-db", Version: "2026-12-04"})
}

// hubCollector is a Collector, and what it declares.
type hubCollector struct {
	*configv1beta1.Collector
	declared *records.Declared
}

// collectorOf returns the Collector name, which declares d, with a grace that keeps its heartbeats fresh.
func collectorOf(name string, d *records.Declared) hubCollector {
	return hubCollector{Collector: &configv1beta1.Collector{ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: configv1beta1.CollectorSpec{Role: configv1beta1.CollectorRoleHub, GraceSeconds: ptr.To[int32](grace)}}, declared: d}
}

// heartbeat returns c's heartbeat with a stream renewed at renewed, as the hub writes it from the Collector's status:
// the kinds, types, operations and feeds that c declares, and its grace. A cluster's heartbeat has a Spoke stream, and
// the hub's own, for cluster "", a Hub stream, the hub's cluster being local. It is unlabelled, as a test's stand-in.
func heartbeat(c hubCollector, cluster string, renewed time.Time) *fleetv1alpha1.CollectorHeartbeat {
	d := records.DeclarationOf(c.Collector, c.declared, records.Stream{})
	declared := configv1beta1.CollectorCapabilities{Watch: configv1beta1.CollectorWatchSupported}
	for _, k := range d.Kinds {
		declared.Kinds = append(declared.Kinds,
			configv1beta1.IntroducedKind{Group: k.Group, Kind: k.Kind, Key: k.Key, Scope: k.Scope})
	}
	for _, t := range d.Types {
		p := configv1beta1.ProducedType{Type: t.Type, Subjects: t.Subjects, Resources: t.Resources,
			MaxAgeSeconds: t.MaxAgeSeconds}
		if len(t.Schema) > 0 {
			p.Schema = ptr.To(string(t.Schema))
		}
		declared.Produces = append(declared.Produces, p)
	}
	for _, o := range d.Operations {
		declared.Operations = append(declared.Operations, configv1beta1.CollectorOperation{Name: o.Name,
			Subject: o.Subject, Produces: o.Produces, Consumes: o.Consumes, When: o.When, TimeoutSeconds: o.TimeoutSeconds})
	}
	h := &fleetv1alpha1.CollectorHeartbeat{Cluster: cluster, Collector: c.Name, GraceSeconds: d.GraceSeconds,
		Declaration: &declared, Streams: []configv1beta1.CollectorStream{{Role: configv1beta1.CollectorRoleSpoke,
			State: configv1beta1.CollectorStreamLive, Since: metav1.NewTime(renewed), RenewTime: metav1.NewTime(renewed)}}}
	if cluster == "" {
		h.Cluster, h.Streams[0].Role = local, configv1beta1.CollectorRoleHub
	}
	for _, f := range c.declared.Feeds {
		h.Feeds = append(h.Feeds, configv1beta1.CollectorFeed{Name: f.Name, Version: f.Version})
	}
	h.Name = fleetv1alpha1.HeartbeatName(h.Cluster, c.Name)
	return h
}

// collectorsOf returns a reader of the Collectors cs, as the manager's cache holds them.
func collectorsOf(t *testing.T, cs ...hubCollector) client.Reader {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	require.NoError(t, configv1beta1.AddToScheme(scheme))
	objs := make([]client.Object, len(cs))
	for i, c := range cs {
		objs[i] = c.Collector
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

// presenceOf returns the presence of subject: shop runs it.
func presenceOf(subject playbook.Ref) collector.Record {
	return collector.Record{Type: presence, Subject: collector.Ref(subject), Resources: []collector.Ref{shop}, Time: t0,
		Data: json.RawMessage(`{"replicas": 1}`)}
}

// sbomOf returns the SBOM of subject, which holds packages.
func sbomOf(subject playbook.Ref, packages ...string) collector.Record {
	data, _ := json.Marshal(map[string][]string{"packages": append([]string{}, packages...)}) // strings always encode
	return collector.Record{Type: sbom, Subject: collector.Ref(subject), Time: t0, Data: data}
}

// vulnerableOf returns the vulnerable packages of subject: none.
func vulnerableOf(subject playbook.Ref) collector.Record {
	return collector.Record{Type: vulnerablePackages, Subject: collector.Ref(subject), Time: t0,
		Data: json.RawMessage(`{"vulnerabilities": []}`)}
}

// inputsDigest is the stamp of an answer asked with inputs, each name=digest: the SHA-256 of them, sorted and
// comma-separated, in hex.
func inputsDigest(inputs ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(slices.Sorted(slices.Values(inputs)), ",")))
	return hex.EncodeToString(sum[:])
}

// hubAPI starts a hub API server over a memory store, which runs until the test ends, and returns its config and a
// client of it.
func hubAPI(t *testing.T) (*rest.Config, client.WithWatch) {
	t.Helper()
	config := servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100}))
	scheme := runtime.NewScheme()
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	require.NoError(t, fleetv1beta1.AddToScheme(scheme))
	c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	require.NoError(t, err)
	return config, c
}

// env is a runtime that answers into a hub API server, on a fake clock, and runs until the test ends.
type env struct {
	api     client.WithWatch
	store   *faultyStore
	clock   *clocktesting.FakeClock
	timers  chan time.Duration // how long each timer of the clock waits, in the order in which the runtime made them
	invoker *fakeInvoker
	catalog *catalog.Catalog
	runtime *operations.Runtime
	// unread makes Readers give no run.
	unread atomic.Bool

	mu     sync.Mutex
	queued []engine.Key      // what the runtime queued, in order
	asks   []context.Context // each ask's own, which ends with the ask
}

// reading is the run that Readers gives for every type and subject in an env, unless the env says that none reads.
var reading = engine.Key{Playbook: "image-review", Subject: image}

// newEnv returns an env whose catalog holds workloads' heartbeat from local and those of cs from the hub, each fresh for
// as long as the test runs, and whose runtime asks cs, each Ready, and runs.
func newEnv(t *testing.T, cs ...hubCollector) *env {
	t.Helper()
	e := envOf(t, cs...)
	e.load(t)
	return e
}

// envOf returns an env as newEnv does, whose runtime hasn't loaded the hub's records yet, and doesn't run.
func envOf(t *testing.T, cs ...hubCollector) *env {
	t.Helper()
	_, api := hubAPI(t)
	e := &env{api: api, store: &faultyStore{Store: hub.NewStore(api, api), holding: make(chan string, 16)},
		clock: clocktesting.NewFakeClock(t0), timers: make(chan time.Duration, 1000), invoker: &fakeInvoker{}, catalog: catalog.New()}
	e.catalog.Put(beatOf(collectorOf(workloads, workloadsDeclared()), local), t0)
	for _, c := range cs {
		e.catalog.Put(beatOf(c, ""), t0)
	}
	e.runtime = operations.New(operations.Options{
		Pool: e.invoker, Catalog: e.catalog, Bodies: hub.NewBodies(api), Store: e.store,
		Collectors: collectorsOf(t, cs...),
		Context: func(ctx context.Context) (*collectorv1beta1.Context, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.asks = append(e.asks, ctx)
			return clusterContext, nil
		},
		Readers: func(string, playbook.Ref) []engine.Key {
			if e.unread.Load() {
				return nil
			}
			return []engine.Key{reading}
		},
		Queue: func(keys []engine.Key) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.queued = append(e.queued, keys...)
		},
		Clock: notingClock{FakeClock: e.clock, timers: e.timers},
	})
	for _, c := range cs {
		e.runtime.Sync(c.Collector, c.declared)
	}
	return e
}

// load tells the runtime of each record that the hub holds, marks the catalog synced, as the Hub does once its index
// holds every record, and runs the runtime until the test ends.
func (e *env) load(t *testing.T) {
	t.Helper()
	index(t, e.api, e.runtime)
	e.catalog.MarkSynced()
	start(t, e.runtime)
}

// beatOf returns c's heartbeat from cluster, "" for the hub's own, renewed at t0, as the catalog takes it.
func beatOf(c hubCollector, cluster string) catalog.Heartbeat {
	return catalog.Heartbeat{
		Name: c.Name + "-" + cluster, Collector: catalog.Collector{Source: c.Name, Cluster: cluster}, Time: t0,
		Declaration: records.DeclarationOf(c.Collector, c.declared, records.Stream{State: "Live", Since: t0}),
	}
}

// index tells rt of each record that the hub holds, before it returns, and then of each change of them, as the Hub's
// index does: the record's envelope, as the hub reads it, or nil once it went. It runs until the test ends.
func index(t *testing.T, api client.WithWatch, rt *operations.Runtime) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	bodies := hub.NewBodies(api)
	var held fleetv1beta1.HubEvidenceList
	require.NoError(t, api.List(ctx, &held))
	require.NotEmpty(t, held.ResourceVersion, "a watch from no version would tell of the records again")
	for _, e := range held.Items {
		r, found, err := bodies.Envelope(ctx, e.Name)
		require.NoError(t, err)
		if found {
			rt.Observe(e.Name, &r)
		}
	}
	w, err := api.Watch(ctx, &fleetv1beta1.HubEvidenceList{},
		&client.ListOptions{Raw: &metav1.ListOptions{ResourceVersion: held.ResourceVersion}})
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for event := range w.ResultChan() {
			e, ok := event.Object.(*fleetv1beta1.HubEvidence)
			switch {
			case !ok:
			case event.Type == watch.Deleted:
				rt.Observe(e.Name, nil)
			default:
				if r, found, err := bodies.Envelope(ctx, e.Name); err == nil && found {
					rt.Observe(e.Name, &r)
				}
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		w.Stop()
		<-done
	})
}

// start runs rt until the test ends.
func start(t *testing.T, rt *operations.Runtime) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- rt.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-stopped)
	})
}

// runs puts the presence of subject into the hub, from workloads of local, as the copier writes it, and returns it.
func (e *env) runs(t *testing.T, subject playbook.Ref) *fleetv1beta1.HubEvidence {
	t.Helper()
	copied, err := records.FleetEvidence(presenceOf(subject), workloads, local)
	require.NoError(t, err)
	require.NoError(t, e.api.Create(t.Context(), copied))
	return copied
}

// nameOf returns the name in the hub of the record of evidenceType about subject from source.
func (e *env) nameOf(source, evidenceType string, subject playbook.Ref) string {
	return e.store.Name(source, evidenceType, collector.Ref(subject))
}

// get returns the record of name that the hub holds; false: none.
func (e *env) get(t *testing.T, name string) (*fleetv1beta1.HubEvidence, bool) {
	t.Helper()
	var got fleetv1beta1.HubEvidence
	err := e.api.Get(t.Context(), client.ObjectKey{Name: name}, &got)
	if apierrors.IsNotFound(err) {
		return nil, false
	}
	require.NoError(t, err)
	return &got, true
}

// stored waits until the hub holds the record of name, and returns it.
func (e *env) stored(t *testing.T, name string) *fleetv1beta1.HubEvidence {
	t.Helper()
	require.Eventually(t, func() bool {
		_, ok := e.get(t, name)
		return ok
	}, wait, poll, "the hub doesn't hold %s", name)
	got, _ := e.get(t, name)
	return got
}

// from returns the names of the records of source that the hub holds, sorted.
func (e *env) from(t *testing.T, source string) []string {
	t.Helper()
	var list fleetv1beta1.HubEvidenceList
	require.NoError(t, e.api.List(t.Context(), &list, client.MatchingLabels{fleetv1beta1.LabelSource: source}))
	names := make([]string, len(list.Items))
	for i, item := range list.Items {
		names[i] = item.Name
	}
	slices.Sort(names)
	return names
}

// waitWhy waits until the runtime says want for why no record of evidenceType is about about.
func (e *env) waitWhy(t *testing.T, evidenceType string, about playbook.Ref, want string) {
	t.Helper()
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		assert.Equal(collect, want, e.runtime.Why(evidenceType, about))
	}, wait, poll)
}

// requireCalls requires that the runtime asks n times, and no more for a while.
func (e *env) requireCalls(t *testing.T, n int) {
	t.Helper()
	require.Eventually(t, func() bool { return e.invoker.count() >= n }, wait, poll, "the runtime asks fewer than %d times", n)
	require.Never(t, func() bool { return e.invoker.count() > n }, quiet, poll, "the runtime asks more than %d times", n)
}

// waitAnswered waits until no ask runs any more. The runtime reads the clock once more after it wrote an answer, to
// see whether the answer came stale, so a test that moves the clock past an answer's age waits for this first.
func (e *env) waitAnswered(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return !slices.ContainsFunc(e.asks, func(ask context.Context) bool { return ask.Err() == nil })
	}, wait, poll, "an ask still runs")
}

// waitRetry waits until an ask that failed waits for after to be asked again.
func (e *env) waitRetry(t *testing.T, after time.Duration) {
	t.Helper()
	timeout := time.After(wait)
	for {
		select {
		case d := <-e.timers:
			if d == after {
				return
			}
		case <-timeout:
			t.Fatalf("no ask waits %s to be asked again", after)
		}
	}
}

// notingClock is a fake clock that notes how long each timer waits, once the clock knows the timer. It tells the timer
// of an ask's backoff from the one that the upkeep keeps for the answers' ages.
type notingClock struct {
	*clocktesting.FakeClock
	timers chan time.Duration
}

func (c notingClock) NewTimer(d time.Duration) clock.Timer {
	timer := c.FakeClock.NewTimer(d)
	c.timers <- d
	return timer
}

// queuedKeys returns what the runtime queued so far.
func (e *env) queuedKeys() []engine.Key {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.queued)
}

// faultyStore is the hub store, with the faults that a test arms: a Put of a type fails, or waits until the test lets
// it go on; a Delete fails.
type faultyStore struct {
	streams.Store
	mu       sync.Mutex
	putFails map[string]error         // by type
	delFails error                    // nil: Deletes go through
	held     map[string]chan struct{} // by type: a Put of it waits until the channel closes
	holding  chan string              // gets the type of each Put that waits
}

// failPuts makes each Put of evidenceType fail with err, or, with nil, go through again.
func (s *faultyStore) failPuts(evidenceType string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.putFails == nil {
		s.putFails = map[string]error{}
	}
	s.putFails[evidenceType] = err
}

// failDeletes makes each Delete fail with err, or, with nil, go through again.
func (s *faultyStore) failDeletes(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delFails = err
}

// hold makes each Put of evidenceType wait until release is called, its context ends, or the test ends.
func (s *faultyStore) hold(t *testing.T, evidenceType string) (release func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held == nil {
		s.held = map[string]chan struct{}{}
	}
	released := make(chan struct{})
	s.held[evidenceType] = released
	var once sync.Once
	release = func() { once.Do(func() { close(released) }) }
	t.Cleanup(release) // before the runtime stops, which waits for the Put
	return release
}

// waitHeld waits until a Put waits for its release.
func (s *faultyStore) waitHeld(t *testing.T) {
	t.Helper()
	select {
	case <-s.holding:
	case <-time.After(wait):
		t.Fatal("no Put waits")
	}
}

func (s *faultyStore) Put(ctx context.Context, source string, r collector.Record, held string,
	annotations map[string]string) (string, string, error) {
	s.mu.Lock()
	err, released := s.putFails[r.Type], s.held[r.Type]
	s.mu.Unlock()
	if released != nil {
		s.holding <- r.Type
		select {
		case <-released:
		case <-ctx.Done():
			return "", "", ctx.Err()
		}
	}
	if err != nil {
		return "", "", err
	}
	return s.Store.Put(ctx, source, r, held, annotations)
}

func (s *faultyStore) Delete(ctx context.Context, name string) error {
	s.mu.Lock()
	err := s.delFails
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.Store.Delete(ctx, name)
}

// fakeInvoker hands the runtime a call for each ask, whose answer the test scripts, and keeps the calls in order.
type fakeInvoker struct {
	mu    sync.Mutex
	calls []*call
}

func (f *fakeInvoker) Invoke(ctx context.Context, name string, req *collectorv1beta1.InvokeRequest) (
	grpc.ServerStreamingClient[collectorv1beta1.InvokeResponse], error) {
	c := &call{ctx: ctx, collector: name, req: req, records: make(chan *collectorv1beta1.Record),
		ended: make(chan error, 1)}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
	return c, nil
}

// count returns how often the runtime asked.
func (f *fakeInvoker) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// call waits until the runtime has asked i times and once more, counted from 0, and returns that ask.
func (f *fakeInvoker) call(t *testing.T, i int) *call {
	t.Helper()
	require.Eventually(t, func() bool { return f.count() > i }, wait, poll, "the runtime doesn't ask a %d. time", i+1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[i]
}

// call is an ask, whose answer the test sends a record at a time and ends, unless its context ends it first.
type call struct {
	grpc.ClientStream // the runtime calls Recv alone
	ctx               context.Context
	collector         string
	req               *collectorv1beta1.InvokeRequest
	records           chan *collectorv1beta1.Record
	ended             chan error
}

func (c *call) Recv() (*collectorv1beta1.InvokeResponse, error) {
	select {
	case r := <-c.records:
		return &collectorv1beta1.InvokeResponse{Record: r}, nil
	case err := <-c.ended:
		if err == nil {
			return nil, io.EOF
		}
		return nil, err
	case <-c.ctx.Done():
		return nil, status.FromContextError(c.ctx.Err()).Err()
	}
}

// send hands the runtime each of rs in turn.
func (c *call) send(t *testing.T, rs ...collector.Record) {
	t.Helper()
	for _, r := range rs {
		p, err := r.Proto()
		require.NoError(t, err)
		select {
		case c.records <- p:
		case <-time.After(wait):
			t.Fatal("the runtime reads no more of the answer")
		}
	}
}

// answer sends rs, and ends the answer well.
func (c *call) answer(t *testing.T, rs ...collector.Record) {
	t.Helper()
	c.send(t, rs...)
	c.end(nil)
}

// end ends the answer with err; nil ends it well.
func (c *call) end(err error) { c.ended <- err }

// subject returns what the call asks about.
func (c *call) subject() playbook.Ref {
	p := c.req.GetSubject()
	return playbook.Ref{Cluster: p.GetCluster(), Group: p.GetGroup(), Kind: p.GetKind(), Namespace: p.GetNamespace(),
		Name: p.GetName()}
}

// inputs returns the inputs of the call, as a collector reads them.
func (c *call) inputs(t *testing.T) []collector.Input {
	t.Helper()
	inputs := make([]collector.Input, len(c.req.GetInputs()))
	for i, p := range c.req.GetInputs() {
		in, err := collector.InputOf(p)
		require.NoError(t, err)
		inputs[i] = in
	}
	return inputs
}

// requireInput requires that in is r, from source of cluster.
func requireInput(t *testing.T, r collector.Record, source, cluster string, in collector.Input) {
	t.Helper()
	require.Equal(t, r.Type, in.Type)
	require.Equal(t, r.Subject, in.Subject)
	require.Equal(t, r.Resources, in.Resources)
	require.True(t, r.Time.Equal(in.Time), "the input's time %s", in.Time)
	require.JSONEq(t, string(r.Data), string(in.Data))
	require.Equal(t, source, in.Source)
	require.Equal(t, cluster, in.Cluster)
}

// An operation of every subject is asked about each subject of its kind that a stream record is about, once every type
// that it consumes has a fresh record about it, which it gets as its inputs, with their sources and clusters. Its answer
// is stored from its collector, without a cluster, stamped with the digest of its inputs that ask again and with its
// collector's feeds, and becomes the input of the operation that consumes it.
func TestAnEverySubjectOperationRunsOnceItsInputsAreThere(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared()))
	e.runs(t, image)

	scanned := e.invoker.call(t, 0)
	require.Equal(t, scanner, scanned.collector)
	require.Equal(t, scan, scanned.req.GetOperation())
	require.Equal(t, image, scanned.subject())
	inputs := scanned.inputs(t)
	require.Len(t, inputs, 1)
	requireInput(t, presenceOf(image), workloads, local, inputs[0])
	require.JSONEq(t, `{}`, string(scanned.req.GetSettings()))
	require.True(t, proto.Equal(clusterContext, scanned.req.GetContext()))

	scanned.answer(t, sbomOf(image, "openssl"))
	answer := e.stored(t, e.nameOf(scanner, sbom, image))
	require.Nil(t, answer.Cluster)
	require.Equal(t, scanner, answer.Source)
	require.Equal(t, inputsDigest(), answer.Annotations[records.AnnotationInputs],
		"scan's one input, presence, asks nothing again")
	require.Contains(t, answer.Annotations, records.AnnotationFeeds)
	require.Empty(t, answer.Annotations[records.AnnotationFeeds], "the scanner has no feed")

	matched := e.invoker.call(t, 1)
	require.Equal(t, vulnerabilities, matched.collector)
	require.Equal(t, match, matched.req.GetOperation())
	inputs = matched.inputs(t)
	require.Len(t, inputs, 1)
	requireInput(t, sbomOf(image, "openssl"), scanner, "", inputs[0])
	matched.answer(t, vulnerableOf(image))
	matchedAnswer := e.stored(t, e.nameOf(vulnerabilities, vulnerablePackages, image))
	require.Equal(t, inputsDigest(answer.Name+"="+answer.Annotations[records.AnnotationDigest]),
		matchedAnswer.Annotations[records.AnnotationInputs])
	require.Equal(t, "vulnerability-db=2026-12-04", matchedAnswer.Annotations[records.AnnotationFeeds])
	e.requireCalls(t, 2)
}

// An answer replaces its collector's records of its operation's types about its subject: what it holds is written, and
// what it doesn't hold goes. The collector's records about another subject stay.
func TestAnAnswerReplacesTheCollectorsRecordsOfItsTypes(t *testing.T) {
	d := licensing(scannerDeclared())
	d.Capabilities.Produces[0].MaxAge = time.Hour
	e := newEnv(t, collectorOf(scanner, d))
	// An earlier answer about the image, its SBOM stale by now, and one about another image.
	stale := sbomOf(image, "openssl")
	stale.Time = t0.Add(-2 * time.Hour)
	earlier := map[string]string{records.AnnotationInputs: inputsDigest(), records.AnnotationFeeds: ""}
	for _, r := range []collector.Record{stale, licensesOf(image, "MIT"), licensesOf(imageOf(1), "MIT")} {
		_, _, err := e.store.Put(t.Context(), scanner, r, "", earlier)
		require.NoError(t, err)
	}
	e.runs(t, image)
	e.runtime.Ask(sbom, image)

	e.invoker.call(t, 0).answer(t, sbomOf(image, "openssl", "zlib"))

	require.Eventually(t, func() bool {
		_, held := e.get(t, e.nameOf(scanner, licenses, image))
		return !held
	}, wait, poll, "the licenses that the answer doesn't hold stay")
	// The runtime deletes the left-out licenses before it writes the SBOM, so the earlier SBOM may still be held here:
	// wait for the answer's own, the one made now.
	var answer *fleetv1beta1.HubEvidence
	require.Eventually(t, func() bool {
		got, held := e.get(t, e.nameOf(scanner, sbom, image))
		answer = got
		return held && t0.Equal(got.Time.Time)
	}, wait, poll, "the answer's SBOM isn't written")
	require.JSONEq(t, `{"packages": ["openssl", "zlib"]}`, string(answer.Data.Raw))
	_, held := e.get(t, e.nameOf(scanner, licenses, imageOf(1)))
	require.True(t, held, "the licenses of another image go")
	e.requireCalls(t, 1)
}

// An answer that goes, as after a hub lost its store or after someone deleted it, is asked again while its subject has
// a stream record.
func TestAnAnswerThatGoesIsAskedAgain(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()))
	e.runs(t, image)
	e.invoker.call(t, 0).answer(t, sbomOf(image, "openssl"))
	name := e.nameOf(scanner, sbom, image)
	e.stored(t, name)
	e.requireCalls(t, 1)

	require.NoError(t, e.api.Delete(t.Context(), &fleetv1beta1.HubEvidence{ObjectMeta: metav1.ObjectMeta{Name: name}}))

	e.invoker.call(t, 1).answer(t, sbomOf(image, "openssl"))
	e.stored(t, name)
	e.requireCalls(t, 2)
}

// An answer of which a record went, as when someone deleted the SBOM of the scanner's answer on the hub, isn't whole:
// it is asked again while its subject has a stream record, though the answer's other record stays.
func TestAnAnswerThatLostARecordIsAskedAgain(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, licensing(scannerDeclared())))
	e.runs(t, image)
	e.invoker.call(t, 0).answer(t, sbomOf(image, "openssl"), licensesOf(image, "MIT"))
	name := e.nameOf(scanner, sbom, image)
	e.stored(t, name)
	e.stored(t, e.nameOf(scanner, licenses, image))
	e.requireCalls(t, 1)

	require.NoError(t, e.api.Delete(t.Context(), &fleetv1beta1.HubEvidence{ObjectMeta: metav1.ObjectMeta{Name: name}}))

	e.invoker.call(t, 1).answer(t, sbomOf(image, "openssl"), licensesOf(image, "MIT"))
	e.stored(t, name)
	e.requireCalls(t, 2)
}

// An answer torn before a start, as when a lost leadership cut its writes, is asked again once the runtime runs: the
// hub holds the SBOM of one answer and the licenses of the answer before, so that the SBOM names licenses that the hub
// doesn't hold.
func TestATornAnswerFoundAtTheStartIsAskedAgain(t *testing.T) {
	e := envOf(t, collectorOf(scanner, licensing(scannerDeclared())))
	e.runs(t, image)
	before := []collector.Record{sbomOf(image, "openssl"), licensesOf(image, "MIT")}
	after := []collector.Record{sbomOf(image, "openssl", "zlib"), licensesOf(image, "Apache-2.0")}
	for _, written := range []struct {
		record collector.Record
		of     []collector.Record
	}{{after[0], after}, {before[1], before}} {
		stamps := scanned()
		stamps[records.AnnotationAnswer] = answerStamp(written.of...)
		_, _, err := e.store.Put(t.Context(), scanner, written.record, "", stamps)
		require.NoError(t, err)
	}

	e.load(t)

	e.invoker.call(t, 0).answer(t, after...)
	require.Eventually(t, func() bool {
		got, held := e.get(t, e.nameOf(scanner, licenses, image))
		return held && strings.Contains(string(got.Data.Raw), "Apache-2.0")
	}, wait, poll, "the answer isn't written whole")
	e.requireCalls(t, 1)
}

// answerStamp is records.AnnotationAnswer of an answer of rs: type=digest of each, sorted by type, comma-separated.
func answerStamp(rs ...collector.Record) string {
	held := make([]string, len(rs))
	for i, r := range slices.SortedFunc(slices.Values(rs), func(a, b collector.Record) int {
		return strings.Compare(a.Type, b.Type)
	}) {
		held[i] = r.Type + "=" + records.Digest(r)
	}
	return strings.Join(held, ",")
}

// An answer counts only once its stream ended without an error: one cut short stores nothing, not even the record that
// came before the break, and the earlier answer stays.
func TestAnAnswerCutShortStoresNothing(t *testing.T) {
	d := scannerDeclared()
	d.Capabilities.Produces[0].MaxAge = time.Hour
	e := newEnv(t, collectorOf(scanner, d))
	e.runs(t, image)
	e.invoker.call(t, 0).answer(t, sbomOf(image, "openssl"))
	name := e.nameOf(scanner, sbom, image)
	earlier := e.stored(t, name)
	e.waitAnswered(t)
	e.clock.Step(2 * time.Hour) // past the answer's maximum age, which the engine asks again for

	e.runtime.Ask(sbom, image)
	cut := e.invoker.call(t, 1)
	cut.send(t, sbomOf(image, "openssl", "zlib"))
	cut.end(status.Error(codes.Unavailable, "the connection broke"))

	e.waitWhy(t, sbom, image, "scan of scanner failed: Unavailable: the connection broke")
	after, held := e.get(t, name)
	require.True(t, held, "the earlier answer goes")
	require.Equal(t, earlier.ResourceVersion, after.ResourceVersion, "the answer cut short is stored")
}

// An answer that breaks off while it is written leaves no mix of two answers: once a record of it is written, a failure
// deletes the collector's records of the operation's types about the subject, so that they read as missing, and the ask
// is asked again until it writes an answer whole, also while records of it are left, as when the cleanup fails too.
func TestAnAnswerThatBreaksOffWhileWrittenIsMissingNotMixed(t *testing.T) {
	for _, tc := range []struct {
		name         string
		cleanupFails bool
	}{
		{"the cleanup deletes what was written", false},
		{"the cleanup fails too", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := licensing(scannerDeclared())
			d.Capabilities.Produces[0].MaxAge = time.Hour
			e := newEnv(t, collectorOf(scanner, d))
			// An earlier answer, its SBOM stale by now.
			stale := sbomOf(image, "openssl")
			stale.Time = t0.Add(-2 * time.Hour)
			earlier := map[string]string{records.AnnotationInputs: inputsDigest(), records.AnnotationFeeds: ""}
			for _, r := range []collector.Record{stale, licensesOf(image, "MIT")} {
				_, _, err := e.store.Put(t.Context(), scanner, r, "", earlier)
				require.NoError(t, err)
			}
			e.runs(t, image)
			busy := errors.New("the hub API server is busy")
			e.store.failPuts(licenses, busy)
			if tc.cleanupFails {
				e.store.failDeletes(busy)
			}
			e.runtime.Ask(sbom, image)

			e.invoker.call(t, 0).answer(t, sbomOf(image, "openssl", "zlib"), licensesOf(image, "Apache-2.0"))

			e.waitWhy(t, sbom, image, "scan of scanner failed: Unknown: the hub API server is busy")
			if !tc.cleanupFails {
				require.Empty(t, e.from(t, scanner), "a record of either answer stays")
			}
			e.store.failPuts(licenses, nil)
			e.store.failDeletes(nil)
			e.waitRetry(t, time.Minute)
			e.clock.Step(time.Minute)
			e.invoker.call(t, 1).answer(t, sbomOf(image, "openssl", "zlib"), licensesOf(image, "Apache-2.0"))
			require.Eventually(t, func() bool {
				got, held := e.get(t, e.nameOf(scanner, licenses, image))
				return held && strings.Contains(string(got.Data.Raw), "Apache-2.0")
			}, wait, poll, "the answer isn't written whole")
			e.requireCalls(t, 2)
		})
	}
}

// A cancellation of the ask doesn't cut the writes of its answer once they have begun: a Collector that stops being
// Ready while its answer is written gets the answer written whole.
func TestAWriteThatHasBegunIsntCutByACancellation(t *testing.T) {
	c := collectorOf(scanner, licensing(scannerDeclared()))
	e := newEnv(t, c)
	e.runs(t, image)
	release := e.store.hold(t, licenses)
	e.invoker.call(t, 0).answer(t, sbomOf(image, "openssl"), licensesOf(image, "MIT"))
	e.store.waitHeld(t)

	e.runtime.Sync(c.Collector, nil)
	release()

	e.stored(t, e.nameOf(scanner, sbom, image))
	e.stored(t, e.nameOf(scanner, licenses, image))
}

// A Forget that races the write of an answer waits for it, and deletes what it wrote: no answer of a deleted
// Collector stays.
func TestForgetRacingAWriteLeavesNoAnswer(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, licensing(scannerDeclared())))
	e.runs(t, image)
	release := e.store.hold(t, licenses)
	e.invoker.call(t, 0).answer(t, sbomOf(image, "openssl"), licensesOf(image, "MIT"))
	e.store.waitHeld(t)
	forgot := make(chan error, 1)
	go func() { forgot <- e.runtime.Forget(context.Background(), scanner) }()

	require.Never(t, func() bool { return len(forgot) > 0 }, quiet, poll, "Forget returns while the answer is written")
	release()

	select {
	case err := <-forgot:
		require.NoError(t, err)
	case <-time.After(wait):
		t.Fatal("Forget doesn't return")
	}
	require.Empty(t, e.from(t, scanner), "an answer of the forgotten collector stays")
}

// A record that the runtime refuses refuses the whole answer: it is counted under its type, the answer's other records
// aren't stored either, and the ask failed.
func TestARefusedRecordRefusesTheWholeAnswer(t *testing.T) {
	brokenSBOM := sbomOf(image)
	brokenSBOM.Data = json.RawMessage(`{"packages": "many"}`)
	for _, tc := range []struct {
		name   string
		record collector.Record
		why    string
	}{
		{"of a type that the operation doesn't produce", presenceOf(image),
			"UndeclaredType: the record's type isn't one that the operation produces"},
		{"about another subject", sbomOf(imageOf(1), "zlib"),
			"Malformed: the record is about another subject than the operation was asked about"},
		{"that breaks its type's schema", brokenSBOM, "SchemaViolation: the data breaks the schema at /packages (type)"},
		{"the second of its type", licensesOf(image, "Apache-2.0"),
			"Malformed: the record is the answer's second of its type"},
		{"from the future", at(sbomOf(image, "openssl"), t0.Add(time.Hour)),
			"Malformed: the record's time is more than 5 minutes in the future"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := licensing(scannerDeclared())
			d.Capabilities.Produces[0].MaxAge = 24 * time.Hour // the SBOM's, without which any date is taken
			e := newEnv(t, collectorOf(scanner, d))
			e.runs(t, image)

			e.invoker.call(t, 0).answer(t, licensesOf(image, "MIT"), tc.record)

			e.waitWhy(t, sbom, image, "scan of scanner failed: "+tc.why)
			refused := e.runtime.Refused(scanner)
			require.Len(t, refused, 1)
			require.Equal(t, tc.record.Type, refused[0].Type)
			require.EqualValues(t, 1, refused[0].Count)
			require.Equal(t, strings.SplitN(tc.why, ":", 2)[0], refused[0].LastReason)
			require.True(t, t0.Equal(refused[0].LastTime.Time))
			require.Empty(t, e.from(t, scanner), "a record of the answer is stored")
		})
	}
}

// An admin gives the SBOM a maximum age, where the scanner declares none. The scanner's Checker knows only what the
// scanner declares, so an answer that is dated ahead is taken and stored. The hub knows the age: the answer doesn't
// count, nothing that waits for the SBOM goes on, and the ask fails and is asked again after its backoff.
func TestAnAnswerFromTheFutureDoesntCountUnderAnAdminsMaximumAge(t *testing.T) {
	c := collectorOf(scanner, scannerDeclared())
	c.Spec.Produces = []configv1beta1.ProducedTypeOverride{{Type: sbom, MaxAgeSeconds: 86400}}
	e := newEnv(t, c, collectorOf(vulnerabilities, vulnerabilitiesDeclared()))
	e.runtime.Ask(sbom, image)
	e.runs(t, image)

	e.invoker.call(t, 0).answer(t, at(sbomOf(image, "openssl"), t0.Add(time.Hour)))

	e.waitWhy(t, sbom, image, "scan of scanner failed: Internal: the answer is stale on arrival: it holds no fresh "+
		"record of "+sbom)
	e.stored(t, e.nameOf(scanner, sbom, image))
	require.Empty(t, e.runtime.Refused(scanner))
	e.requireCalls(t, 1)
	e.waitRetry(t, time.Minute)
}

// An ask that fails is asked again after a minute, twice as long after each failure that follows, and an hour at most.
func TestAFailedAskIsRetriedFromAMinuteToAnHour(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()))
	e.runs(t, image)

	for i, minutes := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		e.invoker.call(t, i).end(unavailable)
		e.waitRetry(t, minutes*time.Minute)
		e.clock.Step(minutes*time.Minute - time.Millisecond)
		require.Never(t, func() bool { return e.invoker.count() > i+1 }, quiet, poll, "asked again before %s",
			minutes*time.Minute)
		e.clock.Step(time.Millisecond)
		e.invoker.call(t, i+1)
	}
}

// An answer takes at most its operation's timeout: the call's deadline, after which it is DEADLINE_EXCEEDED, stores
// nothing, and says so.
func TestAnAnswerThatTakesTooLongIsDeadlineExceeded(t *testing.T) {
	d := scannerDeclared()
	d.Capabilities.Operations[0].Timeout = time.Second
	e := newEnv(t, collectorOf(scanner, d))
	asked := time.Now()
	e.runs(t, image)

	blocked := e.invoker.call(t, 0) // never answered

	deadline, ok := blocked.ctx.Deadline()
	require.True(t, ok, "the call has no deadline")
	require.False(t, deadline.Before(asked.Add(time.Second)), "a deadline before the operation's timeout")
	require.False(t, deadline.After(time.Now().Add(time.Second)), "a deadline after the operation's timeout")
	e.waitWhy(t, sbom, image, "scan of scanner failed: DeadlineExceeded: context deadline exceeded")
	require.Empty(t, e.from(t, scanner))
}

// A collector is asked at most as often at once as its Collector's maxConcurrentOperations says.
func TestAtMostTheCollectorsConcurrencyRunsAtOnce(t *testing.T) {
	c := collectorOf(scanner, scannerDeclared())
	c.Spec.MaxConcurrentOperations = ptr.To[int32](2)
	e := newEnv(t, c)
	for i := range 5 {
		e.runs(t, imageOf(i))
	}

	e.requireCalls(t, 2)
	for i := range 3 {
		asked := e.invoker.call(t, i)
		asked.answer(t, sbomOf(asked.subject(), "openssl"))
		e.requireCalls(t, 3+i)
	}
}

// RESOURCE_EXHAUSTED halves how often the collector is asked at once, to once at least, and each answer raises it by
// one, up to its Collector's own: 4 when it sets none.
func TestResourceExhaustedAsksLess(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()))
	for i := range 8 {
		e.runs(t, imageOf(i))
	}
	e.requireCalls(t, 4)
	exhausted := status.Error(codes.ResourceExhausted, "the scanner is busy")

	for i := range 4 {
		e.invoker.call(t, i).end(exhausted) // 2, 1, 1 and 1 at once
	}
	e.requireCalls(t, 5)

	answered := e.invoker.call(t, 4)
	answered.answer(t, sbomOf(answered.subject())) // 2 at once
	e.requireCalls(t, 7)
	answered = e.invoker.call(t, 5)
	answered.answer(t, sbomOf(answered.subject())) // 3 at once, of which one image is left
	e.requireCalls(t, 8)
}

// One ask of a collector's operation about a subject runs at a time, also while it waits to be asked again: a change
// of its inputs, and Ask, ask nothing more meanwhile.
func TestOneAskPerSubjectAtATime(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()))
	runs := e.runs(t, image)
	first := e.invoker.call(t, 0)

	runs.Data.Raw = []byte(`{"replicas": 2}`)
	require.NoError(t, e.api.Update(t.Context(), runs))
	e.runtime.Ask(sbom, image)
	e.requireCalls(t, 1)

	first.end(unavailable)
	e.waitRetry(t, time.Minute)
	e.runtime.Ask(sbom, image)
	e.requireCalls(t, 1)

	e.clock.Step(time.Minute)
	e.invoker.call(t, 1)
	e.requireCalls(t, 2)
}

// An input that the hub no longer holds, of which the Hub's index hasn't told yet, is dropped: the ask waits for it,
// rather than start again and again.
func TestAnInputThatWentIsWaitedFor(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()))
	copied, err := records.FleetEvidence(presenceOf(image), workloads, local)
	require.NoError(t, err)

	e.runtime.Observe(copied.Name, &playbook.Record{Name: copied.Name, Source: workloads, Type: presence, Cluster: local,
		Time: t0, Subject: image}) // a record that the hub doesn't hold

	e.waitWhy(t, sbom, image, "scan of scanner waits for "+presence)
	require.Zero(t, e.invoker.count())
}

// An input of a type with a maximum age that is dated ahead, as a cluster whose clock runs ahead gives it, counts as
// missing until the hub's clock is within 5 minutes of its time: the operation is asked at the next heartbeat then.
func TestAnInputFromTheFutureIsWaitedFor(t *testing.T) {
	d := workloadsDeclared()
	d.Capabilities.Produces[0].MaxAge = 24 * time.Hour
	e := newEnv(t, collectorOf(scanner, scannerDeclared()))
	ahead := beatOf(collectorOf(workloads, d), local)
	ahead.Declaration.GraceSeconds = 7200
	e.catalog.Put(ahead, t0)
	copied, err := records.FleetEvidence(at(presenceOf(image), t0.Add(time.Hour)), workloads, local)
	require.NoError(t, err)
	require.NoError(t, e.api.Create(t.Context(), copied))
	require.Never(t, func() bool { return e.invoker.count() > 0 }, quiet, poll, "asked with an input from the future")
	e.waitWhy(t, sbom, image, "scan of scanner waits for "+presence)

	e.clock.Step(55 * time.Minute)
	scans := beatOf(collectorOf(scanner, scannerDeclared()), "")
	scans.Time = e.clock.Now()
	e.catalog.Put(scans, e.clock.Now())
	e.runtime.Beat(scanner, "", e.clock.Now())
	require.Equal(t, image, e.invoker.call(t, 0).subject())
}

// An answer that leaves out a type deletes the earlier record of it before it writes its own: a write that fails after
// the delete leaves the earlier answer missing, not mixed, and a delete that fails leaves the earlier answer whole, so
// that no newer record ever stands beside an older one of the left-out type.
func TestAnAnswerThatLeavesOutATypeIsNeverMixedWithTheEarlierOne(t *testing.T) {
	for _, tc := range []struct {
		name         string
		arm          func(s *faultyStore, err error)
		earlierSBOM  bool // whether the earlier SBOM stays
		leftLicenses bool // whether the earlier licenses stay
	}{
		{"the delete fails", func(s *faultyStore, err error) { s.failDeletes(err) }, true, true},
		{"the write after the delete fails", func(s *faultyStore, err error) { s.failPuts(sbom, err) }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := licensing(scannerDeclared())
			d.Capabilities.Produces[0].MaxAge = time.Hour
			e := newEnv(t, collectorOf(scanner, d))
			e.runs(t, image)
			e.invoker.call(t, 0).answer(t, sbomOf(image, "openssl"), licensesOf(image, "MIT"))
			sbomName, licensesName := e.nameOf(scanner, sbom, image), e.nameOf(scanner, licenses, image)
			earlier := e.stored(t, sbomName)
			e.stored(t, licensesName)
			busy := errors.New("the hub API server is busy")
			tc.arm(e.store, busy)
			e.waitAnswered(t)
			e.clock.Step(2 * time.Hour) // past the answer's maximum age, which the engine asks again for

			e.runtime.Ask(sbom, image)
			e.invoker.call(t, 1).answer(t, sbomOf(image, "openssl", "zlib")) // the licenses left out

			e.waitWhy(t, sbom, image, "scan of scanner failed: Unknown: the hub API server is busy")
			got, held := e.get(t, sbomName)
			require.Equal(t, tc.earlierSBOM, held, "the earlier SBOM")
			if held {
				require.Equal(t, earlier.ResourceVersion, got.ResourceVersion, "the newer SBOM stands beside the earlier licenses")
			}
			_, held = e.get(t, licensesName)
			require.Equal(t, tc.leftLicenses, held, "the earlier licenses")
		})
	}
}

// An answer of an operation asked on request of which a record went, as when someone deleted it, is asked again at
// once, without a run asking for it, so that no run reads the record left of it past a change of its inputs or feeds.
func TestATornOnRequestAnswerIsAskedAgain(t *testing.T) {
	d := reviewerDeclared()
	d.Capabilities.Produces = append(d.Capabilities.Produces,
		collector.EvidenceType{Type: roleNote, Subjects: []schema.GroupKind{roleKind}, MaxAge: time.Hour})
	d.Capabilities.Operations[0].Produces = []string{roleVerdict, roleNote}
	e := newEnv(t, collectorOf(reviewer, d))
	e.runtime.Ask(roleVerdict, admin)
	e.invoker.call(t, 0).answer(t, verdictOf(admin), noteOf(admin))
	note := e.nameOf(reviewer, roleNote, admin)
	e.stored(t, note)
	e.stored(t, e.nameOf(reviewer, roleVerdict, admin))
	e.requireCalls(t, 1)

	require.NoError(t, e.api.Delete(t.Context(), &fleetv1beta1.HubEvidence{ObjectMeta: metav1.ObjectMeta{Name: note}}))

	e.invoker.call(t, 1).answer(t, verdictOf(admin), noteOf(admin))
	e.stored(t, note)
	e.requireCalls(t, 2)
}

// A torn answer of an operation asked on request is asked again only while what is left of it is fresh: once that
// reached its maximum age, a run reads it as stale, so an ask that keeps failing stops, and the upkeep deletes the rest.
func TestATornOnRequestAnswerIsAskedAgainOnlyWhileFresh(t *testing.T) {
	d := reviewerDeclared()
	d.Capabilities.Produces = append(d.Capabilities.Produces,
		collector.EvidenceType{Type: roleNote, Subjects: []schema.GroupKind{roleKind}, MaxAge: time.Hour})
	d.Capabilities.Operations[0].Produces = []string{roleVerdict, roleNote}
	e := newEnv(t, collectorOf(reviewer, d))
	e.runtime.Ask(roleVerdict, admin)
	e.invoker.call(t, 0).answer(t, verdictOf(admin), noteOf(admin))
	verdict, note := e.nameOf(reviewer, roleVerdict, admin), e.nameOf(reviewer, roleNote, admin)
	e.stored(t, note)
	e.stored(t, verdict)
	e.unread.Store(true) // no run reads it, so nothing renews it
	require.NoError(t, e.api.Delete(t.Context(), &fleetv1beta1.HubEvidence{ObjectMeta: metav1.ObjectMeta{Name: note}}))

	e.invoker.call(t, 1).end(status.Error(codes.Unavailable, "the reviewer is down"))
	e.waitWhy(t, roleVerdict, admin, "review of role-reviewer failed: Unavailable: the reviewer is down")
	e.clock.Step(time.Hour) // the verdict's maximum age, past the retry's backoff

	require.Eventually(t, func() bool {
		if _, held := e.get(t, verdict); !held {
			return true
		}
		e.clock.Step(time.Minute) // the upkeep tries again a minute later if the retry still ran when it looked
		return false
	}, wait, poll, "what is left of the answer stays past its maximum age")
	e.requireCalls(t, 2)
}

// noteOf returns the role reviewer's note on the Role subject.
func noteOf(subject playbook.Ref) collector.Record {
	return collector.Record{Type: roleNote, Subject: collector.Ref(subject), Time: t0,
		Data: json.RawMessage(`{"note": "read-only"}`)}
}

// The role reviewer of the tests reviews a Role on request into its verdict, current for an hour.
const (
	reviewer    = "role-reviewer"
	review      = "review"
	roleVerdict = "com.example.role-verdict.v1alpha1"
	// roleNote is a second type of the reviewer, for the tests that need an answer of two records.
	roleNote = "com.example.role-note.v1alpha1"
)

var (
	roleKind = schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "Role"}
	// admin is the Role that the tests have reviewed.
	admin = playbook.Ref{Cluster: local, Group: roleKind.Group, Kind: roleKind.Kind, Namespace: "team-a", Name: "admin"}
)

// reviewerDeclared is what the role reviewer declares.
func reviewerDeclared() *records.Declared {
	return declaredBy(collector.Capabilities{
		Roles:    []collector.Role{collector.RoleHub},
		Produces: []collector.EvidenceType{{Type: roleVerdict, Subjects: []schema.GroupKind{roleKind}, MaxAge: time.Hour}},
		Operations: []collector.Operation{{Name: review, Subject: roleKind, Produces: []string{roleVerdict},
			When: collector.WhenOnRequest}},
	})
}

// verdictOf returns the verdict on the Role subject: fine.
func verdictOf(subject playbook.Ref) collector.Record {
	return collector.Record{Type: roleVerdict, Subject: collector.Ref(subject), Time: t0,
		Data: json.RawMessage(`{"fine": true}`)}
}

// Ask asks the operation that answers a type for a subject of any kind, Kubernetes' included, about the subject as
// given: its answer is the hub's, without a record cluster, about the subject in its cluster.
func TestAskTakesASubjectOfAKubernetesKind(t *testing.T) {
	e := newEnv(t, collectorOf(reviewer, reviewerDeclared()))

	e.runtime.Ask(roleVerdict, admin)

	asked := e.invoker.call(t, 0)
	require.Equal(t, review, asked.req.GetOperation())
	require.Equal(t, admin, asked.subject())
	asked.answer(t, verdictOf(admin))
	answer := e.stored(t, e.nameOf(reviewer, roleVerdict, admin))
	require.Nil(t, answer.Cluster, "the hub's answer names a cluster")
	require.Equal(t, ptr.To(local), answer.Subject.Cluster)
}

// Why says why no record of a type is about a subject: what the operation that answers it waits for, and why that is
// missing; how its last ask failed; or that it hasn't answered yet. A change of it queues the runs that read the type
// about the subject; nothing answers a type that no operation produces.
func TestWhySaysWhatTheAskWaitsFor(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared()))
	require.Empty(t, e.runtime.Why(presence, image), "a stream's type")
	require.Equal(t, "scan of scanner waits for "+presence, e.runtime.Why(sbom, image))
	require.Equal(t, "match of vulnerabilities waits for "+sbom+": scan of scanner waits for "+presence,
		e.runtime.Why(vulnerablePackages, image))

	e.runs(t, image)
	asked := e.invoker.call(t, 0)
	e.waitWhy(t, vulnerablePackages, image, "match of vulnerabilities waits for "+sbom+": scan of scanner hasn't answered yet")
	require.Contains(t, e.queuedKeys(), reading, "a why that changed queues the runs that read it")

	queued := len(e.queuedKeys())
	asked.end(status.Error(codes.NotFound, "manifest unknown"))
	e.waitWhy(t, vulnerablePackages, image,
		"match of vulnerabilities waits for "+sbom+": scan of scanner failed: NotFound: manifest unknown")
	require.Eventually(t, func() bool { return len(e.queuedKeys()) > queued }, wait, poll,
		"a why that changed queues no run")
}

// A collector that isn't Ready isn't asked: Sync without a declaration stops its asks, and once it is Ready again, what
// it is wanted for is asked.
func TestACollectorThatIsntReadyIsntAsked(t *testing.T) {
	c := collectorOf(scanner, scannerDeclared())
	e := newEnv(t, c)
	e.runs(t, image)
	first := e.invoker.call(t, 0)

	e.runtime.Sync(c.Collector, nil)

	select {
	case <-first.ctx.Done():
	case <-time.After(wait):
		t.Fatal("the ask goes on")
	}
	e.runs(t, imageOf(1))
	e.requireCalls(t, 1)

	e.runtime.Sync(c.Collector, c.declared)

	e.requireCalls(t, 3)
}

func TestOperationsAskOnlyHubRoleCollectors(t *testing.T) {
	c := collectorOf(scanner, scannerDeclared())
	c.Spec.Role = configv1beta1.CollectorRoleSpoke
	e := newEnv(t, c)

	e.runs(t, image)

	e.requireCalls(t, 0)
}

// Forget stops the collector's asks, deletes its answers, and forgets what it refused. Its streams' records, which the
// streams runtime deletes, and another collector's answers stay.
func TestForgetDeletesTheCollectorsAnswers(t *testing.T) {
	e := newEnv(t, collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared()))
	e.runs(t, image)
	e.invoker.call(t, 0).answer(t, sbomOf(image, "openssl"))
	e.invoker.call(t, 1).answer(t, vulnerableOf(image))
	matched := e.stored(t, e.nameOf(vulnerabilities, vulnerablePackages, image))
	streamed, _, err := e.store.Put(t.Context(), scanner, sbomOf(imageOf(1), "zlib"), "", nil)
	require.NoError(t, err)
	e.runs(t, imageOf(2))
	e.invoker.call(t, 2).answer(t, sbomOf(imageOf(2)), presenceOf(imageOf(2)))
	require.Eventually(t, func() bool { return len(e.runtime.Refused(scanner)) > 0 }, wait, poll)
	e.runs(t, imageOf(3))
	pending := e.invoker.call(t, 3)

	require.NoError(t, e.runtime.Forget(t.Context(), scanner))

	require.Error(t, pending.ctx.Err(), "the ask goes on")
	require.Equal(t, []string{streamed}, e.from(t, scanner))
	require.Equal(t, []string{matched.Name}, e.from(t, vulnerabilities))
	require.Empty(t, e.runtime.Refused(scanner))
}

// Before the hub has loaded its records, Forget can't tell the collector's answers, and fails, so that the deployer
// tries again; but a cluster that serves no hub API holds none, and its hub never loads: there Forget lets it go.
func TestForgetWaitsForTheHubUnlessItsAPIIsntServed(t *testing.T) {
	_, api := hubAPI(t)
	loading := operations.New(operations.Options{Catalog: catalog.New(), Store: hub.NewStore(api, api)})
	require.Error(t, loading.Forget(t.Context(), scanner))

	unserved := operations.New(operations.Options{Catalog: catalog.New(), Store: unservedStore{}})
	require.NoError(t, unserved.Forget(t.Context(), scanner))
}

// unservedStore is the store of a cluster that serves no hub API.
type unservedStore struct{ streams.Store }

func (unservedStore) Held(context.Context, string) (map[string]string, error) {
	return nil, &meta.NoKindMatchError{GroupKind: fleetv1beta1.SchemeGroupVersion.WithKind("HubEvidence").GroupKind()}
}

// A failure reaches the findings: through the Hub, a playbook on the image whose findings type is the vulnerable
// packages gives the image's own result as an error whose message says why the findings are missing, down to the status
// of the scan that failed.
func TestAFailureNamesItsStatusInTheFindings(t *testing.T) {
	api, invoker, _ := startHub(t, collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, vulnerabilitiesDeclared()))

	invoker.call(t, 0).end(status.Error(codes.NotFound, "manifest unknown"))

	const why = "match of vulnerabilities waits for ch.bedag.vexplain.sbom.v1: scan of scanner failed: " +
		"NotFound: manifest unknown"
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		var list fleetv1beta1.ResultList
		if !assert.NoError(collect, api.List(t.Context(), &list,
			client.MatchingLabels{fleetv1beta1.LabelPlaybook: reading.Playbook})) || !assert.Len(collect, list.Items, 1) {
			return
		}
		own := list.Items[0]
		assert.Equal(collect, fleetv1beta1.OutcomeError, own.Outcome)
		assert.True(collect, strings.HasSuffix(ptr.Deref(own.Message, ""), why), ptr.Deref(own.Message, ""))
	}, wait, 20*time.Millisecond)
}

// A match that fails on every new database doesn't leave an old pass standing: once the record reaches its maximum age,
// the image's own result is an error that says why, and the finding that was known stays.
func TestAPassEndsAtTheMaximumAgeWhileTheMatchFails(t *testing.T) {
	const maxAge = 10 * time.Second
	d := declaredBy(vulnerabilitiesDeclared().Capabilities, olderDB)
	d.Capabilities.Produces[0].MaxAge = maxAge
	api, invoker, rt := startHub(t, collectorOf(scanner, scannerDeclared()), collectorOf(vulnerabilities, d))
	requireResults := func(own fleetv1beta1.Outcome, message string) {
		t.Helper()
		require.EventuallyWithT(t, func(collect *assert.CollectT) {
			var list fleetv1beta1.ResultList
			if !assert.NoError(collect, api.List(t.Context(), &list,
				client.MatchingLabels{fleetv1beta1.LabelPlaybook: reading.Playbook})) || !assert.Len(collect, list.Items, 2) {
				return
			}
			for _, r := range list.Items {
				if r.Finding == nil {
					assert.Equal(collect, own, r.Outcome)
					assert.Contains(collect, ptr.Deref(r.Message, ""), message)
					continue
				}
				assert.Equal(collect, "CVE-2026-1111", r.Finding["vulnerabilityID"])
				assert.Equal(collect, fleetv1beta1.OutcomeFail, r.Outcome)
			}
		}, wait, poll)
	}

	invoker.call(t, 0).answer(t, sbomOf(image, "openssl"))
	matched := at(vulnerableOf(image), time.Now().Truncate(time.Second))
	matched.CoveragePercent = ptr.To[int32](100)
	matched.Data = json.RawMessage(`{"vulnerabilities": [{"vulnerabilityID": "CVE-2026-1111", "packageID": "pkg-a"}]}`)
	invoker.call(t, 1).answer(t, matched)
	requireResults(fleetv1beta1.OutcomePass, "")

	rt.Feed(vulnerabilities, newerDB, nil)
	invoker.call(t, 2).end(status.Error(codes.DeadlineExceeded, "too slow"))

	requireResults(fleetv1beta1.OutcomeError, "past its maximum age of 10s: match of vulnerabilities failed: DeadlineExceeded: too slow")
	require.False(t, time.Now().Before(matched.Time.Add(maxAge)), "the record counts until its maximum age")
}

// startHub starts the Hub and the runtime on the real clock, with the playbook imageReview, for an image that runs and
// the collectors scanning and matching.
func startHub(t *testing.T, scanning, matching hubCollector) (client.WithWatch, *fakeInvoker, *operations.Runtime) {
	t.Helper()
	config, api := hubAPI(t)
	copied, err := records.FleetEvidence(presenceOf(image), workloads, local)
	require.NoError(t, err)
	require.NoError(t, api.Create(t.Context(), copied))
	for _, h := range []*fleetv1alpha1.CollectorHeartbeat{
		heartbeat(collectorOf(workloads, workloadsDeclared()), local, time.Now()),
		heartbeat(scanning, "", time.Now()), heartbeat(matching, "", time.Now()),
	} {
		require.NoError(t, api.Create(t.Context(), h))
	}
	invoker := &fakeInvoker{}
	mgr := newManager(t, config)
	var rt *operations.Runtime
	h := hub.New(mgr, hub.Options{
		Places:  playbooktest.Places{},
		Observe: func(name string, r *playbook.Record) { rt.Observe(name, r) },
		Beat:    func(source, cluster string, at time.Time) { rt.Beat(source, cluster, at) },
		Ask:     func(evidenceType string, subject playbook.Ref) { rt.Ask(evidenceType, subject) },
		Why:     func(evidenceType string, about playbook.Ref) string { return rt.Why(evidenceType, about) },
	})
	rt = operations.New(operations.Options{
		Pool: invoker, Catalog: h.Catalog(), Bodies: hub.NewBodies(api), Store: hub.NewStore(api, api),
		Collectors: collectorsOf(t, scanning, matching),
		Context:    func(context.Context) (*collectorv1beta1.Context, error) { return clusterContext, nil },
		Readers:    h.Readers, Queue: h.Queue,
	})
	for _, c := range []hubCollector{scanning, matching} {
		rt.Sync(c.Collector, c.declared)
	}
	require.NoError(t, mgr.Add(h))
	require.NoError(t, mgr.Add(rt))
	run(t, mgr)
	require.Eventually(t, h.Catalog().Synced, wait, poll)
	plan, err := playbook.Compile(imageReview(), playbooktest.Rules(), h.Catalog(), h.CatalogGeneration(),
		playbooktest.NewKinds())
	require.NoError(t, err)
	require.True(t, plan.Readiness().Ready, plan.Readiness().Message)
	h.SetPlan(plan)
	return api, invoker, rt
}

// imageReview is a playbook on the images, whose findings are their vulnerable packages, reported on the Deployments
// that run them.
func imageReview() *configv1beta1.Playbook {
	return &configv1beta1.Playbook{
		ObjectMeta: metav1.ObjectMeta{Name: reading.Playbook, UID: "image-review-uid"},
		Spec: configv1beta1.PlaybookSpec{
			Subject: playbooktest.APIKind(imageKind),
			Report:  []configv1beta1.GroupKind{playbooktest.APIKind(deploymentKind)},
			Findings: &configv1beta1.PlaybookFindings{
				Type: vulnerablePackages, Each: "vulnerabilities", Key: []string{"vulnerabilityID", "packageID"},
			},
			Rules: []configv1beta1.PlaybookRule{{Rule: playbooktest.Affected}},
		},
	}
}

// newManager returns a manager on the hub API server of config, with client-go's kinds, the config group's and the
// fleet group's, and neither leader election, metrics nor probes.
func newManager(t *testing.T, config *rest.Config) ctrl.Manager {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	require.NoError(t, configv1beta1.AddToScheme(scheme))
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	require.NoError(t, fleetv1beta1.AddToScheme(scheme))
	mgr, err := ctrl.NewManager(config, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
	require.NoError(t, err)
	return mgr
}

// run runs mgr until the test ends.
func run(t *testing.T, mgr ctrl.Manager) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- mgr.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-stopped)
	})
}
