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

package conformance_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"k8s.io/apimachinery/pkg/runtime/schema"

	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/conformance"
)

const (
	collectorName    = "hello"
	collectorVersion = "1.2.3"
	clusterA         = "cluster-a"
	// typeHello is what the collector produces, and the operation too. typeOther is a second type that the
	// collector produces and the operation doesn't. typeInput is what the operation consumes, and
	// typeUndeclared is none of them.
	typeHello      = "com.example.hello.v1alpha1"
	typeOther      = "com.example.other.v1alpha1"
	typeInput      = "com.example.input.v1alpha1"
	typeUndeclared = "com.example.undeclared.v1alpha1"
	operationGreet = "greet"
	scheduleName   = "refresh"
	apiVersion     = "v1beta1"

	helloSchema    = `{"type": "object", "properties": {"greeting": {"type": "string"}}, "required": ["greeting"]}`
	settingsSchema = `{
		"type": "object",
		"properties": {"greeting": {"type": "string", "minLength": 1}},
		"additionalProperties": false
	}`
	validSettings = `{"greeting": "hello"}`
	// brokenSettings break settingsSchema.
	brokenSettings = `{"greeting": ""}`
	// refusedSettings pass the schema, and a collector's own check refuses them.
	refusedSettings = `{"greeting": "goodbye"}`

	// initialWait and fireWait are the limits of the suite in these tests: initial events that never end, or a
	// Fire that never answers, fail within seconds. bookmarkWait is how long the suite waits for a bookmark.
	initialWait  = 2 * time.Second
	fireWait     = time.Second
	invokeWait   = time.Second
	bookmarkWait = 500 * time.Millisecond
	// bookmarkEvery is how often the collectors of these tests send a bookmark.
	bookmarkEvery = 50 * time.Millisecond
	bufferSize    = 1 << 20
	wait          = 10 * time.Second
)

// The names of the checks, as the suite reports them: the group and the check, joined by a slash, as the names of
// subtests are. The tests serve collectors that take the hub role alone, unless one says otherwise.
const (
	checkDial        = "Dial"
	checkInfo        = "GetInfo/has a name, a version and v1beta1"
	checkFeeds       = "GetInfo/every feed has a name and a version"
	checkAnswers     = "GetCapabilities/answers"
	checkDeclaration = "GetCapabilities/CapabilitiesOf accepts the declaration"
	checkSchema      = "GetCapabilities/the settings schema compiles"
	checkAccepted    = "Settings/the settings are accepted"
	checkRefused     = "Settings/InvalidSettings are refused"
	checkOrder       = "Watch/hub/sends only ADDED before initial_events_end"
	checkEnd         = "Watch/hub/reaches initial_events_end in time"
	checkDeclared    = "Watch/hub/every record is of a declared type"
	checkValid       = "Watch/hub/every record is valid"
	checkData        = "Watch/hub/every record's data validates against its type's schema"
	checkBookmark    = "Watch/hub/a bookmark follows the initial events in time"
	checkAgain       = "Watch/hub/a second Watch starts over"
	checkInvoke      = "Invoke/greet"
	checkFireEach    = "Fire/refresh"
	checkFireUnknown = "Fire/an undeclared schedule is refused with InvalidArgument"
)

// goodChecks are the checks that run against a collector that takes the hub role, watches, has an operation and a
// schedule, when the target has settings that must be refused and an invocation, in the order that they run.
var goodChecks = []string{
	checkDial,
	"GetInfo", checkInfo, checkFeeds,
	"GetCapabilities", checkAnswers, checkDeclaration, checkSchema,
	"Settings", checkAccepted, checkRefused,
	"Watch", "Watch/hub", checkOrder, checkEnd, checkDeclared, checkValid, checkData, checkBookmark, checkAgain,
	"Invoke", checkInvoke,
	"Fire", checkFireEach, checkFireUnknown,
}

// observed is when the tests' records were observed.
var observed = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

// The kind, with its group, and the namespace that the tests' records are about.
const (
	appsGroup      = "apps"
	kindDeployment = "Deployment"
	namespaceA     = "team-a"
	aboutSettings  = "settings"
)

var deployment = schema.GroupKind{Group: appsGroup, Kind: kindDeployment}

// web is what the tests' records are about.
var web = collector.Ref{Group: appsGroup, Kind: kindDeployment, Namespace: namespaceA, Name: "web"}

// record is what a recorder keeps, and its recorders share.
type record struct {
	mu       sync.Mutex
	ran      []string
	failures []failure
}

// failure is one report of a failure: the check that made it, and its text.
type failure struct{ check, message string }

// recorder is a Reporter that keeps what the suite reports, so that a test can say which checks ran, and which
// failed with what. As testing.T does, it runs each check in a goroutine of its own, so that Fatalf ends that
// check and not the test. A failure marks the groups above the check as failed, as it does there.
type recorder struct {
	record *record
	path   string
	failed bool
}

func newRecorder() *recorder { return &recorder{record: &record{}} }

func (r *recorder) Helper() {}

func (r *recorder) Errorf(format string, args ...any) {
	r.failed = true
	r.record.mu.Lock()
	defer r.record.mu.Unlock()
	r.record.failures = append(r.record.failures, failure{check: r.path, message: fmt.Sprintf(format, args...)})
}

func (r *recorder) Fatalf(format string, args ...any) {
	r.Errorf(format, args...)
	runtime.Goexit()
}

func (r *recorder) Run(name string, f func(conformance.Reporter)) bool {
	child := &recorder{record: r.record, path: path.Join(r.path, name)}
	r.record.mu.Lock()
	r.record.ran = append(r.record.ran, child.path)
	r.record.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f(child)
	}()
	<-done
	if child.failed {
		r.failed = true
	}
	return !child.failed
}

// ran returns the names of the checks that ran, groups included, in the order that they started.
func (r *recorder) ran() []string { return r.record.ran }

// failedChecks returns the names of the checks that reported a failure, each once, in the order of their first.
func (r *recorder) failedChecks() []string {
	var checks []string
	for _, f := range r.record.failures {
		if !slices.Contains(checks, f.check) {
			checks = append(checks, f.check)
		}
	}
	return checks
}

// messages returns everything that a check reported, as one text.
func (r *recorder) messages(check string) string {
	var text []string
	for _, f := range r.record.failures {
		if f.check == check {
			text = append(text, f.message)
		}
	}
	return strings.Join(text, "\n")
}

// run runs the suite against target with a recorder, and the short limits of these tests.
func run(t *testing.T, target conformance.Target) *recorder {
	t.Helper()
	rec := newRecorder()
	conformance.RunWithin(rec, target, initialWait, fireWait, invokeWait)
	return rec
}

// requireFailed checks that exactly one check failed, and that what it reported says why.
func requireFailed(t *testing.T, rec *recorder, check, why string) {
	t.Helper()
	require.Equal(t, []string{check}, rec.failedChecks(), "the checks that failed")
	require.Contains(t, rec.messages(check), why)
}

// requirePassed checks that no check failed, and that the checks named ran: a suite that runs nothing fails
// nothing.
func requirePassed(t *testing.T, rec *recorder, ran ...string) {
	t.Helper()
	require.Empty(t, rec.failedChecks(), "the checks that failed")
	for _, check := range ran {
		require.Contains(t, rec.ran(), check)
	}
}

// dialer is Target.Dial.
type dialer = func(ctx context.Context) (*grpc.ClientConn, error)

// dialerFor returns a Dial that connects to the server on listener, without TLS.
func dialerFor(listener *bufconn.Listener) dialer {
	return func(context.Context) (*grpc.ClientConn, error) {
		return grpc.NewClient("passthrough:///bufconn",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return listener.DialContext(ctx)
			}),
			grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
}

// serve runs the SDK's server for c until the test ends, as the collectors that people write run, and returns
// the Dial that reaches it. A stream sends a bookmark every interval.
func serve(t *testing.T, c collector.Collector, interval time.Duration) dialer {
	t.Helper()
	listener := bufconn.Listen(bufferSize)
	health, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- collector.Serve(ctx, c, collector.Options{
			Insecure: true, GRPCListener: listener, HealthListener: health, BookmarkInterval: interval,
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			assert.NoError(t, err, "Serve returns nil once its context ends")
		case <-time.After(wait):
			t.Error("Serve didn't return after its context ended")
		}
	})
	return dialerFor(listener)
}

// greeting is the data of a greeting. The schema of the collector's type wants a string.
func greeting(value any) json.RawMessage {
	data, _ := json.Marshal(map[string]any{"greeting": value})
	return data
}

// newRecord returns a valid record of recordType about the subject, with a greeting as its data.
func newRecord(recordType string, about collector.Ref) collector.Record {
	return collector.Record{Type: recordType, Subject: about, Time: observed, Data: greeting("hello")}
}

// testContext is what a target tells the collector about its cluster.
func testContext() collector.Context {
	return collector.Context{Cluster: clusterA, OperatorNamespace: "vexplain-system"}
}

// good is a collector that conforms, written as people write them, on the SDK: it watches, has one operation and
// one schedule, and checks its settings. Its operation keeps the inputs that it gets.
type good struct {
	mu     sync.Mutex
	inputs [][]collector.Input
}

func (g *good) Info() collector.Info {
	return collector.Info{Name: collectorName, Version: collectorVersion}
}

func (g *good) Capabilities() collector.Capabilities {
	return collector.Capabilities{
		Roles: []collector.Role{collector.RoleSpoke, collector.RoleHub},
		Produces: []collector.EvidenceType{{
			Type: typeHello, Subjects: []schema.GroupKind{deployment}, Schema: []byte(helloSchema), MaxAge: time.Hour,
		}},
		Watches: true,
		Operations: []collector.Operation{{
			Name:     operationGreet,
			Subject:  deployment,
			Produces: []string{typeHello},
			Consumes: []collector.Consumed{{Type: typeInput}},
			When:     collector.WhenOnRequest,
		}},
		Schedules:      []collector.Schedule{{Name: scheduleName, Cron: "0 */6 * * *"}},
		SettingsSchema: []byte(settingsSchema),
	}
}

func (g *good) Watch(ctx context.Context, _ collector.WatchRequest, sink collector.Sink) error {
	if err := sink.Put(newRecord(typeHello, web)); err != nil {
		return err
	}
	if err := sink.Synced(); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

// Invoke greets the subject when it gets an input, and else fails with a status.
func (g *good) Invoke(_ context.Context, req collector.InvokeRequest) ([]collector.Record, error) {
	g.mu.Lock()
	g.inputs = append(g.inputs, req.Inputs)
	g.mu.Unlock()
	if len(req.Inputs) == 0 {
		return nil, status.Error(codes.FailedPrecondition, "the operation needs an input")
	}
	return []collector.Record{newRecord(typeHello, req.Subject)}, nil
}

func (g *good) Fire(context.Context, collector.FireRequest) error { return nil }

func (g *good) ValidateSettings(settings json.RawMessage) []string {
	if strings.Contains(string(settings), "goodbye") {
		return []string{"greeting: the collector only says hello"}
	}
	return nil
}

// received returns the inputs of each call of the operation.
func (g *good) received() [][]collector.Input {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.inputs)
}

// input is what vexplain would hand the operation: a record of typeInput about the subject, with its source and
// cluster.
func input() collector.Input {
	return collector.Input{Record: newRecord(typeInput, web), Source: "hello", Cluster: clusterA}
}

// inputs are what the invocations of these tests give the operation.
func inputs() []collector.Input { return []collector.Input{input()} }

// goodTarget serves g, and returns a target that gives the collector everything to check: settings, settings
// that it must refuse, and one invocation with an input.
func goodTarget(t *testing.T, g *good) conformance.Target {
	t.Helper()
	return conformance.Target{
		Dial:            serve(t, g, bookmarkEvery),
		Settings:        json.RawMessage(validSettings),
		InvalidSettings: json.RawMessage(brokenSettings),
		Context:         testContext(),
		Invocations:     []conformance.Invocation{{Operation: operationGreet, Subject: web, Inputs: inputs()}},
		BookmarkWithin:  bookmarkWait,
	}
}

func TestRunPassesACollectorThatConforms(t *testing.T) {
	g := &good{}

	rec := newRecorder()
	conformance.RunWith(rec, goodTarget(t, g))

	require.Empty(t, rec.failedChecks(), "the checks that failed")
	require.Contains(t, rec.ran(), "Watch/spoke", "a collector that takes both roles is watched for each")
	require.Equal(t, [][]collector.Input{{input()}}, g.received(), "the operation gets the invocation's inputs")
}

func TestRunTakesTestingTAsAReporter(t *testing.T) {
	conformance.Run(t, goodTarget(t, &good{}))
}

func TestRunChecksOnlyWhatTheTargetAsksFor(t *testing.T) {
	target := goodTarget(t, &good{})
	target.InvalidSettings, target.Invocations = nil, nil

	rec := run(t, target)

	requirePassed(t, rec, checkOrder)
	require.NotContains(t, rec.ran(), checkRefused)
	require.NotContains(t, rec.ran(), "Invoke")
}

func TestAnAnswerThatIsAStatusConforms(t *testing.T) {
	g := &good{}
	target := goodTarget(t, g)
	target.Invocations[0].Inputs = nil // the operation then fails with FailedPrecondition

	rec := run(t, target)

	requirePassed(t, rec, checkInvoke)
	require.Len(t, g.received(), 1)
	require.Empty(t, g.received()[0], "the operation got no inputs, and answered with a status")
}

func TestACollectorWithoutBookmarksFailsTheBookmarkCheck(t *testing.T) {
	target := goodTarget(t, &good{})
	target.Dial = serve(t, &good{}, time.Hour) // the SDK's bookmarks come once an hour

	rec := run(t, target)

	require.ElementsMatch(t, []string{checkBookmark, "Watch/spoke/a bookmark follows the initial events in time"},
		rec.failedChecks())
	require.Contains(t, rec.messages(checkBookmark), "BOOKMARK")
}

// watchStream and invokeStream are the server side of the two streams.
type (
	watchStream  = grpc.ServerStreamingServer[collectorv1beta1.WatchResponse]
	invokeStream = grpc.ServerStreamingServer[collectorv1beta1.InvokeResponse]
)

// watchFunc is a collector's Watch. call counts the Watches that the collector has had, from 1.
type watchFunc func(call int, stream watchStream) error

// invokeFunc is a collector's Invoke.
type invokeFunc func(req *collectorv1beta1.InvokeRequest, stream invokeStream) error

// fake speaks the collector API itself, and not through the SDK's server, so that it can break the contract that
// the server keeps for every collector that uses it. A collector in any other language could. It conforms until a
// test changes one of its parts.
type fake struct {
	collectorv1beta1.UnimplementedIdentityServer
	collectorv1beta1.UnimplementedEvidenceServer
	info     *collectorv1beta1.GetInfoResponse
	caps     *collectorv1beta1.GetCapabilitiesResponse
	capsErr  error // what GetCapabilities answers instead of caps, when it is set
	problems func(settings []byte) ([]string, error)
	watch    watchFunc
	invoke   invokeFunc
	fire     func(ctx context.Context, req *collectorv1beta1.FireRequest) error

	mu      sync.Mutex
	watches int
}

func (f *fake) GetInfo(context.Context, *collectorv1beta1.GetInfoRequest) (*collectorv1beta1.GetInfoResponse, error) {
	return f.info, nil
}

func (f *fake) GetCapabilities(context.Context, *collectorv1beta1.GetCapabilitiesRequest) (
	*collectorv1beta1.GetCapabilitiesResponse, error) {
	return f.caps, f.capsErr
}

func (f *fake) ValidateSettings(_ context.Context, req *collectorv1beta1.ValidateSettingsRequest) (
	*collectorv1beta1.ValidateSettingsResponse, error) {
	problems, err := f.problems(req.GetSettings())
	return &collectorv1beta1.ValidateSettingsResponse{Problems: problems}, err
}

func (f *fake) Watch(_ *collectorv1beta1.WatchRequest, stream watchStream) error {
	f.mu.Lock()
	f.watches++
	call := f.watches
	f.mu.Unlock()
	return f.watch(call, stream)
}

func (f *fake) Invoke(req *collectorv1beta1.InvokeRequest, stream invokeStream) error {
	return f.invoke(req, stream)
}

func (f *fake) Fire(ctx context.Context, req *collectorv1beta1.FireRequest) (*collectorv1beta1.FireResponse, error) {
	return &collectorv1beta1.FireResponse{}, f.fire(ctx, req)
}

func groupKind(gk schema.GroupKind) *collectorv1beta1.GroupKind {
	return &collectorv1beta1.GroupKind{Group: gk.Group, Kind: gk.Kind}
}

// goodCaps are the capabilities of a collector that conforms: it takes the hub role, produces typeHello and
// typeOther, watches, has a schedule, and has an operation that consumes typeInput and produces typeHello.
func goodCaps() *collectorv1beta1.GetCapabilitiesResponse {
	return &collectorv1beta1.GetCapabilitiesResponse{
		Roles: []collectorv1beta1.Role{collectorv1beta1.Role_ROLE_HUB},
		Produces: []*collectorv1beta1.EvidenceType{
			{Type: typeHello, Subjects: []*collectorv1beta1.GroupKind{groupKind(deployment)}, Schema: []byte(helloSchema),
				MaxAgeSeconds: 3600},
			{Type: typeOther, Subjects: []*collectorv1beta1.GroupKind{groupKind(deployment)}, Schema: []byte(helloSchema)},
		},
		Watches: true,
		Operations: []*collectorv1beta1.Operation{{
			Name:     operationGreet,
			Subject:  groupKind(deployment),
			Produces: []string{typeHello},
			Consumes: []*collectorv1beta1.ConsumedType{{Type: typeInput}},
			When:     collectorv1beta1.When_WHEN_ON_REQUEST,
		}},
		Schedules:      []*collectorv1beta1.Schedule{{Name: scheduleName, Cron: "0 */6 * * *"}},
		SettingsSchema: []byte(settingsSchema),
	}
}

// newFake returns a fake that conforms: its stream sends one record, ends the initial events and then a bookmark
// every so often, its operation answers with one record, and it answers Fire at once.
func newFake() *fake {
	return &fake{
		info: &collectorv1beta1.GetInfoResponse{
			Name: collectorName, Version: collectorVersion, ApiVersions: []string{apiVersion},
		},
		caps:     goodCaps(),
		problems: func([]byte) ([]string, error) { return nil, nil },
		watch:    plan(added(newRecord(typeHello, web)), initialEnd(), bookmarks()),
		invoke:   answer(newRecord(typeHello, web)),
		fire:     refusesUnknown(scheduleName),
	}
}

// refusesUnknown is a Fire that does what a collector must: it answers for the schedules that it declares, and
// refuses any other name with InvalidArgument.
func refusesUnknown(declared ...string) func(context.Context, *collectorv1beta1.FireRequest) error {
	return func(_ context.Context, req *collectorv1beta1.FireRequest) error {
		if slices.Contains(declared, req.GetSchedule()) {
			return nil
		}
		return status.Errorf(codes.InvalidArgument, "no schedule %q", req.GetSchedule())
	}
}

// serveRaw serves f on its own gRPC server until the test ends, and returns the Dial that reaches it.
func serveRaw(t *testing.T, f *fake) dialer {
	t.Helper()
	listener := bufconn.Listen(bufferSize)
	server := grpc.NewServer()
	collectorv1beta1.RegisterIdentityServer(server, f)
	collectorv1beta1.RegisterEvidenceServer(server, f)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return dialerFor(listener)
}

// baseTarget is a target with settings and a context, and with no invocation or settings to refuse. It has no
// Dial: a test serves the collector once it has changed it.
func baseTarget() conformance.Target {
	return conformance.Target{
		Settings: json.RawMessage(validSettings), Context: testContext(), BookmarkWithin: bookmarkWait,
	}
}

// rawTarget serves f and returns a base target that reaches it.
func rawTarget(t *testing.T, f *fake) conformance.Target {
	t.Helper()
	target := baseTarget()
	target.Dial = serveRaw(t, f)
	return target
}

type watchItem = *collectorv1beta1.WatchResponse

func wireOf(r collector.Record) *collectorv1beta1.Record {
	p, err := r.Proto()
	if err != nil {
		panic(err)
	}
	return p
}

func eventOf(kind collectorv1beta1.EventType, r *collectorv1beta1.Record, end bool) watchItem {
	return &collectorv1beta1.WatchResponse{Item: &collectorv1beta1.WatchResponse_Event{
		Event: &collectorv1beta1.WatchEvent{Type: kind, Record: r, InitialEventsEnd: end},
	}}
}

func added(r collector.Record) watchItem {
	return eventOf(collectorv1beta1.EventType_EVENT_TYPE_ADDED, wireOf(r), false)
}

func modified(r collector.Record) watchItem {
	return eventOf(collectorv1beta1.EventType_EVENT_TYPE_MODIFIED, wireOf(r), false)
}

func deleted(recordType string, about collector.Ref) watchItem {
	return eventOf(collectorv1beta1.EventType_EVENT_TYPE_DELETED,
		&collectorv1beta1.Record{Type: recordType, Subject: &collectorv1beta1.ObjectReference{
			Group: about.Group, Kind: about.Kind, Namespace: about.Namespace, Name: about.Name}}, false)
}

func initialEnd() watchItem {
	return eventOf(collectorv1beta1.EventType_EVENT_TYPE_BOOKMARK, nil, true)
}

func bookmark() watchItem {
	return eventOf(collectorv1beta1.EventType_EVENT_TYPE_BOOKMARK, nil, false)
}

func feedChange() watchItem {
	return &collectorv1beta1.WatchResponse{Item: &collectorv1beta1.WatchResponse_FeedChange{
		FeedChange: &collectorv1beta1.FeedChange{Feed: &collectorv1beta1.Feed{Name: "db", Version: "1"}},
	}}
}

// bookmarks marks the end of a plan's items: what follows is a bookmark every bookmarkEvery.
func bookmarks() watchItem { return nil }

// plan is a Watch that sends the items, and then a bookmark every bookmarkEvery until the stream ends. The item
// bookmarks() stands for those: without it, the stream stays quiet.
func plan(items ...watchItem) watchFunc {
	return func(_ int, stream watchStream) error {
		live := false
		for _, item := range items {
			if item == nil {
				live = true
				continue
			}
			if err := stream.Send(item); err != nil {
				return err
			}
		}
		ticker := time.NewTicker(bookmarkEvery)
		defer ticker.Stop()
		for {
			select {
			case <-stream.Context().Done():
				return stream.Context().Err()
			case <-ticker.C:
				if live {
					if err := stream.Send(bookmark()); err != nil {
						return err
					}
				}
			}
		}
	}
}

// ends is a Watch that sends the items and then ends the stream, which is not what a Watch does.
func ends(items ...watchItem) watchFunc {
	return func(_ int, stream watchStream) error {
		for _, item := range items {
			if err := stream.Send(item); err != nil {
				return err
			}
		}
		return nil
	}
}

// answer is an Invoke that sends the records.
func answer(records ...collector.Record) invokeFunc {
	return func(_ *collectorv1beta1.InvokeRequest, stream invokeStream) error {
		for _, r := range records {
			if err := stream.Send(&collectorv1beta1.InvokeResponse{Record: wireOf(r)}); err != nil {
				return err
			}
		}
		return nil
	}
}

func TestAFakeThatConformsPasses(t *testing.T) {
	target := rawTarget(t, newFake())
	target.InvalidSettings = json.RawMessage(brokenSettings)
	target.Invocations = []conformance.Invocation{{Operation: operationGreet, Subject: web, Inputs: inputs()}}

	rec := run(t, target)

	require.Empty(t, rec.failedChecks())
	require.Equal(t, goodChecks, rec.ran())
}

func TestEachBreakOfTheContractFailsOneNamedCheck(t *testing.T) {
	other := collector.Ref{Group: appsGroup, Kind: kindDeployment, Namespace: namespaceA, Name: "api"}
	tests := []struct {
		name   string
		change func(f *fake, target *conformance.Target)
		check  string
		why    string
		// second says that the test changes the second Watch itself. Otherwise the change is for the first
		// Watch alone, and the second conforms.
		second bool
	}{
		{
			name:   "no v1beta1 in GetInfo",
			change: func(f *fake, _ *conformance.Target) { f.info.ApiVersions = []string{"v1alpha1"} },
			check:  checkInfo,
			why:    apiVersion,
		},
		{
			name: "a feed without a version",
			change: func(f *fake, _ *conformance.Target) {
				f.info.Feeds = []*collectorv1beta1.Feed{{Name: "db"}}
			},
			check: checkFeeds,
			why:   "db",
		},
		{
			name: "no initial_events_end within the time",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(added(newRecord(typeHello, web)))
			},
			check: checkEnd,
			why:   "initial_events_end",
		},
		{
			name: "a stream that ends before initial_events_end",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = ends(added(newRecord(typeHello, web)))
			},
			check: checkEnd,
			why:   "ended",
		},
		{
			name: "a stream that fails before initial_events_end",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = func(_ int, stream watchStream) error {
					_ = stream.Send(added(newRecord(typeHello, web)))
					return status.Error(codes.Internal, "the source is gone")
				}
			},
			check: checkEnd,
			why:   codes.Internal.String(),
		},
		{
			name: "a Watch that the collector refuses",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = func(int, watchStream) error { return status.Error(codes.InvalidArgument, "no") }
			},
			check: checkEnd,
			why:   codes.InvalidArgument.String(),
		},
		{
			name: "a record of an undeclared type",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(added(newRecord(typeUndeclared, web)), initialEnd(), bookmarks())
			},
			check: checkDeclared,
			why:   typeUndeclared,
		},
		{
			name: "data that fails the schema",
			change: func(f *fake, _ *conformance.Target) {
				bad := newRecord(typeHello, web)
				bad.Data = greeting(5)
				f.watch = plan(added(bad), initialEnd(), bookmarks())
			},
			check: checkData,
			why:   "/greeting",
		},
		{
			name: "a record without a time",
			change: func(f *fake, _ *conformance.Target) {
				bad := newRecord(typeHello, web)
				bad.Time = time.Time{}
				f.watch = plan(added(bad), initialEnd(), bookmarks())
			},
			check: checkValid,
			why:   "no time",
		},
		{
			name: "a record from the future",
			change: func(f *fake, _ *conformance.Target) {
				bad := newRecord(typeHello, web)
				bad.Time = time.Now().Add(time.Hour)
				f.watch = plan(added(bad), initialEnd(), bookmarks())
			},
			check: checkValid,
			why:   "future",
		},
		{
			name: "a record about a kind that the type isn't about",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(added(newRecord(typeHello, collector.Ref{Kind: "Namespace", Name: namespaceA})),
					initialEnd(), bookmarks())
			},
			check: checkValid,
			why:   "subject",
		},
		{
			name: "a MODIFIED for a record that the stream doesn't carry",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(modified(newRecord(typeHello, web)), initialEnd(), bookmarks())
			},
			check: checkOrder,
			why:   "MODIFIED",
		},
		{
			name: "a DELETED for a record that the stream doesn't carry",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(deleted(typeHello, web), initialEnd(), bookmarks())
			},
			check: checkOrder,
			why:   "DELETED",
		},
		{
			name: "a bookmark inside the initial events",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(added(newRecord(typeHello, web)), bookmark(), initialEnd(), bookmarks())
			},
			check: checkOrder,
			why:   "BOOKMARK",
		},
		{
			name: "a feed change inside the initial events",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(feedChange(), initialEnd(), bookmarks())
			},
			check: checkOrder,
			why:   "feed change",
		},
		{
			name: "no bookmark after the initial events",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(added(newRecord(typeHello, web)), initialEnd())
			},
			check: checkBookmark,
			why:   "BOOKMARK",
		},
		{
			name: "an item that is neither an event nor a feed change inside the initial events",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(&collectorv1beta1.WatchResponse{}, initialEnd(), bookmarks())
			},
			check: checkOrder,
			why:   "neither an event nor a feed change",
		},
		{
			name: "an event of an unknown type after the initial events",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(initialEnd(), eventOf(99, nil, false), bookmarks())
			},
			check: checkBookmark,
			why:   "of the type 99",
		},
		{
			name: "an event without a type after the initial events",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(initialEnd(), eventOf(0, nil, false), bookmarks())
			},
			check: checkBookmark,
			why:   "without a type",
		},
		{
			name: "an item that is neither an event nor a feed change after the initial events",
			change: func(f *fake, _ *conformance.Target) {
				f.watch = plan(initialEnd(), &collectorv1beta1.WatchResponse{}, bookmarks())
			},
			check: checkBookmark,
			why:   "neither an event nor a feed change",
		},
		{
			name: "a second Watch that doesn't start over",
			change: func(f *fake, _ *conformance.Target) {
				first := plan(added(newRecord(typeHello, web)), initialEnd(), bookmarks())
				later := plan(modified(newRecord(typeHello, web)), bookmarks())
				f.watch = func(call int, stream watchStream) error {
					if call == 1 {
						return first(call, stream)
					}
					return later(call, stream)
				}
			},
			check:  checkAgain,
			why:    "initial_events_end",
			second: true,
		},
		{
			name: "a second Watch that starts with MODIFIED and then ends the initial events",
			change: func(f *fake, _ *conformance.Target) {
				first := plan(added(newRecord(typeHello, web)), initialEnd(), bookmarks())
				later := plan(modified(newRecord(typeHello, web)), initialEnd(), bookmarks())
				f.watch = func(call int, stream watchStream) error {
					if call == 1 {
						return first(call, stream)
					}
					return later(call, stream)
				}
			},
			check:  checkAgain,
			why:    "MODIFIED",
			second: true,
		},
		{
			name: "a second Watch that sends a record of an undeclared type",
			change: func(f *fake, _ *conformance.Target) {
				first := plan(added(newRecord(typeHello, web)), initialEnd(), bookmarks())
				later := plan(added(newRecord(typeUndeclared, web)), initialEnd(), bookmarks())
				f.watch = func(call int, stream watchStream) error {
					if call == 1 {
						return first(call, stream)
					}
					return later(call, stream)
				}
			},
			check:  checkAgain,
			why:    typeUndeclared,
			second: true,
		},
		{
			name: "an Invoke that never answers",
			change: func(f *fake, target *conformance.Target) {
				f.invoke = func(_ *collectorv1beta1.InvokeRequest, stream invokeStream) error {
					<-stream.Context().Done()
					return stream.Context().Err()
				}
				target.Invocations = []conformance.Invocation{{Operation: operationGreet, Subject: web}}
			},
			check: checkInvoke,
			why:   "no answer within",
		},
		{
			name: "an answer about another subject",
			change: func(f *fake, target *conformance.Target) {
				f.invoke = answer(newRecord(typeHello, other))
				target.Invocations = []conformance.Invocation{{Operation: operationGreet, Subject: web}}
			},
			check: checkInvoke,
			why:   "another subject",
		},
		{
			name: "an answer of a type that the operation doesn't produce",
			change: func(f *fake, target *conformance.Target) {
				f.invoke = answer(newRecord(typeOther, web))
				target.Invocations = []conformance.Invocation{{Operation: operationGreet, Subject: web}}
			},
			check: checkInvoke,
			why:   "doesn't produce",
		},
		{
			name: "an answer with no record and no status",
			change: func(f *fake, target *conformance.Target) {
				f.invoke = answer()
				target.Invocations = []conformance.Invocation{{Operation: operationGreet, Subject: web}}
			},
			check: checkInvoke,
			why:   "no record",
		},
		{
			name: "an answer whose data breaks the schema",
			change: func(f *fake, target *conformance.Target) {
				bad := newRecord(typeHello, web)
				bad.Data = greeting(5)
				f.invoke = answer(bad)
				target.Invocations = []conformance.Invocation{{Operation: operationGreet, Subject: web}}
			},
			check: checkInvoke,
			why:   "/greeting",
		},
		{
			name: "a Fire that takes longer than 10 seconds",
			change: func(f *fake, _ *conformance.Target) {
				f.fire = func(ctx context.Context, req *collectorv1beta1.FireRequest) error {
					if req.GetSchedule() != scheduleName {
						return status.Error(codes.InvalidArgument, "no such schedule")
					}
					<-ctx.Done()
					return ctx.Err()
				}
			},
			check: checkFireEach,
			why:   "within",
		},
		{
			name: "a Fire that accepts an undeclared schedule",
			change: func(f *fake, _ *conformance.Target) {
				f.fire = func(context.Context, *collectorv1beta1.FireRequest) error { return nil }
			},
			check: checkFireUnknown,
			why:   "accepted",
		},
		{
			name: "a Fire that refuses an undeclared schedule with another code",
			change: func(f *fake, _ *conformance.Target) {
				f.fire = func(_ context.Context, req *collectorv1beta1.FireRequest) error {
					if req.GetSchedule() == scheduleName {
						return nil
					}
					return status.Error(codes.NotFound, "no")
				}
			},
			check: checkFireUnknown,
			why:   codes.NotFound.String(),
		},
		{
			name: "settings that it accepts, though they must be refused",
			change: func(f *fake, target *conformance.Target) {
				f.caps.SettingsSchema = nil
				target.InvalidSettings = json.RawMessage(brokenSettings)
			},
			check: checkRefused,
			why:   "accepts",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newFake()
			target := baseTarget()
			target.Invocations = []conformance.Invocation{{Operation: operationGreet, Subject: web, Inputs: inputs()}}
			test.change(f, &target)
			if bad, conforming := f.watch, newFake().watch; !test.second {
				f.watch = func(call int, stream watchStream) error {
					if call == 1 {
						return bad(call, stream)
					}
					return conforming(call, stream)
				}
			}
			target.Dial = serveRaw(t, f)

			requireFailed(t, run(t, target), test.check, test.why)
		})
	}
}

func TestCapabilitiesThatBreakTheContract(t *testing.T) {
	tests := []struct {
		name   string
		change func(caps *collectorv1beta1.GetCapabilitiesResponse)
		check  string
		why    string
	}{
		{"a type without subjects", func(c *collectorv1beta1.GetCapabilitiesResponse) {
			c.Produces[1].Subjects = nil
		}, checkDeclaration, typeOther},
		{"a type off the pattern", func(c *collectorv1beta1.GetCapabilitiesResponse) {
			c.Produces[1].Type = "other"
		}, checkDeclaration, "other"},
		{"a type schema that doesn't compile", func(c *collectorv1beta1.GetCapabilitiesResponse) {
			c.Produces[1].Schema = []byte(`{"required": "greeting"}`)
		}, checkDeclaration, typeOther},
		{"a maxAge of 10 seconds", func(c *collectorv1beta1.GetCapabilitiesResponse) {
			c.Produces[1].MaxAgeSeconds = 10
		}, checkDeclaration, typeOther},
		{"an operation that produces an undeclared type", func(c *collectorv1beta1.GetCapabilitiesResponse) {
			c.Operations[0].Produces = []string{typeHello, typeUndeclared}
		}, checkDeclaration, typeUndeclared},
		{"a settings schema that isn't JSON", func(c *collectorv1beta1.GetCapabilitiesResponse) {
			c.SettingsSchema = []byte("{")
		}, checkSchema, aboutSettings},
		{"a settings schema that doesn't compile", func(c *collectorv1beta1.GetCapabilitiesResponse) {
			c.SettingsSchema = []byte(`{"type": 5}`)
		}, checkSchema, aboutSettings},
		{"a settings schema that refers outside itself", func(c *collectorv1beta1.GetCapabilitiesResponse) {
			c.SettingsSchema = []byte(`{"$ref": "https://schemas.example/settings.json"}`)
		}, checkSchema, aboutSettings},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newFake()
			test.change(f.caps)
			target := rawTarget(t, f)
			target.InvalidSettings = nil

			rec := run(t, target)

			require.Equal(t, []string{test.check}, rec.failedChecks(), "the checks that failed")
			require.Contains(t, rec.messages(test.check), test.why)
		})
	}
}

func TestNothingRunsOnceTheDeclarationIsRefused(t *testing.T) {
	f := newFake()
	f.caps.Produces[1].Subjects = nil

	rec := run(t, rawTarget(t, f))

	require.NotContains(t, rec.ran(), "Settings")
	require.NotContains(t, rec.ran(), "Watch")
}

func TestGetInfoThatBreaksTheContract(t *testing.T) {
	tests := map[string]*collectorv1beta1.GetInfoResponse{
		"no name":                  {Version: collectorVersion, ApiVersions: []string{apiVersion}},
		"no version":               {Name: collectorName, ApiVersions: []string{apiVersion}},
		"no API version":           {Name: collectorName, Version: collectorVersion},
		"another API version only": {Name: collectorName, Version: collectorVersion, ApiVersions: []string{"v9"}},
		"a version that only looks like it": {
			Name: collectorName, Version: collectorVersion, ApiVersions: []string{"v1beta10"},
		},
	}
	for name, info := range tests {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			f.info = info

			requireFailed(t, run(t, rawTarget(t, f)), checkInfo, "")
		})
	}
}

func TestACollectorMaySpeakSeveralVersions(t *testing.T) {
	f := newFake()
	f.info.ApiVersions = []string{"v9", apiVersion}

	requirePassed(t, run(t, rawTarget(t, f)), checkInfo)
}

func TestNothingRunsAfterTheDialFails(t *testing.T) {
	t.Run("without a Dial", func(t *testing.T) {
		rec := run(t, conformance.Target{})

		requireFailed(t, rec, checkDial, "Dial")
		require.Equal(t, []string{checkDial}, rec.ran())
	})
	t.Run("with a Dial that fails", func(t *testing.T) {
		rec := run(t, conformance.Target{Dial: func(context.Context) (*grpc.ClientConn, error) {
			return nil, errors.New("no route to the collector")
		}})

		requireFailed(t, rec, checkDial, "no route to the collector")
		require.Equal(t, []string{checkDial}, rec.ran())
	})
}

func TestNothingRunsWhenTheCollectorCannotSayWhatItDoes(t *testing.T) {
	f := newFake()
	f.capsErr = status.Error(codes.Unavailable, "not ready")

	rec := run(t, rawTarget(t, f))

	requireFailed(t, rec, checkAnswers, "GetCapabilities")
	require.NotContains(t, rec.ran(), "Settings")
}

func TestSettings(t *testing.T) {
	refusedByTheCollector := func(settings []byte) ([]string, error) {
		if strings.Contains(string(settings), "goodbye") {
			return []string{"greeting: the collector only says hello"}, nil
		}
		return nil, nil
	}
	t.Run("settings that the collector's own check refuses are refused", func(t *testing.T) {
		f := newFake()
		f.caps.SettingsSchema = nil
		f.problems = refusedByTheCollector
		target := rawTarget(t, f)
		target.InvalidSettings = json.RawMessage(refusedSettings)

		requirePassed(t, run(t, target), checkRefused)
	})
	t.Run("settings that the schema refuses are refused, whatever the collector's own check says", func(t *testing.T) {
		target := rawTarget(t, newFake())
		target.InvalidSettings = json.RawMessage(brokenSettings)

		requirePassed(t, run(t, target), checkRefused)
	})
	t.Run("settings that are not JSON are refused", func(t *testing.T) {
		target := rawTarget(t, newFake())
		target.InvalidSettings = json.RawMessage("{")

		requirePassed(t, run(t, target), checkRefused)
	})
	t.Run("settings that the schema refuses stop the checks that need them", func(t *testing.T) {
		target := rawTarget(t, newFake())
		target.Settings = json.RawMessage(brokenSettings)

		rec := run(t, target)

		requireFailed(t, rec, checkAccepted, "/greeting")
		require.NotContains(t, rec.ran(), "Watch")
	})
	t.Run("settings that the collector's own check refuses stop them too", func(t *testing.T) {
		f := newFake()
		f.problems = refusedByTheCollector
		target := rawTarget(t, f)
		target.Settings = json.RawMessage(refusedSettings)

		rec := run(t, target)

		requireFailed(t, rec, checkAccepted, "only says hello")
		require.NotContains(t, rec.ran(), "Watch")
	})
	t.Run("a ValidateSettings that fails is no answer", func(t *testing.T) {
		f := newFake()
		f.problems = func([]byte) ([]string, error) { return nil, status.Error(codes.Internal, "no answer") }

		rec := run(t, rawTarget(t, f))

		requireFailed(t, rec, checkAccepted, "ValidateSettings")
	})
}
