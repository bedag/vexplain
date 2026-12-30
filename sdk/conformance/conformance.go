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

// Package conformance runs a collector against the contract of the collector API, as CSI's csi-sanity does for
// storage drivers. Every collector of vexplain's own passes it in CI, and so should every collector that anyone
// else writes. The collector is a server, in any language: the suite calls it over gRPC, as vexplain does, and
// never looks inside it. The command vexplain-conformance runs it against a collector at an address.
//
// A test serves the collector, and runs the suite against what it serves:
//
//	func TestConformance(t *testing.T) {
//		conformance.Run(t, conformance.Target{
//			Dial:     dialTheCollector,
//			Settings: json.RawMessage(`{"greeting": "Hello"}`),
//			Context:  collector.Context{Cluster: "cluster-a"},
//		})
//	}
//
// The suite checks that:
//   - GetInfo has a name, a version and v1beta1, and every feed has a name and a version.
//   - GetCapabilities answers, collector.CapabilitiesOf accepts the declaration, and the settings schema compiles.
//   - The Target's Settings pass the schema and ValidateSettings, and its InvalidSettings, when it has any,
//     don't.
//   - A collector that watches starts each Watch, for each of its roles, with ADDED events (and MODIFIED and
//     DELETED ones of the records that it carried), and reaches a BOOKMARK with initial_events_end within a
//     minute. Every record passes the Checker's Check and its CheckTime, which refuses a date ahead where the type
//     has a maximum age, a bookmark follows within Target.BookmarkWithin, and a second Watch starts over from the
//     current records. No item up to that bookmark is one that vexplain doesn't know, since it ends the stream there.
//   - Each of the Target's Invocations answers with records that pass both checks too, are about its subject and are
//     of types that the operation produces, or with a status other than OK.
//   - A collector with schedules answers Fire for each of them within 10 seconds, and refuses a schedule that it
//     doesn't declare with InvalidArgument.
//   - A collector that produces the presence type applies the scope, leaves out vexplain's own pods, and gives the
//     node and the platform of each pod that it lists, and names each such pod's workload among the record's
//     resources. This presence check needs a Kubernetes client: see Target.Client.
//
// Each check is a subtest, or a Reporter's Run, named by its group and what it checks, such as
// "Watch/spoke/reaches initial_events_end in time". The collector API's design gives the reasons for the contract.
package conformance

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/status"
	"sigs.k8s.io/controller-runtime/pkg/client"

	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

// Reporter is what the suite reports to: the part of testing.T that it uses. Run makes a Reporter of a *testing.T,
// whose Run is a subtest. A test of the suite itself passes a Reporter that records what it is told.
//
// The suite reports every failure inside a named check, a Run of its own: it never calls Errorf or Fatalf on the
// Reporter that RunWith got.
type Reporter interface {
	// Helper marks the calling function as a helper, as testing.T's does.
	Helper()
	// Errorf reports a failure of the check that runs, and lets the check go on.
	Errorf(format string, args ...any)
	// Fatalf reports a failure of the check that runs, and ends the check.
	Fatalf(format string, args ...any)
	// Run runs a check, or a group of checks, under a name, and reports whether it passed.
	Run(name string, f func(Reporter)) bool
}

// Target is the collector to check, and what the suite needs to call it.
type Target struct {
	// Dial connects to the collector. The suite calls it once, and closes the connection that it returns when it
	// is done. The collector can run anywhere: in the process of the test, behind a listener of its own, or in
	// a cluster.
	Dial func(ctx context.Context) (*grpc.ClientConn, error)
	// Settings are valid settings of the collector, as JSON, which the suite sends with every Watch, Invoke and
	// Fire. Without any, the suite sends none, and the collector must take that as an empty object.
	Settings json.RawMessage
	// InvalidSettings, when set, are settings that the collector must refuse: its settings schema, or its own
	// check, finds a problem with them.
	InvalidSettings json.RawMessage
	// Context is what vexplain tells the collector about its cluster, which the suite sends with every Watch,
	// Invoke and Fire.
	Context collector.Context
	// Invocations are the operations to call, each with a subject and inputs. The suite calls the operations of a
	// collector only through them.
	Invocations []Invocation
	// Client, when set, is a client of the cluster that the collector reads, which turns on the presence check
	// for a collector that produces the presence type. The suite then creates two nodes, one for each of two
	// architectures, and namespaces and pods that run on them, and deletes them when it is done. Give it a client
	// of a cluster made for tests, such as envtest's or a local kind cluster, never of a cluster that anyone uses.
	// A collector that produces the presence type, and gets no Client, fails the check.
	Client client.Client
	// BookmarkWithin is how long the suite waits for a bookmark after the initial events: 45 seconds when it is 0,
	// which is what a collector that sends one every 30 seconds needs.
	BookmarkWithin time.Duration
}

// Invocation is a call of one operation, with what it needs.
type Invocation struct {
	// Operation is the name of an operation that the collector declares, and Subject is what it runs for.
	Operation string
	Subject   collector.Ref
	// Inputs are records of the types that the operation consumes, which vexplain would gather first.
	Inputs []collector.Input
}

// Run runs the suite against the target, with each check a subtest of t.
func Run(t *testing.T, target Target) {
	t.Helper()
	RunWith(testingReporter{t}, target)
}

// testingReporter makes a *testing.T a Reporter, whose Run runs a subtest.
type testingReporter struct{ *testing.T }

func (r testingReporter) Run(name string, f func(Reporter)) bool {
	return r.T.Run(name, func(t *testing.T) { f(testingReporter{t}) })
}

// RunWith runs the suite against the target, and reports to r.
func RunWith(r Reporter, target Target) {
	r.Helper()
	run(r, target, defaultLimits)
}

// limits are how long the suite waits for a collector.
type limits struct {
	// call bounds Dial, and each call that has one answer.
	call time.Duration
	// initial bounds a Watch from its start to initial_events_end. The API's contract says a minute.
	initial time.Duration
	// invoke bounds an Invoke, to the end of its answer.
	invoke time.Duration
	// fire bounds a Fire. The API's contract says 10 seconds.
	fire time.Duration
	// presence bounds how long the presence check waits for pods that it expects the initial records to list. A
	// collector that reads through a cache needs a moment to see pods that were created just now.
	presence time.Duration
}

var defaultLimits = limits{
	call: 30 * time.Second, initial: time.Minute, invoke: 5 * time.Minute, fire: 10 * time.Second,
	presence: 30 * time.Second,
}

// defaultBookmarkWithin is Target.BookmarkWithin when it is 0: a collector sends a bookmark every 30 seconds.
const defaultBookmarkWithin = 45 * time.Second

// maxReported is how many problems of one check the suite lists. A collector that breaks a rule breaks it for every
// record, and the initial events can be thousands: the first few are what the author needs.
const maxReported = 10

// session is the suite's connection to the collector, and what it learned from GetCapabilities.
type session struct {
	target   Target
	lim      limits
	bookmark time.Duration
	conn     *grpc.ClientConn
	identity collectorv1beta1.IdentityClient
	stream   collectorv1beta1.EvidenceClient

	// answer is what GetCapabilities returned, and caps what collector.CapabilitiesOf made of it. checker is set
	// only for a declaration that CapabilitiesOf accepts: without it, no record can be checked.
	answer  *collectorv1beta1.GetCapabilitiesResponse
	caps    collector.Capabilities
	checker *collector.Checker
	// settings is the compiled schema of the settings. It is nil without one, and when it doesn't compile.
	settings       *jsonschema.Schema
	settingsSchema error
}

// callOptions are how the suite calls, as vexplain does: compressed, and with messages of up to
// collector.MaxMessageSize.
func callOptions() []grpc.CallOption {
	return []grpc.CallOption{grpc.UseCompressor(gzip.Name), grpc.MaxCallRecvMsgSize(collector.MaxMessageSize)}
}

func run(r Reporter, target Target, lim limits) {
	r.Helper()
	var s *session
	if !r.Run("Dial", func(r Reporter) { s = connect(r, target, lim) }) {
		return
	}
	defer func() { _ = s.conn.Close() }()

	r.Run("GetInfo", s.infoChecks)
	r.Run("GetCapabilities", s.capabilityChecks)
	if s.checker == nil || !s.settingsChecks(r) {
		return
	}
	if s.caps.Watches {
		r.Run("Watch", s.watchChecks)
	}
	if len(target.Invocations) > 0 {
		r.Run("Invoke", s.invokeChecks)
	}
	if len(s.caps.Schedules) > 0 {
		r.Run("Fire", s.fireChecks)
	}
	producesPresence := func(t collector.EvidenceType) bool { return t.Type == evidence.TypePresence }
	if slices.ContainsFunc(s.caps.Produces, producesPresence) {
		r.Run("Presence", s.presenceChecks)
	}
}

// connect dials the collector.
func connect(r Reporter, target Target, lim limits) *session {
	r.Helper()
	if target.Dial == nil {
		r.Fatalf("the Target has no Dial, which connects the suite to the collector")
	}
	ctx, cancel := context.WithTimeout(context.Background(), lim.call)
	defer cancel()
	conn, err := target.Dial(ctx)
	if err != nil {
		r.Fatalf("Dial: %v", err)
	}
	if conn == nil {
		r.Fatalf("Dial returned no connection, and no error")
	}
	return &session{
		target:   target,
		lim:      lim,
		bookmark: cmp.Or(target.BookmarkWithin, defaultBookmarkWithin),
		conn:     conn,
		identity: collectorv1beta1.NewIdentityClient(conn),
		stream:   collectorv1beta1.NewEvidenceClient(conn),
	}
}

// describe says what an error of a call is, with its gRPC code.
func describe(err error) string {
	if st, ok := status.FromError(err); ok {
		return st.Code().String() + ": " + st.Message()
	}
	return err.Error()
}

// report reports the problems of one check, the first few of them.
func report(r Reporter, problems []string) {
	r.Helper()
	for i, problem := range problems {
		if i == maxReported {
			r.Errorf("and %d more", len(problems)-maxReported)
			return
		}
		r.Errorf("%s", problem)
	}
}

func (s *session) infoChecks(r Reporter) {
	r.Helper()
	r.Run("has a name, a version and "+collector.APIVersion, func(r Reporter) {
		r.Helper()
		info := s.getInfo(r)
		if info.GetName() == "" {
			r.Errorf("GetInfo has no name")
		}
		if info.GetVersion() == "" {
			r.Errorf("GetInfo has no version, and vexplain refuses a collector without one")
		}
		if !slices.Contains(info.GetApiVersions(), collector.APIVersion) {
			r.Errorf("GetInfo lists the API versions %q, and not %s, and vexplain refuses a collector that doesn't list it",
				info.GetApiVersions(), collector.APIVersion)
		}
	})
	r.Run("every feed has a name and a version", func(r Reporter) {
		r.Helper()
		for i, feed := range s.getInfo(r).GetFeeds() {
			if feed.GetName() == "" {
				r.Errorf("feed %d has no name", i)
			}
			if feed.GetVersion() == "" {
				r.Errorf("feed %d (%q) has no version, and vexplain tells a change in a feed by its version", i, feed.GetName())
			}
		}
	})
}

func (s *session) getInfo(r Reporter) *collectorv1beta1.GetInfoResponse {
	r.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), s.lim.call)
	defer cancel()
	info, err := s.identity.GetInfo(ctx, &collectorv1beta1.GetInfoRequest{}, callOptions()...)
	if err != nil {
		r.Fatalf("GetInfo: %s", describe(err))
	}
	return info
}

func (s *session) capabilityChecks(r Reporter) {
	r.Helper()
	r.Run("answers", func(r Reporter) {
		r.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), s.lim.call)
		defer cancel()
		answer, err := s.identity.GetCapabilities(ctx, &collectorv1beta1.GetCapabilitiesRequest{}, callOptions()...)
		if err != nil {
			r.Fatalf("GetCapabilities: %s", describe(err))
		}
		s.answer = answer
	})
	if s.answer == nil {
		return
	}
	r.Run("CapabilitiesOf accepts the declaration", func(r Reporter) {
		r.Helper()
		caps, err := collector.CapabilitiesOf(s.answer)
		if err != nil {
			r.Fatalf("%v", err)
		}
		checker, err := collector.NewChecker(caps.Produces)
		if err != nil {
			r.Fatalf("%v", err)
		}
		s.caps, s.checker = caps, checker
	})
	r.Run("the settings schema compiles", func(r Reporter) {
		r.Helper()
		s.settings, s.settingsSchema = compile(s.answer.GetSettingsSchema())
		if s.settingsSchema != nil {
			r.Fatalf("the settings schema %v", s.settingsSchema)
		}
	})
}

// compile compiles the settings schema, or returns nil for an empty one. A schema stands alone: vexplain compiles
// it too, from the capabilities and without the collector's files, so nothing but the metaschemas is loaded. An
// error says what is wrong, as a continuation of "the settings schema".
func compile(schema []byte) (*jsonschema.Schema, error) {
	if len(schema) == 0 {
		return nil, nil
	}
	const url = "urn:vexplain:collector:settings"
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schema))
	if err != nil {
		return nil, fmt.Errorf("is not JSON: %w", err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	if err := compiler.AddResource(url, doc); err != nil {
		return nil, fmt.Errorf("can't be added to the compiler: %w", err)
	}
	compiled, err := compiler.Compile(url)
	if err != nil {
		return nil, fmt.Errorf("doesn't compile: %w", err)
	}
	return compiled, nil
}

// settingsChecks checks the settings. It reports whether the Target's valid settings are accepted: a collector that
// refuses them can't be watched or invoked with them, and the checks that need them would say nothing new.
func (s *session) settingsChecks(r Reporter) bool {
	r.Helper()
	accepted := false
	r.Run("Settings", func(r Reporter) {
		accepted = r.Run("the settings are accepted", func(r Reporter) {
			if problems := s.settingsProblems(r, s.target.Settings); len(problems) > 0 {
				r.Fatalf("the Target's Settings are refused, and every later check sends them: %s",
					strings.Join(problems, "; "))
			}
		})
		if len(s.target.InvalidSettings) > 0 {
			r.Run("InvalidSettings are refused", func(r Reporter) {
				if problems := s.settingsProblems(r, s.target.InvalidSettings); len(problems) == 0 {
					r.Errorf("the collector accepts the Target's InvalidSettings: its settings schema allows them, " +
						"and ValidateSettings finds no problem with them")
				}
			})
		}
	})
	return accepted
}

// settingsProblems says what is wrong with settings, by the two checks that vexplain makes: their schema, which
// comes from the capabilities, and the collector's own ValidateSettings.
func (s *session) settingsProblems(r Reporter, settings []byte) []string {
	r.Helper()
	var problems []string
	instance := settings
	if len(bytes.TrimSpace(instance)) == 0 {
		instance = []byte("{}")
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(instance))
	switch {
	case err != nil:
		problems = append(problems, "the settings are not JSON")
	case s.settings != nil:
		problems = append(problems, violations(s.settings.Validate(doc))...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.lim.call)
	defer cancel()
	resp, err := s.identity.ValidateSettings(ctx, &collectorv1beta1.ValidateSettingsRequest{Settings: settings},
		callOptions()...)
	if err != nil {
		r.Fatalf("ValidateSettings: %s", describe(err))
	}
	return append(problems, resp.GetProblems()...)
}

// violations lists what a validation against a schema found: one problem for each violation that has no causes of
// its own, such as "at '/greeting': got number, want string".
func violations(err error) []string {
	if err == nil {
		return nil
	}
	var invalid *jsonschema.ValidationError
	if !errors.As(err, &invalid) {
		return []string{err.Error()}
	}
	problems := leaves(*invalid.DetailedOutput(), nil)
	slices.Sort(problems)
	return slices.Compact(problems)
}

// leaves appends the violations of unit that have no causes of their own.
func leaves(unit jsonschema.OutputUnit, problems []string) []string {
	if unit.Error != nil {
		return append(problems, fmt.Sprintf("at '%s': %s", unit.InstanceLocation, unit.Error.String()))
	}
	for _, cause := range unit.Errors {
		problems = leaves(cause, problems)
	}
	return problems
}

// received is a record that came over a stream: decoded, or with the reason that it can't be. n counts the
// records of the stream from 1.
type received struct {
	n      int
	record collector.Record
	err    error
}

func decode(n int, p *collectorv1beta1.Record) received {
	r, err := collector.RecordOf(p)
	return received{n: n, record: r, err: err}
}

func (e received) String() string {
	if e.err != nil {
		return fmt.Sprintf("record %d", e.n)
	}
	subject := e.record.Subject
	return fmt.Sprintf("record %d (type %s, subject %s)", e.n, e.record.Type, strings.Trim(
		subject.Group+"/"+subject.Kind+"/"+subject.Namespace+"/"+subject.Name, "/"))
}

// refusal says why vexplain would refuse a record: its decoding fails, the Checker refuses it, or its type has a
// maximum age and it is dated ahead, by the clock of the machine that runs the suite. nil for a valid one.
func (s *session) refusal(e received) *collector.Refusal {
	err := e.err
	if err == nil {
		err = cmp.Or(s.checker.Check(e.record), s.checker.CheckTime(e.record, time.Now()))
	}
	var refused *collector.Refusal
	switch {
	case err == nil:
		return nil
	case errors.As(err, &refused):
		return refused
	default:
		return &collector.Refusal{Reason: collector.ReasonMalformed, Message: err.Error()}
	}
}

// recordChecks are the three checks of what a Checker says about records: the type, the data's schema, and the rest.
func (s *session) recordChecks(r Reporter, records []received) {
	r.Helper()
	bucket := func(reasons ...string) func(Reporter) {
		return func(r Reporter) {
			r.Helper()
			var problems []string
			for _, e := range records {
				if refused := s.refusal(e); refused != nil && slices.Contains(reasons, refused.Reason) == (len(reasons) > 0) {
					problems = append(problems, fmt.Sprintf("%s is refused: %v", e, refused))
				}
			}
			report(r, problems)
		}
	}
	r.Run("every record is of a declared type", bucket(collector.ReasonUndeclaredType))
	r.Run("every record is valid", func(r Reporter) {
		r.Helper()
		var problems []string
		for _, e := range records {
			if refused := s.refusal(e); refused != nil && refused.Reason != collector.ReasonUndeclaredType &&
				refused.Reason != collector.ReasonSchemaViolation {
				problems = append(problems, fmt.Sprintf("%s is refused: %v", e, refused))
			}
		}
		report(r, problems)
	})
	r.Run("every record's data validates against its type's schema", bucket(collector.ReasonSchemaViolation))
}

// contextProto converts the context of a target to the message of the API.
func contextProto(c collector.Context) *collectorv1beta1.Context {
	return &collectorv1beta1.Context{
		Cluster:           c.Cluster,
		OperatorNamespace: c.OperatorNamespace,
		OwnPodLabel:       c.OwnPodLabel,
		Scope:             c.Scope,
		OwnerAttribution:  c.OwnerAttribution,
	}
}

func refProto(ref collector.Ref) *collectorv1beta1.ObjectReference {
	return &collectorv1beta1.ObjectReference{
		Cluster: ref.Cluster, Group: ref.Group, Kind: ref.Kind, Namespace: ref.Namespace, Name: ref.Name,
	}
}

// roleName is how a check names a role, such as spoke.
func roleName(role collector.Role) string {
	return strings.ToLower(strings.TrimPrefix(collectorv1beta1.Role(role).String(), "ROLE_"))
}

// watchRoles returns the roles that the collector takes, each once.
func (s *session) watchRoles() []collector.Role {
	var roles []collector.Role
	for _, role := range s.caps.Roles {
		if !slices.Contains(roles, role) {
			roles = append(roles, role)
		}
	}
	return roles
}

func (s *session) watchChecks(r Reporter) {
	r.Helper()
	for _, role := range s.watchRoles() {
		r.Run(roleName(role), func(r Reporter) { s.watchChecksFor(r, role) })
	}
}

// watchChecksFor checks the Watch of one role.
func (s *session) watchChecksFor(r Reporter, role collector.Role) {
	r.Helper()
	first := s.open(role)
	defer first.close()
	r.Run("sends only ADDED before initial_events_end", func(r Reporter) { report(r, first.order) })
	synced := r.Run("reaches initial_events_end in time", func(r Reporter) {
		if first.end != "" {
			r.Fatalf("%s", first.end)
		}
	})
	s.recordChecks(r, first.records)
	if !synced {
		return
	}
	r.Run("a bookmark follows the initial events in time", func(r Reporter) {
		if problem := first.awaitBookmark(s.bookmark); problem != "" {
			r.Fatalf("%s", problem)
		}
	})
	r.Run("a second Watch starts over", func(r Reporter) {
		second := s.open(role)
		defer second.close()
		if second.end != "" {
			r.Fatalf("the second Watch: %s", second.end)
		}
		// It starts over, so it holds to the order and to the records of the first.
		problems := slices.Clone(second.order)
		for _, e := range second.records {
			if refused := s.refusal(e); refused != nil {
				problems = append(problems, fmt.Sprintf("%s is refused: %v", e, refused))
			}
		}
		for i, problem := range problems {
			problems[i] = "the second Watch: " + problem
		}
		report(r, problems)
	})
}

// watching is a Watch that the suite reads: what it sent until initial_events_end, and the stream to go on with.
type watching struct {
	stream grpc.ServerStreamingClient[collectorv1beta1.WatchResponse]
	cancel context.CancelFunc
	timer  *time.Timer
	ctx    context.Context
	lim    limits
	// end says why the initial events don't end with initial_events_end: empty when they do.
	end string
	// order lists what came before initial_events_end and was neither an ADDED event nor a change of a record
	// that the stream carries.
	order   []string
	records []received
}

func (w *watching) close() {
	w.timer.Stop()
	w.cancel()
}

// open starts a Watch for the role and reads it until initial_events_end, an error, the end of the stream, or the
// time that the initial events have.
func (s *session) open(role collector.Role) *watching {
	return s.openWith(role, s.target.Context, s.target.Settings)
}

// openWith is open with a context and settings of its own.
func (s *session) openWith(role collector.Role, c collector.Context, settings json.RawMessage) *watching {
	ctx, cancel := context.WithCancel(context.Background())
	w := &watching{ctx: ctx, cancel: cancel, lim: s.lim, timer: time.AfterFunc(s.lim.initial, cancel)}
	req := &collectorv1beta1.WatchRequest{
		Role: collectorv1beta1.Role(role), Settings: settings, Context: contextProto(c),
	}
	var err error
	if w.stream, err = s.stream.Watch(ctx, req, callOptions()...); err != nil {
		w.end = "the Watch failed: " + describe(err)
		return w
	}
	type key struct {
		recordType string
		subject    collector.Ref
	}
	carried := map[key]bool{}
	for {
		item, err := w.stream.Recv()
		switch {
		case errors.Is(err, io.EOF):
			w.end = "the stream ended before initial_events_end, and a Watch ends only when its context does"
			return w
		case err != nil && ctx.Err() != nil:
			w.end = fmt.Sprintf("initial_events_end didn't come within %s", s.lim.initial)
			return w
		case err != nil:
			w.end = "the stream failed before initial_events_end: " + describe(err)
			return w
		}
		event := item.GetEvent()
		if event == nil {
			problem := "a feed change came before initial_events_end, and it comes after"
			if item.GetFeedChange() == nil {
				problem = "an item that is neither an event nor a feed change came before initial_events_end, and " +
					"vexplain doesn't know it"
			}
			w.order = append(w.order, problem)
			continue
		}
		switch event.GetType() {
		case collectorv1beta1.EventType_EVENT_TYPE_BOOKMARK:
			if event.GetInitialEventsEnd() {
				return w
			}
			w.order = append(w.order, "a BOOKMARK without initial_events_end came before it")
			continue
		case collectorv1beta1.EventType_EVENT_TYPE_ADDED, collectorv1beta1.EventType_EVENT_TYPE_MODIFIED,
			collectorv1beta1.EventType_EVENT_TYPE_DELETED:
		default:
			w.order = append(w.order, fmt.Sprintf("an event of the type %s came before initial_events_end", event.GetType()))
			continue
		}
		got := decode(len(w.records)+1, event.GetRecord())
		at := key{got.record.Type, got.record.Subject}
		name := strings.TrimPrefix(event.GetType().String(), "EVENT_TYPE_")
		if event.GetType() != collectorv1beta1.EventType_EVENT_TYPE_ADDED && !carried[at] {
			w.order = append(w.order, fmt.Sprintf("%s is a %s for a record that the stream doesn't carry, and only ADDED "+
				"comes first", got, name))
		}
		if event.GetType() == collectorv1beta1.EventType_EVENT_TYPE_DELETED {
			delete(carried, at)
			continue // a DELETED record has a type and a subject alone
		}
		carried[at] = true
		w.records = append(w.records, got)
	}
}

// awaitBookmark reads the stream until a bookmark comes, and says why none did within the time, or which item that
// vexplain doesn't know came first: vexplain ends the stream there.
func (w *watching) awaitBookmark(within time.Duration) string {
	w.timer.Reset(within)
	for {
		item, err := w.stream.Recv()
		switch {
		case errors.Is(err, io.EOF):
			return "the stream ended before a BOOKMARK came, and a Watch ends only when its context does"
		case err != nil && w.ctx.Err() != nil:
			return fmt.Sprintf("no BOOKMARK came within %s of the initial events: a live stream sends one at least every "+
				"%s", within, collector.BookmarkInterval)
		case err != nil:
			return "the stream failed before a BOOKMARK came: " + describe(err)
		case item.GetFeedChange() != nil:
			continue
		case item.GetEvent() == nil:
			return "an item that is neither an event nor a feed change came, and vexplain ends the stream there"
		}
		switch kind := item.GetEvent().GetType(); kind {
		case collectorv1beta1.EventType_EVENT_TYPE_BOOKMARK:
			return ""
		case collectorv1beta1.EventType_EVENT_TYPE_ADDED, collectorv1beta1.EventType_EVENT_TYPE_MODIFIED,
			collectorv1beta1.EventType_EVENT_TYPE_DELETED:
		case collectorv1beta1.EventType_EVENT_TYPE_UNSPECIFIED:
			return "an event without a type came, and vexplain ends the stream there"
		default:
			return fmt.Sprintf("an event of the type %s came, which vexplain doesn't know, and it ends the stream there",
				kind)
		}
	}
}

func (s *session) invokeChecks(r Reporter) {
	r.Helper()
	for _, inv := range s.target.Invocations {
		r.Run(inv.Operation, func(r Reporter) { s.invoke(r, inv) })
	}
}

// invoke calls one operation, and checks the answer.
func (s *session) invoke(r Reporter, inv Invocation) {
	r.Helper()
	i := slices.IndexFunc(s.caps.Operations, func(op collector.Operation) bool { return op.Name == inv.Operation })
	if i < 0 {
		r.Fatalf("the collector declares no operation %q, and the Target's Invocation calls it", inv.Operation)
	}
	op := s.caps.Operations[i]
	req := &collectorv1beta1.InvokeRequest{
		Operation: inv.Operation,
		Subject:   refProto(inv.Subject),
		Settings:  s.target.Settings,
		Context:   contextProto(s.target.Context),
	}
	for n, in := range inv.Inputs {
		p, err := in.Proto()
		if err != nil {
			r.Fatalf("input %d of the Invocation can't be encoded: %v", n, err)
		}
		p.Source, p.Cluster = in.Source, in.Cluster
		req.Inputs = append(req.Inputs, p)
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.lim.invoke)
	defer cancel()
	stream, err := s.stream.Invoke(ctx, req, callOptions()...)
	var records []received
	for err == nil {
		var item *collectorv1beta1.InvokeResponse
		if item, err = stream.Recv(); err == nil {
			records = append(records, decode(len(records)+1, item.GetRecord()))
		}
	}
	if !errors.Is(err, io.EOF) {
		// The server ends the call at the same deadline, and its status can arrive before ctx's own timer has fired.
		if deadline, _ := ctx.Deadline(); !time.Now().Before(deadline) {
			r.Errorf("the call gave no answer within %s", s.lim.invoke)
			return
		}
		// An answer that is a status other than OK is an answer: vexplain keeps what it says, and asks again later.
		if st, ok := status.FromError(err); !ok || st.Code() == codes.OK {
			r.Errorf("the call failed without a status: %v", err)
		}
		return
	}

	var problems []string
	if len(records) == 0 {
		problems = append(problems, "the call answered OK with no record: a \"no\" is a record too")
	}
	seen := map[string]bool{}
	for _, e := range records {
		if refused := s.refusal(e); refused != nil {
			problems = append(problems, fmt.Sprintf("%s is refused: %v", e, refused))
			continue
		}
		switch {
		case e.record.Subject != inv.Subject:
			problems = append(problems, e.String()+" is about another subject than the one that the Invocation asks about")
		case !slices.Contains(op.Produces, e.record.Type):
			problems = append(problems, fmt.Sprintf("%s is of a type that operation %q doesn't produce", e, inv.Operation))
		case seen[e.record.Type]:
			problems = append(problems, e.String()+" is the second of its type, and an answer has one of each")
		}
		seen[e.record.Type] = true
	}
	report(r, problems)
}

// fireChecks fires every schedule that the collector declares, and a name that it doesn't.
func (s *session) fireChecks(r Reporter) {
	r.Helper()
	for _, schedule := range s.caps.Schedules {
		r.Run(schedule.Name, func(r Reporter) {
			r.Helper()
			if err := s.fire(schedule.Name); err != nil {
				r.Errorf("Fire didn't answer within %s: %s", s.lim.fire, describe(err))
			}
		})
	}
	r.Run("an undeclared schedule is refused with InvalidArgument", func(r Reporter) {
		r.Helper()
		name := "unknown"
		for slices.ContainsFunc(s.caps.Schedules, func(c collector.Schedule) bool { return c.Name == name }) {
			name += "-"
		}
		err := s.fire(name)
		switch code := status.Code(err); {
		case err == nil:
			r.Errorf("Fire accepted the schedule %q, which the collector doesn't declare", name)
		case code != codes.InvalidArgument:
			r.Errorf("Fire for the schedule %q, which the collector doesn't declare, failed with %s", name, describe(err))
		}
	})
}

// fire calls Fire for a schedule, with the Target's settings and context, bounded by the limit.
func (s *session) fire(schedule string) error {
	ctx, cancel := context.WithTimeout(context.Background(), s.lim.fire)
	defer cancel()
	_, err := s.stream.Fire(ctx, &collectorv1beta1.FireRequest{
		Schedule: schedule,
		Settings: s.target.Settings,
		Context:  contextProto(s.target.Context),
	}, callOptions()...)
	return err
}
