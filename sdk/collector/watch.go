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

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
)

// BookmarkInterval is how often a live stream sends a bookmark, when Options.BookmarkInterval is 0.
const BookmarkInterval = 30 * time.Second

// ErrTooLarge is what Put returns for a record that is larger than RecordLimit once encoded, once it
// deleted the record that the stream carries of its type and subject, so that the subject reads as
// missing on vexplain's side. The stream goes on, since one record mustn't stop the others.
var ErrTooLarge = errors.New("the record is larger than vexplain takes")

// errClosed is what a Sink returns once its Watch returned.
var errClosed = errors.New("the stream has ended")

// errStopping is the cause of the end of a call's context when Serve stops.
var errStopping = errors.New("the collector is stopping")

// Context is what vexplain tells a collector about its cluster: the name of the cluster, the
// namespace of the operator, the label that marks vexplain's own pods, and OperatorConfig's
// spec.scope and spec.ownerAttribution, each as JSON.
type Context struct {
	Cluster, OperatorNamespace, OwnPodLabel string
	Scope, OwnerAttribution                 json.RawMessage
}

func contextOf(c *collectorv1alpha2.Context) Context {
	return Context{
		Cluster:           c.GetCluster(),
		OperatorNamespace: c.GetOperatorNamespace(),
		OwnPodLabel:       c.GetOwnPodLabel(),
		Scope:             c.GetScope(),
		OwnerAttribution:  c.GetOwnerAttribution(),
	}
}

// WatchRequest is what a Watch is for: the role that the stream serves, the collector's settings and
// the context. The settings have passed their checks, and are an empty object when vexplain has none.
type WatchRequest struct {
	Role     Role
	Settings json.RawMessage
	Context  Context
}

// Sink is where a Watch sends its stream. It is safe for concurrent use, and refuses every call once
// the Watch returned. A call that breaks the contract, a record that the Checker refuses, a second
// Synced, or a FeedChanged before Synced, ends the stream with Internal; the call returns the error.
type Sink interface {
	// Put sends r as ADDED the first time the stream carries its type and subject, and as MODIFIED
	// after. A record above RecordLimit once encoded sends DELETED for the record that the stream
	// carries of its type and subject, if any, and returns ErrTooLarge; the stream goes on.
	Put(r Record) error
	// Delete sends DELETED for a record that the stream carries, and nothing otherwise.
	Delete(evidenceType string, subject Ref) error
	// Synced ends the initial events: a BOOKMARK with initial_events_end, once.
	Synced() error
	// FeedChanged says that a feed changed, for the subjects, and for every subject without any. It
	// comes after Synced.
	FeedChanged(feed Feed, subjects ...Ref) error
}

// Watcher is a collector that streams its records. Watch returns when ctx ends, which is when vexplain
// closes the stream or Serve stops, or with an error that ends the stream.
type Watcher interface {
	Watch(ctx context.Context, req WatchRequest, sink Sink) error
}

// evidenceServer serves the Evidence service.
type evidenceServer struct {
	collectorv1alpha2.UnimplementedEvidenceServer
	watcher Watcher // nil for a collector that doesn't watch
	invoker Invoker // nil for a collector without operations
	firer   Firer   // nil for a collector without schedules
	// operations and schedules are what the collector declared, by name.
	operations map[string]Operation
	schedules  map[string]bool
	roles      []Role
	checker    *Checker
	settings   *settingsCheck
	bookmark   time.Duration
	// stopping ends when Serve stops, and with it the context of every call.
	stopping context.Context
}

func (s *evidenceServer) Watch(req *collectorv1alpha2.WatchRequest,
	stream grpc.ServerStreamingServer[collectorv1alpha2.WatchResponse]) error {
	if s.watcher == nil {
		return status.Error(codes.Unimplemented, "the collector doesn't watch")
	}
	role := Role(req.GetRole())
	if !slices.Contains(s.roles, role) {
		return status.Errorf(codes.InvalidArgument, "the collector doesn't take the role %s", req.GetRole())
	}
	settings, err := s.settings.accept(req.GetSettings())
	if err != nil {
		return err
	}

	ctx, cancel := s.callContext(stream.Context())
	defer cancel(nil)
	out := &sink{stream: stream, checker: s.checker, limit: RecordLimit(role), interval: s.bookmark,
		cancel: cancel, carried: map[carriedKey]bool{}}
	err = s.watcher.Watch(ctx, WatchRequest{Role: role, Settings: settings, Context: contextOf(req.GetContext())}, out)
	if violation := out.end(); violation != nil {
		return status.Error(codes.Internal, "the collector broke the contract of its stream: "+violation.Error())
	}
	return callError(ctx, stream.Context(), err)
}

// callContext returns the context of one call, which ends with the call, and when Serve stops. Its
// cancel function takes the cause.
func (s *evidenceServer) callContext(call context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, cancel := context.WithCancelCause(call)
	stop := context.AfterFunc(s.stopping, func() { cancel(errStopping) })
	return ctx, func(cause error) {
		stop()
		cancel(cause)
	}
}

// callError turns what a collector's call returned into the status of the call, nil to end it well.
// A call whose context the stop of Serve ended ends with Unavailable, whatever the collector
// returned: a stream that the stop cut short must not look complete. When the client went away, the
// collector's error most likely only says so, and the status says that instead.
func callError(ctx, call context.Context, err error) error {
	switch {
	case errors.Is(context.Cause(ctx), errStopping):
		return status.Error(codes.Unavailable, errStopping.Error())
	case err == nil:
		return nil
	case call.Err() != nil:
		return status.FromContextError(call.Err()).Err()
	default:
		return err
	}
}

// carriedKey is a record that the stream carries: its type and subject.
type carriedKey struct {
	evidenceType string
	subject      Ref
}

// sink is the Sink of one Watch. It keeps which records the stream carries, and none of their data.
type sink struct {
	stream   grpc.ServerStreamingServer[collectorv1alpha2.WatchResponse]
	checker  *Checker
	limit    int
	interval time.Duration
	cancel   context.CancelCauseFunc

	mu        sync.Mutex // held for each send, so that a bookmark never interleaves with another
	carried   map[carriedKey]bool
	synced    bool
	ended     bool
	violation error // the first break of the contract
}

// closedErr is why the sink takes no more calls, and nil while it does. Callers hold mu.
func (s *sink) closedErr() error {
	if s.violation != nil {
		return s.violation
	}
	if s.ended {
		return errClosed
	}
	return nil
}

// send sends one response with mu held.
func (s *sink) send(r *collectorv1alpha2.WatchResponse) error {
	if err := s.closedErr(); err != nil {
		return err
	}
	return s.stream.Send(r)
}

func event(t collectorv1alpha2.EventType, r *collectorv1alpha2.Record,
	initialEnd bool) *collectorv1alpha2.WatchResponse {
	return &collectorv1alpha2.WatchResponse{Item: &collectorv1alpha2.WatchResponse_Event{
		Event: &collectorv1alpha2.WatchEvent{Type: t, Record: r, InitialEventsEnd: initialEnd},
	}}
}

// breaks records a break of the contract, which ends the stream, and returns it. Callers hold mu.
func (s *sink) breaks(err error) error {
	if s.violation == nil {
		s.violation = err
		s.cancel(err)
	}
	return s.violation
}

func (s *sink) Put(r Record) error {
	s.mu.Lock()
	err := s.closedErr()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err = s.checker.Check(r); err != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.breaks(err)
	}
	p, err := r.Proto()
	if err != nil {
		return err
	}
	if proto.Size(p) > s.limit {
		if err := s.Delete(r.Type, r.Subject); err != nil {
			return err
		}
		return ErrTooLarge
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := carriedKey{r.Type, r.Subject}
	kind := collectorv1alpha2.EventType_EVENT_TYPE_ADDED
	if s.carried[key] {
		kind = collectorv1alpha2.EventType_EVENT_TYPE_MODIFIED
	}
	if err := s.send(event(kind, p, false)); err != nil {
		return err
	}
	s.carried[key] = true
	return nil
}

func (s *sink) Delete(evidenceType string, subject Ref) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := carriedKey{evidenceType, subject}
	if err := s.closedErr(); err != nil || !s.carried[key] {
		return err
	}
	gone := &collectorv1alpha2.Record{Type: evidenceType, Subject: refProto(subject)}
	if err := s.send(event(collectorv1alpha2.EventType_EVENT_TYPE_DELETED, gone, false)); err != nil {
		return err
	}
	delete(s.carried, key)
	return nil
}

func (s *sink) Synced() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.synced {
		return s.breaks(errors.New("Synced was called twice"))
	}
	if err := s.send(event(collectorv1alpha2.EventType_EVENT_TYPE_BOOKMARK, nil, true)); err != nil {
		return err
	}
	s.synced = true
	go s.bookmarks()
	return nil
}

// bookmarks sends a bookmark every interval until the stream ends, whichever way.
func (s *sink) bookmarks() {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for range ticker.C {
		s.mu.Lock()
		err := s.send(event(collectorv1alpha2.EventType_EVENT_TYPE_BOOKMARK, nil, false))
		s.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (s *sink) FeedChanged(feed Feed, subjects ...Ref) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.synced {
		return s.breaks(errors.New("FeedChanged was called before Synced"))
	}
	f := &collectorv1alpha2.Feed{Name: feed.Name, Version: feed.Version}
	if !feed.BuiltTime.IsZero() {
		f.BuiltTime = timestamppb.New(feed.BuiltTime)
	}
	change := &collectorv1alpha2.FeedChange{Feed: f}
	for _, subject := range subjects {
		change.Subjects = append(change.Subjects, refProto(subject))
	}
	return s.send(&collectorv1alpha2.WatchResponse{Item: &collectorv1alpha2.WatchResponse_FeedChange{FeedChange: change}})
}

// end closes the sink once the Watch returned, which stops its bookmarks, and returns the break of
// the contract, if any.
func (s *sink) end() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ended = true
	return s.violation
}
