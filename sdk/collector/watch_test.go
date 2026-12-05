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

package collector_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	// teamA is the namespace of the tests' records.
	teamA = "team-a"
	mib   = 1 << 20
	// bookmarkEvery is the bookmark interval of the tests' servers.
	bookmarkEvery = 50 * time.Millisecond
	// bigWait bounds the calls that carry tens of MiB.
	bigWait = 2 * time.Minute
)

const (
	added    = collectorv1alpha2.EventType_EVENT_TYPE_ADDED
	modified = collectorv1alpha2.EventType_EVENT_TYPE_MODIFIED
	deleted  = collectorv1alpha2.EventType_EVENT_TYPE_DELETED
	bookmark = collectorv1alpha2.EventType_EVENT_TYPE_BOOKMARK
)

// watched returns a record of typeHello about the Deployment name, whose greeting is greeting.
func watched(name, greeting string) collector.Record {
	return collector.Record{
		Type:    typeHello,
		Subject: collector.Ref{Group: groupApps, Kind: kindDeployment, Namespace: teamA, Name: name},
		Time:    time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
		Data:    json.RawMessage(`{"greeting": "` + greeting + `"}`),
	}
}

// bigRecord returns a record whose data is a greeting of random base64, so that it hardly
// compresses: the record takes about as many bytes as rawBytes.
func bigRecord(t *testing.T, rawBytes int) collector.Record {
	t.Helper()
	raw := make([]byte, rawBytes)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	return watched("big", base64.StdEncoding.EncodeToString(raw))
}

func watchRequest(role collectorv1alpha2.Role) *collectorv1alpha2.WatchRequest {
	return &collectorv1alpha2.WatchRequest{
		Role:    role,
		Context: &collectorv1alpha2.Context{Cluster: clusterA, OperatorNamespace: operatorNamespace},
	}
}

// watching serves a collector whose Watch is watch, and opens a stream of the spoke role.
func watching(t *testing.T, watch func(ctx context.Context, sink collector.Sink) error, opts ...grpc.CallOption) (
	*testServer, grpc.ServerStreamingClient[collectorv1alpha2.WatchResponse]) {
	t.Helper()
	s := serveWith(t, &fakeCollector{caps: capabilities(), watch: func(ctx context.Context, _ collector.WatchRequest,
		sink collector.Sink) error {
		return watch(ctx, sink)
	}}, collector.Options{Insecure: true, BookmarkInterval: bookmarkEvery})
	// The calls that carry tens of MiB gzip them, which is slow under the race detector.
	ctx, cancel := context.WithTimeout(context.Background(), bigWait)
	t.Cleanup(cancel)
	stream, err := s.evidenceClient().Watch(ctx, watchRequest(collectorv1alpha2.Role_ROLE_SPOKE), opts...)
	require.NoError(t, err)
	return s, stream
}

// receiveAll reads a stream to its end, and returns what arrived and why it ended: nil for a clean
// end.
func receiveAll[T any](stream grpc.ServerStreamingClient[T]) ([]*T, error) {
	var items []*T
	for {
		item, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return items, err
		}
		items = append(items, item)
	}
}

// next reads the next event of a stream.
func next(t *testing.T,
	stream grpc.ServerStreamingClient[collectorv1alpha2.WatchResponse]) *collectorv1alpha2.WatchEvent {
	t.Helper()
	item, err := stream.Recv()
	require.NoError(t, err)
	require.NotNil(t, item.GetEvent(), "an event: %v", item)
	return item.GetEvent()
}

// requireEvent checks the next event: its type, and the greeting of its record, when it has one.
func requireEvent(t *testing.T, stream grpc.ServerStreamingClient[collectorv1alpha2.WatchResponse],
	kind collectorv1alpha2.EventType, name, greeting string) {
	t.Helper()
	e := next(t, stream)
	require.Equal(t, kind, e.GetType())
	require.Equal(t, name, e.GetRecord().GetSubject().GetName())
	require.Equal(t, typeHello, e.GetRecord().GetType())
	if greeting != "" {
		require.JSONEq(t, `{"greeting": "`+greeting+`"}`, string(e.GetRecord().GetData()))
	}
}

func requireInitialEnd(t *testing.T, stream grpc.ServerStreamingClient[collectorv1alpha2.WatchResponse]) {
	t.Helper()
	e := next(t, stream)
	require.Equal(t, bookmark, e.GetType())
	require.True(t, e.GetInitialEventsEnd())
	require.Nil(t, e.GetRecord())
}

// requireStopping checks that a call ended with Unavailable because Serve stopped at stopping.
func requireStopping(t *testing.T, err error, stopping time.Time) {
	t.Helper()
	require.Equal(t, codes.Unavailable, status.Code(err), "a stopping collector is unavailable: %v", err)
	// The call ended because its context did, and not because its connection was closed when the
	// grace period was over.
	require.Equal(t, "the collector is stopping", status.Convert(err).Message())
	require.Less(t, time.Since(stopping), 5*time.Second)
}

func TestTheSinkSendsAddedThenModified(t *testing.T) {
	_, stream := watching(t, func(ctx context.Context, sink collector.Sink) error {
		for _, call := range []func() error{
			func() error { return sink.Put(watched("a", "one")) },
			func() error { return sink.Put(watched("b", "one")) },
			sink.Synced,
			func() error { return sink.Put(watched("a", "two")) },
		} {
			if err := call(); err != nil {
				return err
			}
		}
		<-ctx.Done()
		return ctx.Err()
	})

	requireEvent(t, stream, added, "a", "one")
	requireEvent(t, stream, added, "b", "one")
	requireInitialEnd(t, stream)
	requireEvent(t, stream, modified, "a", "two")
}

func TestDeleteSendsDeletedForACarriedRecordAlone(t *testing.T) {
	a := watched("a", "one")
	_, stream := watching(t, func(ctx context.Context, sink collector.Sink) error {
		for _, call := range []func() error{
			func() error { return sink.Delete(a.Type, a.Subject) }, // never put: nothing
			func() error { return sink.Put(a) },
			func() error { return sink.Delete(a.Type, a.Subject) },
			func() error { return sink.Delete(a.Type, a.Subject) }, // gone already: nothing
			func() error { return sink.Put(a) },
		} {
			if err := call(); err != nil {
				return err
			}
		}
		<-ctx.Done()
		return ctx.Err()
	})

	requireEvent(t, stream, added, "a", "one")
	e := next(t, stream)
	require.Equal(t, deleted, e.GetType())
	require.Equal(t, typeHello, e.GetRecord().GetType())
	require.Equal(t, "a", e.GetRecord().GetSubject().GetName())
	require.Empty(t, e.GetRecord().GetData(), "a deleted record holds its type and subject alone")
	require.Nil(t, e.GetRecord().GetTime())
	requireEvent(t, stream, added, "a", "one")
}

func TestBookmarksFollowSynced(t *testing.T) {
	_, stream := watching(t, func(ctx context.Context, sink collector.Sink) error {
		if err := sink.Put(watched("a", "one")); err != nil {
			return err
		}
		time.Sleep(4 * bookmarkEvery)
		if err := sink.Synced(); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	})

	requireEvent(t, stream, added, "a", "one")
	requireInitialEnd(t, stream) // no bookmark came before it
	start := time.Now()
	for range 3 {
		e := next(t, stream)
		require.Equal(t, bookmark, e.GetType())
		require.False(t, e.GetInitialEventsEnd())
	}
	require.Less(t, time.Since(start), 3*2*bookmarkEvery, "a bookmark at least every 100 ms")
}

func TestARecordAboveTheRolesLimitIsRefusedByPutAlone(t *testing.T) {
	// 33 MiB of random bytes in base64 gzip back to about 33 MiB, above a spoke's 32 MiB.
	big := bigRecord(t, 33*mib)
	_, stream := watching(t, func(ctx context.Context, sink collector.Sink) error {
		if err := sink.Put(big); !errors.Is(err, collector.ErrTooLarge) {
			return errors.New("Put of the large record returned " + errString(err))
		}
		if err := sink.Put(watched("a", "one")); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	})

	requireEvent(t, stream, added, "a", "one")
}

// A record above the limit of a type and subject that the stream carries deletes the record that it carries: the
// subject reads as missing on vexplain's side, as a refused record's does, rather than as the earlier record. The
// stream carries it no more, so that the next record of them is ADDED.
func TestARecordAboveTheLimitDeletesTheRecordThatTheStreamCarries(t *testing.T) {
	// 33 MiB of random bytes in base64 gzip back to about 33 MiB, above a spoke's 32 MiB.
	big := bigRecord(t, 33*mib)
	_, stream := watching(t, func(ctx context.Context, sink collector.Sink) error {
		if err := sink.Put(watched("big", "small")); err != nil {
			return err
		}
		if err := sink.Put(big); !errors.Is(err, collector.ErrTooLarge) {
			return errors.New("Put of the large record returned " + errString(err))
		}
		if err := sink.Put(watched("big", "small again")); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	})

	requireEvent(t, stream, added, "big", "small")
	requireEvent(t, stream, deleted, "big", "")
	requireEvent(t, stream, added, "big", "small again")
}

func errString(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}

func TestBreakingTheContractEndsTheStreamWithInternal(t *testing.T) {
	undeclared := watched("a", "one")
	undeclared.Type = typeUndeclared
	feed := collector.Feed{Name: "db", Version: "1"}
	breaks := map[string]func(sink collector.Sink) error{
		"an undeclared type": func(sink collector.Sink) error { return sink.Put(undeclared) },
		"a second Synced": func(sink collector.Sink) error {
			if err := sink.Synced(); err != nil {
				return err
			}
			return sink.Synced()
		},
		"FeedChanged before Synced": func(sink collector.Sink) error { return sink.FeedChanged(feed) },
	}
	for name, broken := range breaks {
		t.Run(name, func(t *testing.T) {
			var callErr error
			_, stream := watching(t, func(ctx context.Context, sink collector.Sink) error {
				callErr = broken(sink)
				// The collector goes on, as one that ignores the error does: the stream still ends.
				<-ctx.Done()
				return nil
			})
			_, err := receiveAll(stream)
			require.Equal(t, codes.Internal, status.Code(err), "%v", err)
			require.Contains(t, status.Convert(err).Message(), "broke the contract of its stream")
			require.Error(t, callErr)
		})
	}
}

func TestFeedChangedAfterSyncedReachesTheClient(t *testing.T) {
	built := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	_, stream := watching(t, func(ctx context.Context, sink collector.Sink) error {
		if err := sink.Synced(); err != nil {
			return err
		}
		if err := sink.FeedChanged(collector.Feed{Name: "db", Version: "2", BuiltTime: built}); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	})

	requireInitialEnd(t, stream)
	for {
		item, err := stream.Recv()
		require.NoError(t, err)
		if change := item.GetFeedChange(); change != nil {
			require.Equal(t, "db", change.GetFeed().GetName())
			require.Equal(t, "2", change.GetFeed().GetVersion())
			require.True(t, built.Equal(change.GetFeed().GetBuiltTime().AsTime()))
			require.Empty(t, change.GetSubjects(), "none means every subject")
			return
		}
	}
}

func TestEveryWatchStartsOver(t *testing.T) {
	s := serveWith(t, &fakeCollector{caps: capabilities(), watch: func(ctx context.Context, _ collector.WatchRequest,
		sink collector.Sink) error {
		if err := sink.Put(watched("a", "one")); err != nil {
			return err
		}
		if err := sink.Synced(); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	}}, collector.Options{Insecure: true})
	for range 2 {
		stream, err := s.evidenceClient().Watch(callContext(t), watchRequest(collectorv1alpha2.Role_ROLE_SPOKE))
		require.NoError(t, err)
		requireEvent(t, stream, added, "a", "one")
		requireInitialEnd(t, stream)
	}
}

func TestWatchRefusesWhatTheCollectorDoesNotTake(t *testing.T) {
	s := serve(t, &fakeCollector{caps: capabilities()})
	cases := map[string]func(*collectorv1alpha2.WatchRequest){
		"a role of no value": func(r *collectorv1alpha2.WatchRequest) {
			r.Role = collectorv1alpha2.Role_ROLE_UNSPECIFIED
		},
		"settings that break it": func(r *collectorv1alpha2.WatchRequest) { r.Settings = []byte(refusedSettings) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			req := watchRequest(collectorv1alpha2.Role_ROLE_SPOKE)
			mutate(req)
			stream, err := s.evidenceClient().Watch(callContext(t), req)
			require.NoError(t, err)
			_, err = receiveAll(stream)
			require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
		})
	}
	t.Run("a collector that doesn't watch", func(t *testing.T) {
		s := serve(t, plainCollector{caps: collector.Capabilities{Roles: []collector.Role{collector.RoleSpoke}}})
		stream, err := s.evidenceClient().Watch(callContext(t), watchRequest(collectorv1alpha2.Role_ROLE_SPOKE))
		require.NoError(t, err)
		_, err = receiveAll(stream)
		require.Equal(t, codes.Unimplemented, status.Code(err), "%v", err)
	})
}

func TestAStoppingServerEndsTheStreamWithUnavailable(t *testing.T) {
	// A collector's call returns once the stop has ended its context. Whether it returns its context's
	// error or nil, the call ends with Unavailable: what it returns may be cut short, and must not
	// look complete.
	results := map[string]func(ctx context.Context) error{
		"returning its context's error": func(ctx context.Context) error { return ctx.Err() },
		"returning nil":                 func(context.Context) error { return nil },
	}
	for name, result := range results {
		t.Run("a Watch "+name, func(t *testing.T) {
			s, stream := watching(t, func(ctx context.Context, sink collector.Sink) error {
				if err := sink.Put(watched("a", "one")); err != nil {
					return err
				}
				<-ctx.Done()
				return result(ctx)
			})
			requireEvent(t, stream, added, "a", "one")

			stopping := time.Now()
			require.NoError(t, s.stop(), "Serve returns nil once its context ends")
			items, err := receiveAll(stream)
			require.Empty(t, items)
			requireStopping(t, err, stopping)
		})
	}
}

// The test names the compressor rather than importing its package. A call with gzip then works only
// if the collector package registers the compressor.
func TestServerTakesGzip(t *testing.T) {
	s, stream := watching(t, func(_ context.Context, sink collector.Sink) error {
		if err := sink.Put(watched("a", "one")); err != nil {
			return err
		}
		return sink.Synced()
	}, grpc.UseCompressor("gzip"))

	_, err := s.identityClient().GetInfo(callContext(t), &collectorv1alpha2.GetInfoRequest{}, grpc.UseCompressor("gzip"))
	require.NoError(t, err)
	items, err := receiveAll(stream)
	require.NoError(t, err)
	require.Len(t, items, 2)
	require.Equal(t, added, items[0].GetEvent().GetType())
}

func TestMessagesUpToTheMaximum(t *testing.T) {
	// The client takes what the server may send, so that only the server's limits count.
	clientLimit := grpc.MaxCallRecvMsgSize(collector.MaxMessageSize)
	ctx, cancel := context.WithTimeout(context.Background(), bigWait)
	defer cancel()

	t.Run("a record of 44 MiB goes to the client", func(t *testing.T) {
		big := bigRecord(t, 44*mib)
		s := serveWith(t, &fakeCollector{caps: capabilities(), watch: func(ctx context.Context, _ collector.WatchRequest,
			sink collector.Sink) error {
			if err := sink.Put(big); err != nil {
				return err
			}
			<-ctx.Done()
			return ctx.Err()
		}}, collector.Options{Insecure: true})
		stream, err := s.evidenceClient().Watch(ctx, watchRequest(collectorv1alpha2.Role_ROLE_HUB), clientLimit)
		require.NoError(t, err)
		e := next(t, stream)
		require.Equal(t, added, e.GetType())
		require.Greater(t, len(e.GetRecord().GetData()), 40*mib)
		got, err := collector.RecordOf(e.GetRecord())
		require.NoError(t, err)
		require.JSONEq(t, string(big.Data), string(got.Data))
	})
	t.Run("a request over the maximum is refused", func(t *testing.T) {
		s := serve(t, &fakeCollector{caps: capabilities()})
		req := watchRequest(collectorv1alpha2.Role_ROLE_SPOKE)
		req.Settings = make([]byte, collector.MaxMessageSize+1)
		stream, err := s.evidenceClient().Watch(ctx, req)
		require.NoError(t, err)
		_, err = receiveAll(stream)
		require.Equal(t, codes.ResourceExhausted, status.Code(err), "%v", err)
	})
}
