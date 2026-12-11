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

package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/collector/streams"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

// knownExploited is a collector of the hub role, which says whether a vulnerability is known to be exploited, as
// exploitedType.
const (
	knownExploited = "known-exploited"
	exploitedType  = "com.example.known-exploited.v1alpha1"
)

// exploited returns the record of exploitedType about the vulnerability id: a kind that belongs to no cluster.
func exploited(id string, yes bool) collector.Record {
	return collector.Record{
		Type:    exploitedType,
		Subject: collector.Ref{Group: "example.com", Kind: "Vulnerability", Name: id},
		Time:    made,
		Data:    json.RawMessage(fmt.Sprintf(`{"exploited": %t}`, yes)),
	}
}

// storedEvidence returns the record of the name that the hub holds.
func storedEvidence(t *testing.T, c client.Reader, name string) fleetv1alpha1.HubEvidence {
	t.Helper()
	var e fleetv1alpha1.HubEvidence
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: name}, &e))
	return e
}

// Put writes what the hub produces, without a cluster, when the store doesn't hold its digest, and nothing when it
// does.
func TestPutWritesOnlyANewDigest(t *testing.T) {
	c := newHub(t)
	s := NewStore(c, c)
	require.Equal(t, collector.RecordLimit(collector.RoleHub), s.Limit())

	name, digest, err := s.Put(t.Context(), knownExploited, exploited(cve1, false), "", nil)
	require.NoError(t, err)
	require.Equal(t, records.Digest(exploited(cve1, false)), digest)
	created := storedEvidence(t, c, name)
	require.Nil(t, created.Cluster)
	require.NotContains(t, created.Labels, fleetv1alpha1.LabelCluster)
	require.Equal(t, knownExploited, created.Labels[fleetv1alpha1.LabelSource])
	require.Equal(t, digest, created.Annotations[records.AnnotationDigest])

	again := exploited(cve1, false)
	again.Time = made.Add(time.Hour)
	_, _, err = s.Put(t.Context(), knownExploited, again, digest, nil)
	require.NoError(t, err)
	require.Equal(t, created.ResourceVersion, storedEvidence(t, c, name).ResourceVersion,
		"a new time alone writes nothing")

	stamps := map[string]string{"example.com/stamp": "1"}
	_, _, err = s.Put(t.Context(), knownExploited, exploited(cve1, true), digest, stamps)
	require.NoError(t, err)
	updated := storedEvidence(t, c, name)
	require.NotEqual(t, created.ResourceVersion, updated.ResourceVersion)
	require.JSONEq(t, `{"exploited": true}`, string(updated.Data.Raw))
	require.Equal(t, "1", updated.Annotations["example.com/stamp"], "the annotations join the digest")
}

// A hub that holds a record which the runtime doesn't know of takes the create as an update, and one that lost a record
// which the runtime knows of takes the update as a create.
func TestPutTurnsAlreadyExistsAndNotFoundAround(t *testing.T) {
	c := newHub(t)
	s := NewStore(c, c)
	name, digest, err := s.Put(t.Context(), knownExploited, exploited(cve1, false), "", nil)
	require.NoError(t, err)

	_, _, err = s.Put(t.Context(), knownExploited, exploited(cve1, true), "", nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"exploited": true}`, string(storedEvidence(t, c, name).Data.Raw))

	require.NoError(t, s.Delete(t.Context(), name))
	require.NoError(t, s.Delete(t.Context(), name), "a record that is gone is no error")
	_, _, err = s.Put(t.Context(), knownExploited, exploited(cve1, true), digest, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"exploited": true}`, string(storedEvidence(t, c, name).Data.Raw))
}

// Held lists the source's records that the hub produces, by the source's label, and leaves out those of a cluster,
// which the hub copies, and another source's.
func TestHeldListsTheSourceAloneByItsLabel(t *testing.T) {
	c := newHub(t)
	s := NewStore(c, c)
	want := map[string]string{}
	for _, r := range []collector.Record{exploited(cve1, false), exploited(cve2, true)} {
		name, digest, err := s.Put(t.Context(), knownExploited, r, "", nil)
		require.NoError(t, err)
		want[name] = digest
	}
	_, _, err := s.Put(t.Context(), "other", exploited(cve1, false), "", nil)
	require.NoError(t, err)
	copied, err := records.FleetEvidence(exploited(cve3, false), knownExploited, "local")
	require.NoError(t, err)
	require.NoError(t, c.Create(t.Context(), copied))

	held, err := s.Held(t.Context(), knownExploited)

	require.NoError(t, err)
	require.Equal(t, want, held)
}

// startStreams runs a streams runtime with opts until the test ends.
func startStreams(t *testing.T, opts streams.Options) *streams.Runtime {
	t.Helper()
	rt := streams.New(opts)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- rt.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-stopped)
	})
	return rt
}

// declaredByKnownExploited is what knownExploited declares: the hub role, exploitedType, and whether it watches.
func declaredByKnownExploited(watches bool) *records.Declared {
	return &records.Declared{
		Version: "1.0.0",
		Capabilities: collector.Capabilities{
			Roles: []collector.Role{collector.RoleHub},
			Produces: []collector.EvidenceType{{Type: exploitedType,
				Subjects: []schema.GroupKind{{Group: "example.com", Kind: "Vulnerability"}}}},
			Watches: watches,
		},
	}
}

// streamIs returns whether rt reports the collector's stream of the hub role, alone, in the state.
func streamIs(rt *streams.Runtime, name string, state configv1alpha1.CollectorStreamState) func() bool {
	return func() bool {
		reported := rt.Streams(name)
		return len(reported) == 1 && reported[0].Role == configv1alpha1.CollectorRoleHub && reported[0].State == state
	}
}

// A collector of the hub role reports its stream of the Hub role, and writes nothing of it into the hub: the
// Collector's status holds it.
func TestAHubCollectorReportsItsStreamAndWritesNoHeartbeat(t *testing.T) {
	c := newHub(t)
	s := NewStore(c, c)
	rt := startStreams(t, streams.Options{
		Stores: map[configv1alpha1.CollectorRole]streams.Store{configv1alpha1.CollectorRoleHub: s},
	})

	obj := &configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: knownExploited},
		Spec: configv1alpha1.CollectorSpec{Role: configv1alpha1.CollectorRoleHub}}
	rt.Sync(obj, declaredByKnownExploited(false))

	require.Eventually(t, streamIs(rt, knownExploited, configv1alpha1.CollectorStreamNone), 30*time.Second,
		20*time.Millisecond, "the runtime reports no stream of the hub role")
	held, err := s.Held(t.Context(), knownExploited)
	require.NoError(t, err)
	require.Empty(t, held)
}

// syncedWatcher opens streams that end their initial events at once and send nothing more, as the stream of a collector
// that streams no record, only its feed changes, does.
type syncedWatcher struct{}

func (syncedWatcher) Watch(ctx context.Context, _ string, _ *collectorv1alpha2.WatchRequest) (
	grpc.ServerStreamingClient[collectorv1alpha2.WatchResponse], error) {
	return &syncedStream{ctx: ctx}, nil
}

type syncedStream struct {
	grpc.ClientStream // the runtime calls Recv alone
	ctx               context.Context
	synced            bool
}

func (s *syncedStream) Recv() (*collectorv1alpha2.WatchResponse, error) {
	if !s.synced {
		s.synced = true
		end := &collectorv1alpha2.WatchEvent{Type: collectorv1alpha2.EventType_EVENT_TYPE_BOOKMARK, InitialEventsEnd: true}
		return &collectorv1alpha2.WatchResponse{Item: &collectorv1alpha2.WatchResponse_Event{Event: end}}, nil
	}
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}

// An answer, which an operation of the collector stored with its stamps, is no record of the collector's streams: Held
// leaves it out, so that neither the end of a stream's initial events nor the streams runtime's Forget deletes it,
// while both delete what the streams wrote. The operations that wrote it delete it themselves.
func TestAnAnswerIsLeftToTheOperationsThatWroteIt(t *testing.T) {
	c := newHub(t)
	s := NewStore(c, c)
	stamps := map[string]string{records.AnnotationInputs: "0a1b2c", records.AnnotationFeeds: "exploited-list=1"}
	answer, _, err := s.Put(t.Context(), knownExploited, exploited(cve1, true), "", stamps)
	require.NoError(t, err)
	streamed, _, err := s.Put(t.Context(), knownExploited, exploited(cve2, false), "", nil) // an earlier stream's
	require.NoError(t, err)
	rt := startStreams(t, streams.Options{
		Pool:   syncedWatcher{},
		Stores: map[configv1alpha1.CollectorRole]streams.Store{configv1alpha1.CollectorRoleHub: s},
		Context: func(context.Context) (*collectorv1alpha2.Context, error) {
			return &collectorv1alpha2.Context{Cluster: "local"}, nil
		},
	})
	gone := func(name string) bool {
		return apierrors.IsNotFound(c.Get(t.Context(), client.ObjectKey{Name: name}, &fleetv1alpha1.HubEvidence{}))
	}

	rt.Sync(&configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: knownExploited},
		Spec: configv1alpha1.CollectorSpec{Role: configv1alpha1.CollectorRoleHub}}, declaredByKnownExploited(true))

	// The stream is Live once the end of its initial events deleted what they left out.
	require.Eventually(t, streamIs(rt, knownExploited, configv1alpha1.CollectorStreamLive), 30*time.Second,
		20*time.Millisecond, "the stream doesn't get Live")
	require.True(t, gone(streamed), "the end of the initial events leaves the earlier stream's record")
	require.False(t, gone(answer), "the end of the initial events deletes the answer")
	held, err := s.Held(t.Context(), knownExploited)
	require.NoError(t, err)
	require.Empty(t, held)
	written, _, err := s.Put(t.Context(), knownExploited, exploited(cve3, true), "", nil) // as a stream writes
	require.NoError(t, err)

	require.NoError(t, rt.Forget(t.Context(), knownExploited))

	require.True(t, gone(written), "Forget leaves what the streams wrote")
	require.False(t, gone(answer), "Forget deletes the answer")
}
