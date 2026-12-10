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
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/collector/streams"
	"github.com/bedag/vexplain/sdk/collector"
)

// stored returns the record of the name that the spoke API server holds.
func stored(t *testing.T, c client.Reader, name string) clusterv1alpha1.SpokeEvidence {
	t.Helper()
	var e clusterv1alpha1.SpokeEvidence
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: name}, &e))
	return e
}

// Put writes a record whose digest the store doesn't hold, and nothing when it does, as a new stream that sends every
// record again finds.
func TestPutWritesOnlyANewDigest(t *testing.T) {
	api := spokeAPI(t)
	s := streams.SpokeStore(api, api)
	require.Equal(t, collector.RecordLimit(collector.RoleSpoke), s.Limit())

	name, digest, err := s.Put(t.Context(), scan, keys("a", 1), "", nil)
	require.NoError(t, err)
	require.Equal(t, s.Name(scan, keysType, keys("a", 1).Subject), name)
	require.Equal(t, records.Digest(keys("a", 1)), digest)
	created := stored(t, api, name)
	require.Equal(t, digest, created.Annotations[records.AnnotationDigest])
	require.Equal(t, scan, created.Labels[clusterv1alpha1.LabelSource])

	again := keys("a", 1)
	again.Time = t0.Add(time.Hour)
	_, same, err := s.Put(t.Context(), scan, again, digest, nil)
	require.NoError(t, err)
	require.Equal(t, digest, same)
	require.Equal(t, created.ResourceVersion, stored(t, api, name).ResourceVersion, "a new time alone writes nothing")

	_, changed, err := s.Put(t.Context(), scan, keys("a", 2), digest, nil)
	require.NoError(t, err)
	updated := stored(t, api, name)
	require.NotEqual(t, created.ResourceVersion, updated.ResourceVersion)
	require.Equal(t, changed, updated.Annotations[records.AnnotationDigest])
	require.JSONEq(t, `{"keys": 2}`, string(updated.Data.Raw))
}

// A store that holds a record which the runtime doesn't know of, as one that another process wrote, takes the create
// as an update; one that lost a record which the runtime knows of, as one that someone deleted, takes the update as a
// create.
func TestPutTurnsAlreadyExistsAndNotFoundAround(t *testing.T) {
	api := spokeAPI(t)
	s := streams.SpokeStore(api, api)
	name, digest, err := s.Put(t.Context(), scan, keys("a", 1), "", nil)
	require.NoError(t, err)

	_, _, err = s.Put(t.Context(), scan, keys("a", 2), "", nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"keys": 2}`, string(stored(t, api, name).Data.Raw))

	require.NoError(t, s.Delete(t.Context(), name))
	require.NoError(t, s.Delete(t.Context(), name), "a record that is gone is no error")
	_, _, err = s.Put(t.Context(), scan, keys("a", 3), digest, nil)
	require.NoError(t, err)
	require.JSONEq(t, `{"keys": 3}`, string(stored(t, api, name).Data.Raw))

	require.NoError(t, s.Delete(t.Context(), name))
	var gone clusterv1alpha1.SpokeEvidence
	require.True(t, apierrors.IsNotFound(api.Get(t.Context(), client.ObjectKey{Name: name}, &gone)))
}

// Held lists the records of the source alone, by its label, with their digests.
func TestHeldListsTheSourceAloneByItsLabel(t *testing.T) {
	api := spokeAPI(t)
	s := streams.SpokeStore(api, api)
	want := map[string]string{}
	for _, r := range []collector.Record{keys("a", 1), keys("b", 2)} {
		name, digest, err := s.Put(t.Context(), scan, r, "", nil)
		require.NoError(t, err)
		want[name] = digest
	}
	_, _, err := s.Put(t.Context(), "other", keys("a", 1), "", nil)
	require.NoError(t, err)

	held, err := s.Held(t.Context(), scan)

	require.NoError(t, err)
	require.Equal(t, want, held)
}

// A record is measured as the SDK measures it: its proto, with its data gzipped above collector.CompressAbove. One of
// about 30 MiB after compression passes a spoke's 32 MiB, though its gzipped data, in base64 in the stored JSON, takes
// 40 MiB there, which the spoke API server's requests take.
func TestARecordIsMeasuredAsTheSDKMeasuresIt(t *testing.T) {
	small := keys("a", 1)
	p, err := small.Proto()
	require.NoError(t, err)
	require.NoError(t, streams.CheckSize(small, proto.Size(p)))
	var refusal *collector.Refusal
	require.ErrorAs(t, streams.CheckSize(small, proto.Size(p)-1), &refusal)
	require.Equal(t, collector.ReasonTooLarge, refusal.Reason)

	random := make([]byte, 30<<20)
	_, err = rand.Read(random)
	require.NoError(t, err)
	large := keys("a", 0)
	large.Data = json.RawMessage(`{"blob": "` + base64.StdEncoding.EncodeToString(random) + `"}`)
	p, err = large.Proto()
	require.NoError(t, err)
	require.Greater(t, proto.Size(p), 29<<20, "about 30 MiB after compression")
	require.NoError(t, streams.CheckSize(large, collector.RecordLimit(collector.RoleSpoke)))
}
