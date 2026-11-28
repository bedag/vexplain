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

package store_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/bedag/vexplain/internal/apiserver/store"
)

func TestNextVersion(t *testing.T) {
	for _, tc := range []struct {
		previous uint64
		now      time.Time
		want     uint64
	}{
		{5, time.UnixMicro(100), 100},   // the clock is ahead
		{100, time.UnixMicro(100), 101}, // the clock is where the previous write left it
		{200, time.UnixMicro(100), 201}, // the clock is behind
		{7, time.Unix(-1, 0), 8},        // the clock is before the epoch
	} {
		require.Equal(t, tc.want, store.NextVersion(tc.previous, tc.now), "after %d at %v", tc.previous, tc.now)
	}
}

func TestTheHistoryKeepsWithinItsBytes(t *testing.T) {
	const s = 1000 // the feed's start
	evidences := schema.GroupResource{Group: "cluster.vexplain.bedag.ch", Resource: "evidences"}
	f := store.NewFeed(store.Options{History: 100, HistoryBytes: 300, Buffer: 10}, s)
	// publish publishes the change at version to an object of size bytes, from before unless that is nil, and returns
	// the object.
	publish := func(version uint64, before *store.Object, name string, size int) *store.Object {
		after := &store.Object{
			Key:             store.Key{Resource: evidences, Name: name},
			Data:            make([]byte, size),
			ResourceVersion: version,
		}
		f.Publish(version, before, after)
		return after
	}
	// sends checks that a watch from version replays the changes at want, and nothing else: the replay is in the
	// watch's channel when Watch returns.
	sends := func(from uint64, want ...uint64) {
		t.Helper()
		w, err := f.Watch(t.Context(), evidences, store.WatchOptions{ResourceVersion: from})
		require.NoError(t, err, "a watch from %d", from)
		got := make([]uint64, len(w))
		for i := range got {
			got[i] = (<-w).Object.ResourceVersion
		}
		require.Equal(t, want, got, "a watch from %d", from)
	}
	expired := func(from uint64) {
		t.Helper()
		_, err := f.Watch(t.Context(), evidences, store.WatchOptions{ResourceVersion: from})
		require.ErrorIs(t, err, store.ErrExpired, "a watch from %d", from)
	}

	for v := uint64(s + 1); v <= s+4; v++ {
		publish(v, nil, fmt.Sprintf("evidence-%d", v), 100)
	}
	expired(s)
	sends(s+1, s+2, s+3, s+4)

	// The newest change stays, though it holds more than the bound alone.
	big := publish(s+5, nil, "big", 500)
	sends(s+4, s+5)
	expired(s + 3)

	// The object before a change counts too: the update holds 600 bytes, so the create after it stays alone.
	publish(s+6, big, "big", 100)
	publish(s+7, nil, "after", 100)
	sends(s+6, s+7)
	expired(s + 5)
}
