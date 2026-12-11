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
	f := store.NewFeed(store.Options{History: 100, HistoryBytes: 300, Buffer: 10}, s)
	// sends checks that a watch from version replays the changes at want, and nothing else.
	sends := func(from uint64, want ...uint64) {
		t.Helper()
		got, open := drain(watchOf(t, f, from))
		require.Equal(t, want, got, "a watch from %d", from)
		require.True(t, open, "a watch from %d", from)
	}
	expired := func(from uint64) {
		t.Helper()
		_, err := f.Watch(t.Context(), evidences, store.WatchOptions{ResourceVersion: from})
		require.ErrorIs(t, err, store.ErrExpired, "a watch from %d", from)
	}

	for v := uint64(s + 1); v <= s+4; v++ {
		publish(f, v, nil, fmt.Sprintf("evidence-%d", v), 100)
	}
	expired(s)
	sends(s+1, s+2, s+3, s+4)

	// The newest change stays, though it holds more than the bound alone.
	big := publish(f, s+5, nil, "big", 500)
	sends(s+4, s+5)
	expired(s + 3)

	// The object before a change counts too: the update holds 600 bytes, so the create after it stays alone.
	publish(f, s+6, big, "big", 100)
	publish(f, s+7, nil, "after", 100)
	sends(s+6, s+7)
	expired(s + 5)
}

func TestAWatchOverTheByteBoundIsClosed(t *testing.T) {
	f := store.NewFeed(store.Options{History: 100, Buffer: 100, BufferBytes: 250}, s)
	w := watchOf(t, f, 0)
	created := publish(f, s+1, nil, "evidence", 100)
	publish(f, s+2, created, "evidence", 100) // 200 bytes with the object before it: 300 in all
	got, open := drain(w)
	require.Equal(t, []uint64{s + 1}, got)
	require.False(t, open, "a watch that would hold 300 bytes, with a bound of 250")
}

func TestAnOversizedEventIntoAnEmptyBufferIsDelivered(t *testing.T) {
	f := store.NewFeed(store.Options{History: 100, Buffer: 100, BufferBytes: 250}, s)
	read, unread := watchOf(t, f, 0), watchOf(t, f, 0)
	publish(f, s+1, nil, "large", 1000)
	got, open := drain(read)
	require.Equal(t, []uint64{s + 1}, got)
	require.True(t, open)

	// Once read, the large event leaves room for the next one; while it waits, the next one passes the bound.
	publish(f, s+2, nil, "small", 100)
	got, open = drain(read)
	require.Equal(t, []uint64{s + 2}, got)
	require.True(t, open)
	got, open = drain(unread)
	require.Equal(t, []uint64{s + 1}, got)
	require.False(t, open)
}

// Every watch, and every replay, sends the objects that the history holds, not copies of them: a large write costs one
// copy of its data whatever the number of watches.
func TestTheWatchesShareTheHistorysObjects(t *testing.T) {
	f := store.NewFeed(store.Options{History: 100, Buffer: 100}, s)
	live := []<-chan store.Event{watchOf(t, f, 0), watchOf(t, f, 0)}
	created := publish(f, s+1, nil, "large", 1<<20)
	updated := publish(f, s+2, created, "large", 1<<20)
	replays := []<-chan store.Event{watchOf(t, f, s), watchOf(t, f, s)}
	for _, w := range append(live, replays...) {
		e := <-w
		require.Same(t, &created.Data[0], &e.Object.Data[0], "the create's object")
		e = <-w
		require.Same(t, &updated.Data[0], &e.Object.Data[0], "the update's object")
		require.Same(t, &created.Data[0], &e.Previous.Data[0], "the object before the update")
	}
}

// A deletion's event holds the deleted object once, as its object and as the one before it.
func TestADeletionCountsItsObjectOnce(t *testing.T) {
	f := store.NewFeed(store.Options{History: 100, Buffer: 100, BufferBytes: 250}, s)
	w := watchOf(t, f, 0)
	created := publish(f, s+1, nil, "evidence", 100)
	f.Publish(s+2, created, nil) // 100 bytes more: 200 in all
	got, open := drain(w)
	require.Equal(t, []uint64{s + 1, s + 2}, got)
	require.True(t, open, "a watch that holds 200 bytes, with a bound of 250")
}

func TestAReplayLargerThanTheBoundKeepsTheWatchOpen(t *testing.T) {
	f := store.NewFeed(store.Options{History: 100, Buffer: 100, BufferBytes: 250}, s)
	for v := uint64(s + 1); v <= s+3; v++ {
		publish(f, v, nil, fmt.Sprintf("evidence-%d", v), 100)
	}
	w := watchOf(t, f, s) // replays 300 bytes
	publish(f, s+4, nil, "evidence-4", 100)
	publish(f, s+5, nil, "evidence-5", 100) // the live events hold 200 bytes
	got, open := drain(w)
	require.Equal(t, []uint64{s + 1, s + 2, s + 3, s + 4, s + 5}, got)
	require.True(t, open)
}

// s is the version of the feeds in these tests before their first change.
const s = 1000

var evidences = schema.GroupResource{Group: "cluster.vexplain.bedag.ch", Resource: "spokeevidences"}

// publish publishes to f the change at version to an object named name of size bytes, from before unless that is nil,
// and returns the object.
func publish(f *store.Feed, version uint64, before *store.Object, name string, size int) *store.Object {
	after := &store.Object{
		Key:             store.Key{Resource: evidences, Name: name},
		Data:            make([]byte, size),
		ResourceVersion: version,
	}
	f.Publish(version, before, after)
	return after
}

// watchOf watches f from version from, 0 for now.
func watchOf(t *testing.T, f *store.Feed, from uint64) <-chan store.Event {
	t.Helper()
	w, err := f.Watch(t.Context(), evidences, store.WatchOptions{ResourceVersion: from})
	require.NoError(t, err, "a watch from %d", from)
	return w
}

// drain returns the versions of the events in w, and whether w is still open. A feed sends a watch its events, and
// closes it, before Watch or Publish returns, so drain never waits.
func drain(w <-chan store.Event) ([]uint64, bool) {
	var got []uint64
	for {
		select {
		case e, ok := <-w:
			if !ok {
				return got, false
			}
			got = append(got, e.Object.ResourceVersion)
		default:
			return got, true
		}
	}
}
