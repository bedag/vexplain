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

// Package storetest holds the conformance suite of the stores: what every store beneath the API servers does, the
// one in memory as well as the SQL ones. A store's tests call Run.
package storetest

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"

	"github.com/bedag/vexplain/internal/apiserver/store"
)

const (
	group        = "cluster.vexplain.bedag.ch"
	teamA, teamB = "team-a", "team-b"
	appLabel     = "app"
	shop, cart   = "shop", "cart"
	// wait is how long a test waits for an event, or for a watch to end.
	wait = 5 * time.Second
)

var (
	evidences = schema.GroupResource{Group: group, Resource: "evidences"}       // cluster-scoped
	reports   = schema.GroupResource{Group: group, Resource: "resourcereports"} // namespaced
	shopOnly  = labels.SelectorFromSet(labels.Set{appLabel: shop})
)

// Run runs the conformance suite. newStore returns an empty store that keeps the history of at most 100 changes,
// and registers its own cleanup.
func Run(t *testing.T, newStore func(t *testing.T) store.Store) {
	tests := []struct {
		name string
		test func(t *testing.T, s store.Store)
	}{
		{"create and get", createAndGet},
		{"create twice", createTwice},
		{"missing", missing},
		{"versions rise across resources", versionsRise},
		{"update preconditions", updatePreconditions},
		{"delete preconditions", deletePreconditions},
		{"copies", copies},
		{"list filters and orders", listFiltersAndOrders},
		{"list pages", listPages},
		{"foreign continue token", func(t *testing.T, s store.Store) { foreignContinueToken(t, s, newStore(t)) }},
		{"large object", largeObject},
		{"watch from now", watchFromNow},
		{"watch from a version", watchFromVersion},
		{"watch filters", watchFilters},
		{"selection", selection},
		{"expired", func(t *testing.T, s store.Store) { expired(t, s, newStore(t)) }},
		{"context ends", contextEnds},
		{"slow watcher", slowWatcher},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) { tc.test(t, newStore(t)) })
	}
}

func createAndGet(t *testing.T, s store.Store) {
	for _, o := range []store.Object{evidence("evidence-1"), report(teamA, shop, shop)} {
		got := create(t, s, o)
		require.NotZero(t, got.ResourceVersion)
		require.Equal(t, got, get(t, s, o.Key))
	}
}

func createTwice(t *testing.T, s store.Store) {
	first := create(t, s, report(teamA, shop, shop))
	_, err := s.Create(t.Context(), report(teamA, shop, cart))
	require.ErrorIs(t, err, store.ErrAlreadyExists)
	require.Equal(t, first, get(t, s, first.Key))
	// The same name in another namespace, or of another resource, is another object.
	create(t, s, report(teamB, shop, shop))
	create(t, s, evidence(shop))
}

func missing(t *testing.T, s store.Store) {
	other := create(t, s, report(teamA, shop, shop))
	for _, key := range []store.Key{
		{Resource: reports, Namespace: teamA, Name: "missing"},
		{Resource: reports, Namespace: teamB, Name: other.Name},
		{Resource: evidences, Name: other.Name},
	} {
		_, err := s.Get(t.Context(), key)
		require.ErrorIs(t, err, store.ErrNotFound, key)
		// A missing object is ErrNotFound whatever the version, never ErrConflict.
		for _, version := range []uint64{0, other.ResourceVersion} {
			_, err = s.Update(t.Context(), store.Object{Key: key, Labels: other.Labels, Data: other.Data, ResourceVersion: version})
			require.ErrorIs(t, err, store.ErrNotFound, key)
			_, err = s.Delete(t.Context(), key, version)
			require.ErrorIs(t, err, store.ErrNotFound, key)
		}
	}
}

func versionsRise(t *testing.T, s store.Store) {
	e := create(t, s, evidence("evidence-1"))
	r := create(t, s, report(teamA, shop, shop))
	u := update(t, s, with(r, shop, "changed"))
	d := remove(t, s, e.Key, 0)
	versions := []uint64{e.ResourceVersion, r.ResourceVersion, u.ResourceVersion, d.ResourceVersion}
	for i := 1; i < len(versions); i++ {
		require.Greater(t, versions[i], versions[i-1], "the versions of the writes: %v", versions)
	}
	for _, resource := range []schema.GroupResource{evidences, reports} {
		require.GreaterOrEqual(t, list(t, s, resource, store.ListOptions{}).ResourceVersion, d.ResourceVersion, resource)
	}
}

func updatePreconditions(t *testing.T, s store.Store) {
	created := create(t, s, report(teamA, shop, shop))
	updated := update(t, s, with(created, cart, "second"))
	require.Greater(t, updated.ResourceVersion, created.ResourceVersion)
	require.Equal(t, updated, get(t, s, created.Key))

	_, err := s.Update(t.Context(), with(created, shop, "stale"))
	require.ErrorIs(t, err, store.ErrConflict)
	require.Equal(t, updated, get(t, s, created.Key))

	unconditional := with(created, shop, "third")
	unconditional.ResourceVersion = 0
	got := update(t, s, unconditional)
	require.Greater(t, got.ResourceVersion, updated.ResourceVersion)
	require.Equal(t, got, get(t, s, created.Key))
}

func deletePreconditions(t *testing.T, s store.Store) {
	created := create(t, s, report(teamA, shop, shop))
	updated := update(t, s, with(created, shop, "second"))
	_, err := s.Delete(t.Context(), created.Key, created.ResourceVersion)
	require.ErrorIs(t, err, store.ErrConflict)
	require.Equal(t, updated, get(t, s, created.Key))

	deleted := remove(t, s, created.Key, updated.ResourceVersion)
	require.Greater(t, deleted.ResourceVersion, updated.ResourceVersion)
	updated.ResourceVersion = deleted.ResourceVersion
	require.Equal(t, updated, deleted)
	_, err = s.Get(t.Context(), created.Key)
	require.ErrorIs(t, err, store.ErrNotFound)

	// Version 0 deletes whatever the version.
	other := create(t, s, report(teamB, shop, shop))
	remove(t, s, other.Key, 0)
	_, err = s.Get(t.Context(), other.Key)
	require.ErrorIs(t, err, store.ErrNotFound)
}

func copies(t *testing.T, s store.Store) {
	// stored returns, built anew, what the store must hold after a write of app, at version.
	stored := func(app string, version uint64) store.Object {
		o := report(teamA, shop, app)
		o.ResourceVersion = version
		return o
	}
	unchanged := func(want store.Object) {
		t.Helper()
		require.Equal(t, want, get(t, s, want.Key))
	}

	in := report(teamA, shop, shop)
	created := create(t, s, in)
	scribble(in)
	scribble(created)
	unchanged(stored(shop, created.ResourceVersion))
	scribble(get(t, s, in.Key))
	unchanged(stored(shop, created.ResourceVersion))

	in = stored(cart, created.ResourceVersion)
	updated := update(t, s, in)
	scribble(in)
	scribble(updated)
	unchanged(stored(cart, updated.ResourceVersion))
	scribble(list(t, s, reports, store.ListOptions{}).Objects[0])
	unchanged(stored(cart, updated.ResourceVersion))

	// The watch replays the update, and then sends the next one as it happens.
	w := watchOf(t, s, reports, store.WatchOptions{ResourceVersion: created.ResourceVersion})
	scribble(next(t, w).Object)
	unchanged(stored(cart, updated.ResourceVersion))
	last := update(t, s, stored(shop, updated.ResourceVersion))
	scribble(next(t, w).Object)
	unchanged(stored(shop, last.ResourceVersion))
}

func listFiltersAndOrders(t *testing.T, s store.Store) {
	// Created in another order than a list returns them; by name alone, team-b's a would come before team-a's c. bA
	// is team-b's a.
	bA := create(t, s, report(teamB, "a", cart))
	aC := create(t, s, report(teamA, "c", shop))
	aA := create(t, s, report(teamA, "a", cart))
	bB := create(t, s, report(teamB, "b", shop))
	e := create(t, s, evidence("a"))
	for _, tc := range []struct {
		opts store.ListOptions
		want []store.Object
	}{
		{store.ListOptions{}, []store.Object{aA, aC, bA, bB}},
		{store.ListOptions{Namespace: teamA}, []store.Object{aA, aC}},
		{store.ListOptions{Selector: shopOnly}, []store.Object{aC, bB}},
		{store.ListOptions{Namespace: teamB, Selector: shopOnly}, []store.Object{bB}},
	} {
		require.Equal(t, tc.want, list(t, s, reports, tc.opts).Objects, "%+v", tc.opts)
	}
	require.Equal(t, []store.Object{e}, list(t, s, evidences, store.ListOptions{}).Objects)
}

func listPages(t *testing.T, s store.Store) {
	all := make([]store.Object, 5) // in the order a list returns them, a to e
	for _, i := range []int{4, 2, 0, 3, 1} {
		all[i] = create(t, s, report(teamA, string(rune('a'+i)), shop))
	}
	first := list(t, s, reports, store.ListOptions{Limit: 2})
	require.Equal(t, all[:2], first.Objects)
	require.NotEmpty(t, first.Continue)
	// A write between the pages raises the store's version, and the pages keep the first page's.
	create(t, s, evidence("between"))

	second := list(t, s, reports, store.ListOptions{Limit: 2, Continue: first.Continue})
	require.Equal(t, all[2:4], second.Objects)
	require.NotEmpty(t, second.Continue)
	require.Equal(t, first.ResourceVersion, second.ResourceVersion)

	third := list(t, s, reports, store.ListOptions{Limit: 2, Continue: second.Continue})
	require.Equal(t, all[4:], third.Objects)
	require.Empty(t, third.Continue)
	require.Equal(t, first.ResourceVersion, third.ResourceVersion)

	whole := list(t, s, reports, store.ListOptions{Limit: 5})
	require.Equal(t, all, whole.Objects)
	require.Empty(t, whole.Continue)
}

func foreignContinueToken(t *testing.T, s, other store.Store) {
	_, err := s.List(t.Context(), reports, store.ListOptions{Continue: "not-a-token"})
	require.ErrorIs(t, err, store.ErrExpired)

	// A token of another store, at a version this one hasn't reached, as after a store was wiped.
	for _, name := range []string{"a", "b", "c"} {
		create(t, s, report(teamA, name, shop))
	}
	page := list(t, s, reports, store.ListOptions{Limit: 1})
	_, err = other.List(t.Context(), reports, store.ListOptions{Limit: 1, Continue: page.Continue})
	require.ErrorIs(t, err, store.ErrExpired)
}

func largeObject(t *testing.T, s store.Store) {
	o := report(teamA, shop, shop)
	o.Data = make([]byte, 3<<20) // more than etcd's 1.5 MiB
	for i := range o.Data {
		o.Data[i] = byte(i % 251) // a prime period, so that a shifted or cut copy differs
	}
	_, err := s.Create(t.Context(), o)
	require.NoError(t, err)
	got, err := s.Get(t.Context(), o.Key)
	require.NoError(t, err)
	// Not require.Equal, whose message on a failure would print megabytes.
	require.True(t, string(o.Data) == string(got.Data), "the data came back changed: %d bytes of %d", len(got.Data), len(o.Data))
}

func watchFromNow(t *testing.T, s store.Store) {
	create(t, s, report(teamA, "before", shop))
	w := watchOf(t, s, reports, store.WatchOptions{})
	after := create(t, s, report(teamA, "after", shop))
	require.Equal(t, store.Event{Type: watch.Added, Object: after}, next(t, w))
}

func watchFromVersion(t *testing.T, s store.Store) {
	// A list of the empty store gives a version too, and a watch from it sees the first write: 0 means "from now".
	empty := list(t, s, reports, store.ListOptions{})
	created := create(t, s, report(teamA, shop, shop))
	first := update(t, s, with(created, shop, "first"))
	second := update(t, s, with(first, shop, "second"))
	fromList := watchOf(t, s, reports, store.WatchOptions{ResourceVersion: empty.ResourceVersion})
	fromCreate := watchOf(t, s, reports, store.WatchOptions{ResourceVersion: created.ResourceVersion})
	require.Equal(t, store.Event{Type: watch.Added, Object: created}, next(t, fromList))
	for _, w := range []<-chan store.Event{fromList, fromCreate} {
		require.Equal(t, store.Event{Type: watch.Modified, Object: first}, next(t, w))
		require.Equal(t, store.Event{Type: watch.Modified, Object: second}, next(t, w))
	}

	deleted := remove(t, s, second.Key, 0)
	gone := second
	gone.ResourceVersion = deleted.ResourceVersion
	for _, w := range []<-chan store.Event{fromList, fromCreate} {
		require.Equal(t, store.Event{Type: watch.Deleted, Object: gone}, next(t, w))
	}
}

func watchFilters(t *testing.T, s store.Store) {
	start := list(t, s, reports, store.ListOptions{}).ResourceVersion
	live := watchOf(t, s, reports, store.WatchOptions{Namespace: teamA})
	create(t, s, report(teamB, shop, shop))
	create(t, s, evidence(shop))
	mine := create(t, s, report(teamA, shop, shop))
	replayed := watchOf(t, s, reports, store.WatchOptions{Namespace: teamA, ResourceVersion: start})
	for _, w := range []<-chan store.Event{live, replayed} {
		require.Equal(t, store.Event{Type: watch.Added, Object: mine}, next(t, w))
	}
}

func selection(t *testing.T, s store.Store) {
	start := list(t, s, reports, store.ListOptions{}).ResourceVersion
	live := watchOf(t, s, reports, store.WatchOptions{Selector: shopOnly})
	create(t, s, report(teamA, "other", cart))
	created := create(t, s, report(teamA, shop, shop))
	out := update(t, s, with(created, cart, "relabelled"))
	still := update(t, s, with(out, cart, "still a cart"))
	in := update(t, s, with(still, shop, "back"))
	changed := update(t, s, with(in, shop, "changed"))
	// The object leaves the selection in its last state that matched, at the version of the change.
	left := created
	left.ResourceVersion = out.ResourceVersion
	want := []store.Event{
		{Type: watch.Added, Object: created},
		{Type: watch.Deleted, Object: left},
		{Type: watch.Added, Object: in},
		{Type: watch.Modified, Object: changed},
	}
	replayed := watchOf(t, s, reports, store.WatchOptions{Selector: shopOnly, ResourceVersion: start})
	for _, w := range []<-chan store.Event{live, replayed} {
		for _, e := range want {
			require.Equal(t, e, next(t, w))
		}
	}
}

func expired(t *testing.T, s, wiped store.Store) {
	versions := make([]uint64, 150)
	for i := range versions {
		versions[i] = create(t, s, evidence(fmt.Sprintf("evidence-%03d", i))).ResourceVersion
	}
	_, err := s.Watch(t.Context(), evidences, store.WatchOptions{ResourceVersion: versions[0]})
	require.ErrorIs(t, err, store.ErrExpired)
	e := next(t, watchOf(t, s, evidences, store.WatchOptions{ResourceVersion: versions[148]}))
	require.Equal(t, watch.Added, e.Type)
	require.Equal(t, versions[149], e.Object.ResourceVersion)

	// A version the store hasn't reached, as after it was wiped, can't be served either.
	_, err = wiped.Watch(t.Context(), evidences, store.WatchOptions{ResourceVersion: versions[149]})
	require.ErrorIs(t, err, store.ErrExpired)
}

func contextEnds(t *testing.T, s store.Store) {
	ctx, cancel := context.WithCancel(t.Context())
	w, err := s.Watch(ctx, reports, store.WatchOptions{})
	require.NoError(t, err)
	cancel()
	select {
	case _, ok := <-w:
		require.False(t, ok, "an event came where the watch should have ended")
	case <-time.After(wait):
		require.FailNow(t, "the watch's channel is still open 5 seconds after its context ended")
	}
	// The store has let go of the watch: a write finds no closed channel to send to.
	create(t, s, report(teamA, shop, shop))
}

func slowWatcher(t *testing.T, s store.Store) {
	w := watchOf(t, s, evidences, store.WatchOptions{})
	versions := make([]uint64, 2000)
	done := make(chan error, 1)
	go func() {
		for i := range versions {
			o, err := s.Create(t.Context(), evidence(fmt.Sprintf("evidence-%04d", i)))
			if err != nil {
				done <- err
				return
			}
			versions[i] = o.ResourceVersion
		}
		done <- nil
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		require.FailNow(t, "2000 creates took more than 30 seconds beside a watch that nobody reads")
	}
	// The watch may have been closed, but what it sent before is the creates, in order and without a gap.
	for i := range versions {
		select {
		case e, ok := <-w:
			if !ok {
				return
			}
			require.Equal(t, watch.Added, e.Type)
			require.Equal(t, versions[i], e.Object.ResourceVersion, "event %d", i)
		case <-time.After(wait):
			require.FailNow(t, "the watch neither sends its next event nor ends")
		}
	}
}

func evidence(name string) store.Object {
	return store.Object{Key: store.Key{Resource: evidences, Name: name}, Labels: map[string]string{appLabel: shop}, Data: []byte(name)}
}

func report(namespace, name, app string) store.Object {
	return store.Object{
		Key:    store.Key{Resource: reports, Namespace: namespace, Name: name},
		Labels: map[string]string{appLabel: app},
		Data:   []byte(namespace + "/" + name + " of " + app),
	}
}

// with returns o with the label app and the data in place of its own, built anew.
func with(o store.Object, app, data string) store.Object {
	o.Labels = map[string]string{appLabel: app}
	o.Data = []byte(data)
	return o
}

// scribble changes o's labels and data in place, as a careless caller might.
func scribble(o store.Object) {
	o.Labels[appLabel] = "scribbled"
	o.Data[0] = '!'
}

// create creates o, and checks that the store returns it with its version.
func create(t *testing.T, s store.Store, o store.Object) store.Object {
	t.Helper()
	got, err := s.Create(t.Context(), o)
	require.NoError(t, err)
	o.ResourceVersion = got.ResourceVersion
	require.Equal(t, o, got)
	return got
}

// update updates o, and checks that the store returns it with its new version.
func update(t *testing.T, s store.Store, o store.Object) store.Object {
	t.Helper()
	got, err := s.Update(t.Context(), o)
	require.NoError(t, err)
	o.ResourceVersion = got.ResourceVersion
	require.Equal(t, o, got)
	return got
}

func remove(t *testing.T, s store.Store, key store.Key, version uint64) store.Object {
	t.Helper()
	got, err := s.Delete(t.Context(), key, version)
	require.NoError(t, err)
	return got
}

func get(t *testing.T, s store.Store, key store.Key) store.Object {
	t.Helper()
	got, err := s.Get(t.Context(), key)
	require.NoError(t, err)
	return got
}

func list(t *testing.T, s store.Store, resource schema.GroupResource, opts store.ListOptions) store.ListResult {
	t.Helper()
	got, err := s.List(t.Context(), resource, opts)
	require.NoError(t, err)
	return got
}

func watchOf(t *testing.T, s store.Store, resource schema.GroupResource, opts store.WatchOptions) <-chan store.Event {
	t.Helper()
	w, err := s.Watch(t.Context(), resource, opts)
	require.NoError(t, err)
	return w
}

// next returns the next event of w, and fails the test when none comes in time.
func next(t *testing.T, w <-chan store.Event) store.Event {
	t.Helper()
	select {
	case e, ok := <-w:
		require.True(t, ok, "the watch ended")
		return e
	case <-time.After(wait):
		require.FailNow(t, "no event came in time")
		return store.Event{}
	}
}
