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
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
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
	tierLabel    = "tier"
	shop, cart   = "shop", "cart"
	// wait is how long a test waits for an event, or for a watch to end.
	wait = 5 * time.Second
)

var (
	evidences = schema.GroupResource{Group: group, Resource: "spokeevidences"}  // cluster-scoped
	reports   = schema.GroupResource{Group: group, Resource: "resourcereports"} // namespaced
	shopOnly  = labels.SelectorFromSet(labels.Set{appLabel: shop})
)

// Run runs the conformance suite. newStore returns a new, empty store with opts, independent of every store that it
// returned before: a write to one never shows in another. It registers its own cleanup. opts.HistoryBytes and
// opts.BufferBytes are 0.
func Run(t *testing.T, opts store.Options, newStore func(t *testing.T) store.Store) {
	require.Zero(t, opts.HistoryBytes, "the suite counts the history in changes, not in bytes")
	require.Zero(t, opts.BufferBytes, "the suite counts a watch's buffer in events, not in bytes")
	tests := []struct {
		name string
		test func(t *testing.T, s store.Store)
	}{
		{"create and get", createAndGet},
		{"create twice", createTwice},
		{"missing", missing},
		{"versions rise across resources", versionsRise},
		{"current version", currentVersion},
		{"versions grow across stores", func(t *testing.T, s store.Store) { versionsGrowAcrossStores(t, s, newStore) }},
		{"update preconditions", updatePreconditions},
		{"delete preconditions", deletePreconditions},
		{"concurrent updates", concurrentUpdates},
		{"update against delete", updateAgainstDelete},
		{"copies", copies},
		{"list filters and orders", listFiltersAndOrders},
		{"list pages", listPages},
		{"list pages under a filter", listPagesUnderAFilter},
		{"list pages under a byte budget", listPagesUnderAByteBudget},
		{"list selects as Match does", listSelectsAsMatch},
		{"foreign continue token", func(t *testing.T, s store.Store) { foreignContinueToken(t, s, newStore(t)) }},
		{"large object", largeObject},
		{"watch from now", watchFromNow},
		{"watch from a version", watchFromVersion},
		{"watch filters", watchFilters},
		{"selection", selection},
		{"list then watch under writes", func(t *testing.T, s store.Store) { listThenWatchUnderWrites(t, s, opts) }},
		{"expired", func(t *testing.T, s store.Store) { expired(t, s, newStore(t), opts) }},
		{"context ends", contextEnds},
		{"slow watcher", func(t *testing.T, s store.Store) { slowWatcher(t, s, opts) }},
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

// currentVersion checks that the store's version covers every write up to it, whose events are by then in the channel
// of each watch that was open, so that a bookmark at it passes no event.
func currentVersion(t *testing.T, s store.Store) {
	empty := current(t, s)
	require.NotZero(t, empty)
	require.Equal(t, empty, list(t, s, reports, store.ListOptions{}).ResourceVersion)

	w := watchOf(t, s, reports, store.WatchOptions{})
	created := create(t, s, report(teamA, shop, shop))
	updated := update(t, s, with(created, shop, "changed"))
	require.GreaterOrEqual(t, current(t, s), updated.ResourceVersion)
	for _, want := range []store.Event{added(created), modified(created, updated)} {
		select {
		case e := <-w:
			require.Equal(t, want, e)
		default: // never waits
			require.FailNow(t, "the event of a write at or below the store's version is not in the watch's channel")
		}
	}
}

// versionsGrowAcrossStores checks that a store starts above every version that a store before it handed out, as one
// does on data that was wiped, or on the same data after a restart: a watch and a continue token of the earlier store
// are ErrExpired, and never served from versions that the later store reuses.
func versionsGrowAcrossStores(t *testing.T, s store.Store, newStore func(t *testing.T) store.Store) {
	create(t, s, report(teamA, "a", shop))
	v := create(t, s, report(teamA, "b", shop)).ResourceVersion
	page := list(t, s, reports, store.ListOptions{Limit: 1})
	require.NotEmpty(t, page.Continue)

	time.Sleep(time.Millisecond)
	later := newStore(t)
	require.Greater(t, list(t, later, reports, store.ListOptions{}).ResourceVersion, v)
	require.Greater(t, create(t, later, report(teamA, "a", shop)).ResourceVersion, v)
	_, err := later.Watch(t.Context(), reports, store.WatchOptions{ResourceVersion: v})
	require.ErrorIs(t, err, store.ErrExpired)
	_, err = later.List(t.Context(), reports, store.ListOptions{Limit: 1, Continue: page.Continue})
	require.ErrorIs(t, err, store.ErrExpired)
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

// concurrentUpdates races updates that all expect one version, as clients do that read an object at the same time:
// exactly one takes place, and the others are ErrConflict. A store that checks the version in one statement and
// writes in another lets several through. Many writers and rounds make that show even where little time passes
// between the two statements.
func concurrentUpdates(t *testing.T, s store.Store) {
	const writers, rounds = 32, 20
	from := create(t, s, report(teamA, shop, shop))
	for round := range rounds {
		got, errs := race(writers, func(i int) (store.Object, error) {
			return s.Update(t.Context(), with(from, shop, fmt.Sprintf("round %d, writer %d", round, i)))
		})
		won := winner(t, errs)
		for _, err := range errs {
			if err != nil {
				require.ErrorIs(t, err, store.ErrConflict)
			}
		}
		require.Equal(t, got[won], get(t, s, from.Key))
		from = got[won]
	}
}

// updateAgainstDelete races updates against deletions, all of which expect one version: one takes place, and each of
// the others finds the object changed, or gone.
func updateAgainstDelete(t *testing.T, s store.Store) {
	const writers, rounds = 32, 20 // the even writers update, the odd ones delete
	for round := range rounds {
		from := create(t, s, report(teamA, fmt.Sprintf("round-%d", round), shop))
		got, errs := race(writers, func(i int) (store.Object, error) {
			if i%2 == 0 {
				return s.Update(t.Context(), with(from, shop, fmt.Sprintf("writer %d", i)))
			}
			return s.Delete(t.Context(), from.Key, from.ResourceVersion)
		})
		won := winner(t, errs)
		lost := store.ErrConflict // to an update, which changed the object
		if won%2 == 1 {
			lost = store.ErrNotFound // to a deletion
		}
		for _, err := range errs {
			if err != nil {
				require.ErrorIs(t, err, lost)
			}
		}
		if won%2 == 0 {
			require.Equal(t, got[won], get(t, s, from.Key))
		} else {
			_, err := s.Get(t.Context(), from.Key)
			require.ErrorIs(t, err, store.ErrNotFound)
		}
	}
}

// race runs n writes at once, and returns what each returned.
func race(n int, write func(i int) (store.Object, error)) ([]store.Object, []error) {
	got, errs := make([]store.Object, n), make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			got[i], errs[i] = write(i)
		})
	}
	close(start)
	wg.Wait()
	return got, errs
}

// winner returns the write of a race that took place, and fails the test unless exactly one did.
func winner(t *testing.T, errs []error) int {
	t.Helper()
	var won []int
	for i, err := range errs {
		if err == nil {
			won = append(won, i)
		}
	}
	require.Len(t, won, 1, "the writes that took place, of %d that expected one version: %v", len(errs), errs)
	return won[0]
}

// copies checks that what a store takes and returns is the caller's: what a write took, and what a write, Get and List
// returned, is shared neither with the objects that the store holds nor with the events of its watches. The events'
// objects themselves are shared between the watches, and nobody changes them.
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

	start := current(t, s)
	live := watchOf(t, s, reports, store.WatchOptions{})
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

	// The scribbles changed neither the events that a watch holds already nor those that a later watch replays.
	want := []store.Event{
		added(stored(shop, created.ResourceVersion)),
		modified(stored(shop, created.ResourceVersion), stored(cart, updated.ResourceVersion)),
	}
	for _, w := range []<-chan store.Event{live, watchOf(t, s, reports, store.WatchOptions{ResourceVersion: start})} {
		for _, e := range want {
			require.Equal(t, e, next(t, w))
		}
	}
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

	// No write since the first page: the token's version is the store's own.
	second := list(t, s, reports, store.ListOptions{Limit: 2, Continue: first.Continue})
	require.Equal(t, all[2:4], second.Objects)
	require.NotEmpty(t, second.Continue)
	require.Equal(t, first.ResourceVersion, second.ResourceVersion)

	// A write between the pages raises the store's version, and the pages keep the first page's.
	create(t, s, evidence("between"))
	third := list(t, s, reports, store.ListOptions{Limit: 2, Continue: second.Continue})
	require.Equal(t, all[4:], third.Objects)
	require.Empty(t, third.Continue)
	require.Equal(t, first.ResourceVersion, third.ResourceVersion)

	whole := list(t, s, reports, store.ListOptions{Limit: 5})
	require.Equal(t, all, whole.Objects)
	require.Empty(t, whole.Continue)
}

// listPagesUnderAByteBudget pages under a budget of bytes of Data: a page holds the objects that fit in it, and an
// object above it alone, so that the pages together are the whole list, each object once.
func listPagesUnderAByteBudget(t *testing.T, s store.Store) {
	sizes := []int{3, 5, 2, 20, 1, 4, 4} // bytes of Data of a to g
	want := make([]store.Object, 0, len(sizes))
	for i, size := range sizes {
		o := report(teamA, string(rune('a'+i)), shop)
		o.Data = make([]byte, size)
		want = append(want, create(t, s, o))
	}
	opts := store.ListOptions{MaxBytes: 8}
	var (
		paged []store.Object
		pages []int // the number of objects of each page
	)
	// No more pages than objects, so that pages that never end fail the test.
	for range len(want) {
		page := list(t, s, reports, opts)
		require.NotEmpty(t, page.Objects, "a page holds at least one object")
		paged = append(paged, page.Objects...)
		pages = append(pages, len(page.Objects))
		if page.Continue == "" {
			require.Equal(t, want, paged, "the pages together are the whole list, each object once")
			// 3+5 fit in 8 and 2 more don't; the 20 bytes come alone, then 1+4, and the last 4.
			require.Equal(t, []int{2, 1, 1, 2, 1}, pages)
			return
		}
		opts.Continue = page.Continue
	}
	require.FailNow(t, "the pages don't end")
}

// listPagesUnderAFilter pages through a namespace and a selector that match few of the objects. A store may return
// short pages, but the pages together are the whole list, and each has the first page's version.
func listPagesUnderAFilter(t *testing.T, s store.Store) {
	// Of team-b's twelve reports every third is a shop, and team-a's, which a list returns first, all are.
	const names = 12
	var want []store.Object
	for i := range names {
		name := string(rune('a' + i))
		create(t, s, report(teamA, name, shop))
		if i%3 == 2 {
			want = append(want, create(t, s, report(teamB, name, shop)))
		} else {
			create(t, s, report(teamB, name, cart))
		}
	}
	opts := store.ListOptions{Namespace: teamB, Selector: shopOnly}
	require.Equal(t, want, list(t, s, reports, opts).Objects)

	opts.Limit = 2
	var (
		paged   []store.Object
		version uint64 // the first page's
	)
	// No more pages than the resource has objects, so that pages that never end fail the test.
	for i := range 2 * names {
		page := list(t, s, reports, opts)
		if i == 0 {
			version = page.ResourceVersion
		}
		require.LessOrEqual(t, len(page.Objects), int(opts.Limit))
		require.Equal(t, version, page.ResourceVersion, "the version of page %d", i+1)
		paged = append(paged, page.Objects...)
		if page.Continue == "" {
			require.Equal(t, want, paged)
			return
		}
		create(t, s, evidence(fmt.Sprintf("between-%d", i))) // raises the store's version
		opts.Continue = page.Continue
	}
	require.FailNow(t, "the pages don't end")
}

// listSelectsAsMatch lists with label selectors of every form, alone and together, in every namespace and in one,
// whole and in pages, and checks that a list holds what Match selects of the stored objects. A write of another
// resource after the first page raises the store's version, and every page keeps the first page's. It then relabels,
// deletes and creates objects, and lists again.
func listSelectsAsMatch(t *testing.T, s store.Store) {
	stored := map[store.Key]store.Object{}
	// Every combination of app (shop, cart, empty or none) and tier (1, 2 or none) in each namespace; the last has no
	// labels at all.
	for _, namespace := range []string{teamA, teamB} {
		for i := range 12 {
			set := map[string]string{}
			if i%4 < 3 {
				set[appLabel] = []string{shop, cart, ""}[i%4]
			}
			if i%3 < 2 {
				set[tierLabel] = []string{"1", "2"}[i%3]
			}
			if len(set) == 0 {
				set = nil
			}
			name := fmt.Sprintf("report-%02d", i)
			o := store.Object{Key: store.Key{Resource: reports, Namespace: namespace, Name: name}, Labels: set,
				Data: []byte(namespace + "/" + name)}
			stored[o.Key] = create(t, s, o)
		}
	}
	writes := 0 // the evidences written between pages, which name them
	check := func() {
		t.Helper()
		for _, text := range []string{
			// The forms that only an object with the label meets, those that one without it meets too, and those that
			// compare numbers; alone and together.
			"app=shop", "app==shop", "app in (cart,shop)", "app", "app=",
			"app!=shop", "app notin (cart,shop)", "!app",
			"tier>1", "tier<2",
			"app=shop,tier=1", "app=shop,tier", "app in (cart,shop),tier!=2", "tier,!app", "app,tier notin (1)",
		} {
			selector, err := labels.Parse(text)
			require.NoError(t, err)
			for _, namespace := range []string{"", teamB} {
				var want []store.Object
				for _, o := range stored {
					if store.Match(o, namespace, selector) {
						want = append(want, o)
					}
				}
				slices.SortFunc(want, func(a, b store.Object) int { return store.Compare(a.Key, b.Key) })
				require.NotEmpty(t, want, "%q selects nothing in %q, so its list tells nothing", text, namespace)
				opts := store.ListOptions{Namespace: namespace, Selector: selector}
				require.Equal(t, want, list(t, s, reports, opts).Objects, "%q in %q", text, namespace)
				// In pages of two objects, and of two objects' bytes: the data of each report has 16.
				for _, paged := range []store.ListOptions{{Limit: 2}, {MaxBytes: 40}} {
					paged.Namespace, paged.Selector = namespace, selector
					var (
						got     []store.Object
						version uint64 // the first page's
					)
					for i := 0; ; i++ {
						require.Less(t, i, 2*len(stored), "the pages of %q in %q don't end", text, namespace)
						page := list(t, s, reports, paged)
						if i == 0 {
							version = page.ResourceVersion
						}
						require.Equal(t, version, page.ResourceVersion, "page %d of %q in %q", i+1, text, namespace)
						require.LessOrEqual(t, len(page.Objects), 2)
						got = append(got, page.Objects...)
						if page.Continue == "" {
							break
						}
						if i == 0 {
							create(t, s, evidence(fmt.Sprintf("between-%d", writes))) // raises the store's version
							writes++
						}
						paged.Continue = page.Continue
					}
					require.Equal(t, want, got, "%q in %q, in pages of %+v", text, namespace, paged)
				}
			}
		}
	}
	check()

	// Some objects move in and out of selections, one is deleted and one created.
	relabel := func(namespace, name string, set map[string]string) {
		o := stored[store.Key{Resource: reports, Namespace: namespace, Name: name}]
		o.Labels = set
		stored[o.Key] = update(t, s, o)
	}
	relabel(teamA, "report-00", map[string]string{appLabel: cart})                 // was a shop of tier 1
	relabel(teamA, "report-03", map[string]string{appLabel: shop, tierLabel: "2"}) // had no app, and tier 1
	relabel(teamA, "report-04", nil)                                               // was a shop of tier 2
	gone := store.Key{Resource: reports, Namespace: teamA, Name: "report-08"}
	remove(t, s, gone, 0)
	delete(stored, gone)
	created := create(t, s, store.Object{Key: store.Key{Resource: reports, Namespace: teamB, Name: "report-12"},
		Labels: map[string]string{appLabel: shop, tierLabel: "1"}, Data: []byte(teamB + "/report-12")})
	stored[created.Key] = created
	check()
}

func foreignContinueToken(t *testing.T, s, other store.Store) {
	_, err := s.List(t.Context(), reports, store.ListOptions{Continue: "not-a-token"})
	require.ErrorIs(t, err, store.ErrExpired)

	// A token of another store, at a version that this one hasn't reached.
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
	require.Equal(t, added(after), next(t, w))
}

func watchFromVersion(t *testing.T, s store.Store) {
	// A list of the empty store gives a version too, and a watch from it sees the first write: 0 means "from now".
	// The first watch starts at once, at the store's own version, as an informer's does after its list; the second
	// starts after the writes and replays them.
	empty := list(t, s, reports, store.ListOptions{})
	atOnce := watchOf(t, s, reports, store.WatchOptions{ResourceVersion: empty.ResourceVersion})
	created := create(t, s, report(teamA, shop, shop))
	first := update(t, s, with(created, shop, "first"))
	second := update(t, s, with(first, shop, "second"))
	fromList := watchOf(t, s, reports, store.WatchOptions{ResourceVersion: empty.ResourceVersion})
	fromCreate := watchOf(t, s, reports, store.WatchOptions{ResourceVersion: created.ResourceVersion})
	for _, w := range []<-chan store.Event{atOnce, fromList} {
		require.Equal(t, added(created), next(t, w))
	}
	for _, w := range []<-chan store.Event{atOnce, fromList, fromCreate} {
		require.Equal(t, modified(created, first), next(t, w))
		require.Equal(t, modified(first, second), next(t, w))
	}

	gone := remove(t, s, second.Key, 0).ResourceVersion
	for _, w := range []<-chan store.Event{atOnce, fromList, fromCreate} {
		require.Equal(t, deleted(second, gone), next(t, w))
	}
}

func watchFilters(t *testing.T, s store.Store) {
	start := list(t, s, reports, store.ListOptions{}).ResourceVersion
	teamAOnly := watchOf(t, s, reports, store.WatchOptions{Namespace: teamA})
	anyNamespace := watchOf(t, s, reports, store.WatchOptions{}) // only the resource keeps evidences out
	theirs := create(t, s, report(teamB, shop, shop))
	changed := update(t, s, with(theirs, shop, "changed"))
	gone := remove(t, s, theirs.Key, 0).ResourceVersion
	ev := create(t, s, evidence(shop))
	update(t, s, with(ev, shop, "changed"))
	remove(t, s, ev.Key, 0)
	mine := create(t, s, report(teamA, shop, shop))

	// The live watches, and the same watches replayed from before the writes.
	for _, w := range []<-chan store.Event{
		teamAOnly, watchOf(t, s, reports, store.WatchOptions{Namespace: teamA, ResourceVersion: start}),
	} {
		require.Equal(t, added(mine), next(t, w))
	}
	for _, w := range []<-chan store.Event{
		anyNamespace, watchOf(t, s, reports, store.WatchOptions{ResourceVersion: start}),
	} {
		for _, e := range []store.Event{added(theirs), modified(theirs, changed), deleted(changed, gone), added(mine)} {
			require.Equal(t, e, next(t, w))
		}
	}
}

func selection(t *testing.T, s store.Store) {
	start := list(t, s, reports, store.ListOptions{}).ResourceVersion
	live := watchOf(t, s, reports, store.WatchOptions{Selector: shopOnly})
	other := create(t, s, report(teamA, "other", cart))
	created := create(t, s, report(teamA, shop, shop))
	out := update(t, s, with(created, cart, "relabelled"))
	still := update(t, s, with(out, cart, "still a cart"))
	in := update(t, s, with(still, shop, "back"))
	changed := update(t, s, with(in, shop, "changed"))
	// An update and a deletion outside the selection send nothing.
	update(t, s, with(other, cart, "changed"))
	remove(t, s, other.Key, 0)
	gone := remove(t, s, changed.Key, 0).ResourceVersion
	// The object leaves the selection in its last state that matched, at the version of the change, and comes back as
	// an addition, with no previous state.
	want := []store.Event{
		added(created),
		deleted(created, out.ResourceVersion),
		added(in),
		modified(in, changed),
		deleted(changed, gone),
	}
	replayed := watchOf(t, s, reports, store.WatchOptions{Selector: shopOnly, ResourceVersion: start})
	for _, w := range []<-chan store.Event{live, replayed} {
		for _, e := range want {
			require.Equal(t, e, next(t, w))
		}
	}
}

// listThenWatchUnderWrites runs informers while writers change the objects, as on a busy server. Each hands a list
// over to a watch, watches again from the last version it saw when its watch is closed, and lists again when that
// version has expired. The log of the writes is the oracle: a list shows every write up to its version, the events
// after it give every later write once and in order, and the last list and its events make the final state.
func listThenWatchUnderWrites(t *testing.T, s store.Store, opts store.Options) {
	// Every 20th informer reads nothing until the writers have finished. About half of the writers' writes take place,
	// up to four times as many as a watch buffers, so that it falls behind and is closed.
	const writers, handoffs = 8, 200
	perWriter := max(125, opts.Buffer)
	keys := make([]store.Key, 8)
	for i := range keys {
		keys[i] = store.Key{Resource: reports, Namespace: []string{teamA, teamB}[i%2], Name: fmt.Sprintf("key-%d", i/2)}
	}
	var (
		mu  sync.Mutex
		log []write // every write that took place
	)
	stop := make(chan struct{})
	// writer makes a create, an update or a deletion of a key, as r picks them, until stop closes or it has made
	// perWriter of them, and logs each that takes place.
	writer := func(r *rand.Rand) error {
		for i := range perWriter {
			select {
			case <-stop:
				return nil
			default:
			}
			o := store.Object{Key: keys[r.IntN(len(keys))], Labels: map[string]string{appLabel: shop}, Data: fmt.Appendf(nil, "write %d", i)}
			op := r.IntN(3)
			var err error
			switch op {
			case 0:
				o, err = s.Create(t.Context(), o)
			case 1:
				o, err = s.Update(t.Context(), o)
			default:
				o, err = s.Delete(t.Context(), o.Key, 0)
			}
			if err == nil {
				mu.Lock()
				log = append(log, write{version: o.ResourceVersion, key: o.Key, deleted: op == 2})
				mu.Unlock()
			} else if !errors.Is(err, store.ErrAlreadyExists) && !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		return nil
	}
	errs := make(chan error, writers)
	var wg sync.WaitGroup
	for i := range writers {
		r := rand.New(rand.NewPCG(uint64(i), 0))
		wg.Go(func() { errs <- writer(r) })
	}

	last := store.Key{Resource: reports, Namespace: teamA, Name: "last"}
	written := make(chan struct{}) // closed once the writers have finished
	results := make(chan informed, handoffs)
	for i := range handoffs {
		l, err := handoff(t.Context(), s)
		require.NoError(t, err)
		var hold <-chan struct{}
		if i%20 == 0 {
			hold = written
		}
		go inform(t.Context(), s, l, last, hold, results)
	}
	close(stop)
	wg.Wait()
	close(written)
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	log = append(log, write{version: create(t, s, report(last.Namespace, last.Name, shop)).ResourceVersion, key: last})
	slices.SortFunc(log, func(a, b write) int { return cmp.Compare(a.version, b.version) })
	want := map[store.Key]store.Object{}
	for _, o := range list(t, s, reports, store.ListOptions{}).Objects {
		want[o.Key] = o
	}
	deadline := time.After(30 * time.Second)
	for range handoffs {
		select {
		case r := <-results:
			require.NoError(t, r.err)
			for _, l := range r.lists {
				requireListed(t, log, keys, l)
				end := l.from // the version of the last event before the next list, or the list's own
				if len(l.versions) > 0 {
					end = l.versions[len(l.versions)-1]
				}
				var after []uint64
				for _, w := range log {
					if w.version > l.from && w.version <= end {
						after = append(after, w.version)
					}
				}
				require.Equal(t, after, l.versions, "the versions of the events after a list at %d", l.from)
			}
			require.Equal(t, want, r.state, "the state of the list at %d and its events", r.lists[len(r.lists)-1].from)
		case <-deadline:
			require.FailNow(t, "the informers didn't reach the last write within 30 seconds")
		}
	}
}

// write is a write that took place: its version, its key, and whether it was a deletion.
type write struct {
	version uint64
	key     store.Key
	deleted bool
}

// requireListed checks that a list shows every write in log up to its version: each key as the last of them left
// it, unless its page was read later and shows a newer state, or none after a later deletion.
func requireListed(t *testing.T, log []write, keys []store.Key, l listed) {
	t.Helper()
	at := map[store.Key]uint64{} // the version of each key that exists at the list's version
	for _, w := range log {
		if w.version > l.from {
			break
		}
		if w.deleted {
			delete(at, w.key)
		} else {
			at[w.key] = w.version
		}
	}
	for _, k := range keys {
		v := l.objects[k] // 0 when the list doesn't show k
		if v == at[k] || v > l.from {
			continue // as the last write up to the list's version left it, or newer
		}
		if v == 0 && slices.ContainsFunc(log, func(w write) bool { return w.key == k && w.deleted && w.version > l.from }) {
			continue // deleted after the list's version, before its page was read
		}
		require.Failf(t, "a list misses a write up to its version",
			"the list at %d shows %s/%s at version %d, but its last write up to then is at %d", l.from, k.Namespace, k.Name, v, at[k])
	}
}

// listing is a list of the reports at version from, and a watch from that version.
type listing struct {
	objs []store.Object
	from uint64
	w    <-chan store.Event
}

// handoff lists the reports three at a time, as a client pages, and watches from the first page's version. Like an
// informer, it lists anew when the store answers that the version has expired, as enough writes in between make it.
func handoff(ctx context.Context, s store.Store) (listing, error) {
	for range 100 {
		page, err := s.List(ctx, reports, store.ListOptions{Limit: 3})
		l := listing{objs: page.Objects, from: page.ResourceVersion}
		for err == nil && page.Continue != "" {
			if page, err = s.List(ctx, reports, store.ListOptions{Limit: 3, Continue: page.Continue}); err == nil {
				l.objs = append(l.objs, page.Objects...)
			}
		}
		if err == nil {
			if l.w, err = s.Watch(ctx, reports, store.WatchOptions{ResourceVersion: l.from}); err == nil {
				return l, nil
			}
		}
		if !errors.Is(err, store.ErrExpired) {
			return listing{}, err
		}
	}
	return listing{}, errors.New("the store expired 100 lists in a row")
}

// listed is what an informer saw of one list: its version, the version of each object it showed, and the versions of
// the events after it, in the order they came, up to the next list.
type listed struct {
	from     uint64
	objects  map[store.Key]uint64
	versions []uint64
}

// informed is what an informer saw: each of its lists, and the state that the last one and the events after it built.
type informed struct {
	lists []listed
	state map[store.Key]store.Object
	err   error
}

// inform keeps the state of the reports from l on, as an informer does, until it has seen the write of last, and sends
// what it saw to out. It reads nothing until hold closes, unless hold is nil.
func inform(ctx context.Context, s store.Store, l listing, last store.Key, hold <-chan struct{}, out chan<- informed) {
	if hold != nil {
		<-hold
	}
	var r informed
	err := r.follow(ctx, s, l, last)
	for errors.Is(err, store.ErrExpired) {
		if l, err = handoff(ctx, s); err == nil {
			err = r.follow(ctx, s, l, last)
		}
	}
	r.err = err
	out <- r
}

// follow replaces r's state with the objects of l, and applies the events after it until it has seen the write of
// last: in the list at or below its version, or as an event. When the store closes the watch, it watches again from
// the last version it saw, and returns ErrExpired when the store no longer has that version.
func (r *informed) follow(ctx context.Context, s store.Store, l listing, last store.Key) error {
	seen, w := l.from, l.w
	cur := listed{from: l.from, objects: map[store.Key]uint64{}}
	defer func() { r.lists = append(r.lists, cur) }()
	r.state = map[store.Key]store.Object{}
	for _, o := range l.objs {
		cur.objects[o.Key] = o.ResourceVersion
		r.state[o.Key] = o
	}
	for {
		if o, ok := r.state[last]; ok && o.ResourceVersion <= seen {
			return nil
		}
		e, ok := <-w
		if !ok {
			// The store closes a watch that falls behind, and one whose context has ended.
			err := ctx.Err()
			if err == nil {
				w, err = s.Watch(ctx, reports, store.WatchOptions{ResourceVersion: seen})
			}
			if err != nil {
				return err
			}
			continue
		}
		seen = e.Object.ResourceVersion
		cur.versions = append(cur.versions, seen)
		if e.Type == watch.Deleted {
			delete(r.state, e.Object.Key)
		} else {
			r.state[e.Object.Key] = e.Object
		}
	}
}

func expired(t *testing.T, s, other store.Store, opts store.Options) {
	// The store keeps the last History changes: the first write's is gone, and the one before the last is there.
	versions := make([]uint64, opts.History+50)
	for i := range versions {
		versions[i] = create(t, s, evidence(fmt.Sprintf("evidence-%04d", i))).ResourceVersion
	}
	n := len(versions)
	_, err := s.Watch(t.Context(), evidences, store.WatchOptions{ResourceVersion: versions[0]})
	require.ErrorIs(t, err, store.ErrExpired)
	e := next(t, watchOf(t, s, evidences, store.WatchOptions{ResourceVersion: versions[n-2]}))
	require.Equal(t, watch.Added, e.Type)
	require.Equal(t, versions[n-1], e.Object.ResourceVersion)

	// A version that the store hasn't reached can't be served either: it is another store's.
	_, err = other.Watch(t.Context(), evidences, store.WatchOptions{ResourceVersion: versions[n-1]})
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

// slowWatcher writes beside a watch that nobody reads. The writes never wait for it: it holds Buffer events, the
// first writes in order, and is closed. A watch from the last version it gave sends the rest, as an informer watches
// again.
func slowWatcher(t *testing.T, s store.Store, opts store.Options) {
	w := watchOf(t, s, evidences, store.WatchOptions{})
	versions := make([]uint64, opts.Buffer+opts.History/2)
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
		require.FailNowf(t, "a write waits for a watch", "%d creates took more than 30 seconds", len(versions))
	}
	var got []uint64
	for open := true; open; {
		select {
		case e, ok := <-w:
			if open = ok; ok {
				require.Equal(t, watch.Added, e.Type)
				got = append(got, e.Object.ResourceVersion)
			}
		case <-time.After(wait):
			require.FailNow(t, "the watch neither sends its next event nor ends")
		}
	}
	require.Equal(t, versions[:opts.Buffer], got, "the versions of the events of a watch that nobody read")
	rest := watchOf(t, s, evidences, store.WatchOptions{ResourceVersion: got[len(got)-1]})
	for i, v := range versions[opts.Buffer:] {
		e := next(t, rest)
		require.Equal(t, watch.Added, e.Type)
		require.Equal(t, v, e.Object.ResourceVersion, "event %d of the watch from %d", i, got[len(got)-1])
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

func current(t *testing.T, s store.Store) uint64 {
	t.Helper()
	v, err := s.CurrentVersion(t.Context())
	require.NoError(t, err)
	return v
}

// added, modified and deleted return the events of a create of o, of an update from before to after, and of a
// deletion of o at version: a deletion carries o at that version, and o as it was before.
func added(o store.Object) store.Event { return store.Event{Type: watch.Added, Object: o} }

func modified(before, after store.Object) store.Event {
	return store.Event{Type: watch.Modified, Object: after, Previous: &before}
}

func deleted(o store.Object, version uint64) store.Event {
	e := store.Event{Type: watch.Deleted, Object: o, Previous: &o}
	e.Object.ResourceVersion = version
	return e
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
