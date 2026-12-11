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

package sqlstore_test

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"

	"github.com/bedag/vexplain/internal/apiserver/sqlstore"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apiserver/store/storetest"
)

var (
	opts    = store.Options{History: 100, Buffer: 100}
	reports = schema.GroupResource{Group: "cluster.vexplain.bedag.ch", Resource: "resourcereports"}
	// databases are the databases that a test opens stores in: SQLite, and the PostgreSQL of make test-postgres,
	// without which the test skips.
	databases = []database{
		{"SQLite", func(t *testing.T) func() (*sqlstore.Store, error) {
			path := filepath.Join(t.TempDir(), "store.db")
			return func() (*sqlstore.Store, error) { return sqlstore.OpenSQLite(t.Context(), path, opts) }
		}},
		{"PostgreSQL", func(t *testing.T) func() (*sqlstore.Store, error) {
			dsn := postgresSchema(t, postgresDSN(t))
			return func() (*sqlstore.Store, error) { return sqlstore.OpenPostgres(t.Context(), dsn, opts) }
		}},
	}
)

// The labels of the tests' reports, and their values.
const (
	app, tier  = "app", "tier"
	shop, cart = "shop", "cart"
)

// database is a database that a test opens stores in.
type database struct {
	name string
	at   func(t *testing.T) func() (*sqlstore.Store, error) // makes a new database, and returns what opens a store in it
}

// open returns a store in a new database, which it closes afterwards.
func (db database) open(t *testing.T) *sqlstore.Store {
	s, err := db.at(t)()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func TestSQLitePassesTheConformanceSuite(t *testing.T) {
	storetest.Run(t, opts, func(t *testing.T) store.Store { return newSQLite(t) })
}

func TestPostgresPassesTheConformanceSuite(t *testing.T) {
	dsn := postgresDSN(t)
	storetest.Run(t, opts, func(t *testing.T) store.Store { return newPostgres(t, dsn) })
}

func TestSQLiteKeepsItsObjectsAndRaisesItsVersionAcrossAReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	first, err := sqlstore.OpenSQLite(t.Context(), path, opts)
	require.NoError(t, err)
	a, err := first.Create(t.Context(), report("a"))
	require.NoError(t, err)
	a.Data = []byte("updated")
	updated, err := first.Update(t.Context(), a)
	require.NoError(t, err)
	b, err := first.Create(t.Context(), report("b"))
	require.NoError(t, err)
	deleted, err := first.Delete(t.Context(), b.Key, 0)
	require.NoError(t, err)
	require.NoError(t, first.Close())

	// The clock row ahead of the wall clock, as when the wall clock has stepped back since the last write: a store that
	// started from the wall clock alone would hand out versions again.
	ahead := uint64(time.Now().Add(time.Hour).UnixMicro())
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE clock SET version = $1`, ahead)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	s, err := sqlstore.OpenSQLite(t.Context(), path, opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	list, err := s.List(t.Context(), reports, store.ListOptions{})
	require.NoError(t, err)
	require.Equal(t, []store.Object{updated}, list.Objects)
	require.Greater(t, list.ResourceVersion, ahead)
	created, err := s.Create(t.Context(), report("c"))
	require.NoError(t, err)
	require.Greater(t, created.ResourceVersion, list.ResourceVersion)
	// The history left with the process.
	_, err = s.Watch(t.Context(), reports, store.WatchOptions{ResourceVersion: deleted.ResourceVersion})
	require.ErrorIs(t, err, store.ErrExpired)
}

// TestKeysSortAsBytes lists keys that a collation which ignores punctuation sorts otherwise, as make test-postgres
// sets up its server's default, from the objects and through the labels table.
func TestKeysSortAsBytes(t *testing.T) {
	for _, db := range databases {
		t.Run(db.name, func(t *testing.T) {
			s := db.open(t)
			for _, name := range []string{"ab", "a.b", "a", "a-c"} {
				_, err := s.Create(t.Context(), report(name))
				require.NoError(t, err)
			}
			for _, selector := range []labels.Selector{nil, labels.SelectorFromSet(labels.Set{app: shop})} {
				list, err := s.List(t.Context(), reports, store.ListOptions{Namespace: "team-a", Selector: selector})
				require.NoError(t, err)
				require.Equal(t, []string{"team-a/a", "team-a/a-c", "team-a/a.b", "team-a/ab"}, keys(list.Objects), "%v", selector)
			}
		})
	}
}

// TestASelectorReadsOnlyTheRowsItSelects watches the rows that a list reads. By a selector's =, ==, in and exists
// requirements it reads the rows of the objects that they take, and no other, so that a page fills up to its limit. A
// requirement that an object without the label meets, as != does, narrows nothing: Match drops what it refuses of the
// rows that the others take. Of the requirements of one value, the one that the fewest objects meet drives the list.
func TestASelectorReadsOnlyTheRowsItSelects(t *testing.T) {
	for _, db := range databases {
		t.Run(db.name, func(t *testing.T) {
			s := db.open(t)
			// Of 30 reports every third is a shop and every fifth other one a cart; every second has the tier web, and
			// every tenth, from the ninth, the tier db.
			objects := make([]store.Object, 0, 30)
			for i := range 30 {
				o := report(fmt.Sprintf("report-%02d", i))
				o.Labels = map[string]string{}
				switch {
				case i%3 == 0:
					o.Labels[app] = shop
				case i%5 == 0:
					o.Labels[app] = cart
				}
				switch {
				case i%2 == 0:
					o.Labels[tier] = "web"
				case i%10 == 9:
					o.Labels[tier] = "db"
				}
				created, err := s.Create(t.Context(), o)
				require.NoError(t, err)
				objects = append(objects, created)
			}
			var read []string
			s.SetListed(func(k store.Key) { read = append(read, k.Namespace+"/"+k.Name) })
			// reads selects the rows that a list reads, where the selector has a requirement that narrows nothing.
			for _, tc := range []struct{ selector, reads, drives string }{
				{"app=shop", "", app},
				{"app==shop", "", app},
				{"app in (cart,shop)", "", ""},
				{"app", "", ""},
				{"app=shop,tier=web", "", app}, // 10 shops, 15 of the tier web
				{"app=shop,tier=db", "", tier}, // 10 shops, 3 of the tier db
				{"app in (cart,shop),tier", "", ""},
				{"app=shop,tier!=web", "app=shop", app},
			} {
				selector, err := labels.Parse(tc.selector)
				require.NoError(t, err)
				reads, err := labels.Parse(cmp.Or(tc.reads, tc.selector))
				require.NoError(t, err)
				drives, err := s.Drives(t.Context(), reports, selector)
				require.NoError(t, err)
				require.Equal(t, tc.drives, drives, "the label that drives %q", tc.selector)
				read = []string{}
				list, err := s.List(t.Context(), reports, store.ListOptions{Selector: selector})
				require.NoError(t, err)
				require.Equal(t, keys(selected(objects, selector)), keys(list.Objects), tc.selector)
				require.Equal(t, keys(selected(objects, reads)), read, "the rows that %q reads", tc.selector)

				// Every page but the last is full, when the requirements that narrow are all there are.
				opts := store.ListOptions{Selector: selector, Limit: 2}
				var paged []store.Object
				for i := 0; ; i++ {
					require.Less(t, i, len(objects), "the pages of %q don't end", tc.selector)
					read = []string{}
					page, err := s.List(t.Context(), reports, opts)
					require.NoError(t, err)
					if tc.reads == "" {
						require.Equal(t, keys(page.Objects), read, "the rows that page %d of %q reads", i+1, tc.selector)
						if page.Continue != "" {
							require.Len(t, page.Objects, 2, "page %d of %q", i+1, tc.selector)
						}
					}
					paged = append(paged, page.Objects...)
					if page.Continue == "" {
						break
					}
					opts.Continue = page.Continue
				}
				require.Equal(t, list.Objects, paged, tc.selector)
			}
		})
	}
}

// TestTheLabelsTableHoldsTheLabelsOfEveryObject reads the labels table itself, which no list shows whole, since a
// list drops a label row whose object is gone. The table holds a row for each label of each stored object after
// creates, updates and deletes, and a write that the store refuses changes none of its rows. A store opened on a
// database without the table, as one written before the store kept its labels there, fills it from its objects, so
// that a selector finds them.
func TestTheLabelsTableHoldsTheLabelsOfEveryObject(t *testing.T) {
	for _, db := range databases {
		t.Run(db.name, func(t *testing.T) {
			open := db.at(t)
			first, err := open()
			require.NoError(t, err)
			write := func(o store.Object, set map[string]string, op func(context.Context, store.Object) (store.Object, error)) store.Object {
				t.Helper()
				o.Labels = set
				written, err := op(t.Context(), o)
				require.NoError(t, err)
				return written
			}
			kept := write(report("kept"), map[string]string{app: shop}, first.Create)
			relabelled := write(report("relabelled"), map[string]string{app: cart, tier: ""}, first.Create)
			write(report("bare"), nil, first.Create)
			gone := write(report("gone"), map[string]string{app: "gone"}, first.Create)
			write(relabelled, map[string]string{app: cart, tier: "web"}, first.Update)
			updated := write(kept, map[string]string{app: shop, tier: "db"}, first.Update)
			_, err = first.Delete(t.Context(), gone.Key, 0)
			require.NoError(t, err)
			// Refused: a create of an object that is there, and an update and a delete at a version that it has no more.
			_, err = first.Create(t.Context(), report("relabelled"))
			require.ErrorIs(t, err, store.ErrAlreadyExists)
			kept.Labels = map[string]string{app: "stale"}
			_, err = first.Update(t.Context(), kept)
			require.ErrorIs(t, err, store.ErrConflict)
			_, err = first.Delete(t.Context(), kept.Key, kept.ResourceVersion)
			require.ErrorIs(t, err, store.ErrConflict)
			r := reports.String()
			want := []string{r + " team-a/kept app=shop", r + " team-a/kept tier=db", r + " team-a/relabelled app=cart",
				r + " team-a/relabelled tier=web"}
			require.Equal(t, want, indexed(t, first))

			_, err = first.DB().ExecContext(t.Context(), `DROP TABLE labels`)
			require.NoError(t, err)
			require.NoError(t, first.Close())
			s, err := open()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, s.Close()) })
			require.Equal(t, want, indexed(t, s), "the table that the store filled from its objects")
			list, err := s.List(t.Context(), reports, store.ListOptions{Selector: labels.SelectorFromSet(labels.Set{app: shop})})
			require.NoError(t, err)
			require.Equal(t, []store.Object{updated}, list.Objects)
		})
	}
}

// indexed returns the rows of the labels table of s, in the order of their objects' keys and their labels.
func indexed(t *testing.T, s *sqlstore.Store) []string {
	t.Helper()
	rows, err := s.DB().QueryContext(t.Context(), `SELECT resource, namespace, name, key, value FROM labels
		ORDER BY namespace, name, key`)
	require.NoError(t, err)
	var got []string
	for rows.Next() {
		var resource, namespace, name, key, value string
		require.NoError(t, rows.Scan(&resource, &namespace, &name, &key, &value))
		got = append(got, fmt.Sprintf("%s %s/%s %s=%s", resource, namespace, name, key, value))
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	return got
}

// TestAWriteWhoseCommitFailsIsSettled ends requests around a write's commit, and fails the commits. A request that has
// ended writes nothing, and one that ends during the commit doesn't stop it. A write whose commit lands while the
// store already holds its error, which only PostgreSQL's can, is published, and succeeds; one whose commit doesn't
// land returns the error and publishes nothing; and once the store can't tell, it refuses every later write, and says
// so.
func TestAWriteWhoseCommitFailsIsSettled(t *testing.T) {
	lost := errors.New("the answer to the commit was lost")
	for _, db := range databases {
		t.Run(db.name, func(t *testing.T) {
			s := db.open(t)
			w, err := s.Watch(t.Context(), reports, store.WatchOptions{})
			require.NoError(t, err)

			ended, end := context.WithCancel(t.Context())
			end()
			_, err = s.Create(ended, report("ended"))
			require.ErrorIs(t, err, context.Canceled)
			require.Empty(t, received(w))

			ending, end := context.WithCancel(t.Context())
			s.SetCommit(func(tx *sql.Tx) error {
				end()
				return tx.Commit()
			})
			during, err := s.Create(ending, report("during"))
			require.NoError(t, err)
			require.Equal(t, []store.Event{{Type: watch.Added, Object: during}}, received(w))

			// The commit lands a moment after the store has its error, while the transaction still holds its locks. The
			// SQLite driver rolls back a commit that fails, so this happens on PostgreSQL alone.
			last := during
			if db.name == "PostgreSQL" {
				committed := make(chan struct{})
				s.SetCommit(func(tx *sql.Tx) error {
					go func() {
						defer close(committed)
						time.Sleep(100 * time.Millisecond)
						_ = tx.Commit() // its answer may be lost too, as in the case it stands for
					}()
					return lost
				})
				landed, err := s.Create(t.Context(), report("landed"))
				<-committed
				require.NoError(t, err)
				require.Equal(t, []store.Event{{Type: watch.Added, Object: landed}}, received(w))
				require.Equal(t, landed.ResourceVersion, currentVersion(t, s))
				got, err := s.Get(t.Context(), landed.Key)
				require.NoError(t, err)
				require.Equal(t, landed, got)
				last = landed
			}

			// The commit doesn't land.
			s.SetCommit(func(tx *sql.Tx) error {
				require.NoError(t, tx.Rollback())
				return lost
			})
			o := report("rolled-back")
			_, err = s.Create(t.Context(), o)
			require.ErrorIs(t, err, lost)
			_, err = s.Get(t.Context(), o.Key)
			require.ErrorIs(t, err, store.ErrNotFound)
			require.Empty(t, received(w))
			require.Equal(t, last.ResourceVersion, currentVersion(t, s))
			require.NoError(t, s.Err())

			// The commit doesn't land, and the store can't find out: its database is gone.
			s.SetCommit(func(tx *sql.Tx) error {
				require.NoError(t, tx.Rollback())
				require.NoError(t, s.Close())
				return lost
			})
			_, err = s.Create(t.Context(), report("unsettled"))
			require.ErrorIs(t, err, lost)
			require.ErrorIs(t, s.Err(), lost)
			// Refused: a write that reached the closed database would fail with another error.
			_, err = s.Create(t.Context(), report("refused"))
			require.ErrorIs(t, err, lost)
			require.Empty(t, received(w))
			require.Equal(t, last.ResourceVersion, currentVersion(t, s))
		})
	}
}

// A volume that takes no more writes, such as a full one, fails the commit of a write on SQLite, and would fail an
// UPDATE as well. The SQLite driver rolls back a commit that fails, and the store settles it by reading its clock: it
// refuses that write alone, stays healthy, and writes again once the volume takes writes.
func TestSQLiteRefusesAWriteThatAFullVolumeFails(t *testing.T) {
	s := newSQLite(t)
	db := s.DB()
	db.SetMaxOpenConns(1) // so that what the test sets on the connection holds for every statement of the store
	w, err := s.Watch(t.Context(), reports, store.WatchOptions{})
	require.NoError(t, err)
	full := errors.New("database or disk is full")
	s.SetCommit(func(tx *sql.Tx) error {
		require.NoError(t, tx.Rollback())
		_, err := db.Exec(`PRAGMA query_only = ON`) // the volume takes no more writes
		require.NoError(t, err)
		return full
	})
	o := report("refused")
	_, err = s.Create(t.Context(), o)
	require.ErrorIs(t, err, full)
	require.NoError(t, s.Err(), "a write that the volume refused broke the store")
	_, err = s.Get(t.Context(), o.Key)
	require.ErrorIs(t, err, store.ErrNotFound)
	require.Empty(t, received(w))

	s.SetCommit((*sql.Tx).Commit)
	_, err = db.Exec(`PRAGMA query_only = OFF`)
	require.NoError(t, err)
	created, err := s.Create(t.Context(), o)
	require.NoError(t, err)
	require.Equal(t, []store.Event{{Type: watch.Added, Object: created}}, received(w))
}

// newSQLite returns a store in a new SQLite file.
func newSQLite(t *testing.T) *sqlstore.Store {
	s, err := sqlstore.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "store.db"), opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

// postgresDSN returns the DSN of the PostgreSQL server that make test-postgres starts, and skips t without one.
func postgresDSN(t *testing.T) string {
	dsn := os.Getenv("VEXPLAIN_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("make test-postgres sets VEXPLAIN_TEST_POSTGRES_DSN")
	}
	return dsn
}

// newPostgres returns a store in a new schema of the database at dsn, which it drops afterwards.
func newPostgres(t *testing.T, dsn string) *sqlstore.Store {
	s, err := sqlstore.OpenPostgres(t.Context(), postgresSchema(t, dsn), opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

// postgresSchema creates a new schema in the database at dsn, which it drops afterwards, and returns the DSN of a
// store in it.
func postgresSchema(t *testing.T, dsn string) string {
	admin, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	name := fmt.Sprintf("store_%016x", rand.Uint64())
	_, err = admin.ExecContext(t.Context(), "CREATE SCHEMA "+name)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec("DROP SCHEMA " + name + " CASCADE") // without t.Context(), which has ended by now
		require.NoError(t, err)
		require.NoError(t, admin.Close())
	})
	return dsn + "&search_path=" + name
}

func report(name string) store.Object {
	return store.Object{
		Key:    store.Key{Resource: reports, Namespace: "team-a", Name: name},
		Labels: map[string]string{app: shop},
		Data:   []byte("team-a/" + name),
	}
}

// keys returns the namespace and name of each of objects.
func keys(objects []store.Object) []string {
	k := make([]string, 0, len(objects))
	for _, o := range objects {
		k = append(k, o.Namespace+"/"+o.Name)
	}
	return k
}

// selected returns those of objects that selector selects.
func selected(objects []store.Object, selector labels.Selector) []store.Object {
	return slices.DeleteFunc(slices.Clone(objects), func(o store.Object) bool { return !store.Match(o, "", selector) })
}

// received returns the events that w holds, without waiting for more.
func received(w <-chan store.Event) []store.Event {
	var events []store.Event
	for {
		select {
		case e, ok := <-w:
			if !ok {
				return events
			}
			events = append(events, e)
		default:
			return events
		}
	}
}

func currentVersion(t *testing.T, s store.Store) uint64 {
	t.Helper()
	v, err := s.CurrentVersion(t.Context())
	require.NoError(t, err)
	return v
}
