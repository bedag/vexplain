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
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"

	"github.com/bedag/vexplain/internal/apiserver/sqlstore"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apiserver/store/storetest"
)

var (
	opts    = store.Options{History: 100, Buffer: 100}
	reports = schema.GroupResource{Group: "cluster.vexplain.bedag.ch", Resource: "resourcereports"}
	// databases opens a store in each database: SQLite, and the PostgreSQL of make test-postgres, without which the
	// test skips.
	databases = []struct {
		name string
		open func(t *testing.T) *sqlstore.Store
	}{
		{"SQLite", newSQLite},
		{"PostgreSQL", func(t *testing.T) *sqlstore.Store { return newPostgres(t, postgresDSN(t)) }},
	}
)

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
// sets up its server's default.
func TestKeysSortAsBytes(t *testing.T) {
	for _, db := range databases {
		t.Run(db.name, func(t *testing.T) {
			s := db.open(t)
			for _, name := range []string{"ab", "a.b", "a", "a-c"} {
				_, err := s.Create(t.Context(), report(name))
				require.NoError(t, err)
			}
			list, err := s.List(t.Context(), reports, store.ListOptions{Namespace: "team-a"})
			require.NoError(t, err)
			names := make([]string, 0, len(list.Objects))
			for _, o := range list.Objects {
				names = append(names, o.Name)
			}
			require.Equal(t, []string{"a", "a-c", "a.b", "ab"}, names)
		})
	}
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
	s, err := sqlstore.OpenPostgres(t.Context(), dsn+"&search_path="+name, opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	return s
}

func report(name string) store.Object {
	return store.Object{
		Key:    store.Key{Resource: reports, Namespace: "team-a", Name: name},
		Labels: map[string]string{"app": "shop"},
		Data:   []byte("team-a/" + name),
	}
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
