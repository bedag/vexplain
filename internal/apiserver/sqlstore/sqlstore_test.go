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
	"database/sql"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/bedag/vexplain/internal/apiserver/sqlstore"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apiserver/store/storetest"
)

var (
	opts    = store.Options{History: 100, Buffer: 100}
	reports = schema.GroupResource{Group: "cluster.vexplain.bedag.ch", Resource: "resourcereports"}
)

func TestSQLitePassesTheConformanceSuite(t *testing.T) {
	storetest.Run(t, opts, newSQLite)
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
	for _, tc := range []struct {
		name     string
		newStore func(t *testing.T) store.Store
	}{
		{"SQLite", newSQLite},
		{"PostgreSQL", func(t *testing.T) store.Store { return newPostgres(t, postgresDSN(t)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.newStore(t)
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

// newSQLite returns a store in a new SQLite file.
func newSQLite(t *testing.T) store.Store {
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
func newPostgres(t *testing.T, dsn string) store.Store {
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
