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

package rows

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/playbook"
)

const (
	testMadeBy = "test-program"
	clusterA   = "cluster-a"
)

func image(digest string) playbook.Ref {
	return playbook.Ref{Cluster: clusterA, Group: imageGK.Group, Kind: imageGK.Kind, Name: digest}
}

func deployment(name string) playbook.Ref {
	return playbook.Ref{Cluster: clusterA, Group: deploymentGK.Group, Kind: deploymentGK.Kind, Namespace: "team-a",
		Name: name}
}

func sbom(name string, version uint64, subject playbook.Ref, resources ...playbook.Ref) record {
	return record{name: name, evidenceType: sbomType, source: scanner, cluster: clusterA, version: version,
		made: time.Date(2026, 12, 18, 10, 0, 0, int(version), time.UTC), coverage: ptr.To[int32](100),
		subject: subject, resources: resources}
}

func openTestFile(t *testing.T, path string, maxBytes int64, madeBy string) *file {
	t.Helper()
	f, err := openFile(t.Context(), path, maxBytes, madeBy)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.close() })
	return f
}

func put(t *testing.T, f *file, records ...record) {
	t.Helper()
	require.NoError(t, f.change(t.Context(), func(b *batch) error {
		for _, r := range records {
			if err := b.put(r, evidenceschema.Table{}, nil); err != nil {
				return err
			}
		}
		return nil
	}))
}

// held reads the records that a snapshot shows, with their subjects and resources.
func held(t *testing.T, tx *sql.Tx) map[string]record {
	t.Helper()
	ctx := t.Context()
	rows, err := tx.QueryContext(ctx, `SELECT r.id, r.name, r.type, r.source, r.cluster, r.version, r.made, r.coverage,
		o.cluster, o.api_group, o.kind, o.namespace, o.name FROM records r JOIN objects o ON o.id = r.subject`)
	require.NoError(t, err)
	records := map[string]record{}
	ids := map[int64]string{}
	for rows.Next() {
		var (
			id       int64
			r        record
			made     int64
			coverage sql.NullInt32
		)
		require.NoError(t, rows.Scan(&id, &r.name, &r.evidenceType, &r.source, &r.cluster, &r.version, &made,
			&coverage, &r.subject.Cluster, &r.subject.Group, &r.subject.Kind, &r.subject.Namespace, &r.subject.Name))
		r.made = time.Unix(0, made).UTC()
		if coverage.Valid {
			r.coverage = &coverage.Int32
		}
		records[r.name], ids[id] = r, r.name
	}
	require.NoError(t, rows.Err())
	rows, err = tx.QueryContext(ctx, `SELECT s.record, o.cluster, o.api_group, o.kind, o.namespace, o.name
		FROM resources s JOIN objects o ON o.id = s.object ORDER BY s.record, s.position`)
	require.NoError(t, err)
	for rows.Next() {
		var (
			id  int64
			ref playbook.Ref
		)
		require.NoError(t, rows.Scan(&id, &ref.Cluster, &ref.Group, &ref.Kind, &ref.Namespace, &ref.Name))
		r := records[ids[id]]
		r.resources = append(r.resources, ref)
		records[ids[id]] = r
	}
	require.NoError(t, rows.Err())
	return records
}

func heldNow(t *testing.T, f *file) map[string]record {
	t.Helper()
	tx, err := f.snapshot(t.Context())
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	return held(t, tx)
}

func objects(t *testing.T, f *file) []playbook.Ref {
	t.Helper()
	tx, err := f.snapshot(t.Context())
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(t.Context(),
		`SELECT cluster, api_group, kind, namespace, name FROM objects ORDER BY kind, name`)
	require.NoError(t, err)
	var refs []playbook.Ref
	for rows.Next() {
		var ref playbook.Ref
		require.NoError(t, rows.Scan(&ref.Cluster, &ref.Group, &ref.Kind, &ref.Namespace, &ref.Name))
		refs = append(refs, ref)
	}
	require.NoError(t, rows.Err())
	return refs
}

func TestAFileHoldsItsRecords(t *testing.T) {
	f := openTestFile(t, filepath.Join(t.TempDir(), "rows.db"), 1<<30, testMadeBy)
	shared, onlyA := deployment(webName), deployment("worker")
	a := sbom("a", 1, image("aa11"), shared, onlyA)
	b := sbom("b", 2, image("bb22"), shared)
	put(t, f, a, b)
	require.Equal(t, map[string]record{"a": a, "b": b}, heldNow(t, f))

	a = sbom("a", 3, image("aa11"), shared)
	a.coverage = nil
	put(t, f, a)
	require.Equal(t, map[string]record{"a": a, "b": b}, heldNow(t, f))
	require.Equal(t, []playbook.Ref{shared, image("aa11"), image("bb22")}, objects(t, f),
		"the worker that no record names any more is gone")

	require.NoError(t, f.change(t.Context(), func(b *batch) error { return b.drop("b") }))
	require.NoError(t, f.change(t.Context(), func(b *batch) error { return b.drop("missing") }))
	require.Equal(t, map[string]record{"a": a}, heldNow(t, f))
	require.Equal(t, []playbook.Ref{shared, image("aa11")}, objects(t, f))

	versions, err := f.versions(t.Context())
	require.NoError(t, err)
	require.Equal(t, map[string]uint64{"a": 3}, versions)
}

func TestAFileOfAnotherProgramIsMadeAnew(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rows.db")
	f, err := openFile(t.Context(), path, 1<<30, testMadeBy)
	require.NoError(t, err)
	put(t, f, sbom("a", 1, image("aa11")))
	require.NoError(t, f.close())

	f = openTestFile(t, path, 1<<30, testMadeBy)
	require.Len(t, heldNow(t, f), 1, "the same program keeps the file")
	require.NoError(t, f.close())

	f = openTestFile(t, path, 1<<30, "another-program")
	require.Empty(t, heldNow(t, f))
}

func TestABrokenFileIsMadeAnew(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rows.db")
	f, err := openFile(t.Context(), path, 1<<30, testMadeBy)
	require.NoError(t, err)
	put(t, f, sbom("a", 1, image("aa11")))
	require.NoError(t, f.close())
	overwrite(t, path, 4096)

	f = openTestFile(t, path, 1<<30, testMadeBy)
	require.Empty(t, heldNow(t, f))
	put(t, f, sbom("b", 1, image("bb22")))
	require.Len(t, heldNow(t, f), 1)
}

func overwrite(t *testing.T, path string, n int) {
	t.Helper()
	w, err := os.OpenFile(path, os.O_WRONLY, 0)
	require.NoError(t, err)
	_, err = w.Write([]byte(strings.Repeat("x", n)))
	require.NoError(t, err)
	require.NoError(t, w.Close())
}

func TestAPathThatCantBeUsedIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rows.db")
	require.NoError(t, os.Mkdir(path, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(path, "kept"), nil, 0o600))

	_, err := openFile(t.Context(), path, 1<<30, testMadeBy)
	require.ErrorContains(t, err, path)
	require.False(t, broken(err))
	require.FileExists(t, filepath.Join(path, "kept"))
}

func TestADatabaseThatVexplainDidntMakeStays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kept.db")
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), `CREATE TABLE kept (x TEXT); INSERT INTO kept VALUES ('team-a')`)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	_, err = openFile(t.Context(), path, 1<<30, testMadeBy)
	require.ErrorContains(t, err, path)

	db, err = sql.Open("sqlite", path)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	var x string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT x FROM kept`).Scan(&x))
	require.Equal(t, "team-a", x)
}

func TestTheLogIsCutBack(t *testing.T) {
	f := openTestFile(t, filepath.Join(t.TempDir(), "rows.db"), 1<<30, testMadeBy)
	var limit int64
	require.NoError(t, f.write.QueryRowContext(t.Context(), `PRAGMA journal_size_limit`).Scan(&limit))
	require.Equal(t, int64(logSize), limit)
}

func TestAFullFileKeepsWhatItHolds(t *testing.T) {
	f := openTestFile(t, filepath.Join(t.TempDir(), "rows.db"), 256<<10, testMadeBy)
	before := sbom("before", 1, image("aa11"), deployment(webName))
	put(t, f, before)

	err := f.change(t.Context(), func(b *batch) error {
		for i := range 10_000 {
			r := sbom(fmt.Sprintf("many-%d", i), 1, image(strings.Repeat("f", 64)+fmt.Sprint(i)))
			if err := b.put(r, evidenceschema.Table{}, nil); err != nil {
				return err
			}
		}
		return nil
	})
	require.ErrorIs(t, err, errFull)
	require.Equal(t, map[string]record{"before": before}, heldNow(t, f))
	put(t, f, sbom("after", 1, image("bb22")))
	require.Len(t, heldNow(t, f), 2, "a full file takes what fits")
}

func TestAReaderSeesOneSnapshot(t *testing.T) {
	f := openTestFile(t, filepath.Join(t.TempDir(), "rows.db"), 1<<30, testMadeBy)
	old := sbom("a", 1, image("aa11"))
	put(t, f, old)

	tx, err := f.snapshot(t.Context())
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	put(t, f, sbom("a", 2, image("aa11")), sbom("b", 1, image("bb22")))
	require.Equal(t, map[string]record{"a": old}, held(t, tx))
	require.Len(t, heldNow(t, f), 2)
}

func TestWritersAndReadersShareAFile(t *testing.T) {
	f := openTestFile(t, filepath.Join(t.TempDir(), "rows.db"), 1<<30, testMadeBy)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := range 50 {
				r := sbom(fmt.Sprintf("w%d", w), uint64(i+1), image(fmt.Sprintf("%d-%d", w, i)),
					deployment(webName))
				if err := f.change(ctx, func(b *batch) error { return b.put(r, evidenceschema.Table{}, nil) }); err != nil {
					t.Error(err)
					return
				}
			}
		})
		wg.Go(func() {
			for range 50 {
				tx, err := f.snapshot(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				var n int
				err = tx.QueryRowContext(ctx, `SELECT count(*) FROM objects o WHERE NOT EXISTS
					(SELECT 1 FROM records WHERE subject = o.id) AND NOT EXISTS (SELECT 1 FROM resources WHERE object = o.id)`).
					Scan(&n)
				_ = tx.Rollback()
				if err != nil || n != 0 {
					t.Errorf("a snapshot holds %d objects that no record names: %v", n, err)
					return
				}
			}
		})
	}
	wg.Wait()
	versions, err := f.versions(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]uint64{"w0": 50, "w1": 50, "w2": 50, "w3": 50}, versions)
}

func TestADiscardedFileIsGoneWithItsLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rows.db")
	f, err := openFile(t.Context(), path, 1<<30, testMadeBy)
	require.NoError(t, err)
	put(t, f, sbom("a", 1, image("aa11")))
	require.FileExists(t, path+"-wal")
	require.NoError(t, f.discard())
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		require.NoFileExists(t, name)
	}
}

func TestExecutableIsTheProgramsDigest(t *testing.T) {
	digest, err := executable()
	require.NoError(t, err)
	require.Len(t, digest, 64)
	again, err := executable()
	require.NoError(t, err)
	require.Equal(t, digest, again)
}

// Sorting a large index in memory would take hundreds of megabytes more: the file sorts in files, on its volume.
func TestTheFileSortsOnDisk(t *testing.T) {
	f := openTestFile(t, filepath.Join(t.TempDir(), rowsFile), maxTestBytes, testMadeBy)
	for _, db := range []*sql.DB{f.write, f.read} {
		var store int
		require.NoError(t, db.QueryRowContext(t.Context(), `PRAGMA temp_store`).Scan(&store))
		require.Equal(t, 1, store, "FILE")
	}
}

// SQLite's last connection to a file writes the log into it, and then deletes the log by its name. A file that takes the
// path before that loses its own log: its writer goes on in a log that has no name, and its readers find an empty one.
func TestAClosedFilesPathIsFree(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rows.db")
	old, err := openFile(t.Context(), path, 1<<30, testMadeBy)
	require.NoError(t, err)
	last, err := old.snapshot(t.Context()) // it holds the log back, so that its connection has much to write at its end
	require.NoError(t, err)
	require.NoError(t, old.change(t.Context(), func(b *batch) error {
		_, err := b.tx.ExecContext(b.ctx, `CREATE TABLE large AS WITH RECURSIVE n (i) AS
			(SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 16) SELECT zeroblob(1 << 20) FROM n`)
		return err
	}))
	before, err := os.Stat(path)
	require.NoError(t, err)

	closed, rolledBack := make(chan error, 1), make(chan error, 1)
	go func() { closed <- old.close() }()
	require.Eventually(t, func() bool { return old.write.Stats().OpenConnections == 0 }, testPatience, time.Millisecond)
	go func() { rolledBack <- last.Rollback() }()
	require.Eventually(t, func() bool {
		now, err := os.Stat(path)
		return err == nil && now.Size() > before.Size()
	}, testPatience, time.Millisecond, "the last connection writes the log into the file")
	require.NoError(t, <-closed)

	require.NoError(t, remove(path))
	f := openTestFile(t, path, 1<<30, testMadeBy)
	put(t, f, sbom("a", 1, image("aa11")))
	require.NoError(t, <-rolledBack)
	require.Len(t, heldNow(t, f), 1)
}

// database/sql rolls a transaction back in a goroutine of its own once its context ends, and change doesn't wait for it.
func TestAFileClosesAfterAnInterruptedChange(t *testing.T) {
	for range 20 {
		f, err := openFile(t.Context(), filepath.Join(t.TempDir(), "rows.db"), 1<<30, testMadeBy)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		require.Error(t, f.change(ctx, func(b *batch) error {
			time.AfterFunc(time.Millisecond, cancel)
			_, err := b.tx.ExecContext(ctx, `CREATE TABLE endless AS WITH RECURSIVE n (i) AS
				(SELECT 1 UNION ALL SELECT i + 1 FROM n) SELECT i FROM n`)
			return err
		}))
		require.NoError(t, f.close())
		require.Zero(t, f.write.Stats().OpenConnections+f.read.Stats().OpenConnections)
	}
}

func TestASnapshotHoldsACloseUpForAWhileOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rows.db")
	synctest.Test(t, func(t *testing.T) {
		f, err := openFile(t.Context(), path, 1<<30, testMadeBy)
		require.NoError(t, err)
		snapshot, err := f.snapshot(t.Context())
		require.NoError(t, err)
		began := time.Now()
		require.ErrorContains(t, f.close(), "still open")
		require.Equal(t, closeWait, time.Since(began))
		require.NoError(t, snapshot.Rollback())
	})
}
