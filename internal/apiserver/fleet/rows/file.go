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

// Package rows keeps the hub's evidence as rows in a SQLite file of its own, beside the hub's store, and answers the
// lists of EvidenceRow from one snapshot of that file. The file follows the store and can be thrown away at any time:
// nothing of it takes a lock of the store, and none of its errors reaches the store's writes.
package rows

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/bedag/vexplain/internal/playbook"
)

// record is what the file holds of a record besides its rows.
type record struct {
	name, evidenceType, source, cluster string
	version                             uint64
	made                                time.Time
	coverage                            *int32
	subject                             playbook.Ref
	resources                           []playbook.Ref
}

// errFull is change's error once the file would grow past its size.
var errFull = errors.New("the rows' file is full: raise --rows-max-bytes")

// errAnotherProgram is openFile's reason to make a file anew that another build of vexplain made, whose tables may
// differ.
var errAnotherProgram = errors.New("another build of vexplain made the rows' file")

// pageSize is SQLite's default size of a page, which the file is made with, and which turns its size into pages.
const pageSize = 4096

// logSize is what the write-ahead log is cut back to each time it starts again from its beginning.
const logSize = 64 << 20

// file is the rows' SQLite file. The objects that records name, their subjects and resources, are a table of their
// own, which the records and their resources refer to, and an object goes with the last record that names it.
//
// Its methods may be called by several goroutines at once. The changes run one after another, on the file's one
// connection that writes; a snapshot and versions read beside them on connections of their own, and see what the
// last change that ended had written. close and discard end the file for every caller: call one of them once, after
// every change has ended and every snapshot has been rolled back.
//
// The file keeps a write-ahead log, so that readers never wait for the writer, and syncs it only at checkpoints: a
// power loss may lose the last changes, never break the file unnoticed. Its temporary files stay on disk, not in
// memory as the store's do, since a sort of millions of rows would take hundreds of megabytes there. SQLite puts them
// in the folder that SQLITE_TMPDIR names, which the hub's deployment sets to the file's own, as its root is read-only.
//
// The size given to openFile bounds the file, not its log. The log holds what changed since its last checkpoint that
// no snapshot held back: at least the largest transaction, such as an index made after a fill, and while snapshots
// overlap without a pause, every change since the oldest of them began. Once a checkpoint has passed every snapshot,
// the next change starts the log again from its beginning, and cuts it back to logSize.
type file struct {
	path  string
	write *sql.DB // one connection, whose transactions take the file's write lock when they begin
	read  *sql.DB
}

// openFile opens the file at path, and makes it anew when it is broken or another program made it. madeBy names the
// program, which executable gives. The file grows to maxBytes at most. Its error names the path.
func openFile(ctx context.Context, path string, maxBytes int64, madeBy string) (*file, error) {
	f, err := open(ctx, path, maxBytes, madeBy)
	if broken(err) || errors.Is(err, errAnotherProgram) {
		if err := remove(path); err != nil {
			return nil, err
		}
		f, err = open(ctx, path, maxBytes, madeBy)
	}
	if err != nil {
		return nil, fmt.Errorf("can't open the rows' file %s: %w", path, err)
	}
	return f, nil
}

func open(ctx context.Context, path string, maxBytes int64, madeBy string) (*file, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(10000)"
	write, err := sql.Open("sqlite", dsn+"&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"+
		fmt.Sprintf("&_pragma=journal_size_limit(%d)", logSize)+
		fmt.Sprintf("&_pragma=max_page_count(%d)", max(maxBytes/pageSize, 1))+
		"&_pragma=synchronous(NORMAL)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	write.SetMaxOpenConns(1)
	read, err := sql.Open("sqlite", dsn+"&_pragma=query_only(1)")
	if err != nil {
		_ = write.Close()
		return nil, err
	}
	f := &file{path: path, write: write, read: read}
	if err := f.initialize(ctx, madeBy); err != nil {
		_ = f.close()
		return nil, err
	}
	return f, nil
}

// initialize makes the tables of an empty file, and checks that madeBy made a file that has some. A database that
// vexplain didn't make is an error, and stays as it is: the path may be another program's file, the store's among
// them.
func (f *file) initialize(ctx context.Context, madeBy string) error {
	tx, err := f.write.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // after a commit, a no-op
	var tables, meta int
	if err := tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE type = 'table' AND name = 'meta')
		FROM sqlite_schema`).Scan(&tables, &meta); err != nil {
		return err
	}
	if tables > 0 {
		var by string
		if meta == 0 {
			return errors.New("it holds a database that vexplain didn't make: give --rows-sqlite-path a path of its own")
		}
		if err := tx.QueryRowContext(ctx, `SELECT made_by FROM meta`).Scan(&by); err != nil {
			return fmt.Errorf("it holds a database whose maker can't be read: %w", err)
		}
		if by != madeBy {
			return errAnotherProgram
		}
		return nil
	}
	for _, statement := range []string{
		`CREATE TABLE meta (made_by TEXT NOT NULL)`,
		`CREATE TABLE objects (id INTEGER PRIMARY KEY, cluster TEXT NOT NULL, api_group TEXT NOT NULL,
			kind TEXT NOT NULL, namespace TEXT NOT NULL, name TEXT NOT NULL,
			UNIQUE (cluster, api_group, kind, namespace, name))`,
		`CREATE TABLE records (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, type TEXT NOT NULL,
			source TEXT NOT NULL, cluster TEXT NOT NULL, version INTEGER NOT NULL, made INTEGER NOT NULL,
			coverage INTEGER, subject INTEGER NOT NULL REFERENCES objects (id))`,
		`CREATE INDEX records_by_subject ON records (subject)`,
		`CREATE TABLE resources (record INTEGER NOT NULL REFERENCES records (id) ON DELETE CASCADE,
			position INTEGER NOT NULL, object INTEGER NOT NULL REFERENCES objects (id), PRIMARY KEY (record, position))`,
		`CREATE INDEX resources_by_object ON resources (object)`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO meta (made_by) VALUES (?)`, madeBy); err != nil {
		return err
	}
	return tx.Commit()
}

// versions returns the version of each record that the file holds, by the record's name.
func (f *file) versions(ctx context.Context) (map[string]uint64, error) {
	rows, err := f.read.QueryContext(ctx, `SELECT name, version FROM records`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	versions := map[string]uint64{}
	for rows.Next() {
		var (
			name    string
			version uint64
		)
		if err := rows.Scan(&name, &version); err != nil {
			return nil, err
		}
		versions[name] = version
	}
	return versions, rows.Err()
}

// batch is one change's transaction. It belongs to the goroutine of its change, and only while write runs.
type batch struct {
	ctx     context.Context
	tx      *sql.Tx
	orphans map[int64]struct{} // the objects that a record named before the change, which may be named no more
}

// change runs write in one transaction, which takes the file's write lock when it begins, and commits it when write
// returns no error. Past the file's size, its error wraps errFull, and the file holds what it held before. A change
// that write starts waits for the connection that its own change holds, and so until its context ends.
func (f *file) change(ctx context.Context, write func(*batch) error) error {
	tx, err := f.write.BeginTx(ctx, nil)
	if err != nil {
		return full(err)
	}
	b := &batch{ctx: ctx, tx: tx, orphans: map[int64]struct{}{}}
	err = write(b)
	if err == nil {
		err = b.sweep()
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		_ = tx.Rollback() // past the size, SQLite may have rolled back by itself, and then this fails
		return full(err)
	}
	return nil
}

// full wraps errFull around an error of a file that couldn't grow, which keeps SQLite's message. A full volume gives
// SQLite the same code, so the message names it too.
func full(err error) error {
	if code(err) == sqlite3.SQLITE_FULL {
		return fmt.Errorf("%w, or free its volume: %w", errFull, err)
	}
	return err
}

// put puts r in place of what the file holds of the record.
func (b *batch) put(r record) error {
	if err := b.drop(r.name); err != nil {
		return err
	}
	subject, err := b.object(r.subject)
	if err != nil {
		return err
	}
	var id int64
	if err := b.tx.QueryRowContext(b.ctx, `INSERT INTO records (name, type, source, cluster, version, made, coverage,
		subject) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`, r.name, r.evidenceType, r.source, r.cluster, r.version,
		r.made.UnixNano(), r.coverage, subject).Scan(&id); err != nil {
		return err
	}
	for i, ref := range r.resources {
		object, err := b.object(ref)
		if err != nil {
			return err
		}
		if _, err := b.tx.ExecContext(b.ctx, `INSERT INTO resources (record, position, object) VALUES (?, ?, ?)`,
			id, i, object); err != nil {
			return err
		}
	}
	return nil
}

// drop drops what the file holds of the record with the name. A record that it doesn't hold is no error.
func (b *batch) drop(name string) error {
	rows, err := b.tx.QueryContext(b.ctx, `SELECT subject FROM records WHERE name = ?1 UNION
		SELECT s.object FROM resources s JOIN records r ON r.id = s.record WHERE r.name = ?1`, name)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		b.orphans[id] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = b.tx.ExecContext(b.ctx, `DELETE FROM records WHERE name = ?`, name) // and its resources with it
	return err
}

// object returns the ID of the object that ref names, which it adds when the file lacks it.
func (b *batch) object(ref playbook.Ref) (int64, error) {
	args := []any{ref.Cluster, ref.Group, ref.Kind, ref.Namespace, ref.Name}
	var id int64
	err := b.tx.QueryRowContext(b.ctx, `SELECT id FROM objects WHERE cluster = ? AND api_group = ? AND kind = ?
		AND namespace = ? AND name = ?`, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = b.tx.QueryRowContext(b.ctx, `INSERT INTO objects (cluster, api_group, kind, namespace, name)
			VALUES (?, ?, ?, ?, ?) RETURNING id`, args...).Scan(&id)
	}
	return id, err
}

// sweep deletes the objects that records named before the change and no record names any more.
func (b *batch) sweep() error {
	for id := range b.orphans {
		if _, err := b.tx.ExecContext(b.ctx, `DELETE FROM objects WHERE id = ?1
			AND NOT EXISTS (SELECT 1 FROM records WHERE subject = ?1)
			AND NOT EXISTS (SELECT 1 FROM resources WHERE object = ?1)`, id); err != nil {
			return err
		}
	}
	return nil
}

// snapshot returns a read transaction that has already read, so that it goes on showing the file as it was then,
// whatever changes after it. The caller rolls it back.
func (f *file) snapshot(ctx context.Context) (*sql.Tx, error) {
	tx, err := f.read.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	var by string
	if err := tx.QueryRowContext(ctx, `SELECT made_by FROM meta`).Scan(&by); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return tx, nil
}

// close closes the file. Its log goes with the last connection, once SQLite has written it into the file.
func (f *file) close() error {
	return errors.Join(f.read.Close(), f.write.Close())
}

// discard closes the file, and deletes it with its log.
func (f *file) discard() error {
	return errors.Join(f.close(), remove(f.path))
}

// remove deletes the file at path with its log and the log's index.
func remove(path string) error {
	var errs []error
	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// broken says whether err is SQLite's of a file that is no database, or a damaged one.
func broken(err error) bool {
	c := code(err)
	return c == sqlite3.SQLITE_NOTADB || c == sqlite3.SQLITE_CORRUPT
}

// code returns SQLite's primary result code of err, and 0 for an error that isn't SQLite's.
func code(err error) int {
	var e *sqlite.Error
	if errors.As(err, &e) {
		return e.Code() & 0xff
	}
	return 0
}

// executable returns the SHA-256 of the running program, in hex, so that a file that another build made is made anew.
func executable() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	program, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = program.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, program); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
