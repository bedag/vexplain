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

// Package sqlstore holds the store of the API servers in a SQL database: SQLite, or PostgreSQL through the same
// statements, with placeholders that both drivers bind by their number. Only the schema differs, in the types of the
// key and data columns, and the statement that settles a commit that failed.
package sqlstore

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the driver pgx
	"k8s.io/apimachinery/pkg/runtime/schema"
	_ "modernc.org/sqlite" // registers the driver sqlite

	"github.com/bedag/vexplain/internal/apiserver/store"
)

// Store is a store.Store in a SQL database. It keeps each object as a row of the table objects, with its labels as
// JSON, and the last version that it handed out in the one row of the table clock.
//
// One mutex orders the writes. Each write is one transaction: it compares and swaps its row in one statement, so that
// a write that another has overtaken changes nothing, sets the clock to its version and commits, and the store then
// publishes the change to its feed, before it lets go of the mutex. A commit that fails is settled first: the clock
// tells whether it took place. A store that can't tell refuses every later write, and Err says why. Reads take no lock.
//
// shortcut: watchers are fed in the process, so one server process writes a database; feed them from the database when PostgreSQL serves several replicas
type Store struct {
	db          *sql.DB
	mu          sync.Mutex
	start       uint64 // the version before the first write
	feed        *store.Feed
	settleQuery string                // the statement that reads the clock once a commit has failed
	commit      func(*sql.Tx) error   // commits a write's transaction; tests fail around it
	broken      atomic.Pointer[error] // why the store refuses writes, once it couldn't settle a commit
}

// writeTimeout bounds a write's transaction, and the settling of its commit when that fails: a request that ends cuts
// neither short, so a database that doesn't answer would otherwise hold the write lock for ever.
const writeTimeout = 30 * time.Second

var _ store.Store = (*Store)(nil)

// OpenSQLite opens the store in the SQLite database at path, which it creates when it is missing. It panics when
// opts.History or opts.Buffer is below 1.
//
// A write takes the database's lock when it begins, and waits up to 10 seconds for it. The database keeps a
// write-ahead log, so that reads don't wait for writes, and syncs it only at checkpoints: a power loss may lose the
// last writes, never the file, and nothing in the store needs more, since it is filled again from its sources.
// Temporary files stay in memory, off a read-only root.
//
// A commit that fails is settled with a SELECT of the clock: the driver rolls back a commit that fails, so its
// outcome is known by then, and a SELECT still reads on a full volume, where an UPDATE would fail as the commit did.
func OpenSQLite(ctx context.Context, path string, opts store.Options) (*Store, error) {
	return open(ctx, "sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"+
		"&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)&_txlock=immediate", "TEXT", "BLOB",
		`SELECT version FROM clock`, opts)
}

// OpenPostgres opens the store in the PostgreSQL database at dsn, in the first schema of its search_path. The keys
// take the collation "C", so that they sort as bytes, as store.Compare orders them, whatever the database's default
// collation. It panics when opts.History or opts.Buffer is below 1.
//
// A commit that fails is settled with an UPDATE of the clock, which waits for a commit that the server hasn't decided
// yet, where a SELECT would read past it.
func OpenPostgres(ctx context.Context, dsn string, opts store.Options) (*Store, error) {
	return open(ctx, "pgx", dsn, `TEXT COLLATE "C"`, "BYTEA", `UPDATE clock SET version = version RETURNING version`, opts)
}

// open opens the store in the database at dsn, with keyType and dataType as the types of the key and data columns,
// and settleQuery as the statement that reads the clock once a commit has failed.
func open(ctx context.Context, driver, dsn, keyType, dataType, settleQuery string, opts store.Options) (*Store, error) {
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, err
	}
	start, err := initialize(ctx, db, keyType, dataType)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, start: start, feed: store.NewFeed(opts, start), settleQuery: settleQuery,
		commit: (*sql.Tx).Commit}, nil
}

// initialize creates the tables and the clock's row when they are missing, and returns the store's start:
// NextVersion of the clock, which it writes back at once, so that a store opened again behind a clock that stepped
// back still starts above every version handed out. Opening therefore writes: on a full volume it fails until the
// volume has room, and so does the start of a server's pod. A store that runs when its volume fills refuses the writes
// that fail, and keeps serving.
func initialize(ctx context.Context, db *sql.DB, keyType, dataType string) (uint64, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }() // after a commit, a no-op
	for _, statement := range []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS objects (resource %[1]s NOT NULL, namespace %[1]s NOT NULL,
			name %[1]s NOT NULL, version BIGINT NOT NULL, labels TEXT NOT NULL, data %[2]s NOT NULL,
			PRIMARY KEY (resource, namespace, name))`, keyType, dataType),
		`CREATE TABLE IF NOT EXISTS clock (version BIGINT NOT NULL)`,
		`INSERT INTO clock (version) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM clock)`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return 0, err
		}
	}
	var clock uint64
	if err := tx.QueryRowContext(ctx, `SELECT version FROM clock`).Scan(&clock); err != nil {
		return 0, err
	}
	start := store.NextVersion(clock, time.Now())
	if _, err := tx.ExecContext(ctx, `UPDATE clock SET version = $1`, start); err != nil {
		return 0, err
	}
	return start, tx.Commit()
}

// Close closes the database.
func (s *Store) Close() error {
	return s.db.Close()
}

// Get implements store.Store.
func (s *Store) Get(ctx context.Context, key store.Key) (store.Object, error) {
	return get(ctx, s.db, key)
}

// List implements store.Store. It reads the store's version before the rows, so that every write up to it shows in
// them. It filters labels once it has read a page of rows, so a page may hold fewer objects than the limit, or none,
// and still have another after it. It stops reading rows where the next object would pass the page's byte budget.
//
// shortcut: on PostgreSQL, a page that stops at its byte budget still receives the rest of the query's rows, which the
// driver discards; read through a cursor, or in batches, when PostgreSQL serves the API servers.
func (s *Store) List(ctx context.Context, resource schema.GroupResource, opts store.ListOptions) (store.ListResult, error) {
	version := s.feed.Version()
	res := store.ListResult{ResourceVersion: version}
	var after store.Key
	if opts.Continue != "" {
		var ok bool
		res.ResourceVersion, after, ok = store.ParseContinueToken(opts.Continue)
		if !ok || res.ResourceVersion < s.start || res.ResourceVersion > version {
			return store.ListResult{}, store.ErrExpired
		}
	}
	limit := int64(math.MaxInt64)
	if opts.Limit > 0 && opts.Limit < limit {
		limit = opts.Limit + 1 // a row after the page says that another page follows
	}
	rows, err := s.db.QueryContext(ctx, `SELECT namespace, name, version, labels, data FROM objects
		WHERE resource = $1 AND ($2 = '' OR namespace = $2) AND (namespace > $3 OR (namespace = $3 AND name > $4))
		ORDER BY namespace, name LIMIT $5`, resource.String(), opts.Namespace, after.Namespace, after.Name, limit)
	if err != nil {
		return store.ListResult{}, err
	}
	defer func() { _ = rows.Close() }()
	last, read, size := after, int64(0), int64(0)
	for rows.Next() {
		if opts.Limit > 0 && read == opts.Limit {
			res.Continue = store.ContinueToken(res.ResourceVersion, last)
			break
		}
		o := store.Object{Key: store.Key{Resource: resource}}
		if err := scan(rows, &o, &o.Namespace, &o.Name); err != nil {
			return store.ListResult{}, err
		}
		// A page continues after its last key, so the database's order must be the store's.
		if store.Compare(last, o.Key) >= 0 {
			return store.ListResult{}, fmt.Errorf("the database sorts %s/%s after %s/%s: its key columns must compare bytes",
				o.Namespace, o.Name, last.Namespace, last.Name)
		}
		match := store.Match(o, opts.Namespace, opts.Selector)
		if match && opts.Full(len(res.Objects), size, int64(len(o.Data))) {
			res.Continue = store.ContinueToken(res.ResourceVersion, last) // the next page starts with this row
			break
		}
		last, read = o.Key, read+1
		if match {
			res.Objects = append(res.Objects, o)
			size += int64(len(o.Data))
		}
	}
	return res, rows.Err()
}

// Create implements store.Store.
func (s *Store) Create(ctx context.Context, obj store.Object) (store.Object, error) {
	o := clone(obj) // the feed keeps it
	err := s.write(ctx, func(tx *sql.Tx, version uint64) (*store.Object, *store.Object, error) {
		o.ResourceVersion = version
		labels, _ := json.Marshal(o.Labels) // a map of strings always marshals
		res, err := tx.ExecContext(ctx, `INSERT INTO objects (resource, namespace, name, version, labels, data)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (resource, namespace, name) DO NOTHING`,
			o.Resource.String(), o.Namespace, o.Name, version, string(labels), o.Data)
		return nil, &o, changed(res, err, store.ErrAlreadyExists)
	})
	if err != nil {
		return store.Object{}, err
	}
	return clone(o), nil
}

// Update implements store.Store.
func (s *Store) Update(ctx context.Context, obj store.Object) (store.Object, error) {
	o := clone(obj) // the feed keeps it
	err := s.write(ctx, func(tx *sql.Tx, version uint64) (*store.Object, *store.Object, error) {
		old, err := get(ctx, tx, o.Key)
		if err != nil {
			return nil, nil, err
		}
		o.ResourceVersion = version
		labels, _ := json.Marshal(o.Labels) // a map of strings always marshals
		res, err := tx.ExecContext(ctx, `UPDATE objects SET version = $1, labels = $2, data = $3
			WHERE resource = $4 AND namespace = $5 AND name = $6 AND version = $7`,
			version, string(labels), o.Data, o.Resource.String(), o.Namespace, o.Name,
			cmp.Or(obj.ResourceVersion, old.ResourceVersion))
		return &old, &o, changed(res, err, store.ErrConflict)
	})
	if err != nil {
		return store.Object{}, err
	}
	return clone(o), nil
}

// Delete implements store.Store.
func (s *Store) Delete(ctx context.Context, key store.Key, resourceVersion uint64) (store.Object, error) {
	var gone store.Object
	err := s.write(ctx, func(tx *sql.Tx, version uint64) (*store.Object, *store.Object, error) {
		old, err := get(ctx, tx, key)
		if err != nil {
			return nil, nil, err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM objects
			WHERE resource = $1 AND namespace = $2 AND name = $3 AND version = $4`,
			key.Resource.String(), key.Namespace, key.Name, cmp.Or(resourceVersion, old.ResourceVersion))
		gone = clone(old)
		gone.ResourceVersion = version
		return &old, nil, changed(res, err, store.ErrConflict)
	})
	if err != nil {
		return store.Object{}, err
	}
	return gone, nil
}

// Watch implements store.Store.
func (s *Store) Watch(ctx context.Context, resource schema.GroupResource, opts store.WatchOptions) (<-chan store.Event, error) {
	return s.feed.Watch(ctx, resource, opts)
}

// CurrentVersion implements store.Store with the feed's version, which never runs ahead of the watches, as the clock
// row does between a commit and its publish.
func (s *Store) CurrentVersion(context.Context) (uint64, error) {
	return s.feed.Version(), nil
}

// Err returns nil while the store writes, and why it refuses to once it couldn't settle a commit: its watchers may have
// missed that write. A server's liveness and readiness checks report it, and the failed liveness check restarts the server, so that its
// clients list again.
func (s *Store) Err() error {
	if err := s.broken.Load(); err != nil {
		return *err
	}
	return nil
}

// write runs change in a transaction at the next version, sets the clock to it, commits, and publishes the change
// from before to after that change returns, nil where there is none, all under the write lock. The change of an
// Update or a Delete reads its row first: for before, for the version to expect when the caller expects none, and for
// ErrNotFound when the row is missing. That of a Create reads none: its insert does nothing when the row is there.
//
// The transaction runs on ctx without its end, so that a request that ends can't cut a commit short, and the outcome
// of a commit stays the store's to know; its statements take ctx, so that a request that ends before the commit
// writes nothing.
func (s *Store) write(ctx context.Context, change func(tx *sql.Tx, version uint64) (before, after *store.Object, err error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.Err(); err != nil {
		return err
	}
	previous := s.feed.Version()
	version := store.NextVersion(previous, time.Now())
	txCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(txCtx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // after a commit, a no-op
	before, after, err := change(tx, version)
	if err == nil {
		_, err = tx.ExecContext(ctx, `UPDATE clock SET version = $1`, version)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return err
	}
	if err := s.commit(tx); err != nil {
		if err := s.settle(ctx, err, previous, version); err != nil {
			return err
		}
	}
	s.feed.Publish(version, before, after)
	return nil
}

// settle tells whether the write at version took place after all, once its commit failed with commitErr: the clock,
// as the store's settling statement reads it, holds version if it did, and previous if it didn't. It returns nil when
// the write took place, and commitErr when it didn't. When the clock can't tell, the store refuses every later write.
func (s *Store) settle(ctx context.Context, commitErr error, previous, version uint64) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	var clock uint64
	err := s.db.QueryRowContext(ctx, s.settleQuery).Scan(&clock)
	if err == nil {
		switch clock {
		case version:
			return nil
		case previous:
			return commitErr
		}
		err = fmt.Errorf("the clock holds %d, neither %d nor %d", clock, previous, version)
	}
	broken := fmt.Errorf("sqlstore: refusing every write until the store is opened again: the write at version %d "+
		"failed to commit (%w), and whether it took place is unknown (%w)", version, commitErr, err)
	s.broken.Store(&broken)
	return broken
}

// changed returns err, or lost when the statement changed no row: the row was there already, or had another version.
func changed(res sql.Result, err, lost error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return lost
	}
	return err
}

// get reads the object of key through q, the database or a transaction.
func get(ctx context.Context, q interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, key store.Key) (store.Object, error) {
	o := store.Object{Key: key}
	err := scan(q.QueryRowContext(ctx, `SELECT version, labels, data FROM objects
		WHERE resource = $1 AND namespace = $2 AND name = $3`, key.Resource.String(), key.Namespace, key.Name), &o)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Object{}, store.ErrNotFound
	}
	return o, err
}

// scan reads a row into o: the columns before the version into keys, then the version, the labels and the data.
func scan(row interface{ Scan(dest ...any) error }, o *store.Object, keys ...any) error {
	var labels []byte
	if err := row.Scan(append(keys, &o.ResourceVersion, &labels, &o.Data)...); err != nil {
		return err
	}
	return json.Unmarshal(labels, &o.Labels)
}

// clone returns a copy of o that shares nothing with it.
func clone(o store.Object) store.Object {
	o.Labels = maps.Clone(o.Labels)
	o.Data = bytes.Clone(o.Data)
	return o
}
