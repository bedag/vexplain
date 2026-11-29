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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the driver pgx
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	_ "modernc.org/sqlite" // registers the driver sqlite

	"github.com/bedag/vexplain/internal/apiserver/store"
)

// Store is a store.Store in a SQL database. It keeps each object as a row of the table objects, with its labels as
// JSON, each label of an object also as a row of the table labels, through which a selector finds the objects, and the
// last version that it handed out in the one row of the table clock.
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
	listed      func(store.Key)       // sees the key of each row that List reads; tests count them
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
		commit: (*sql.Tx).Commit, listed: func(store.Key) {}}, nil
}

// initialize creates the tables, the index of the labels and the clock's row when they are missing, fills the table
// labels when it is empty, and returns the store's start: NextVersion of the clock, which it writes back at once, so
// that a store opened again behind a clock that stepped back still starts above every version handed out. Opening
// therefore writes: on a full volume it fails until the volume has room, and so does the start of a server's pod. A
// store that runs when its volume fills refuses the writes that fail, and keeps serving.
//
// The index of the labels holds the namespace and name after the label, so that the rows of one label value sort as a
// list returns their objects: a list by that value reads them in order, and stops where its page is full.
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
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS labels (resource %[1]s NOT NULL, namespace %[1]s NOT NULL,
			name %[1]s NOT NULL, key %[1]s NOT NULL, value %[1]s NOT NULL, PRIMARY KEY (resource, namespace, name, key))`,
			keyType),
		`CREATE INDEX IF NOT EXISTS labels_by_value ON labels (resource, key, value, namespace, name)`,
		`CREATE TABLE IF NOT EXISTS clock (version BIGINT NOT NULL)`,
		`INSERT INTO clock (version) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM clock)`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return 0, err
		}
	}
	if err := fill(ctx, tx); err != nil {
		return 0, err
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
// them. It reads only the rows of the objects that a selector's =, ==, in and exists requirements take, the ones that
// only an object with the label meets, and checks each row with Match, which also applies the others: !=, notin and !,
// which an object without the label meets too, and gt and lt. A page of a selector with those may therefore hold fewer
// objects than the limit, or none, and still have another after it. It stops reading rows where the next object would
// pass the page's byte budget.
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
	query, args, err := s.query(ctx, opts.Selector,
		[]any{resource.String(), opts.Namespace, after.Namespace, after.Name, limit})
	if err != nil {
		return store.ListResult{}, err
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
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
		s.listed(o.Key)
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

// query returns the statement of a page of a list, and its arguments: args, which hold $1 to $5, the resource, the
// namespace or "", the key that the page continues after and the most rows that it reads, and the values of the
// requirements of selector that only an object with the label meets.
//
// A requirement of one value drives the statement: it reads the rows of that label value from the index of the table
// labels, which sorts them as the list returns their objects, and the objects of those that the other requirements
// take. Without one, the statement reads the objects in their order. Each other requirement asks the table labels for
// the object's label in a subquery of its own, one object at a time: as a join, or as an EXISTS, which SQLite folds
// into one, it let SQLite, which keeps no statistics of the tables, choose plans that read most of the table labels
// for each object.
func (s *Store) query(ctx context.Context, selector labels.Selector, args []any) (string, []any, error) {
	drive, check, err := s.requirements(ctx, args[0], selector)
	if err != nil {
		return "", nil, err
	}
	// arg appends v to args, and returns its placeholder.
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	from, d, where := "objects AS o", "o", "" // d is the table that drives the statement
	if drive != nil {
		from, d = "labels AS l CROSS JOIN objects AS o", "l" // SQLite keeps the tables of a CROSS JOIN in their order
		where = " AND l.key = " + arg(drive.Key()) + " AND l.value = " + arg(drive.ValuesUnsorted()[0]) +
			" AND o.resource = l.resource AND o.namespace = l.namespace AND o.name = l.name"
	}
	for _, r := range check {
		where += fmt.Sprintf(" AND (SELECT value FROM labels WHERE resource = %[1]s.resource"+
			" AND namespace = %[1]s.namespace AND name = %[1]s.name AND key = %[2]s)", d, arg(r.Key()))
		if r.Operator() == selection.Exists {
			where += " IS NOT NULL"
			continue
		}
		values := make([]string, 0, len(r.ValuesUnsorted()))
		for _, v := range r.ValuesUnsorted() {
			values = append(values, arg(v))
		}
		where += " IN (" + strings.Join(values, ", ") + ")"
	}
	return fmt.Sprintf(`SELECT o.namespace, o.name, o.version, o.labels, o.data FROM %[1]s
		WHERE %[2]s.resource = $1 AND ($2 = '' OR %[2]s.namespace = $2) AND (%[2]s.namespace, %[2]s.name) > ($3, $4)%[3]s
		ORDER BY %[2]s.namespace, %[2]s.name LIMIT $5`, from, d, where), args, nil
}

// requirements returns the requirements of selector that only an object with the label meets, =, ==, in and exists:
// the one that drives a list of resource, and the others. A requirement of one value drives, since the rows of one
// label value sort as the list returns their objects; of several, the one that the fewest objects meet, since the
// list reads the rows of the one that drives it until its page is full. A count reads the rows that it counts, so
// each is counted up to a bound that grows tenfold from a thousand rows, until a count stays below it; past a hundred
// thousand, the first drives.
func (s *Store) requirements(ctx context.Context, resource any, selector labels.Selector) (
	drive *labels.Requirement, check []labels.Requirement, err error) {
	if selector == nil {
		return nil, nil, nil
	}
	all, _ := selector.Requirements()
	var single []labels.Requirement // of one value
	for _, r := range all {
		switch r.Operator() {
		case selection.Equals, selection.DoubleEquals, selection.In:
			if len(r.ValuesUnsorted()) == 1 {
				single = append(single, r)
			} else {
				check = append(check, r)
			}
		case selection.Exists:
			check = append(check, r)
		}
	}
	if len(single) == 0 {
		return nil, check, nil
	}
	best := 0
	for bound := int64(1000); len(single) > 1 && bound <= 100000; bound *= 10 {
		fewest := bound
		for i, r := range single {
			var n int64
			if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM labels
				WHERE resource = $1 AND key = $2 AND value = $3 LIMIT $4) AS c`,
				resource, r.Key(), r.ValuesUnsorted()[0], bound).Scan(&n); err != nil {
				return nil, nil, err
			}
			if n < fewest {
				best, fewest = i, n
			}
		}
		if fewest < bound {
			break
		}
	}
	first := single[best]
	return &first, append(check, slices.Delete(single, best, best+1)...), nil
}

// Create implements store.Store.
func (s *Store) Create(ctx context.Context, obj store.Object) (store.Object, error) {
	o := clone(obj) // the feed keeps it
	err := s.write(ctx, func(tx *sql.Tx, version uint64) (*store.Object, *store.Object, error) {
		o.ResourceVersion = version
		encoded, _ := json.Marshal(o.Labels) // a map of strings always marshals
		res, err := tx.ExecContext(ctx, `INSERT INTO objects (resource, namespace, name, version, labels, data)
			VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (resource, namespace, name) DO NOTHING`,
			o.Resource.String(), o.Namespace, o.Name, version, string(encoded), o.Data)
		if err = changed(res, err, store.ErrAlreadyExists); err != nil {
			return nil, nil, err
		}
		return nil, &o, writeLabels(ctx, tx, o.Key, o.Labels)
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
		encoded, _ := json.Marshal(o.Labels) // a map of strings always marshals
		res, err := tx.ExecContext(ctx, `UPDATE objects SET version = $1, labels = $2, data = $3
			WHERE resource = $4 AND namespace = $5 AND name = $6 AND version = $7`,
			version, string(encoded), o.Data, o.Resource.String(), o.Namespace, o.Name,
			cmp.Or(obj.ResourceVersion, old.ResourceVersion))
		if err = changed(res, err, store.ErrConflict); err != nil {
			return nil, nil, err
		}
		return &old, &o, writeLabels(ctx, tx, o.Key, o.Labels)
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
		if err = changed(res, err, store.ErrConflict); err != nil {
			return nil, nil, err
		}
		gone = clone(old)
		gone.ResourceVersion = version
		return &old, nil, writeLabels(ctx, tx, key, nil)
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
	var encoded []byte
	if err := row.Scan(append(keys, &o.ResourceVersion, &encoded, &o.Data)...); err != nil {
		return err
	}
	return json.Unmarshal(encoded, &o.Labels)
}

// writeLabels replaces the label rows of the object of key with a row for each label of set: none once the object is
// gone. A write calls it in its transaction once its change of the object's row has taken place, so that the label
// rows change with that row or not at all.
func writeLabels(ctx context.Context, tx *sql.Tx, key store.Key, set map[string]string) error {
	args := []any{key.Resource.String(), key.Namespace, key.Name}
	if _, err := tx.ExecContext(ctx, `DELETE FROM labels WHERE resource = $1 AND namespace = $2 AND name = $3`,
		args...); err != nil || len(set) == 0 {
		return err
	}
	rows := make([]string, 0, len(set))
	for k, v := range set {
		args = append(args, k, v)
		rows = append(rows, fmt.Sprintf("($1, $2, $3, $%d, $%d)", len(args)-1, len(args)))
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO labels (resource, namespace, name, key, value) VALUES `+
		strings.Join(rows, ", "), args...)
	return err
}

// fill writes the label rows of every object when the table labels holds none, as when the table is new in a
// database whose objects were written before it: a list by a selector finds its objects through the table alone. A
// store whose objects have no labels reads them again whenever it opens, and writes nothing.
func fill(ctx context.Context, tx *sql.Tx) error {
	var filled bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM labels)`).Scan(&filled); err != nil || filled {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT resource, namespace, name, version, labels, '' FROM objects`) // no data
	if err != nil {
		return err
	}
	var labelled []store.Object
	for rows.Next() {
		var (
			o        store.Object
			resource string
		)
		if err = scan(rows, &o, &resource, &o.Namespace, &o.Name); err != nil {
			break
		}
		o.Resource = schema.ParseGroupResource(resource)
		if len(o.Labels) > 0 {
			labelled = append(labelled, o)
		}
	}
	// A connection reads the rows of one statement at a time, so they are closed before the writes.
	if err := errors.Join(err, rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, o := range labelled {
		if err := writeLabels(ctx, tx, o.Key, o.Labels); err != nil {
			return err
		}
	}
	return nil
}

// clone returns a copy of o that shares nothing with it.
func clone(o store.Object) store.Object {
	o.Labels = maps.Clone(o.Labels)
	o.Data = bytes.Clone(o.Data)
	return o
}
