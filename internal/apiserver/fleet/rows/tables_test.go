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
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	runtimeschema "k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/evidenceschema"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

// shaped returns what the declarations say of a type that has the table tb.
func shaped(evidenceType string, tb evidenceschema.Table) declared {
	return declared{name: evidenceType, table: tb, fingerprint: fingerprint(tb)}
}

// putRows makes the tables of d, and puts r with data.
func putRows(t *testing.T, f *file, d declared, r record, data string) {
	t.Helper()
	require.NoError(t, f.change(t.Context(), func(b *batch) error {
		if _, err := b.align(map[string]declared{d.name: d}); err != nil {
			return err
		}
		return b.put(r, d.table, strings.NewReader(data))
	}))
}

// typeID returns the number of evidenceType in the snapshot; false: it has no tables there.
func typeID(t *testing.T, tx *sql.Tx, evidenceType string) (int64, bool) {
	t.Helper()
	var id int64
	err := tx.QueryRowContext(t.Context(), `SELECT id FROM types WHERE name = ?`, evidenceType).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false
	}
	require.NoError(t, err)
	return id, true
}

// tablesOfType counts the tables that the snapshot holds of the type numbered id.
func tablesOfType(t *testing.T, tx *sql.Tx, id int64) int {
	t.Helper()
	var n int
	require.NoError(t, tx.QueryRowContext(t.Context(), `SELECT count(*) FROM sqlite_schema WHERE type = 'table'
		AND name GLOB ?`, fmt.Sprintf("l%d_*", id)).Scan(&n))
	return n
}

// rowsIn returns the rows of the list at path of d's tables in the snapshot, by the names of their records.
func rowsIn(t *testing.T, tx *sql.Tx, d declared, path string) map[string][]row {
	t.Helper()
	id, ok := typeID(t, tx, d.name)
	require.True(t, ok, d.name)
	j := slices.IndexFunc(d.table.Lists, func(l evidenceschema.List) bool { return l.Path == path })
	require.GreaterOrEqual(t, j, 0, path)
	counts := 0
	for _, l := range d.table.Lists {
		if l.Within == j {
			counts++
		}
	}
	rows, err := tx.QueryContext(t.Context(), fmt.Sprintf(`SELECT r.name, l.* FROM %s l
		JOIN records r ON r.id = l.record ORDER BY r.name, l.number`, listTable(id, j)))
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	out := map[string][]row{}
	for rows.Next() {
		var (
			name   string
			record int64
			w      = row{list: j, cells: make([]string, len(d.table.Lists[j].Fields)), counts: make([]int, counts)}
			cells  = make([]sql.NullString, len(w.cells))
		)
		dest := make([]any, 0, 4+len(cells)+len(w.counts))
		dest = append(dest, &name, &record, &w.number, &w.within)
		for i := range cells {
			dest = append(dest, &cells[i])
		}
		for i := range w.counts {
			dest = append(dest, &w.counts[i])
		}
		require.NoError(t, rows.Scan(dest...))
		for i, c := range cells {
			w.cells[i] = c.String
		}
		out[name] = append(out[name], w)
	}
	require.NoError(t, rows.Err())
	return out
}

func TestTheOrderOfDeclarationsChangesNothing(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	schemaA := `{"type": "object", "properties": {"x": {"type": "string"}}}`
	schemaB := `{"type": "object", "properties": {"y": {"type": "string", "title": "Y"}}}`
	declaring := func(cluster, schema string) *fleetv1alpha1.CollectorHeartbeat {
		return beat(cluster, scanner, now, []configv1beta1.ProducedType{withSchema(produced(sbomType, 0, imageKind),
			schema)})
	}
	a, b, alsoA := declaring(clusterA, schemaA), declaring(clusterB, schemaB), declaring(clusterC, schemaA)

	inOrder := newDeclarations()
	inOrder.put(a, now)
	inOrder.put(b, now)
	backwards := newDeclarations()
	backwards.put(b, now)
	backwards.put(a, now)
	backwards.put(b, now)
	twice := newDeclarations()
	twice.put(alsoA, now)
	twice.put(b, now)
	twice.put(a, now)

	want, ok := inOrder.of(sbomType)
	require.True(t, ok)
	require.Empty(t, want.noTable)
	require.NotEmpty(t, want.fingerprint)
	require.Len(t, want.table.Lists, 1)
	require.Equal(t, []string{"x", "y"}, []string{want.table.Lists[0].Fields[0].Path, want.table.Lists[0].Fields[1].Path},
		"the fields come in the order of the heartbeats' names")
	for _, d := range []*declarations{backwards, twice} {
		got, _ := d.of(sbomType)
		require.Equal(t, want, got)
	}

	alone := newDeclarations()
	alone.put(a, now)
	got, _ := alone.of(sbomType)
	require.NotEqual(t, want.fingerprint, got.fingerprint)

	silent := newDeclarations()
	silent.put(beat(clusterA, scanner, now, []configv1beta1.ProducedType{produced(sbomType, 0, imageKind)}), now)
	got, _ = silent.of(sbomType)
	require.Equal(t, "it declares no schema", got.noTable)
	require.Empty(t, got.fingerprint)
	require.Empty(t, got.table.Lists)
}

func TestAFingerprintIsOfTheFieldsAlone(t *testing.T) {
	plain := tableOf(t, `{"type": "object", "properties": {"x": {"type": "string"}, "y": {"type": "array",
		"items": {"type": "string"}}}}`)
	decorated := tableOf(t, `{"$schema": "https://json-schema.org/draft/2020-12/schema", "title": "Decorated",
		"type": "object", "properties": {"x": {"type": "string",
		"title": "X", "x-vexplain-wide": true, "x-vexplain-withheld": true}, "y": {"type": "array",
		"items": {"type": "string"}}}}`)
	require.Equal(t, fingerprint(plain), fingerprint(decorated))
	for _, other := range []string{
		`{"type": "object", "properties": {"y": {"type": "array", "items": {"type": "string"}}, "x": {"type": "string"}}}`,
		`{"type": "object", "properties": {"x": {"type": "string"}, "y": {"type": "string"}}}`,
		`{"type": "object", "properties": {"x": {"type": "string"}, "y": {"type": "array", "items": {"type": "object",
			"properties": {"z": {"type": "string"}}}}}}`,
	} {
		require.NotEqual(t, fingerprint(plain), fingerprint(tableOf(t, other)), other)
	}
	require.Empty(t, fingerprint(evidenceschema.Table{}))
}

func TestARecordsRowsAreReplacedWhole(t *testing.T) {
	f := openTestFile(t, filepath.Join(t.TempDir(), rowsFile), maxTestBytes, testMadeBy)
	d := shaped(sdkevidence.TypeSBOM, tableOf(t, builtIn(t, sdkevidence.TypeSBOM)))
	r := sbom("a", 1, image(aa11))
	r.evidenceType = d.name
	putRows(t, f, d, r, `{"packages": [{"id": "1", "name": "one"}, {"id": "2", "name": "two"},
		{"id": "3", "name": "three"}], "platforms": [{"platform": "linux/amd64", "coveragePercent": 100}]}`)
	r.version = 2
	putRows(t, f, d, r, `{"packages": [{"id": "2", "name": "two"}], "platforms": []}`)

	tx, err := f.snapshot(t.Context())
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	packages := rowsIn(t, tx, d, "packages")["a"]
	require.Len(t, packages, 1)
	require.Equal(t, `"two"`, cell(t, d.table, packages[0], "packages.name"))
	require.Equal(t, 0, packages[0].within)
	require.Empty(t, rowsIn(t, tx, d, "platforms"))
	own := rowsIn(t, tx, d, "")["a"]
	require.Len(t, own, 1)
	require.Equal(t, row{list: 0, number: 0, within: -1, cells: own[0].cells, counts: []int{1, 0}}, own[0])
}

func TestAnAuthorsNamesAreNoSQL(t *testing.T) {
	f := openTestFile(t, filepath.Join(t.TempDir(), rowsFile), maxTestBytes, testMadeBy)
	names := []string{`a"b`, `x'); DROP TABLE records;--`, `50%`, `select`}
	properties := map[string]any{}
	data := map[string]any{}
	for i, name := range names {
		properties[name] = map[string]any{"type": "string"}
		data[name] = fmt.Sprintf("value %d", i)
	}
	schema, err := json.Marshal(map[string]any{"type": "object", "properties": properties})
	require.NoError(t, err)
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	d := shaped(`com.example.names'); DROP TABLE types;--`, tableOf(t, string(schema)))
	r := sbom("a", 1, image(aa11))
	r.evidenceType = d.name
	putRows(t, f, d, r, string(raw))

	tx, err := f.snapshot(t.Context())
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	own := rowsIn(t, tx, d, "")["a"]
	require.Len(t, own, 1)
	for i, name := range names {
		require.Equal(t, fmt.Sprintf(`"value %d"`, i), cell(t, d.table, own[0], name), name)
	}
	require.Len(t, held(t, tx), 1)
}

// seeded returns a store that holds records and beats.
func seeded(t *testing.T, records []fleetv1beta1.HubEvidence, beats []fleetv1alpha1.CollectorHeartbeat) store.Store {
	t.Helper()
	s := store.NewMemory(storeOptions)
	for i := range records {
		_, err := s.Create(t.Context(), objectOf(t, &records[i]))
		require.NoError(t, err)
	}
	for i := range beats {
		setBeat(t, s, &beats[i])
	}
	return s
}

// setBeat creates the heartbeat h in s, or updates it.
func setBeat(t require.TestingT, s store.Store, h *fleetv1alpha1.CollectorHeartbeat) {
	require.NoError(t, putBeat(s, h))
}

// putBeat creates the heartbeat h in s, or updates it.
func putBeat(s store.Store, h *fleetv1alpha1.CollectorHeartbeat) error {
	data, err := json.Marshal(h)
	if err != nil {
		return err
	}
	o := store.Object{Key: store.Key{Resource: heartbeats, Name: h.Name}, Data: data}
	_, err = s.Update(context.Background(), o)
	if errors.Is(err, store.ErrNotFound) {
		_, err = s.Create(context.Background(), o)
	}
	return err
}

// scannerOf returns the hub's scanner's heartbeat, with the SBOM's schema made by change from the built-in one.
func scannerOf(t *testing.T, beats []fleetv1alpha1.CollectorHeartbeat,
	change func(string) string) *fleetv1alpha1.CollectorHeartbeat {
	t.Helper()
	i := slices.IndexFunc(beats, func(h fleetv1alpha1.CollectorHeartbeat) bool { return h.Collector == scanner })
	require.GreaterOrEqual(t, i, 0)
	h := beats[i].DeepCopy()
	require.Equal(t, sdkevidence.TypeSBOM, h.Declaration.Produces[0].Type)
	h.Declaration.Produces[0].Schema = withSchema(h.Declaration.Produces[0],
		change(builtIn(t, sdkevidence.TypeSBOM))).Schema
	return h
}

func unchanged(schema string) string { return schema }

// widened gives a package a field before its others, so that each of its columns moves.
func widened(schema string) string {
	at := strings.Index(schema, `"package": {`)
	at += strings.Index(schema[at:], `"properties": {`) + len(`"properties": {`)
	return schema[:at] + `"extraField": {"type": "string"}, ` + schema[at:]
}

func retitled(schema string) string {
	return strings.Replace(schema, `"title": "SBOM"`, `"title": "Packages"`, 1)
}

// sbomNames returns the names of the fixture's SBOMs.
func sbomNames(records []fleetv1beta1.HubEvidence) []string {
	var out []string
	for _, e := range records {
		if e.Type == sdkevidence.TypeSBOM {
			out = append(out, e.Name)
		}
	}
	slices.Sort(out)
	return out
}

// requirePackages checks that the snapshot has one row in d's packages for each of the SBOMs, with its name.
func requirePackages(t require.TestingT, tt *testing.T, tx *sql.Tx, d declared, sboms []string) {
	packages := rowsIn(tt, tx, d, "packages")
	require.Equal(t, sboms, slices.Sorted(func(yield func(string) bool) {
		for name := range packages {
			if !yield(name) {
				return
			}
		}
	}))
	for _, name := range sboms {
		require.Len(t, packages[name], 1, name)
		require.Equal(t, `"`+log4jCore+`"`, cell(tt, d.table, packages[name][0], "packages.name"))
	}
}

// sbomNow returns what f's declarations say of the SBOM, once it has taken in the store as it is.
func sbomNow(t *testing.T, f *follower) declared {
	t.Helper()
	tx, err := f.wait(t.Context())
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())
	d, _ := f.decl.of(sdkevidence.TypeSBOM)
	return d
}

// aligned waits until the follower's file has the tables of what its declarations say now.
func aligned(t *testing.T, f *follower) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, version := f.decl.shapes()
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.alignedDecl == version && f.alignedFile == f.gen && f.stale == 0
	}, 10*time.Second, 10*time.Millisecond)
}

func TestChangedFieldsMakeATypesRowsAgain(t *testing.T) {
	records, beats := fixture(t, time.Now())
	sboms := sbomNames(records)
	s := gated(seeded(t, records, beats))
	f := newTestFollower(s, filepath.Join(t.TempDir(), rowsFile), maxTestBytes)
	start(t, f)
	before := sbomNow(t, f)
	tx, err := f.wait(t.Context(), before)
	require.NoError(t, err)
	requirePackages(t, t, tx, before, sboms)
	require.NoError(t, tx.Rollback())
	gets := func() int {
		n := 0
		for _, name := range sboms {
			n += s.counted()[name]
		}
		return n
	}
	made := gets()

	// A new title makes nothing again.
	setBeat(t, s, scannerOf(t, beats, retitled))
	require.Eventually(t, func() bool {
		d, _ := f.decl.of(sdkevidence.TypeSBOM)
		return d.table.Title == "Packages"
	}, 5*time.Second, 10*time.Millisecond)
	aligned(t, f)
	titled, _ := f.decl.of(sdkevidence.TypeSBOM)
	require.Equal(t, before.fingerprint, titled.fingerprint)
	tx, err = f.wait(t.Context(), titled)
	require.NoError(t, err)
	requirePackages(t, t, tx, titled, sboms)
	require.NoError(t, tx.Rollback())
	require.Equal(t, made, gets())

	// A new field does, and the store holds every Get meanwhile.
	s.shut()
	setBeat(t, s, scannerOf(t, beats, widened))
	require.Eventually(t, func() bool {
		d, _ := f.decl.of(sdkevidence.TypeSBOM)
		return d.fingerprint != before.fingerprint
	}, 5*time.Second, 10*time.Millisecond)
	after, _ := f.decl.of(sdkevidence.TypeSBOM)
	require.Eventually(t, func() bool { return gets() > made }, 5*time.Second, 10*time.Millisecond,
		"the worker makes them again")

	began := time.Now()
	_, err = f.wait(t.Context(), titled)
	require.Less(t, time.Since(began), time.Second)
	require.True(t, apierrors.IsTimeout(err), "%v", err)
	require.ErrorContains(t, err, "the fields of "+sdkevidence.TypeSBOM+" changed while it was read: try again")

	presence, _ := f.decl.of(sdkevidence.TypePresence)
	began = time.Now()
	tx, err = f.wait(t.Context(), presence)
	require.NoError(t, err)
	require.Less(t, time.Since(began), time.Second)
	require.NotEmpty(t, rowsIn(t, tx, presence, "workloads"))
	require.NoError(t, tx.Rollback())

	short, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	_, err = f.wait(short, after)
	require.ErrorIs(t, err, context.DeadlineExceeded, "the rows of the new fields aren't made yet")

	s.open()
	tx, err = f.wait(t.Context(), after)
	require.NoError(t, err)
	requirePackages(t, t, tx, after, sboms)
	require.NoError(t, tx.Rollback())
	for _, name := range sboms {
		require.Equal(t, 2, s.counted()[name], name)
	}
}

func TestNoListIsShortWhileFieldsChange(t *testing.T) {
	records, beats := fixture(t, time.Now())
	for n := range 3 * batchSize { // so that making them again takes several changes
		records = append(records, sbomOf(t, fmt.Sprintf("sha256:%064d", n), 100))
	}
	sboms := sbomNames(records)
	s := seeded(t, records, beats)
	f := follow(t, s, filepath.Join(t.TempDir(), rowsFile))
	sbomNow(t, f)
	plain, wide := scannerOf(t, beats, unchanged), scannerOf(t, beats, widened)

	// The changer reports through assert, which may be called off the test's goroutine, and ends with the test.
	changing := make(chan struct{})
	go func() {
		defer close(changing)
		for i := range 50 {
			h := plain
			if i%2 == 0 {
				h = wide
			}
			if !assert.NoError(t, putBeat(s, h)) {
				return
			}
			select {
			case <-time.After(50 * time.Millisecond): // long enough for the worker to begin making them again
			case <-t.Context().Done():
				return
			}
		}
	}()
	t.Cleanup(func() { <-changing })
	var answered, retried int
	for asking := true; asking; {
		select {
		case <-changing:
			asking = false
		default:
		}
		d, _ := f.decl.of(sdkevidence.TypeSBOM)
		tx, err := f.wait(t.Context(), d)
		if err != nil {
			require.True(t, apierrors.IsTimeout(err), "%v", err)
			retried++
			continue
		}
		requirePackages(t, t, tx, d, sboms)
		require.NoError(t, tx.Rollback())
		answered++
	}
	t.Logf("%d snapshots answered and %d asked to try again while the fields changed", answered, retried)
	require.Positive(t, answered)

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		d, _ := f.decl.of(sdkevidence.TypeSBOM)
		tx, err := f.wait(t.Context(), d)
		if !assert.NoError(c, err) {
			return
		}
		defer func() { _ = tx.Rollback() }()
		requirePackages(c, t, tx, d, sboms)
	}, 10*time.Second, 10*time.Millisecond)
}

func TestATypeThatNobodyDeclaresHasNoRows(t *testing.T) {
	records, beats := fixture(t, time.Now())
	s := seeded(t, records, beats)
	f := follow(t, s, filepath.Join(t.TempDir(), rowsFile))
	d := sbomNow(t, f)
	tx, err := f.wait(t.Context(), d)
	require.NoError(t, err)
	id, ok := typeID(t, tx, sdkevidence.TypeSBOM)
	require.True(t, ok)
	require.Equal(t, len(d.table.Lists), tablesOfType(t, tx, id))
	require.NoError(t, tx.Rollback())

	silent := scannerOf(t, beats, unchanged)
	for i := range silent.Streams {
		silent.Streams[i].RenewTime.Time = time.Now().Add(-silentForHour)
	}
	setBeat(t, s, silent)
	require.Eventually(t, func() bool {
		d, _ := f.decl.of(sdkevidence.TypeSBOM)
		r := record{evidenceType: d.name, source: scanner, made: time.Now()}
		return f.decl.state(r, time.Now()) == fleetv1beta1.EvidenceStale
	}, 5*time.Second, 10*time.Millisecond)
	aligned(t, f)
	tx, err = f.wait(t.Context(), d)
	require.NoError(t, err)
	requirePackages(t, t, tx, d, sbomNames(records))
	require.NoError(t, tx.Rollback())

	_, err = s.Delete(t.Context(), store.Key{Resource: heartbeats, Name: silent.Name}, 0)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		_, ok := f.decl.of(sdkevidence.TypeSBOM)
		return !ok
	}, 5*time.Second, 10*time.Millisecond)
	aligned(t, f)
	gone, _ := f.decl.of(sdkevidence.TypeSBOM)
	tx, err = f.wait(t.Context(), gone)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, ok = typeID(t, tx, sdkevidence.TypeSBOM)
	require.False(t, ok)
	require.Zero(t, tablesOfType(t, tx, id))
	for _, name := range sbomNames(records) {
		require.Contains(t, held(t, tx), name, "the records stay, without rows")
	}
}

// A hub that stops in the middle of making a type's rows again leaves records made with other fields than their type's
// tables have, whose versions the store still holds: the next start makes them all the same.
func TestAStartEndsARemakeThatStopped(t *testing.T) {
	records, beats := fixture(t, time.Now())
	s := seeded(t, records, beats)
	path := filepath.Join(t.TempDir(), rowsFile)
	first := newTestFollower(s, path, maxTestBytes)
	stop := start(t, first)
	d := sbomNow(t, first)
	tx, err := first.wait(t.Context(), d)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())
	stop()

	// What the change that made the type's tables anew leaves before the remake's first batch. The first follower may
	// have stopped in the middle of an index, whose rollback ends after it.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)")
	require.NoError(t, err)
	_, err = db.ExecContext(t.Context(), `UPDATE records SET fields = '' WHERE type = ?`, sdkevidence.TypeSBOM)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	f := follow(t, s, path)
	d = sbomNow(t, f)
	tx, err = f.wait(t.Context(), d)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	requirePackages(t, t, tx, d, sbomNames(records))
	waiting, _ := f.behind()
	require.Zero(t, waiting)
}

// packageName is the path of a package's name in an SBOM.
const packageName = "packages.name"

// indexesOfType counts the indexes that the snapshot holds of the type numbered id.
func indexesOfType(t *testing.T, tx *sql.Tx, id int64) int {
	t.Helper()
	var n int
	require.NoError(t, tx.QueryRowContext(t.Context(), `SELECT count(*) FROM sqlite_schema WHERE type = 'index'
		AND name GLOB ?`, fmt.Sprintf("x%d_*", id)).Scan(&n))
	return n
}

// singleFields counts the fields of tb that hold one value.
func singleFields(tb evidenceschema.Table) int {
	n := 0
	for _, l := range tb.Lists {
		for _, f := range l.Fields {
			if f.Form == evidenceschema.One {
				n++
			}
		}
	}
	return n
}

func TestASearchUsesAnIndex(t *testing.T) {
	records, beats := fixture(t, time.Now())
	f := follow(t, seeded(t, records, beats), filepath.Join(t.TempDir(), rowsFile))
	sbomNow(t, f)
	sbom, _ := f.decl.of(sdkevidence.TypeSBOM)
	presence, _ := f.decl.of(sdkevidence.TypePresence)
	tx, err := f.wait(t.Context(), sbom, presence)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	for _, search := range []struct {
		d           declared
		list, field string
	}{
		{sbom, packagesList, packageName},                   // a list of the record
		{presence, "workloads.pods", "workloads.pods.name"}, // a list inside another
	} {
		id, ok := typeID(t, tx, search.d.name)
		require.True(t, ok)
		j := slices.IndexFunc(search.d.table.Lists, func(l evidenceschema.List) bool { return l.Path == search.list })
		require.GreaterOrEqual(t, j, 0, search.list)
		i := slices.IndexFunc(search.d.table.Lists[j].Fields, func(fl evidenceschema.Field) bool {
			return fl.Path == search.field
		})
		require.GreaterOrEqual(t, i, 0, search.field)
		rows, err := tx.QueryContext(t.Context(), `EXPLAIN QUERY PLAN `+hitsSQL(id, j, i), shop, shop)
		require.NoError(t, err)
		var plan []string
		for rows.Next() {
			var (
				id, parent, unused int
				detail             string
			)
			require.NoError(t, rows.Scan(&id, &parent, &unused, &detail))
			plan = append(plan, detail)
		}
		require.NoError(t, errors.Join(rows.Err(), rows.Close()))
		require.Contains(t, strings.Join(plan, "\n"), "USING INDEX "+indexName(id, j, i), search.field)
	}
}

// heldAfter is a store whose Gets after the first n wait until release closes.
type heldAfter struct {
	store.Store
	n       atomic.Int64
	release chan struct{}
}

func (h *heldAfter) Get(ctx context.Context, key store.Key) (store.Object, error) {
	if h.n.Add(-1) < 0 {
		select {
		case <-h.release:
		case <-ctx.Done():
			return store.Object{}, ctx.Err()
		}
	}
	return h.Store.Get(ctx, key)
}

func TestATypesIndexesComeAfterItsRows(t *testing.T) {
	records, beats := fixture(t, time.Now())
	for n := range 2 * batchSize { // so that the fill takes several changes
		records = append(records, sbomOf(t, fmt.Sprintf("sha256:%064d", n), 100))
	}
	s := &heldAfter{Store: seeded(t, records, beats), release: make(chan struct{})}
	s.n.Store(batchSize) // the fill's first change goes through, and its second waits
	f := newTestFollower(s, filepath.Join(t.TempDir(), rowsFile), maxTestBytes)
	f.patience = time.Minute // a wait that returns doesn't wait it out
	start(t, f)

	var during *sql.Tx
	require.Eventually(t, func() bool {
		f.mu.Lock()
		fl := f.file
		f.mu.Unlock()
		if fl == nil {
			return false
		}
		tx, err := fl.snapshot(t.Context())
		require.NoError(t, err)
		if len(held(t, tx)) > 0 {
			during = tx
			return true
		}
		require.NoError(t, tx.Rollback())
		return false
	}, 10*time.Second, 10*time.Millisecond)
	d, _ := f.decl.of(sdkevidence.TypeSBOM)
	id, ok := typeID(t, during, d.name)
	require.True(t, ok)
	require.Equal(t, len(d.table.Lists), tablesOfType(t, during, id))
	require.Less(t, len(held(t, during)), len(records), "the fill goes on")
	require.Zero(t, indexesOfType(t, during, id), "no index while the type's tables are filled")
	require.NoError(t, during.Rollback())

	close(s.release)
	tx, err := f.wait(t.Context(), d)
	require.NoError(t, err)
	require.Len(t, held(t, tx), len(records))
	require.Equal(t, singleFields(d.table), indexesOfType(t, tx, id))
	require.Positive(t, indexesOfType(t, tx, id))
	require.NoError(t, tx.Rollback())

	e := records[len(records)-1]
	e.CoveragePercent = ptr.To[int32](50)
	stored, err := s.Update(t.Context(), objectOf(t, &e))
	require.NoError(t, err)
	tx, err = f.wait(t.Context(), d)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.Equal(t, stored.ResourceVersion, held(t, tx)[e.Name].version)
	require.Equal(t, singleFields(d.table), indexesOfType(t, tx, id), "a changed record drops no index")
	require.ErrorContains(t, f.late(), "the rows' indexes are being made", "what a wait waits for once no record does")
}

// slowed is a store whose watches of the evidence begin after a pause, and whose Gets each take a while, as a busy
// store's may.
type slowed struct {
	store.Store
	watch, get time.Duration
}

func (s slowed) Watch(ctx context.Context, resource runtimeschema.GroupResource,
	opts store.WatchOptions) (<-chan store.Event, error) {
	if resource == evidence {
		sleep(ctx, s.watch)
	}
	return s.Store.Watch(ctx, resource, opts)
}

func (s slowed) Get(ctx context.Context, key store.Key) (store.Object, error) {
	sleep(ctx, s.get)
	return s.Store.Get(ctx, key)
}

// A file that holds every record but lacks indexes, as one that a hub left in the middle of them, gets them without
// another change of the store.
func TestAFileThatLacksOnlyItsIndexesGetsThem(t *testing.T) {
	records, beats := fixture(t, time.Now())
	s := seeded(t, records, beats)
	path := filepath.Join(t.TempDir(), rowsFile)
	first := newTestFollower(s, path, maxTestBytes)
	first.patience = 20 * time.Second
	stop := start(t, first)
	d := sbomNow(t, first)
	tx, err := first.wait(t.Context(), d)
	require.NoError(t, err)
	require.NoError(t, tx.Rollback())
	stop()

	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)")
	require.NoError(t, err)
	var names []string
	rows, err := db.QueryContext(t.Context(), `SELECT name FROM sqlite_schema WHERE type = 'index' AND name GLOB 'x*'`)
	require.NoError(t, err)
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		names = append(names, name)
	}
	require.NoError(t, errors.Join(rows.Err(), rows.Close()))
	require.NotEmpty(t, names)
	for _, name := range names {
		_, err := db.ExecContext(t.Context(), `DROP INDEX `+name)
		require.NoError(t, err)
	}
	require.NoError(t, db.Close())

	f := newTestFollower(slowed{Store: s, watch: 200 * time.Millisecond}, path, maxTestBytes)
	f.patience = 20 * time.Second
	start(t, f)
	sbomNow(t, f)
	tx, err = f.wait(t.Context(), d)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	id, _ := typeID(t, tx, d.name)
	require.Equal(t, singleFields(d.table), indexesOfType(t, tx, id))
}

// A steady stream of writes, faster than the worker makes their rows, keeps the queue full: the indexes take turns
// with its batches.
func TestWritesDontKeepATypesIndexesWaiting(t *testing.T) {
	records, beats := fixture(t, time.Now())
	s := seeded(t, records, []fleetv1alpha1.CollectorHeartbeat{*scannerOf(t, beats, unchanged)}) // fewer indexes
	f := newTestFollower(slowed{Store: s, get: 2 * time.Millisecond}, filepath.Join(t.TempDir(), rowsFile),
		maxTestBytes)
	f.patience = time.Minute
	start(t, f)
	d := sbomNow(t, f)

	// The writer reports through assert, which may be called off the test's goroutine.
	stop, writing := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(writing)
		for n := 0; ; n++ {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond): // slow enough for the watch to keep up
			}
			data, err := json.Marshal(evidenceOf(n%20, 0))
			if !assert.NoError(t, err) {
				return
			}
			o := store.Object{Key: store.Key{Resource: evidence, Name: evidenceOf(n%20, 0).Name}, Data: data}
			if _, err := s.Update(context.Background(), o); errors.Is(err, store.ErrNotFound) {
				_, err = s.Create(context.Background(), o)
				if !assert.NoError(t, err) {
					return
				}
			} else if !assert.NoError(t, err) {
				return
			}
		}
	}()
	defer func() {
		close(stop)
		<-writing
	}()
	tx, err := f.wait(t.Context(), d)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	id, _ := typeID(t, tx, d.name)
	require.Equal(t, singleFields(d.table), indexesOfType(t, tx, id))
}

// A type whose index can't be made holds no other back.
func TestAnIndexThatFailsHoldsNoOtherTypeBack(t *testing.T) {
	f := openTestFile(t, filepath.Join(t.TempDir(), rowsFile), maxTestBytes, testMadeBy)
	tb := tableOf(t, `{"type": "object", "properties": {"x": {"type": "string"}, "y": {"type": "string"}}}`)
	broken, fine := shaped("com.example.a", tb), shaped("com.example.b", tb)
	types := map[string]declared{broken.name: broken, fine.name: fine}
	for _, d := range []declared{broken, fine} {
		r := sbom(d.name, 1, image(aa11))
		r.evidenceType = d.name
		require.NoError(t, f.change(t.Context(), func(b *batch) error {
			if _, err := b.align(types); err != nil {
				return err
			}
			return b.put(r, d.table, strings.NewReader(`{"x": "one", "y": "two"}`))
		}))
	}
	// A cell that isn't JSON fails the index of its column.
	require.NoError(t, f.change(t.Context(), func(b *batch) error {
		var id int64
		if err := b.tx.QueryRowContext(b.ctx, `SELECT id FROM types WHERE name = ?`, broken.name).Scan(&id); err != nil {
			return err
		}
		_, err := b.tx.ExecContext(b.ctx, `UPDATE `+listTable(id, 0)+` SET c0 = '{'`)
		return err
	}))

	skipped := map[string]error{}
	for made := true; made; {
		require.NoError(t, f.change(t.Context(), func(b *batch) error {
			var err error
			made, err = b.index(types, skipped)
			return err
		}))
	}
	require.Equal(t, []string{broken.name}, slices.Sorted(maps.Keys(skipped)))
	require.ErrorContains(t, skipped[broken.name], "malformed JSON")
	tx, err := f.snapshot(t.Context())
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	for _, d := range []declared{broken, fine} {
		id, _ := typeID(t, tx, d.name)
		want := 0
		if d.name == fine.name {
			want = singleFields(d.table)
		}
		require.Equal(t, want, indexesOfType(t, tx, id), d.name)
	}
}

// A type whose index failed is tried again: once what failed it is gone, its lists answer.
func TestAFailedIndexIsTriedAgain(t *testing.T) {
	records, beats := fixture(t, time.Now())
	s := seeded(t, records, beats)
	path := filepath.Join(t.TempDir(), rowsFile)
	f := follow(t, s, path)
	d := sbomNow(t, f)
	tx, err := f.wait(t.Context(), d)
	require.NoError(t, err)
	id, _ := typeID(t, tx, d.name)
	require.NoError(t, tx.Rollback())
	settled(t, f)
	j := slices.IndexFunc(d.table.Lists, func(l evidenceschema.List) bool { return l.Path == packagesList })
	i := slices.IndexFunc(d.table.Lists[j].Fields, func(fl evidenceschema.Field) bool {
		return fl.Path == packageName
	})
	set := func(db *sql.DB, value string) {
		_, err := db.ExecContext(t.Context(), fmt.Sprintf(`UPDATE %s SET c%d = ? WHERE c%d IS NOT NULL`,
			listTable(id, j), i, i), value)
		require.NoError(t, err)
	}

	// Without its index, and with a cell that isn't JSON, which fails it.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)")
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.ExecContext(t.Context(), `DROP INDEX `+indexName(id, j, i))
	require.NoError(t, err)
	set(db, `{`)
	// A new type begins a pass of the indexes, in which the SBOM's comes first, and fails.
	const extraType = "com.example.extra.v1alpha1"
	extra := hubHeartbeat("extra", time.Now(), withSchema(produced(extraType, 0, imageKind),
		`{"type": "object", "properties": {"x": {"type": "string"}}}`))
	setBeat(t, s, &extra)
	require.Eventually(t, func() bool {
		var n int
		require.NoError(t, db.QueryRowContext(t.Context(), `SELECT count(*) FROM sqlite_schema s JOIN types t
			ON s.name GLOB 'x' || t.id || '_*' WHERE s.type = 'index' AND t.name = ?`, extraType).Scan(&n))
		return n == 1
	}, testPatience, 10*time.Millisecond)
	set(db, `"`+log4jCore+`"`)

	tx, err = f.wait(t.Context(), d)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	require.Equal(t, singleFields(d.table), indexesOfType(t, tx, id))
}
