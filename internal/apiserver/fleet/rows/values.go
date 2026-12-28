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
	"fmt"
	"hash/fnv"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/evidenceschema"
)

// counted lists the different values of the fields c.by, or sets of them, in the entries that c chooses, in one
// snapshot: of each, how many subjects hold it, and how many different values each other field of the list has there.
// Those that most subjects hold come first, and equal ones by the JSON text of their values. It is a page of at most
// limit rows after pos, whole where there is no limit. A list that doesn't fit b without a limit is an error, and so is
// one whose rows before pos hold other values than they did.
func counted(ctx context.Context, tx *sql.Tx, c choice, d *declarations, now time.Time, limit int64, pos position,
	b bounds) (*fleetv1alpha1.EvidenceRowList, error) {
	size := b.rows
	if limit > 0 {
		size = int(min(limit, int64(b.rows)))
	}
	tr, err := newTableReader(ctx, tx, c) // never nil: by names a field of the type's table
	if err != nil {
		return nil, err
	}
	defer func() { _ = tr.query.Close() }()
	if c.hits, err = tr.hits(ctx, tx, c.data); err != nil {
		return nil, err
	}
	r, err := reached(ctx, tx, c, d, now)
	if err != nil {
		return nil, err
	}
	others := tr.others(c)
	query, args, err := tr.valuesSQL(c, others, r.records)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	// The rows of the pages before are counted again and read over: only their values are added up.
	var before position
	for before.Values < pos.Values && rows.Next() {
		_, cells, _, err := scanValues(c, others, rows)
		if err != nil {
			return nil, err
		}
		before.Values, before.Digest = before.Values+1, before.Digest+digestOf(textsOf(cells))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if before != pos {
		return nil, apierrors.NewResourceExpired("the values before this page are others by now: start the list " +
			"again. Each page is counted anew, so read a long list in large pages, such as with kubectl's " +
			"--chunk-size=10000")
	}
	p := &asking{size: size, bytes: b.bytes, last: pos,
		list: &fleetv1alpha1.EvidenceRowList{Items: []fleetv1alpha1.EvidenceRow{}, Summary: &r.summary}}
	for rows.Next() && !p.full() {
		subjects, cells, counts, err := scanValues(c, others, rows)
		if err != nil {
			return nil, err
		}
		digest := digestOf(textsOf(cells))
		row, err := tr.valueRow(c, others, subjects, cells, counts, digest)
		if err != nil {
			return nil, err
		}
		if err := p.push(row, position{Values: p.last.Values + 1, Digest: p.last.Digest + digest}); err != nil {
			return nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if p.more && limit <= 0 {
		return nil, b.passed()
	}
	if p.more {
		p.list.Continue = p.last.String()
	}
	if pos == (position{}) && len(p.list.Items) == 0 {
		if err := tr.warnKeys(ctx, tx, c); err != nil {
			return nil, err
		}
	}
	return p.list, nil
}

// others returns the fields whose different values a count of c tells: those of the list that hold one value, but for
// the ones that c counts by, that the caller may not read, and that the schema moves to -o wide.
func (tr *tableReader) others(c choice) []wanted {
	var out []wanted
	for i, f := range tr.v.t.Lists[c.list].Fields {
		w := wanted{list: c.list, field: i}
		if f.Form == evidenceschema.One && !f.Wide && tr.v.field(c.list, i) && !slices.Contains(c.by, w) {
			out = append(out, w)
		}
	}
	return out
}

// valuesSQL selects the different values of c.by, in the entries of records that hold what c asks for: the count of
// their subjects, the values, NULL for none, and the count of the different values of each of others. An empty text is
// no value. The records are ?1, as pairs of their number and their subject's, and lead to the entries, so that a choice
// of a few doesn't read the fleet. The names of tables and columns are numbers, and the values that c asks for are
// bound: they are returned.
func (tr *tableReader) valuesSQL(c choice, others []wanted, records []standing) (string, []any, error) {
	pairs := make([][2]int64, 0, len(records))
	for _, r := range records {
		pairs = append(pairs, [2]int64{r.id, r.subjectID})
	}
	raw, err := json.Marshal(pairs)
	if err != nil {
		return "", nil, err
	}
	a := &sqlArgs{first: 1}
	a.bind(string(raw))
	from, where := chosenSQL(tr.typeID, tr.levels, tr.v.t, c.data, a)
	value := func(w wanted) string { return "nullif(" + columnOf(tr.levels, w) + `, '""')` }
	cols, places := []string{"count(DISTINCT r.subject)"}, make([]string, 0, len(c.by))
	for i, w := range c.by {
		cols, places = append(cols, value(w)), append(places, fmt.Sprint(i+2))
	}
	for _, w := range others {
		cols = append(cols, "count(DISTINCT "+value(w)+")")
	}
	by := strings.Join(places, ", ")
	return fmt.Sprintf(`WITH reached (record, subject) AS MATERIALIZED (
			SELECT value ->> 0, value ->> 1 FROM json_each(?1))
		SELECT %s FROM reached r CROSS JOIN %s WHERE %s GROUP BY %s ORDER BY 1 DESC, %s`, strings.Join(cols, ", "),
		from, and("a0.record = r.record", where), by, by), a.vals, nil
}

// scanValues reads what rows of valuesSQL is at: the count of the subjects, the values of c.by, and the count of the
// different values of each of others.
func scanValues(c choice, others []wanted, rows *sql.Rows) (subjects int32, cells []sql.NullString, counts []int32,
	err error) {
	cells, counts = make([]sql.NullString, len(c.by)), make([]int32, len(others))
	dest := make([]any, 0, 1+len(cells)+len(counts))
	dest = append(dest, &subjects)
	for i := range cells {
		dest = append(dest, &cells[i])
	}
	for i := range counts {
		dest = append(dest, &counts[i])
	}
	err = rows.Scan(dest...)
	return subjects, cells, counts, err
}

// textsOf returns the values of cells as digestOf takes them.
func textsOf(cells []sql.NullString) []string {
	out := make([]string, len(cells))
	for i, v := range cells {
		out[i] = v.String
	}
	return out
}

// valueRow is the row of what scanValues read, whose values have the hash digest.
func (tr *tableReader) valueRow(c choice, others []wanted, subjects int32, cells []sql.NullString, counts []int32,
	digest uint64) (fleetv1alpha1.EvidenceRow, error) {
	row := fleetv1alpha1.EvidenceRow{Type: c.evidenceType, SubjectCount: &subjects}
	if c.each != "" {
		row.Each = ptr.To(c.each)
	}
	data := map[string]any{}
	for i, w := range c.by {
		if cells[i].Valid {
			nest(data, tr.v.t.Lists[w.list].Fields[w.field].Segs, cells[i].String)
		}
	}
	row.ObjectMeta = metav1.ObjectMeta{Name: fmt.Sprintf("%016x", digest)}
	if len(data) > 0 {
		raw, err := json.Marshal(data)
		if err != nil {
			return row, err
		}
		row.Data = &runtime.RawExtension{Raw: raw}
	}
	for i, w := range others {
		if row.ValueCounts == nil {
			row.ValueCounts = map[string]int32{}
		}
		row.ValueCounts[tr.v.t.Lists[w.list].Fields[w.field].Path] = counts[i]
	}
	return row, nil
}

// digestOf is the hash of a row's values, which are JSON texts, "" for none. A zero byte ends each, so that a value
// counts with its place.
func digestOf(values []string) uint64 {
	h := fnv.New64a()
	for _, v := range values {
		_, _ = h.Write([]byte(v + "\x00")) // a hash takes every write
	}
	return h.Sum64()
}
