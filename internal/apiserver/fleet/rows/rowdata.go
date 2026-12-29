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
	"slices"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/playbook"
)

// view is a type's table as a caller may read it. The file's tables hold every list and field, and a name of a
// table or a column is the number of its list or field, so what the caller may not read stays in t, and is asked about.
type view struct {
	t        evidenceschema.Table
	withheld bool // the caller may read what the schema withholds from models
}

// visible returns t as a caller reads it, who may read what t withholds where withheld.
func visible(t evidenceschema.Table, withheld bool) view { return view{t: t, withheld: withheld} }

// list says whether the caller may read list j: it and every list that it lies in is open to the caller.
func (v view) list(j int) bool {
	for ; j >= 0; j = v.t.Lists[j].Within {
		if v.t.Lists[j].Withheld && !v.withheld {
			return false
		}
	}
	return true
}

// field says whether the caller may read field i of list j.
func (v view) field(j, i int) bool {
	return v.list(j) && (v.withheld || !v.t.Lists[j].Fields[i].Withheld)
}

// described returns the title of the type, and what one can ask of each list that has a field to read: the record
// itself first, without each.
func (v view) described() (*string, []fleetv1alpha1.EvidenceRowFields) {
	var title *string
	if v.t.Title != "" {
		title = ptr.To(v.t.Title)
	}
	var lists []fleetv1alpha1.EvidenceRowFields
	for j, l := range v.t.Lists {
		var fields []fleetv1alpha1.EvidenceRowField
		for i, f := range l.Fields {
			if v.field(j, i) {
				field := fleetv1alpha1.EvidenceRowField{Path: f.Path}
				if f.Title != "" {
					field.Title = ptr.To(f.Title)
				}
				fields = append(fields, field)
			}
		}
		if len(fields) == 0 {
			continue
		}
		rowFields := fleetv1alpha1.EvidenceRowFields{Fields: fields}
		if j > 0 {
			rowFields.Each = ptr.To(l.Path)
		}
		lists = append(lists, rowFields)
	}
	return title, lists
}

// The names of the fields by which an entry names an object.
const (
	kindField      = "kind"
	namespaceField = "namespace"
	nameField      = "name"
)

// level is one list on the way from the record down to an entry's list: the fields that the caller reads, as their
// numbers, and the lists directly in it that it reads, by the number of their count.
type level struct {
	list   int
	fields []int
	counts []inner
	// kind, namespace and name are the places among fields of the elem's own fields by those names, -1 where it
	// has none: an entry that has all three names an object.
	kind, namespace, name int
}

// namesObjects says whether the entries of the list name objects, as they have the three fields for it.
func (l level) namesObjects() bool { return l.kind >= 0 && l.namespace >= 0 && l.name >= 0 }

type inner struct {
	n    int // the number of the count among those of its list
	path string
}

// entry is one elem of a list as the file holds it, with each list that it lies in: its number in the record, and for
// each level its fields' JSON and its lists' lengths.
type elem struct {
	number int
	cells  [][]sql.NullString
	counts [][]int
}

// tableReader reads the entries of one list of a type from a snapshot that holds its tables, with the entries around
// them.
type tableReader struct {
	v      view
	typeID int64   // the number of the type's tables
	levels []level // from the record itself to the list
	query  *sql.Stmt
	args   []any // the values of the query's search, after the record and the first entry
}

// newTableReader prepares reading list c.list of c's type in tx, whose tables were made with the fields that c.typ
// has: nil where the type has no table.
func newTableReader(ctx context.Context, tx *sql.Tx, c choice) (*tableReader, error) {
	t := c.typ.table
	if len(t.Lists) == 0 {
		return nil, nil
	}
	var typeID int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM types WHERE name = ?1 AND fingerprint = ?2`, c.evidenceType,
		c.typ.fingerprint).Scan(&typeID)
	if err == sql.ErrNoRows {
		return nil, apierrors.NewTimeoutError(fmt.Sprintf("the fields of %s changed while it was read: try again",
			c.evidenceType), 1)
	}
	if err != nil {
		return nil, err
	}
	v := visible(t, c.withheld)
	tr := &tableReader{v: v, typeID: typeID}
	for j := c.list; j >= 0; j = t.Lists[j].Within {
		tr.levels = append(tr.levels, v.levelOf(j))
	}
	slices.Reverse(tr.levels)
	var q string
	q, tr.args = entriesSQL(typeID, tr.levels, t, c.data)
	tr.query, err = tx.PrepareContext(ctx, q)
	if err != nil {
		return nil, err
	}
	return tr, nil
}

func (v view) levelOf(j int) level {
	l := level{list: j, kind: -1, namespace: -1, name: -1}
	for i, f := range v.t.Lists[j].Fields {
		if !v.field(j, i) {
			continue
		}
		if len(f.Segs) == len(v.t.Lists[j].Segs)+1 && f.Form == evidenceschema.One {
			switch f.Segs[len(f.Segs)-1] {
			case kindField:
				l.kind = len(l.fields)
			case namespaceField:
				l.namespace = len(l.fields)
			case nameField:
				l.name = len(l.fields)
			}
		}
		l.fields = append(l.fields, i)
	}
	n := 0
	for k, in := range v.t.Lists {
		if in.Within == j {
			if v.list(k) {
				l.counts = append(l.counts, inner{n: n, path: in.Path})
			}
			n++
		}
	}
	return l
}

// entriesSQL selects the entries of a record that are numbered from ?2 on and hold what data asks for in t's fields,
// each with the rows around it, as many levels as the list lies deep: the entry's own table is a0, the table of what it
// lies in a1, and so on up to the record. The columns come from the record down. The names of tables and columns are
// numbers that the table made, and the values that data asks for are bound from ?3 on: they are returned.
func entriesSQL(typeID int64, levels []level, t evidenceschema.Table, data []wanted) (string, []any) {
	var cols strings.Builder
	for k, lv := range levels {
		alias := fmt.Sprintf("a%d", len(levels)-1-k)
		if k > 0 {
			cols.WriteString(", ")
		}
		fmt.Fprintf(&cols, "%s.number", alias)
		for _, i := range lv.fields {
			fmt.Fprintf(&cols, ", %s.c%d", alias, i)
		}
		for _, c := range lv.counts {
			fmt.Fprintf(&cols, ", %s.n%d", alias, c.n)
		}
	}
	a := &sqlArgs{first: 3}
	from, where := chosenSQL(typeID, levels, t, data, a)
	return fmt.Sprintf("SELECT %s FROM %s WHERE %s ORDER BY a0.number", cols.String(), from,
		and("a0.record = ?1 AND a0.number >= ?2", where)), a.vals
}

// chosenSQL is the tables of the entries a0 with the rows around them, a1 and so on, as entriesSQL names them, and the
// condition that chooses the entries that hold what data asks for, "" for all.
func chosenSQL(typeID int64, levels []level, t evidenceschema.Table, data []wanted, a *sqlArgs) (from, where string) {
	var tables strings.Builder
	for k := range levels {
		lv := levels[len(levels)-1-k]
		if k == 0 {
			fmt.Fprintf(&tables, "%s a0", listTable(typeID, lv.list))
			continue
		}
		fmt.Fprintf(&tables, " JOIN %s a%d ON a%d.record = a0.record AND a%d.number = a%d.within",
			listTable(typeID, lv.list), k, k, k, k-1)
	}
	conds := make([]string, 0, len(data))
	for _, w := range data {
		conds = append(conds, w.sql(columnOf(levels, w), t.Lists[w.list].Fields[w.field].Form, a))
	}
	return tables.String(), and(conds...)
}

// columnOf names the column of w's field in the tables of chosenSQL.
func columnOf(levels []level, w wanted) string {
	k := slices.IndexFunc(levels, func(l level) bool { return l.list == w.list })
	return fmt.Sprintf("a%d.c%d", len(levels)-1-k, w.field)
}

// entries calls yield with the entries of the list in a record, those numbered from from on, in the order of their
// numbers, until it says to stop.
func (tr *tableReader) entries(ctx context.Context, record int64, from int, yield func(elem) (stop bool, err error)) error {
	rows, err := tr.query.QueryContext(ctx, append([]any{record, from}, tr.args...)...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		e := elem{cells: make([][]sql.NullString, len(tr.levels)), counts: make([][]int, len(tr.levels))}
		numbers := make([]int, len(tr.levels))
		var dest []any
		for k, lv := range tr.levels {
			dest = append(dest, &numbers[k])
			e.cells[k], e.counts[k] = make([]sql.NullString, len(lv.fields)), make([]int, len(lv.counts))
			for i := range lv.fields {
				dest = append(dest, &e.cells[k][i])
			}
			for i := range lv.counts {
				dest = append(dest, &e.counts[k][i])
			}
		}
		if err := rows.Scan(dest...); err != nil {
			return err
		}
		e.number = numbers[len(numbers)-1]
		if stop, err := yield(e); err != nil || stop {
			return err
		}
	}
	return rows.Err()
}

// text returns the string that a cell holds, "" for anything else.
func text(c sql.NullString) string {
	var s string
	if c.Valid && json.Unmarshal([]byte(c.String), &s) != nil {
		return ""
	}
	return s
}

// runs returns the resources that the elem runs as, out of those that its record's subject runs as, base: an entry
// that names an object by kind, namespace and name runs as the one of base that it names, or else as those that share
// its namespace, or else as all of them. One that names none runs as the elem around it, and the record itself as all
// of base.
func (tr *tableReader) runs(e elem, base []playbook.Ref) []playbook.Ref {
	for k := len(tr.levels) - 1; k >= 1; k-- {
		lv := tr.levels[k]
		if !lv.namesObjects() {
			continue
		}
		kind, namespace, name := text(e.cells[k][lv.kind]), text(e.cells[k][lv.namespace]), text(e.cells[k][lv.name])
		if kind == "" || name == "" {
			continue
		}
		var same, sharing []playbook.Ref
		for _, r := range base {
			if r.Namespace == namespace {
				sharing = append(sharing, r)
				if r.Kind == kind && r.Name == name {
					same = append(same, r)
				}
			}
		}
		switch {
		case len(same) > 0:
			return same
		case len(sharing) > 0:
			return sharing
		}
		return base
	}
	return base
}

// dataOf returns the data and the counts of the row of e: the fields of every row around the elem and its own, each
// at its place in the record, and the lengths of the lists that lie directly in them, by their paths. The data is nil
// where there are no values.
func (tr *tableReader) dataOf(e elem) (*runtime.RawExtension, map[string]int32, error) {
	data := map[string]any{}
	var counts map[string]int32
	for k, lv := range tr.levels {
		fields := tr.v.t.Lists[lv.list].Fields
		for p, i := range lv.fields {
			if !e.cells[k][p].Valid {
				continue
			}
			nest(data, fields[i].Segs, e.cells[k][p].String)
		}
		for p, c := range lv.counts {
			if counts == nil {
				counts = map[string]int32{}
			}
			counts[c.path] = int32(e.counts[k][p])
		}
	}
	if len(data) == 0 {
		return nil, counts, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, nil, err
	}
	return &runtime.RawExtension{Raw: raw}, counts, nil
}

// nest puts the JSON text cell at segs in data.
func nest(data map[string]any, segs []string, cell string) {
	for _, s := range segs[:len(segs)-1] {
		next, ok := data[s].(map[string]any)
		if !ok {
			next = map[string]any{}
			data[s] = next
		}
		data = next
	}
	data[segs[len(segs)-1]] = json.RawMessage(cell)
}

// chooses says whether the choice's resources, all of them, choose r.
func (c choice) chooses(r playbook.Ref) bool {
	if c.resource.somewhere && r.Cluster == "" {
		return false
	}
	for _, m := range []struct {
		want *string
		got  string
	}{{c.resource.cluster, r.Cluster}, {c.resource.namespace, r.Namespace}, {c.resource.kind, r.Kind},
		{c.resource.name, r.Name}} {
		if m.want != nil && *m.want != m.got {
			return false
		}
	}
	return true
}

// shown returns the first maxResources of those of refs that the choice's resources choose, each once and in the order
// of the cluster, group, kind, namespace and name, and how many there are.
func (c choice) shown(refs []playbook.Ref) ([]fleetv1alpha1.ObjectRef, int32) {
	var chosen []playbook.Ref
	for _, r := range refs {
		if c.chooses(r) && !slices.Contains(chosen, r) {
			chosen = append(chosen, r)
		}
	}
	slices.SortFunc(chosen, func(a, b playbook.Ref) int { return strings.Compare(gapKey(a), gapKey(b)) })
	if len(chosen) == 0 {
		return nil, 0
	}
	out := make([]fleetv1alpha1.ObjectRef, 0, min(len(chosen), maxResources))
	for _, r := range chosen[:min(len(chosen), maxResources)] {
		out = append(out, objectRef(r))
	}
	return out, int32(len(chosen))
}
