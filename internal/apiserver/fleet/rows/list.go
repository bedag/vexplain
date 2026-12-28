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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/warning"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/playbook"
)

const (
	// maxRows is the most rows of an answer without a limit, and of a page.
	maxRows = 10000
	// maxResources is how many of a row's resources it shows.
	maxResources = 10
)

// bounds are the most rows and bytes of text that an answer holds.
type bounds struct{ rows, bytes int }

// position is where a page ended: a record by its name, or a missing subject by its key. With each, a page that ends
// inside a record also holds the record's version and the number of the entry to go on with; where the record has
// another version by then, it is read again from its first entry.
//
// A list of values is counted anew for each page, so its place is instead how many rows came before and the sum of
// their hashes, which their order and counts don't change: other values there by then end the list, since one could
// else go missing.
type position struct {
	Record  string `json:"r,omitempty"`
	Missing string `json:"m,omitempty"`
	Version uint64 `json:"v,omitempty"`
	Row     int    `json:"n,omitempty"`
	Values  int    `json:"c,omitempty"`
	Digest  uint64 `json:"d,omitempty"`
}

// of says whether p is a place in a list of values, where values is true, or else in one of records.
func (p position) of(values bool) bool {
	if values {
		return p == position{Values: p.Values, Digest: p.Digest} && p.Values > 0 && p.Digest != 0
	}
	return p.Values == 0 && p.Digest == 0
}

// pastTheEnd is the number of an entry that no record has: a record that a page read to its end goes on from it.
const pastTheEnd = math.MaxInt32

// readPosition reads the continue token of a list of values, where values is true, or else of records; "" is the start.
func readPosition(token string, values bool) (p position, err error) {
	if token == "" {
		return p, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil || !p.of(values) {
		return p, apierrors.NewBadRequest("the continue token is not one of this list")
	}
	return p, nil
}

func (p position) String() string {
	b, _ := json.Marshal(p) // a struct of strings and a number cannot fail to marshal
	return base64.RawURLEncoding.EncodeToString(b)
}

// gapKey orders subjects by cluster, group, kind, namespace and name, as reach does.
func gapKey(r playbook.Ref) string {
	return strings.Join([]string{r.Cluster, r.Group, r.Kind, r.Namespace, r.Name}, "\x00")
}

// objectRef is r as the API names it: what is empty is left out.
func objectRef(r playbook.Ref) fleetv1alpha1.ObjectRef {
	o := fleetv1alpha1.ObjectRef{Kind: r.Kind, Name: r.Name}
	for p, v := range map[**string]string{&o.Cluster: r.Cluster, &o.Group: r.Group, &o.Namespace: r.Namespace} {
		if v != "" {
			*p = ptr.To(v)
		}
	}
	return o
}

// passed is the error of an answer without a limit that doesn't fit b.
func (b bounds) passed() error {
	return apierrors.NewResourceExpired(fmt.Sprintf("the answer is more than %d rows or %d bytes of text: "+
		"choose less, such as with resource.namespace or contains.<path>, or ask for pages with limit", b.rows,
		b.bytes))
}

// answer lists a type's records that c chooses, and then its missing subjects, or the values that it counts, in one
// snapshot: a page of at most limit rows after the continue token, whole where there is no limit. A list that doesn't
// fit b without a limit is an error.
func answer(ctx context.Context, tx *sql.Tx, c choice, d *declarations, now time.Time, limit int64, token string,
	b bounds) (*fleetv1alpha1.EvidenceRowList, error) {
	pos, err := readPosition(token, len(c.by) > 0)
	if err != nil {
		return nil, err
	}
	if len(c.by) > 0 {
		return counted(ctx, tx, c, d, now, limit, pos, b)
	}
	size := b.rows
	if limit > 0 {
		size = int(min(limit, int64(b.rows)))
	}
	c.page.after, c.page.none, c.page.afterGap = pos.Record, pos.Missing != "", pos.Missing
	if limit > 0 {
		// shortcut: without a limit every record that the choice reaches is held, some 250 bytes each, and the rows'
		// bounds decide; hold fewer if a type ever has millions of records.
		c.page.keep = size + 1
	}
	tr, err := newTableReader(ctx, tx, c)
	if err != nil {
		return nil, err
	}
	if tr != nil {
		defer func() { _ = tr.query.Close() }()
		if c.hits, err = tr.hits(ctx, tx, c.data); err != nil {
			return nil, err
		}
	}
	r, err := reached(ctx, tx, c, d, now)
	if err != nil {
		return nil, err
	}
	stmt, err := tx.PrepareContext(ctx, runsSQL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = stmt.Close() }()
	var base *sql.Stmt
	if c.each != "" {
		if base, err = tx.PrepareContext(ctx, baseSQL); err != nil {
			return nil, err
		}
		defer func() { _ = base.Close() }()
	}
	nm, err := newNameReader(ctx, tx, c)
	if err != nil {
		return nil, err
	}
	defer nm.close()
	p := &asking{ctx: ctx, c: c, tr: tr, base: base, names: nm, pos: pos, size: size, bytes: b.bytes,
		list: &fleetv1alpha1.EvidenceRowList{Items: []fleetv1alpha1.EvidenceRow{}, Summary: &r.summary}}
	p.runs = func(record, subject int64) ([]fleetv1alpha1.ObjectRef, int32, error) {
		return runsOf(ctx, stmt, c, record, subject)
	}
	if err := p.fill(r); err != nil {
		return nil, err
	}
	if p.more && limit <= 0 {
		return nil, b.passed()
	}
	if p.more {
		p.list.Continue = p.last.String()
	}
	if token == "" && len(p.list.Items) == 0 && tr != nil {
		if err := tr.warnKeys(ctx, tx, c); err != nil {
			return nil, err
		}
	}
	return p.list, nil
}

// warnKeys warns of each map's key that c asks for and that no row of its type has: no schema knows a map's keys, so
// a misspelt one would look like a clean answer.
func (tr *tableReader) warnKeys(ctx context.Context, tx *sql.Tx, c choice) error {
	for _, w := range c.data {
		if w.key == "" {
			continue
		}
		f := tr.v.t.Lists[w.list].Fields[w.field]
		a := &sqlArgs{first: 1}
		from, pick, _, _ := elementsOf(fmt.Sprintf("x.c%d", w.field), f.Form, w.key, a)
		var has bool
		if err := tx.QueryRowContext(ctx, fmt.Sprintf("SELECT EXISTS (SELECT 1 FROM %s x, %s WHERE %s)",
			listTable(tr.typeID, w.list), from, pick), a.vals...).Scan(&has); err != nil {
			return err
		}
		if !has {
			warning.AddWarning(ctx, "", fmt.Sprintf("no row of %s has the key %q in %s", c.evidenceType, w.key, f.Path))
		}
	}
	return nil
}

// hits returns the records that may hold the value of the first One field that data asks for with = and a whole value,
// nil where it asks for none: an index finds them, and only their entries are searched.
func (tr *tableReader) hits(ctx context.Context, tx *sql.Tx, data []wanted) (map[int64]bool, error) {
	for _, w := range data {
		if w.part || w.not || w.value == "" || tr.v.t.Lists[w.list].Fields[w.field].Form != evidenceschema.One {
			continue
		}
		_, vals := plainOf(w.value)
		rows, err := tx.QueryContext(ctx, hitsSQL(tr.typeID, w.list, w.field), vals[0], vals[len(vals)-1])
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		out := map[int64]bool{}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			out[id] = true
		}
		return out, rows.Err()
	}
	return nil, nil
}

// hitsSQL selects the records that hold in the One field field of list a value that is ?1 or ?2, of whatever JSON
// type: an index on json_extract(c<field>, '$') over the rows that have the field serves it, and the search then
// checks the type.
func hitsSQL(typeID int64, list, field int) string {
	return fmt.Sprintf("SELECT DISTINCT record FROM %s WHERE c%d IS NOT NULL AND json_extract(c%d, '$') IN (?1, ?2)",
		listTable(typeID, list), field, field)
}

// sqlArgs are the values that a query binds, numbered from first on.
type sqlArgs struct {
	first int
	vals  []any
}

// bind adds v, and returns where the query names it.
func (a *sqlArgs) bind(v any) string {
	a.vals = append(a.vals, v)
	return fmt.Sprintf("?%d", a.first+len(a.vals)-1)
}

// plainTypes are the JSON types of plain values, as SQLite's JSON functions name them.
const plainTypes = "'text', 'integer', 'real', 'true', 'false'"

// plainOf returns the JSON types that a plain value that is v may have, and its SQL values, as SQLite's JSON functions
// give them: the string v, the number that v writes, and true or false as 1 or 0.
func plainOf(v string) (types []string, vals []any) {
	types, vals = []string{"'text'"}, []any{v}
	if n, ok := number(v); ok {
		types, vals = append(types, "'integer'", "'real'"), append(vals, n)
	}
	if b, err := strconv.ParseBool(v); err == nil && strconv.FormatBool(b) == v {
		types, vals = append(types, "'"+v+"'"), append(vals, b)
	}
	return types, vals
}

// number returns the number that v writes as JSON, as an integer where it is one.
func number(v string) (any, bool) {
	if !json.Valid([]byte(v)) {
		return nil, false
	}
	if i, err := strconv.ParseInt(v, 10, 64); err == nil {
		return i, true
	}
	f, err := strconv.ParseFloat(v, 64)
	return f, err == nil
}

// valueIs is the SQL that says a plain value, of the JSON type typ and the SQL value val, is v by its JSON meaning.
// Bound values compare without conversion, so a string never equals a number, and the type keeps a boolean, which is
// 1 or 0, apart from a number.
func valueIs(typ, val, v string, a *sqlArgs) string {
	types, vals := plainOf(v)
	marks := make([]string, 0, len(vals))
	for _, x := range vals {
		marks = append(marks, a.bind(x))
	}
	return fmt.Sprintf("%s IN (%s) AND %s IN (%s)", val, strings.Join(marks, ", "), typ, strings.Join(types, ", "))
}

// partIs is the SQL that says a plain value, of the JSON type typ and the SQL value val, holds part. A boolean is read
// as its word, since SQLite holds it as 1 or 0, and lower folds the letters a to z alone.
func partIs(typ, val, part string, a *sqlArgs) string {
	return fmt.Sprintf("%[1]s IN (%[3]s) AND "+
		"instr(lower(CASE WHEN %[1]s IN ('true', 'false') THEN %[1]s ELSE %[2]s END), lower(%[4]s)) > 0",
		typ, val, plainTypes, a.bind(part))
}

// longestPattern is the longest pattern that LIKE is asked for, in bytes. LIKE looks for a part letter by letter, so a
// long one of repeated letters costs it far more than instr in a long text that repeats them too.
const longestPattern = 1_000

// likeEscaper writes a text so that LIKE, with ESCAPE '\', takes none of it for a pattern.
var likeEscaper = strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)

// oneHasPart is the SQL that says the One in the column col, which isn't NULL, holds part, as partIs does. A text
// without a backslash is stored as it is between its quotes, so LIKE compares it where it lies, and folds the letters a
// to z alone too. partIs asks for memory for each row, all under one lock of SQLite's driver, so that searches at once
// hold each other up. partIs still reads every other value, and looks for a part that is long, or that LIKE misreads:
// LIKE stops at a zero byte, and takes bytes that aren't UTF-8 for other characters.
func oneHasPart(col, part string, a *sqlArgs) string {
	read := partIs("json_type("+col+")", "json_extract("+col+", '$')", part, a)
	pattern := `"%` + likeEscaper.Replace(part) + `%"`
	if len(pattern) > longestPattern || strings.Contains(part, "\x00") || !utf8.ValidString(part) {
		return read
	}
	return fmt.Sprintf(`CASE WHEN %[1]s LIKE '"%%' AND instr(%[1]s, '\') = 0
		THEN %[1]s LIKE %[2]s ESCAPE '\' ELSE %[3]s END`, col, a.bind(pattern), read)
}

// elementsOf is what a field of form holds in the column col, as the rows e of json_each: where they come from, the
// condition that picks those of key, "" for a list of values, and the JSON type and the SQL value of each. An entry of
// a list of pairs that isn't an object is no pair, and isn't read as one.
func elementsOf(col string, form evidenceschema.Form, key string, a *sqlArgs) (from, pick, typ, val string) {
	from = "json_each(" + col + ") e"
	switch form {
	case evidenceschema.Map:
		return from, "e.key = " + a.bind(key), "e.type", "e.value"
	case evidenceschema.Pairs:
		in := func(p string) string { return "CASE WHEN e.type = 'object' THEN " + p + " END" }
		return from, in("json_extract(e.value, '$.key')") + " = " + a.bind(key), in("json_type(e.value, '$.value')"),
			in("json_extract(e.value, '$.value')")
	}
	return from, "", "e.type", "e.value"
}

// sql is the SQL that says the field of form in the column col holds what w asks for: one of its plain values is w's
// value, or holds it where it is a part, and an empty value also where it has no plain value at all; != is the
// opposite. It is never NULL, so that NOT is its opposite. Every value is bound.
func (w wanted) sql(col string, form evidenceschema.Form, a *sqlArgs) string {
	var holds string
	is := valueIs
	if w.part {
		is = partIs
	}
	switch {
	case form == evidenceschema.One && w.value == "":
		holds = col + " IS NULL OR " + valueIs("json_type("+col+")", "json_extract("+col+", '$')", "", a)
	case form == evidenceschema.One && w.part:
		holds = col + " IS NOT NULL AND " + oneHasPart(col, w.value, a)
	case form == evidenceschema.One:
		holds = col + " IS NOT NULL AND " + is("json_type("+col+")", "json_extract("+col+", '$')", w.value, a)
	default:
		from, pick, typ, val := elementsOf(col, form, w.key, a)
		holds = fmt.Sprintf("EXISTS (SELECT 1 FROM %s WHERE %s)", from, and(pick, is(typ, val, w.value, a)))
		if w.value == "" {
			from, pick, typ, _ := elementsOf(col, form, w.key, a)
			holds = fmt.Sprintf("NOT EXISTS (SELECT 1 FROM %s WHERE %s) OR %s", from,
				and(pick, typ+" IN ("+plainTypes+")"), holds)
		}
	}
	if w.not {
		return "NOT (" + holds + ")"
	}
	return "(" + holds + ")"
}

// and joins the conditions that aren't empty.
func and(conds ...string) string {
	return strings.Join(slices.DeleteFunc(conds, func(c string) bool { return c == "" }), " AND ")
}

// fill lists the rows of r's records, and then its missing subjects unless the choice searches, while the page has
// room.
func (p *asking) fill(r reach) error {
	c := p.c
	for _, s := range r.records {
		if err := p.record(s); err != nil {
			return err
		}
		if p.more {
			return nil
		}
	}
	if c.each == "" && len(c.data) == 0 && (c.state == nil || c.state(fleetv1alpha1.EvidenceMissing)) {
		for _, g := range r.missing {
			if err := p.gap(g); err != nil {
				return err
			}
			if p.more {
				return nil
			}
		}
	}
	if r.capped && (c.each != "" || len(c.data) > 0) && len(r.records) > 0 {
		// The records that the page read had no match for the rows that it lacks, and more records follow.
		k := r.records[len(r.records)-1]
		p.more, p.last = true, position{Record: k.name}
		if c.each != "" {
			p.last.Version, p.last.Row = k.version, pastTheEnd
		}
	}
	return nil
}

// asking is a page that answer fills: the rows of a list, a record or a missing subject after another.
type asking struct {
	ctx   context.Context
	c     choice
	tr    *tableReader // nil: the type has no table
	base  *sql.Stmt    // the resources that run a subject; only with each
	names *nameReader
	runs  runs
	pos   position // where the page after it began
	size  int      // the most rows
	bytes int      // the most bytes of text in the rows
	list  *fleetv1alpha1.EvidenceRowList
	used  int
	last  position // where the last row listed was
	more  bool     // more rows follow: the page is full
}

// full says whether the page is, as the row that would come next could not be listed.
func (p *asking) full() bool {
	p.more = p.more || len(p.list.Items) == p.size
	return p.more
}

// push lists row, which is at, unless the bytes of the answer are used up, and then says that the page is full.
func (p *asking) push(row fleetv1alpha1.EvidenceRow, at position) error {
	n, err := json.Marshal(row)
	if err != nil {
		return err
	}
	if len(p.list.Items) > 0 && p.used+len(n) > p.bytes {
		p.more = true
		return nil
	}
	p.list.Items, p.used, p.last = append(p.list.Items, row), p.used+len(n), at
	return nil
}

// record lists the row of a record, or the rows of its entries, while the page has room.
func (p *asking) record(s standing) error {
	if p.c.each != "" {
		return s.entries(p)
	}
	if p.full() {
		return nil
	}
	var (
		data   *runtime.RawExtension
		counts map[string]int32
		found  bool
	)
	if p.tr != nil { // its data and the lengths of its lists, where its rows are in the table and hold what data asks for
		if err := p.tr.entries(p.ctx, s.id, 0, func(e elem) (bool, error) {
			var err error
			found = true
			data, counts, err = p.tr.dataOf(e)
			return true, err
		}); err != nil {
			return err
		}
	}
	if len(p.c.data) > 0 && !found {
		return nil
	}
	row, err := s.row(p.runs)
	if err != nil {
		return err
	}
	if row.SubjectName, err = p.names.of(s.subjectID); err != nil {
		return err
	}
	row.Data, row.Counts = data, counts
	return p.push(row, position{Record: s.name})
}

// gap lists the row of a subject without a record, while the page has room.
func (p *asking) gap(g gap) error {
	if p.full() {
		return nil
	}
	row, err := g.row(p.c.evidenceType)(p.runs)
	if err != nil {
		return err
	}
	if row.SubjectName, err = p.names.of(g.id); err != nil {
		return err
	}
	return p.push(row, position{Missing: gapKey(g.Ref)})
}

// entries lists the rows of the entries of the record s, from where the page's position says: each that the choice's
// resources reach, until the page is full. A row is made only while it fits.
func (s standing) entries(p *asking) error {
	if p.tr == nil {
		return nil
	}
	from := 0
	if s.name == p.pos.Record && s.version == p.pos.Version {
		from = max(p.pos.Row, 0)
	}
	// The resources that the record has are read before its entries, since one query at a time reads.
	base, err := baseOf(p.ctx, p.base, s.id, s.subjectID)
	if err != nil {
		return err
	}
	c := p.c
	return p.tr.entries(p.ctx, s.id, from, func(e elem) (bool, error) {
		refs, count := c.shown(p.tr.runs(e, base))
		if (c.resource.cluster != nil || c.resource.namespace != nil || c.resource.kind != nil ||
			c.resource.name != nil || c.resource.somewhere) && count == 0 {
			return false, nil
		}
		if p.full() {
			return true, nil
		}
		row := s.head(refs, count)
		row.Name, row.Each = fmt.Sprintf("%s-%d", s.name, e.number), ptr.To(c.each)
		var err error
		if row.SubjectName, err = p.names.of(s.subjectID); err != nil {
			return false, err
		}
		if row.Data, row.Counts, err = p.tr.dataOf(e); err != nil {
			return false, err
		}
		if err := p.push(row, position{Record: s.name, Version: s.version, Row: e.number + 1}); err != nil {
			return false, err
		}
		return p.more, nil
	})
}

// baseOf returns the resources that run the subject of a record, whatever the choice says: the record's own, the
// subject where that is a cluster's object, and, for a record that names none, those that other records name.
func baseOf(ctx context.Context, stmt *sql.Stmt, record, subject int64) ([]playbook.Ref, error) {
	rows, err := stmt.QueryContext(ctx, record, subject)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []playbook.Ref
	for rows.Next() {
		var r playbook.Ref
		if err := rows.Scan(&r.Cluster, &r.Group, &r.Kind, &r.Namespace, &r.Name); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// runs returns the resources of a record and of its subject that the choice reaches, the first of them, and how many.
type runs func(record, subject int64) ([]fleetv1alpha1.ObjectRef, int32, error)

// row is the row of a record, with the resources that run its subject.
func (s standing) row(runs runs) (fleetv1alpha1.EvidenceRow, error) {
	refs, count, err := runs(s.id, s.subjectID)
	if err != nil {
		return fleetv1alpha1.EvidenceRow{}, err
	}
	return s.head(refs, count), nil
}

// head is the row of a record without its data, with the resources that run its subject and how many there are.
func (s standing) head(refs []fleetv1alpha1.ObjectRef, count int32) fleetv1alpha1.EvidenceRow {
	row := fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: s.name}, Type: s.evidenceType,
		Subject: ptr.To(objectRef(s.subject)), Source: ptr.To(s.source), State: ptr.To(s.state),
		Time: ptr.To(metav1.NewTime(s.made.UTC())), CoveragePercent: s.coverage, ResourceCount: &count, Resources: refs}
	if s.cluster != "" {
		row.Cluster = ptr.To(s.cluster)
	}
	return row
}

// row is the row of a subject without a record of evidenceType: named after the subject, with its resources and the
// state alone.
func (g gap) row(evidenceType string) func(runs) (fleetv1alpha1.EvidenceRow, error) {
	return func(runs runs) (fleetv1alpha1.EvidenceRow, error) {
		refs, count, err := runs(0, g.id)
		if err != nil {
			return fleetv1alpha1.EvidenceRow{}, err
		}
		subject := objectRef(g.Ref)
		return fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: "missing-" + subject.LabelValue()},
			Type: evidenceType, Subject: &subject, State: ptr.To(fleetv1alpha1.EvidenceMissing), ResourceCount: &count,
			Resources: refs}, nil
	}
}

// runningAt is where ?1, a record, and ?2, its subject, run, as every object w that is one of them: the record's own
// resources, the subject where that is a cluster's object, and, for a record that names none, those that other records
// name for the subject.
const runningAt = `(w.id IN (SELECT object FROM resources WHERE record = ?1)
		OR w.id = ?2 AND w.cluster <> ''
		OR NOT EXISTS (SELECT 1 FROM resources WHERE record = ?1) AND w.id IN (
			SELECT x.object FROM resources x JOIN records q ON q.id = x.record WHERE q.subject = ?2))`

// baseSQL finds everything that runs a subject, whatever the choice's resources say.
const baseSQL = `SELECT w.cluster, w.api_group, w.kind, w.namespace, w.name FROM objects w WHERE ` + runningAt

// runsSQL finds the resources that run a subject, as the choice's resources reach them: ?1 is the record's number, 0
// for none, and ?2 the subject's. They are the record's own, the subject where that is a cluster's object, and, for a
// record that names none, those that other records name for the subject.
const runsSQL = `SELECT w.cluster, w.api_group, w.kind, w.namespace, w.name, count(*) OVER () FROM objects w
	WHERE ` + resourceChosen + ` AND ` + runningAt + `
	ORDER BY w.cluster, w.api_group, w.kind, w.namespace, w.name LIMIT ?8`

func runsOf(ctx context.Context, stmt *sql.Stmt, c choice, record, subject int64) ([]fleetv1alpha1.ObjectRef, int32,
	error) {
	rows, err := stmt.QueryContext(ctx, record, subject, opt(c.resource.cluster), opt(c.resource.namespace),
		opt(c.resource.kind), opt(c.resource.name), c.resource.somewhere, maxResources)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	var (
		refs  []fleetv1alpha1.ObjectRef
		total int32
	)
	for rows.Next() {
		var r playbook.Ref
		if err := rows.Scan(&r.Cluster, &r.Group, &r.Kind, &r.Namespace, &r.Name, &total); err != nil {
			return nil, 0, err
		}
		refs = append(refs, objectRef(r))
	}
	return refs, total, rows.Err()
}

// maxSubjectName is the most characters of a name, which EvidenceRow's schema bounds: a longer value names nothing.
const maxSubjectName = 1024

// nameReader joins what people call a subject to the rows about it, from the types that name subjects: the first, by
// bytes, of the text that their marked fields hold in any record of the subject, over every cluster and source. Nothing
// is stored per subject, so a new name changes the rows and writes none.
type nameReader struct {
	ctx   context.Context
	stmts []*sql.Stmt
	types []string
	known map[int64]*string // by the subject's number
}

// newNameReader prepares reading the names that c's namers give, in tx, whose tables were made with the fields that
// they have; none for a choice without namers.
func newNameReader(ctx context.Context, tx *sql.Tx, c choice) (*nameReader, error) {
	n := &nameReader{ctx: ctx, known: map[int64]*string{}}
	for _, t := range c.namers {
		var typeID int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM types WHERE name = ?1 AND fingerprint = ?2`, t.name,
			t.fingerprint).Scan(&typeID)
		if err == sql.ErrNoRows {
			n.close()
			return nil, apierrors.NewTimeoutError(fmt.Sprintf("the fields of %s changed while it was read: try again",
				t.name), 1)
		}
		if err != nil {
			n.close()
			return nil, err
		}
		field := slices.IndexFunc(t.table.Lists[0].Fields, func(f evidenceschema.Field) bool {
			return f.Path == t.table.SubjectName
		})
		// json_each reads a Many's values, and a One's alone.
		stmt, err := tx.PrepareContext(ctx, fmt.Sprintf(`SELECT min(j.value) FROM records r
			JOIN %s x ON x.record = r.id, json_each(x.c%d) j
			WHERE r.type = ?1 AND r.subject = ?2 AND j.type = 'text' AND j.value <> ''
				AND length(j.value) <= ?3`,
			listTable(typeID, 0), field))
		if err != nil {
			n.close()
			return nil, err
		}
		n.stmts, n.types = append(n.stmts, stmt), append(n.types, t.name)
	}
	return n, nil
}

func (n *nameReader) close() {
	for _, s := range n.stmts {
		_ = s.Close()
	}
}

// of returns what the subject with the number id is called, nil where nobody names it.
func (n *nameReader) of(id int64) (*string, error) {
	if name, ok := n.known[id]; ok || len(n.stmts) == 0 {
		return name, nil
	}
	var out *string
	for i, s := range n.stmts {
		var name sql.NullString
		if err := s.QueryRowContext(n.ctx, n.types[i], id, maxSubjectName).Scan(&name); err != nil {
			return nil, err
		}
		if name.Valid && (out == nil || name.String < *out) {
			out = ptr.To(name.String)
		}
	}
	n.known[id] = out
	return out, nil
}
