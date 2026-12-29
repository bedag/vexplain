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
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/selection"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/playbook"
)

// choice is what a list asks for, read from its field selector.
type choice struct {
	evidenceType string     // "": the overview
	typ          declared   // what the declarations said of the type when it was chosen, whose tables a list reads
	namers       []declared // the types that name the subjects of typ, as the declarations said when it was chosen
	withheld     bool       // the caller may read what the type's schema withholds from models
	each         string     // the path of the list whose entries are the rows; "": a row for each record
	list         int        // the number of that list in the type's table; 0: the record itself
	subjectName  *string
	resource     struct {
		cluster, namespace, kind, name *string
		somewhere                      bool // resource.cluster!=: the one resource that the others choose has a cluster
	}
	state   func(fleetv1alpha1.EvidenceState) bool // nil: every state, the missing ones too
	missing bool                                   // state=Missing: no record is listed
	data    []wanted                               // what data.<path> and contains.<path> ask for, all of it
	by      []wanted                               // the fields whose values are the rows, by their paths
	hits    map[int64]bool                         // nil: every record; else those, by number, that data may find
	page    struct {
		after       string // a record's name: the records up to it were listed before; with each, it is listed again
		none        bool   // every record was listed before
		afterGap    string // a gap's key: the gaps up to it were listed before
		keep        int    // the most records, and the most gaps, to keep; 0: all
		summaryOnly bool   // keep none: only the summary is wanted
	}
}

// wanted is a value that data.<path> or contains.<path> asks for: in field field of list list of the type's table,
// under key where the field is a map, != where not is set, and a part of the value where part is set.
type wanted struct {
	list, field int
	key, value  string
	not, part   bool
}

var states = []fleetv1alpha1.EvidenceState{fleetv1alpha1.EvidenceCurrent, fleetv1alpha1.EvidencePartial,
	fleetv1alpha1.EvidenceStale, fleetv1alpha1.EvidenceMissing}

// The fields that a choice reads.
const (
	fieldType        = "type"
	fieldEach        = "each"
	fieldState       = "state"
	fieldSubjectName = "subject.name"
	fieldCluster     = "resource.cluster"
	fieldNamespace   = "resource.namespace"
	fieldKind        = "resource.kind"
	fieldName        = "resource.name"
	fieldData        = "data."
	fieldPart        = "contains."
	fieldBy          = "by"
)

const fieldsHelp = "type, each, state, subject.name, resource.cluster, resource.namespace, resource.kind, " +
	"resource.name, data.<path>, contains.<path> and by"

// searches says whether field searches the data of the rows.
func searches(field string) bool {
	return strings.HasPrefix(field, fieldData) || strings.HasPrefix(field, fieldPart)
}

// Counts reports whether a request is a list of rows that counts, or that searches by a part of a value. Such a list
// reads every entry that the rest of its choice leaves, for seconds on a large fleet, so the server serves only a few
// of them at once. One whose selector can't be parsed reads nothing, and is refused.
func Counts(info *genericapirequest.RequestInfo) bool {
	if info.Verb != "list" || info.APIGroup != resource.Group || info.Resource != resource.Resource {
		return false
	}
	s, err := fields.ParseSelector(info.FieldSelector)
	return err == nil && slices.ContainsFunc(s.Requirements(), func(r fields.Requirement) bool {
		return r.Field == fieldBy || strings.HasPrefix(r.Field, fieldPart) && r.Value != ""
	})
}

// choose reads a selector. A type that may refuses is Forbidden, whether there is one of that name or not. Any other
// error is a BadRequest that says what there is, and of the types only those that may allows.
func choose(s fields.Selector, d *declarations, may, mayWithheld func(evidenceType string) (bool, error)) (choice, error) {
	var c choice
	reqs := s.Requirements()
	if err := c.chooseType(reqs, d, may, mayWithheld); err != nil {
		return c, err
	}
	given := map[string]bool{}
	for _, r := range reqs {
		if r.Field == fieldType {
			continue
		}
		if err := c.add(r, given); err != nil {
			return c, err
		}
	}
	// The parser sorts the terms, so a search and by come before each, which says where their fields may lie.
	for _, r := range reqs {
		var err error
		switch {
		case searches(r.Field):
			err = c.addData(r)
		case r.Field == fieldBy:
			err = c.addBy(r.Value)
		}
		if err != nil {
			return c, err
		}
	}
	if (c.each != "" || len(c.data)+len(c.by) > 0) && c.missing {
		return c, apierrors.NewBadRequest("by, each, data.<path> and contains.<path> list what matches and " +
			"state=Missing the subjects that have no record, which are two searches: ask for them without by, each, " +
			"data.<path> and contains.<path>, or without state=Missing")
	}
	return c, c.checkCount()
}

// checkCount refuses a count that chooses by a value of a resource where the entries, or those around them, name
// objects of their own: it chooses whole records, so it would count an entry for another one's resource.
func (c *choice) checkCount() error {
	if len(c.by) == 0 || c.resource.cluster == nil && c.resource.namespace == nil && c.resource.kind == nil &&
		c.resource.name == nil {
		return nil
	}
	v := visible(c.typ.table, c.withheld)
	for j := c.list; j > 0; j = v.t.Lists[j].Within {
		if v.levelOf(j).namesObjects() {
			return apierrors.NewBadRequest(fmt.Sprintf("the entries of %s name objects of their own, and a list with "+
				"by chooses whole records, so it takes no value for resource.cluster, resource.namespace, "+
				"resource.kind or resource.name there: ask without by, or without that value", v.t.Lists[j].Path))
		}
	}
	return nil
}

// chooseType reads the type that reqs name, if any.
func (c *choice) chooseType(reqs fields.Requirements, d *declarations, may, mayWithheld func(string) (bool, error)) error {
	for _, r := range reqs {
		if r.Field != fieldType {
			continue
		}
		if c.evidenceType != "" {
			return apierrors.NewBadRequest("type is given twice")
		}
		if r.Operator == selection.NotEquals || r.Value == "" {
			return apierrors.NewBadRequest("type takes = and the name of a type")
		}
		c.evidenceType = r.Value
	}
	if c.evidenceType == "" {
		return nil
	}
	allowed, err := may(c.evidenceType)
	if err != nil {
		return err
	}
	if !allowed {
		return forbidden(c.evidenceType)
	}
	if c.withheld, err = mayWithheld(c.evidenceType); err != nil {
		return err
	}
	if t, ok := d.of(c.evidenceType); ok {
		c.typ, c.namers = t, d.namersOf(t)
		return nil
	}
	var readable []string
	for _, t := range d.types() {
		if ok, err := may(t); err != nil {
			return err
		} else if ok {
			readable = append(readable, t)
		}
	}
	if len(d.types()) == 0 {
		return apierrors.NewBadRequest(fmt.Sprintf("there is no evidence type %q: the hub knows no evidence type yet",
			c.evidenceType))
	}
	if len(readable) == 0 {
		return apierrors.NewBadRequest(fmt.Sprintf("there is no evidence type %q, and you may read none", c.evidenceType))
	}
	return apierrors.NewBadRequest(fmt.Sprintf("there is no evidence type %q; there are %s", c.evidenceType,
		strings.Join(readable, ", ")))
}

// add reads one requirement of a field other than type into c; given holds the fields that were read before.
func (c *choice) add(r fields.Requirement, given map[string]bool) error {
	f := r.Field
	isData := searches(f)
	isResource := strings.HasPrefix(f, "resource.")
	// It stands beside resource.cluster=, so it isn't the same field given twice.
	if f == fieldCluster && r.Operator == selection.NotEquals && r.Value == "" {
		c.resource.somewhere = true
		return nil
	}
	if r.Operator == selection.NotEquals && f != fieldState && !isData {
		return apierrors.NewBadRequest(fmt.Sprintf("%s takes = alone: != is for state, data.<path> and "+
			"contains.<path>, and resource.cluster!= takes no value", f))
	}
	if c.evidenceType == "" && f != fieldSubjectName && !isResource {
		if f == fieldState || f == fieldEach || f == fieldBy || isData {
			return apierrors.NewBadRequest(fmt.Sprintf("%s needs a type: without one, only subject.name and "+
				"resource.* apply", f))
		}
		return apierrors.NewBadRequest(fmt.Sprintf("there is no field %q; there are %s", f, fieldsHelp))
	}
	if f != fieldState && f != fieldBy && !isData && given[f] {
		return apierrors.NewBadRequest(fmt.Sprintf("%s is given twice", f))
	}
	given[f] = true
	value := ptr.To(r.Value)
	switch f {
	case fieldSubjectName:
		c.subjectName = value
	case fieldCluster:
		c.resource.cluster = value
	case fieldNamespace:
		c.resource.namespace = value
	case fieldKind:
		c.resource.kind = value
	case fieldName:
		c.resource.name = value
	case fieldState:
		return c.addState(r)
	case fieldEach:
		return c.addEach(r.Value)
	case fieldBy: // choose reads it once each is known
	default:
		if !isData {
			return apierrors.NewBadRequest(fmt.Sprintf("there is no field %q; there are %s", f, fieldsHelp))
		}
	}
	return nil
}

// addData reads what data.<path> or contains.<path> asks for.
func (c *choice) addData(r fields.Requirement) error {
	prefix := fieldData
	if strings.HasPrefix(r.Field, fieldPart) {
		prefix = fieldPart
	}
	w, err := c.fieldFor(prefix, strings.TrimPrefix(r.Field, prefix))
	if err != nil {
		return err
	}
	w.value, w.not, w.part = r.Value, r.Operator == selection.NotEquals, prefix == fieldPart
	if w.part && w.value == "" {
		return nil // an empty part narrows nothing, so that a dashboard whose box is empty shows everything
	}
	c.data = append(c.data, w)
	return nil
}

// addBy reads a field whose values are the rows, and keeps them in the order of their paths, which the parser's order
// isn't where a term is written with == or a path is escaped.
func (c *choice) addBy(path string) error {
	w, err := c.fieldFor(byPrefix, path)
	if err != nil {
		return err
	}
	if slices.Contains(c.by, w) {
		return apierrors.NewBadRequest(fmt.Sprintf("by=%s is given twice", path))
	}
	c.by = append(c.by, w)
	pathOf := func(w wanted) string { return c.typ.table.Lists[w.list].Fields[w.field].Path }
	slices.SortFunc(c.by, func(a, b wanted) int { return strings.Compare(pathOf(a), pathOf(b)) })
	return nil
}

// byPrefix is what stands before the path of a field whose values are the rows.
const byPrefix = fieldBy + "="

// fieldFor finds the field that path names after prefix, which is that of data.<path>, contains.<path> or by=<path>: a
// field of the list that each asks for, or of one that it lies in, that the caller may read. A search takes any that
// isn't JSON, with a map's key after the map's path, and by one that holds one value.
func (c *choice) fieldFor(prefix, path string) (wanted, error) {
	do := "search"
	if prefix == byPrefix {
		do = "count"
	}
	t := c.typ.table
	if len(t.Lists) == 0 {
		return wanted{}, apierrors.NewBadRequest(fmt.Sprintf("%s has no fields to %s with %s<path>: %s", c.evidenceType,
			do, prefix, cmp.Or(c.typ.noTable, errNoLists)))
	}
	v := visible(t, c.withheld)
	w, ok := fieldAt(t, path)
	if !ok {
		var there []string
		for j, l := range t.Lists {
			for i, f := range l.Fields {
				if v.field(j, i) && f.Form != evidenceschema.JSON &&
					(prefix != byPrefix || f.Form == evidenceschema.One) {
					there = append(there, f.Path)
				}
			}
		}
		return w, apierrors.NewBadRequest(fmt.Sprintf("%s has no field %q to %s; there are %s", c.evidenceType, path,
			do, strings.Join(there, ", ")))
	}
	f := t.Lists[w.list].Fields[w.field]
	switch {
	case !v.field(w.list, w.field):
		return w, apierrors.NewForbidden(resource, c.evidenceType, fmt.Errorf("%sing %s, which %s withholds from "+
			"models, takes get on evidencerows/withheld, named by the type", do, f.Path, c.evidenceType))
	case f.Form == evidenceschema.JSON:
		return w, apierrors.NewBadRequest(fmt.Sprintf("%s holds JSON and can't be %sed", f.Path, do))
	case prefix == byPrefix && f.Form != evidenceschema.One:
		return w, apierrors.NewBadRequest(fmt.Sprintf("%s holds several values, and by takes a field that holds one",
			f.Path))
	case w.key == "" && (f.Form == evidenceschema.Map || f.Form == evidenceschema.Pairs):
		return w, apierrors.NewBadRequest(fmt.Sprintf("%s is a map: a map's key follows its path, as in %s%s.<key>",
			f.Path, prefix, f.Path))
	}
	in := false
	for j := c.list; j >= 0; j = t.Lists[j].Within {
		in = in || j == w.list
	}
	if !in {
		l := t.Lists[w.list].Path
		return w, apierrors.NewBadRequest(fmt.Sprintf("%s lies in the list %s: ask with each=%s, or a list inside it",
			f.Path, l, l))
	}
	return w, nil
}

// fieldAt finds the field that path names in t: the field of that path, or else the map whose path is the longest that
// path starts with, and the key after it. Paths are unique, so neither is ambiguous. The cost is that a key that
// spells another field's path after its map's is that field, and that a key can't hold a comma or an equals sign, as
// a selector doesn't unescape its keys.
func fieldAt(t evidenceschema.Table, path string) (wanted, bool) {
	var (
		found wanted
		long  = -1
	)
	for j, l := range t.Lists {
		for i, f := range l.Fields {
			if f.Path == path {
				return wanted{list: j, field: i}, true
			}
			if (f.Form == evidenceschema.Map || f.Form == evidenceschema.Pairs) && len(f.Path) > long &&
				strings.HasPrefix(path, f.Path+".") {
				found, long = wanted{list: j, field: i, key: path[len(f.Path)+1:]}, len(f.Path)
			}
		}
	}
	return found, long >= 0
}

// addEach reads the list whose entries are the rows. The type declares it, and the caller may read it.
func (c *choice) addEach(path string) error {
	t := c.typ
	if len(t.table.Lists) == 0 {
		return apierrors.NewBadRequest(fmt.Sprintf("%s has no lists to ask for with each: %s", c.evidenceType,
			cmp.Or(t.noTable, errNoLists)))
	}
	v := visible(t.table, c.withheld)
	var there []string
	for j := 1; j < len(t.table.Lists); j++ {
		if !v.list(j) {
			continue
		}
		if t.table.Lists[j].Path == path {
			c.each, c.list = path, j
			return nil
		}
		there = append(there, t.table.Lists[j].Path)
	}
	if len(there) == 0 {
		return apierrors.NewBadRequest(fmt.Sprintf("%s has no list of objects to ask for with each", c.evidenceType))
	}
	return apierrors.NewBadRequest(fmt.Sprintf("%s has no list %q; there are %s", c.evidenceType, path,
		strings.Join(there, ", ")))
}

// errNoLists is the reason of a type that has a schema but no lists.
const errNoLists = "its schema names no fields"

// addState narrows c to the states that r allows, besides those that it allowed before.
func (c *choice) addState(r fields.Requirement) error {
	want := fleetv1alpha1.EvidenceState(r.Value)
	if !slices.Contains(states, want) {
		return apierrors.NewBadRequest(fmt.Sprintf("there is no state %q; there are %v", r.Value, states))
	}
	equal, before := r.Operator != selection.NotEquals, c.state
	c.state = func(s fleetv1alpha1.EvidenceState) bool {
		return (before == nil || before(s)) && (s == want) == equal
	}
	c.missing = c.missing || equal && want == fleetv1alpha1.EvidenceMissing
	return nil
}

// reach is what a choice reaches of its type.
type reach struct {
	records []standing                       // by the records' names, those that the choice's state allows
	missing []gap                            // the subjects without a record that a page holds, by cluster, group, kind, namespace and name
	gaps    int32                            // how many subjects have no record, held or not
	summary fleetv1alpha1.EvidenceRowSummary // of every subject that the choice reaches, whatever its state says
	capped  bool                             // a record that the choice reaches was left out, for keep
}

// standing is a record with its state, and the file's numbers of the record and of its subject.
type standing struct {
	record
	state         fleetv1alpha1.EvidenceState
	id, subjectID int64
}

// gap is a subject without a record, with the file's number of it.
type gap struct {
	playbook.Ref
	id int64
}

// worse orders the states of records, the worst last.
var worse = map[fleetv1alpha1.EvidenceState]int{
	fleetv1alpha1.EvidenceCurrent: 1, fleetv1alpha1.EvidencePartial: 2, fleetv1alpha1.EvidenceStale: 3,
}

// The SQL of the choice's resources: w is one object that ?3 to ?6 all choose, which are NULL where the choice names
// none, and that has a cluster where ?7 is true.
const (
	noResourceChosen = `(?3 IS NULL AND ?4 IS NULL AND ?5 IS NULL AND ?6 IS NULL AND NOT ?7)`
	resourceChosen   = `(?3 IS NULL OR w.cluster = ?3) AND (?4 IS NULL OR w.namespace = ?4) AND
		(?5 IS NULL OR w.kind = ?5) AND (?6 IS NULL OR w.name = ?6) AND (NOT ?7 OR w.cluster <> '')`
)

// opt is a choice's value as an SQL value, NULL where there is none.
func opt(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

// reached returns what c reaches in the snapshot tx at now, of a type that d declares.
//
// A record has the resources that it names and its subject where that is a cluster's object, and a record that names
// none has those that other records name for its subject; a record is reached when one of them is all that
// choice.resource asks for.
func reached(ctx context.Context, tx *sql.Tx, c choice, d *declarations, now time.Time) (reach, error) {
	declared, _ := d.of(c.evidenceType)
	has := map[int64]fleetv1alpha1.EvidenceState{} // by subject
	var out reach
	rows, err := tx.QueryContext(ctx, `SELECT r.name, r.source, r.cluster, r.made, r.coverage, r.subject, r.id, r.version,
			r.unreadable, s.cluster, s.api_group, s.kind, s.namespace, s.name
		FROM records r JOIN objects s ON s.id = r.subject
		WHERE r.type = ?1 AND (?2 IS NULL OR s.name = ?2) AND (`+noResourceChosen+` OR EXISTS (
			SELECT 1 FROM objects w WHERE `+resourceChosen+` AND (
				w.id IN (SELECT object FROM resources WHERE record = r.id)
				OR w.id = r.subject AND w.cluster <> ''
				OR NOT EXISTS (SELECT 1 FROM resources WHERE record = r.id) AND w.id IN (
					SELECT x.object FROM resources x JOIN records q ON q.id = x.record WHERE q.subject = r.subject))))
		ORDER BY r.name`, c.evidenceType, opt(c.subjectName), opt(c.resource.cluster), opt(c.resource.namespace),
		opt(c.resource.kind), opt(c.resource.name), c.resource.somewhere)
	if err != nil {
		return reach{}, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			id, rid  int64
			made     int64
			coverage sql.NullInt32
		)
		r := record{evidenceType: c.evidenceType}
		if err := rows.Scan(&r.name, &r.source, &r.cluster, &made, &coverage, &id, &rid, &r.version, &r.unreadable,
			&r.subject.Cluster,
			&r.subject.Group, &r.subject.Kind, &r.subject.Namespace, &r.subject.Name); err != nil {
			return reach{}, err
		}
		r.made = time.Unix(0, made)
		if coverage.Valid {
			r.coverage = &coverage.Int32
		}
		s := d.state(r, now)
		if worse[s] > worse[has[id]] {
			has[id] = s
		}
		if !c.missing && !c.page.summaryOnly && !c.page.none && (r.name > c.page.after ||
			c.each != "" && r.name == c.page.after) && (c.state == nil || c.state(s)) && (c.hits == nil || c.hits[rid]) {
			if c.page.keep == 0 || len(out.records) < c.page.keep {
				out.records = append(out.records, standing{record: r, state: s, id: rid, subjectID: id})
			} else {
				out.capped = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		return reach{}, err
	}
	var current, partial, stale int32
	for _, s := range has {
		switch s {
		case fleetv1alpha1.EvidenceCurrent:
			current++
		case fleetv1alpha1.EvidencePartial:
			partial++
		default:
			stale++
		}
	}
	out.summary = fleetv1alpha1.EvidenceRowSummary{Current: &current, Partial: &partial, Stale: &stale}
	if !declared.onRequest {
		out.missing, out.gaps, err = missing(ctx, tx, declared, d, c, has)
		if err != nil {
			return reach{}, err
		}
		out.summary.Missing = ptr.To(out.gaps)
	}
	return out, nil
}

// missing counts the subjects of t's kinds that c reaches, that a stream's record is about or names among its
// resources, and that have no record of t, which are those of has. A subject is reached by where it runs: itself where
// it is a cluster's object, and what any record names as resources for it.
func missing(ctx context.Context, tx *sql.Tx, t declared, d *declarations, c choice,
	has map[int64]fleetv1alpha1.EvidenceState) (held []gap, count int32, err error) {
	var streams []string
	for _, other := range d.types() {
		if o, _ := d.of(other); o.streamed {
			streams = append(streams, other)
		}
	}
	if len(streams) == 0 || len(t.subjects) == 0 {
		return nil, 0, nil
	}
	types, err := json.Marshal(streams)
	if err != nil {
		return nil, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT o.id, o.cluster, o.api_group, o.kind, o.namespace, o.name FROM objects o
		WHERE o.id IN (
			SELECT subject FROM records WHERE type IN (SELECT value FROM json_each(?1))
			UNION SELECT s.object FROM resources s JOIN records r ON r.id = s.record
			WHERE r.type IN (SELECT value FROM json_each(?1)))
		AND (?2 IS NULL OR o.name = ?2) AND (`+noResourceChosen+` OR EXISTS (
			SELECT 1 FROM objects w WHERE `+resourceChosen+` AND (w.id = o.id AND w.cluster <> '' OR w.id IN (
				SELECT x.object FROM resources x JOIN records q ON q.id = x.record WHERE q.subject = o.id))))
		ORDER BY o.cluster, o.api_group, o.kind, o.namespace, o.name`, string(types), opt(c.subjectName),
		opt(c.resource.cluster), opt(c.resource.namespace), opt(c.resource.kind), opt(c.resource.name),
		c.resource.somewhere)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var g gap
		if err := rows.Scan(&g.id, &g.Cluster, &g.Group, &g.Kind, &g.Namespace, &g.Name); err != nil {
			return nil, 0, err
		}
		if _, ok := has[g.id]; ok || !slices.Contains(t.subjects, schema.GroupKind{Group: g.Group, Kind: g.Kind}) {
			continue
		}
		count++
		if !c.page.summaryOnly && gapKey(g.Ref) > c.page.afterGap && (c.page.keep == 0 || len(held) < c.page.keep) {
			held = append(held, g)
		}
	}
	return held, count, rows.Err()
}
