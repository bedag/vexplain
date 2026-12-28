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
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/selection"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/evidenceschema"
)

// The walk's names of a kind and of an object.
type (
	walkedKind   struct{ group, kind string }
	walkedObject struct{ cluster, group, kind, namespace, name string }
)

func walkedOf(r fleetv1alpha1.ObjectRef) walkedObject {
	return walkedObject{ptr.Deref(r.Cluster, ""), ptr.Deref(r.Group, ""), r.Kind, ptr.Deref(r.Namespace, ""), r.Name}
}

// walkAsk is a selector as the walk reads it: the fields by their names, the states that it asks for or leaves out,
// the values that data.<path> asks for, the parts that contains.<path> asks for, whether resource.cluster!= asks for
// what runs somewhere, and the fields whose values by counts, in the order of their paths.
type walkAsk struct {
	want              map[string]string
	somewhere         bool
	states, notStates []string
	data, parts       []fields.Requirement
	by                []string
}

// searches are the terms that search the data: the values and the parts.
func (a walkAsk) searches() []fields.Requirement { return slices.Concat(a.data, a.parts) }

func readWalkAsk(selector string) (walkAsk, error) {
	a := walkAsk{want: map[string]string{}}
	sel, err := fields.ParseSelector(selector)
	if err != nil {
		return a, err
	}
	typed := false // a term that needs a type, though an empty part is dropped
	for _, r := range sel.Requirements() {
		not := r.Operator == selection.NotEquals
		switch {
		case strings.HasPrefix(r.Field, "data."):
			a.data = append(a.data, r)
		case strings.HasPrefix(r.Field, "contains."):
			typed = true
			if r.Value != "" { // an empty part is as if it weren't there
				a.parts = append(a.parts, r)
			}
		case r.Field == "state":
			if not {
				a.notStates = append(a.notStates, r.Value)
			} else {
				a.states = append(a.states, r.Value)
			}
		case not && r.Field == "resource.cluster" && r.Value == "":
			a.somewhere = true
		case not:
			return a, fmt.Errorf("%s takes = alone", r.Field)
		case r.Field == "by":
			typed = true
			a.by = append(a.by, r.Value)
		default:
			a.want[r.Field] = r.Value
		}
	}
	if a.want["type"] == "" && (typed || a.want["each"] != "" || len(a.states)+len(a.notStates)+len(a.data) > 0) {
		return a, errors.New("state, each and data need a type")
	}
	slices.Sort(a.by)
	missing := slices.Contains(a.states, string(fleetv1alpha1.EvidenceMissing))
	if missing && (a.want["each"] != "" || len(a.searches())+len(a.by) > 0) {
		return a, errors.New("each, by and data, and state=Missing, are two searches")
	}
	return a, nil
}

// listed says whether a record in state is listed.
func (a walkAsk) listed(state fleetv1alpha1.EvidenceState) bool {
	for _, s := range a.states {
		if string(state) != s {
			return false
		}
	}
	return !slices.Contains(a.notStates, string(state))
}

// gapsListed says whether the subjects without a record are: as no state is asked for, or Missing alone, and never
// where Missing is left out.
func (a walkAsk) gapsListed() bool {
	missing := string(fleetv1alpha1.EvidenceMissing)
	return !slices.ContainsFunc(a.states, func(s string) bool { return s != missing }) &&
		!slices.Contains(a.notStates, missing)
}

// walker holds the records that a walk reads.
type walker struct {
	walkAsk
	records []fleetv1alpha1.HubEvidence
	tables  map[string]evidenceschema.Table // by type, read from the heartbeats' schemas
	kinds   map[string][]walkedKind         // by type, the kinds of subject that its heartbeats declare
}

// subjectName is what the records call a subject of type t: the least text that the marked field of any record of a
// type that is about a kind of subject that t is about holds, where the record is about the subject.
func (w walker) subjectName(t string, subject fleetv1alpha1.ObjectRef) *string {
	var out *string
	for namer, table := range w.tables {
		if table.SubjectName == "" || !slices.ContainsFunc(w.kinds[namer], func(k walkedKind) bool {
			return slices.Contains(w.kinds[t], k)
		}) {
			continue
		}
		for _, e := range w.records {
			if e.Type != namer || walkedOf(e.Subject) != walkedOf(subject) {
				continue
			}
			entries := walkedEntries(e, table, 0)
			if len(entries) == 0 {
				continue
			}
			segs := strings.Split(table.SubjectName, ".") // the fixture's names hold no dot
			v, _ := walkedValue(entries[0].chain[0], segs)
			values, ok := v.([]any)
			if !ok {
				values = []any{v}
			}
			for _, x := range values {
				if s, ok := x.(string); ok && s != "" && len(s) <= 1024 && (out == nil || s < *out) {
					out = ptr.To(s)
				}
			}
		}
	}
	return out
}

// runs says where a record's subject runs: the record's resources and its subject where that is a cluster's object,
// or, for a record that names no resource, those that other records name for its subject.
func (w walker) runs(e fleetv1alpha1.HubEvidence) []walkedObject {
	var out []walkedObject
	for _, r := range e.Resources {
		out = append(out, walkedOf(r))
	}
	if e.Subject.Cluster != nil {
		out = append(out, walkedOf(e.Subject))
	}
	if len(e.Resources) == 0 {
		out = append(out, namedFor(w.records, e.Subject)...)
	}
	return out
}

// reaches says whether the choice reaches a subject that runs where.
func (w walker) reaches(where []walkedObject, subject fleetv1alpha1.ObjectRef) bool {
	if v, ok := w.want["subject.name"]; ok && v != subject.Name {
		return false
	}
	return !w.choosesResources() || slices.ContainsFunc(where, w.chosen)
}

// choosesResources says whether the choice has any term on resource.*.
func (w walker) choosesResources() bool {
	chosen := w.somewhere
	for name := range w.want {
		chosen = chosen || strings.HasPrefix(name, "resource.")
	}
	return chosen
}

// chosen says whether the choice's resources, all of them, choose o.
func (w walker) chosen(o walkedObject) bool {
	if w.somewhere && o.cluster == "" {
		return false
	}
	for name, got := range map[string]string{"resource.cluster": o.cluster, "resource.namespace": o.namespace,
		"resource.kind": o.kind, "resource.name": o.name} {
		if v, ok := w.want[name]; ok && v != got {
			return false
		}
	}
	return true
}

// shown returns the resources among where that the choice chooses, each once by the order of cluster, group, kind,
// namespace and name: how many, and the first 10.
func (w walker) shown(where []walkedObject) (*int32, []fleetv1alpha1.ObjectRef) {
	var out []fleetv1alpha1.ObjectRef
	seen := map[walkedObject]bool{}
	for _, o := range where {
		if !seen[o] && w.chosen(o) {
			seen[o] = true
			out = append(out, walkedRef(o))
		}
	}
	slices.SortFunc(out, func(a, b fleetv1alpha1.ObjectRef) int { return strings.Compare(walkedKey(a), walkedKey(b)) })
	count := ptr.To(int32(len(out)))
	return count, out[:min(len(out), 10)]
}

// walkedRef is o as the API names it: what is empty is left out.
func walkedRef(o walkedObject) fleetv1alpha1.ObjectRef {
	r := fleetv1alpha1.ObjectRef{Kind: o.kind, Name: o.name}
	for p, v := range map[**string]string{&r.Cluster: o.cluster, &r.Group: o.group, &r.Namespace: o.namespace} {
		if v != "" {
			*p = ptr.To(v)
		}
	}
	return r
}

// walk returns what a list with selector asks for at now, as the design's section 3 says it, in plain loops over the
// decoded records and heartbeats: every answer of the rows is compared with it, so it shares no code with them. Without
// a type it is the overview of the choice; with one it is a row for each record that the choice's state allows,
// named after the record, and one for each missing subject, named after it, with the summary of the subjects that the
// choice reaches. With by it is a row for each set of values, without a name. The fixture declares no maximum age, so
// the walk reads none.
func walk(records []fleetv1alpha1.HubEvidence, heartbeats []fleetv1alpha1.CollectorHeartbeat, selector string,
	now time.Time) (*fleetv1alpha1.EvidenceRowList, error) {
	ask, err := readWalkAsk(selector)
	if err != nil {
		return nil, err
	}
	w := walker{walkAsk: ask, records: records, tables: walkedTables(heartbeats)}
	// What every heartbeat declares of each type: its subjects' kinds, and when the operations that produce it run.
	subjects := map[string][]walkedKind{}
	produced := map[string][]configv1alpha1.OperationWhen{}
	for _, h := range heartbeats {
		for _, p := range h.Declaration.Produces {
			if _, ok := subjects[p.Type]; !ok {
				subjects[p.Type] = nil // declared, also without a subject
			}
			for _, s := range p.Subjects {
				subjects[p.Type] = append(subjects[p.Type], walkedKind{ptr.Deref(s.Group, ""), s.Kind})
			}
		}
		for _, o := range h.Declaration.Operations {
			for _, t := range o.Produces {
				produced[t] = append(produced[t], o.When)
			}
		}
	}
	w.kinds = subjects
	list := &fleetv1alpha1.EvidenceRowList{Items: []fleetv1alpha1.EvidenceRow{}}
	for _, t := range slices.Sorted(maps.Keys(subjects)) {
		if w.want["type"] != "" && w.want["type"] != t {
			continue
		}
		if len(w.by) > 0 && w.narrowsNamed(w.tables[t]) {
			return nil, errors.New("a count can't choose entries by the objects that they name")
		}
		items, summary, gaps := w.ofType(t, heartbeats, produced, subjects[t], now)
		if w.want["type"] == "" {
			title, lists := walkedLists(w.tables[t])
			list.Items = append(list.Items, fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: t}, Type: t,
				Summary: &summary, Title: title, Lists: lists})
			continue
		}
		list.Summary, list.Items = &summary, items
		if len(w.by) > 0 {
			list.Items = w.counted(t, w.tables[t], items)
			continue
		}
		if slices.Equal(w.states, []string{string(fleetv1alpha1.EvidenceMissing)}) {
			list.Items = []fleetv1alpha1.EvidenceRow{} // nothing but the gaps
		}
		if w.gapsListed() && w.want["each"] == "" && len(w.searches()) == 0 {
			for _, g := range gaps {
				where := namedFor(w.records, g)
				if g.Cluster != nil {
					where = append(where, walkedOf(g))
				}
				count, resources := w.shown(where)
				list.Items = append(list.Items, fleetv1alpha1.EvidenceRow{
					ObjectMeta: metav1.ObjectMeta{Name: "missing-" + g.LabelValue()}, Type: t, Subject: ptr.To(g),
					SubjectName: w.subjectName(t, g), State: ptr.To(fleetv1alpha1.EvidenceMissing), ResourceCount: count,
					Resources: resources})
			}
		}
	}
	return list, nil
}

// ofType returns the rows of the records of t that the choice reaches and its state allows, by their names, the summary
// of the subjects that it reaches, and its gaps, by their keys.
func (w walker) ofType(t string, heartbeats []fleetv1alpha1.CollectorHeartbeat,
	produced map[string][]configv1alpha1.OperationWhen, kinds []walkedKind, now time.Time) (
	[]fleetv1alpha1.EvidenceRow, fleetv1alpha1.EvidenceRowSummary, []fleetv1alpha1.ObjectRef) {
	rank := map[fleetv1alpha1.EvidenceState]int{fleetv1alpha1.EvidenceCurrent: 1, fleetv1alpha1.EvidencePartial: 2,
		fleetv1alpha1.EvidenceStale: 3}
	worst := map[walkedObject]fleetv1alpha1.EvidenceState{}
	items := []fleetv1alpha1.EvidenceRow{}
	byName := slices.SortedFunc(slices.Values(w.records), func(a, b fleetv1alpha1.HubEvidence) int {
		return strings.Compare(a.Name, b.Name)
	})
	for _, e := range byName {
		if e.Type != t || !w.reaches(w.runs(e), e.Subject) {
			continue
		}
		state := walkedState(e, heartbeats, now)
		if rank[state] > rank[worst[walkedOf(e.Subject)]] {
			worst[walkedOf(e.Subject)] = state
		}
		if !w.listed(state) {
			continue
		}
		row := fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: e.Name}, Type: t,
			Subject: ptr.To(e.Subject), SubjectName: w.subjectName(t, e.Subject), Source: ptr.To(e.Source),
			Cluster: e.Cluster, State: ptr.To(state),
			Time: ptr.To(e.Time), CoveragePercent: e.CoveragePercent}
		if each := w.want["each"]; each != "" {
			items = append(items, w.entriesOf(e, row, w.tables[t], each)...)
			continue
		}
		row.ResourceCount, row.Resources = w.shown(w.runs(e))
		var rows []walkedEntry
		if table := w.tables[t]; len(table.Lists) > 0 {
			if rows = walkedEntries(e, table, 0); len(rows) > 0 {
				row.Data, row.Counts = walkedData(table, rows[0])
			}
		}
		if len(w.searches())+len(w.by) > 0 && (len(rows) == 0 || !w.matches(w.tables[t], rows[0])) {
			continue
		}
		items = append(items, row)
	}
	counts := map[fleetv1alpha1.EvidenceState]int32{}
	for _, s := range worst {
		counts[s]++
	}
	summary := fleetv1alpha1.EvidenceRowSummary{Current: ptr.To(counts[fleetv1alpha1.EvidenceCurrent]),
		Partial: ptr.To(counts[fleetv1alpha1.EvidencePartial]), Stale: ptr.To(counts[fleetv1alpha1.EvidenceStale])}
	var gaps []fleetv1alpha1.ObjectRef
	// A type that is answered on request alone misses nothing.
	if len(produced[t]) == 0 || slices.ContainsFunc(produced[t], func(w configv1alpha1.OperationWhen) bool {
		return w != configv1alpha1.OperationWhenOnRequest
	}) {
		gaps = walkedMissing(w.records, produced, kinds, worst, w.reaches)
		summary.Missing = ptr.To(int32(len(gaps)))
	}
	slices.SortFunc(gaps, func(a, b fleetv1alpha1.ObjectRef) int { return strings.Compare(walkedKey(a), walkedKey(b)) })
	return items, summary, gaps
}

// walkedKey orders subjects by cluster, group, kind, namespace and name, as the rows do.
func walkedKey(r fleetv1alpha1.ObjectRef) string {
	o := walkedOf(r)
	return strings.Join([]string{o.cluster, o.group, o.kind, o.namespace, o.name}, "\x00")
}

// namedFor returns the resources that records name for subject.
func namedFor(records []fleetv1alpha1.HubEvidence, subject fleetv1alpha1.ObjectRef) []walkedObject {
	var out []walkedObject
	for _, e := range records {
		if walkedOf(e.Subject) == walkedOf(subject) {
			for _, r := range e.Resources {
				out = append(out, walkedOf(r))
			}
		}
	}
	return out
}

// walkedState is the state of record e at now: stale unless its collector has a stream from its cluster, or from the
// hub for the hub's own, within its grace.
func walkedState(e fleetv1alpha1.HubEvidence, heartbeats []fleetv1alpha1.CollectorHeartbeat,
	now time.Time) fleetv1alpha1.EvidenceState {
	cluster := ptr.Deref(e.Cluster, "")
	for _, h := range heartbeats {
		for _, s := range h.Streams {
			spoke := s.Role == configv1alpha1.CollectorRoleSpoke && h.Cluster == cluster
			hub := s.Role == configv1alpha1.CollectorRoleHub && cluster == ""
			if h.Collector != e.Source || !spoke && !hub ||
				!s.RenewTime.Add(time.Duration(h.GraceSeconds)*time.Second).After(now) {
				continue
			}
			if e.CoveragePercent != nil && *e.CoveragePercent < 100 {
				return fleetv1alpha1.EvidencePartial
			}
			return fleetv1alpha1.EvidenceCurrent
		}
	}
	return fleetv1alpha1.EvidenceStale
}

// walkedMissing returns the objects of kinds that a stream's record is about or names among its resources, that the
// choice reaches by where they run (themselves where they are a cluster's object, and what records name for them), and
// that have no state in has: only a stream says that a subject exists.
func walkedMissing(records []fleetv1alpha1.HubEvidence, produced map[string][]configv1alpha1.OperationWhen,
	kinds []walkedKind, has map[walkedObject]fleetv1alpha1.EvidenceState,
	reaches func([]walkedObject, fleetv1alpha1.ObjectRef) bool) []fleetv1alpha1.ObjectRef {
	var out []fleetv1alpha1.ObjectRef
	seen := map[walkedObject]bool{}
	for _, e := range records {
		if len(produced[e.Type]) > 0 {
			continue
		}
		for _, o := range append([]fleetv1alpha1.ObjectRef{e.Subject}, e.Resources...) {
			k := walkedOf(o)
			if _, ok := has[k]; ok || seen[k] || !slices.Contains(kinds, walkedKind{k.group, k.kind}) {
				continue
			}
			where := namedFor(records, o)
			if o.Cluster != nil {
				where = append(where, k)
			}
			if reaches(where, o) {
				seen[k] = true
				out = append(out, o)
			}
		}
	}
	return out
}

// walkedTables reads each type's table from the schemas that its heartbeats declare, each distinct schema once, by the
// order of the heartbeats' names. A type whose schema can't be read has none.
func walkedTables(beats []fleetv1alpha1.CollectorHeartbeat) map[string]evidenceschema.Table {
	// The walk runs thousands of times over a few heartbeats: read the same schemas once.
	var key strings.Builder
	for _, h := range beats {
		for _, p := range h.Declaration.Produces {
			key.WriteString(h.Name + "\x00" + p.Type + "\x00" + ptr.Deref(p.Schema, "") + "\x00")
		}
	}
	tablesMu.Lock()
	defer tablesMu.Unlock()
	if t, ok := tablesRead[key.String()]; ok {
		return t
	}
	t := walkedTablesOf(beats)
	tablesRead[key.String()] = t
	return t
}

var (
	tablesMu   sync.Mutex
	tablesRead = map[string]map[string]evidenceschema.Table{}
)

func walkedTablesOf(beats []fleetv1alpha1.CollectorHeartbeat) map[string]evidenceschema.Table {
	sorted := slices.SortedFunc(slices.Values(beats), func(a, b fleetv1alpha1.CollectorHeartbeat) int {
		return strings.Compare(a.Name, b.Name)
	})
	schemas := map[string][][]byte{}
	for _, h := range sorted {
		for _, p := range h.Declaration.Produces {
			raw := []byte(ptr.Deref(p.Schema, ""))
			if len(raw) > 0 && !slices.ContainsFunc(schemas[p.Type], func(s []byte) bool { return bytes.Equal(s, raw) }) {
				schemas[p.Type] = append(schemas[p.Type], raw)
			}
		}
	}
	out := map[string]evidenceschema.Table{}
	for t, raw := range schemas {
		if table, err := evidenceschema.TableOf(raw, evidenceschema.MarksOf(t, raw...)); err == nil {
			out[t] = table
		}
	}
	return out
}

// walkedLists is what a type's row says of its title and lists: the record itself if it has fields, then each list
// that has some.
func walkedLists(t evidenceschema.Table) (*string, []fleetv1alpha1.EvidenceRowFields) {
	var title *string
	if t.Title != "" {
		title = ptr.To(t.Title)
	}
	var lists []fleetv1alpha1.EvidenceRowFields
	for j, l := range t.Lists {
		if len(l.Fields) == 0 {
			continue
		}
		rowFields := fleetv1alpha1.EvidenceRowFields{}
		if j > 0 {
			rowFields.Each = ptr.To(l.Path)
		}
		for _, f := range l.Fields {
			field := fleetv1alpha1.EvidenceRowField{Path: f.Path}
			if f.Title != "" {
				field.Title = ptr.To(f.Title)
			}
			rowFields.Fields = append(rowFields.Fields, field)
		}
		lists = append(lists, rowFields)
	}
	return title, lists
}

// walkedEntry is one entry of a list of a record: its number in the record, and the objects of the entries around it,
// the record's own first, with the numbers of their lists.
type walkedEntry struct {
	number int
	chain  []map[string]any
	lists  []int
}

// walkedEntries returns the entries of table's list in the record e, by decoding its data and following the lists
// down from the record itself.
func walkedEntries(e fleetv1alpha1.HubEvidence, table evidenceschema.Table, list int) []walkedEntry {
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(e.Data.Raw))
	dec.UseNumber()
	if len(e.Data.Raw) == 0 || dec.Decode(&root) != nil {
		return nil
	}
	var at func(j int) []walkedEntry
	at = func(j int) []walkedEntry {
		if j == 0 {
			return []walkedEntry{{chain: []map[string]any{root}, lists: []int{0}}}
		}
		l := table.Lists[j]
		var out []walkedEntry
		for _, parent := range at(l.Within) {
			for _, elem := range walkedArray(parent.chain[len(parent.chain)-1], l.Segs[len(table.Lists[l.Within].Segs):]) {
				if m, ok := elem.(map[string]any); ok {
					out = append(out, walkedEntry{number: len(out), chain: append(slices.Clone(parent.chain), m),
						lists: append(slices.Clone(parent.lists), j)})
				}
			}
		}
		return out
	}
	return at(list)
}

// walkedValue returns what lies at segs in obj.
func walkedValue(obj map[string]any, segs []string) (any, bool) {
	var v any = obj
	for _, s := range segs {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if v, ok = m[s]; !ok {
			return nil, false
		}
	}
	return v, true
}

func walkedArray(obj map[string]any, segs []string) []any {
	v, _ := walkedValue(obj, segs)
	a, _ := v.([]any)
	return a
}

// walkedData is the data and the counts of the row of an entry: the fields of each object around it, the entry's last,
// each in place, and how long the lists are that lie directly in each of them.
func walkedData(table evidenceschema.Table, we walkedEntry) (*runtime.RawExtension, map[string]int32) {
	data, counts := map[string]any{}, map[string]int32{}
	for k, j := range we.lists {
		l := table.Lists[j]
		for _, f := range l.Fields {
			v, ok := walkedValue(we.chain[k], f.Segs[len(l.Segs):])
			if !ok || v == nil {
				continue
			}
			into := data
			for _, s := range f.Segs[:len(f.Segs)-1] {
				next, ok := into[s].(map[string]any)
				if !ok {
					next = map[string]any{}
					into[s] = next
				}
				into = next
			}
			into[f.Segs[len(f.Segs)-1]] = v
		}
		for _, inner := range table.Lists {
			if inner.Within == j {
				counts[inner.Path] = int32(len(walkedArray(we.chain[k], inner.Segs[len(l.Segs):])))
			}
		}
	}
	var out *runtime.RawExtension
	if len(data) > 0 {
		raw, err := json.Marshal(data)
		if err != nil {
			panic(err)
		}
		out = &runtime.RawExtension{Raw: raw}
	}
	if len(counts) == 0 {
		counts = nil
	}
	return out, counts
}

// entriesOf returns the rows of the entries of the list each in the record e, which row describes, that the choice's
// resources reach.
func (w walker) entriesOf(e fleetv1alpha1.HubEvidence, row fleetv1alpha1.EvidenceRow, table evidenceschema.Table,
	each string) []fleetv1alpha1.EvidenceRow {
	j := slices.IndexFunc(table.Lists, func(l evidenceschema.List) bool { return l.Path == each })
	if j < 1 {
		return nil
	}
	var out []fleetv1alpha1.EvidenceRow
	for _, we := range walkedEntries(e, table, j) {
		r := row
		r.Name, r.Each = fmt.Sprintf("%s-%d", e.Name, we.number), ptr.To(each)
		var count *int32
		count, r.Resources = w.shown(w.entryRuns(e, table, we))
		r.ResourceCount = count
		if w.choosesResources() && *count == 0 || !w.matches(table, we) {
			continue
		}
		r.Data, r.Counts = walkedData(table, we)
		out = append(out, r)
	}
	return out
}

// entryRuns says where an entry runs: an entry that names an object by kind, namespace and name runs as the record's
// resource of that name, or else as those that share its namespace, or else as all of them; one that names none follows
// the entry around it, and the record itself has its own.
func (w walker) entryRuns(e fleetv1alpha1.HubEvidence, table evidenceschema.Table, we walkedEntry) []walkedObject {
	base := w.runs(e)
	for k := len(we.lists) - 1; k >= 1; k-- {
		text := func(key string) string { s, _ := we.chain[k][key].(string); return s }
		if !walkedNames(table.Lists[we.lists[k]]) || text(kindField) == "" || text(nameField) == "" {
			continue
		}
		var same, inNamespace []walkedObject
		for _, o := range base {
			if o.namespace == text("namespace") {
				inNamespace = append(inNamespace, o)
				if o.kind == text(kindField) && o.name == text(nameField) {
					same = append(same, o)
				}
			}
		}
		switch {
		case len(same) > 0:
			return same
		case len(inNamespace) > 0:
			return inNamespace
		}
		return base
	}
	return base
}

// walkedNames says whether the entries of l can name an object: whether they have a kind, a namespace and a name.
func walkedNames(l evidenceschema.List) bool {
	named := 0
	for _, f := range l.Fields {
		if len(f.Segs) == len(l.Segs)+1 && f.Form == evidenceschema.One &&
			slices.Contains([]string{kindField, namespaceField, nameField}, f.Segs[len(f.Segs)-1]) {
			named++
		}
	}
	return named == 3
}

// narrowsNamed says whether the choice gives a value for a resource.*, while the entries of its list, or those around
// them, can name objects of their own.
func (w walker) narrowsNamed(table evidenceschema.Table) bool {
	valued := false
	for name := range w.want {
		valued = valued || strings.HasPrefix(name, "resource.")
	}
	each := func(l evidenceschema.List) bool { return l.Path == w.want["each"] }
	for j := slices.IndexFunc(table.Lists, each); valued && j > 0; j = table.Lists[j].Within {
		if walkedNames(table.Lists[j]) {
			return true
		}
	}
	return false
}

// walkedJSON is v as JSON text, "" where there is no value: nothing, or an empty text.
func walkedJSON(v any) string {
	if v == nil || v == "" {
		return ""
	}
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// counted returns the rows of values that by asks for, out of the rows found of the type t: for each different set of
// the values of by's fields, the subjects that hold it, and how many different values each other field that holds one
// value has, of the list's own that aren't for -o wide. The most subjects come first, and then the least values.
func (w walker) counted(t string, table evidenceschema.Table,
	found []fleetv1alpha1.EvidenceRow) []fleetv1alpha1.EvidenceRow {
	type set struct {
		values   []string // of by's fields, as JSON
		data     map[string]any
		subjects map[walkedObject]bool
		others   map[string]map[string]bool // the different values of each other field, by its path
	}
	var others []evidenceschema.Field
	for _, l := range table.Lists {
		for _, f := range l.Fields {
			if l.Path == w.want["each"] && f.Form == evidenceschema.One && !f.Wide && !slices.Contains(w.by, f.Path) {
				others = append(others, f)
			}
		}
	}
	sets := map[string]*set{}
	for _, row := range found {
		held := map[string]any{}
		if row.Data != nil {
			dec := json.NewDecoder(bytes.NewReader(row.Data.Raw))
			dec.UseNumber()
			if err := dec.Decode(&held); err != nil {
				panic(err)
			}
		}
		s := &set{data: map[string]any{}, subjects: map[walkedObject]bool{}, others: map[string]map[string]bool{}}
		for _, path := range w.by {
			_, f, _, _ := walkedField(table, path)
			v, _ := walkedValue(held, f.Segs)
			text := walkedJSON(v)
			s.values = append(s.values, text)
			if text == "" {
				continue
			}
			into := s.data
			for _, seg := range f.Segs[:len(f.Segs)-1] {
				if into[seg] == nil {
					into[seg] = map[string]any{}
				}
				into = into[seg].(map[string]any)
			}
			into[f.Segs[len(f.Segs)-1]] = v
		}
		key := strings.Join(s.values, "\n") // JSON text holds no line break
		if sets[key] == nil {
			sets[key] = s
		}
		s = sets[key]
		s.subjects[walkedOf(*row.Subject)] = true
		for _, f := range others {
			if s.others[f.Path] == nil {
				s.others[f.Path] = map[string]bool{}
			}
			v, _ := walkedValue(held, f.Segs)
			if text := walkedJSON(v); text != "" {
				s.others[f.Path][text] = true
			}
		}
	}
	sorted := slices.SortedFunc(maps.Values(sets), func(a, b *set) int {
		return cmp.Or(len(b.subjects)-len(a.subjects), slices.Compare(a.values, b.values))
	})
	out := make([]fleetv1alpha1.EvidenceRow, 0, len(sorted))
	for _, s := range sorted {
		row := fleetv1alpha1.EvidenceRow{Type: t, SubjectCount: ptr.To(int32(len(s.subjects)))}
		if each := w.want["each"]; each != "" {
			row.Each = &each
		}
		for path, values := range s.others {
			if row.ValueCounts == nil {
				row.ValueCounts = map[string]int32{}
			}
			row.ValueCounts[path] = int32(len(values))
		}
		if len(s.data) > 0 {
			raw, err := json.Marshal(s.data)
			if err != nil {
				panic(err)
			}
			row.Data = &runtime.RawExtension{Raw: raw}
		}
		out = append(out, row)
	}
	return out
}

// walkedField finds the field that path names in table: the one of that path, or else the map or the list of pairs
// whose path is the longest that path starts with, and the key that follows it.
func walkedField(table evidenceschema.Table, path string) (list int, field evidenceschema.Field, key string, ok bool) {
	for j, l := range table.Lists {
		for _, f := range l.Fields {
			if f.Path == path {
				return j, f, "", true
			}
			if (f.Form == evidenceschema.Map || f.Form == evidenceschema.Pairs) && strings.HasPrefix(path, f.Path+".") &&
				(!ok || len(f.Path) > len(field.Path)) {
				list, field, key, ok = j, f, path[len(f.Path)+1:], true
			}
		}
	}
	return list, field, key, ok
}

// matches says whether the entry we holds every value and part that the choice asks for: a field matches data.<path>
// where one of its plain values is the value, by its JSON meaning, an empty value where it has no plain value at all,
// contains.<path> where one of its plain values holds the part, and != where it doesn't match.
func (w walker) matches(table evidenceschema.Table, we walkedEntry) bool {
	for _, r := range w.searches() {
		path, part := strings.CutPrefix(r.Field, "contains.")
		holds := walkedHasPart
		if !part {
			path, holds = strings.TrimPrefix(r.Field, "data."), walkedHolds
		}
		j, f, key, ok := walkedField(table, path)
		k := slices.Index(we.lists, j)
		if !ok || k < 0 {
			return false
		}
		v, _ := walkedValue(we.chain[k], f.Segs[len(table.Lists[j].Segs):])
		var values []any
		switch f.Form {
		case evidenceschema.One:
			values = []any{v}
		case evidenceschema.Many:
			values, _ = v.([]any)
		case evidenceschema.Map:
			if m, ok := v.(map[string]any); ok {
				if x, ok := m[key]; ok {
					values = []any{x}
				}
			}
		case evidenceschema.Pairs:
			pairs, _ := v.([]any)
			for _, p := range pairs {
				if p, ok := p.(map[string]any); ok && p["key"] == key {
					values = append(values, p["value"])
				}
			}
		}
		if holds(values, r.Value) == (r.Operator == selection.NotEquals) {
			return false
		}
	}
	return true
}

// walkedHolds says whether one of values is want, or, for an empty want, whether none is a plain value.
func walkedHolds(values []any, want string) bool {
	plain := false
	for _, x := range values {
		switch x := x.(type) {
		case string:
			plain = true
			if x == want {
				return true
			}
		case json.Number:
			plain = true
			got, err1 := x.Float64()
			n, err2 := strconv.ParseFloat(want, 64)
			if err1 == nil && err2 == nil && json.Valid([]byte(want)) && got == n {
				return true
			}
		case bool:
			plain = true
			if strconv.FormatBool(x) == want {
				return true
			}
		}
	}
	return want == "" && !plain
}

// walkedHasPart says whether one of the plain values holds part, where the letters a to z match in either case.
func walkedHasPart(values []any, part string) bool {
	fold := func(s string) string {
		b := []byte(s)
		for i, c := range b {
			if c >= 'A' && c <= 'Z' {
				b[i] = c - 'A' + 'a'
			}
		}
		return string(b)
	}
	return slices.ContainsFunc(values, func(x any) bool {
		text, ok := plainText(x)
		return ok && strings.Contains(fold(text), fold(part))
	})
}
