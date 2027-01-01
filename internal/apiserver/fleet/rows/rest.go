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
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/warning"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/registry"
	"github.com/bedag/vexplain/internal/evidenceschema"
)

// verbGet is the verb of the rights to a type and to its withheld fields.
const verbGet = "get"

// resource is EvidenceRow's resource.
var resource = schema.GroupResource{Group: fleetv1alpha1.SchemeGroupVersion.Group, Resource: "evidencerows"}

// storage serves EvidenceRow with get and list alone: nobody writes a row.
type storage struct {
	rows       *Rows
	authorizer authorizer.Authorizer
}

var (
	_ rest.Getter               = (*storage)(nil)
	_ rest.Lister               = (*storage)(nil)
	_ rest.Scoper               = (*storage)(nil)
	_ rest.ShortNamesProvider   = (*storage)(nil)
	_ rest.SingularNameProvider = (*storage)(nil)
)

func (*storage) New() runtime.Object { return &fleetv1alpha1.EvidenceRow{} }

func (*storage) NewList() runtime.Object { return &fleetv1alpha1.EvidenceRowList{} }

func (*storage) Destroy() {}

func (*storage) NamespaceScoped() bool { return false }

func (*storage) GetSingularName() string { return "evidencerow" }

func (*storage) ShortNames() []string { return []string{"er"} }

// Get returns the row of the type name, with its summary.
func (s *storage) Get(ctx context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	if may, err := s.may(ctx, name); err != nil || !may {
		return nil, cmp.Or(err, forbidden(name))
	}
	tx, err := s.rows.follower.wait(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	t, ok := s.rows.decl.of(name)
	if !ok {
		return nil, apierrors.NewNotFound(resource, name)
	}
	withheld, err := s.mayWithheld(ctx, name)
	if err != nil {
		return nil, err
	}
	return s.row(ctx, tx, choice{evidenceType: name, typ: t, withheld: withheld}, time.Now())
}

// List returns the overview, the row of each type that the caller may get, or, of one type, a row for each record that
// the field selector chooses and for each subject that has none, or, with by, a row for each value that they hold. All
// are chosen by where the subjects run.
func (s *storage) List(ctx context.Context, options *metainternalversion.ListOptions) (runtime.Object, error) {
	if options == nil {
		options = &metainternalversion.ListOptions{}
	}
	if options.LabelSelector != nil && !options.LabelSelector.Empty() {
		return nil, apierrors.NewBadRequest("evidence rows have no labels to choose them by")
	}
	selector := options.FieldSelector
	if selector == nil {
		selector = fields.Everything()
	}
	// The rows wait before the choice is read: until they have caught up, a type that a heartbeat has just declared
	// would be unknown, and a list right after a write would be refused instead of asked to try again.
	p := s.rows.follower.newPlace()
	defer p.leave()
	tx, err := s.rows.follower.waitAt(ctx, p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	c, err := choose(selector, s.rows.decl, func(t string) (bool, error) { return s.may(ctx, t) },
		func(t string) (bool, error) { return s.mayWithheld(ctx, t) })
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if c.evidenceType != "" {
		// The rows of a type's lists are read from tables that are made with its fields: wait for them, and answer
		// from the snapshot that holds them. It has a variable of its own, since a wait that is refused gives nil,
		// which the first snapshot's deferred rollback must never meet.
		_ = tx.Rollback()
		waitFor := []declared{c.typ} // and the types that name its subjects, whose rows its names are joined from
		for _, n := range c.namers {
			if n.name != c.typ.name {
				waitFor = append(waitFor, n)
			}
		}
		typed, err := s.rows.follower.waitAt(ctx, p, waitFor...)
		p.leave()
		if err != nil {
			return nil, err
		}
		defer func() { _ = typed.Rollback() }()
		list, err := answer(ctx, typed, c, s.rows.decl, now, options.Limit, options.Continue,
			bounds{rows: maxRows, bytes: s.rows.maxBytes})
		if err != nil {
			return nil, s.rows.follower.failed(err)
		}
		if options.Continue == "" && len(list.Items) == 0 && knowsNothing(*list.Summary) {
			warnKnowsNothing(ctx, selector)
		}
		if options.Continue == "" && (c.each != "" || len(c.data)+len(c.by) > 0) {
			warnCantSpeakFor(ctx, c.typ, *list.Summary)
		}
		return list, nil
	}
	p.leave()
	list := &fleetv1alpha1.EvidenceRowList{Items: []fleetv1alpha1.EvidenceRow{}}
	known := false
	for _, t := range s.rows.decl.types() {
		may, err := s.may(ctx, t)
		if err != nil {
			return nil, err
		}
		if !may {
			continue
		}
		c.evidenceType = t
		c.typ, _ = s.rows.decl.of(t)
		if c.withheld, err = s.mayWithheld(ctx, t); err != nil {
			return nil, err
		}
		row, err := s.row(ctx, tx, c, now)
		if err != nil {
			return nil, err
		}
		known = known || !knowsNothing(*row.Summary)
		list.Items = append(list.Items, *row)
	}
	if len(list.Items) == 0 {
		if may, err := s.may(ctx, ""); err != nil {
			return nil, err
		} else if may {
			return list, nil
		}
		warning.AddWarning(ctx, "", "the hub knows no evidence type that you may read: "+
			"the right to a type is get on evidencerows/<type>")
	} else if !known && !selector.Empty() {
		warnKnowsNothing(ctx, selector)
	}
	return list, nil
}

// knowsNothing says whether a summary counts no subject at all.
func knowsNothing(s fleetv1alpha1.EvidenceRowSummary) bool {
	return *s.Current+*s.Partial+*s.Stale+ptr.Deref(s.Missing, 0) == 0
}

// warnKnowsNothing warns that no subject or record of the hub is what selector chooses, which a misspelt namespace
// would otherwise show as a clean answer.
func warnKnowsNothing(ctx context.Context, selector fields.Selector) {
	warning.AddWarning(ctx, "", fmt.Sprintf("the hub knows nothing of %q: no subject and no record is what it chooses",
		selector))
}

// warnCantSpeakFor warns that a search of a type's entries or values leaves out the subjects that have no record, whose
// record is only partly there or can't be read, or is stale: it can only find what a record holds.
func warnCantSpeakFor(ctx context.Context, t declared, s fleetv1alpha1.EvidenceRowSummary) {
	var parts []string
	for _, p := range []struct {
		n    int32
		what string
	}{{ptr.Deref(s.Missing, 0), "have no such record (state=Missing lists them)"},
		{*s.Partial, "are covered only in part (state=Partial)"}, {*s.Stale, "are stale (state=Stale)"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", p.n, p.what))
		}
	}
	if len(parts) == 0 {
		return
	}
	kind := "subjects"
	if len(t.subjects) == 1 {
		kind = t.subjects[0].Kind + "s"
	}
	warning.AddWarning(ctx, "", fmt.Sprintf("this search can't speak for all %d %s: %s",
		*s.Current+*s.Partial+*s.Stale+ptr.Deref(s.Missing, 0), kind, strings.Join(parts, ", ")))
}

// row returns the row of c's type, as tx holds it at now: a summary of the subjects that c reaches.
func (s *storage) row(ctx context.Context, tx *sql.Tx, c choice, now time.Time) (*fleetv1alpha1.EvidenceRow, error) {
	c.page.summaryOnly = true
	r, err := reached(ctx, tx, c, s.rows.decl, now)
	if err != nil {
		return nil, s.rows.follower.failed(err)
	}
	title, lists := visible(c.typ.table, c.withheld).described()
	return &fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: c.evidenceType}, Type: c.evidenceType,
		Summary: &r.summary, Title: title, Lists: lists}, nil
}

// may says whether the caller may get the row of evidenceType, "" for every type. An error of the authorizer without
// an allow is an internal error, as the handler chain answers it, so that an outage never reads as a refusal.
func (s *storage) may(ctx context.Context, evidenceType string) (bool, error) {
	return s.authorize(ctx, evidenceType, "")
}

// mayWithheld says whether the caller may read the fields that evidenceType's schema withholds from models: get on
// evidencerows/withheld, named by the type.
func (s *storage) mayWithheld(ctx context.Context, evidenceType string) (bool, error) {
	return s.authorize(ctx, evidenceType, "withheld")
}

func (s *storage) authorize(ctx context.Context, evidenceType, subresource string) (bool, error) {
	if s.authorizer == nil {
		return true, nil
	}
	// As the handler chain asks: in the version that the request names, and also for a request without a user.
	user, _ := genericapirequest.UserFrom(ctx)
	version := fleetv1alpha1.SchemeGroupVersion.Version
	if info, ok := genericapirequest.RequestInfoFrom(ctx); ok {
		version = info.APIVersion
	}
	decision, _, err := s.authorizer.Authorize(ctx, authorizer.AttributesRecord{User: user, Verb: verbGet,
		APIGroup: resource.Group, APIVersion: version, Resource: resource.Resource, Subresource: subresource,
		Name: evidenceType, ResourceRequest: true})
	if decision != authorizer.DecisionAllow && err != nil {
		return false, apierrors.NewInternalError(err)
	}
	return decision == authorizer.DecisionAllow, nil
}

// forbidden is the refusal of a type, whether it exists or not.
func forbidden(evidenceType string) error {
	return apierrors.NewForbidden(resource, evidenceType,
		fmt.Errorf("reading a type takes get on evidencerows/%s", evidenceType))
}

// table is kubectl's table of the rows of types.
var table = registry.NewTableConvertor([]registry.Column{
	{Definition: registry.StringColumn("Each", "The lists of the type's entries that each takes, or - for a type without "+
		"a schema."), Cell: func(obj runtime.Object, _ time.Time) any {
		var each []string
		for _, l := range obj.(*fleetv1alpha1.EvidenceRow).Lists {
			if l.Each != nil {
				each = append(each, *l.Each)
			}
		}
		if len(each) == 0 {
			return "-"
		}
		return strings.Join(each, ",")
	}},
	{Definition: count("Subjects", "The subjects that the type could be about."),
		Cell: func(obj runtime.Object, _ time.Time) any {
			s := summaryOf(obj)
			return ptr.Deref(s.Current, 0) + ptr.Deref(s.Partial, 0) + ptr.Deref(s.Stale, 0) + ptr.Deref(s.Missing, 0)
		}},
	{Definition: count("Current", "The subjects whose records are all current."),
		Cell: func(obj runtime.Object, _ time.Time) any { return ptr.Deref(summaryOf(obj).Current, 0) }},
	{Definition: count("Partial", "The subjects whose worst record is partial."),
		Cell: func(obj runtime.Object, _ time.Time) any { return ptr.Deref(summaryOf(obj).Partial, 0) }},
	{Definition: count("Stale", "The subjects whose worst record is stale."),
		Cell: func(obj runtime.Object, _ time.Time) any { return ptr.Deref(summaryOf(obj).Stale, 0) }},
	{Definition: registry.StringColumn("Missing", "The subjects without a record; - where nothing can be missing."),
		Cell: func(obj runtime.Object, _ time.Time) any {
			if m := summaryOf(obj).Missing; m != nil {
				return strconv.Itoa(int(*m))
			}
			return "-"
		}},
})

// recordColumns are the columns of the rows of one type's records, and of its entries.
var recordColumns = []registry.Column{
	{Definition: registry.StringColumn("Subject", "What the record is about, or what has none."),
		Cell: func(obj runtime.Object, _ time.Time) any {
			row := obj.(*fleetv1alpha1.EvidenceRow)
			s := row.Subject
			if s == nil {
				return nil
			}
			// The name, and the digest cut to its first 12 digits, as docker and git show one.
			if algorithm, digest, ok := strings.Cut(s.Name, ":"); ok && algorithm == "sha256" && row.SubjectName != nil {
				return *row.SubjectName + "@" + algorithm + ":" + digest[:min(len(digest), 12)]
			}
			return registry.SubjectCell(s.Group, s.Kind, s.Namespace, s.Name)
		}},
	{Definition: registry.StringColumn("Resources", "Where the subject runs, as cluster/namespace/Kind/name, and how "+
		"many more."), Cell: func(obj runtime.Object, _ time.Time) any {
		return resourcesCell(obj.(*fleetv1alpha1.EvidenceRow))
	}},
	{Definition: registry.StringColumn("State", "How far the record can be relied on, or Missing."),
		Cell: func(obj runtime.Object, _ time.Time) any {
			return string(ptr.Deref(obj.(*fleetv1alpha1.EvidenceRow).State, ""))
		}},
	{Definition: priority(registry.StringColumn("Coverage", "How much of the subject the record covers.")),
		Cell: func(obj runtime.Object, _ time.Time) any {
			return registry.CoverageCell(obj.(*fleetv1alpha1.EvidenceRow).CoveragePercent)
		}},
	{Definition: priority(registry.StringColumn("Age", "How long ago the record was made.")),
		Cell: func(obj runtime.Object, now time.Time) any {
			if t := obj.(*fleetv1alpha1.EvidenceRow).Time; t != nil {
				return registry.AgeCell(t.Time, now)
			}
			return nil
		}},
}

// priority marks a column that kubectl shows with -o wide alone.
func priority(c metav1.TableColumnDefinition) metav1.TableColumnDefinition {
	c.Priority = 1
	return c
}

// resourcesCell writes the first resource as cluster/namespace/Kind/name, and how many more the row counts.
func resourcesCell(row *fleetv1alpha1.EvidenceRow) any {
	if len(row.Resources) == 0 {
		return nil
	}
	r := row.Resources[0]
	var parts []string
	for _, p := range []string{ptr.Deref(r.Cluster, ""), ptr.Deref(r.Namespace, ""), r.Kind, r.Name} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	cell := strings.Join(parts, "/")
	if more := ptr.Deref(row.ResourceCount, 0) - 1; more > 0 {
		cell += fmt.Sprintf(" +%d", more)
	}
	return cell
}

func (s *storage) ConvertToTable(ctx context.Context, object, options runtime.Object) (*metav1.Table, error) {
	if l, ok := object.(*fleetv1alpha1.EvidenceRowList); ok && l.Summary != nil {
		if columns := s.valueColumns(ctx); columns != nil {
			return registry.NewTableConvertor(columns).ConvertToTable(ctx, object, options)
		}
		extra, err := s.fieldColumns(ctx, l)
		if err != nil {
			return nil, err
		}
		tbl, err := registry.NewTableConvertor(append(slices.Clone(recordColumns), extra...)).
			ConvertToTable(ctx, object, options)
		if err == nil && len(l.Items) == 0 && l.Continue != "" {
			// An empty page can't tell the entry's columns, and kubectl takes a page without any as having the last
			// page's, so that the pages print as one table.
			tbl.ColumnDefinitions = nil
		}
		return tbl, err
	}
	return table.ConvertToTable(ctx, object, options)
}

// valueColumns returns the columns of a list of counted values: the subjects, the fields counted by, in the order of
// their paths, as the choice keeps them, and the counts of the others; nil for any other list. They are read from the
// request's selector, so that every page has the same, also one without a row.
func (s *storage) valueColumns(ctx context.Context) []registry.Column {
	info, ok := genericapirequest.RequestInfoFrom(ctx)
	if !ok {
		return nil
	}
	selector, err := fields.ParseSelector(info.FieldSelector)
	if err != nil {
		return nil
	}
	var evidenceType string
	var by []string
	for _, r := range selector.Requirements() {
		switch r.Field {
		case fieldType:
			evidenceType = r.Value
		case fieldBy:
			by = append(by, r.Value)
		}
	}
	if len(by) == 0 {
		return nil
	}
	slices.Sort(by)
	d, _ := s.rows.decl.of(evidenceType)
	var shown []evidenceschema.Field
	for _, path := range by {
		if w, ok := fieldAt(d.table, path); ok {
			shown = append(shown, d.table.Lists[w.list].Fields[w.field])
		}
	}
	subjects := registry.Column{Definition: count("Subjects", "The subjects that hold the value."),
		Cell: func(obj runtime.Object, _ time.Time) any {
			return ptr.Deref(obj.(*fleetv1alpha1.EvidenceRow).SubjectCount, 0)
		}}
	values := registry.Column{Definition: registry.StringColumn("Values", "How many different values the list's other "+
		"fields have."), Cell: func(obj runtime.Object, _ time.Time) any {
		counts := obj.(*fleetv1alpha1.EvidenceRow).ValueCounts
		parts := make([]string, 0, len(counts))
		for _, path := range slices.Sorted(maps.Keys(counts)) {
			parts = append(parts, fmt.Sprintf("%s=%d", path, counts[path]))
		}
		if len(parts) == 0 {
			return nil
		}
		return strings.Join(parts, ",")
	}}
	counted := columnsOf(shown, "Name", subjects.Definition.Name, values.Definition.Name)
	for i := range counted {
		counted[i].Definition.Priority = 0 // what was asked for shows without -o wide
	}
	return append(append([]registry.Column{subjects}, counted...), values)
}

// count describes a column of numbers.
func count(name, description string) metav1.TableColumnDefinition {
	return metav1.TableColumnDefinition{Name: name, Type: "integer", Description: description}
}

// summaryOf returns the summary of the row obj; an empty one where it has none.
func summaryOf(obj runtime.Object) fleetv1alpha1.EvidenceRowSummary {
	return ptr.Deref(obj.(*fleetv1alpha1.EvidenceRow).Summary, fleetv1alpha1.EvidenceRowSummary{})
}

// fieldColumns returns the columns of a list of entries: the fields of the list and of the lists that it lies in, the
// record's first, each as the table says, which the first row names; none for any other list. The columns are the
// type's, so that every page of an answer has the same.
func (s *storage) fieldColumns(ctx context.Context, l *fleetv1alpha1.EvidenceRowList) ([]registry.Column, error) {
	if len(l.Items) == 0 || l.Items[0].Each == nil {
		return nil, nil
	}
	d, _ := s.rows.decl.of(l.Items[0].Type)
	withheld, err := s.mayWithheld(ctx, l.Items[0].Type)
	if err != nil {
		return nil, err
	}
	v := visible(d.table, withheld)
	j := slices.IndexFunc(d.table.Lists, func(list evidenceschema.List) bool { return list.Path == *l.Items[0].Each })
	if j < 1 {
		return nil, nil
	}
	var shown []evidenceschema.Field
	for ; j >= 0; j = d.table.Lists[j].Within {
		var own []evidenceschema.Field
		for i, f := range d.table.Lists[j].Fields {
			if v.field(j, i) {
				own = append(own, f)
			}
		}
		shown = append(own, shown...)
	}
	return columnsOf(shown, "Name", "Subject", "Resources", "State", "Coverage", "Age"), nil
}

// columnsOf returns a column for each of shown, which holds what a row's data has there. fixed are the names of the
// table's other columns.
func columnsOf(shown []evidenceschema.Field, fixed ...string) []registry.Column {
	// Two columns with one title show their paths, and so does one that clashes with a fixed column; kubectl writes the
	// headers in capitals, so the case doesn't tell titles apart.
	titles := map[string]int{}
	for _, name := range fixed {
		titles[strings.ToUpper(name)]++
	}
	for _, f := range shown {
		titles[strings.ToUpper(f.Title)]++
	}
	var lastRow *fleetv1alpha1.EvidenceRow
	var lastData map[string]any
	dataOf := func(obj runtime.Object) map[string]any {
		row := obj.(*fleetv1alpha1.EvidenceRow)
		if row != lastRow {
			lastRow, lastData = row, nil
			if row.Data != nil {
				dec := json.NewDecoder(bytes.NewReader(row.Data.Raw))
				dec.UseNumber()
				if dec.Decode(&lastData) != nil {
					lastData = nil
				}
			}
		}
		return lastData
	}
	columns := make([]registry.Column, 0, len(shown))
	for _, f := range shown {
		name := f.Path
		if f.Title != "" && titles[strings.ToUpper(f.Title)] == 1 {
			name = f.Title
		}
		def := registry.StringColumn(name, "The field "+f.Path+".")
		if f.Form != evidenceschema.One && f.Form != evidenceschema.JSON || f.Wide {
			def = priority(def)
		}
		columns = append(columns, registry.Column{Definition: def, Cell: func(obj runtime.Object, _ time.Time) any {
			var v any = dataOf(obj)
			for _, seg := range f.Segs {
				m, ok := v.(map[string]any)
				if !ok {
					return nil
				}
				v = m[seg]
			}
			return cellOf(f.Form, v)
		}})
	}
	return columns
}

// cellOf writes a field's value for a table: a single value as it is, the values of a list with commas between, a map
// or a list of pairs as key=value with commas between, and anything else as JSON. nil: nothing there.
func cellOf(form evidenceschema.Form, v any) any {
	plain := func(v any) string {
		switch v := v.(type) {
		case string:
			return v
		case json.Number:
			return v.String()
		}
		raw, _ := json.Marshal(v) // what was decoded from JSON encodes
		return string(raw)
	}
	switch v := v.(type) {
	case nil:
		return nil
	case []any:
		parts := make([]string, 0, len(v))
		for _, e := range v {
			if m, ok := e.(map[string]any); ok && form == evidenceschema.Pairs {
				parts = append(parts, plain(m["key"])+"="+plain(m["value"]))
			} else {
				parts = append(parts, plain(e))
			}
		}
		if form == evidenceschema.JSON {
			return plain(v)
		}
		return strings.Join(parts, ",")
	case map[string]any:
		if form != evidenceschema.Map {
			return plain(v)
		}
		parts := make([]string, 0, len(v))
		for _, k := range slices.Sorted(maps.Keys(v)) {
			parts = append(parts, k+"="+plain(v[k]))
		}
		return strings.Join(parts, ",")
	}
	return plain(v)
}
