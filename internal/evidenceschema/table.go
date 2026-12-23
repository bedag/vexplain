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

package evidenceschema

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Table says how the data of one type reads as tables.
type Table struct {
	Title string // the schema's own title; "" without one
	Lists []List // the record itself first, then each list of objects, each before those that lie inside it
	// SubjectName is the path of the field of the record itself, One or Many, that the schema marks as what people call
	// the record's subject; "" without one. A field that is withheld, a detail, or inside a list never is.
	SubjectName string
}

// List is the record itself or a list of objects in it, with the fields that lie directly in it.
type List struct {
	Path   string   // "" for the record itself, else such as platforms.catalogerFailures
	Segs   []string // the names that Path joins, from the root of the data; a name may hold a dot
	Within int      // the index in Lists of what the list lies in; -1 for the record itself
	Fields []Field  // its own columns, in the schema's order
	// Withheld: the list lies in a field that the schema withholds from models, so its length and its entries are too.
	Withheld bool
}

// Field is one column.
type Field struct {
	Path     string   // from the root of the data, such as packages.name
	Segs     []string // the names that Path joins
	Title    string   // "" without one
	Form     Form
	Wide     bool
	Withheld bool
}

// Form says how a field's values are written.
type Form string

const (
	One   Form = "One"   // one value
	Many  Form = "Many"  // a list of plain values
	Map   Form = "Map"   // plain values by a key: an object with additionalProperties
	Pairs Form = "Pairs" // the same, written as a list of objects with the fields key and value alone
	JSON  Form = "JSON"  // what the reading can't follow
)

// MaxFields bounds the fields of a type, over all its lists: SQLite takes 2,000 columns.
const MaxFields = 1000

// maxNodes bounds what the reader expands from one schema: a field costs up to two nodes, its $ref and the definition,
// and the objects around add some, so 4 times MaxFields reads any table that fits and stops a $ref that fans out.
const maxNodes = 4 * MaxFields

const (
	refKeyword   = "$ref"
	itemsKeyword = "items"
	typeObject   = "object"
	typeArray    = "array"
	typeString   = "string"
)

// WideKeyword is the keyword of a field's schema that shows its column with -o wide alone.
const WideKeyword = "x-vexplain-wide"

// SubjectNameKeyword is the keyword of a field's schema that says the field holds what people call
// the record's subject.
const SubjectNameKeyword = "x-vexplain-subject-name"

var (
	errNoSchema    = errors.New("it declares no schema")
	errNotJSON     = errors.New("its schema isn't valid JSON")
	errMarks       = errors.New("a mark in its schema can't be placed")
	errNotAnObject = errors.New("its schema doesn't describe an object")
	errNoProps     = errors.New("its schema names no properties")
)

// TableOf reads the schemas that a type's collectors declare, together. Its error says to the type's author why the
// type has no table.
func TableOf(schemas [][]byte, marks Marks) (Table, error) {
	if len(schemas) == 0 {
		return Table{}, errNoSchema
	}
	var t Table
	var root *node
	var anObject bool
	for _, raw := range schemas {
		doc, err := decodeOrdered(raw)
		if err != nil {
			return Table{}, errNotJSON
		}
		title, _ := asMap(doc)["title"].(string)
		t.Title = cmp.Or(t.Title, title)
		anObject = anObject || typeOf(asMap(doc)) == typeObject
		rd := &reader{refs: NewRefs(asMap(doc))}
		read := rd.read(doc)
		if rd.nodes > maxNodes {
			return Table{}, fmt.Errorf("it has more than %d fields, and a table takes %d", MaxFields, MaxFields)
		}
		if root == nil {
			root = read
		} else {
			root = merge(root, read)
		}
	}
	if slices.Contains(marks.Withheld, "") {
		return Table{}, errMarks
	}
	if root.kind != object {
		if anObject {
			return Table{}, errNoProps
		}
		return Table{}, errNotAnObject
	}
	f := &flattener{withheld: places(marks.Withheld), details: places(marks.Details), t: &t}
	f.list(root, nil, "", -1)
	if n := f.fields; n > MaxFields {
		return Table{}, fmt.Errorf("it has %d fields, and a table takes %d", n, MaxFields)
	}
	// A selector and each name a place by its path, so two places of one path would read as one.
	lists, fields := map[string]bool{}, map[string]bool{}
	for _, l := range t.Lists {
		if lists[l.Path] {
			return Table{}, fmt.Errorf("two lists have the path %q", l.Path)
		}
		lists[l.Path] = true
		for _, f := range l.Fields {
			if fields[f.Path] {
				return Table{}, fmt.Errorf("two fields have the path %q", f.Path)
			}
			fields[f.Path] = true
		}
	}
	return t, nil
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// orderKey holds, in an object that decodeOrdered read, the order of its keys.
const orderKey = "\x00order"

// decodeOrdered reads raw as encoding/json does into maps and slices, and keeps the order of each object's keys under
// orderKey, which a map loses.
func decodeOrdered(raw []byte) (any, error) {
	if KeyTwice(raw) {
		return nil, errNotJSON
	}
	return decodeValue(json.NewDecoder(bytes.NewReader(raw)))
}

func decodeValue(dec *json.Decoder) (any, error) {
	token, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		m, keys := map[string]any{}, []string{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if m[key.(string)], err = decodeValue(dec); err != nil {
				return nil, err
			}
			keys = append(keys, key.(string))
		}
		m[orderKey] = keys
		_, err := dec.Token()
		return m, err
	case json.Delim('['):
		list := []any{}
		for dec.More() {
			v, err := decodeValue(dec)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := dec.Token()
		return list, err
	}
	return token, nil
}

type kind int

const (
	leaf kind = iota
	object
	list // a list of objects
)

// node is a schema as it reads: a column, an object's fields, or the fields of a list of objects.
type node struct {
	kind  kind
	form  Form // of a leaf
	title string
	wide  bool
	named bool // the field names the record's subject
	names []string
	kids  map[string]*node
}

func leafOf(m map[string]any, form Form) *node {
	title, _ := m["title"].(string)
	return &node{kind: leaf, form: form, title: title, wide: m[WideKeyword] == true,
		named: m[SubjectNameKeyword] == true}
}

type reader struct {
	refs  *Refs
	nodes int
}

// notRead lists the keywords that make a field one that the reading can't follow.
var notRead = []string{"oneOf", "anyOf", "allOf", "not", "if", "then", "else"}

func (r *reader) read(v any) *node {
	if r.nodes++; r.nodes > maxNodes {
		return leafOf(nil, JSON)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return leafOf(nil, JSON)
	}
	if ref, ok := m[refKeyword]; ok {
		out := leafOf(m, JSON) // a reference that Follow refuses, or that comes round
		_, _ = Follow(r.refs, ref, func(_ string, def any, _ string) (struct{}, error) {
			d, ok := def.(map[string]any)
			if !ok {
				return struct{}{}, nil
			}
			merged := make(map[string]any, len(d)+len(m))
			maps.Copy(merged, d)
			for k, v := range m { // the field's own keywords count before its definition's
				if k != refKeyword {
					merged[k] = v
				}
			}
			out = r.read(merged)
			return struct{}{}, nil
		})
		return out
	}
	if slices.ContainsFunc(notRead, func(k string) bool { _, has := m[k]; return has }) {
		return leafOf(m, JSON)
	}
	switch typeOf(m) {
	case "plain":
		return leafOf(m, One)
	case typeObject:
		return r.object(m)
	case typeArray:
		return r.array(m)
	}
	return leafOf(m, JSON)
}

// typeOf returns plain, object or array for a schema that says so, with null allowed beside, and "" for any other.
func typeOf(m map[string]any) string {
	var types []string
	switch t := m["type"].(type) {
	case string:
		types = []string{t}
	case []any:
		for _, e := range t {
			if s, _ := e.(string); s != "null" {
				types = append(types, s)
			}
		}
	case nil:
		for _, k := range []struct{ keyword, typ string }{
			{"enum", typeString}, {"const", typeString}, {"properties", typeObject}, {itemsKeyword, typeArray},
		} {
			if _, has := m[k.keyword]; has {
				types = []string{k.typ}
				break
			}
		}
	}
	if len(types) == 0 {
		return ""
	}
	if slices.ContainsFunc(types, func(t string) bool { return t == typeObject || t == typeArray }) {
		if len(types) == 1 {
			return types[0]
		}
		return ""
	}
	for _, t := range types {
		if !slices.Contains([]string{"string", "number", "integer", "boolean"}, t) {
			return ""
		}
	}
	return "plain"
}

func (r *reader) object(m map[string]any) *node {
	props := asMap(m["properties"])
	// A pattern can cover a declared property too, which a column can't tell apart: read the object as JSON.
	if _, has := m["patternProperties"]; has {
		return leafOf(m, JSON)
	}
	if len(props) <= 1 { // orderKey alone
		if values, ok := m["additionalProperties"].(map[string]any); ok {
			if v := r.read(values); v.kind == leaf && v.form == One {
				return leafOf(m, Map)
			}
		}
		return leafOf(m, JSON)
	}
	n := leafOf(m, JSON)
	n.kind, n.kids = object, map[string]*node{}
	for _, name := range props[orderKey].([]string) {
		n.names = append(n.names, name)
		n.kids[name] = r.read(props[name])
	}
	return n
}

func (r *reader) array(m map[string]any) *node {
	items, ok := m[itemsKeyword].(map[string]any)
	if !ok {
		return leafOf(m, JSON)
	}
	it := r.read(items)
	switch {
	case it.kind == leaf && it.form == One:
		return leafOf(m, Many)
	case it.kind != object:
		return leafOf(m, JSON)
	case len(it.names) == 2 && it.kids["key"] != nil && it.kids["value"] != nil &&
		it.kids["key"].form == One && it.kids["value"].form == One &&
		it.kids["key"].kind == leaf && it.kids["value"].kind == leaf:
		return leafOf(m, Pairs)
	}
	n := leafOf(m, JSON)
	n.kind, n.names, n.kids = list, it.names, it.kids
	return n
}

// merge reads two nodes of one path as one: what differs between them is JSON, and what only one has is kept.
func merge(a, b *node) *node {
	out := &node{kind: a.kind, form: a.form, title: cmp.Or(a.title, b.title), wide: a.wide || b.wide,
		named: a.named || b.named}
	switch {
	case a.kind != b.kind || a.kind == leaf && a.form != b.form:
		out.kind, out.form, out.names, out.kids = leaf, JSON, nil, nil
	case a.kind != leaf:
		out.kids = map[string]*node{}
		for _, name := range append(slices.Clone(a.names), b.names...) {
			if _, done := out.kids[name]; done {
				continue
			}
			out.names = append(out.names, name)
			switch x, y := a.kids[name], b.kids[name]; {
			case x == nil:
				out.kids[name] = y
			case y == nil:
				out.kids[name] = x
			default:
				out.kids[name] = merge(x, y)
			}
		}
	}
	return out
}

// places turns JSON pointers into paths of names, without the * of each element or member.
func places(pointers []string) [][]string {
	out := make([][]string, 0, len(pointers))
	for _, p := range pointers {
		var segs []string
		for s := range strings.SplitSeq(strings.TrimPrefix(p, "/"), "/") {
			if s != "*" && s != "" {
				segs = append(segs, unescape.Replace(s))
			}
		}
		out = append(out, segs)
	}
	return out
}

// touches says whether a path lies at, inside or around one of the places: a column takes the marks of all inside it.
func touches(places [][]string, path []string) bool {
	return slices.ContainsFunc(places, func(p []string) bool {
		n := min(len(p), len(path))
		return slices.Equal(p[:n], path[:n])
	})
}

// inside says whether path lies at or inside one of the places, which a list inside a withheld field does.
func inside(places [][]string, path []string) bool {
	return slices.ContainsFunc(places, func(p []string) bool {
		return len(p) > 0 && len(p) <= len(path) && slices.Equal(p, path[:len(p)])
	})
}

type flattener struct {
	withheld, details [][]string
	t                 *Table
	fields            int
}

// list adds the list of n, whose fields lie under segs, and then the lists inside it.
func (f *flattener) list(n *node, segs []string, path string, within int) {
	idx := len(f.t.Lists)
	f.t.Lists = append(f.t.Lists, List{Path: path, Segs: segs, Within: within, Withheld: inside(f.withheld, segs)})
	f.fieldsOf(n, segs, idx)
	// A list that only details fill has nothing to ask for with each; the record itself stays.
	if within >= 0 && len(f.t.Lists[idx].Fields) == 0 && len(f.t.Lists) == idx+1 {
		f.t.Lists = f.t.Lists[:idx]
	}
}

func (f *flattener) fieldsOf(n *node, segs []string, idx int) {
	for _, name := range n.names {
		c, at := n.kids[name], append(slices.Clone(segs), name)
		switch path := strings.Join(at, "."); {
		case c.kind == object:
			f.fieldsOf(c, at, idx)
		case c.kind == list:
			f.list(c, at, path, idx)
		case touches(f.details, at):
		default:
			f.fields++
			if c.named && idx == 0 && f.t.SubjectName == "" && !touches(f.withheld, at) &&
				(c.form == One || c.form == Many) {
				f.t.SubjectName = path
			}
			l := &f.t.Lists[idx]
			l.Fields = append(l.Fields, Field{
				Path: path, Segs: at, Title: c.title, Form: c.form, Wide: c.wide, Withheld: touches(f.withheld, at),
			})
		}
	}
}
