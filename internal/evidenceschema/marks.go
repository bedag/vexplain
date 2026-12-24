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

// Package evidenceschema reads what a type's JSON Schema marks, as vexplain-mcp does: the hub, the agent and the rows
// read a schema alike.
package evidenceschema

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

// WithheldKeyword is the keyword of a type's schema that marks a field, with true, whose values are never shown to a
// model, such as the labels and annotations that name a workload's owner.
const WithheldKeyword = "x-vexplain-withheld"

// DetailKeyword is the keyword of a type's schema that marks a field, with true, as a detail: a bulky field that rules
// and matchers read and a model doesn't need, such as the documents of an SBOM. The hub keeps it, and the triage plane
// reads records without it.
const DetailKeyword = "x-vexplain-detail"

// Marks holds the JSON pointers of the fields that a schema marks, * for every element or member; "" is all the data.
type Marks struct{ Withheld, Details []string }

// MarksIn returns what the JSON Schema schema marks.
func MarksIn(schema []byte) Marks {
	return Marks{Withheld: markedIn(schema, WithheldKeyword), Details: detailsIn(schema)}
}

// MarksOf returns what the given schemas of a type mark together, and the SDK's own schema of it, if it has one.
func MarksOf(evidenceType string, schemas ...[]byte) Marks {
	var m Marks
	if raw, ok := sdkevidence.Schema(evidenceType); ok {
		m = MarksIn(raw)
	}
	parts := make([]Marks, len(schemas))
	for i, s := range schemas {
		parts[i] = MarksIn(s)
	}
	return m.Union(parts...)
}

// Union returns what m and the others mark together, each pointer once, sorted.
func (m Marks) Union(others ...Marks) Marks {
	withheld, details := slices.Clone(m.Withheld), slices.Clone(m.Details)
	for _, o := range others {
		withheld = append(withheld, o.Withheld...)
		details = append(details, o.Details...)
	}
	slices.Sort(withheld)
	slices.Sort(details)
	return Marks{Withheld: slices.Compact(withheld), Details: slices.Compact(details)}
}

// InEntries returns the pointers into the data as pointers into an entry of its list each: "" alone, all of the entry,
// where one names the data, the list or a whole entry. One that names an entry by its index is taken to name every entry,
// so that a field is withheld once too often and never once too rarely.
func InEntries(pointers []string, each string) []string {
	var inside []string
	for _, p := range pointers {
		segments := strings.Split(p, "/") // the first is empty: a pointer starts with a slash
		switch {
		case len(segments) == 1 || segments[0] != "":
			return []string{""} // the whole data, or a pointer that doesn't parse
		case segments[1] != "*" && unescape.Replace(segments[1]) != each:
			continue
		case len(segments) <= 3:
			return []string{""} // the list itself, or a whole entry of it
		}
		inside = append(inside, "/"+strings.Join(segments[3:], "/"))
	}
	return inside
}

// detailsIn returns the pointers of the fields that the JSON Schema raw marks with DetailKeyword, found as the withheld
// ones are. A detail mark that can't be placed marks nothing, where a withheld one withholds all: a detail is left out
// for its size alone, and a record that keeps it is only larger.
func detailsIn(raw []byte) []string {
	details := markedIn(raw, DetailKeyword)
	if slices.Contains(details, "") {
		return nil
	}
	return details
}

// maxPointers bounds the pointers that one schema marks: marks that references fan out beyond it can't be placed.
const maxPointers = 1024

// errUnfollowed is the walk's error for a part of a schema that it can't follow for sure.
var errUnfollowed = errors.New("the walk can't follow this part of the schema")

// markedIn returns the pointers of the fields that the JSON Schema raw, as its producer declared it, marks with the
// keyword, with * for every element of an array and every member of an object. It returns "", the whole data, when raw
// doesn't read or holds a key twice in an object, when the walk meets what it can't follow for sure, and when a mark is
// one the walk didn't reach: a withheld mark that can't be placed withholds all. A schema without any mark gives none.
// The walk resolves references as 2020-12 does, so a schema that marks a field and that its root doesn't declare in
// exactly that dialect, or that holds $schema or an id below its root, gives "" too.
func markedIn(raw []byte, keyword string) []string {
	var doc any
	if KeyTwice(raw) || json.Unmarshal(raw, &doc) != nil {
		return []string{""}
	}
	marks := countMarks(doc, keyword)
	if marks == 0 {
		return nil
	}
	root, _ := doc.(map[string]any)
	if root["$schema"] != dialect || slices.ContainsFunc(slices.Collect(maps.Values(root)), rebases) {
		return []string{""}
	}
	w := &walker{keyword: keyword, refs: NewRefs(root), done: map[string][]string{}, reached: map[string]bool{}}
	out, err := w.schema(doc, "")
	if err != nil || len(w.reached) < marks || slices.Contains(out, "") {
		return []string{""}
	}
	return out
}

// walker walks a declared schema from its root for the marks of its keyword, and follows its references into the
// root's $defs alone.
type walker struct {
	keyword string
	refs    *Refs
	// done holds a definition's pointers, relative to where it is referenced, once walked: a definition is walked once.
	done map[string][]string
	// reached holds where in the declared schema each mark that the walk reached is.
	reached map[string]bool
}

// beside gives, by keyword, where the schemas of a keyword apply, relative to where the schema that holds it does; *
// for every element or member.
var beside = map[string]string{
	"additionalProperties": "/*", "unevaluatedProperties": "/*", itemsKeyword: "/*", "additionalItems": "/*",
	"unevaluatedItems": "/*", "contains": "/*", "not": "", "if": "", "then": "", "else": "",
}

// lists gives, by keyword whose value is an array of schemas, where they apply.
var lists = map[string]string{itemsKeyword: "/*", "prefixItems": "/*", "allOf": "", "anyOf": "", "oneOf": ""}

// byName gives, by keyword whose value is an object of schemas, where they apply; a property's under its name.
var byName = map[string]string{"patternProperties": "/*", "dependentSchemas": ""}

// sub is a schema that a keyword holds: where it applies, relative to its holder, and where it is in the schema.
type sub struct {
	prefix, at string
	schema     any
}

// schema returns the pointers, relative to the data that v describes, of the fields that v marks. at is where v is in
// the declared schema.
func (w *walker) schema(v any, at string) ([]string, error) {
	node, ok := v.(map[string]any)
	if !ok {
		if holds(v, w.keyword) {
			return nil, errUnfollowed // neither a schema object nor a boolean, yet it holds a mark or a reference
		}
		return nil, nil
	}
	var out, refs []string
	var subs []sub
	for key, value := range node {
		applied, isApplicator := subsOf(key, value, at)
		switch {
		case key == w.keyword:
			if value != true {
				return nil, errUnfollowed
			}
			w.reached[at] = true
			out = append(out, "")
		case key == refKeyword:
			var err error
			if refs, err = w.ref(value); err != nil {
				return nil, err
			}
		case isApplicator:
			subs = append(subs, applied...)
		case key == "$defs" || key == "definitions":
			// Definitions apply only where a reference names them; a mark that none reaches can't be placed.
		case key == "$id" && at != "", key == "$dynamicRef", key == "$recursiveRef", holds(value, w.keyword):
			// An $id below the root changes what a local reference names, a dynamic reference is told at run time, and
			// another keyword's schemas are ones the walk doesn't apply.
			return nil, errUnfollowed
		}
	}
	out = append(out, refs...)
	for _, s := range subs {
		if len(out) > maxPointers {
			return nil, errUnfollowed
		}
		pointers, err := w.schema(s.schema, s.at)
		if err != nil {
			return nil, err
		}
		for _, p := range pointers {
			out = append(out, s.prefix+p)
		}
	}
	if len(out) > maxPointers {
		return nil, errUnfollowed
	}
	return out, nil
}

// subsOf returns the schemas that the keyword key, of value, holds as an applicator that the walk follows, or false.
func subsOf(key string, value any, at string) ([]sub, bool) {
	at += "/" + escape.Replace(key)
	members, isObject := value.(map[string]any)
	list, isList := value.([]any)
	named, isNamed := byName[key]
	listed, isListed := lists[key]
	var subs []sub
	switch prefix, isBeside := beside[key]; {
	case isObject && (key == "properties" || isNamed):
		for name, s := range members {
			prefix := named
			if !isNamed {
				prefix = "/" + escape.Replace(name) // a property's name is a name, whatever it is spelled
			}
			subs = append(subs, sub{prefix: prefix, at: at + "/" + escape.Replace(name), schema: s})
		}
	case isList && isListed:
		for i, s := range list {
			subs = append(subs, sub{prefix: listed, at: at + "/" + strconv.Itoa(i), schema: s})
		}
	case isBeside && !isList:
		subs = []sub{{prefix: prefix, at: at, schema: value}}
	default:
		return nil, false
	}
	return subs, true
}

// ref returns the pointers that the definition that the reference value names marks, relative to where it applies.
func (w *walker) ref(value any) ([]string, error) {
	return Follow(w.refs, value, func(name string, def any, at string) ([]string, error) {
		if pointers, ok := w.done[name]; ok {
			return pointers, nil
		}
		pointers, err := w.schema(def, at)
		w.done[name] = pointers
		return pointers, err
	})
}

// Refs resolves the references of one schema document into its root's $defs, and guards against a reference that comes
// round.
type Refs struct {
	defs map[string]any
	// open holds the definitions being followed, which a reference that comes round names again.
	open map[string]bool
}

// NewRefs returns the Refs of the schema root.
func NewRefs(root map[string]any) *Refs {
	defs, _ := root["$defs"].(map[string]any)
	return &Refs{defs: defs, open: map[string]bool{}}
}

// Follow resolves the reference value and calls walk with the definition's name, the definition and where it is in the
// schema, while the definition counts as open. The reference must name an entry of the root's $defs by one reference
// token: any other form, a name that isn't there and a reference that comes round fail with errUnfollowed.
func Follow[T any](r *Refs, value any, walk func(name string, def any, at string) (T, error)) (T, error) {
	var zero T
	ref, _ := value.(string)
	token, ok := strings.CutPrefix(ref, "#/$defs/")
	if !ok || !referenceToken.MatchString(token) {
		return zero, errUnfollowed
	}
	name := unescape.Replace(token)
	def, ok := r.defs[name]
	if !ok || r.open[name] {
		return zero, errUnfollowed
	}
	r.open[name] = true
	defer delete(r.open, name)
	return walk(name, def, "/$defs/"+token)
}

// referenceToken matches one reference token as a URI's fragment holds it unchanged, with ~0 and ~1 its only escapes:
// no /, no percent-escape, and nothing that a reader of the URI could take for something else, such as # or a space.
var referenceToken = regexp.MustCompile(`^(?:[A-Za-z0-9\-._!$&'()*+,;=:@?]|~[01])*$`)

// holds says whether v holds, at any depth, a mark of the keyword or a reference, as a key of an object.
func holds(v any, keyword string) bool {
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			switch key {
			case keyword, "$ref", "$dynamicRef", "$recursiveRef":
				return true
			}
			if holds(value, keyword) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, func(element any) bool { return holds(element, keyword) })
	}
	return false
}

// KeyTwice says whether an object in the JSON raw holds a key twice, or whether raw doesn't read: a decoder keeps one
// of the two values, and a mark in the other would be lost without a trace. It reads tokens, since a map holds a key
// once.
func KeyTwice(raw []byte) bool {
	type object struct {
		keys    map[string]bool // nil for an array
		wantKey bool
	}
	var open []*object
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := dec.Token()
		if err != nil {
			return len(open) > 0 || !errors.Is(err, io.EOF)
		}
		if n := len(open); n > 0 && open[n-1].keys != nil {
			if top := open[n-1]; top.wantKey {
				if key, isKey := token.(string); isKey {
					if top.keys[key] {
						return true
					}
					top.keys[key], top.wantKey = true, false
					continue
				}
			} else {
				top.wantKey = true // this token starts the key's value
			}
		}
		switch token {
		case json.Delim('{'):
			open = append(open, &object{keys: map[string]bool{}, wantKey: true})
		case json.Delim('['):
			open = append(open, &object{})
		case json.Delim('}'), json.Delim(']'):
			open = open[:len(open)-1]
		}
	}
}

// dialect is the one dialect whose resolution of references the walk follows.
const dialect = "https://json-schema.org/draft/2020-12/schema"

// rebases says whether v holds, as a key of an object at any depth, $schema, or an id of text, which an older dialect
// takes for a new base of the references below it.
func rebases(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			if _, isText := value.(string); key == "$schema" || key == "id" && isText || rebases(value) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, rebases)
	}
	return false
}

// countMarks returns how many keys of objects in v are the keyword.
func countMarks(v any, keyword string) int {
	marks := 0
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			if key == keyword {
				marks++
			}
			marks += countMarks(value, keyword)
		}
	case []any:
		for _, value := range v {
			marks += countMarks(value, keyword)
		}
	}
	return marks
}

// escape turns a key into a JSON pointer's segment.
var escape = strings.NewReplacer("~", "~0", "/", "~1")

// unescape turns a JSON pointer's segment into the key it names.
var unescape = strings.NewReplacer("~1", "/", "~0", "~")
