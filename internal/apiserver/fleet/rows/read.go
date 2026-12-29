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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/bedag/vexplain/internal/evidenceschema"
)

// errUnreadable is the error of data that can't be read as its type's table says, which tells it from the error of
// keeping a row.
var errUnreadable = errors.New("the record's data can't be read as its schema says")

func unreadable(err error) error { return fmt.Errorf("%w: %w", errUnreadable, err) }

// row is one row of a list of the table: its number in the record's list, the number of the row that it lies in, its
// own fields as JSON, "" where the record has none, and how many entries each of its own lists has.
type row struct {
	list, number, within int
	cells                []string
	counts               []int
}

// scope holds the names that a list's data has, from the list's own place on: each a field, a list inside, or an object
// that holds more of them.
type scope struct {
	path  string // from the root of the data
	kids  map[string]*scope
	field int // the index of a field in the list's Fields, or -1
	list  int // the index of a list in the table, or -1
}

func newScope(path string) *scope {
	return &scope{path: path, kids: map[string]*scope{}, field: -1, list: -1}
}

// at returns the scope at segs from n, made where they are missing.
func (n *scope) at(segs []string) *scope {
	for _, s := range segs {
		kid := n.kids[s]
		if kid == nil {
			kid = newScope(strings.TrimPrefix(n.path+"."+s, "."))
			n.kids[s] = kid
		}
		n = kid
	}
	return n
}

// rowReader reads one record's data, token by token: what no field holds is stepped over and never held whole.
type rowReader struct {
	dec    *json.Decoder
	t      evidenceschema.Table
	scopes []*scope // of each list
	nth    []int    // where a list's count goes among those of the row that it lies in
	lists  []int    // how many lists lie directly in each list
	next   []int    // the number of each list's next entry
	yield  func(row) error
}

// readRows reads a record's data as a stream, and hands over each row once it is complete.
func readRows(data io.Reader, t evidenceschema.Table, yield func(row) error) error {
	if len(t.Lists) == 0 {
		return nil
	}
	rd := &rowReader{dec: json.NewDecoder(data), t: t, scopes: make([]*scope, len(t.Lists)),
		nth: make([]int, len(t.Lists)), lists: make([]int, len(t.Lists)), next: make([]int, len(t.Lists)), yield: yield}
	rd.dec.UseNumber() // a number keeps its text, and none is too large to step over
	for i, l := range t.Lists {
		rd.scopes[i] = newScope(l.Path)
		for j, f := range l.Fields {
			rd.scopes[i].at(f.Segs[len(l.Segs):]).field = j
		}
		if l.Within >= 0 {
			rd.scopes[l.Within].at(l.Segs[len(t.Lists[l.Within].Segs):]).list = i
			rd.nth[i] = rd.lists[l.Within]
			rd.lists[l.Within]++
		}
	}

	tok, err := rd.token()
	if err != nil {
		return err
	}
	if tok != json.Delim('{') {
		return unreadable(errors.New("the data isn't an object"))
	}
	r := rd.row(0, -1)
	if err := rd.object(rd.scopes[0], &r); err != nil {
		return err
	}
	switch _, err := rd.dec.Token(); {
	case err == nil:
		return unreadable(errors.New("more follows the data"))
	case !errors.Is(err, io.EOF):
		return unreadable(err)
	}
	return yield(r)
}

func (rd *rowReader) token() (json.Token, error) {
	tok, err := rd.dec.Token()
	if err != nil {
		return nil, unreadable(err)
	}
	return tok, nil
}

// row starts the next entry of a list, numbered when its object opens, so that the entries inside it know it.
func (rd *rowReader) row(list, within int) row {
	r := row{list: list, number: rd.next[list], within: within,
		cells: make([]string, len(rd.t.Lists[list].Fields)), counts: make([]int, rd.lists[list])}
	rd.next[list]++
	return r
}

// object reads the members of an object that has opened, whose names n holds, into r.
func (rd *rowReader) object(n *scope, r *row) error {
	for rd.dec.More() {
		key, err := rd.token()
		if err != nil {
			return err
		}
		kid := n.kids[key.(string)]
		switch {
		case kid == nil:
			err = rd.skip()
		case kid.field >= 0:
			r.cells[kid.field], err = rd.cell(rd.t.Lists[r.list].Fields[kid.field])
		case kid.list >= 0:
			var count int
			count, err = rd.list(kid.list, r.number)
			r.counts[rd.nth[kid.list]] += count
		default:
			err = rd.inner(kid, r)
		}
		if err != nil {
			return err
		}
	}
	_, err := rd.token()
	return err
}

// inner reads an object that lies inside an entry, whose fields are the entry's.
func (rd *rowReader) inner(n *scope, r *row) error {
	tok, err := rd.token()
	switch {
	case err != nil:
		return err
	case tok == nil:
		return nil
	case tok != json.Delim('{'):
		return unreadable(fmt.Errorf("%s isn't an object", n.path))
	}
	return rd.object(n, r)
}

// list reads a list of objects, hands over a row for each, and returns how many it has.
func (rd *rowReader) list(list, within int) (int, error) {
	path := rd.t.Lists[list].Path
	tok, err := rd.token()
	switch {
	case err != nil:
		return 0, err
	case tok == nil:
		return 0, nil
	case tok != json.Delim('['):
		return 0, unreadable(fmt.Errorf("%s isn't a list", path))
	}
	count := 0
	for ; rd.dec.More(); count++ {
		if tok, err := rd.token(); err != nil {
			return 0, err
		} else if tok != json.Delim('{') {
			return 0, unreadable(fmt.Errorf("an entry of %s isn't an object", path))
		}
		r := rd.row(list, within)
		if err := rd.object(rd.scopes[list], &r); err != nil {
			return 0, err
		}
		if err := rd.yield(r); err != nil {
			return 0, err
		}
	}
	_, err = rd.token()
	return count, err
}

// cell reads the value of a field as compact JSON, a text in one spelling, "" for null.
func (rd *rowReader) cell(f evidenceschema.Field) (string, error) {
	var raw json.RawMessage
	if err := rd.dec.Decode(&raw); err != nil {
		return "", unreadable(err)
	}
	if string(raw) == "null" {
		return "", nil
	}
	var fits bool
	switch f.Form {
	case evidenceschema.One:
		fits = raw[0] != '{' && raw[0] != '['
	case evidenceschema.Many, evidenceschema.Pairs:
		fits = raw[0] == '['
	case evidenceschema.Map:
		fits = raw[0] == '{'
	default:
		fits = true
	}
	if !fits {
		return "", unreadable(fmt.Errorf("%s doesn't hold what its schema says", f.Path))
	}
	var b bytes.Buffer
	// Equal texts must be equal bytes, for SQL to group them. Only a text with a backslash, with U+2028 or U+2029, or
	// with bytes that aren't UTF-8 may be spelt otherwise.
	if raw[0] == '"' && (bytes.IndexByte(raw, '\\') >= 0 || bytes.ContainsAny(raw, "\u2028\u2029") ||
		!utf8.Valid(raw)) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", unreadable(err)
		}
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		if err := e.Encode(s); err != nil {
			return "", unreadable(err)
		}
		return strings.TrimSuffix(b.String(), "\n"), nil
	}
	if err := json.Compact(&b, raw); err != nil {
		return "", unreadable(err)
	}
	return b.String(), nil
}

// skip steps over a value, token by token.
func (rd *rowReader) skip() error {
	for depth := 0; ; {
		tok, err := rd.token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}
