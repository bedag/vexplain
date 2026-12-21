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

// Package evidence is how the triage plane reads the hub's evidence: the records about a case's subject, without their
// details, the finding's entry in a playbook's findings record, and a record's data without the fields that its type
// withholds.
package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sjson "k8s.io/apimachinery/pkg/util/json"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/playbook"
)

// Record is one stored record of the hub, with its data decoded.
type Record struct {
	Name, Type, Source string
	Cluster            *string
	Subject            fleetv1alpha1.ObjectRef
	Resources          []fleetv1alpha1.ObjectRef
	Time               time.Time
	CoveragePercent    *int32
	Data               json.RawMessage
	StaleSince         *time.Time // nil: fresh
}

// Type is what the catalog says of a type.
type Type struct {
	Subjects []schema.GroupKind
	Withheld []string // JSON pointers of the fields that the schema marks withheld
	Details  []string // JSON pointers of the fields that the schema marks as details, which a Reader's records lack
	// SubjectName is the path, from the root of the data, of the field that holds what people call the subject, such
	// as an image's reference; nil when the schema marks none.
	SubjectName []string
}

// ErrNotSynced is a Reader's error until it has read the hub: it can say nothing of a type or its records yet, and a
// call may be tried again.
var ErrNotSynced = errors.New("the hub's evidence isn't read yet: try again")

// Reader reads the hub's records and what its catalog says of their types.
type Reader interface {
	// Records returns the hub's records of the type about the subject, one per cluster of its collector, sorted by
	// cluster, each without the details of its type.
	Records(ctx context.Context, evidenceType string, subject fleetv1alpha1.ObjectRef) ([]Record, error)
	// Type returns what the catalog says of the type; false while nothing produces it. Its error is ErrNotSynced while
	// the reader can't tell yet.
	Type(evidenceType string) (Type, bool, error)
	// Namers returns, by type, the SubjectName of each type about the kind whose schema marks one. Its error is
	// ErrNotSynced while the reader can't tell yet.
	Namers(kind schema.GroupKind) (map[string][]string, error)
}

// Finding returns the entry of a playbook's findings record that has the key, and the record it is in; nil when no
// fresh one has it. It reads the entry as the engine does when it judges the finding.
func Finding(findings configv1alpha1.PlaybookFindings, records []Record, key map[string]string) (map[string]any, *Record) {
	for i := range records {
		r := &records[i]
		if r.Type != findings.Type || r.StaleSince != nil {
			continue
		}
		// Integers decode as int64, as the hub controller decodes a record for the engine, so that a numeric key field
		// reads as the same text.
		var data map[string]any
		if k8sjson.Unmarshal(r.Data, &data) != nil {
			continue
		}
		entries, _ := data[findings.Each].([]any)
		for _, entry := range entries {
			object, isObject := entry.(map[string]any)
			if k, lacking := playbook.KeyOf(entry, findings.Key); isObject && lacking == "" && maps.Equal(k, key) {
				return object, r
			}
		}
	}
	return nil, nil
}

// Withhold returns data without the fields that the pointers name. A pointer is a JSON pointer, in which a segment *
// also stands for every element of an array and every member of an object, so a literal key * can't be addressed.
// Data that isn't JSON is withheld whole, and so is data that holds a key twice in an object, of which a decoder keeps
// one value, and data that a pointer names in a way that can't be told for sure: a pointer that doesn't parse, and one
// that ends in an element of an array, whose removal would shift those after it.
func Withhold(data json.RawMessage, pointers []string) json.RawMessage {
	var doc any
	if evidenceschema.KeyTwice(data) || k8sjson.Unmarshal(data, &doc) != nil {
		return nil
	}
	changed := false
	for _, p := range pointers {
		if p == "" || !strings.HasPrefix(p, "/") || badEscape.MatchString(p) {
			return nil // the whole document, or one that doesn't parse
		}
		var removed bool
		var err error
		if doc, removed, err = without(doc, strings.Split(p[1:], "/")); err != nil {
			return nil
		}
		changed = changed || removed
	}
	if !changed {
		return data
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	return out
}

// withoutDetails returns data without the details that the pointers name, in a copy that decodes only what leads to a
// detail, so that reading a large record doesn't hold it several times over. A detail is left out for its size alone,
// so data stays whole where its details can't be left out for sure, as Withhold would withhold it whole: data that
// isn't one JSON value, a pointer that doesn't parse, and one that ends in an element of an array. A key held twice
// outside the details stays in the copy, for what withholds data whole to see.
func withoutDetails(data json.RawMessage, details []string) json.RawMessage {
	if len(details) == 0 {
		return data
	}
	pointers := make([][]string, 0, len(details))
	for _, p := range details {
		if p == "" || !strings.HasPrefix(p, "/") || badEscape.MatchString(p) {
			return data // the whole document, or one that doesn't parse
		}
		keys := strings.Split(p[1:], "/")
		for i := range keys {
			keys[i] = unescape.Replace(keys[i])
		}
		pointers = append(pointers, keys)
	}
	out, changed, err := leaveOut(data, pointers)
	if err != nil || !changed {
		return data
	}
	return out
}

// leaveOut returns data without what the pointers name, each split into the keys that its segments name, and says
// whether it left anything out. The pointers apply together: nothing is looked for in what one of them leaves out. It
// reads tokens only through the objects and arrays that a pointer passes through, and copies every other value as its
// bytes, so besides what it returns it holds the decoder's buffer, which grows by doubling to up to twice the largest
// value that it steps over.
// Its error is for data that isn't one JSON value, and for a pointer that ends in an element of an array that the copy
// reaches, as without's is.
func leaveOut(data []byte, pointers [][]string) ([]byte, bool, error) {
	c := &copier{dec: json.NewDecoder(bytes.NewReader(data)), data: data}
	c.dec.UseNumber() // a number on a pointer's way is read as text, so one past a float64's range is no error
	if err := c.value(pointers); err != nil {
		return nil, false, err
	}
	if _, err := c.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false, errors.New("the data holds more than one value")
	}
	return c.out, c.changed, nil
}

// copier copies values from data, which its decoder reads, to out.
type copier struct {
	dec     *json.Decoder
	data    []byte
	out     []byte
	changed bool // whether a pointer left anything out
}

// value copies the next value without what the pointers, relative to it, name in it.
func (c *copier) value(pointers [][]string) error {
	from := c.dec.InputOffset()
	if len(pointers) == 0 {
		if err := c.dec.Decode(&skipped{}); err != nil {
			return err
		}
	} else {
		token, err := c.dec.Token()
		if err != nil {
			return err
		}
		if open, ok := token.(json.Delim); ok {
			return c.within(open, pointers)
		}
	}
	c.out = append(c.out, c.since(from)...)
	return nil
}

// within copies the object or the array that the decoder has just opened, up to its close, without what the pointers
// name in it: a member or an element that a pointer ends at is left out, and one that a pointer passes through is
// copied without what the rest of the pointer names.
func (c *copier) within(open json.Delim, pointers [][]string) error {
	array, closing := open == '[', byte('}')
	if array {
		closing = ']'
		for _, p := range pointers {
			n, err := strconv.Atoi(p[0])
			if len(p) == 1 && (p[0] == "-" || err == nil && n >= 0 && strconv.Itoa(n) == p[0]) {
				return errElement
			}
		}
	}
	c.out = append(c.out, byte(open))
	written := false
	for i := 0; c.dec.More(); i++ {
		from := c.dec.InputOffset()
		var key string
		if array {
			key = strconv.Itoa(i)
		} else {
			token, err := c.dec.Token()
			if err != nil {
				return err
			}
			key, _ = token.(string)
		}
		var rest [][]string
		ends := false
		for _, p := range pointers {
			switch {
			case p[0] != "*" && p[0] != key:
			case len(p) == 1:
				ends = true
			default:
				rest = append(rest, p[1:])
			}
		}
		if ends {
			if err := c.dec.Decode(&skipped{}); err != nil {
				return err
			}
			c.changed = true
			continue
		}
		if written {
			c.out = append(c.out, ',')
		}
		written = true
		if !array {
			c.out = append(append(c.out, c.since(from)...), ':')
		}
		if err := c.value(rest); err != nil {
			return err
		}
	}
	if _, err := c.dec.Token(); err != nil {
		return err
	}
	c.out = append(c.out, closing)
	return nil
}

// since returns data from offset up to the decoder's position, without the comma, the colon and the spaces that lead
// to the key or the value there.
func (c *copier) since(offset int64) []byte {
	return bytes.TrimLeft(c.data[offset:c.dec.InputOffset()], ",: \t\r\n")
}

// skipped is what the copy decodes a value into to step over it: it keeps none of the value, which a json.RawMessage
// would copy.
type skipped struct{}

func (*skipped) UnmarshalJSON([]byte) error { return nil }

// unescape turns a JSON pointer's segment into the key it names.
var unescape = strings.NewReplacer("~1", "/", "~0", "~")

// badEscape finds a ~ that escapes neither ~ nor /, which no JSON pointer holds.
var badEscape = regexp.MustCompile(`~([^01]|$)`)

// errElement is without's error for a pointer that ends in an element of an array.
var errElement = errors.New("the pointer ends in an element of an array")

// without removes from node what the pointer's segments name, and says whether it removed anything.
func without(node any, segments []string) (any, bool, error) {
	segment, rest := unescape.Replace(segments[0]), segments[1:]
	changed := false
	switch n := node.(type) {
	case map[string]any:
		keys := []string{segment}
		if segment == "*" {
			keys = slices.Collect(maps.Keys(n))
		}
		for _, k := range keys {
			v, ok := n[k]
			switch {
			case !ok:
			case len(rest) == 0:
				delete(n, k)
				changed = true
			default:
				var removed bool
				var err error
				if n[k], removed, err = without(v, rest); err != nil {
					return nil, false, err
				}
				changed = changed || removed
			}
		}
		return n, changed, nil
	case []any:
		if segment == "*" {
			if len(rest) == 0 {
				return []any{}, len(n) > 0, nil
			}
			for i := range n {
				var removed bool
				var err error
				if n[i], removed, err = without(n[i], rest); err != nil {
					return nil, false, err
				}
				changed = changed || removed
			}
			return n, changed, nil
		}
		i, err := strconv.Atoi(segment)
		isIndex := err == nil && i >= 0 && strconv.Itoa(i) == segment
		switch {
		case len(rest) == 0 && (isIndex || segment == "-"):
			return nil, false, errElement
		case !isIndex || i >= len(n):
			return n, false, nil
		}
		n[i], changed, err = without(n[i], rest)
		return n, changed, err
	}
	return node, false, nil
}
