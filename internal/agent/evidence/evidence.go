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
	"context"
	"encoding/json"
	"errors"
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
	if keyTwice(data) || k8sjson.Unmarshal(data, &doc) != nil {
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

// withoutDetails returns data without the details that the pointers name. Data of which Withhold can't leave them out
// for sure stays whole: a detail is left out for its size alone, and what withholds data whole, such as data that holds
// a key twice, must still see it as it is.
func withoutDetails(data json.RawMessage, details []string) json.RawMessage {
	if len(details) == 0 {
		return data
	}
	if out := Withhold(data, details); out != nil {
		return out
	}
	return data
}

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
