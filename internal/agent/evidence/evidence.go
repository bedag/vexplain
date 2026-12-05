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

// Package evidence is how the triage plane reads the hub's evidence: the records about a case's subject, the finding's
// entry in a playbook's findings record, and a record's data without the fields that its type withholds.
package evidence

import (
	"context"
	"encoding/json"
	"maps"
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
	Withheld []string // JSON pointers of the fields that the schema marks
}

// Reader reads the hub's records and what its catalog says of their types.
type Reader interface {
	// Records returns the hub's records of the type about the subject, one per cluster of its collector, sorted by
	// cluster.
	Records(ctx context.Context, evidenceType string, subject fleetv1alpha1.ObjectRef) ([]Record, error)
	// Type returns what the catalog says of the type; false while nothing produces it.
	Type(evidenceType string) (Type, bool)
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
// Data that isn't JSON is withheld whole.
func Withhold(data json.RawMessage, pointers []string) json.RawMessage {
	var doc any
	if k8sjson.Unmarshal(data, &doc) != nil {
		return nil
	}
	changed := false
	for _, p := range pointers {
		switch {
		case p == "":
			return nil // the whole document
		case strings.HasPrefix(p, "/"):
			var removed bool
			doc, removed = without(doc, strings.Split(p[1:], "/"))
			changed = changed || removed
		}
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

// unescape turns a JSON pointer's segment into the key it names.
var unescape = strings.NewReplacer("~1", "/", "~0", "~")

// without removes from node what the pointer's segments name, and says whether it removed anything.
func without(node any, segments []string) (any, bool) {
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
				n[k], removed = without(v, rest)
				changed = changed || removed
			}
		}
		return n, changed
	case []any:
		if segment == "*" {
			if len(rest) == 0 {
				return []any{}, len(n) > 0
			}
			for i := range n {
				var removed bool
				n[i], removed = without(n[i], rest)
				changed = changed || removed
			}
			return n, changed
		}
		i, err := strconv.Atoi(segment)
		if err != nil || i < 0 || i >= len(n) || strconv.Itoa(i) != segment {
			return n, false
		}
		if len(rest) == 0 {
			return slices.Delete(n, i, i+1), true
		}
		n[i], changed = without(n[i], rest)
		return n, changed
	}
	return node, false
}
