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

package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"k8s.io/utils/ptr"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
)

// named returns the entry of the playbook's triage evidence that names the type, under include or onDemand. Any other
// type is not the agent's to read, whatever the hub holds of it.
func named(p *configv1alpha1.Playbook, evidenceType string) (configv1alpha1.TriageEvidenceType, error) {
	if e := p.Spec.Triage.Evidence; e != nil {
		for _, t := range slices.Concat(e.Include, e.OnDemand) {
			if t.Type == evidenceType {
				return t, nil
			}
		}
	}
	return configv1alpha1.TriageEvidenceType{}, fmt.Errorf("the playbook's triage names no type %q", evidenceType)
}

// records returns the hub's records of the type t that the case may read: those about the case's subject, or, when t
// has a key, those about the one subject that the key names for the case. key is the name that a caller gave, "" for
// none: it may only be the name that t's key gives.
func (s *Server) records(ctx context.Context, c cases.Case, t configv1alpha1.TriageEvidenceType, key string) (
	[]evidence.Record, error) {
	served, ok := s.o.Evidence.Type(t.Type)
	if !ok {
		// Nobody knows what such a type withholds, so nothing of it is read.
		return nil, fmt.Errorf("nothing serves the type %s", t.Type)
	}
	subject := cases.Ref(c.Subject)
	switch {
	case t.Key == nil && key != "":
		return nil, fmt.Errorf("the type %s has no key: its records are those about the case's subject alone", t.Type)
	case t.Key != nil:
		// A key is a name, which two kinds could each hold.
		if len(served.Subjects) != 1 {
			return nil, fmt.Errorf("the type %s is about %d kinds, so a key names no subject of it", t.Type, len(served.Subjects))
		}
		// The key reads the whole finding, withheld fields included, so the text of its error stays in the log.
		compiled, err := cases.CompileKey(*t.Key)
		if err != nil {
			logf.FromContext(ctx).Error(err, "A playbook's key doesn't compile", "type", t.Type)
			return nil, fmt.Errorf("the playbook's key of the type %s gives no name for the case", t.Type)
		}
		name, err := compiled.Name(c)
		if err != nil {
			logf.FromContext(ctx).Info("A playbook's key gives no name for a case", "type", t.Type)
			return nil, fmt.Errorf("the playbook's key of the type %s gives no name for the case", t.Type)
		}
		if name == "" || (key != "" && key != name) {
			return nil, fmt.Errorf("the playbook's key of the type %s names another subject, and no other is read", t.Type)
		}
		kind := served.Subjects[0]
		subject = fleetv1alpha1.ObjectRef{Kind: kind.Kind, Name: name}
		if kind.Group != "" {
			subject.Group = ptr.To(kind.Group)
		}
	}
	records, err := s.o.Evidence.Records(ctx, t.Type, subject)
	if err != nil {
		return nil, s.unavailable(ctx, "read the records of the type "+t.Type, err)
	}
	return records, nil
}

// holds says whether e is the record r: the same envelope, the same data, and as fresh or as stale. An entry keeps no
// record's name, and its time is cut to the second, so neither tells.
func holds(e ledger.Entry, r evidence.Record) bool {
	return e.Kind == fleetv1alpha1.LedgerEntryEvidence && e.OK && e.Record != nil && partOf(e).Part != partFinding &&
		e.Record.Type == r.Type && e.Record.Source == r.Source &&
		ptr.Deref(e.Record.Cluster, "") == ptr.Deref(r.Cluster, "") &&
		e.Record.Subject.LabelValue() == r.Subject.LabelValue() &&
		(e.Record.StaleSince == nil) == (r.StaleSince == nil) && bytes.Equal(e.Output, r.Data)
}

// queryEvidence reads the hub's records of a type that the playbook names, about the case's subject or the subject of
// the type's key. Each record becomes an entry, and a record that the run holds already is shown as that entry. A
// query that finds no record writes nothing.
func (s *Server) queryEvidence(ctx context.Context, r *run, arguments json.RawMessage) (any, error) {
	var args struct {
		Type string `json:"type"`
		Key  string `json:"key,omitempty"`
	}
	if err := json.Unmarshal(arguments, &args); err != nil {
		return nil, errArguments
	}
	t, err := named(r.playbook, args.Type)
	if err != nil {
		return nil, err
	}
	c := cases.Case{Playbook: r.playbook.Name, Subject: r.assessment.Spec.Subject, FindingKey: r.assessment.Spec.FindingKey}
	if t.Key != nil {
		// Only a key reads more of the case than its subject.
		if c, err = s.caseOf(ctx, r); err != nil {
			return nil, err
		}
	}
	records, err := s.records(ctx, c, t, args.Key)
	if err != nil {
		return nil, err
	}
	call, _ := json.Marshal(args) // two strings cannot fail to marshal
	var ids []string
	wrote := false
	for i := range records {
		record := &records[i]
		if j := slices.IndexFunc(r.entries, func(e ledger.Entry) bool { return holds(e, *record) }); j >= 0 {
			ids = append(ids, r.entries[j].ID)
			continue
		}
		id, err := s.write(ctx, r, ledger.Entry{
			Kind: fleetv1alpha1.LedgerEntryEvidence, Tool: toolQueryEvidence, Arguments: call, OK: true, Record: record,
			Output: record.Data, Time: s.o.Clock.Now(),
		})
		if err != nil {
			return nil, err
		}
		ids, wrote = append(ids, id), true
	}
	if wrote {
		if err := s.reread(ctx, r); err != nil {
			return nil, err
		}
	}
	// One query is one tool result, however many clusters hold a record of the type.
	budget := r.limits.ToolResultMaxTokens * 4
	result := struct {
		Records []shown `json:"records"`
	}{Records: []shown{}}
	for _, e := range r.entries {
		if slices.Contains(ids, e.ID) {
			result.Records = append(result.Records, s.show(r, e, &budget))
		}
	}
	return result, nil
}

// match is one field of a record that a search found.
type match struct {
	ID    string `json:"id"`
	Path  string `json:"path"`
	Value string `json:"value"`
}

// The bounds of a search's answer: how many matches it returns, and how much of a value.
const (
	maxMatches     = 50
	maxValueLength = 512
)

// searchEvidence searches the records of a type that the run holds, in what a tool may show of them, and returns the
// fields whose path or value holds one of the query's terms. It writes no entry: it shows entries that exist.
func (s *Server) searchEvidence(_ context.Context, r *run, arguments json.RawMessage) (any, error) {
	var args struct {
		Type  string `json:"type"`
		Query string `json:"query"`
	}
	if err := json.Unmarshal(arguments, &args); err != nil {
		return nil, errArguments
	}
	if _, err := named(r.playbook, args.Type); err != nil {
		return nil, err
	}
	var terms []string
	for term := range strings.SplitSeq(args.Query, "|") {
		if term = strings.ToLower(strings.TrimSpace(term)); term != "" {
			terms = append(terms, term)
		}
	}
	if len(terms) == 0 {
		return nil, errors.New("the query holds no term")
	}
	result := struct {
		Matches []match `json:"matches"`
		Total   int     `json:"total"`
	}{Matches: []match{}}
	held := false
	for _, e := range r.entries {
		if e.Kind != fleetv1alpha1.LedgerEntryEvidence || e.Record == nil || e.Record.Type != args.Type {
			continue
		}
		held = true
		// An entry that can't be shown can't be searched, and skipping it would read as "nothing matches".
		text, err := s.text(e)
		if err != nil {
			return nil, err
		}
		decoder := json.NewDecoder(bytes.NewReader(text))
		decoder.UseNumber() // a number is searched as the record writes it
		var doc any
		if err := decoder.Decode(&doc); err != nil {
			return nil, fmt.Errorf("nothing of %s can be shown: its data is no JSON", e.ID)
		}
		leaves("", doc, func(path, value string) {
			lowPath, lowValue := strings.ToLower(path), strings.ToLower(value)
			if !slices.ContainsFunc(terms, func(term string) bool {
				return strings.Contains(lowPath, term) || strings.Contains(lowValue, term)
			}) {
				return
			}
			result.Total++
			if len(result.Matches) < maxMatches {
				result.Matches = append(result.Matches, match{ID: e.ID, Path: path, Value: clip(value, maxValueLength)})
			}
		})
	}
	if !held {
		// An empty answer would read as "nothing matches", which nobody knows of a record that wasn't read.
		return nil, fmt.Errorf("the run holds no record of the type %s: read it with %s first", args.Type, toolQueryEvidence)
	}
	return result, nil
}

// escape turns a key into a JSON pointer's segment.
var escape = strings.NewReplacer("~", "~0", "/", "~1")

// leaves calls yield for every scalar of node, with its JSON pointer and its text, an object's members in the order
// of their keys.
func leaves(path string, node any, yield func(path, value string)) {
	switch n := node.(type) {
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(n)) {
			leaves(path+"/"+escape.Replace(key), n[key], yield)
		}
	case []any:
		for i, element := range n {
			leaves(path+"/"+strconv.Itoa(i), element, yield)
		}
	case string:
		yield(path, n)
	case nil:
		yield(path, "null")
	default: // a number or a boolean
		yield(path, fmt.Sprint(n))
	}
}

// readEvidence pages through what a tool may show of an entry, from offset, in at most a tool result's bytes. It
// writes no entry.
func (s *Server) readEvidence(_ context.Context, r *run, arguments json.RawMessage) (any, error) {
	var args struct {
		ID     string `json:"id"`
		Offset int    `json:"offset"`
		Limit  *int   `json:"limit"`
	}
	if err := json.Unmarshal(arguments, &args); err != nil {
		return nil, errArguments
	}
	i := slices.IndexFunc(r.entries, func(e ledger.Entry) bool { return e.ID == args.ID })
	if i < 0 {
		return nil, fmt.Errorf("%s is no entry of this run's ledger", args.ID)
	}
	most := r.limits.ToolResultMaxTokens * 4
	text, err := s.text(r.entries[i])
	if err != nil {
		return nil, err
	}
	// A page holds at least one character, so that paging always ends.
	page := excerptOf(text, args.Offset, max(min(ptr.Deref(args.Limit, most), most), utf8.UTFMax))
	return struct {
		ID     string `json:"id"`
		Offset int    `json:"offset"`
		Bytes  int    `json:"bytes"`
		Total  int    `json:"total"`
		Text   string `json:"text"`
	}{args.ID, args.Offset, len(page), len(text), string(page)}, nil
}
