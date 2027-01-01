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
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/evidenceschema"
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
	return configv1alpha1.TriageEvidenceType{}, gateway.Refuse("the playbook's triage names no type %q", evidenceType)
}

// records returns the hub's records of the type t that the case may read: those about the case's subject, or, when t
// has a key, those about the one subject that the key names for the case. key is the name that a caller gave, "" for
// none: it may only be the name that t's key gives.
func (s *Server) records(ctx context.Context, c cases.Case, t configv1alpha1.TriageEvidenceType, key string) (
	[]evidence.Record, error) {
	records, err := cases.Records(ctx, s.o.Evidence, c, t, key)
	err = s.explained(ctx, err)
	// A refusal is the caller's own only when it is about the key that the caller gave. Any other, and the same in
	// get_case, is the playbook's or the hub's, and stays an error.
	var refusal *cases.Refusal
	if errors.As(err, &refusal) && key != "" && refusal.Reason == cases.RefusedKey {
		err = gateway.Refuse("%s", refusal.Message)
	}
	return records, err
}

// explained returns err as a caller of the tools may see it: a refusal of cases.Records as its message, with what it
// keeps to the log, and a failed read as the answer that vexplain-mcp could not serve the call.
func (s *Server) explained(ctx context.Context, err error) error {
	var refusal *cases.Refusal
	var read *cases.ReadError
	switch {
	case errors.As(err, &refusal):
		if refusal.Cause != nil {
			logf.FromContext(ctx).Error(refusal.Cause, refusal.Log, "type", refusal.Type)
		} else if refusal.Log != "" {
			logf.FromContext(ctx).Info(refusal.Log, "type", refusal.Type)
		}
		return refusal
	case errors.As(err, &read):
		return s.unavailable(ctx, "read the records of the type "+read.Type, read.Err)
	}
	return err
}

// holds says whether e is the record r: the same envelope, the same data, and as fresh or as stale. An entry keeps no
// record's name, and its time is cut to the second, so neither tells. An entry under the type's former name isn't the
// record: a playbook's validation asks for the name of now, which the cited entry has to have.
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
		return nil, gateway.Refuse("the query holds no term")
	}
	result := struct {
		Matches []match `json:"matches"`
		Total   int     `json:"total"`
	}{Matches: []match{}}
	held := false
	for _, e := range r.entries {
		if e.Kind != fleetv1alpha1.LedgerEntryEvidence || e.Record == nil ||
			evidenceschema.CurrentType(e.Record.Type) != args.Type {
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
		return nil, gateway.Refuse("the run holds no record of the type %s: read it with %s first", args.Type, toolQueryEvidence)
	}
	return struct {
		Matches any `json:"matches"`
		Total   int `json:"total"`
	}{r.others(result.Matches), result.Total}, nil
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
		return nil, gateway.Refuse("%s is no entry of this run's ledger", args.ID)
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
		Text   any    `json:"text"`
	}{args.ID, args.Offset, len(page), len(text), r.others(string(page))}, nil
}
