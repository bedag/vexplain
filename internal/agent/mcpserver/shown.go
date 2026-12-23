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
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
)

// shown is an entry as a tool shows it: what it is, and an excerpt of its text, quoted for a person's agent. An
// excerpt that was cut has fewer bytes than the text's total, and read_evidence reads on. Note says why nothing of an
// entry can be shown, so that such an entry doesn't read as an empty record.
type shown struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Stale   bool      `json:"stale"`
	Record  *envelope `json:"record,omitempty"`
	Excerpt any       `json:"excerpt"`
	Bytes   int       `json:"bytes"`
	Total   int       `json:"total"`
	Note    string    `json:"note,omitempty"`
}

// maxShownResources is the most resources that a record's envelope shows; the ledger keeps them all.
const maxShownResources = 32

// envelope is a record without its data, under the record's own names. A record can name every resource that its
// subject runs in, so the envelope shows the first of them and counts them all.
type envelope struct {
	Type            string                    `json:"type"`
	Source          string                    `json:"source"`
	Cluster         *string                   `json:"cluster,omitempty"`
	Subject         fleetv1alpha1.ObjectRef   `json:"subject"`
	Resources       []fleetv1alpha1.ObjectRef `json:"resources,omitempty"`
	ResourceCount   int                       `json:"resourceCount"`
	Time            time.Time                 `json:"time"`
	CoveragePercent *int32                    `json:"coveragePercent,omitempty"`
	StaleSince      *time.Time                `json:"staleSince,omitempty"`
}

// envelopeOf returns the record without its data, with at most most of its resources.
func envelopeOf(record evidence.Record, most int) *envelope {
	return &envelope{
		Type: record.Type, Source: record.Source, Cluster: record.Cluster, Subject: record.Subject,
		Resources: record.Resources[:min(len(record.Resources), most)], ResourceCount: len(record.Resources),
		Time: record.Time, CoveragePercent: record.CoveragePercent, StaleSince: record.StaleSince,
	}
}

// show returns e as a tool shows it, with an excerpt of at most a tool result's bytes and of what the budget has left,
// which it takes from the budget.
func (s *Server) show(r *run, e ledger.Entry, budget *int) shown {
	text, err := s.text(e)
	excerpt := excerptOf(text, 0, min(r.limits.ToolResultMaxTokens*4, *budget))
	*budget -= len(excerpt)
	out := shown{ID: e.ID, Kind: string(e.Kind), Stale: stale(e), Excerpt: r.others(string(excerpt)),
		Bytes: len(excerpt), Total: len(text)}
	if err != nil {
		out.Note = err.Error()
	}
	if e.Record != nil {
		out.Record = envelopeOf(*e.Record, maxShownResources)
	}
	return out
}

// others returns v, text or data that others wrote, as the run's caller is shown it: as it is to a runner, and quoted
// to a person's agent, which may do more than vexplain's own agent can, such as run commands.
func (r *run) others(v any) any {
	if r.interactive {
		return quote(v)
	}
	return v
}

// excerptOf returns at most limit bytes of text from offset, cut at a line. A limit that holds no whole character
// gives nothing, so that an excerpt never takes more than its limit.
func excerptOf(text []byte, offset, limit int) []byte {
	if limit < utf8.UTFMax {
		return nil
	}
	excerpt, _ := ledger.Excerpt(ledger.Entry{Output: text}, offset, limit)
	return excerpt
}

// stale says whether e is a record that went stale. A record's entry without its record is stale too, as the check of
// a proposal reads it: nobody knows that it is fresh.
func stale(e ledger.Entry) bool {
	if e.Kind != fleetv1alpha1.LedgerEntryEvidence {
		return false
	}
	return e.Record == nil || e.Record.StaleSince != nil
}

// text returns what a tool may show of e, which every tool that shows an entry reads: a record's data without the
// fields that its type withholds, one field to a line, and any other entry's output as it is. The ledger keeps a
// record with the fields that its type withholds, so nothing of a record reaches a caller but through here.
//
// What is withheld is decided by the entry and by the catalog's word on the entry's type, and never by the playbook,
// which can change during a run. Where that can't be decided, nothing of the entry is shown, and the error says why:
// an entry without its record, a type that nothing serves now or whose word can't be read yet, a finding that doesn't
// name the list it is of, and data that is no JSON.
func (s *Server) text(e ledger.Entry) ([]byte, error) {
	if e.Kind != fleetv1alpha1.LedgerEntryEvidence {
		return e.Output, nil
	}
	unshown := func(why string) ([]byte, error) { return nil, fmt.Errorf("nothing of %s can be shown: %s", e.ID, why) }
	if e.Record == nil {
		return unshown("it is a record without its type, so nobody knows what it withholds")
	}
	served, ok, err := s.o.Evidence.Type(e.Record.Type)
	switch {
	case err != nil:
		return unshown("vexplain-mcp can't read the catalog's word on its type yet: try again")
	case !ok:
		return unshown("nothing serves its type now, so nobody knows what it withholds")
	}
	data := json.RawMessage(e.Output)
	if p := partOf(e); p.Part == partFinding {
		if p.Each == "" {
			return unshown("it is a finding that doesn't say which list of its record it is of, so nobody knows what it withholds")
		}
		data = withholdFinding(data, p.Each, served.Withheld)
	} else {
		data = evidence.Withhold(data, served.Withheld)
	}
	var lines bytes.Buffer
	if len(data) == 0 || json.Indent(&lines, data, "", " ") != nil {
		return unshown("its type withholds all of it, or its data is no JSON")
	}
	return lines.Bytes(), nil
}

// unescape turns a JSON pointer's segment into the key it names.
var unescape = strings.NewReplacer("~1", "/", "~0", "~")

// withholdFinding returns a finding, an entry of the list each of its record's data, without the fields that the
// pointers into that data name. A pointer may name the entry by its index, which the finding doesn't know: it is taken
// to name every entry, so that a field is withheld once too often and never once too rarely.
func withholdFinding(finding json.RawMessage, each string, pointers []string) json.RawMessage {
	var inside []string
	for _, p := range pointers {
		if !strings.HasPrefix(p, "/") {
			return nil // the whole data, or a pointer that doesn't parse
		}
		segments := strings.Split(p, "/") // the first is empty: a pointer starts with a slash
		if segments[1] != "*" && unescape.Replace(segments[1]) != each {
			continue
		}
		if len(segments) <= 3 {
			return nil // the list itself, or a whole entry of it
		}
		inside = append(inside, "/"+strings.Join(segments[3:], "/"))
	}
	return evidence.Withhold(finding, inside)
}

// cutMarker ends a text that clip cut.
const cutMarker = " … (cut)"

// clip returns s when it has at most most characters, and otherwise its start, with cutMarker, in most characters. It
// never cuts inside a character.
func clip(s string, most int) string {
	if utf8.RuneCountInString(s) <= most {
		return s
	}
	keep := most - utf8.RuneCountInString(cutMarker)
	for i := range s { // the byte at which each character starts
		if keep <= 0 {
			return s[:i] + cutMarker
		}
		keep--
	}
	return s
}
