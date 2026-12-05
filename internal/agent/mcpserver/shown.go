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
	"strings"
	"time"
	"unicode/utf8"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
)

// shown is an entry as a tool shows it: what it is, and an excerpt of its text. An excerpt that was cut has fewer
// bytes than the text's total, and read_evidence reads on.
type shown struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Stale   bool      `json:"stale"`
	Record  *envelope `json:"record,omitempty"`
	Excerpt string    `json:"excerpt"`
	Bytes   int       `json:"bytes"`
	Total   int       `json:"total"`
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

// show returns e as a tool shows it, with an excerpt of at most a tool result's bytes and of what the budget has left,
// which it takes from the budget.
func (s *Server) show(r *run, e ledger.Entry, budget *int) shown {
	text := s.text(r, e)
	excerpt := excerptOf(text, 0, min(r.limits.ToolResultMaxTokens*4, *budget))
	*budget -= len(excerpt)
	out := shown{ID: e.ID, Kind: string(e.Kind), Stale: stale(e), Excerpt: string(excerpt), Bytes: len(excerpt), Total: len(text)}
	if record := e.Record; record != nil {
		out.Record = &envelope{
			Type: record.Type, Source: record.Source, Cluster: record.Cluster, Subject: record.Subject,
			Resources: record.Resources[:min(len(record.Resources), maxShownResources)], ResourceCount: len(record.Resources),
			Time: record.Time, CoveragePercent: record.CoveragePercent, StaleSince: record.StaleSince,
		}
	}
	return out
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
// record whole, for people, so nothing of a record reaches a caller but through here. A record whose type nothing
// serves shows nothing, since nobody knows what it withholds.
func (s *Server) text(r *run, e ledger.Entry) []byte {
	if e.Kind != fleetv1alpha1.LedgerEntryEvidence {
		return e.Output
	}
	if e.Record == nil {
		return nil
	}
	served, ok := s.o.Evidence.Type(e.Record.Type)
	if !ok {
		return nil
	}
	data := json.RawMessage(e.Output)
	if findings := r.playbook.Spec.Findings; findings != nil && partOf(e).Part == partFinding {
		data = withholdFinding(data, findings.Each, served.Withheld)
	} else {
		data = evidence.Withhold(data, served.Withheld)
	}
	var lines bytes.Buffer
	if len(data) == 0 || json.Indent(&lines, data, "", " ") != nil {
		return nil
	}
	return lines.Bytes()
}

// unescape turns a JSON pointer's segment into the key it names.
var unescape = strings.NewReplacer("~1", "/", "~0", "~")

// withholdFinding returns a finding, an entry of the list each of its record's data, without the fields that the
// pointers into that data name. A pointer may name the entry by its index, which the finding doesn't know: it is taken
// to name every entry, so that a field is withheld once too often and never once too rarely.
func withholdFinding(finding json.RawMessage, each string, pointers []string) json.RawMessage {
	var inside []string
	for _, p := range pointers {
		if p == "" {
			return nil
		}
		segments := strings.Split(p, "/") // the first is empty: a pointer starts with a slash
		if len(segments) < 2 || segments[0] != "" || (segments[1] != "*" && unescape.Replace(segments[1]) != each) {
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
