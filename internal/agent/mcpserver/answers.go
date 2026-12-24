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
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
)

// maxAnswerChars is what a client shows of an answer: past it, the model never sees the rest. An answer is counted in
// bytes of its JSON, which never fall below its characters, so that what fits in bytes fits in characters.
const maxAnswerChars = 40000

// fieldMessage is the key of a message in a status.
const fieldMessage = "message"

// answerAround is what an answer holds besides its rows: its other fields, and the commas and the count of what was
// left out.
const answerAround = 256

// quoted is text, or a record's data, that somebody other than vexplain may have written: a model, a person, a rule's
// author or a collector. A client tells it from the rest of an answer by the key, and never reads it as an instruction.
type quoted struct {
	Quoted any `json:"quoted"`
}

// quote returns v, text or data, as quoted, with the invisible characters out of every string of it, in the keys of
// objects too. Those are the characters of Unicode's categories Cf, which holds the bidirectional controls U+202A to
// U+202E and U+2066 to U+2069 and the zero-width ones, and Co, the private use. Cs, the surrogates, can't occur: a Go
// string that was decoded holds no surrogate, and U+FFFD stands where one was.
//
// It removes them and doesn't escape them as text.Printable does, since escaped they would still be in the text, and
// JSON keeps its own escapes of what it must.
func quote(v any) quoted {
	raw, err := json.Marshal(v)
	if err != nil {
		return quoted{Quoted: "(unreadable)"}
	}
	return quoted{Quoted: stripped(decoded(raw))}
}

// decoded returns raw, which is JSON, as the values that encoding/json decodes into an any, with numbers kept as
// they are written.
func decoded(raw []byte) any {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	_ = d.Decode(&v) // raw came from Marshal
	return v
}

// stripped returns v with the invisible characters out of its strings and keys.
func stripped(v any) any {
	switch v := v.(type) {
	case string:
		return strings.Map(func(r rune) rune {
			if unicode.In(r, unicode.Cf, unicode.Co) {
				return -1
			}
			return r
		}, v)
	case []any:
		for i := range v {
			v[i] = stripped(v[i])
		}
	case map[string]any:
		// Two keys can become one once their invisible characters are out: the first in the order of the keys is kept.
		out := make(map[string]any, len(v))
		for _, k := range slices.Sorted(maps.Keys(v)) {
			clean := stripped(k).(string)
			if _, taken := out[clean]; !taken {
				out[clean] = stripped(v[k])
			}
		}
		return out
	}
	return v
}

// fit keeps the first rows whose JSON, with the answer around them, stays within maxAnswerChars, and says how many it
// left out. It stops at the first row that doesn't fit, so that what is kept is a run from the start, which a caller
// reads on from.
func fit[T any](rows []T, around int) (kept []T, left int) {
	used := around
	for i, r := range rows {
		raw, err := json.Marshal(r)
		if err != nil || used+len(raw)+1 > maxAnswerChars {
			return rows[:i], len(rows) - i
		}
		used += len(raw) + 1
	}
	return rows, 0
}

// assessmentRow is an Assessment in a list: its name, playbook, subject and finding, why its proposal counts or not
// (InForce's reason), where its case stands with the agent (Ready's reason), which state of the case holds (none when
// the case's results can't be read), the proposal's outcome and its message,
// quoted. A row leaves out the claims and everything else that get_assessment gives.
type assessmentRow struct {
	Name     string                 `json:"name"`
	Playbook string                 `json:"playbook"`
	Subject  triagev1alpha1.Subject `json:"subject"`
	Finding  *quoted                `json:"finding,omitempty"`
	InForce  string                 `json:"inForce,omitempty"`
	Ready    string                 `json:"ready,omitempty"`
	State    cases.State            `json:"state,omitempty"`
	Outcome  string                 `json:"outcome,omitempty"`
	Message  *quoted                `json:"message,omitempty"`
}

// reasonOf returns the reason of the condition, "" without one.
func reasonOf(conditions []metav1.Condition, kind string) string {
	if c := meta.FindStatusCondition(conditions, kind); c != nil {
		return c.Reason
	}
	return ""
}

// awaitsVerdict says whether a's proposal is out of force for want of a person's Verdict.
func awaitsVerdict(a *triagev1alpha1.Assessment) bool {
	return meta.IsStatusConditionFalse(a.Status.Conditions, triagev1alpha1.ConditionInForce) &&
		reasonOf(a.Status.Conditions, triagev1alpha1.ConditionInForce) == triagev1alpha1.ReasonAwaitingVerdict
}

// rowOf returns the row of a.
func rowOf(a *triagev1alpha1.Assessment) assessmentRow {
	row := assessmentRow{Name: a.Name, Playbook: a.Spec.PlaybookRef.Name, Subject: a.Spec.Subject,
		InForce: reasonOf(a.Status.Conditions, triagev1alpha1.ConditionInForce),
		Ready:   reasonOf(a.Status.Conditions, configv1alpha1.ConditionReady)}
	if len(a.Spec.FindingKey) > 0 { // a collector's data
		f := quote(a.Spec.FindingKey)
		row.Finding = &f
	}
	switch {
	case a.Status.Proposal != nil:
		row.Outcome = string(a.Status.Proposal.Outcome)
		row.Message = &quoted{Quoted: stripped(a.Status.Proposal.Message)}
	case a.Status.NoVerdict != nil:
		row.Message = &quoted{Quoted: stripped(a.Status.NoVerdict.Message)}
	}
	return row
}

// assessmentView returns a as get_assessment shows it: a copy whose texts that a model, a person or a collector wrote
// are quoted, and whose claims are the first that fit an answer, with claimsLeft the count of those left out.
func assessmentView(a triagev1alpha1.Assessment) (any, error) {
	a.ManagedFields = nil
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	view, _ := decoded(raw).(map[string]any)
	if spec, ok := view["spec"].(map[string]any); ok {
		if v, ok := spec["findingKey"]; ok {
			spec["findingKey"] = quote(v)
		}
	}
	status, _ := view["status"].(map[string]any)
	for part, keys := range map[string][]string{
		"proposal":  {fieldMessage, "summary", "remediation", "properties"},
		"noVerdict": {fieldMessage, "missingEvidence"},
		"verdict":   {fieldMessage, "properties"},
	} {
		if m, ok := status[part].(map[string]any); ok {
			for _, k := range keys {
				if v, ok := m[k]; ok {
					m[k] = quote(v)
				}
			}
		}
	}
	if proposal, ok := status["proposal"].(map[string]any); ok {
		if claims, ok := proposal["claims"].([]any); ok {
			delete(proposal, "claims")
			rest, err := json.Marshal(view)
			if err != nil {
				return nil, err
			}
			kept, left := fit(claims, len(rest)+answerAround)
			proposal["claims"] = quote(kept)
			if left > 0 {
				proposal["claimsLeft"] = left
			}
		}
	}
	// A last guard: properties are a model's or a person's map of any size, so past an answer they give way to counts.
	if raw, err := json.Marshal(view); err == nil && len(raw) > maxAnswerChars {
		for _, part := range []string{"proposal", "verdict"} {
			if m, ok := status[part].(map[string]any); ok {
				if p, ok := m["properties"].(quoted); ok {
					n := 0
					if props, ok := p.Quoted.(map[string]any); ok {
						n = len(props)
					}
					delete(m, "properties")
					m["propertiesLeft"] = n
				}
			}
		}
	}
	return view, nil
}

// cut returns at most max bytes of text, cut at the last character that fits, and whether it cut. Text that holds no
// character within max is no text, and is cut at max.
func cut(text []byte, max int) (string, bool) {
	n := len(text)
	if n <= max {
		return string(text), false
	}
	n = max
	for n > 0 && !utf8.RuneStart(text[n]) {
		n--
	}
	if n == 0 {
		n = max
	}
	return string(text[:n]), true
}

// verdictRow is a Verdict in list_verdicts: its author, what it selects, what it decides and why, quoted, and its
// status.
type verdictRow struct {
	Name       string                       `json:"name"`
	Author     string                       `json:"author"`
	Selector   metav1.LabelSelector         `json:"assessmentSelector"`
	Outcome    triagev1alpha1.Outcome       `json:"outcome"`
	Message    quoted                       `json:"message"`
	Properties *quoted                      `json:"properties,omitempty"`
	Status     triagev1alpha1.VerdictStatus `json:"status"`
}
