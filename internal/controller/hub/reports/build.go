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

package reports

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

const (
	// ManagedByLabel and ManagedBy mark each report that the builder writes: it compares, rewrites and deletes only those.
	ManagedByLabel = "app.kubernetes.io/managed-by"
	ManagedBy      = "vexplain"
	// Source is every row's source: the tool that made the result, in OpenReports' words.
	Source = "vexplain"
	// MaxResults is the most rows a report holds, the API's bound; MaxResultBytes the most bytes of JSON its rows take,
	// what the spoke's memory allows for one write.
	MaxResults     = 10000
	MaxResultBytes = 8 << 20
)

// maxReadable is the longest readable part of a report's name: with a dash and 10 hex digits after it, the name keeps
// to the 253 characters of a DNS subdomain.
const maxReadable = 242

// caution is the order in which a report past its limits keeps its rows, the most cautious first, as the engine ranks
// outcomes.
var caution = []clusterv1alpha1.Result{
	clusterv1alpha1.ResultFail, clusterv1alpha1.ResultWarn, clusterv1alpha1.ResultError, clusterv1alpha1.ResultPass,
	clusterv1alpha1.ResultSkip,
}

// urgencies lists the steps of a result's urgency from the most urgent, and last none, as the engine ranks them.
var urgencies = []configv1alpha1.RuleUrgency{
	configv1alpha1.RuleUrgencyImmediate, configv1alpha1.RuleUrgencyOutOfCycle, configv1alpha1.RuleUrgencyScheduled,
	configv1alpha1.RuleUrgencyDefer, "",
}

// urgencyRank returns the place of step in urgencies. A step that isn't known counts as none, as the engine counts it.
func urgencyRank(step string) int {
	if i := slices.Index(urgencies, configv1alpha1.RuleUrgency(step)); i >= 0 {
		return i
	}
	return len(urgencies) - 1
}

// Name returns the name of the report about the resource of group, kind and name.
//
// The kind and the name, lowercased, with a dash for every character but a-z and 0-9, make it readable; the first 10
// hex digits of the SHA-256 of "<group>/<kind>/<name>" keep apart the resources that read alike, such as two of one
// kind and name in two groups. The readable part is cut so that the name is a DNS subdomain.
func Name(group, kind, name string) string {
	dashed := strings.Map(func(r rune) rune {
		if 'a' <= r && r <= 'z' || '0' <= r && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(kind+"-"+name))
	sum := sha256.Sum256([]byte(group + "/" + kind + "/" + name))
	return strings.Trim(dashed[:min(len(dashed), maxReadable)], "-") + "-" + hex.EncodeToString(sum[:])[:10]
}

// Subject writes a result's subject as a report's row names it: Kind.group/namespace/name, without the group or the
// namespace where it has none, and without its cluster, which is the report's.
func Subject(r fleetv1alpha1.ObjectRef) string {
	s := schema.GroupKind{Group: ptr.Deref(r.Group, ""), Kind: r.Kind}.String()
	if r.Namespace != nil {
		s += "/" + *r.Namespace
	}
	return s + "/" + r.Name
}

// Content is what a report says about its resource, in a Report or a ClusterReport alike.
type Content struct {
	Scope   clusterv1alpha1.ReportScope
	Summary clusterv1alpha1.ReportSummary
	Results []clusterv1alpha1.ReportResult
	// Urgency is the most urgent step of the results that neither pass nor skip, which the report's label
	// clusterv1alpha1.LabelUrgency holds, on a report that holds its error row in their place too; empty without one.
	Urgency string
}

// row is a report's row, with what orders it and what it takes.
type row struct {
	clusterv1alpha1.ReportResult
	subject string // the subject, as the row names it
	finding string // the JSON of the finding; empty for the subject's own result, which comes before its findings
	urgency string // the result's own property urgency, which a field of its finding can hide in the row's properties
	encoded string // the row's JSON, once build has it: the last key that orders it, and, with a comma, what it takes
	at      int    // the row's place in row order
}

// Build returns the content of the report about resource, whose kind its cluster serves at apiVersion, from the
// resource's results.
//
// It writes a row per result, in the order of policy, subject and finding. The summary counts each result as its row
// names it, and the urgency is the most urgent step that a result whose row neither passes nor skips holds as its own
// property urgency. Past MaxResults rows, or MaxResultBytes of their JSON, it keeps the most cautious rows that fit,
// and the summary and the urgency still count every result, so that a report cut short says so by its arithmetic and
// keeps the step of a row that it leaves out. The content shares no pointer with the results, since a client that
// decodes a server's reply into a report writes through the report's pointers.
func Build(resource fleetv1alpha1.ObjectRef, apiVersion string, results []fleetv1alpha1.Result) Content {
	rows := make([]row, 0, len(results))
	for _, r := range results {
		rows = append(rows, newRow(r))
	}
	return build(resource, apiVersion, rows)
}

// build returns what Build does, from the rows of the resource's results, whose order it changes. It encodes each row
// here, so that rows waiting for their report don't hold their JSON as well.
func build(resource fleetv1alpha1.ObjectRef, apiVersion string, rows []row) Content {
	counts := map[clusterv1alpha1.Result]int32{}
	for i := range rows {
		counts[rows[i].Result]++
		// A row can't fail to marshal.
		encoded, _ := json.Marshal(rows[i].ReportResult)
		rows[i].encoded = string(encoded)
	}
	// Rows of one policy, subject and finding, as of two subjects that a row names alike, are settled by their JSON, so
	// that the report depends on its results and not on the order of a list. The JSON is long, so only a tie compares it.
	slices.SortFunc(rows, func(a, b row) int {
		order := cmp.Or(cmp.Compare(a.Policy, b.Policy), cmp.Compare(a.subject, b.subject), cmp.Compare(a.finding, b.finding))
		if order != 0 {
			return order
		}
		return cmp.Compare(a.encoded, b.encoded)
	})
	return Content{
		Scope: clusterv1alpha1.ReportScope{
			APIVersion: apiVersion, Kind: resource.Kind, Namespace: clone(resource.Namespace), Name: resource.Name,
		},
		Summary: clusterv1alpha1.ReportSummary{
			Pass:  ptr.To(counts[clusterv1alpha1.ResultPass]),
			Fail:  ptr.To(counts[clusterv1alpha1.ResultFail]),
			Warn:  ptr.To(counts[clusterv1alpha1.ResultWarn]),
			Error: ptr.To(counts[clusterv1alpha1.ResultError]),
			Skip:  ptr.To(counts[clusterv1alpha1.ResultSkip]),
		},
		Results: mostCautious(rows),
		Urgency: mostUrgent(rows),
	}
}

// mostUrgent returns the most urgent step that a row which neither passes nor skips holds as its result's own
// urgency; empty without one.
func mostUrgent(rows []row) string {
	urgency := urgencyRank("")
	for _, r := range rows {
		if r.Result != clusterv1alpha1.ResultPass && r.Result != clusterv1alpha1.ResultSkip {
			urgency = min(urgency, urgencyRank(r.urgency))
		}
	}
	return string(urgencies[urgency])
}

// reportResult names a result's outcome in a report row's words. A word it doesn't know is an error rather than a
// pass, so that a value one API gains and the other lacks can't read as fine.
func reportResult(o fleetv1alpha1.Outcome) clusterv1alpha1.Result {
	switch o {
	case fleetv1alpha1.OutcomePass:
		return clusterv1alpha1.ResultPass
	case fleetv1alpha1.OutcomeFail:
		return clusterv1alpha1.ResultFail
	case fleetv1alpha1.OutcomeWarn:
		return clusterv1alpha1.ResultWarn
	case fleetv1alpha1.OutcomeSkip:
		return clusterv1alpha1.ResultSkip
	}
	return clusterv1alpha1.ResultError
}

// newRow returns the row of r, without its JSON, which build adds. Its properties are r's own, then the fields of r's
// finding over them, then the subject over both, so that no property of a rule makes the row lie about which finding or
// subject it is.
func newRow(r fleetv1alpha1.Result) row {
	subject := Subject(r.Subject)
	properties := make(map[string]string, len(r.Properties)+len(r.Finding)+1)
	maps.Copy(properties, r.Properties)
	maps.Copy(properties, r.Finding)
	properties["subject"] = subject
	out := row{
		ReportResult: clusterv1alpha1.ReportResult{
			Source: Source, Policy: r.Playbook, Rule: clone(r.Rule), Result: reportResult(r.Outcome),
			Message: clone(r.Message), Properties: properties, Timestamp: &metav1.Timestamp{Seconds: r.Time.Unix()},
		},
		subject: subject,
		urgency: r.Properties[fleetv1alpha1.PropertyUrgency],
	}
	// A map of strings can't fail to marshal.
	if len(r.Finding) > 0 {
		finding, _ := json.Marshal(r.Finding)
		out.finding = string(finding)
	}
	return out
}

// clone returns a pointer to a copy of what p points to, or nil.
func clone[T any](p *T) *T {
	if p == nil {
		return nil
	}
	return ptr.To(*p)
}

// mostCautious returns the rows that fit a report's limits, in row order. It takes them in the order of caution, each
// outcome in row order, and stops at the first that doesn't fit: a smaller row after it would show while a more
// cautious one, or an earlier one of its outcome, is left out.
func mostCautious(rows []row) []clusterv1alpha1.ReportResult {
	for i := range rows {
		rows[i].at = i
	}
	slices.SortFunc(rows, func(a, b row) int {
		return cmp.Or(cmp.Compare(slices.Index(caution, a.Result), slices.Index(caution, b.Result)), cmp.Compare(a.at, b.at))
	})
	size := 0
	for i, r := range rows {
		size += len(r.encoded) + 1 // the row's JSON, and the comma after it
		if i == MaxResults || size > MaxResultBytes {
			rows = rows[:i]
			break
		}
	}
	slices.SortFunc(rows, func(a, b row) int { return cmp.Compare(a.at, b.at) })
	kept := make([]clusterv1alpha1.ReportResult, len(rows))
	for i, r := range rows {
		kept[i] = r.ReportResult
	}
	return kept
}
