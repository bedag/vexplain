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

package triage

import (
	"context"
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
)

// selection is what an Investigation matches now.
type selection struct {
	matched []cases.Case // open, and matching both sets of conditions, in the order of a hand-out
	impact  triagev1alpha1.InvestigationImpact
}

// conditionError is an error of the match conditions, which an edit of the Investigation or of its playbook mends, and
// no failure of reading: it says what is wrong with them, and nothing is selected.
type conditionError struct{ error }

func (e conditionError) Unwrap() error { return e.error }

// selectCases returns the open cases of the playbook's results that meet the playbook's match conditions and the
// Investigation's, in the order of a hand-out, and what stands behind them. A condition that doesn't compile, or can't
// be evaluated for a case, is a conditionError that names it, and selects nothing: no case is handed out on a condition
// whose answer nobody knows. A case whose finding a condition reads, and whose finding's record is gone or stale, isn't
// selected, since nothing says whether the condition holds for it.
func selectCases(ctx context.Context, o Options, pb *configv1alpha1.Playbook, inv *triagev1alpha1.Investigation,
	results []fleetv1alpha1.Result) (selection, error) {
	if pb.Spec.Triage == nil {
		return selection{}, conditionError{fmt.Errorf("the playbook %s has no triage section", pb.Name)}
	}
	conditions, err := cases.CompileConditions(pb.Spec.Triage.MatchConditions, inv.Spec.MatchConditions)
	if err != nil {
		return selection{}, conditionError{err}
	}
	needsFinding := pb.Spec.Findings != nil && (readsFinding(pb.Spec.Triage.MatchConditions) ||
		readsFinding(inv.Spec.MatchConditions))

	var matched []cases.Case
	for _, c := range cases.Group(pb.Name, results) {
		if !c.Open() {
			continue
		}
		if needsFinding {
			found, err := withFinding(ctx, o.Evidence, pb.Spec.Findings, &c)
			if err != nil {
				return selection{}, err
			}
			if !found {
				continue
			}
		}
		held, err := conditions.Match(c)
		if err != nil {
			return selection{}, conditionError{fmt.Errorf("the case %s: %w", c.Name(), err)}
		}
		if held {
			matched = append(matched, c)
		}
	}
	cases.Order(matched)
	return selection{matched: matched, impact: impactOf(matched, results)}, nil
}

// readsFinding says whether one of the conditions' expressions names the case's finding.
//
// shortcut: a text search, which reads a finding that an expression names only in a string as well; it costs a read of the
// finding's record where none is needed, and is exact where it matters, since no expression reads the finding without
// naming it.
func readsFinding(conditions []configv1alpha1.MatchCondition) bool {
	for _, c := range conditions {
		if strings.Contains(c.Expression, "finding") {
			return true
		}
	}
	return false
}

// withFinding sets the case's finding from the findings record that the hub holds, and says whether it found it: a case
// whose type nothing serves, or whose record holds no fresh entry for its key, has none. It reads as vexplain-mcp does
// when it hands the case over.
func withFinding(ctx context.Context, reader evidence.Reader, findings *configv1alpha1.PlaybookFindings, c *cases.Case) (
	bool, error) {
	if c.Finding != nil {
		return true, nil
	}
	switch _, served, err := reader.Type(findings.Type); {
	case err != nil:
		return false, fmt.Errorf("read the catalog's word on the type %s: %w", findings.Type, err)
	case !served:
		return false, nil
	}
	records, err := reader.Records(ctx, findings.Type, cases.Ref(c.Subject))
	if err != nil {
		return false, fmt.Errorf("read the records of the type %s about the subject of the case %s: %w", findings.Type, c.Name(), err)
	}
	finding, record := evidence.Finding(*findings, records, c.FindingKey)
	if record == nil {
		return false, nil
	}
	c.Finding = finding
	return true, nil
}

// impactOf counts the resources, namespaces and clusters of the results of the matched cases, each once, however many
// cases reach it: what the agent's judgement of the cases touches. A namespace is told by its cluster, and a
// cluster-scoped resource has none.
func impactOf(matched []cases.Case, results []fleetv1alpha1.Result) triagev1alpha1.InvestigationImpact {
	names := sets.New[string]()
	for _, c := range matched {
		names.Insert(c.Name())
	}
	resources, namespaces, clusters := sets.New[string](), sets.New[string](), sets.New[string]()
	for _, r := range results {
		subject := cases.Case{Playbook: r.Playbook, FindingKey: r.Finding}
		if len(subject.FindingKey) == 0 {
			subject.FindingKey = nil
		}
		subject.Subject = subjectOf(r.Subject)
		if !names.Has(subject.Name()) {
			continue
		}
		cluster := ptr.Deref(r.Resource.Cluster, "")
		clusters.Insert(cluster)
		if namespace := ptr.Deref(r.Resource.Namespace, ""); namespace != "" {
			namespaces.Insert(cluster + "/" + namespace)
		}
		resources.Insert(r.Resource.LabelValue())
	}
	return triagev1alpha1.InvestigationImpact{
		Resources: ptr.To(int32(resources.Len())), Namespaces: ptr.To(int32(namespaces.Len())),
		Clusters: ptr.To(int32(clusters.Len())),
	}
}

// subjectOf returns the subject that a result's ref names.
func subjectOf(r fleetv1alpha1.ObjectRef) triagev1alpha1.Subject {
	return triagev1alpha1.Subject{
		Group: ptr.Deref(r.Group, ""), Kind: r.Kind, Cluster: nonEmpty(ptr.Deref(r.Cluster, "")),
		Namespace: nonEmpty(ptr.Deref(r.Namespace, "")), Name: r.Name,
	}
}

// nonEmpty returns a pointer to s, or nil for "", which names nothing.
func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// included returns the types whose records are in the case from the start.
func included(pb *configv1alpha1.Playbook) []configv1alpha1.TriageEvidenceType {
	if pb.Spec.Triage == nil || pb.Spec.Triage.Evidence == nil {
		return nil
	}
	return pb.Spec.Triage.Evidence.Include
}

// current returns the hash of what a run on the case would be given: the finding's key and the records of each included
// type, as vexplain-mcp hashes them when it hands the case over, over the data as the evidence reader gives it, without
// its details and before any withholding. It sets the finding of c when the playbook has a findings line. It is
// cases.ErrIncomplete while the finding's record or an included record is missing or stale, or its type can't be read
// for the case, which are the cases that vexplain-mcp refuses to hand over.
func current(ctx context.Context, reader evidence.Reader, pb *configv1alpha1.Playbook, c *cases.Case) (string, error) {
	if findings := pb.Spec.Findings; findings != nil {
		found, err := withFinding(ctx, reader, findings, c)
		if err != nil {
			return "", err
		}
		if !found {
			return "", fmt.Errorf("%w: no fresh record of %s holds the case's finding", cases.ErrIncomplete, findings.Type)
		}
	}
	// The records are read as vexplain-mcp reads them for get_case, by the same function, so that the hash is the one that
	// a run is given. What the case can't be given at all, as a key that gives no name, is cases.ErrIncomplete.
	include, err := cases.Included(ctx, reader, included(pb), *c)
	if err != nil {
		return "", err
	}
	return cases.InputHash(c.FindingKey, include)
}
