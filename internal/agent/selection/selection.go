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

// Package selection picks an Investigation's cases: it reads the results of the Investigation's playbook from the hub
// API server, groups them into cases, and keeps the open ones that the conditions of the playbook and of the
// Investigation select. The triage controller hands them out, and vexplain-mcp tells what an Investigation would pick.
package selection

import (
	"context"
	"fmt"
	"strings"

	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/fleetclient"
)

// Selection is what an Investigation picks now.
type Selection struct {
	// Cases are open, and meet both sets of conditions, in the order of a hand-out.
	Cases []cases.Case
	// Waiting names the cases that aren't open only because their warns wait for evidence, and that the conditions
	// don't rule out.
	Waiting []string
	// Impact is what the agent's judgement of Cases touches.
	Impact triagev1alpha1.InvestigationImpact
}

// ConditionError is an error of the match conditions, which an edit of the Investigation or of its playbook mends, and
// no failure of reading: it says what is wrong with them, and nothing is selected.
type ConditionError struct{ error }

func (e ConditionError) Unwrap() error { return e.error }

// Select picks the open cases of every result of pb that meet pb's match conditions and inv's.
func Select(ctx context.Context, hub client.Reader, reader evidence.Reader, pb *configv1alpha1.Playbook,
	inv *triagev1alpha1.Investigation) (Selection, error) {
	groups := cases.NewGroups(pb.Name)
	if err := fleetclient.ListResults(ctx, hub, groups.Add,
		client.MatchingLabels{fleetv1alpha1.LabelPlaybook: pb.Name}); err != nil {
		return Selection{}, fmt.Errorf("list the results of the playbook %s: %w", pb.Name, err)
	}
	return selectCases(ctx, reader, pb, inv, groups)
}

// selectCases returns the open cases of groups that meet the playbook's match conditions and the Investigation's, in
// the order of a hand-out, and what stands behind them. A condition that doesn't compile, or can't be evaluated for an
// open case, is a ConditionError that names it, and selects nothing: no case is handed out on a condition whose answer
// nobody knows. A case whose finding a condition reads, and whose finding's record is gone or stale, isn't selected,
// since nothing says whether the condition holds for it.
//
// It counts as waiting the cases whose warns all wait for evidence, and that meet the conditions: once the evidence is
// back, the rules settle them, or they open. A condition that can't be evaluated for such a case counts it as well,
// rather than stall every case of the Investigation, since a warn held open lacks the properties that the rule that
// couldn't run would have set.
func selectCases(ctx context.Context, reader evidence.Reader, pb *configv1alpha1.Playbook,
	inv *triagev1alpha1.Investigation, groups *cases.Groups) (Selection, error) {
	if pb.Spec.Triage == nil {
		return Selection{}, ConditionError{fmt.Errorf("the playbook %s has no triage section", pb.Name)}
	}
	conditions, err := cases.CompileConditions(pb.Spec.Triage.MatchConditions, inv.Spec.MatchConditions)
	if err != nil {
		return Selection{}, ConditionError{err}
	}
	needsFinding := pb.Spec.Findings != nil && (readsFinding(pb.Spec.Triage.MatchConditions) ||
		readsFinding(inv.Spec.MatchConditions))

	var s Selection
	for _, c := range groups.Cases() {
		if c.Results.Warn == 0 {
			continue
		}
		if needsFinding {
			found, err := WithFinding(ctx, reader, pb.Spec.Findings, &c)
			if err != nil {
				return Selection{}, err
			}
			if !found {
				continue
			}
		}
		held, err := conditions.Match(c)
		switch {
		case err != nil && c.Open():
			return Selection{}, ConditionError{fmt.Errorf("the case %s: %w", c.Name(), err)}
		case held && c.Open():
			s.Cases = append(s.Cases, c)
		case held || err != nil:
			s.Waiting = append(s.Waiting, c.Name())
		}
	}
	cases.Order(s.Cases)
	clusters, namespaces, resources := groups.Reach(s.Cases)
	s.Impact = triagev1alpha1.InvestigationImpact{
		Resources: ptr.To(int32(resources)), Namespaces: ptr.To(int32(namespaces)), Clusters: ptr.To(int32(clusters)),
	}
	return s, nil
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

// WithFinding sets the case's finding from the findings record that the hub holds, and says whether it found it: a case
// whose type nothing serves, or whose record holds no fresh entry for its key, has none. It reads as vexplain-mcp does
// when it hands the case over.
func WithFinding(ctx context.Context, reader evidence.Reader, findings *configv1alpha1.PlaybookFindings, c *cases.Case) (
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
