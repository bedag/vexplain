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

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
)

// The specs are in the external package triage_test, since the suite starts a manager through internal/setup, which
// imports this package. What they check of the package's own functions comes through here.

// Selection is a selection with its fields open.
type Selection struct {
	Matched []cases.Case
	Waiting int
	Impact  triagev1alpha1.InvestigationImpact
}

// SelectCases is selectCases.
func SelectCases(ctx context.Context, o Options, pb *configv1alpha1.Playbook, inv *triagev1alpha1.Investigation,
	results []fleetv1alpha1.Result) (Selection, error) {
	groups := cases.NewGroups(pb.Name)
	groups.Add(results)
	s, err := selectCases(ctx, o, pb, inv, groups)
	return Selection{Matched: s.matched, Waiting: s.waiting, Impact: s.impact}, err
}

// Labeller returns the labelsOf of a reconciler of its own, which remembers the fields that it said went without a label.
func Labeller() func(context.Context, cases.Case) map[string]string {
	return (&reconciler{}).labelsOf
}

// NewReconciler returns the Investigation reconciler over c, which stands for the cluster's API server, its cache and
// the hub API server alike.
func NewReconciler(c client.WithWatch, o Options) reconcile.Reconciler {
	return &reconciler{Client: c, reader: c, opts: o}
}

// Looks returns the requests that the look of the Assessment reconciler r, which NewAssessmentReconciler made, asks for.
func Looks(r reconcile.Reconciler) []reconcile.Request {
	return r.(*assessments).looks(context.Background(), nil)
}

// WarnOfMissingAddresses is warnOfMissingAddresses.
var WarnOfMissingAddresses = warnOfMissingAddresses

// Decision is a decision with its fields open, and its Verdict by name.
type Decision struct {
	InForce     bool
	Reason      string
	Verdict     string
	Outcome     triagev1alpha1.Outcome
	Overruled   bool
	Conflicting []string
}

// Decide is decide.
func Decide(a *triagev1alpha1.Assessment, selecting []triagev1alpha1.Verdict, current bool) Decision {
	d := decide(a, selecting, current)
	out := Decision{InForce: d.inForce, Reason: d.reason, Outcome: d.outcome, Overruled: d.overruled,
		Conflicting: d.conflicting}
	if d.verdict != nil {
		out.Verdict = d.verdict.Name
	}
	return out
}

// Cautious is cautious.
var Cautious = cautious

// MaxMessageChars is maxMessageChars.
const MaxMessageChars = maxMessageChars

// VerdictIndex is the field index of the Assessments by the Verdict that decides them, which a fake API server must
// keep with DecidingVerdictOf.
const VerdictIndex = verdictIndex

// DecidingVerdictOf is decidingVerdictOf.
var DecidingVerdictOf = decidingVerdictOf

// VerdictUpdateDecides says whether the Assessment controller's watch passes the update of a Verdict from old to new.
func VerdictUpdateDecides(old, new *triagev1alpha1.Verdict) bool {
	return decisive.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: new})
}

// NewVerdictReconciler returns the Verdict reconciler over c, which stands for the cluster's API server and its cache.
func NewVerdictReconciler(c client.Client) reconcile.Reconciler {
	return &verdicts{Client: c}
}

// AssessmentsOfVerdicts returns the requests that a change of the Verdicts, before and after it, asks of the Assessment
// reconciler r, which NewAssessmentReconciler made.
func AssessmentsOfVerdicts(r reconcile.Reconciler, verdicts ...client.Object) []reconcile.Request {
	return r.(*assessments).assessmentsOfVerdicts(context.Background(), verdicts...)
}

// NewAssessmentReconciler returns the Assessment reconciler over c, which stands for the cluster's API server, its cache
// and the hub API server alike. wake hears of each Send that returned, by the name of its Assessment.
func NewAssessmentReconciler(c client.WithWatch, o Options, wake func(name string)) reconcile.Reconciler {
	return &assessments{Client: c, reader: c, opts: o, handouts: newHandouts(), wake: wake}
}

// Apply is apply over the decision that decide gives for a, and says whether it changed a.
func Apply(a *triagev1alpha1.Assessment, selecting []triagev1alpha1.Verdict, current bool) bool {
	return apply(a, decide(a, selecting, current), "")
}
