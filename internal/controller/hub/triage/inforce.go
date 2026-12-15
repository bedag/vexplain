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
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/text"
)

// decision is what counts for one Assessment.
type decision struct {
	inForce     bool
	reason      string                  // one of the reasons of ConditionInForce
	verdict     *triagev1alpha1.Verdict // the Verdict that decides, nil without one
	outcome     triagev1alpha1.Outcome  // the outcome that counts, "" when nothing does
	overruled   bool                    // the deciding Verdict's outcome differs from the proposal's, or there is no proposal
	conflicting []string                // the names of the Verdicts that select it and lost
}

// decide says what counts for a, given the Verdicts that select it and whether its evidence is current. Only a judged
// Assessment gets a decision. On evidence that isn't current nothing counts, whatever selects it. Without a Verdict
// that counts, a proposed fail counts and any other proposal waits for a person. With Verdicts, the most cautious
// outcome among them counts, and among equals the Verdict first by name decides.
func decide(a *triagev1alpha1.Assessment, selecting []triagev1alpha1.Verdict, current bool) decision {
	if phaseOf(a) != judgedPhase {
		return decision{}
	}
	if !current {
		return decision{reason: triagev1alpha1.ReasonSuperseded}
	}
	var deciding *triagev1alpha1.Verdict
	var standing []*triagev1alpha1.Verdict
	for i := range selecting {
		v := &selecting[i]
		if !counts(v) {
			continue
		}
		standing = append(standing, v)
		if deciding == nil {
			deciding = v
			continue
		}
		if c := cautious(v.Spec.Outcome, deciding.Spec.Outcome); c < 0 || (c == 0 && v.Name < deciding.Name) {
			deciding = v
		}
	}
	proposed := a.Status.Proposal
	if deciding == nil {
		switch {
		case proposed == nil:
			return decision{reason: triagev1alpha1.ReasonNoProposal}
		case proposed.Outcome == triagev1alpha1.OutcomeFail:
			return decision{inForce: true, reason: triagev1alpha1.ReasonProposedFail, outcome: triagev1alpha1.OutcomeFail}
		}
		return decision{reason: triagev1alpha1.ReasonAwaitingVerdict}
	}
	d := decision{inForce: true, reason: triagev1alpha1.ReasonVerdict, verdict: deciding, outcome: counted(deciding.Spec.Outcome)}
	d.overruled = proposed == nil || proposed.Outcome != d.outcome
	for _, v := range standing {
		if counted(v.Spec.Outcome) != d.outcome {
			d.conflicting = append(d.conflicting, v.Name)
		}
	}
	slices.Sort(d.conflicting)
	return d
}

// counts says whether a Verdict counts: the controller has seen its generation, and it isn't being deleted.
func counts(v *triagev1alpha1.Verdict) bool {
	return v.DeletionTimestamp.IsZero() && ptr.Deref(v.Status.ObservedGeneration, -1) == v.Generation
}

// counted returns the outcome that a Verdict's outcome counts as: an outcome that this version doesn't know is a warn,
// never a pass.
func counted(o triagev1alpha1.Outcome) triagev1alpha1.Outcome {
	if slices.Contains(outcomes, o) {
		return o
	}
	return triagev1alpha1.OutcomeWarn
}

// cautious orders outcomes: Fail, Warn, Skip, Pass. It is negative when a is more cautious than b, and an outcome that
// this version doesn't know is a Warn.
func cautious(a, b triagev1alpha1.Outcome) int {
	return cmp.Compare(caution(a), caution(b))
}

// caution ranks an outcome, the most cautious first.
func caution(o triagev1alpha1.Outcome) int {
	return slices.Index([]triagev1alpha1.Outcome{triagev1alpha1.OutcomeFail, triagev1alpha1.OutcomeWarn,
		triagev1alpha1.OutcomeSkip, triagev1alpha1.OutcomePass}, counted(o))
}

// inForce writes what counts for the Assessment: for a judged one, the condition InForce and status.verdict, as decide
// says on the Verdicts that select it and on whether its evidence is current; for any other, neither. When the
// evidence can't be read, what is written stays only where it is what current evidence would give, and is otherwise
// superseded until a read succeeds, so that no edit of a Verdict waits for the hub to take a decision back. While the
// controller hasn't seen an edit of a Verdict that selects the Assessment or decides it, a decision on current
// evidence, or the superseded one of evidence that can't be read, which counts nothing, is written only where it is at
// least as cautious as what is written: deciding without the edit could show the pass of a less cautious Verdict that
// the edited one outweighed, or take back the fail of the edited one, while a more cautious decision, such as a
// proposed fail, shows at once, and a Verdict that stays unseen keeps no pass.
//
// shortcut: each look at a judged Assessment reads its evidence again, and the controller looks at one Assessment at a
// time, so a Verdict over many Assessments costs one read of each and delays the hand-outs behind it; hash a case again
// only when one of its records moved, once the controller watches the hub's Evidence.
func (r *assessments) inForce(ctx context.Context, a *triagev1alpha1.Assessment) error {
	var d decision
	var why string
	var unread error
	if phaseOf(a) == judgedPhase {
		selecting, err := r.selecting(ctx, a)
		if err != nil {
			return err
		}
		var current bool
		current, why, unread = r.currentOf(ctx, a)
		d = decide(a, selecting, current || unread != nil)
		if unread != nil {
			logf.FromContext(ctx).Error(unread, "Could not read the evidence of a judged case", "assessment", a.Name)
			if !apply(a.DeepCopy(), d, why) {
				return unread
			}
			d, why = decide(a, selecting, false), "its evidence can't be read now"
		}
		if current || unread != nil {
			pending, err := r.unseenVerdict(ctx, a, selecting)
			if err != nil {
				return err
			}
			if pending && cautious(d.countedAs(), writtenAs(a)) > 0 {
				return unread
			}
		}
	}
	if !apply(a, d, why) {
		return unread
	}
	if err := r.Status().Update(ctx, a); err != nil {
		return fmt.Errorf("write what counts of the Assessment %s: %w", a.Name, err)
	}
	return unread
}

// selecting returns the Verdicts whose selector matches the Assessment's labels. A selector that doesn't convert
// selects nothing; the Verdict's own status says so.
func (r *assessments) selecting(ctx context.Context, a *triagev1alpha1.Assessment) ([]triagev1alpha1.Verdict, error) {
	var list triagev1alpha1.VerdictList
	if err := r.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list the Verdicts: %w", err)
	}
	return selectingOf(list.Items, a.Labels), nil
}

// unseenVerdict says whether the controller hasn't seen the generation of a Verdict that selects the Assessment, or of
// the Verdict that its status.verdict names, which is read by its name, since an edit can take the Assessment out of
// its selector. A Verdict being deleted is none of them: the controller never sees its last generation, and it counts
// for nothing.
func (r *assessments) unseenVerdict(ctx context.Context, a *triagev1alpha1.Assessment,
	selecting []triagev1alpha1.Verdict) (bool, error) {
	for i := range selecting {
		if unseen(&selecting[i]) {
			return true, nil
		}
	}
	if a.Status.Verdict == nil {
		return false, nil
	}
	var v triagev1alpha1.Verdict
	switch err := r.Get(ctx, client.ObjectKey{Name: a.Status.Verdict.Name}, &v); {
	case apierrors.IsNotFound(err):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("read the Verdict %s: %w", a.Status.Verdict.Name, err)
	}
	return unseen(&v), nil
}

// unseen says whether the controller hasn't seen the Verdict's generation, while it isn't being deleted.
func unseen(v *triagev1alpha1.Verdict) bool {
	return v.DeletionTimestamp.IsZero() && ptr.Deref(v.Status.ObservedGeneration, -1) != v.Generation
}

// countedAs returns the outcome that the decision counts as, to compare its caution: its outcome where something
// counts, and otherwise a warn, since a finding that nothing settles stays open.
func (d decision) countedAs() triagev1alpha1.Outcome {
	if d.inForce {
		return d.outcome
	}
	return triagev1alpha1.OutcomeWarn
}

// writtenAs returns the outcome that what is written of the Assessment counts as, as countedAs does for a decision: a
// fail for an agent's fail that counts, the outcome of the deciding Verdict for a Verdict, and otherwise a warn.
func writtenAs(a *triagev1alpha1.Assessment) triagev1alpha1.Outcome {
	c := meta.FindStatusCondition(a.Status.Conditions, triagev1alpha1.ConditionInForce)
	switch {
	case c == nil || c.Status != metav1.ConditionTrue:
	case c.Reason == triagev1alpha1.ReasonProposedFail:
		return triagev1alpha1.OutcomeFail
	case c.Reason == triagev1alpha1.ReasonVerdict && a.Status.Verdict != nil:
		return counted(a.Status.Verdict.Outcome)
	}
	return triagev1alpha1.OutcomeWarn
}

// selectingOf returns the Verdicts of all whose selector matches the labels.
func selectingOf(all []triagev1alpha1.Verdict, set map[string]string) []triagev1alpha1.Verdict {
	var out []triagev1alpha1.Verdict
	for _, v := range all {
		if s, err := metav1.LabelSelectorAsSelector(&v.Spec.AssessmentSelector); err == nil && s.Matches(labels.Set(set)) {
			out = append(out, v)
		}
	}
	return out
}

// currentOf says whether the Assessment's evidence is current: its inputHash is the hash of what a run on its case
// would be given now. A missing hash or playbook, and a case whose records are missing, stale or refused, are not
// current, and why says so. A read that failed is unread, which says nothing about the case.
func (r *assessments) currentOf(ctx context.Context, a *triagev1alpha1.Assessment) (ok bool, why string, unread error) {
	judgedOn := ptr.Deref(a.Status.InputHash, "")
	if judgedOn == "" {
		return false, "it holds no hash of the evidence it was judged on", nil
	}
	var pb configv1alpha1.Playbook
	switch err := r.Get(ctx, client.ObjectKey{Name: a.Spec.PlaybookRef.Name}, &pb); {
	case apierrors.IsNotFound(err):
		return false, fmt.Sprintf("its playbook %s doesn't exist", a.Spec.PlaybookRef.Name), nil
	case err != nil:
		return false, "", fmt.Errorf("read the playbook %s: %w", a.Spec.PlaybookRef.Name, err)
	}
	c := cases.Case{Playbook: pb.Name, Subject: a.Spec.Subject, FindingKey: a.Spec.FindingKey}
	now, err := current(ctx, r.opts.Evidence, &pb, &c)
	switch {
	case errors.Is(err, cases.ErrIncomplete):
		return false, "the case's evidence is incomplete: " + err.Error(), nil
	case err != nil:
		return false, "", fmt.Errorf("hash the evidence of the case %s: %w", a.Name, err)
	case now != judgedOn:
		return false, "its evidence changed since the agent judged the case", nil
	}
	return true, "", nil
}

// apply sets the decision in the Assessment's status, and says whether that changed it. Without a decision, it takes
// InForce and status.verdict away.
func apply(a *triagev1alpha1.Assessment, d decision, why string) bool {
	if d.reason == "" {
		changed := meta.RemoveStatusCondition(&a.Status.Conditions, triagev1alpha1.ConditionInForce)
		if a.Status.Verdict != nil {
			a.Status.Verdict, changed = nil, true
		}
		return changed
	}
	var verdict *triagev1alpha1.DecidingVerdict
	if d.verdict != nil {
		verdict = &triagev1alpha1.DecidingVerdict{Name: d.verdict.Name, Outcome: d.outcome,
			Message: d.verdict.Spec.Message, Properties: d.verdict.Spec.Properties}
		// A Verdict that confirms the proposal and sets no facts of its own keeps the proposal's.
		if p := a.Status.Proposal; len(verdict.Properties) == 0 && p != nil && p.Outcome == d.outcome {
			verdict.Properties = p.Properties
		}
	}
	changed := !equality.Semantic.DeepEqual(a.Status.Verdict, verdict)
	a.Status.Verdict = verdict
	status := metav1.ConditionFalse
	if d.inForce {
		status = metav1.ConditionTrue
	}
	return meta.SetStatusCondition(&a.Status.Conditions, metav1.Condition{Type: triagev1alpha1.ConditionInForce,
		Status: status, Reason: d.reason, Message: text.CutChars(text.Printable(messageOf(a, d, why)), maxMessageChars),
		ObservedGeneration: a.Generation}) || changed
}

// messageOf says in a line what counts of the Assessment, and why.
func messageOf(a *triagev1alpha1.Assessment, d decision, why string) string {
	p := a.Status.Proposal
	switch d.reason {
	case triagev1alpha1.ReasonSuperseded:
		return "Nothing of the Assessment counts: " + why + "."
	case triagev1alpha1.ReasonNoProposal:
		return "The run ended without a proposal, and no Verdict decides the case."
	case triagev1alpha1.ReasonProposedFail:
		return "The agent's proposal of Fail counts until a Verdict decides the case."
	case triagev1alpha1.ReasonAwaitingVerdict:
		return fmt.Sprintf("The agent's proposal of %s waits for a Verdict.", p.Outcome)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "The Verdict %s decides %s", d.verdict.Name, d.outcome)
	switch {
	case p == nil:
		b.WriteString(", where the agent reached no verdict")
	case d.overruled:
		fmt.Fprintf(&b, ", which overrules the agent's proposal of %s", p.Outcome)
	}
	if d.verdict.Spec.Outcome != d.outcome {
		fmt.Fprintf(&b, "; its outcome %q is one that this version doesn't know, so it counts as %s",
			d.verdict.Spec.Outcome, d.outcome)
	}
	if len(d.conflicting) > 0 {
		fmt.Fprintf(&b, "; it is more cautious than %s, which select the case too", strings.Join(d.conflicting, ", "))
	}
	b.WriteString(".")
	return b.String()
}
