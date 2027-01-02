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
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/selection"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/schedule"
	"github.com/bedag/vexplain/internal/settings"
	"github.com/bedag/vexplain/internal/text"
)

// maxMessageChars is the most characters of a condition message that the controller writes: an error is text that no
// schema bounds.
const maxMessageChars = 1024

// The controller reads and finalizes the Investigations, and writes their status. It reads the Playbooks, whose
// triage section says what a case rests on, and the OperatorConfig, whose switch stops the agent.
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=investigations,verbs=get;list;watch;update
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=investigations/status,verbs=update
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=playbooks;operatorconfigs,verbs=get;list;watch

// It lists the Results of a playbook in the hub API server, without a cache.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=results,verbs=list

// It lists and watches the Assessments, creates one for each case that it queues, writes the status of a queued one,
// and deletes the queued ones of an Investigation that is deleted or disabled.
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=assessments,verbs=list;watch;create;delete
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=assessments/status,verbs=update

// notSyncedRetry is how soon an Investigation is looked at again while the hub's evidence isn't read yet, or its
// playbook isn't checked yet.
const notSyncedRetry = 5 * time.Second

// errNotChecked says that the Playbook's controller hasn't checked the triage section as it is now.
var errNotChecked = errors.New("the playbook's triage section isn't checked yet")

// Reconcile selects the open cases of the Investigation's playbook, queues an Assessment for each, up to maxCases, and
// writes what it found into the Investigation's status. It returns the errors of reading, and of writing the Assessments
// and the status, so that the request is retried; what an edit of the Investigation, of its playbook or of the
// OperatorConfig mends is reported in the Ready condition, and waits for the edit.
func (r *reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	// The Investigation is read as it is, not from the cache: its counts are what keeps a pass from handing out more than
	// maxCases, and a cached copy that lags behind the status that the last pass wrote would count them again.
	var inv triagev1alpha1.Investigation
	if err := r.reader.Get(ctx, req.NamespacedName, &inv); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !inv.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.release(ctx, &inv)
	}
	if controllerutil.AddFinalizer(&inv, finalizer) {
		if err := r.Update(ctx, &inv); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}
	status := inv.Status.DeepCopy()
	// Every pass writes the sums of the Investigation's Assessments, complete or held as it is.
	if err := r.sum(ctx, &inv, status); err != nil {
		return ctrl.Result{}, err
	}
	switch err := r.pass(ctx, &inv, status); {
	case errors.Is(err, evidence.ErrNotSynced), errors.Is(err, errNotChecked):
		// The catalog's word isn't read yet, as just after a start, or the playbook was just changed: no condition says
		// so, since it passes by itself. The check writes the Playbook's status alone, which wakes no Investigation.
		return ctrl.Result{RequeueAfter: notSyncedRetry}, nil
	case err != nil:
		return ctrl.Result{}, err
	}
	conditions.Observe(&status.ObservedGeneration, inv.Generation)
	if equality.Semantic.DeepEqual(inv.Status, *status) {
		return ctrl.Result{}, nil
	}
	inv.Status = *status
	return ctrl.Result{}, client.IgnoreNotFound(r.Status().Update(ctx, &inv))
}

// release lets a deleted Investigation go once its queued cases are withdrawn.
func (r *reconciler) release(ctx context.Context, inv *triagev1alpha1.Investigation) error {
	if !controllerutil.ContainsFinalizer(inv, finalizer) {
		return nil
	}
	if err := r.withdraw(ctx, inv); err != nil {
		return err
	}
	controllerutil.RemoveFinalizer(inv, finalizer)
	return client.IgnoreNotFound(r.Update(ctx, inv))
}

// enabled says whether the Investigation hands cases out: its state is Enabled, as an absent one is. A state that the
// operator doesn't know stops the hand-outs, since an unknown value never means "go".
func enabled(inv *triagev1alpha1.Investigation) bool {
	state := ptr.Deref(inv.Spec.State, triagev1alpha1.InvestigationEnabled)
	return state == triagev1alpha1.InvestigationEnabled || state == ""
}

// triggerOf returns the Investigation's trigger type: Once, when it names none.
func triggerOf(inv *triagev1alpha1.Investigation) triagev1alpha1.InvestigationTriggerType {
	if inv.Spec.Trigger == nil || inv.Spec.Trigger.Type == "" {
		return triagev1alpha1.TriggerOnce
	}
	return inv.Spec.Trigger.Type
}

// pass looks at the Investigation once, and sets status to what it found and did. It stops at the first thing that
// keeps the Investigation from selecting, and says it in the Ready condition. It returns an error for a failed read or
// write, which leaves the status as it was.
func (r *reconciler) pass(ctx context.Context, inv *triagev1alpha1.Investigation, status *triagev1alpha1.InvestigationStatus) error {
	now := r.opts.Clock.Now()
	ready := func(s metav1.ConditionStatus, h hold) {
		conditions.SetReady(&status.Conditions, metav1.Condition{Status: s, Reason: h.reason,
			Message: text.CutChars(text.Printable(h.message), maxMessageChars), ObservedGeneration: inv.Generation}, h.progress)
	}
	isEnabled, trigger := enabled(inv), triggerOf(inv)

	// A Once Investigation that is complete selects no more: what opens later is another Investigation's.
	if trigger == triagev1alpha1.TriggerOnce && status.CompletionTime != nil {
		ready(metav1.ConditionTrue, hold{reason: reasonCompleted, message: "Everything that the Investigation handed out is judged."})
		return nil
	}

	if !isEnabled {
		if err := r.withdraw(ctx, inv); err != nil {
			return err
		}
	}
	pb, h, next, err := r.selectable(ctx, inv)
	if err != nil {
		return err
	}
	if h != nil {
		ready(metav1.ConditionFalse, *h)
		return nil
	}
	effective, err := settings.Load(ctx, r.Client)
	if err != nil {
		return err
	}
	selected, err := selection.Select(ctx, r.opts.Hub, r.opts.Evidence, pb, inv)
	var invalid selection.ConditionError
	var unparsed selection.SelectorError
	switch {
	case errors.As(err, &invalid):
		ready(metav1.ConditionFalse, hold{reason: reasonInvalidMatchConditions, message: invalid.Error(), progress: conditions.Stalled})
		return nil
	case errors.As(err, &unparsed):
		ready(metav1.ConditionFalse, hold{reason: configv1beta1.ReasonInvalid,
			message: fmt.Sprintf("The selector selects nothing: %v", unparsed), progress: conditions.Stalled})
		return nil
	case err != nil:
		return err
	}

	// Whether a hand-out may happen now: the Investigation and the agent are enabled, and a Schedule's time has come.
	allowed := isEnabled && !effective.AgentDisabled
	due := trigger != triagev1alpha1.TriggerSchedule || !now.Before(next)
	if status.Cases == nil {
		status.Cases = &triagev1alpha1.InvestigationCases{}
	}
	charged := ptr.Deref(status.Cases.Charged, 0)
	run := allowed && due && trigger == triagev1alpha1.TriggerSchedule
	if run {
		// A run of a schedule starts the count again.
		status.LastScheduleTime = &metav1.Time{Time: now}
		charged = 0
	}
	tally, err := r.handOut(ctx, inv, pb, selected, charged, allowed && due, run, now)
	if err != nil {
		return err
	}
	count(status, selected, tally)
	if allowed && due && status.StartTime == nil {
		status.StartTime = &metav1.Time{Time: now}
	}
	summary := summaryOf(inv, selected, tally)
	switch {
	case !isEnabled:
		ready(metav1.ConditionFalse, hold{reason: reasonDisabled,
			message: "The Investigation is disabled, so it hands out no case. " + summary})
	case effective.AgentDisabled:
		ready(metav1.ConditionFalse, hold{reason: triagev1alpha1.ReasonAgentDisabled,
			message: "The agent is disabled in the OperatorConfig, so nothing is handed out. " + summary})
	// A Once Investigation completes when nothing is queued or running and nothing is left to hand out, or the cap is
	// reached. A skipped case counts as left, and so does a case whose warns wait for evidence: each waits for its
	// evidence, so an Investigation with one whose evidence never returns stays open, and keeps looking at every tick,
	// until the evidence is back or the cap is spent.
	case trigger == triagev1alpha1.TriggerOnce && !tally.inProgress &&
		(tally.left+len(selected.Waiting) == 0 || tally.charged >= inv.Spec.MaxCases):
		status.CompletionTime = &metav1.Time{Time: now}
		ready(metav1.ConditionTrue, hold{reason: reasonCompleted,
			message: "Everything that the Investigation handed out is judged. " + summary})
	case !due:
		ready(metav1.ConditionTrue, hold{reason: reasonScheduled,
			message: fmt.Sprintf("The next run is at %s. %s", next.UTC().Format(time.RFC3339), summary)})
	default:
		ready(metav1.ConditionTrue, hold{reason: reasonSelecting, message: summary})
	}
	return nil
}

// count writes what a pass counted of the matched cases into the Investigation's status, with the queued ones that it
// didn't match, and the impact.
func count(status *triagev1alpha1.InvestigationStatus, selected selection.Selection, t tally) {
	status.Cases.Matched = ptr.To(int32(len(selected.Cases)))
	status.Cases.Queued = ptr.To(t.queued + t.unmatched)
	status.Cases.Reused = ptr.To(t.reused)
	status.Cases.Charged = ptr.To(t.charged)
	status.Impact = &selected.Impact
}

// sum writes into the Investigation's status the cases that run and that are judged, and the usage of their runs: sums
// over the Assessments that name the Investigation, matched or not.
func (r *reconciler) sum(ctx context.Context, inv *triagev1alpha1.Investigation, status *triagev1alpha1.InvestigationStatus) error {
	var list triagev1alpha1.AssessmentList
	if err := r.reader.List(ctx, &list, client.MatchingLabels{triagev1alpha1.LabelPlaybook: inv.Spec.PlaybookRef.Name}); err != nil {
		return fmt.Errorf("list the Assessments of the playbook %s: %w", inv.Spec.PlaybookRef.Name, err)
	}
	var running, judged int32
	var input, output int64
	for i := range list.Items {
		a := &list.Items[i]
		if ref := a.Status.InvestigationRef; ref == nil || ref.UID != string(inv.UID) {
			continue
		}
		switch phaseOf(a) {
		case runningPhase:
			running++
		case judgedPhase:
			judged++
		}
		if u := a.Status.Usage; u != nil {
			input += ptr.Deref(u.InputTokens, 0)
			output += ptr.Deref(u.OutputTokens, 0)
		}
	}
	if status.Cases == nil {
		status.Cases = &triagev1alpha1.InvestigationCases{}
	}
	status.Cases.Running, status.Cases.Judged = ptr.To(running), ptr.To(judged)
	status.Usage = &triagev1alpha1.Usage{InputTokens: ptr.To(input), OutputTokens: ptr.To(output)}
	return nil
}

// summaryOf says in a line what a pass found and did, what it skipped, how many cases wait in the queue though the pass
// didn't match them, and how many wait for evidence, so that a count of no matched cases during a collector's outage
// says why.
func summaryOf(inv *triagev1alpha1.Investigation, selected selection.Selection, t tally) string {
	summary := fmt.Sprintf("%d cases matched: %d queued, %d reused, %d of at most %d handed out", len(selected.Cases),
		t.queued, t.reused, t.charged, inv.Spec.MaxCases)
	var total int32
	reasons := make([]string, 0, len(t.skipped))
	for _, reason := range slices.Sorted(maps.Keys(t.skipped)) {
		total += t.skipped[reason]
		reasons = append(reasons, fmt.Sprintf("%d for %s", t.skipped[reason], reason))
	}
	if total > 0 {
		summary += fmt.Sprintf("; %d skipped: %s", total, strings.Join(reasons, ", "))
	}
	if t.unmatched > 0 {
		summary += fmt.Sprintf("; %d more queued, but not matched now", t.unmatched)
	}
	if len(selected.Waiting) > 0 {
		summary += fmt.Sprintf("; %d wait for evidence", len(selected.Waiting))
	}
	return summary
}

// The reasons that a case is skipped, as the Ready condition counts them.
const (
	skipEvidence = "missing or stale evidence"
	skipTooLarge = "a record too large for a case"
	skipKey      = "a key that fails"
)

// skipReason says why a case whose evidence is incomplete is skipped: a refusal has its reason, and an incomplete case
// that holds no record, or a stale one, is for want of evidence.
func skipReason(err error) string {
	var refusal *cases.Refusal
	if errors.As(err, &refusal) {
		switch refusal.Reason {
		case cases.RefusedTooLarge:
			return skipTooLarge
		case cases.RefusedKey:
			return skipKey
		}
	}
	return skipEvidence
}

// playbookOf returns the Investigation's playbook, or a hold for a playbook that doesn't exist.
func (r *reconciler) playbookOf(ctx context.Context, inv *triagev1alpha1.Investigation) (*configv1beta1.Playbook, *hold, error) {
	var pb configv1beta1.Playbook
	switch err := r.Get(ctx, client.ObjectKey{Name: inv.Spec.PlaybookRef.Name}, &pb); {
	case apierrors.IsNotFound(err):
		return nil, &hold{reason: reasonPlaybookNotFound, progress: conditions.Stalled,
			message: fmt.Sprintf("The Playbook %s doesn't exist.", inv.Spec.PlaybookRef.Name)}, nil
	case err != nil:
		return nil, nil, err
	}
	return &pb, nil, nil
}

// hold is what keeps an Investigation from selecting: its Ready condition is False for the reason, and says why.
type hold struct {
	reason, message string
	progress        conditions.Progress
}

// selectable returns the Investigation's playbook, what keeps the Investigation from selecting, as playbookOf and holdOf
// find it, and the time of a Schedule's next run.
func (r *reconciler) selectable(ctx context.Context, inv *triagev1alpha1.Investigation) (
	*configv1beta1.Playbook, *hold, time.Time, error) {
	pb, h, err := r.playbookOf(ctx, inv)
	if err != nil || h != nil {
		return pb, h, time.Time{}, err
	}
	h, next, err := r.holdOf(inv, pb)
	return pb, h, next, err
}

// holdOf returns what keeps the Investigation from selecting, which an edit of it, of its playbook or of the catalog
// mends, or nil. It also returns the time of a Schedule's next run, which follows its last run, or else the
// Investigation's creation. Its error is errNotChecked while the playbook's triage section isn't checked as it is now,
// and evidence.ErrNotSynced while the catalog's word can't be read yet.
func (r *reconciler) holdOf(inv *triagev1alpha1.Investigation, pb *configv1beta1.Playbook) (*hold, time.Time, error) {
	if pb.Spec.Triage == nil {
		return &hold{reason: triagev1alpha1.ReasonTriageNotEnabled, progress: conditions.Stalled,
			message: fmt.Sprintf("The Playbook %s has no triage section, so it has no cases.", pb.Name)}, time.Time{}, nil
	}
	switch valid := conditions.At(pb.Status.Conditions, configv1beta1.ConditionTriageValid, pb.Generation); {
	case valid == nil:
		return nil, time.Time{}, errNotChecked
	case valid.Status != metav1.ConditionTrue:
		return &hold{reason: valid.Reason, progress: conditions.Stalled,
			message: fmt.Sprintf("The triage section of the Playbook %s isn't valid, so nothing is handed out: %s", pb.Name,
				valid.Message)}, time.Time{}, nil
	}
	for _, t := range append(included(pb), onDemand(pb)...) {
		_, served, err := r.opts.Evidence.Type(t.Type)
		switch {
		case err != nil:
			return nil, time.Time{}, err
		case !served:
			return &hold{reason: triagev1alpha1.ReasonEvidenceTypeNotServed, progress: conditions.Reconciling,
					message: fmt.Sprintf("Nothing serves the type %s that the Playbook %s reads, so nothing is handed out.", t.Type, pb.Name)},
				time.Time{}, nil
		}
	}
	if triggerOf(inv) != triagev1alpha1.TriggerSchedule {
		return nil, time.Time{}, nil
	}
	expression := ptr.Deref(inv.Spec.Trigger.Schedule, "")
	times, err := schedule.Parse(expression)
	if err != nil {
		return &hold{reason: reasonInvalidSchedule, progress: conditions.Stalled,
			message: fmt.Sprintf("The schedule %q is no cron expression: %v", expression, err)}, time.Time{}, nil
	}
	after := inv.CreationTimestamp.Time
	if last := inv.Status.LastScheduleTime; last != nil {
		after = last.Time
	}
	return nil, times.Next(after), nil
}

// onDemand returns the types whose records the agent may ask for.
func onDemand(pb *configv1beta1.Playbook) []configv1beta1.TriageEvidenceType {
	if pb.Spec.Triage == nil || pb.Spec.Triage.Evidence == nil {
		return nil
	}
	return pb.Spec.Triage.Evidence.OnDemand
}

// tally is what a pass found of the matched cases' Assessments.
type tally struct {
	queued, reused, charged int32
	// unmatched counts the cases that the Investigation queued and that the pass didn't match, as while the findings of
	// their subject can't be listed.
	unmatched int32
	// skipped counts the cases that wait for their evidence or can't be given it, by the reason, which skipReason names.
	skipped map[string]int32
	// left counts the matched cases that hold no Assessment on their current evidence, whether for want of evidence, of
	// the cap, or of a run.
	left int
	// inProgress says that an Assessment of a matched case, or another that the Investigation queued, waits or runs.
	inProgress bool
}

// handOut plans the pass's hand-outs, pays for them in the Investigation's status, and then makes them. run says that
// the pass starts a run of a Schedule. The hand-outs are paid for before they are made, so that nothing that fails
// afterwards, a create, a conflict or a crash, lets a retry hand out more than maxCases: what a failure leaves unmade
// stays paid for.
func (r *reconciler) handOut(ctx context.Context, inv *triagev1alpha1.Investigation, pb *configv1beta1.Playbook,
	selected selection.Selection, charged int32, allowed, run bool, now time.Time) (tally, error) {
	t, steps, err := r.plan(ctx, inv, pb, selected, charged, allowed)
	if err != nil {
		return t, err
	}
	if n := paid(steps); n > 0 {
		if err := r.reserve(ctx, inv, now, run, n); err != nil {
			return t, err
		}
	}
	for _, st := range steps {
		if err := r.spend(ctx, inv, st); err != nil {
			return t, err
		}
	}
	return t, nil
}

// step is one write that a pass makes for a matched case: the creation of its Assessment, when a is nil, or the queueing
// of the Assessment a, or its withdrawal. A step that charges counts against maxCases.
type step struct {
	c        cases.Case
	a        *triagev1alpha1.Assessment
	charge   bool
	withdraw bool
}

// paid counts the steps that charge.
func paid(steps []step) int32 {
	var n int32
	for _, st := range steps {
		if st.charge {
			n++
		}
	}
	return n
}

// plan goes through the matched cases in order and says what to do for each, without writing anything: where allowed, it
// plans an Assessment for each that has none on its current evidence, until charged reaches maxCases. A queued case, or
// one that the agent works on, is left as it is, and charges nothing again; a judged one on the current evidence is
// reused, and on other evidence queued again, with its attempt kept. The tally counts the planned steps as done. A
// queued case of the Investigation that people's agents take, and that is no longer open, is withdrawn, as settled
// says.
func (r *reconciler) plan(ctx context.Context, inv *triagev1alpha1.Investigation, pb *configv1beta1.Playbook,
	selected selection.Selection, charged int32, allowed bool) (tally, []step, error) {
	t := tally{charged: charged, skipped: map[string]int32{}}
	var steps []step
	var list triagev1alpha1.AssessmentList
	if err := r.reader.List(ctx, &list, client.MatchingLabels{triagev1alpha1.LabelPlaybook: pb.Name}); err != nil {
		return t, nil, fmt.Errorf("list the Assessments of the playbook %s: %w", pb.Name, err)
	}
	held := make(map[string]*triagev1alpha1.Assessment, len(list.Items))
	for i := range list.Items {
		a := &list.Items[i]
		held[a.Name] = a
	}
	// canQueue says whether the cap leaves room for one more hand-out.
	canQueue := func() bool { return allowed && t.charged < inv.Spec.MaxCases }
	// told holds the refusals that this pass has logged: one cause is told once, however many cases it touches.
	told := map[string]bool{}
	skip := func(err error) {
		t.skipped[skipReason(err)]++
		t.left++
		var refusal *cases.Refusal
		if errors.As(err, &refusal) && !told[string(refusal.Reason)+"/"+refusal.Type] {
			told[string(refusal.Reason)+"/"+refusal.Type] = true
			log := logf.FromContext(ctx).WithValues("type", refusal.Type, "reason", refusal.Reason)
			if refusal.Cause != nil {
				log.Error(refusal.Cause, "A case can't be given a record that the playbook names: "+refusal.Message)
			} else {
				log.Info("A case can't be given a record that the playbook names: " + refusal.Message)
			}
		}
	}
	queue := func(c cases.Case, a *triagev1alpha1.Assessment) {
		steps = append(steps, step{c: c, a: a, charge: true})
		t.queued++
		t.charged++
		t.inProgress = true
	}

	for _, c := range selected.Cases {
		a := held[c.Name()]
		delete(held, c.Name()) // what is left in the end wasn't matched
		switch phaseOf(a) {
		case absent:
			if !canQueue() {
				t.left++
				continue
			}
			if _, err := current(ctx, r.opts.Evidence, pb, &c); errors.Is(err, cases.ErrIncomplete) {
				skip(err)
				continue
			} else if err != nil {
				return t, nil, err
			}
			queue(c, nil)
		case queuedPhase:
			t.queued++
			t.inProgress = true
			if allowed && meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady) == nil {
				// The Assessment was created, and its status not written: finish what a failure left, which charges
				// nothing, since the creation did.
				steps = append(steps, step{c: c, a: a})
			}
		case judgedPhase:
			hash, err := current(ctx, r.opts.Evidence, pb, &c)
			switch {
			case errors.Is(err, cases.ErrIncomplete):
				// It rests on records that aren't there now, so it isn't handed out again until they are.
				skip(err)
			case err != nil:
				return t, nil, err
			case hash == ptr.Deref(a.Status.InputHash, ""):
				t.reused++
			case canQueue():
				queue(c, a)
			default:
				t.left++
			}
		case terminating:
			// It goes, and the case then has none.
			t.left++
			t.inProgress = true
		default: // the agent works on it
			t.inProgress = true
		}
	}
	settled, err := r.settled(ctx, inv, pb, selected, list.Items)
	if err != nil {
		return t, nil, err
	}
	for _, a := range settled {
		steps = append(steps, step{a: a, withdraw: true})
	}
	// A case that the selection doesn't hold now, as while its finding can't be listed, is still the Investigation's.
	for _, a := range held {
		ref := a.Status.InvestigationRef
		switch {
		case queuedBy(a, inv) && !slices.Contains(settled, a):
			t.unmatched++
			t.inProgress = true
		case ref != nil && ref.UID == string(inv.UID) && phaseOf(a) == runningPhase:
			t.inProgress = true
		}
	}
	return t, steps, nil
}

// settled returns the queued Assessments of the Investigation whose cases none of the playbook's results hold open any
// more, as closed says, when people's agents take the playbook's cases: such a case may wait for weeks, and would be
// taken for nothing. A model's runner takes a case soon, and finds it settled itself. A case that the selection holds
// stays.
//
// shortcut: one to three lists of results for each queued case that the selection doesn't hold; cases that wait for
// weeks in large numbers would make it many lists each pass, and then the selection could say which of them it read as
// settled.
func (r *reconciler) settled(ctx context.Context, inv *triagev1alpha1.Investigation, pb *configv1beta1.Playbook,
	selected selection.Selection, held []triagev1alpha1.Assessment) ([]*triagev1alpha1.Assessment, error) {
	var p configv1alpha1.AgentProfile
	switch err := r.Get(ctx, client.ObjectKey{Name: pb.Spec.Triage.AgentProfileRef.Name}, &p); {
	case apierrors.IsNotFound(err):
		return nil, nil
	case err != nil:
		return nil, err
	}
	if p.Spec.Runner.Type != configv1alpha1.RunnerInteractive {
		return nil, nil
	}
	kept := make(map[string]bool, len(selected.Cases)+len(selected.Waiting))
	for _, c := range selected.Cases {
		kept[c.Name()] = true
	}
	for _, name := range selected.Waiting {
		kept[name] = true
	}
	var out []*triagev1alpha1.Assessment
	for i := range held {
		a := &held[i]
		if !queuedBy(a, inv) || kept[a.Name] {
			continue
		}
		switch closed, err := r.closed(ctx, a); {
		case err != nil:
			return nil, err
		case closed:
			out = append(out, a)
		}
	}
	return out, nil
}

// queuedBy says whether the Assessment waits in the queue for the Investigation.
func queuedBy(a *triagev1alpha1.Assessment, inv *triagev1alpha1.Investigation) bool {
	ref := a.Status.InvestigationRef
	return ref != nil && ref.UID == string(inv.UID) && phaseOf(a) == queuedPhase
}

// closed says whether the results say that the case of the Assessment is no longer open. One with a warn or an error
// among its results isn't closed: the warn's evidence may only be missing, or a condition can't tell for now, as while
// the record of its finding is gone, and an error settles nothing. The case of a finding isn't closed either while the
// subject's own result is an error: its findings can't be listed in full, as while an image is scanned again, or the
// playbook isn't Ready, so the finding may be a warn where it has no result now.
//
// The results are written while they are read here, a subject's own after those of its findings. So those of a finding
// are read once more after the own result: an own result that is no error may be newer than the first look, and the
// finding's results are then there.
func (r *reconciler) closed(ctx context.Context, a *triagev1alpha1.Assessment) (bool, error) {
	key := a.Spec.FindingKey
	holds := func(found cases.Results) bool { return found.Warn > 0 || found.Error > 0 }
	found, err := r.resultsOf(ctx, a, key)
	if err != nil || holds(found) {
		return false, err
	}
	if len(key) == 0 {
		return true, nil
	}
	own, err := r.resultsOf(ctx, a, nil)
	if err != nil || own.Error > 0 {
		return false, err
	}
	found, err = r.resultsOf(ctx, a, key)
	return err == nil && !holds(found), err
}

// resultsOf counts the results of the Assessment's playbook about its subject and the finding of the key, or the
// subject's own for a nil key.
func (r *reconciler) resultsOf(ctx context.Context, a *triagev1alpha1.Assessment, key map[string]string) (
	cases.Results, error) {
	c := cases.Case{Playbook: a.Spec.PlaybookRef.Name, Subject: a.Spec.Subject, FindingKey: key}
	groups := cases.NewGroups(c.Playbook)
	if err := selection.ReadCase(ctx, r.opts.Hub, groups, c); err != nil {
		return cases.Results{}, err
	}
	for _, read := range groups.Cases() {
		if read.Name() == c.Name() {
			return read.Results, nil
		}
	}
	return cases.Results{}, nil
}

// reserve writes into the Investigation's status the charge of n hand-outs, and, for the start of a Schedule's run, the
// time of the run, which resets the count. A conflict, which any other write to the Investigation causes, reads the
// Investigation again and applies the charge to what it holds then. inv is the Investigation as the write left it.
func (r *reconciler) reserve(ctx context.Context, inv *triagev1alpha1.Investigation, now time.Time, run bool, n int32) error {
	for attempt := 0; ; attempt++ {
		if inv.Status.Cases == nil {
			inv.Status.Cases = &triagev1alpha1.InvestigationCases{}
		}
		base := ptr.Deref(inv.Status.Cases.Charged, 0)
		if run {
			base = 0
			inv.Status.LastScheduleTime = &metav1.Time{Time: now}
		}
		inv.Status.Cases.Charged = ptr.To(base + n)
		if inv.Status.StartTime == nil {
			inv.Status.StartTime = &metav1.Time{Time: now}
		}
		err := r.Status().Update(ctx, inv)
		if !apierrors.IsConflict(err) || attempt == maxReservationTries {
			if err != nil {
				return fmt.Errorf("write the charge of the hand-outs of the Investigation: %w", err)
			}
			return nil
		}
		if err := r.reader.Get(ctx, client.ObjectKeyFromObject(inv), inv); err != nil {
			return fmt.Errorf("read the Investigation again: %w", err)
		}
	}
}

// maxReservationTries is how many times reserve reads the Investigation again after a conflict.
const maxReservationTries = 5

// spend makes the step's write: the Assessment is created, queued, or withdrawn.
func (r *reconciler) spend(ctx context.Context, inv *triagev1alpha1.Investigation, st step) error {
	if st.withdraw {
		return withdrawOne(ctx, r.Client, st.a)
	}
	if st.a != nil {
		return r.queue(ctx, inv, st.a)
	}
	return r.create(ctx, inv, st.c)
}

// phase says where an Assessment is on its way.
type phase int

const (
	absent phase = iota
	terminating
	queuedPhase
	runningPhase
	judgedPhase
)

// phaseOf returns the phase of the Assessment, which is nil for a case that has none, by its Ready condition: one
// without is queued, since its creation is not yet through, and so is one with the reason Queued. A reason that this
// version doesn't know is a run, which the controller leaves alone.
func phaseOf(a *triagev1alpha1.Assessment) phase {
	if a == nil {
		return absent
	}
	if !a.DeletionTimestamp.IsZero() {
		return terminating
	}
	ready := meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady)
	switch {
	case ready == nil || ready.Reason == triagev1alpha1.ReasonQueued:
		return queuedPhase
	case ready.Reason == triagev1alpha1.ReasonJudged && ready.Status == metav1.ConditionTrue:
		return judgedPhase
	}
	return runningPhase
}

// create makes the Assessment of the case, with its labels, and queues it for the Investigation. An Assessment that exists
// already, which a racing writer made since the pass listed them, is left as it is; its hand-out was paid for all the same.
func (r *reconciler) create(ctx context.Context, inv *triagev1alpha1.Investigation, c cases.Case) error {
	a := &triagev1alpha1.Assessment{
		ObjectMeta: metav1.ObjectMeta{Name: c.Name(), Labels: r.labelsOf(ctx, c), Finalizers: []string{ledgerFinalizer}},
		Spec: triagev1alpha1.AssessmentSpec{
			PlaybookRef: triagev1alpha1.PlaybookReference{Name: c.Playbook}, Subject: c.Subject, FindingKey: c.FindingKey,
		},
	}
	switch err := r.Create(ctx, a); {
	case apierrors.IsAlreadyExists(err):
		return nil
	case err != nil:
		return fmt.Errorf("create the Assessment %s: %w", a.Name, err)
	}
	return r.queue(ctx, inv, a)
}

// queue writes the status of a queued Assessment of the investigation: not Ready, with the reason Queued, and the
// Investigation that handed the case out. What else its status holds, such as the attempts that it counted, stays. A
// conflict, which the Assessment controller's own writes of the case cause, such as its outcome label, reads the
// Assessment again and queues it as it is then, unless it no longer waits for this: a hand-out that was paid for is
// made whatever else wrote the case.
func (r *reconciler) queue(ctx context.Context, inv *triagev1alpha1.Investigation, a *triagev1alpha1.Assessment) error {
	for try := 0; ; try++ {
		conditions.SetReady(&a.Status.Conditions, metav1.Condition{Status: metav1.ConditionFalse, Reason: triagev1alpha1.ReasonQueued,
			Message: "Waiting for the agent.", ObservedGeneration: a.Generation}, conditions.Reconciling)
		conditions.Observe(&a.Status.ObservedGeneration, a.Generation)
		a.Status.InvestigationRef = referenceTo(inv)
		// A case queued again for new evidence starts a new run, with all its hand-outs.
		a.Status.FailedAttempts = nil
		// A queued case counts nothing, as the Assessment controller decides for any case that isn't judged.
		meta.RemoveStatusCondition(&a.Status.Conditions, triagev1alpha1.ConditionInForce)
		a.Status.Verdict = nil
		err := r.Status().Update(ctx, a)
		if !apierrors.IsConflict(err) || try == maxReservationTries {
			if err != nil {
				return fmt.Errorf("queue the Assessment %s: %w", a.Name, err)
			}
			return nil
		}
		switch err := r.reader.Get(ctx, client.ObjectKeyFromObject(a), a); {
		case apierrors.IsNotFound(err):
			return nil
		case err != nil:
			return fmt.Errorf("read the Assessment %s again: %w", a.Name, err)
		}
		if p := phaseOf(a); p != judgedPhase && (p != queuedPhase || a.Status.InvestigationRef != nil) {
			return nil
		}
	}
}

// referenceTo names the Investigation, as an Assessment that it handed out does.
func referenceTo(inv *triagev1alpha1.Investigation) *triagev1alpha1.InvestigationReference {
	return &triagev1alpha1.InvestigationReference{Namespace: inv.Namespace, Name: inv.Name, UID: string(inv.UID)}
}

// withdraw takes back the Investigation's queued cases, which a deleted or disabled Investigation stops handing out, and
// drops its reference from each. An Assessment that has an earlier run, which the Investigation queued again after the
// case's evidence changed, goes back to the judged state it had, its earlier run as it was, since that run is the
// agent's work and a person's disable is no reason to lose it. One without an earlier run is deleted. Another
// Investigation that selects the case queues it on its own next pass, by its own trigger, holds and cap, and charges it
// there. An Assessment that the agent works on is left: the Assessment controller cancels its run and queues it again,
// and then withdraws it as this does.
func (r *reconciler) withdraw(ctx context.Context, inv *triagev1alpha1.Investigation) error {
	var list triagev1alpha1.AssessmentList
	if err := r.reader.List(ctx, &list, client.MatchingLabels{triagev1alpha1.LabelPlaybook: inv.Spec.PlaybookRef.Name}); err != nil {
		return fmt.Errorf("list the Assessments of the playbook %s: %w", inv.Spec.PlaybookRef.Name, err)
	}
	for i := range list.Items {
		a := &list.Items[i]
		if ref := a.Status.InvestigationRef; ref == nil || ref.UID != string(inv.UID) || phaseOf(a) != queuedPhase {
			continue
		}
		if err := withdrawOne(ctx, r.Client, a); err != nil {
			return err
		}
	}
	return nil
}

// withdrawOne takes back the queued Assessment a from the Investigation that queued it: back to its earlier run, or
// deleted when it has none.
func withdrawOne(ctx context.Context, c client.Client, a *triagev1alpha1.Assessment) error {
	var err error
	if hasRun(a) {
		conditions.SetReady(&a.Status.Conditions, metav1.Condition{Status: metav1.ConditionTrue, Reason: triagev1alpha1.ReasonJudged,
			Message: "The earlier run of the agent judged the case.", ObservedGeneration: a.Generation}, conditions.None)
		a.Status.InvestigationRef = nil
		err = c.Status().Update(ctx, a)
	} else {
		// The version guards against a case that the agent has taken since the list: its delete then conflicts, and the
		// retry finds it running.
		err = c.Delete(ctx, a, client.Preconditions{UID: &a.UID, ResourceVersion: &a.ResourceVersion})
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("withdraw the Assessment %s: %w", a.Name, err)
	}
	return nil
}

// hasRun says whether the Assessment holds the result of an earlier run: an attempt that ended in a proposal or without
// a verdict. A case that waits to run again after a failed attempt holds none.
func hasRun(a *triagev1alpha1.Assessment) bool {
	return ptr.Deref(a.Status.Attempt, 0) > 0 && (a.Status.Proposal != nil || a.Status.NoVerdict != nil)
}

// included returns the types whose records are in the case from the start.
func included(pb *configv1beta1.Playbook) []configv1beta1.TriageEvidenceType {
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
func current(ctx context.Context, reader evidence.Reader, pb *configv1beta1.Playbook, c *cases.Case) (string, error) {
	if findings := pb.Spec.Findings; findings != nil {
		found, err := selection.WithFinding(ctx, reader, findings, c)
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
