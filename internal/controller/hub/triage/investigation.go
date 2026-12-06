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
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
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
	if err := r.pass(ctx, &inv, status); err != nil {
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
	var pb configv1alpha1.Playbook
	switch err := r.Get(ctx, client.ObjectKey{Name: inv.Spec.PlaybookRef.Name}, &pb); {
	case apierrors.IsNotFound(err):
		if err := r.withdraw(ctx, inv, nil); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		if err := r.withdraw(ctx, inv, &pb); err != nil {
			return err
		}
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

	pb, h, err := r.playbookOf(ctx, inv)
	if err != nil {
		return err
	}
	if h != nil {
		ready(metav1.ConditionFalse, *h)
		return nil
	}
	h, next := r.holdOf(inv, pb)
	if h != nil {
		ready(metav1.ConditionFalse, *h)
		return nil
	}
	effective, err := settings.Load(ctx, r.Client)
	if err != nil {
		return err
	}
	var results fleetv1alpha1.ResultList
	if err := r.opts.Hub.List(ctx, &results, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: pb.Name}); err != nil {
		return fmt.Errorf("list the results of the playbook %s: %w", pb.Name, err)
	}
	selected, err := selectCases(ctx, r.opts, pb, inv, results.Items)
	var invalid conditionError
	switch {
	case errors.As(err, &invalid):
		ready(metav1.ConditionFalse, hold{reason: reasonInvalidMatchConditions, message: invalid.Error(), progress: conditions.Stalled})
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
	if allowed && due && trigger == triagev1alpha1.TriggerSchedule {
		// A run of a schedule starts the count again.
		status.LastScheduleTime = &metav1.Time{Time: now}
		charged = 0
	}
	tally, steps, err := r.plan(ctx, inv, pb, selected, charged, allowed && due)
	if err != nil {
		return err
	}
	// The hand-outs are paid for before they are made, so that nothing that fails afterwards, a create, a conflict or a
	// crash, lets a retry hand out more than maxCases: what a failure leaves unmade stays paid for.
	if n := paid(steps); n > 0 {
		if err := r.reserve(ctx, inv, now, allowed && due && trigger == triagev1alpha1.TriggerSchedule, n); err != nil {
			return err
		}
	}
	for _, st := range steps {
		if err := r.spend(ctx, inv, st); err != nil {
			return err
		}
	}
	record(status, selected, tally)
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
	case trigger == triagev1alpha1.TriggerOnce && !tally.inProgress && (tally.left == 0 || tally.charged >= inv.Spec.MaxCases):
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

// record writes what a pass counted into the Investigation's status: the counts that the controller's first part owns,
// and the impact. The counts of the cases that run and are judged are the next part's.
func record(status *triagev1alpha1.InvestigationStatus, selected selection, t tally) {
	status.Cases.Matched = ptr.To(int32(len(selected.matched)))
	status.Cases.Queued = ptr.To(t.queued)
	status.Cases.Reused = ptr.To(t.reused)
	status.Cases.Charged = ptr.To(t.charged)
	status.Impact = &selected.impact
}

// summaryOf says in a line what a pass found and did, and what it skipped for want of evidence.
func summaryOf(inv *triagev1alpha1.Investigation, selected selection, t tally) string {
	summary := fmt.Sprintf("%d cases matched: %d queued, %d reused, %d of at most %d handed out", len(selected.matched),
		t.queued, t.reused, t.charged, inv.Spec.MaxCases)
	if t.skipped > 0 {
		summary += fmt.Sprintf("; %d skipped, since a record that they rest on is missing or stale", t.skipped)
	}
	return summary
}

// playbookOf returns the Investigation's playbook, and withdraws the queued cases of a disabled Investigation, whose
// playbook may be gone. It returns a hold for a playbook that doesn't exist.
func (r *reconciler) playbookOf(ctx context.Context, inv *triagev1alpha1.Investigation) (*configv1alpha1.Playbook, *hold, error) {
	var pb configv1alpha1.Playbook
	err := r.Get(ctx, client.ObjectKey{Name: inv.Spec.PlaybookRef.Name}, &pb)
	found := err == nil
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, nil, err
	}
	if !enabled(inv) {
		var gone *configv1alpha1.Playbook
		if found {
			gone = &pb
		}
		if err := r.withdraw(ctx, inv, gone); err != nil {
			return nil, nil, err
		}
	}
	if !found {
		return nil, &hold{reason: reasonPlaybookNotFound, progress: conditions.Stalled,
			message: fmt.Sprintf("The Playbook %s doesn't exist.", inv.Spec.PlaybookRef.Name)}, nil
	}
	return &pb, nil, nil
}

// hold is what keeps an Investigation from selecting: its Ready condition is False for the reason, and says why.
type hold struct {
	reason, message string
	progress        conditions.Progress
}

// holdOf returns what keeps the Investigation from selecting, which an edit of it, of its playbook or of the catalog
// mends, or nil. It also returns the time of a Schedule's next run, which follows its last run, or else the
// Investigation's creation.
func (r *reconciler) holdOf(inv *triagev1alpha1.Investigation, pb *configv1alpha1.Playbook) (*hold, time.Time) {
	if pb.Spec.Triage == nil {
		return &hold{reason: triagev1alpha1.ReasonTriageNotEnabled, progress: conditions.Stalled,
			message: fmt.Sprintf("The Playbook %s has no triage section, so it has no cases.", pb.Name)}, time.Time{}
	}
	for _, t := range append(included(pb), onDemand(pb)...) {
		if _, served := r.opts.Evidence.Type(t.Type); !served {
			return &hold{reason: triagev1alpha1.ReasonEvidenceTypeNotServed, progress: conditions.Reconciling,
					message: fmt.Sprintf("Nothing serves the type %s that the Playbook %s reads, so nothing is handed out.", t.Type, pb.Name)},
				time.Time{}
		}
	}
	if triggerOf(inv) != triagev1alpha1.TriggerSchedule {
		return nil, time.Time{}
	}
	expression := ptr.Deref(inv.Spec.Trigger.Schedule, "")
	times, err := schedule.Parse(expression)
	if err != nil {
		return &hold{reason: reasonInvalidSchedule, progress: conditions.Stalled,
			message: fmt.Sprintf("The schedule %q is no cron expression: %v", expression, err)}, time.Time{}
	}
	after := inv.CreationTimestamp.Time
	if last := inv.Status.LastScheduleTime; last != nil {
		after = last.Time
	}
	return nil, times.Next(after)
}

// onDemand returns the types whose records the agent may ask for.
func onDemand(pb *configv1alpha1.Playbook) []configv1alpha1.TriageEvidenceType {
	if pb.Spec.Triage == nil || pb.Spec.Triage.Evidence == nil {
		return nil
	}
	return pb.Spec.Triage.Evidence.OnDemand
}

// tally is what a pass found of the matched cases' Assessments.
type tally struct {
	queued, reused, charged int32
	// skipped counts the cases that wait for their evidence.
	skipped int32
	// left counts the matched cases that hold no Assessment on their current evidence, whether for want of evidence, of
	// the cap, or of a run.
	left int
	// inProgress says that an Assessment of a matched case waits or runs.
	inProgress bool
}

// step is one write that a pass makes for a matched case: the creation of its Assessment, when a is nil, or the queueing
// of the Assessment a. A step that charges counts against maxCases.
type step struct {
	c      cases.Case
	a      *triagev1alpha1.Assessment
	charge bool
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
// reused, and on other evidence queued again, with its attempt kept. The tally counts the planned steps as done.
func (r *reconciler) plan(ctx context.Context, inv *triagev1alpha1.Investigation, pb *configv1alpha1.Playbook,
	selected selection, charged int32, allowed bool) (tally, []step, error) {
	t := tally{charged: charged}
	var steps []step
	var list triagev1alpha1.AssessmentList
	if err := r.reader.List(ctx, &list, client.MatchingLabels{triagev1alpha1.LabelPlaybook: pb.Name}); err != nil {
		return t, nil, fmt.Errorf("list the Assessments of the playbook %s: %w", pb.Name, err)
	}
	held := make(map[string]*triagev1alpha1.Assessment, len(list.Items))
	for i := range list.Items {
		held[list.Items[i].Name] = &list.Items[i]
	}
	// canQueue says whether the cap leaves room for one more hand-out.
	canQueue := func() bool { return allowed && t.charged < inv.Spec.MaxCases }
	queue := func(c cases.Case, a *triagev1alpha1.Assessment) {
		steps = append(steps, step{c: c, a: a, charge: true})
		t.queued++
		t.charged++
		t.inProgress = true
	}

	for _, c := range selected.matched {
		a := held[c.Name()]
		switch phaseOf(a) {
		case absent:
			if !canQueue() {
				t.left++
				continue
			}
			if _, err := current(ctx, r.opts.Evidence, pb, &c); errors.Is(err, cases.ErrIncomplete) {
				t.skipped++
				t.left++
				continue
			} else if err != nil {
				return t, nil, err
			}
			queue(c, nil)
		case queuedPhase:
			t.queued++
			t.inProgress = true
			if allowed && meta.FindStatusCondition(a.Status.Conditions, configv1alpha1.ConditionReady) == nil {
				// The Assessment was created, and its status not written: finish what a failure left, which charges
				// nothing, since the creation did.
				steps = append(steps, step{c: c, a: a})
			}
		case judgedPhase:
			hash, err := current(ctx, r.opts.Evidence, pb, &c)
			switch {
			case errors.Is(err, cases.ErrIncomplete):
				// It rests on records that aren't there now, so it isn't handed out again until they are.
				t.skipped++
				t.left++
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
	return t, steps, nil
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

// spend makes the step's write: the Assessment is created, or queued.
func (r *reconciler) spend(ctx context.Context, inv *triagev1alpha1.Investigation, st step) error {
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
	ready := meta.FindStatusCondition(a.Status.Conditions, configv1alpha1.ConditionReady)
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
		ObjectMeta: metav1.ObjectMeta{Name: c.Name(), Labels: r.labelsOf(ctx, c)},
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
// Investigation that handed the case out. What else its status holds, such as the attempts that it counted, stays.
func (r *reconciler) queue(ctx context.Context, inv *triagev1alpha1.Investigation, a *triagev1alpha1.Assessment) error {
	conditions.SetReady(&a.Status.Conditions, metav1.Condition{Status: metav1.ConditionFalse, Reason: triagev1alpha1.ReasonQueued,
		Message: "Waiting for the agent.", ObservedGeneration: a.Generation}, conditions.Reconciling)
	conditions.Observe(&a.Status.ObservedGeneration, a.Generation)
	a.Status.InvestigationRef = referenceTo(inv)
	if err := r.Status().Update(ctx, a); err != nil {
		return fmt.Errorf("queue the Assessment %s: %w", a.Name, err)
	}
	return nil
}

// referenceTo names the Investigation, as an Assessment that it handed out does.
func referenceTo(inv *triagev1alpha1.Investigation) *triagev1alpha1.InvestigationReference {
	return &triagev1alpha1.InvestigationReference{Namespace: inv.Namespace, Name: inv.Name, UID: string(inv.UID)}
}

// withdraw takes back the Investigation's queued cases, which a deleted or disabled Investigation stops handing out:
// an Assessment that another enabled Investigation of the playbook selects is handed to it, and one that none selects is
// deleted. An Assessment that the agent works on is left, which the agent's own part cancels. pb is nil for a playbook
// that is gone, which no Investigation selects from.
func (r *reconciler) withdraw(ctx context.Context, inv *triagev1alpha1.Investigation, pb *configv1alpha1.Playbook) error {
	var list triagev1alpha1.AssessmentList
	if err := r.reader.List(ctx, &list, client.MatchingLabels{triagev1alpha1.LabelPlaybook: inv.Spec.PlaybookRef.Name}); err != nil {
		return fmt.Errorf("list the Assessments of the playbook %s: %w", inv.Spec.PlaybookRef.Name, err)
	}
	var mine []*triagev1alpha1.Assessment
	for i := range list.Items {
		a := &list.Items[i]
		if ref := a.Status.InvestigationRef; ref != nil && ref.UID == string(inv.UID) && phaseOf(a) == queuedPhase {
			mine = append(mine, a)
		}
	}
	if len(mine) == 0 {
		return nil
	}
	takers, err := r.takers(ctx, inv, pb)
	if err != nil {
		return err
	}
	for _, a := range mine {
		var err error
		if taker, ok := takers[a.Name]; ok {
			a.Status.InvestigationRef = referenceTo(taker)
			err = r.Status().Update(ctx, a)
		} else {
			// The version guards against a case that the agent has taken since the list: its delete then conflicts, and the
			// retry finds it running.
			err = r.Delete(ctx, a, client.Preconditions{UID: &a.UID, ResourceVersion: &a.ResourceVersion})
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("withdraw the Assessment %s: %w", a.Name, err)
		}
	}
	return nil
}

// takers returns, by name of its Assessment, the first of the other enabled Investigations of inv's playbook that
// selects each case. A condition of another Investigation that can't be decided makes it select nothing, which is the
// error of that Investigation alone.
func (r *reconciler) takers(ctx context.Context, inv *triagev1alpha1.Investigation, pb *configv1alpha1.Playbook) (
	map[string]*triagev1alpha1.Investigation, error) {
	if pb == nil || pb.Spec.Triage == nil {
		return nil, nil
	}
	var list triagev1alpha1.InvestigationList
	if err := r.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list the Investigations: %w", err)
	}
	var others []*triagev1alpha1.Investigation
	for i := range list.Items {
		o := &list.Items[i]
		if o.UID != inv.UID && o.Spec.PlaybookRef.Name == pb.Name && enabled(o) && o.DeletionTimestamp.IsZero() {
			others = append(others, o)
		}
	}
	if len(others) == 0 {
		return nil, nil
	}
	var results fleetv1alpha1.ResultList
	if err := r.opts.Hub.List(ctx, &results, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: pb.Name}); err != nil {
		return nil, fmt.Errorf("list the results of the playbook %s: %w", pb.Name, err)
	}
	takers := map[string]*triagev1alpha1.Investigation{}
	for _, other := range others {
		selected, err := selectCases(ctx, r.opts, pb, other, results.Items)
		var invalid conditionError
		switch {
		case errors.As(err, &invalid):
			continue
		case err != nil:
			return nil, err
		}
		for _, c := range selected.matched {
			if _, taken := takers[c.Name()]; !taken {
				takers[c.Name()] = other
			}
		}
	}
	return takers, nil
}
