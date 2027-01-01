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
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/a2a"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/ledger"
	agentprofile "github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/agent/proposal"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/settings"
	"github.com/bedag/vexplain/internal/text"
)

const (
	// maxAttempts is how many hand-outs of a run of the case may fail before the case ends without a verdict.
	maxAttempts = 5
	// backoff is the pause after a run's first failed hand-out, which doubles with each later one.
	backoff = 15 * time.Second
	// grace is how long a run whose runner says it is done has to show its submission in the ledger.
	grace = 30 * time.Second
	// runnerCallTimeout bounds a question to a runner about its task, and its cancellation.
	runnerCallTimeout = 10 * time.Second
	// maxModelChars is the most characters of a model's name that a status holds.
	maxModelChars = 256
)

// How a hand-out ended without a submission, as the message of a case that ran out of hand-outs counts them.
const (
	failedRunner     = "runner error"
	failedTask       = "failed task"
	failedLostTask   = "lost task"
	failedDeadline   = "deadline"
	failedSubmission = "missing submission"
)

// failureKinds are the ways a hand-out fails, in the order that a message counts them.
var failureKinds = []string{failedRunner, failedTask, failedLostTask, failedDeadline, failedSubmission}

// check looks at a running case. A submission of its attempt in the ledger is recorded, but for one that gives a
// person's case back. A case that the agent's switch stops, that its Investigation no longer wants, that a person's
// agent gave back, or whose person's run is past its deadline, is cancelled and queued again, which costs it no failed
// hand-out.
// A run past its deadline, whose Send failed, or whose task failed or is unknown to its runner is cancelled: a failed
// hand-out, after which the case is handed out again, after a pause, until the fifth ends it without a verdict. A run
// whose runner says it is done and that has no submission after the grace ends without a verdict. Any other waits. The
// ledger is the one source of how a run ended: a submission of another attempt is never read. The look never waits on
// a runner: its answers come from calls outside the reconcile, and the deadline holds whatever a runner answers.
func (r *assessments) check(ctx context.Context, a *triagev1alpha1.Assessment, now time.Time) error {
	handle, attempt := handleOf(a), ptr.Deref(a.Status.Attempt, 0)
	unrecorded, err := r.submitted(ctx, a, now)
	if err != nil || readyReason(a) != triagev1alpha1.ReasonRunning {
		return err
	}
	if a.Status.StartTime == nil {
		return r.endRun(ctx, a, fmt.Sprintf("Attempt %d has no start time, so no deadline can end it.", attempt), now)
	}
	p, err := r.profile(ctx, ptr.Deref(a.Status.AgentProfile, ""))
	if err != nil {
		return err
	}
	var limits *configv1alpha1.AgentLimits
	if p != nil {
		limits = p.Spec.Limits
	}
	pastDeadline := now.After(a.Status.StartTime.Add(time.Duration(agentprofile.LimitsOf(limits).TimeoutSeconds) * time.Second))
	if unrecorded != nil {
		if pastDeadline {
			return r.endRun(ctx, a,
				fmt.Sprintf("Attempt %d's submission couldn't be recorded by its deadline: %v", attempt, unrecorded), now)
		}
		return unrecorded
	}

	effective, err := settings.Load(ctx, r.Client)
	if err != nil {
		return err
	}
	inv, err := r.investigationOf(ctx, a)
	if err != nil {
		return err
	}
	if effective.AgentDisabled || inv == nil || !enabled(inv) {
		why := "the agent is disabled, so its run is cancelled and the case waits"
		if !effective.AgentDisabled {
			why = "its Investigation no longer wants the case, so its run is cancelled"
		}
		r.stop(ctx, a)
		return r.giveBack(ctx, a, fmt.Sprintf("Attempt %d: %s.", attempt, why), now)
	}
	if a.Status.TakenBy != nil {
		// A person's run was sent nowhere, so only its time limit ends it here.
		if !pastDeadline {
			return nil
		}
		return r.giveBack(ctx, a, fmt.Sprintf("Attempt %d's time is up, so the case waits again.", attempt), now)
	}

	result, returned := r.sentOf(handle)
	// Past the deadline the answer is no longer written, so that a write of it that fails can't keep the case running.
	if !pastDeadline {
		if err := r.answered(ctx, a, result, returned); err != nil {
			return err
		}
	}
	kind, failure, since := r.standing(ctx, a, p, result, returned, pastDeadline, now)
	switch {
	case failure != "":
		r.stop(ctx, a)
		failed := r.failed(a, kind)
		if failed < maxAttempts {
			requeue(a, fmt.Sprintf("Attempt %d failed: %s. The case is handed out again from %s.", attempt, failure,
				dueOf(a).UTC().Format(time.RFC3339)))
		} else {
			end(a, triagev1alpha1.NoVerdictRunnerError, r.howTheyEnded(a.Name, failed)+"; the last: "+failure+".", now)
		}
	case !since.IsZero() && !now.Before(since.Add(grace)):
		r.handouts.Cancel(handle)
		r.failed(a, failedSubmission)
		end(a, triagev1alpha1.NoVerdictRunnerNoSubmission,
			fmt.Sprintf("Attempt %d ended without a submission in the ledger.", attempt), now)
	default:
		return nil
	}
	return r.finish(ctx, a, now)
}

// readyReason returns the reason of the Assessment's Ready condition.
func readyReason(a *triagev1alpha1.Assessment) string {
	if ready := meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady); ready != nil {
		return ready.Reason
	}
	return ""
}

// submitted records the submission of the case's attempt, if the ledger holds one; the case is then judged. One that
// gives a person's case back puts it back in its queue instead; under any other run it holds no decision, and the case
// ends without a verdict. A submission that can't be recorded for good, since it doesn't decode or the API refuses the
// status that it makes, ends the case without a verdict. One that can't be recorded now is returned as unrecorded, and
// the deadline ends the case if that lasts.
func (r *assessments) submitted(ctx context.Context, a *triagev1alpha1.Assessment, now time.Time) (unrecorded, err error) {
	attempt := ptr.Deref(a.Status.Attempt, 0)
	s, err := r.opts.Ledger.Submission(ctx, a.Name, attempt)
	switch {
	case err != nil && permanent(err):
		return nil, r.endRun(ctx, a, fmt.Sprintf("Attempt %d's submission can't be read: %v", attempt, err), now)
	case err != nil:
		return fmt.Errorf("read the submission of %s: %w", handleOf(a), err), nil
	case s == nil:
		return nil, nil
	case s.Returned && a.Status.TakenBy != nil:
		// Nothing is judged: the person's agent gave the case back.
		return nil, r.giveBack(ctx, a, fmt.Sprintf("Attempt %d was given back, so the case waits again.", attempt), now)
	}
	judged := a.DeepCopy()
	record(judged, *s, now)
	if err := r.judgedOn(ctx, judged); err != nil {
		return err, nil
	}
	switch err := r.write(ctx, judged); {
	case apierrors.IsInvalid(err):
		return nil, r.endRun(ctx, a, fmt.Sprintf("The Assessment refuses attempt %d's submission: %v", attempt, err), now)
	case err != nil:
		return err, nil
	}
	*a = *judged
	r.handouts.Cancel(handleOf(a))
	r.forget(handleOf(a))
	r.failures.Delete(a.Name)
	_, err = r.dispatch(ctx, ptr.Deref(a.Status.AgentProfile, ""), now)
	return nil, err
}

// permanent says whether reading a submission failed for good: its output doesn't decode, or is larger than the ledger
// takes.
func permanent(err error) bool {
	var syntax *json.SyntaxError
	var typed *json.UnmarshalTypeError
	return errors.As(err, &syntax) || errors.As(err, &typed) || errors.Is(err, ledger.ErrTooLarge)
}

// answered writes what the runner answered to the hand-out, once it has: its task, and the Ready message that says the
// runner has the case.
func (r *assessments) answered(ctx context.Context, a *triagev1alpha1.Assessment, result sendResult, returned bool) error {
	if !returned || result.err != nil || !fits(result) {
		return nil
	}
	attempt := ptr.Deref(a.Status.Attempt, 0)
	message := fmt.Sprintf("The runner answered attempt %d without a task; the case waits for its submission.", attempt)
	changed := false
	if result.taskID != "" {
		message = fmt.Sprintf("The runner took attempt %d as a task; the case waits for its submission.", attempt)
		if a.Status.Task == nil {
			a.Status.Task = &triagev1alpha1.AssessmentTask{ID: result.taskID}
			if result.contextID != "" {
				a.Status.Task.ContextID = &result.contextID
			}
			changed = true
		}
	}
	changed = conditions.SetReady(&a.Status.Conditions, metav1.Condition{Status: metav1.ConditionFalse,
		Reason: triagev1alpha1.ReasonRunning, Message: message, ObservedGeneration: a.Generation}, conditions.Reconciling) ||
		changed
	if !changed {
		return nil
	}
	if err := r.Status().Update(ctx, a); err != nil {
		return fmt.Errorf("write what the runner answered to %s: %w", handleOf(a), err)
	}
	return nil
}

// standing says how a run without a submission stands, from what the controller knows: the kind and text of its
// failure, if it failed, or else since when its runner says it is done. It asks the runner after its task, outside the
// reconcile, when its last answer is older than lookEvery.
func (r *assessments) standing(ctx context.Context, a *triagev1alpha1.Assessment, p *configv1alpha1.AgentProfile,
	result sendResult, returned, pastDeadline bool, now time.Time) (kind, failure string, since time.Time) {
	handle := handleOf(a)
	switch {
	case pastDeadline:
		return failedDeadline, "the deadline passed without a submission", since
	case returned && result.err != nil:
		return failedRunner, "the runner refused the case: " + result.err.Error(), since
	case returned && !fits(result):
		return failedRunner, fmt.Sprintf("the runner answered with a task or context ID longer than the %d characters "+
			"that the status takes", maxIDChars), since
	case a.Status.Task == nil && returned:
		// The runner answered the call without a task, so the call's return is its word that it is done.
		return "", "", result.at
	case a.Status.Task == nil:
		return "", "", since
	}
	answer, ok := r.answerOf(handle)
	if !ok || !now.Before(answer.asked.Add(lookEvery)) {
		r.ask(ctx, a, p, now)
	}
	switch {
	case !ok:
	case answer.err != nil:
		// The question failed, which says nothing of the run: the deadline still ends it.
		logf.FromContext(ctx).Error(answer.err, "Could not ask the runner for its task", "handle", handle)
	case answer.state == a2a.StateFailed:
		return failedTask, "the runner's task failed", since
	case answer.state == a2a.StateUnknown:
		return failedLostTask, "the runner doesn't know the task", since
	case answer.state == a2a.StateCompleted:
		first, _ := r.finished.LoadOrStore(handle, answer.asked)
		return "", "", first.(time.Time)
	}
	return "", "", since
}

// maxIDChars is the most characters of a task's ID and of its context's ID that the Assessment's status takes.
const maxIDChars = 256

// fits says whether the status takes the task and context IDs of the runner's answer.
func fits(result sendResult) bool {
	return utf8.RuneCountInString(result.taskID) <= maxIDChars && utf8.RuneCountInString(result.contextID) <= maxIDChars
}

// taskAnswer is what a runner answered when asked after its task, and when the controller asked.
type taskAnswer struct {
	state a2a.State
	err   error
	asked time.Time
}

// answerOf returns the runner's last answer about the task of the handle.
func (r *assessments) answerOf(handle string) (taskAnswer, bool) {
	v, ok := r.answers.Load(handle)
	if !ok {
		return taskAnswer{}, false
	}
	return v.(taskAnswer), true
}

// ask asks the profile's runner after the running case's task, outside the reconcile, and wakes the case with the
// answer.
func (r *assessments) ask(ctx context.Context, a *triagev1alpha1.Assessment, p *configv1alpha1.AgentProfile, now time.Time) {
	if p == nil || a.Status.Task == nil {
		return
	}
	target, why, err := r.target(ctx, p)
	if err != nil || why != "" {
		logf.FromContext(ctx).Error(err, "Could not ask the runner after its task: "+why, "handle", handleOf(a))
		return
	}
	handle, name, taskID, question := handleOf(a), a.Name, a.Status.Task.ID, r.opts.A2A.Task
	r.outside("task "+handle, func(ctx context.Context) {
		state, err := question(ctx, target, taskID)
		r.answers.Store(handle, taskAnswer{state: state, err: err, asked: now})
		r.wake(name)
	})
}

// outside runs call in a goroutine of its own, bounded by runnerCallTimeout, unless a call of the key runs already: the
// one worker of the controller never waits on a runner.
func (r *assessments) outside(key string, call func(ctx context.Context)) {
	if _, running := r.calls.LoadOrStore(key, true); running {
		return
	}
	go func() {
		defer r.calls.Delete(key)
		ctx, cancel := context.WithTimeout(context.Background(), runnerCallTimeout)
		defer cancel()
		call(ctx)
	}()
}

// failed counts a failed hand-out of the case's current run, of the kind, and returns how many there are now.
func (r *assessments) failed(a *triagev1alpha1.Assessment, kind string) int32 {
	failed := ptr.Deref(a.Status.FailedAttempts, 0) + 1
	a.Status.FailedAttempts = &failed
	kinds := map[int32]string{}
	if v, ok := r.failures.Load(a.Name); ok {
		maps.Copy(kinds, v.(map[int32]string))
	}
	// By attempt, so that a look that is repeated because its write failed counts once.
	kinds[ptr.Deref(a.Status.Attempt, 0)] = kind
	r.failures.Store(a.Name, kinds)
	return failed
}

// howTheyEnded says how the failed hand-outs of the case's current run ended, as far as this manager saw them.
func (r *assessments) howTheyEnded(name string, failed int32) string {
	counts := map[string]int32{}
	if v, ok := r.failures.Load(name); ok {
		for _, kind := range v.(map[int32]string) {
			counts[kind]++
		}
	}
	parts := make([]string, 0, len(failureKinds)+1)
	var seen int32
	for _, kind := range failureKinds {
		if n := counts[kind]; n > 0 {
			seen += n
			parts = append(parts, plural(n, kind))
		}
	}
	if unseen := failed - seen; unseen > 0 {
		parts = append(parts, fmt.Sprintf("%d before this manager started", unseen))
	}
	return fmt.Sprintf("%s failed: %s", plural(failed, "hand-out"), strings.Join(parts, ", "))
}

// plural writes n of the noun.
func plural(n int32, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// dueOf returns when the queued case may be handed out again: after a failed hand-out, the start of that hand-out
// plus backoff, doubled for each failed hand-out before it; the zero time when it may go now.
func dueOf(a *triagev1alpha1.Assessment) time.Time {
	failed := ptr.Deref(a.Status.FailedAttempts, 0)
	if failed <= 0 || a.Status.StartTime == nil {
		return time.Time{}
	}
	return a.Status.StartTime.Add(backoff << min(failed-1, maxAttempts))
}

// giveBack puts the case back in its queue, as the message says, with no failed hand-out: the next hand-out follows
// without a pause, and the case is nobody's.
func (r *assessments) giveBack(ctx context.Context, a *triagev1alpha1.Assessment, message string, now time.Time) error {
	requeue(a, message)
	a.Status.StartTime, a.Status.Task, a.Status.TakenBy = nil, nil, nil
	return r.finish(ctx, a, now)
}

// endRun cancels the run and ends the case without a verdict, for the runner's error that the message says.
func (r *assessments) endRun(ctx context.Context, a *triagev1alpha1.Assessment, message string, now time.Time) error {
	r.stop(ctx, a)
	end(a, triagev1alpha1.NoVerdictRunnerError, message, now)
	return r.finish(ctx, a, now)
}

// finish writes how the look changed the case: for a run that ended without a verdict, with the evidence it was judged
// on. It then forgets the run's call, and gives its place to the next case of its profile.
func (r *assessments) finish(ctx context.Context, a *triagev1alpha1.Assessment, now time.Time) error {
	if a.Status.NoVerdict != nil {
		if err := r.judgedOn(ctx, a); err != nil {
			return err
		}
	}
	if err := r.write(ctx, a); err != nil {
		return err
	}
	r.forget(handleOf(a))
	_, err := r.dispatch(ctx, ptr.Deref(a.Status.AgentProfile, ""), now)
	return err
}

// judgedOn records, for a run that ended without the hash of what it was given, the hash of the case's evidence now,
// as the Investigation's pass computes it, so that the case isn't handed out again until its evidence changes. While
// the playbook is gone, or the case's records are incomplete, the hash stays empty: the case then waits for its
// evidence anyway.
func (r *assessments) judgedOn(ctx context.Context, a *triagev1alpha1.Assessment) error {
	if a.Status.InputHash != nil {
		return nil
	}
	var pb configv1beta1.Playbook
	switch err := r.Get(ctx, client.ObjectKey{Name: a.Spec.PlaybookRef.Name}, &pb); {
	case apierrors.IsNotFound(err):
		return nil
	case err != nil:
		return err
	}
	c := cases.Case{Playbook: pb.Name, Subject: a.Spec.Subject, FindingKey: a.Spec.FindingKey}
	hash, err := current(ctx, r.opts.Evidence, &pb, &c)
	switch {
	case errors.Is(err, cases.ErrIncomplete):
		return nil
	case err != nil:
		return fmt.Errorf("hash the evidence of the case %s: %w", a.Name, err)
	}
	a.Status.InputHash = &hash
	return nil
}

// sentOf returns what the Send of the handle returned, and whether it has.
func (r *assessments) sentOf(handle string) (sendResult, bool) {
	v, ok := r.sent.Load(handle)
	if !ok {
		return sendResult{}, false
	}
	return v.(sendResult), true
}

// forget drops what the controller holds of the handle's call.
func (r *assessments) forget(handle string) {
	r.sent.Delete(handle)
	r.finished.Delete(handle)
	r.answers.Delete(handle)
}

// stop cancels the run of the Assessment's current attempt: its open call, and, outside the reconcile, its task where
// the controller knows it. A cancellation that fails is logged and costs nothing more: vexplain-mcp's gate refuses
// every call of an attempt that is no longer the case's current, running one.
func (r *assessments) stop(ctx context.Context, a *triagev1alpha1.Assessment) {
	handle := handleOf(a)
	r.handouts.Cancel(handle)
	taskID := ""
	if a.Status.Task != nil {
		taskID = a.Status.Task.ID
	} else if result, _ := r.sentOf(handle); result.taskID != "" {
		taskID = result.taskID
	}
	if taskID == "" {
		return
	}
	log := logf.FromContext(ctx).WithValues("handle", handle)
	p, err := r.profile(ctx, ptr.Deref(a.Status.AgentProfile, ""))
	if err != nil || p == nil {
		log.Error(err, "Could not cancel the runner's task, since its AgentProfile can't be read")
		return
	}
	target, why, err := r.target(ctx, p)
	if err != nil || why != "" {
		log.Error(err, "Could not cancel the runner's task: "+why)
		return
	}
	cancelTask := r.opts.A2A.Cancel
	r.outside("cancel "+handle, func(ctx context.Context) {
		if err := cancelTask(ctx, target, taskID); err != nil {
			log.Error(err, "Could not cancel the runner's task")
		}
	})
}

// write stores the Assessment's status, and then its outcome label, which the write of the status leaves as it was.
// A label that fails to follow is set again by the next look.
func (r *assessments) write(ctx context.Context, a *triagev1alpha1.Assessment) error {
	if err := r.Status().Update(ctx, a); err != nil {
		return fmt.Errorf("write the status of the Assessment %s: %w", a.Name, err)
	}
	return r.syncLabel(ctx, a)
}

// syncLabel makes the Assessment's outcome label say what its status holds.
func (r *assessments) syncLabel(ctx context.Context, a *triagev1alpha1.Assessment) error {
	before := maps.Clone(a.Labels)
	setOutcomeLabel(a)
	if maps.Equal(before, a.Labels) {
		return nil
	}
	if err := r.Update(ctx, a); err != nil {
		return fmt.Errorf("label the Assessment %s with its outcome: %w", a.Name, err)
	}
	return nil
}

// requeue puts the case back in its queue, its attempt as it is: the next hand-out is the next attempt, so that each
// run's ledger is its own.
func requeue(a *triagev1alpha1.Assessment, message string) {
	conditions.SetReady(&a.Status.Conditions, metav1.Condition{Status: metav1.ConditionFalse,
		Reason: triagev1alpha1.ReasonQueued, Message: text.CutChars(text.Printable(message), maxMessageChars),
		ObservedGeneration: a.Generation}, conditions.Reconciling)
	conditions.Observe(&a.Status.ObservedGeneration, a.Generation)
}

// end records that the run ended without a verdict, for the reason.
func end(a *triagev1alpha1.Assessment, reason triagev1alpha1.NoVerdictReason, message string, now time.Time) {
	a.Status.Proposal = nil
	a.Status.NoVerdict = &triagev1alpha1.NoVerdict{Reason: reason,
		Message: text.CutChars(text.Printable(message), maxMessageChars)}
	judge(a, now)
}

// record writes a submission into the Assessment's status: the proposal or the no-verdict, the hash, the repairs,
// the usage, the model, completionTime, Ready True with the reason Judged, and the outcome's label.
func record(a *triagev1alpha1.Assessment, s ledger.Submission, now time.Time) {
	st := &a.Status
	st.Proposal, st.NoVerdict = nil, nil
	switch {
	case s.Returned:
		// Only a person's run is given back, before it gets here: a runner's run that says so decides nothing.
		st.NoVerdict = &triagev1alpha1.NoVerdict{Reason: triagev1alpha1.NoVerdictRunnerError,
			Message: fmt.Sprintf("Attempt %d's submission gives the case back, which only a person's agent can.",
				ptr.Deref(st.Attempt, 0))}
	case s.Proposal != nil && slices.Contains(outcomes, triagev1alpha1.Outcome(s.Proposal.Outcome)):
		st.Proposal = proposalOf(*s.Proposal)
	case s.Proposal != nil:
		// An outcome that this version doesn't know never counts, least of all as a pass.
		st.NoVerdict = &triagev1alpha1.NoVerdict{Reason: triagev1alpha1.NoVerdictRunnerError,
			Message: "The submission proposes an outcome that this version of vexplain doesn't know."}
	case s.NoVerdict != nil:
		st.NoVerdict = noVerdictOf(*s.NoVerdict)
	default:
		st.NoVerdict = &triagev1alpha1.NoVerdict{Reason: triagev1alpha1.NoVerdictRunnerError,
			Message: "The submission holds neither a proposal nor a no-verdict."}
	}
	st.InputHash = nonEmpty(s.InputHash)
	// A run that ended with a submission ends the count of the run's failed hand-outs.
	st.FailedAttempts = nil
	st.Repairs = ptr.To(s.Repairs)
	st.Model = nonEmpty(text.CutChars(s.Model, maxModelChars))
	st.Usage = &triagev1alpha1.AssessmentUsage{}
	if u := s.Usage; u != nil {
		st.Usage.Steps, st.Usage.InputTokens, st.Usage.OutputTokens = ptr.To(u.Steps), ptr.To(u.InputTokens), ptr.To(u.OutputTokens)
	}
	if start := st.StartTime; start != nil {
		st.Usage.DurationSeconds = ptr.To(int32(max(0, now.Sub(start.Time)/time.Second)))
	}
	judge(a, now)
}

// outcomes are the outcomes that a proposal can have.
var outcomes = []triagev1alpha1.Outcome{triagev1alpha1.OutcomePass, triagev1alpha1.OutcomeFail,
	triagev1alpha1.OutcomeWarn, triagev1alpha1.OutcomeSkip}

// noVerdictReasons are the reasons of a no-verdict that the API knows.
var noVerdictReasons = []triagev1alpha1.NoVerdictReason{triagev1alpha1.NoVerdictGaveUp,
	triagev1alpha1.NoVerdictValidatorRejected, triagev1alpha1.NoVerdictMaxSteps, triagev1alpha1.NoVerdictMaxTokens,
	triagev1alpha1.NoVerdictTimeout, triagev1alpha1.NoVerdictContextLimit, triagev1alpha1.NoVerdictModelError,
	triagev1alpha1.NoVerdictRunnerError, triagev1alpha1.NoVerdictRunnerNoSubmission}

// proposalOf returns the submitted proposal as the status holds it.
func proposalOf(p proposal.Proposal) *triagev1alpha1.Proposal {
	out := &triagev1alpha1.Proposal{Outcome: triagev1alpha1.Outcome(p.Outcome), Message: p.Message, Summary: p.Summary,
		Claims: claimsOf(p.Claims), Remediation: nonEmpty(p.Remediation), Properties: p.Properties}
	return out
}

// noVerdictOf returns the submitted no-verdict as the status holds it. A reason that the API doesn't know is the
// runner's error.
func noVerdictOf(n proposal.NoVerdict) *triagev1alpha1.NoVerdict {
	reason := triagev1alpha1.NoVerdictReason(n.Reason)
	if !slices.Contains(noVerdictReasons, reason) {
		reason = triagev1alpha1.NoVerdictRunnerError
	}
	message := n.Message
	if message == "" {
		message = "The run ended without a verdict."
	}
	return &triagev1alpha1.NoVerdict{Reason: reason, Message: message, MissingEvidence: n.MissingEvidence}
}

// claimsOf returns the submitted claims as the status holds them.
func claimsOf(claims []proposal.Claim) []triagev1alpha1.Claim {
	if len(claims) == 0 {
		return nil
	}
	out := make([]triagev1alpha1.Claim, 0, len(claims))
	for _, c := range claims {
		out = append(out, triagev1alpha1.Claim{Text: c.Text, EvidenceIDs: c.EvidenceIDs})
	}
	return out
}

// judge records that the run ended: its completion, Ready True with the reason Judged, and the outcome's label.
func judge(a *triagev1alpha1.Assessment, now time.Time) {
	a.Status.CompletionTime = &metav1.Time{Time: now}
	message := fmt.Sprintf("Attempt %d ended without a verdict.", ptr.Deref(a.Status.Attempt, 0))
	if p := a.Status.Proposal; p != nil {
		message = fmt.Sprintf("Attempt %d proposed %s.", ptr.Deref(a.Status.Attempt, 0), p.Outcome)
	}
	conditions.SetReady(&a.Status.Conditions, metav1.Condition{Status: metav1.ConditionTrue,
		Reason: triagev1alpha1.ReasonJudged, Message: message, ObservedGeneration: a.Generation}, conditions.None)
	conditions.Observe(&a.Status.ObservedGeneration, a.Generation)
	setOutcomeLabel(a)
}

// setOutcomeLabel sets the Assessment's outcome label to what its status holds: the proposal's outcome, NoVerdict, or
// no label while it holds neither.
func setOutcomeLabel(a *triagev1alpha1.Assessment) {
	var outcome string
	switch {
	case a.Status.Proposal != nil:
		outcome = string(a.Status.Proposal.Outcome)
	case a.Status.NoVerdict != nil:
		outcome = triagev1alpha1.OutcomeLabelNoVerdict
	}
	if outcome == "" {
		delete(a.Labels, triagev1alpha1.LabelOutcome)
		return
	}
	if a.Labels == nil {
		a.Labels = map[string]string{}
	}
	a.Labels[triagev1alpha1.LabelOutcome] = outcome
}

// submissions watches the ledger's entries of one label in the hub API server, and wakes the Assessment of each: a
// run's last entry is its submission, which is how the controller learns that a run is done, and the first entry of a
// run that a person's agent takes is its Start, which is how the controller learns whom to hand the case to. One label
// selector can't ask for either of two labels, so each has a watch of its own.
type submissions struct {
	hub  client.WithWatch
	wake func(name string)
	// label selects the entries: LabelSubmission or LabelStart.
	label string
}

// hubPoll is how often the watch of the submissions asks whether the hub API server answers.
const hubPoll = 10 * time.Second

// Start watches the submissions until ctx ends, once the hub API server answers: on a fresh install the manager issues
// that server's certificate, and nothing waits for it.
func (s *submissions) Start(ctx context.Context) error {
	logged := false
	if wait.PollUntilContextCancel(ctx, hubPoll, true, func(ctx context.Context) (bool, error) {
		err := s.hub.List(ctx, &fleetv1alpha1.LedgerEntryList{}, client.Limit(1), s.selected())
		if err != nil && !logged {
			logf.FromContext(ctx).Info("Waiting for the hub API server to watch the ledger", "label", s.label, "err", err)
			logged = true
		}
		return err == nil, nil
	}) != nil {
		return nil
	}
	informer := cache.NewSharedIndexInformer(fleetclient.InPages(&cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			list := &fleetv1alpha1.LedgerEntryList{}
			err := s.hub.List(ctx, list, &client.ListOptions{Raw: &options, Limit: options.Limit, Continue: options.Continue},
				s.selected())
			return list, err
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			return s.hub.Watch(ctx, &fleetv1alpha1.LedgerEntryList{}, &client.ListOptions{Raw: &options}, s.selected())
		},
	}), &fleetv1alpha1.LedgerEntry{}, 0, cache.Indexers{})
	// Of an entry, the watch keeps its name and its Assessment: the output is the ledger's to read.
	if err := informer.SetTransform(func(obj any) (any, error) {
		if e, ok := obj.(*fleetv1alpha1.LedgerEntry); ok {
			return &fleetv1alpha1.LedgerEntry{ObjectMeta: metav1.ObjectMeta{Name: e.Name, ResourceVersion: e.ResourceVersion},
				Assessment: e.Assessment}, nil
		}
		return obj, nil
	}); err != nil {
		return err
	}
	woken := func(obj any) {
		if e, ok := obj.(*fleetv1alpha1.LedgerEntry); ok && e.Assessment != "" {
			s.wake(e.Assessment)
		}
	}
	if _, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: woken, UpdateFunc: func(_, obj any) { woken(obj) },
	}); err != nil {
		return err
	}
	informer.RunWithContext(ctx)
	return nil
}

// selected selects the entries of the watch's label.
func (s *submissions) selected() client.MatchingLabels { return client.MatchingLabels{s.label: "true"} }

// nonEmpty returns a pointer to s, or nil for "", which names nothing.
func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
