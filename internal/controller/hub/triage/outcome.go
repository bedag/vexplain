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
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/a2a"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/ledger"
	agentprofile "github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/agent/proposal"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/settings"
	"github.com/bedag/vexplain/internal/text"
)

const (
	// maxAttempts is how many times a case is handed out before a failing runner ends it without a verdict.
	maxAttempts = 5
	// grace is how long a run whose runner says it is done has to show its submission in the ledger.
	grace = 30 * time.Second
	// runnerCallTimeout bounds a question to a runner about its task, and its cancellation.
	runnerCallTimeout = 30 * time.Second
	// maxModelChars is the most characters of a model's name that a status holds.
	maxModelChars = 256
)

// check looks at a running case: a submission of its attempt in the ledger is recorded; a run past its deadline, whose
// Send failed, or whose task failed or is unknown to its runner is cancelled and handed out again, up to maxAttempts; a
// run whose runner says it is done and that has no submission after the grace ends without a verdict; any other waits.
// A case that the agent's switch stops, or that its Investigation no longer wants, is cancelled and queued again. The
// ledger is the one source of how a run ended: a submission of another attempt is never read.
func (r *assessments) check(ctx context.Context, a *triagev1alpha1.Assessment, now time.Time) error {
	handle, attempt := handleOf(a), ptr.Deref(a.Status.Attempt, 0)
	profileName := ptr.Deref(a.Status.AgentProfile, "")
	s, err := r.opts.Ledger.Submission(ctx, a.Name, attempt)
	if err != nil {
		return fmt.Errorf("read the submission of %s: %w", handle, err)
	}
	if s != nil {
		r.handouts.Cancel(handle)
		record(a, *s, now)
		if err := r.judgedOn(ctx, a); err != nil {
			return err
		}
		if err := r.write(ctx, a); err != nil {
			return err
		}
		r.forget(handle)
		return r.dispatch(ctx, profileName, now)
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
		r.stop(ctx, a)
		why := "The agent is disabled, so its run is cancelled and the case waits."
		if !effective.AgentDisabled {
			why = "Its Investigation no longer wants the case, so its run is cancelled."
		}
		requeue(a, fmt.Sprintf("Attempt %d: %s", attempt, why))
		if err := r.write(ctx, a); err != nil {
			return err
		}
		r.forget(handle)
		return r.dispatch(ctx, profileName, now)
	}

	result, returned := r.sentOf(handle)
	if result.taskID != "" && a.Status.Task == nil {
		a.Status.Task = &triagev1alpha1.AssessmentTask{ID: result.taskID}
		if result.contextID != "" {
			a.Status.Task.ContextID = &result.contextID
		}
		if err := r.Status().Update(ctx, a); err != nil {
			return fmt.Errorf("write the task of %s: %w", handle, err)
		}
	}
	failure, done, since, err := r.standing(ctx, a, profileName, result, returned, now)
	if err != nil {
		return err
	}

	switch {
	case failure != "":
		r.stop(ctx, a)
		if attempt < maxAttempts {
			requeue(a, fmt.Sprintf("Attempt %d failed: %s.", attempt, failure))
		} else {
			end(a, triagev1alpha1.NoVerdictRunnerError,
				fmt.Sprintf("Each of the %d attempts failed; the last: %s.", attempt, failure), now)
		}
	case done && !now.Before(since.Add(grace)):
		r.handouts.Cancel(handle)
		end(a, triagev1alpha1.NoVerdictRunnerNoSubmission,
			fmt.Sprintf("Attempt %d ended without a submission in the ledger.", attempt), now)
	default:
		return nil
	}
	if a.Status.NoVerdict != nil {
		if err := r.judgedOn(ctx, a); err != nil {
			return err
		}
	}
	if err := r.write(ctx, a); err != nil {
		return err
	}
	r.forget(handle)
	return r.dispatch(ctx, profileName, now)
}

// standing says how a run that has no submission stands: what failed, if its runner failed it, or else whether its
// runner says it is done, and since when.
func (r *assessments) standing(ctx context.Context, a *triagev1alpha1.Assessment, profileName string, result sendResult,
	returned bool, now time.Time) (failure string, done bool, since time.Time, err error) {
	handle := handleOf(a)
	p, err := r.profile(ctx, profileName)
	if err != nil {
		return "", false, time.Time{}, err
	}
	var limits *configv1alpha1.AgentLimits
	if p != nil {
		limits = p.Spec.Limits
	}
	deadline := ptr.Deref(a.Status.StartTime, metav1.Time{Time: now}).Add(
		time.Duration(agentprofile.LimitsOf(limits).TimeoutSeconds) * time.Second)
	switch {
	case now.After(deadline):
		return "the deadline passed without a submission", false, since, nil
	case returned && result.err != nil:
		return "the runner refused the case: " + result.err.Error(), false, since, nil
	case a.Status.Task != nil && p != nil:
		state, err := r.taskState(ctx, p, a.Status.Task.ID)
		switch {
		case err != nil:
			// The question failed, which says nothing of the run: the deadline still ends it.
			logf.FromContext(ctx).Error(err, "Could not ask the runner for its task", "handle", handle)
		case state == a2a.StateFailed:
			return "the runner's task failed", false, since, nil
		case state == a2a.StateUnknown:
			return "the runner doesn't know the task", false, since, nil
		case state == a2a.StateCompleted:
			first, _ := r.finished.LoadOrStore(handle, now)
			return "", true, first.(time.Time), nil
		}
	case returned:
		// The runner answered the call without a task, so the call's return is its word that it is done.
		return "", true, result.at, nil
	case !r.handouts.Open(handle):
		logf.FromContext(ctx).V(1).Info("A run that the controller didn't start, or no longer knows the call of, "+
			"waits for its deadline", "handle", handle, "deadline", deadline)
	}
	return "", false, since, nil
}

// judgedOn records, for a run that ended without the hash of what it was given, the hash of the case's evidence now,
// as the Investigation's pass computes it, so that the case isn't handed out again until its evidence changes. While
// the playbook is gone, or the case's records are incomplete, the hash stays empty: the case then waits for its
// evidence anyway.
func (r *assessments) judgedOn(ctx context.Context, a *triagev1alpha1.Assessment) error {
	if a.Status.InputHash != nil {
		return nil
	}
	var pb configv1alpha1.Playbook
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
}

// taskState asks the profile's runner for the state of its task.
func (r *assessments) taskState(ctx context.Context, p *configv1alpha1.AgentProfile, taskID string) (a2a.State, error) {
	target, ok, err := r.target(ctx, p)
	if err != nil || !ok {
		return "", fmt.Errorf("the runner of the AgentProfile %s can't be reached as configured (%v)", p.Name, err)
	}
	ctx, cancel := context.WithTimeout(ctx, runnerCallTimeout)
	defer cancel()
	return r.opts.A2A.Task(ctx, target, taskID)
}

// stop cancels the run of the Assessment's current attempt: its open call, and its task where the controller knows it.
// The caller forgets what it holds of the call once the run's end is written, so that a write that fails is retried on
// what is known.
// A cancellation that fails is logged and costs nothing more: vexplain-mcp's gate refuses every call of an attempt that
// is no longer the case's current, running one.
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
	target, ok, err := r.target(ctx, p)
	if err != nil || !ok {
		log.Error(err, "Could not cancel the runner's task, since its runner can't be reached as configured")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, runnerCallTimeout)
	defer cancel()
	if err := r.opts.A2A.Cancel(ctx, target, taskID); err != nil {
		log.Error(err, "Could not cancel the runner's task")
	}
}

// write stores the Assessment's outcome label, and then its status: the Investigation acts on the status, so the label
// is in place when the status says how the run stands, and no later write of the controller's races the
// Investigation's. A label that is as it was is no write: the API server keeps an unchanged object as it is.
func (r *assessments) write(ctx context.Context, a *triagev1alpha1.Assessment) error {
	status := a.Status
	setOutcomeLabel(a)
	// The write of the object returns its status as stored, which the write of the status then replaces.
	if err := r.Update(ctx, a); err != nil {
		return fmt.Errorf("label the Assessment %s with its outcome: %w", a.Name, err)
	}
	a.Status = status
	if err := r.Status().Update(ctx, a); err != nil {
		return fmt.Errorf("write the status of the Assessment %s: %w", a.Name, err)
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

// submissions watches the submissions in the hub API server, and wakes the Assessment of each: a run's last entry is
// its submission, which is how the controller learns that a run is done.
type submissions struct {
	hub  client.WithWatch
	wake func(name string)
}

// hubPoll is how often the watch of the submissions asks whether the hub API server answers.
const hubPoll = 10 * time.Second

// Start watches the submissions until ctx ends, once the hub API server answers: on a fresh install the manager issues
// that server's certificate, and nothing waits for it.
func (s *submissions) Start(ctx context.Context) error {
	logged := false
	if wait.PollUntilContextCancel(ctx, hubPoll, true, func(ctx context.Context) (bool, error) {
		err := s.hub.List(ctx, &fleetv1alpha1.LedgerEntryList{}, client.Limit(1), submitted)
		if err != nil && !logged {
			logf.FromContext(ctx).Info("Waiting for the hub API server to watch the submissions", "err", err)
			logged = true
		}
		return err == nil, nil
	}) != nil {
		return nil
	}
	informer := cache.NewSharedIndexInformer(&cache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			list := &fleetv1alpha1.LedgerEntryList{}
			err := s.hub.List(ctx, list, &client.ListOptions{Raw: &options, Limit: options.Limit, Continue: options.Continue},
				submitted)
			return list, err
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			return s.hub.Watch(ctx, &fleetv1alpha1.LedgerEntryList{}, &client.ListOptions{Raw: &options}, submitted)
		},
	}, &fleetv1alpha1.LedgerEntry{}, 0, cache.Indexers{})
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

// submitted selects the submissions among the ledger's entries.
var submitted = client.MatchingLabels{fleetv1alpha1.LabelSubmission: "true"}
