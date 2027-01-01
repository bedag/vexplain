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
	"context"
	"regexp"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/profile"
)

// run is one hand-out of a case, for a call that passed the gate.
type run struct {
	handle     string
	attempt    int32
	assessment *triagev1alpha1.Assessment
	playbook   *configv1beta1.Playbook
	// profile is the AgentProfile that the case was handed out to, and limits are its limits: the runner, the
	// deadline, the limits and the tools of MCP servers are this profile's, whatever the playbook names by now.
	profile *configv1alpha1.AgentProfile
	limits  profile.Limits
	// builtin says that the case's runner, which the caller is, is vexplain's own, and interactive that it is a
	// person's agent, which the profile leaves its cases to.
	builtin, interactive bool
	// entries are the run's, in the order of their IDs, as the ledger held them when the call passed the gate.
	entries []ledger.Entry
}

// notHandedOut is the one answer to every call for a case that the caller doesn't run, whatever keeps it from being
// the caller's: no such case, a case of another runner, or a case that names no runner. An Assessment's name is made
// of its playbook, its subject and its finding, so an answer that told these apart would tell any runner which subject
// has which open finding.
func notHandedOut(handle string) error {
	return refusal(answerNotHandedOut, handle)
}

// The gate's answers when a run can't go on, as formats of fmt: each names the handle, and an earlier attempt names
// the attempts too. The gate builds every such answer from them, and RunOver recognises it by them. A read that failed
// is no such answer: the call may be made again.
const (
	answerNotHandedOut = "no case with the handle %q is handed to the caller"
	answerDisabled     = "the agent is disabled, so no case is served"
	answerNoPlaybook   = "the playbook of the case %q no longer exists"
	answerNoTriage     = "the playbook of the case %q has no triage section"
	answerNotRunning   = "the case %q is not running"
	answerAttempt      = "the handle %q is of attempt %d, and the case is at attempt %d"
	answerNoStart      = "the case %q has no start, so nobody knows its deadline"
	answerDeadline     = "the deadline of the case %q has passed"
	answerEnded        = "the run %q has ended: it has its submission"
)

// refusal returns the gate's answer of the format.
func refusal(format string, args ...any) error { return gateway.Refuse(format, args...) }

// overAnswers recognise the answers by which the gate refuses a call because the run can't go on, each a whole text.
var overAnswers = func() map[string]*regexp.Regexp {
	pattern := strings.NewReplacer("%q", `"(?:[^"\\]|\\.)*"`, "%d", `-?[0-9]+`)
	answers := map[string]*regexp.Regexp{}
	for _, format := range []string{answerNotHandedOut, answerDisabled, answerNoPlaybook, answerNoTriage,
		answerNotRunning, answerAttempt, answerNoStart, answerDeadline, answerEnded} {
		answers[format] = regexp.MustCompile("^" + pattern.Replace(regexp.QuoteMeta(format)) + "$")
	}
	return answers
}()

// RunOver tells from the text of a tool error whether the gate refused the call because the run can't go on, so that
// no later call of the run is taken either, and whether that is because the run has its submission. Every refusal of
// the gate is such a one, except that a read failed, after which the call may be made again.
func RunOver(text string) (ended, over bool) {
	for format, answer := range overAnswers {
		if answer.MatchString(text) {
			return format == answerEnded, true
		}
	}
	return false, false
}

// The gate gets the Assessment of a call from the API server itself, and the AgentProfile and the Playbook of its case
// from the cache, which lists and watches them and sends no get; the server lists the AgentProfiles there too, to tell
// who is a runner.
// +kubebuilder:rbac:groups=triage.vexplain.bedag.ch,resources=assessments,verbs=get
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=agentprofiles;playbooks,verbs=list;watch

// gate takes a call only from the runner of the case, for a case that is running, in its current hand-out and before
// its deadline. Any other call gets an error, and nothing has been written. The caller is checked first, against the
// AgentProfile that the case was handed out to, which the Assessment's status names: only the case's runner learns
// how the case stands, and a playbook that is edited during a run hands the run to nobody else. The runner of an
// Interactive profile's case is the person whose agent took it, who must still hold each right that taking it took.
func (s *Server) gate(ctx context.Context, who identity.Caller, handle string) (*run, error) {
	name, _, attempt, err := cases.ParseHandle(handle)
	if err != nil {
		// A text that is no handle names no case that the caller runs.
		return nil, notHandedOut(handle)
	}
	// A name that no object can have is never sent to the API server.
	if len(validation.IsDNS1123Subdomain(name)) > 0 {
		return nil, notHandedOut(handle)
	}
	r := &run{handle: handle, attempt: attempt, assessment: &triagev1alpha1.Assessment{}, profile: &configv1alpha1.AgentProfile{}}
	switch err := s.o.Reader.Get(ctx, client.ObjectKey{Name: name}, r.assessment); {
	case apierrors.IsNotFound(err):
		return nil, notHandedOut(handle)
	case err != nil:
		return nil, s.unavailable(ctx, readTheCase, err)
	}
	// A handle of a deleted Assessment names none that was created again under its name: its UID differs.
	if cases.Handle(name, r.assessment.UID, attempt) != handle {
		return nil, notHandedOut(handle)
	}
	// A case that was handed to no profile has no runner, so it is nobody's.
	handedTo := ptr.Deref(r.assessment.Status.AgentProfile, "")
	if handedTo == "" {
		return nil, notHandedOut(handle)
	}
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Name: handedTo}, r.profile); {
	case apierrors.IsNotFound(err):
		return nil, notHandedOut(handle)
	case err != nil:
		return nil, s.unavailable(ctx, readTheCase, err)
	}
	r.interactive = r.profile.Spec.Runner.Type == configv1alpha1.RunnerInteractive
	switch {
	case who.Name == "":
		return nil, notHandedOut(handle)
	case r.interactive:
		if ptr.Deref(r.assessment.Status.TakenBy, "") != who.Name || r.assessment.Status.InvestigationRef == nil ||
			s.o.Authorizer == nil {
			return nil, notHandedOut(handle)
		}
	case runnerOf(r.profile, s.o.BuiltinRunner) != who.Name:
		return nil, notHandedOut(handle)
	}

	// From here on the caller is the case's runner, and is told why its call is refused.
	if r.interactive {
		// A person's rights can go during a run, as their groups do: each call asks them anew, with the call's groups.
		if err := s.mayWork(ctx, who, r.assessment.Status.InvestigationRef.Namespace, true); err != nil {
			return nil, err
		}
	}
	r.builtin = r.profile.Spec.Runner.Type == configv1alpha1.RunnerBuiltin
	r.limits = profile.LimitsOf(r.profile.Spec.Limits)
	switch disabled, err := s.o.Disabled(ctx); {
	case err != nil:
		return nil, s.unavailable(ctx, "read whether the agent is disabled", err)
	case disabled:
		return nil, refusal(answerDisabled)
	}
	r.playbook = &configv1beta1.Playbook{}
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Name: r.assessment.Spec.PlaybookRef.Name}, r.playbook); {
	case apierrors.IsNotFound(err):
		return nil, refusal(answerNoPlaybook, handle)
	case err != nil:
		return nil, s.unavailable(ctx, "read the playbook of the case", err)
	}
	if r.playbook.Spec.Triage == nil {
		return nil, refusal(answerNoTriage, handle)
	}
	// A case whose Assessment is being deleted runs no more: its ledger is being deleted, and no entry may follow.
	if ready := meta.FindStatusCondition(r.assessment.Status.Conditions, configv1beta1.ConditionReady); ready == nil ||
		ready.Reason != triagev1alpha1.ReasonRunning || !r.assessment.DeletionTimestamp.IsZero() {
		return nil, refusal(answerNotRunning, handle)
	}
	if current := ptr.Deref(r.assessment.Status.Attempt, 0); current != attempt {
		return nil, refusal(answerAttempt, handle, attempt, current)
	}
	if r.assessment.Status.StartTime == nil {
		return nil, refusal(answerNoStart, handle)
	}
	deadline := r.assessment.Status.StartTime.Add(time.Duration(r.limits.TimeoutSeconds) * time.Second)
	if s.o.Clock.Now().After(deadline) {
		return nil, refusal(answerDeadline, handle)
	}
	if r.entries, err = s.o.Ledger.Entries(ctx, name, attempt); err != nil {
		return nil, s.unavailable(ctx, "read the ledger", err)
	}
	if slices.ContainsFunc(r.entries, func(e ledger.Entry) bool { return e.Kind == fleetv1alpha1.LedgerEntrySubmission }) {
		return nil, refusal(answerEnded, handle)
	}
	return r, nil
}

// readTheCase is the step that failed when the Assessment or its AgentProfile can't be read. It is one for both, so
// that a failure tells a caller nothing of whether the case exists.
const readTheCase = "read the case"

// runnerOf returns the caller that runs the profile's cases: builtin, vexplain's own runner, or the ServiceAccount of
// its foreign agent. A runner of a type that this version doesn't know is nobody.
func runnerOf(p *configv1alpha1.AgentProfile, builtin string) string {
	switch runner := p.Spec.Runner; {
	case runner.Type == configv1alpha1.RunnerBuiltin:
		return builtin
	case runner.Type == configv1alpha1.RunnerExternal && runner.External != nil:
		return identity.ServiceAccountName(runner.External.ServiceAccountRef.Namespace, runner.External.ServiceAccountRef.Name)
	}
	return ""
}
