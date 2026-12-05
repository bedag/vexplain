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
	"errors"
	"fmt"
	"slices"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/profile"
)

// run is one hand-out of a case, for a call that passed the gate.
type run struct {
	handle     string
	attempt    int32
	assessment *triagev1alpha1.Assessment
	playbook   *configv1alpha1.Playbook
	profile    *configv1alpha1.AgentProfile
	limits     profile.Limits
	// builtin says that the case's runner, which the caller is, is vexplain's own.
	builtin bool
	// entries are the run's, in the order of their IDs, as the ledger held them when the call passed the gate.
	entries []ledger.Entry
}

// gate takes a call only for a case that is running, in its current hand-out, before its deadline and from the case's
// runner. Any other call gets an error that names the reason and the handle, and nothing has been written. The caller
// is checked before the state of the case, so that a runner learns nothing of a case that isn't its own but that it
// exists.
func (s *Server) gate(ctx context.Context, caller, handle string) (*run, error) {
	name, attempt, err := cases.ParseHandle(handle)
	if err != nil {
		return nil, err
	}
	assessment := &triagev1alpha1.Assessment{}
	switch err := s.o.Reader.Get(ctx, client.ObjectKey{Name: name}, assessment); {
	case apierrors.IsNotFound(err):
		return nil, fmt.Errorf("no case has the handle %q", handle)
	case err != nil:
		return nil, s.unavailable(ctx, "read the case", err)
	}
	switch disabled, err := s.o.Disabled(ctx); {
	case err != nil:
		return nil, s.unavailable(ctx, "read whether the agent is disabled", err)
	case disabled:
		return nil, errors.New("the agent is disabled, so no case is served")
	}

	r := &run{handle: handle, attempt: attempt, assessment: assessment}
	if r.playbook, r.profile, err = s.profileOf(ctx, assessment); err != nil {
		return nil, err
	}
	if caller == "" || runnerOf(r.profile, s.o.BuiltinRunner) != caller {
		return nil, fmt.Errorf("the caller is not the runner of the case %q", handle)
	}
	r.builtin = r.profile.Spec.Runner.Type == configv1alpha1.RunnerBuiltin
	if ready := meta.FindStatusCondition(assessment.Status.Conditions, configv1alpha1.ConditionReady); ready == nil ||
		ready.Reason != triagev1alpha1.ReasonRunning {
		return nil, fmt.Errorf("the case %q is not running", handle)
	}
	if current := ptr.Deref(assessment.Status.Attempt, 0); current != attempt {
		return nil, fmt.Errorf("the handle %q is of attempt %d, and the case is at attempt %d", handle, attempt, current)
	}
	r.limits = profile.LimitsOf(r.profile.Spec.Limits)
	if assessment.Status.StartTime == nil {
		return nil, fmt.Errorf("the case %q has no start, so nobody knows its deadline", handle)
	}
	deadline := assessment.Status.StartTime.Add(time.Duration(r.limits.TimeoutSeconds) * time.Second)
	if s.o.Clock.Now().After(deadline) {
		return nil, fmt.Errorf("the deadline of the case %q has passed", handle)
	}
	if r.entries, err = s.o.Ledger.Entries(ctx, name, attempt); err != nil {
		return nil, s.unavailable(ctx, "read the ledger", err)
	}
	if slices.ContainsFunc(r.entries, func(e ledger.Entry) bool { return e.Kind == fleetv1alpha1.LedgerEntrySubmission }) {
		return nil, fmt.Errorf("the run %q has ended: it has its submission", handle)
	}
	return r, nil
}

// profileOf returns the playbook of the case and the AgentProfile that its triage section names.
func (s *Server) profileOf(ctx context.Context, a *triagev1alpha1.Assessment) (
	*configv1alpha1.Playbook, *configv1alpha1.AgentProfile, error) {
	playbook := &configv1alpha1.Playbook{}
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Name: a.Spec.PlaybookRef.Name}, playbook); {
	case apierrors.IsNotFound(err):
		return nil, nil, errors.New("the playbook of the case no longer exists")
	case err != nil:
		return nil, nil, s.unavailable(ctx, "read the playbook of the case", err)
	}
	if playbook.Spec.Triage == nil {
		return nil, nil, errors.New("the playbook of the case has no triage section")
	}
	agentProfile := &configv1alpha1.AgentProfile{}
	switch err := s.o.Client.Get(ctx, client.ObjectKey{Name: playbook.Spec.Triage.AgentProfileRef.Name}, agentProfile); {
	case apierrors.IsNotFound(err):
		return nil, nil, errors.New("the AgentProfile of the case's playbook doesn't exist")
	case err != nil:
		return nil, nil, s.unavailable(ctx, "read the AgentProfile of the case", err)
	}
	return playbook, agentProfile, nil
}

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
