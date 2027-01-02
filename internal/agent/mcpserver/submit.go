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
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/check"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/proposal"
	"github.com/bedag/vexplain/internal/conditions"
)

const (
	// maxProblems is the most problems of a proposal that a tool answers and the ledger stores; a line then says how
	// many more there are.
	maxProblems = 16
	// maxStatusMessageLength is the most characters that the message of no verdict has in an Assessment's status, which
	// a message that this server writes itself must fit.
	maxStatusMessageLength = 1024
)

// limitReasons are the reasons of no verdict that vexplain's own runner may name: the limits that end a run.
var limitReasons = []triagev1alpha1.NoVerdictReason{
	triagev1alpha1.NoVerdictMaxSteps, triagev1alpha1.NoVerdictMaxTokens, triagev1alpha1.NoVerdictTimeout,
	triagev1alpha1.NoVerdictContextLimit, triagev1alpha1.NoVerdictModelError,
}

// fromRunner are the arguments that a runner adds to a submission.
type fromRunner struct {
	Usage *ledger.Usage `json:"usage"`
	Model string        `json:"model"`
}

// ended is what a submission that ended the run answers. Reason and Problems say that it ended without a verdict
// because the check refused the proposal again.
type ended struct {
	Ended    bool     `json:"ended"`
	Reason   string   `json:"reason,omitempty"`
	Problems []string `json:"problems,omitempty"`
}

// rejected says whether e is a proposal that the check sent back.
func rejected(e ledger.Entry) bool {
	return e.Kind == fleetv1alpha1.LedgerEntryToolResult && e.Tool == toolSubmitProposal && !e.OK
}

// submitProposal checks the proposal against the run's ledger and the playbook's validations. A proposal without a
// problem ends the run. The run's first proposal with problems comes back with all of them, as a failed call in the
// ledger, which supports nothing. The second ends the run without a verdict: what the check refused twice is never
// stored as a proposal. While the playbook's triage section isn't known to be valid, every proposal is refused, and
// nothing is written, so that it isn't the run's one repair.
func (s *Server) submitProposal(ctx context.Context, r *run, arguments json.RawMessage) (any, error) {
	var args struct {
		proposal.Proposal
		fromRunner
	}
	if err := json.Unmarshal(arguments, &args); err != nil {
		return nil, errArguments
	}
	if r.interactive {
		// vexplain sees nothing of a person's model, whatever the arguments say.
		args.fromRunner = fromRunner{}
	}
	// A proposal rests on what the run was given, so a run that wasn't given its case proposes nothing.
	hash, err := inputHash(r)
	switch {
	case errors.Is(err, errPartial):
		return nil, err
	case err != nil:
		return nil, fmt.Errorf("%w (%w)", errNoCase, err)
	}
	c, err := s.caseOf(ctx, r)
	if err != nil {
		return nil, err
	}
	if err := sectionValid(r.playbook); err != nil {
		return nil, err
	}
	validations, err := check.Compile(r.playbook.Spec.Triage)
	if err != nil {
		return nil, fmt.Errorf("the playbook's validations don't compile, so no proposal can be checked: %w", err)
	}
	submission := ledger.Submission{InputHash: hash, Usage: args.Usage, Model: args.Model}
	for _, e := range r.entries {
		if rejected(e) {
			submission.Repairs++
		}
	}
	finding := ""
	if i := findingOf(r); i >= 0 {
		finding = r.entries[i].ID
	}
	problems := check.Check(args.Proposal, c, r.entries, finding, validations)
	if len(problems) == 0 {
		submission.Proposal = &args.Proposal
		return s.end(ctx, r, toolSubmitProposal, submission, ended{Ended: true})
	}

	lines := make([]string, 0, maxProblems+1)
	for _, problem := range problems[:min(len(problems), maxProblems)] {
		lines = append(lines, problem.Check+": "+problem.Message)
	}
	if more := len(problems) - maxProblems; more > 0 {
		lines = append(lines, fmt.Sprintf("and %d more problems", more))
	}
	if submission.Repairs == 0 {
		refused, err := json.Marshal(args.Proposal)
		if err != nil {
			return nil, s.unavailable(ctx, "write the proposal", err)
		}
		if _, err := s.write(ctx, r, ledger.Entry{
			Kind: fleetv1alpha1.LedgerEntryToolResult, Tool: toolSubmitProposal, Arguments: refused, OK: false,
			Error: "the check refused the proposal", Output: []byte(strings.Join(lines, "\n")), Time: s.o.Clock.Now(),
		}); err != nil {
			return nil, err
		}
		return nil, gateway.Refuse("the check refused the proposal. Repair what it names and submit once more, or call %s:\n- %s",
			toolSubmitNoVerdict, strings.Join(lines, "\n- "))
	}
	// The outcome is one of the schema's four words. Nothing else of the proposal is repeated: it established nothing.
	submission.NoVerdict = &proposal.NoVerdict{
		Reason: string(triagev1alpha1.NoVerdictValidatorRejected),
		Message: clip("The agent proposed "+args.Outcome+", and the check refused it twice: "+strings.Join(lines, "; "),
			maxStatusMessageLength),
	}
	return s.end(ctx, r, toolSubmitProposal, submission,
		ended{Ended: true, Reason: submission.NoVerdict.Reason, Problems: lines})
}

// sectionValid returns nil when the Playbook's controller found the triage section of pb valid as pb holds it, and
// otherwise the refusal to hand out a case of it or to take a proposal.
func sectionValid(pb *configv1beta1.Playbook) error {
	switch valid := conditions.At(pb.Status.Conditions, configv1beta1.ConditionTriageValid, pb.Generation); {
	case valid == nil:
		return gateway.Refuse("the Playbook %s was just changed and isn't checked yet: try again in a few seconds", pb.Name)
	case valid.Status != metav1.ConditionTrue:
		return gateway.Refuse("the triage section of the Playbook %s isn't valid, so its cases wait: %s", pb.Name,
			valid.Message)
	}
	return nil
}

// submitNoVerdict ends the run without a proposal. Its reason is the agent's giving up, unless vexplain's own runner
// names the limit that ended the run: a model can't make its giving up look like a limit. Every entry that a claim
// cites must exist.
func (s *Server) submitNoVerdict(ctx context.Context, r *run, arguments json.RawMessage) (any, error) {
	var args struct {
		proposal.NoVerdict
		fromRunner
	}
	if err := json.Unmarshal(arguments, &args); err != nil {
		return nil, errArguments
	}
	if r.interactive {
		args.fromRunner = fromRunner{}
	}
	var unknown []string
	for _, claim := range args.Claims {
		for _, id := range claim.EvidenceIDs {
			if !slices.Contains(unknown, id) && !slices.ContainsFunc(r.entries, func(e ledger.Entry) bool { return e.ID == id }) {
				unknown = append(unknown, id)
			}
		}
	}
	if len(unknown) > 0 {
		return nil, gateway.Refuse("the claims cite what is no entry of this run's ledger: %s", strings.Join(unknown, ", "))
	}
	noVerdict := args.NoVerdict
	if !r.builtin || !slices.Contains(limitReasons, triagev1alpha1.NoVerdictReason(noVerdict.Reason)) {
		noVerdict.Reason = string(triagev1alpha1.NoVerdictGaveUp)
	}
	submission := ledger.Submission{NoVerdict: &noVerdict, Usage: args.Usage, Model: args.Model}
	// A run that wasn't given a record of every type that its playbook includes, or was given its case in part, rests
	// on less than a case, and says so by having no hash. A playbook that includes nothing has a hash without get_case.
	if hash, err := inputHash(r); err == nil {
		submission.InputHash = hash
	}
	for _, e := range r.entries {
		if rejected(e) {
			submission.Repairs++
		}
	}
	return s.end(ctx, r, toolSubmitNoVerdict, submission, ended{Ended: true})
}

// end writes the run's submission, its last entry, and returns the answer.
func (s *Server) end(ctx context.Context, r *run, tool string, submission ledger.Submission, answer ended) (any, error) {
	output, err := json.Marshal(submission)
	if err != nil {
		return nil, s.unavailable(ctx, "write the submission", err)
	}
	if _, err := s.write(ctx, r, ledger.Entry{
		Kind: fleetv1alpha1.LedgerEntrySubmission, Tool: tool, OK: true, Output: output, Time: s.o.Clock.Now(),
	}); err != nil {
		return nil, err
	}
	return answer, nil
}
