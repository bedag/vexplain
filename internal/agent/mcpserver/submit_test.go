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

package mcpserver_test

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
	agentproposal "github.com/bedag/vexplain/internal/agent/proposal"
)

// mustCite is the message of the default playbook's validation.
const mustCite = "A pass must cite the SBOM."

// ended is what a submission that ends the run answers.
var ended = map[string]any{"ended": true}

func TestAProposalThatPassesTheCheckEndsTheRun(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	file := readCase(t, s, session)

	args := proposal(s.Handle, pass, ev1, ev2)
	args["remediation"] = "Nothing to do."
	args["properties"] = map[string]any{"vex.status": "not_affected"}
	args["usage"] = map[string]any{"steps": 3, "inputTokens": 1200, "outputTokens": 340}
	args["model"] = "model-a"
	require.Equal(t, ended, answer(t, session, submitProposal, args))

	got := submission(t, s)
	require.NotNil(t, got)
	require.Equal(t, &agentproposal.Proposal{
		Outcome: pass, Message: "libbrotli1 holds the fix",
		Summary:     "The installed version is the one that the advisory names as fixed.",
		Claims:      []agentproposal.Claim{{Text: "The image installs libbrotli1 1.0.9-2+deb12u2.", EvidenceIDs: []string{ev1, ev2}}},
		Remediation: "Nothing to do.", Properties: map[string]string{"vex.status": "not_affected"},
	}, got.Proposal)
	require.Nil(t, got.NoVerdict)
	require.Equal(t, file.InputHash, got.InputHash)
	require.Zero(t, got.Repairs)
	require.Equal(t, &ledger.Usage{Steps: 3, InputTokens: 1200, OutputTokens: 340}, got.Usage)
	require.Equal(t, "model-a", got.Model)

	stored := entries(t, s)
	require.Len(t, stored, 4)
	require.Equal(t, fleetv1alpha1.LedgerEntrySubmission, stored[3].Kind)
	require.Equal(t, submitProposal, stored[3].Tool)
}

func TestAValidationReadsTheCasesResultsAndItsFinding(t *testing.T) {
	validation := func(expression string) func(*mcpservertest.Setup) {
		return func(c *mcpservertest.Setup) {
			c.Playbook.Spec.Triage.Validations = []configv1beta1.TriageValidation{
				{Name: "the-case", Expression: expression, Message: "The case isn't what the validation asks for."}}
		}
	}
	t.Run("what holds of the case passes", func(t *testing.T) {
		s := mcpservertest.Serve(t, validation(
			`case.results.warn == 2 && case.results.resources == 2 && case.finding.fixedVersion == "1.0.9-2+deb12u2"`))
		session := s.Session(t, mcpservertest.BuiltinRunner)
		readCase(t, s, session)
		require.Equal(t, ended, answer(t, session, submitProposal, proposal(s.Handle, pass, ev2)))
	})
	t.Run("what doesn't is refused", func(t *testing.T) {
		s := mcpservertest.Serve(t, validation(`case.results.warn == 0`))
		session := s.Session(t, mcpservertest.BuiltinRunner)
		readCase(t, s, session)
		refused(t, session, submitProposal, proposal(s.Handle, pass, ev2))
	})
}

// A playbook may include the type that its findings come from. The record is then under its name whole, and the entry
// that holds the finding alone isn't.
func TestTheFindingsRecordIsReadWhole(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		triage := c.Playbook.Spec.Triage
		triage.Evidence.Include = append(triage.Evidence.Include,
			configv1beta1.TriageEvidenceType{Name: "vulnerablePackages", Type: mcpservertest.FindingsType})
		triage.Validations = []configv1beta1.TriageValidation{{Name: "the-record", Message: "It reads another record.",
			Expression: `evidence.vulnerablePackages.map(r, r.id) == ["ev-3"] && evidence.vulnerablePackages.all(r, ` +
				`r.data.vulnerabilities.exists(v, v.vulnerabilityID == case.finding.vulnerabilityID))`}}
	})
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)
	require.Equal(t, ended, answer(t, session, submitProposal, proposal(s.Handle, pass, ev2)))
}

func TestOneRepair(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)

	text := refused(t, session, submitProposal, proposal(s.Handle, pass, ev1, "ev-9"))
	require.Contains(t, text, mustCite)
	require.Contains(t, text, `"ev-9"`, "the error lists every problem")
	require.Nil(t, submission(t, s))
	stored := entries(t, s)
	require.Len(t, stored, 4)
	rejected := stored[3]
	require.Equal(t, fleetv1alpha1.LedgerEntryToolResult, rejected.Kind)
	require.Equal(t, submitProposal, rejected.Tool)
	require.False(t, rejected.OK, "a rejected proposal is a failed call, which supports nothing")
	require.Contains(t, string(rejected.Output), mustCite)
	require.Contains(t, string(rejected.Arguments), `"outcome":"Pass"`)

	require.Equal(t, ended, answer(t, session, submitProposal, proposal(s.Handle, pass, ev1, ev2)))
	got := submission(t, s)
	require.Equal(t, pass, got.Proposal.Outcome)
	require.Equal(t, int32(1), got.Repairs)
	require.Len(t, entries(t, s), 5)
}

func TestASecondRejectionEndsWithoutAVerdict(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	file := readCase(t, s, session)

	args := proposal(s.Handle, pass, ev1)
	args["model"] = "model-a"
	refused(t, session, submitProposal, args)
	second := answer(t, session, submitProposal, args)
	require.Equal(t, true, second["ended"])
	require.Equal(t, "ValidatorRejected", second["reason"])
	require.Contains(t, second["problems"], "pass-cites-the-sbom: "+mustCite)

	got := submission(t, s)
	require.Nil(t, got.Proposal, "a rejected pass is never stored as a proposal")
	require.Equal(t, string(triagev1alpha1.NoVerdictValidatorRejected), got.NoVerdict.Reason)
	require.True(t, strings.HasPrefix(got.NoVerdict.Message, "The agent proposed Pass"), got.NoVerdict.Message)
	require.Contains(t, got.NoVerdict.Message, mustCite)
	require.Equal(t, file.InputHash, got.InputHash)
	require.Equal(t, int32(1), got.Repairs)
	require.Equal(t, "model-a", got.Model)

	everyToolRefuses(t, s, mcpservertest.BuiltinRunner, s.Handle, "ended")
}

func TestManyProblemsAreCappedAndFitTheStatus(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)

	// 40 entries that don't exist are 40 problems; that nothing supports the pass and that the validation fails are
	// two more.
	args := proposal(s.Handle, pass)
	claims := make([]any, 0, 2)
	for i := range 2 {
		ids := make([]any, 0, 20)
		for j := range 20 {
			ids = append(ids, fmt.Sprintf("ev-%d", 100+20*i+j))
		}
		claims = append(claims, map[string]any{argText: "é", argEvidenceIDs: ids})
	}
	args["claims"] = claims

	text := refused(t, session, submitProposal, args)
	require.Equal(t, 16, strings.Count(text, "is no entry of this run's ledger"))
	require.Contains(t, text, "26 more")
	require.Equal(t, 16, strings.Count(string(entries(t, s)[3].Output), "is no entry of this run's ledger"))

	answer(t, session, submitProposal, args)
	message := submission(t, s).NoVerdict.Message
	require.True(t, utf8.ValidString(message))
	require.LessOrEqual(t, utf8.RuneCountInString(message), 1024)
	require.True(t, strings.HasPrefix(message, "The agent proposed Pass"))
	require.Contains(t, message, "cut", "a message that is cut says so")
}

func TestAProposalBeforeTheCaseWasReadIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t)
	text := refused(t, s.Session(t, mcpservertest.BuiltinRunner), submitProposal, proposal(s.Handle, "Fail", ev1))
	require.Contains(t, text, getCase)
	require.Empty(t, entries(t, s))
}

// A case whose results are gone from the hub has counts that nobody knows, so no proposal for it is checked: a
// validation over the counts would hold on zeros. The refusal is no repair, and the run can still end without a verdict.
func TestAProposalForACaseWithoutAResultInTheHubIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Playbook.Spec.Triage.Validations = []configv1beta1.TriageValidation{
			{Name: "nothing-fails", Expression: `case.results.fail == 0`, Message: "A result of the case fails."}}
	})
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)

	var results fleetv1beta1.ResultList
	require.NoError(t, s.Client.List(t.Context(), &results))
	require.Len(t, results.Items, 2)
	for i := range results.Items {
		require.NoError(t, s.Client.Delete(t.Context(), &results.Items[i]))
	}

	for _, outcome := range everyOutcome {
		text := refused(t, session, submitProposal, proposal(s.Handle, outcome, ev2))
		require.Contains(t, text, noResult, outcome)
	}
	require.Len(t, entries(t, s), 3, "a refusal for the hub's sake is no repair, and writes nothing")

	require.Equal(t, ended, answer(t, session, submitNoVerdict, arguments(s.Handle)[submitNoVerdict]))
	require.Zero(t, submission(t, s).Repairs)
}

func TestArgumentsOutsideTheSchemaAreRefused(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)

	change := func(args map[string]any, name string, value any) map[string]any {
		args[name] = value
		return args
	}
	for name, tc := range map[string]struct {
		tool string
		args map[string]any
	}{
		"an outcome that is none":      {submitProposal, proposal(s.Handle, "Maybe", ev2)},
		"a message past its length":    {submitProposal, change(proposal(s.Handle, "Fail", ev2), "message", strings.Repeat("m", 257))},
		"an argument that is no field": {submitProposal, change(proposal(s.Handle, "Fail", ev2), "confidence", "high")},
		"an entry's ID that is none":   {submitProposal, proposal(s.Handle, "Fail", "the-sbom")},
		"usage that is no object":      {submitProposal, change(proposal(s.Handle, "Fail", ev2), "usage", "a lot")},
		"no message":                   {submitNoVerdict, map[string]any{argCase: s.Handle}},
		"missing evidence past its number": {submitNoVerdict, map[string]any{argCase: s.Handle, argMessage: "m",
			"missingEvidence": strings.Split(strings.Repeat("x,", 16)+"x", ",")}},
		"a query that is no text": {searchEvidence, map[string]any{argCase: s.Handle, argType: mcpservertest.SBOMType, argQuery: 7}},
		"an offset below zero":    {readEvidence, map[string]any{argCase: s.Handle, fieldID: ev1, argOffset: -1}},
		"a case that is no text":  {getCase, map[string]any{argCase: 7}},
		"no case":                 {getCase, map[string]any{}},
	} {
		t.Run(name, func(t *testing.T) {
			refused(t, session, tc.tool, tc.args)
			require.Len(t, entries(t, s), 3)
		})
	}
}

func TestAModelCantNameALimitAsItsReason(t *testing.T) {
	noVerdict := func(s *mcpservertest.Served, caller, reason string) string {
		args := map[string]any{argCase: s.Handle, argMessage: "The run ended at its limit.", "reason": reason,
			"missingEvidence": []any{"The advisory of the distribution."}}
		require.Equal(t, ended, answer(t, s.Session(t, caller), submitNoVerdict, args))
		got := submission(t, s)
		require.Nil(t, got.Proposal)
		require.Equal(t, "The run ended at its limit.", got.NoVerdict.Message)
		require.Equal(t, []string{"The advisory of the distribution."}, got.NoVerdict.MissingEvidence)
		require.Empty(t, got.InputHash, "a run that never read its case rests on nothing")
		return got.NoVerdict.Reason
	}
	t.Run("a foreign agent", func(t *testing.T) {
		s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) { c.Profile.Spec = external("default").Spec })
		require.Equal(t, "GaveUp", noVerdict(s, foreignRunner, "Timeout"))
	})
	for _, limit := range []string{"MaxSteps", "MaxTokens", "Timeout", "ContextLimit", "ModelError"} {
		t.Run("vexplain's runner at "+limit, func(t *testing.T) {
			require.Equal(t, limit, noVerdict(mcpservertest.Serve(t), mcpservertest.BuiltinRunner, limit))
		})
	}
	for _, reason := range []string{"ValidatorRejected", "RunnerError", "RunnerNoSubmission", pass, ""} {
		t.Run("vexplain's runner naming "+reason, func(t *testing.T) {
			require.Equal(t, "GaveUp", noVerdict(mcpservertest.Serve(t), mcpservertest.BuiltinRunner, reason))
		})
	}
}

func TestNoVerdictCitesOnlyEntriesThatExist(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	file := readCase(t, s, session)

	claims := func(ids ...any) map[string]any {
		return map[string]any{argCase: s.Handle, argMessage: "The fix can't be told from the evidence.",
			"claims": []any{map[string]any{argText: "The SBOM lists libbrotli1.", argEvidenceIDs: ids}}}
	}
	text := refused(t, session, submitNoVerdict, claims(ev2, "ev-9"))
	require.Contains(t, text, "ev-9")
	require.Nil(t, submission(t, s))
	require.Len(t, entries(t, s), 3)

	require.Equal(t, ended, answer(t, session, submitNoVerdict, claims(ev2)))
	got := submission(t, s)
	require.Equal(t, "GaveUp", got.NoVerdict.Reason)
	require.Equal(t, []agentproposal.Claim{{Text: "The SBOM lists libbrotli1.", EvidenceIDs: []string{ev2}}}, got.NoVerdict.Claims)
	require.Equal(t, file.InputHash, got.InputHash)
	require.Zero(t, got.Repairs)
}

// While the playbook's triage section isn't checked as it is now, or isn't valid, no proposal is taken, whatever its
// outcome. The refusals write nothing, so they are no repair: a wrong proposal still gets its one.
func TestSubmitWaitsForThePlaybooksCheck(t *testing.T) {
	for name, tc := range sectionChecks {
		t.Run(name, func(t *testing.T) {
			s := mcpservertest.Serve(t)
			session := s.Session(t, mcpservertest.BuiltinRunner)
			readCase(t, s, session)
			changePlaybook(t, s, tc.change)
			before := entries(t, s)

			for _, outcome := range everyOutcome {
				require.Equal(t, tc.answer, refused(t, session, submitProposal, proposal(s.Handle, outcome, ev2)), outcome)
			}
			require.Equal(t, before, entries(t, s))

			changePlaybook(t, s, sectionIs(metav1.ConditionTrue))
			require.Contains(t, refused(t, session, submitProposal, proposal(s.Handle, pass, ev1)), mustCite)
			require.Equal(t, ended, answer(t, session, submitProposal, proposal(s.Handle, pass, ev2)))
			require.Equal(t, int32(1), submission(t, s).Repairs)
		})
	}
}
