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
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// The case tools.
const (
	getCase         = "get_case"
	queryEvidence   = "query_evidence"
	searchEvidence  = "search_evidence"
	readEvidence    = "read_evidence"
	submitProposal  = "submit_proposal"
	submitNoVerdict = "submit_no_verdict"
)

// The names of arguments and of the fields of results that several tests read.
const (
	argCase  = "case"
	argType  = "type"
	argKey   = "key"
	argQuery = "query"
	fieldID  = "id"

	argMessage     = "message"
	argEvidenceIDs = "evidenceIDs"
	argOffset      = "offset"
	argText        = "text"

	// ev1 and ev2 are the first entries of a run.
	ev1 = "ev-1"
	ev2 = "ev-2"

	// instructionsKey is the key of a ConfigMap that holds instructions.
	instructionsKey = "instructions.md"
	// fetchTool is a tool of an MCP server.
	fetchTool = "advisories__fetch"
)

// What refusals say, where several tests read it.
const (
	noResult = "the hub holds no result of the case"

	// pass is the outcome that needs proof.
	pass = "Pass"
	// brotli is a term that the default SBOM matches.
	brotli = "brotli"
	// otherVulnerability is a vulnerability that the default case is not about.
	otherVulnerability = "CVE-2026-0002"

	cantBeShown = "can be shown"
)

// everyOutcome is all that an agent may propose.
var everyOutcome = []string{pass, "Skip", "Fail", "Warn"}

var caseTools = []string{getCase, queryEvidence, searchEvidence, readEvidence, submitProposal, submitNoVerdict}

// foreign is the ServiceAccount of an agent that another system hosts.
var foreign = configv1beta1.ServiceAccountReference{Namespace: "agents", Name: "foreign"}

// foreignRunner is the caller that a token of foreign names.
var foreignRunner = identity.ServiceAccountName(foreign.Namespace, foreign.Name)

// external returns a profile whose runner is the foreign agent.
func external(name string) *configv1alpha1.AgentProfile {
	return &configv1alpha1.AgentProfile{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: configv1alpha1.AgentProfileSpec{Runner: configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerExternal,
			External: &configv1alpha1.ExternalRunner{
				URL: "https://agent.agents.svc/a2a", Audience: "foreign-agent", ServiceAccountRef: foreign}}},
	}
}

// arguments returns arguments that each tool's schema takes, for the case with the handle.
func arguments(handle string) map[string]map[string]any {
	return map[string]map[string]any{
		getCase:         {argCase: handle},
		queryEvidence:   {argCase: handle, argType: mcpservertest.PresenceType},
		searchEvidence:  {argCase: handle, argType: mcpservertest.SBOMType, argQuery: brotli},
		readEvidence:    {argCase: handle, fieldID: ev1},
		submitProposal:  proposal(handle, "Fail", ev1),
		submitNoVerdict: {argCase: handle, argMessage: "The evidence settles nothing."},
	}
}

// proposal returns submit_proposal's arguments for an outcome whose one claim cites the entries.
func proposal(handle, outcome string, cited ...string) map[string]any {
	return map[string]any{
		argCase: handle, "outcome": outcome, argMessage: "libbrotli1 holds the fix",
		"summary": "The installed version is the one that the advisory names as fixed.",
		"claims":  []any{map[string]any{argText: "The image installs libbrotli1 1.0.9-2+deb12u2.", argEvidenceIDs: cited}},
	}
}

// call calls the tool, and returns the text of its result and whether the result is a tool error.
func call(t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
	require.NoError(t, err)
	require.Len(t, result.Content, 1)
	text, isText := result.Content[0].(*mcp.TextContent)
	require.True(t, isText)
	return text.Text, result.IsError
}

// answer calls the tool, which must succeed, and returns its result.
func answer(t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) map[string]any {
	t.Helper()
	text, isError := call(t, session, tool, args)
	require.False(t, isError, text)
	var result map[string]any
	require.NoError(t, json.Unmarshal([]byte(text), &result))
	return result
}

// refused calls the tool, which must answer a tool error, and returns the error's text.
func refused(t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) string {
	t.Helper()
	text, isError := call(t, session, tool, args)
	require.True(t, isError, "%s answered %s", tool, text)
	return text
}

// entries returns the entries of the served attempt.
func entries(t *testing.T, s *mcpservertest.Served) []ledger.Entry {
	t.Helper()
	name, _, attempt, err := cases.ParseHandle(s.Handle)
	require.NoError(t, err)
	got, err := s.Ledger.Entries(t.Context(), name, attempt)
	require.NoError(t, err)
	return got
}

// submission returns the submission of the served attempt, nil while it has none.
func submission(t *testing.T, s *mcpservertest.Served) *ledger.Submission {
	t.Helper()
	name, _, attempt, err := cases.ParseHandle(s.Handle)
	require.NoError(t, err)
	got, err := s.Ledger.Submission(t.Context(), name, attempt)
	require.NoError(t, err)
	return got
}

// shown is an entry as a tool shows it.
type shown struct {
	ID      string         `json:"id"`
	Kind    string         `json:"kind"`
	Stale   bool           `json:"stale"`
	Record  map[string]any `json:"record"`
	Excerpt string         `json:"excerpt"`
	Bytes   int            `json:"bytes"`
	Total   int            `json:"total"`
	Note    string         `json:"note"`
}

// caseFile is get_case's result.
type caseFile struct {
	Case         map[string]any    `json:"case"`
	Finding      *shown            `json:"finding"`
	Records      []shown           `json:"records"`
	Instructions map[string]string `json:"instructions"`
	Limits       map[string]any    `json:"limits"`
	ModelRef     string            `json:"modelRef"`
	InputHash    string            `json:"inputHash"`
	Tools        []string          `json:"tools"`
}

// readCase calls get_case, which must succeed.
func readCase(t *testing.T, s *mcpservertest.Served, session *mcp.ClientSession) caseFile {
	t.Helper()
	text, isError := call(t, session, getCase, map[string]any{argCase: s.Handle})
	require.False(t, isError, text)
	var file caseFile
	require.NoError(t, json.Unmarshal([]byte(text), &file))
	return file
}

// records calls query_evidence, which must succeed, and returns the entries it shows.
func records(t *testing.T, session *mcp.ClientSession, args map[string]any) []shown {
	t.Helper()
	text, isError := call(t, session, queryEvidence, args)
	require.False(t, isError, text)
	var result struct {
		Records []shown `json:"records"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &result))
	return result.Records
}

// sbom returns the data of an SBOM with n packages, the i-th named name(i).
func sbom(n int, name func(i int) string) json.RawMessage {
	var b strings.Builder
	b.WriteString(`{"packages":[`)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":%q,"version":"1.%d"}`, name(i), i)
	}
	b.WriteString(`]}`)
	return json.RawMessage(b.String())
}

// withData gives the record of the type in the setup other data.
func withData(evidenceType string, data json.RawMessage) func(*mcpservertest.Setup) {
	return func(c *mcpservertest.Setup) {
		for i := range c.Records {
			if c.Records[i].Type == evidenceType {
				c.Records[i].Data = data
			}
		}
	}
}

// withLimits gives the setup's profile the limits.
func withLimits(limits configv1alpha1.AgentLimits) func(*mcpservertest.Setup) {
	return func(c *mcpservertest.Setup) { c.Profile.Spec.Limits = ptr.To(limits) }
}

// wrongSection is what the Playbook's controller says of a triage section with a wrong name.
const wrongSection = `validations[not-in-shop]: no type under include has the name "sbon" (the names are sbom)`

// sectionIs makes the playbook's controller have found the triage section to be of the status, as it is now.
func sectionIs(status metav1.ConditionStatus) func(*configv1beta1.Playbook) {
	return func(pb *configv1beta1.Playbook) {
		pb.Status.Conditions = []metav1.Condition{{Type: configv1beta1.ConditionTriageValid, Status: status,
			Reason: "Checked", Message: wrongSection, ObservedGeneration: pb.Generation,
			LastTransitionTime: metav1.NewTime(mcpservertest.Start)}}
	}
}

// sectionChecks are the states of the condition on the triage section in which a case of the default playbook is
// neither taken nor gets a proposal, and what the tools answer then.
var sectionChecks = map[string]struct {
	change func(*configv1beta1.Playbook)
	answer string
}{
	"missing": {func(pb *configv1beta1.Playbook) { pb.Status.Conditions = nil }, notCheckedYet},
	"older":   {func(pb *configv1beta1.Playbook) { pb.Generation++ }, notCheckedYet},
	"false":   {sectionIs(metav1.ConditionFalse), casesWait},
	"unknown": {sectionIs(metav1.ConditionUnknown), casesWait},
}

const (
	notCheckedYet = "the Playbook container-cves was just changed and isn't checked yet: try again in a few seconds"
	casesWait     = "the triage section of the Playbook container-cves isn't valid, so its cases wait: " + wrongSection
)

// changePlaybook changes the served playbook, its status too.
func changePlaybook(t *testing.T, s *mcpservertest.Served, change func(*configv1beta1.Playbook)) {
	t.Helper()
	var pb configv1beta1.Playbook
	require.NoError(t, s.Client.Get(t.Context(), client.ObjectKey{Name: mcpservertest.Playbook}, &pb))
	change(&pb)
	require.NoError(t, s.Client.Update(t.Context(), &pb))
}
