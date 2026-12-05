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

package proposal_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/internal/agent/proposal"
)

// message is the field that both submissions require.
const message = "message"

// outcomes are a proposal's outcomes.
var outcomes = []string{"Pass", "Fail", "Warn", "Skip"}

// compile compiles raw as a JSON Schema.
func compile(t *testing.T, raw json.RawMessage) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	require.NoError(t, err)
	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource("urn:test:schema", doc))
	s, err := c.Compile("urn:test:schema")
	require.NoError(t, err)
	return s
}

// valid validates v, as JSON, against s.
func valid(t *testing.T, s *jsonschema.Schema, v any) error {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	require.NoError(t, err)
	return s.Validate(instance)
}

func claims(n, textLength, ids int) []proposal.Claim {
	out := make([]proposal.Claim, n)
	for i := range out {
		out[i].Text = strings.Repeat("é", textLength) // a character of two bytes: the bounds count characters
		for j := range ids {
			out[i].EvidenceIDs = append(out[i].EvidenceIDs, fmt.Sprintf("ev-%d", j+1))
		}
	}
	return out
}

func properties(n int) map[string]string {
	out := map[string]string{}
	for i := range n {
		out[fmt.Sprintf("p%d", i)] = "v"
	}
	return out
}

func TestTheSchemasHoldThePlansLengths(t *testing.T) {
	s := compile(t, proposal.Schema())
	longest := proposal.Proposal{
		Outcome: outcomes[0], Message: strings.Repeat("é", 256), Summary: strings.Repeat("é", 2048),
		Claims: claims(32, 1024, 32), Remediation: strings.Repeat("é", 2048), Properties: properties(16),
	}
	require.NoError(t, valid(t, s, longest))
	for _, outcome := range outcomes {
		p := longest
		p.Outcome = outcome
		require.NoError(t, valid(t, s, p), outcome)
	}

	var doc struct {
		Required   []string `json:"required"`
		Properties struct {
			Outcome struct {
				Enum []string `json:"enum"`
			} `json:"outcome"`
		} `json:"properties"`
	}
	require.NoError(t, json.Unmarshal(proposal.Schema(), &doc))
	require.ElementsMatch(t, []string{"outcome", message, "summary", "claims"}, doc.Required)
	require.ElementsMatch(t, outcomes, doc.Properties.Outcome.Enum)

	for name, mutate := range map[string]func(*proposal.Proposal){
		"another outcome":       func(p *proposal.Proposal) { p.Outcome = "Maybe" },
		"an empty message":      func(p *proposal.Proposal) { p.Message = "" },
		"a long message":        func(p *proposal.Proposal) { p.Message += "a" },
		"an empty summary":      func(p *proposal.Proposal) { p.Summary = "" },
		"a long summary":        func(p *proposal.Proposal) { p.Summary += "a" },
		"33 claims":             func(p *proposal.Proposal) { p.Claims = claims(33, 1, 1) },
		"a long claim":          func(p *proposal.Proposal) { p.Claims = claims(1, 1025, 1) },
		"an empty claim":        func(p *proposal.Proposal) { p.Claims = claims(1, 0, 1) },
		"33 cited IDs":          func(p *proposal.Proposal) { p.Claims = claims(1, 1, 33) },
		"an ID of another form": func(p *proposal.Proposal) { p.Claims = []proposal.Claim{{Text: "a", EvidenceIDs: []string{"ev-0"}}} },
		"a long remediation":    func(p *proposal.Proposal) { p.Remediation += "a" },
		"17 properties":         func(p *proposal.Proposal) { p.Properties = properties(17) },
	} {
		p := longest
		mutate(&p)
		require.Error(t, valid(t, s, p), name)
	}
	for _, field := range doc.Required {
		var p map[string]any
		raw, err := json.Marshal(longest)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &p))
		delete(p, field)
		require.Error(t, valid(t, s, p), field)
	}

	nv := compile(t, proposal.NoVerdictSchema())
	require.NoError(t, valid(t, nv, map[string]any{message: "the advisory names no fixed version"}))
	require.NoError(t, valid(t, nv, proposal.NoVerdict{
		Message: strings.Repeat("é", 256), Claims: claims(32, 1024, 32), MissingEvidence: []string{"a VEX statement"},
	}))
	require.Error(t, valid(t, nv, map[string]any{}))
	require.Error(t, valid(t, nv, map[string]any{message: ""}))
	require.Error(t, valid(t, nv, map[string]any{message: strings.Repeat("a", 257)}))
	require.Error(t, valid(t, nv, map[string]any{message: "a", "claims": claims(33, 1, 1)}))
	var nvDoc struct {
		Required []string `json:"required"`
	}
	require.NoError(t, json.Unmarshal(proposal.NoVerdictSchema(), &nvDoc))
	require.Equal(t, []string{message}, nvDoc.Required)
}
