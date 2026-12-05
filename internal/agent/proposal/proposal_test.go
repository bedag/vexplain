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
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/require"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"

	"github.com/bedag/vexplain/internal/agent/proposal"
)

// message is the field that both submissions require.
const message = "message"

// required are the fields that a proposal requires.
var required = []string{"outcome", message, "summary", "claims"}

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
	require.ElementsMatch(t, required, doc.Required)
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

// node is what the test reads of a JSON Schema: the bounds that the Assessment's CRD sets too.
type node struct {
	MinLength            *int64           `json:"minLength"`
	MaxLength            *int64           `json:"maxLength"`
	MaxItems             *int64           `json:"maxItems"`
	MaxProperties        *int64           `json:"maxProperties"`
	Pattern              string           `json:"pattern"`
	Enum                 []string         `json:"enum"`
	Items                *node            `json:"items"`
	Properties           map[string]*node `json:"properties"`
	PropertyNames        *node            `json:"propertyNames"`
	AdditionalProperties json.RawMessage  `json:"additionalProperties"` // false, or the schema of a map's values
}

// The CEL rules by which the CRD bounds a map's keys and values.
var (
	keyLength   = regexp.MustCompile(`size\(k\) <= (\d+)`)
	keyPattern  = regexp.MustCompile(`k\.matches\('([^']+)'\)`)
	valueLength = regexp.MustCompile(`size\(self\[k\]\) <= (\d+)`)
)

// The triage controller writes what an agent submits into the Assessment's status, so a submission that the tools take
// must be one that the CRD takes too.
func TestTheSchemasAreNoLooserThanTheAssessmentsStatus(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "crd", "bases",
		"triage.vexplain.bedag.ch_assessments.yaml"))
	require.NoError(t, err)
	var crd apiextensionsv1.CustomResourceDefinition
	require.NoError(t, yaml.UnmarshalStrict(data, &crd))
	require.Len(t, crd.Spec.Versions, 1)
	status := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties["status"]
	for _, tc := range []struct {
		name   string
		ours   json.RawMessage
		fields []string
	}{
		{"proposal", proposal.Schema(), append(slices.Clone(required), "remediation", "properties")},
		{"noVerdict", proposal.NoVerdictSchema(), []string{message, "missingEvidence"}},
	} {
		theirs, ok := status.Properties[tc.name]
		require.True(t, ok, "the status has no %s", tc.name)
		var ours node
		require.NoError(t, json.Unmarshal(tc.ours, &ours))
		for _, f := range tc.fields {
			require.Contains(t, theirs.Properties, f, tc.name)
			require.Contains(t, ours.Properties, f, tc.name)
		}
		noLooser(t, tc.name, &ours, theirs)
	}
}

// noLooser fails when ours, at path, takes a value that theirs refuses by one of its bounds.
func noLooser(t *testing.T, path string, ours *node, theirs apiextensionsv1.JSONSchemaProps) {
	t.Helper()
	atMost := func(what string, ours, theirs *int64) {
		if theirs != nil {
			require.NotNil(t, ours, "%s: %s is unbounded, the CRD's %d", path, what, *theirs)
			require.LessOrEqual(t, *ours, *theirs, "%s: %s is above the CRD's", path, what)
		}
	}
	atMost("maxLength", ours.MaxLength, theirs.MaxLength)
	atMost("maxItems", ours.MaxItems, theirs.MaxItems)
	atMost("maxProperties", ours.MaxProperties, theirs.MaxProperties)
	if theirs.MinLength != nil {
		require.True(t, ours.MinLength != nil && *ours.MinLength >= *theirs.MinLength,
			"%s: minLength is %v, the CRD's %d", path, ours.MinLength, *theirs.MinLength)
	}
	if theirs.Pattern != "" {
		require.Equal(t, theirs.Pattern, ours.Pattern, "%s: pattern", path)
	}
	if len(theirs.Enum) > 0 {
		require.NotEmpty(t, ours.Enum, "%s: enum", path)
		for _, v := range ours.Enum {
			require.True(t, slices.ContainsFunc(theirs.Enum, func(j apiextensionsv1.JSON) bool {
				return string(j.Raw) == strconv.Quote(v)
			}), "%s: the CRD takes no %s", path, v)
		}
	}
	for _, rule := range theirs.XValidations {
		matched := false
		if m := keyLength.FindStringSubmatch(rule.Rule); m != nil {
			matched = true
			require.NotNil(t, ours.PropertyNames, "%s: the keys are unbounded", path)
			atMost("the keys' maxLength", ours.PropertyNames.MaxLength, parse(t, m[1]))
		}
		if m := keyPattern.FindStringSubmatch(rule.Rule); m != nil {
			require.NotNil(t, ours.PropertyNames, "%s: the keys are unbounded", path)
			require.Equal(t, m[1], ours.PropertyNames.Pattern, "%s: the keys' pattern", path)
		}
		if m := valueLength.FindStringSubmatch(rule.Rule); m != nil {
			matched = true
			var values node
			require.NoError(t, json.Unmarshal(ours.AdditionalProperties, &values), "%s: the values are unbounded", path)
			atMost("the values' maxLength", values.MaxLength, parse(t, m[1]))
		}
		require.True(t, matched || !strings.Contains(rule.Rule, "size("),
			"%s: the test reads no bound of the CRD's rule %q", path, rule.Rule)
	}
	if theirs.Items != nil && theirs.Items.Schema != nil {
		require.NotNil(t, ours.Items, "%s: items", path)
		noLooser(t, path+"[]", ours.Items, *theirs.Items.Schema)
	}
	for name, p := range theirs.Properties {
		if o, ok := ours.Properties[name]; ok {
			noLooser(t, path+"."+name, o, p)
		}
	}
}

// parse returns the number that s holds.
func parse(t *testing.T, s string) *int64 {
	t.Helper()
	n, err := strconv.ParseInt(s, 10, 64)
	require.NoError(t, err)
	return &n
}
