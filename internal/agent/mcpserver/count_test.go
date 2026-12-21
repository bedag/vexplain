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
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
	"github.com/bedag/vexplain/internal/metrics"
)

// argClaims is the argument that holds a submission's claims.
const argClaims = "claims"

var outcomes = []string{metrics.OutcomeOK, metrics.OutcomeError, metrics.OutcomeRefused}

// tally returns how often the calls of the tool of the server had each outcome.
func tally(server, tool string) map[string]float64 {
	got := map[string]float64{}
	for _, outcome := range outcomes {
		got[outcome] = testutil.ToFloat64(metrics.ToolCallsTotal.WithLabelValues(server, tool, outcome))
	}
	return got
}

// counts requires that f adds one call of the tool of the server, with the outcome, and nothing else.
func counts(t *testing.T, server, tool, outcome string, f func()) {
	t.Helper()
	before := tally(server, tool)
	f()
	after := tally(server, tool)
	for _, o := range outcomes {
		want := 0.0
		if o == outcome {
			want = 1
		}
		require.Equal(t, want, after[o]-before[o], "%s calls of %s", o, tool)
	}
}

// seriesOfCalls returns the "tool/outcome" of every series of the tool calls that the server has.
func seriesOfCalls(t *testing.T, server string) []string {
	t.Helper()
	families, err := ctrlmetrics.Registry.Gather()
	require.NoError(t, err)
	var got []string
	for _, family := range families {
		if family.GetName() != "vexplain_tool_calls_total" {
			continue
		}
		for _, m := range family.GetMetric() {
			labels := map[string]string{}
			for _, pair := range m.GetLabel() {
				labels[pair.GetName()] = pair.GetValue()
			}
			if labels["name"] == server {
				got = append(got, labels["tool"]+"/"+labels["outcome"])
			}
		}
	}
	return got
}

// deadHub is a hub that answers no list.
type deadHub struct{ client.Reader }

func (deadHub) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errors.New("the hub is unavailable")
}

func TestNewStartsTheSeriesOfEveryTool(t *testing.T) {
	mcpserver.New(mcpserver.Options{})
	got := seriesOfCalls(t, "")
	for _, tool := range slices.Concat(caseTools, peopleTools) {
		for _, outcome := range outcomes {
			require.Contains(t, got, tool+"/"+outcome)
		}
	}
}

func TestACallCountsByWhatBecameOfIt(t *testing.T) {
	read := func(t *testing.T, s *mcpservertest.Served, session *mcp.ClientSession) { readCase(t, s, session) }
	without := func(evidenceType string) func(*mcpservertest.Setup) {
		return func(c *mcpservertest.Setup) {
			c.Records = slices.DeleteFunc(c.Records, func(r evidence.Record) bool { return r.Type == evidenceType })
		}
	}
	for name, tc := range map[string]struct {
		prepare []func(*mcpservertest.Setup)
		before  func(*testing.T, *mcpservertest.Served, *mcp.ClientSession)
		tool    string
		args    func(handle string) map[string]any
		outcome string
	}{
		"get_case answered": {tool: getCase, outcome: metrics.OutcomeOK},
		"query_evidence answered": {tool: queryEvidence, outcome: metrics.OutcomeOK,
			args: func(h string) map[string]any { return map[string]any{argCase: h, argType: mcpservertest.PresenceType} }},
		"search_evidence answered": {before: read, tool: searchEvidence, outcome: metrics.OutcomeOK},
		"read_evidence answered":   {before: read, tool: readEvidence, outcome: metrics.OutcomeOK},
		"submit_proposal answered": {before: read, tool: submitProposal, outcome: metrics.OutcomeOK,
			args: func(h string) map[string]any { return proposal(h, pass, ev1, ev2) }},
		"submit_no_verdict answered": {tool: submitNoVerdict, outcome: metrics.OutcomeOK},

		"a gate that refuses": {tool: getCase, outcome: metrics.OutcomeRefused,
			args: func(string) map[string]any { return map[string]any{argCase: "nonsense"} }},
		"arguments that don't match the schema": {tool: getCase, outcome: metrics.OutcomeRefused,
			args: func(h string) map[string]any { return map[string]any{argCase: h, "more": 1} }},
		"a key that is not the playbook's": {before: read, tool: queryEvidence, outcome: metrics.OutcomeRefused,
			args: func(h string) map[string]any {
				return map[string]any{argCase: h, argType: mcpservertest.PresenceType, argKey: "sha256:bb22"}
			}},
		"a query without a term": {before: read, tool: searchEvidence, outcome: metrics.OutcomeRefused,
			args: func(h string) map[string]any {
				return map[string]any{argCase: h, argType: mcpservertest.SBOMType, argQuery: "|"}
			}},
		"a tool before get_case": {tool: submitProposal, outcome: metrics.OutcomeRefused,
			args: func(h string) map[string]any { return proposal(h, pass, ev1, ev2) }},
		"a type that the playbook doesn't name": {before: read, tool: queryEvidence, outcome: metrics.OutcomeRefused,
			args: func(h string) map[string]any { return map[string]any{argCase: h, argType: "ch.example.other.v1alpha1"} }},
		"a type that the run hasn't read": {before: read, tool: searchEvidence, outcome: metrics.OutcomeRefused,
			args: func(h string) map[string]any {
				return map[string]any{argCase: h, argType: mcpservertest.PresenceType, argQuery: brotli}
			}},
		"an entry that isn't there": {before: read, tool: readEvidence, outcome: metrics.OutcomeRefused,
			args: func(h string) map[string]any { return map[string]any{argCase: h, fieldID: "ev-99"} }},
		"a proposal that the check refuses": {before: read, tool: submitProposal, outcome: metrics.OutcomeRefused,
			args: func(h string) map[string]any { return proposal(h, pass, ev1) }},
		"claims that cite what isn't there": {before: read, tool: submitNoVerdict, outcome: metrics.OutcomeRefused,
			args: func(h string) map[string]any {
				return map[string]any{argCase: h, argMessage: "No verdict.",
					argClaims: []any{map[string]any{argText: "Nothing.", argEvidenceIDs: []string{"ev-9"}}}}
			}},
		"a type that nothing serves, asked for without a key": {before: read, tool: queryEvidence, outcome: metrics.OutcomeError,
			args:    func(h string) map[string]any { return map[string]any{argCase: h, argType: mcpservertest.PresenceType} },
			prepare: []func(*mcpservertest.Setup){func(c *mcpservertest.Setup) { delete(c.Types, mcpservertest.PresenceType) }}},
		"a case that the hub holds no result of": {tool: getCase, outcome: metrics.OutcomeRefused,
			prepare: []func(*mcpservertest.Setup){func(c *mcpservertest.Setup) { c.Objects = nil }}},
		"a case without a fresh record of its finding": {tool: getCase, outcome: metrics.OutcomeRefused,
			prepare: []func(*mcpservertest.Setup){without(mcpservertest.FindingsType)}},

		"a hub that doesn't answer": {tool: getCase, outcome: metrics.OutcomeError,
			prepare: []func(*mcpservertest.Setup){func(c *mcpservertest.Setup) {
				c.Options = func(o *mcpserver.Options) { o.Hub = deadHub{o.Hub} }
			}}},
		"instructions that are missing": {tool: getCase, outcome: metrics.OutcomeError,
			prepare: []func(*mcpservertest.Setup){func(c *mcpservertest.Setup) {
				c.Playbook.Spec.Triage.Instructions = &configv1alpha1.Instructions{
					ConfigMapKeyRef: &configv1alpha1.ConfigMapKeyRef{Name: "gone", Key: instructionsKey}}
			}}},
		"an included type that nothing serves": {tool: getCase, outcome: metrics.OutcomeError,
			prepare: []func(*mcpservertest.Setup){func(c *mcpservertest.Setup) { delete(c.Types, mcpservertest.SBOMType) }}},
		"a finding's type that nothing serves": {tool: getCase, outcome: metrics.OutcomeError,
			prepare: []func(*mcpservertest.Setup){func(c *mcpservertest.Setup) { delete(c.Types, mcpservertest.FindingsType) }}},
	} {
		t.Run(name, func(t *testing.T) {
			s := mcpservertest.Serve(t, tc.prepare...)
			session := s.Session(t, mcpservertest.BuiltinRunner)
			if tc.before != nil {
				tc.before(t, s, session)
			}
			args := arguments(s.Handle)[tc.tool]
			if tc.args != nil {
				args = tc.args(s.Handle)
			}
			counts(t, "", tc.tool, tc.outcome, func() { call(t, session, tc.tool, args) })
		})
	}
}

func TestAPersonsCallCounts(t *testing.T) {
	s := persons(t)
	grant(t, user(t), right{verbList, triageGroup, resVerdicts}, right{verbGet, triageGroup, resAssessments})

	counts(t, "", listVerdicts, metrics.OutcomeOK, func() { answer(t, s.Session(t, userOf(t)), listVerdicts, map[string]any{}) })
	counts(t, "", listAssessments, metrics.OutcomeRefused, func() {
		refused(t, s.Session(t, userOf(t)), listAssessments, map[string]any{})
	})
	counts(t, "", getAssessment, metrics.OutcomeRefused, func() {
		refused(t, s.Session(t, userOf(t)), getAssessment, map[string]any{argName: "missing"})
	})
	counts(t, "", listVerdicts, metrics.OutcomeRefused, func() {
		refused(t, s.Session(t, "nobody-"+flat(t)), listVerdicts, map[string]any{})
	})
}

func TestAPersonsGetEvidenceOfATypeNothingServesIsRefused(t *testing.T) {
	s := persons(t)
	grant(t, user(t), allRights()...)
	session := s.Session(t, userOf(t))
	counts(t, "", getEvidence, metrics.OutcomeRefused, func() {
		refused(t, session, getEvidence, map[string]any{argType: "ch.example.other.v1alpha1", argSubject: image("sha256:aa11")})
	})
	counts(t, "", listAssessments, metrics.OutcomeRefused, func() {
		refused(t, session, listAssessments, map[string]any{"selector": "a b c"})
	})
}

func TestAForwardedCallCounts(t *testing.T) {
	f := fetching()
	f.answer = func(_ context.Context, _ string, arguments json.RawMessage, _ func(string) bool) ([]byte, error) {
		switch {
		case strings.Contains(string(arguments), "down"):
			return nil, errors.New("the MCPServer advisories did not answer")
		case strings.Contains(string(arguments), "elsewhere"):
			return nil, gateway.Refuse("the address is no evidence's")
		}
		return []byte(page), nil
	}
	s := mcpservertest.Serve(t, forwarding(f))
	session := s.Session(t, mcpservertest.BuiltinRunner)

	counts(t, "advisories", fetchTool, metrics.OutcomeOK, func() { fetched(t, session, fetch(s.Handle, source)) })
	counts(t, "advisories", fetchTool, "", func() { fetched(t, session, fetch(s.Handle, source)) }) // answered by the ledger
	counts(t, "advisories", fetchTool, metrics.OutcomeError, func() { refused(t, session, fetchTool, fetch(s.Handle, "down")) })
	counts(t, "advisories", fetchTool, metrics.OutcomeRefused, func() {
		refused(t, session, fetchTool, fetch(s.Handle, "https://elsewhere.example"))
	})
}

func TestAMadeUpNameLeavesNoSeries(t *testing.T) {
	s := mcpservertest.Serve(t, forwarding(fetching()))
	session := s.Session(t, mcpservertest.BuiltinRunner)
	before := testutil.CollectAndCount(metrics.ToolCallsTotal)

	for _, name := range []string{"advisories__anything", "nobody__fetch", "advisories__" + strings.Repeat("x", 10000)} {
		refused(t, session, name, fetch(s.Handle, source))
	}
	require.Equal(t, before, testutil.CollectAndCount(metrics.ToolCallsTotal), "the registry has the series that it had")
}
