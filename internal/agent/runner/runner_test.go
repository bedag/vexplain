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

package runner_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
	"github.com/bedag/vexplain/internal/agent/prompt"
	"github.com/bedag/vexplain/internal/llm"
)

// caseTools are the case tools that vexplain's runner offers its model: all but get_case, since the runner has read
// the case and gives it in the first message.
var caseTools = []string{queryEvidence, searchEvidence, readEvidence, submitProposal, submitNoVerdict}

func TestARunEndsWithItsSubmissionInTheLedger(t *testing.T) {
	f := run(t, options{}, func(n int, _ request) answer {
		if n == 1 {
			return call(queryEvidence, presence)
		}
		return call(submitProposal, fail)
	})
	require.NoError(t, f.err)

	requests := f.model.requests()
	require.Len(t, requests, 2)
	require.Equal(t, "system", requests[0].Messages[0].Role)
	require.Equal(t, "user", requests[0].Messages[1].Role)
	first := ptr.Deref(requests[0].Messages[1].Content, "")
	require.Contains(t, first, "CVE-2026-0001", "the case comes first")
	require.Contains(t, first, "passes the case to every tool", "the model learns that it holds the case")
	for _, r := range requests {
		require.Equal(t, "auto", r.ToolChoice)
		require.Equal(t, 4000, r.MaxTokens, "max_tokens is reservedTokens, the reserve that the window check counts")
		require.NotContains(t, r.toolNames(), getCase, "the runner has read the case")
	}
	require.Contains(t, requests[1].toolResults()[0], evPresence, "the model reads what the tool answered")

	s := f.submission(t)
	require.NotNil(t, s.Proposal)
	require.Equal(t, "Fail", s.Proposal.Outcome)
	require.Equal(t, &ledger.Usage{Steps: 2, InputTokens: 20, OutputTokens: 10}, s.Usage,
		"two steps, and the tokens that the endpoint reported")
	require.Equal(t, modelName, s.Model)
}

func TestTheModelNeverSeesTheCaseArgument(t *testing.T) {
	const otherCase = "another-case.1"
	f := run(t, options{}, func(n int, _ request) answer {
		if n == 1 {
			return call(queryEvidence, map[string]any{argType: mcpservertest.PresenceType, argCase: otherCase})
		}
		// What only the runner may say of a submission, the model can't.
		withRunnerArgs := map[string]any{argCase: otherCase, argModel: "a-model-of-its-own",
			argUsage: map[string]any{"steps": 1, "inputTokens": 1, "outputTokens": 1}}
		maps.Copy(withRunnerArgs, fail)
		return call(submitProposal, withRunnerArgs)
	})
	require.NoError(t, f.err)

	for i, r := range f.model.requests() {
		require.ElementsMatch(t, caseTools, r.toolNames(), "request %d", i+1)
		for _, tool := range r.Tools {
			var schema struct {
				Properties map[string]any `json:"properties"`
				Required   []string       `json:"required"`
			}
			require.NoError(t, json.Unmarshal(tool.Function.Parameters, &schema))
			require.NotContains(t, schema.Properties, argCase, tool.Function.Name)
			require.NotContains(t, schema.Required, argCase, tool.Function.Name)
			if tool.Function.Name != submitProposal && tool.Function.Name != submitNoVerdict {
				continue
			}
			for _, argument := range []string{argUsage, argModel, argReason} {
				require.NotContains(t, schema.Properties, argument, tool.Function.Name)
				require.NotContains(t, schema.Required, argument, tool.Function.Name)
			}
		}
	}
	calls := f.mcp.calls()
	require.Len(t, calls, 3, "get_case, the query and the submission")
	for _, c := range calls {
		require.Equal(t, f.served.Handle, c.arguments[argCase], c.tool)
	}
	s := f.submission(t)
	require.Equal(t, modelName, s.Model)
	require.Equal(t, int32(2), s.Usage.Steps)
}

// vexplain-mcp takes the reason of vexplain's own runner as the limit that ended a run, so a model that names one
// gives up all the same.
func TestAModelCantNameALimit(t *testing.T) {
	for _, argument := range []string{argReason, "Reason"} {
		t.Run(argument, func(t *testing.T) {
			f := run(t, options{}, func(int, request) answer {
				return call(submitNoVerdict, map[string]any{argMessage: "Nothing settles it.", argument: "Timeout"})
			})
			require.NoError(t, f.err)
			require.Equal(t, "GaveUp", f.submission(t).NoVerdict.Reason)
			calls := f.mcp.calls()
			require.NotContains(t, calls[len(calls)-1].arguments, argument)
		})
	}
}

// fetchTool is a tool of an MCP server that the case's profile allows, and unallowedTool one of another profile's.
const (
	fetchTool     = "advisories__fetch"
	unallowedTool = "internal__lookup"
	// advisory is the address that the model fetches, and pageModel the fetch tool's own argument named model.
	advisory  = "https://security.example/CVE-2026-0001"
	pageModel = "page-v2"
)

// forwarder serves two tools of MCP servers, of which the case's profile allows one, and records the calls.
type forwarder struct {
	mu    sync.Mutex
	calls []json.RawMessage
	// hang makes every call wait until its caller hangs up.
	hang bool
}

func (*forwarder) Allowed(context.Context, *configv1alpha1.AgentProfile) ([]string, error) {
	return []string{fetchTool}, nil
}

func (*forwarder) Tools(context.Context, ...*configv1alpha1.AgentProfile) ([]*mcp.Tool, error) {
	// An argument named model is the tool's own: only a submission's model is the runner's to set.
	schema := json.RawMessage(`{"type": "object", "properties": {"url": {"type": "string"}, "model": {"type": "string"}},
		"required": ["model"]}`)
	return []*mcp.Tool{
		{Name: fetchTool, Description: "Fetch a page.", InputSchema: schema},
		{Name: unallowedTool, Description: "Look something up.", InputSchema: schema},
	}, nil
}

func (f *forwarder) Call(ctx context.Context, _ string, arguments json.RawMessage, _ func(string) bool) ([]byte, error) {
	if f.hang {
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
		return nil, errors.New("the call took too long")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, arguments)
	return []byte("the page"), nil
}

// The model is offered the case tools and the tools of MCP servers that both vexplain-mcp lists and the case's profile
// allows: vexplain-mcp lists the tools of every profile that the runner runs.
func TestTheModelIsOfferedTheToolsThatItsCaseAllows(t *testing.T) {
	fwd := &forwarder{}
	f := run(t, options{prepare: []func(*mcpservertest.Setup){forwarding(fwd)}}, func(n int, _ request) answer {
		switch n {
		case 1:
			return call(fetchTool, map[string]any{argURL: advisory, argModel: pageModel})
		case 2:
			return call(unallowedTool, map[string]any{argURL: advisory, argModel: pageModel})
		}
		return call(submitProposal, fail)
	})
	require.NoError(t, f.err)

	requests := f.model.requests()
	require.ElementsMatch(t, append([]string{fetchTool}, caseTools...), requests[0].toolNames())
	var fetchSchema struct {
		Properties map[string]any `json:"properties"`
		Required   []string       `json:"required"`
	}
	for _, tool := range requests[0].Tools {
		if tool.Function.Name == fetchTool {
			require.NoError(t, json.Unmarshal(tool.Function.Parameters, &fetchSchema))
		}
	}
	require.Contains(t, fetchSchema.Properties, argModel, "a tool's own argument named model is offered")
	require.Equal(t, []string{argModel}, fetchSchema.Required)
	require.Contains(t, requests[1].toolResults()[0], "the page")
	require.Contains(t, requests[2].toolResults()[1], unallowedTool, "a tool that isn't offered is not called")
	require.Len(t, fwd.calls, 1)
	require.JSONEq(t, `{"url":"https://security.example/CVE-2026-0001","model":"page-v2"}`, string(fwd.calls[0]),
		"the MCP server gets the tool's own arguments, model included")
}

// The model's API key goes to the model alone, and the runner's token to vexplain-mcp alone.
func TestTheModelsKeyIsSentOnlyToTheModel(t *testing.T) {
	f := run(t, options{}, func(n int, _ request) answer {
		if n == 1 {
			return call(queryEvidence, presence)
		}
		return call(submitProposal, fail)
	})
	require.NoError(t, f.err)

	for _, r := range f.model.requests() {
		require.Equal(t, "Bearer "+f.key, r.authorization)
	}
	f.mcp.mu.Lock()
	sent := f.mcp.sent
	f.mcp.mu.Unlock()
	require.NotEmpty(t, sent)
	for _, s := range sent {
		require.Equal(t, "Bearer "+f.token, s.authorization, "every request to vexplain-mcp carries the runner's token")
		require.NotContains(t, string(s.body), f.key)
	}
	for _, e := range f.entries(t) {
		require.NotContains(t, string(e.Output)+string(e.Arguments)+e.Error, f.key, e.ID)
	}
}

func TestInstructionsFromTheCaseAreMarkedAsContext(t *testing.T) {
	const playbook, profile = "Check whether the fix is installed.", "Write for an operator on call."
	f := run(t, options{}, func(int, request) answer { return call(submitNoVerdict, gaveUp) })
	require.NoError(t, f.err)

	first := f.model.requests()[0]
	system := ptr.Deref(first.Messages[0].Content, "")
	require.Equal(t, prompt.System(prompt.Contract(), playbook, profile, mcpservertest.Context), system)
	heading := strings.Index(system, prompt.ContextHeading)
	require.Positive(t, heading)
	require.Less(t, strings.Index(system, playbook), heading, "the playbook's instructions are no context")
	require.Greater(t, strings.Index(system, profile), heading)
	require.Greater(t, strings.Index(system, mcpservertest.Context), heading)

	theCase := ptr.Deref(first.Messages[1].Content, "")
	for _, instruction := range []string{playbook, profile, mcpservertest.Context} {
		require.NotContains(t, theCase, instruction, "the case's message holds no instructions, unmarked")
	}
}

func TestMalformedArgumentsComeBackAsAToolError(t *testing.T) {
	const malformed = `{"type": `
	f := run(t, options{}, func(n int, _ request) answer {
		if n == 1 {
			return answer{calls: [][2]string{{queryEvidence, malformed}}}
		}
		return call(submitNoVerdict, gaveUp)
	})
	require.NoError(t, f.err)

	second := f.model.requests()[1]
	assistant := second.Messages[len(second.Messages)-2]
	require.Equal(t, "assistant", assistant.Role)
	require.Equal(t, "{}", assistant.ToolCalls[0].Function.Arguments, "the history replays {}")
	result := second.toolResults()[0]
	require.Contains(t, result, "not a JSON object")
	require.Contains(t, result, "match its schema", "the tool's error comes back")
	calls := f.mcp.calls()
	require.Equal(t, queryEvidence, calls[1].tool)
	require.Equal(t, map[string]any{argCase: f.served.Handle}, calls[1].arguments, "sent as {}")
	for _, e := range f.entries(t) {
		require.NotEqual(t, queryEvidence, e.Tool, "the query wrote nothing")
	}
}

func TestAModelThatCallsNoToolIsRemindedOnce(t *testing.T) {
	f := run(t, options{}, func(n int, _ request) answer {
		if n == 1 {
			return answer{text: "The fix looks installed."}
		}
		return call(submitNoVerdict, gaveUp)
	})
	require.NoError(t, f.err)

	second := f.model.requests()[1]
	roles := make([]string, 0, len(second.Messages))
	for _, m := range second.Messages {
		roles = append(roles, m.Role)
	}
	require.Equal(t, []string{"system", "user", "assistant", "user"}, roles, "one reminder after the prose")
	require.Contains(t, second.last(), submitProposal)
	require.Contains(t, second.last(), submitNoVerdict)
	require.Equal(t, int32(2), f.submission(t).Usage.Steps, "the message without a tool call counts as a step")
}

func TestEveryRequestCountsUnderTheCasesModel(t *testing.T) {
	var mu sync.Mutex
	var heard []string
	f := newFixture(t, options{}, func(n int, _ request) answer {
		// The model calls no tool, so the runner ends the run itself after its reminder.
		return answer{text: "The fix looks installed."}
	})
	f.deps.Observe = func(modelConfig string, _ llm.Observation) {
		mu.Lock()
		defer mu.Unlock()
		heard = append(heard, modelConfig)
	}

	f.start(t)

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, heard)
	require.Len(t, heard, len(f.model.requests()), "one observation for each request the model got")
	for _, modelConfig := range heard {
		require.Equal(t, mcpservertest.Profile, modelConfig)
	}
}

// forwarding serves the tools of fwd through vexplain-mcp.
func forwarding(fwd *forwarder) func(*mcpservertest.Setup) {
	return func(s *mcpservertest.Setup) { s.Options = func(o *mcpserver.Options) { o.Forwarder = fwd } }
}

// A case that can't be read has nothing to end: the run submits nothing, and the case is handed out again.
func TestWhenGetCaseFailsNothingIsSubmitted(t *testing.T) {
	withoutResults := func(s *mcpservertest.Setup) { s.Objects = nil }
	f := run(t, options{prepare: []func(*mcpservertest.Setup){withoutResults}}, func(int, request) answer {
		return call(submitNoVerdict, gaveUp)
	})
	require.ErrorContains(t, f.err, getCase)
	require.Empty(t, f.model.requests(), "the model is never asked")
	require.Empty(t, f.entries(t))
}

// A run stops at the gate's first word that it can't go on: no further call of the model, nor of a tool, would be
// worth its cost. It returns nil when the run has its submission, and an error otherwise.
func TestARunStopsAtTheGatesFirstWordThatItCantGoOn(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*mcpservertest.Served) error
		ended  bool
	}{
		"the case handed out again": {change: func(s *mcpservertest.Served) error {
			a := &triagev1alpha1.Assessment{}
			if err := s.Client.Get(context.Background(), client.ObjectKey{Name: s.Assessment.Name}, a); err != nil {
				return err
			}
			a.Status.Attempt = ptr.To(int32(2))
			return s.Client.Update(context.Background(), a)
		}},
		"the agent disabled": {change: func(s *mcpservertest.Served) error {
			s.Disabled.Store(true)
			return nil
		}},
		"the deadline passed": {change: func(s *mcpservertest.Served) error {
			s.Clock.SetTime(mcpservertest.Start.Add(901 * time.Second))
			return nil
		}},
		"the run ended by another submission": {ended: true, change: func(s *mcpservertest.Served) error {
			name, _, attempt, err := cases.ParseHandle(s.Handle)
			if err != nil {
				return err
			}
			_, err = s.Ledger.Append(context.Background(), name, attempt, ledger.Entry{
				Kind: fleetv1alpha1.LedgerEntrySubmission, Tool: submitNoVerdict, OK: true,
				Output: []byte(`{"noVerdict":{"reason":"GaveUp","message":"Nothing settles it."}}`), Time: mcpservertest.Start})
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			var f *fixture
			var changed error
			f = newFixture(t, options{}, func(int, request) answer {
				changed = tc.change(f.served)
				// Two calls in one message: the second is never made.
				return answer{calls: [][2]string{call(queryEvidence, presence).calls[0],
					call(searchEvidence, searching("lib")).calls[0]}}
			})
			f.start(t)
			require.NoError(t, changed)

			require.Len(t, f.model.requests(), 1, "the model is called no more after the refusal")
			calls := f.mcp.calls()
			require.Equal(t, queryEvidence, calls[len(calls)-1].tool, "no tool is called after the refusal")
			if tc.ended {
				require.NoError(t, f.err)
				require.Equal(t, "GaveUp", f.submission(t).NoVerdict.Reason)
				return
			}
			require.ErrorContains(t, f.err, "can't go on")
			require.NotContains(t, f.err.Error(), f.key)
			require.NotContains(t, f.err.Error(), f.token)
			name, _, attempt, err := cases.ParseHandle(f.served.Handle)
			require.NoError(t, err)
			none, err := f.served.Ledger.Submission(t.Context(), name, attempt)
			require.NoError(t, err)
			require.Nil(t, none, "the run has no submission")
		})
	}
}

// stepWhileWaiting moves the clock on by a second whenever the runner waits on it for more than the run's deadline:
// a pause before a call is made again. before runs ahead of each step.
func stepWhileWaiting(t *testing.T, clock *clocktesting.FakeClock, before func()) {
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(time.Millisecond):
			}
			if clock.Waiters() >= 2 {
				before()
				clock.Step(time.Second)
			}
		}
	}()
}

// pausesOf returns the time between each two calls of the tool that reached vexplain-mcp, by the runner's clock.
func pausesOf(f *fixture, tool string) []time.Duration {
	var at []time.Time
	for _, c := range f.mcp.calls() {
		if c.tool == tool {
			at = append(at, c.at)
		}
	}
	var pauses []time.Duration
	for i := 1; i < len(at); i++ {
		pauses = append(pauses, at[i].Sub(at[i-1]))
	}
	return pauses
}

// A call that can't reach vexplain-mcp, as while it restarts, is made again after a pause that doubles from a second
// to 30 seconds at most, and the run goes on once vexplain-mcp answers.
func TestACallIsMadeAgainUntilVexplainMCPAnswers(t *testing.T) {
	clock := clocktesting.NewFakeClock(mcpservertest.Start)
	var f *fixture
	f = newFixture(t, options{clock: clock}, func(n int, _ request) answer {
		if n == 1 {
			f.mcp.down.Store(true)
			return call(queryEvidence, presence)
		}
		return call(submitNoVerdict, gaveUp)
	})
	stepWhileWaiting(t, clock, func() {
		if len(pausesOf(f, queryEvidence)) >= 7 {
			f.mcp.down.Store(false)
		}
	})
	f.start(t)

	require.NoError(t, f.err)
	require.NotNil(t, f.submission(t).NoVerdict)
	s := time.Second
	require.Equal(t, []time.Duration{s, 2 * s, 4 * s, 8 * s, 16 * s, 30 * s, 30 * s, 30 * s}, pausesOf(f, queryEvidence))
}

// A call that can't reach vexplain-mcp is made again until the run's deadline, and the run then ends without a
// submission, whose error names neither the model's key nor the runner's token.
func TestARunWhoseVexplainMCPStaysOutOfReachEndsAtItsDeadline(t *testing.T) {
	clock := clocktesting.NewFakeClock(mcpservertest.Start)
	var f *fixture
	f = newFixture(t, options{clock: clock, limits: &configv1alpha1.AgentLimits{TimeoutSeconds: ptr.To(int32(300))}},
		func(int, request) answer {
			f.mcp.down.Store(true)
			return call(queryEvidence, presence)
		})
	stepWhileWaiting(t, clock, func() {})
	f.start(t)

	require.Error(t, f.err)
	require.NotContains(t, f.err.Error(), f.key)
	require.NotContains(t, f.err.Error(), f.token)
	pauses := pausesOf(f, queryEvidence)
	require.Greater(t, len(pauses), 8, "made again until the deadline")
	for _, pause := range pauses {
		require.LessOrEqual(t, pause, 30*time.Second)
	}
	for _, c := range f.mcp.calls() {
		require.False(t, c.at.After(mcpservertest.Start.Add(300*time.Second)), "nothing is tried past the gate's close")
	}
}

func TestACallThatTakesTooLongComesBackAsAToolError(t *testing.T) {
	fwd := &forwarder{hang: true}
	start := time.Now()
	f := run(t, options{limits: &configv1alpha1.AgentLimits{ToolTimeoutSeconds: ptr.To(int32(1))},
		prepare: []func(*mcpservertest.Setup){forwarding(fwd)}}, func(n int, _ request) answer {
		if n == 1 {
			return call(fetchTool, map[string]any{argURL: advisory, argModel: pageModel})
		}
		return call(submitNoVerdict, gaveUp)
	})
	require.NoError(t, f.err)
	require.Less(t, time.Since(start), 10*time.Second, "the call ended at toolTimeoutSeconds")
	result := f.model.requests()[1].toolResults()[0]
	require.Contains(t, result, "toolTimeoutSeconds")
	require.Contains(t, result, fetchTool)
}

// Every call of a message gets its answer, and only the first 8 are run, in order.
func TestAtMostEightToolCallsOfOneMessageAreRun(t *testing.T) {
	f := run(t, options{}, func(n int, _ request) answer {
		if n > 1 {
			return call(submitNoVerdict, gaveUp)
		}
		var a answer
		for i := range 10 {
			a.calls = append(a.calls, call(searchEvidence, searching(fmt.Sprint("library ", i))).calls...)
		}
		return a
	})
	require.NoError(t, f.err)
	results := f.model.requests()[1].toolResults()
	require.Len(t, results, 10, "every call gets a result")
	for _, r := range results[8:] {
		require.Contains(t, r, "at most 8")
	}
	var searched []string
	for _, c := range f.mcp.calls() {
		if c.tool == searchEvidence {
			searched = append(searched, c.arguments["query"].(string))
		}
	}
	require.Len(t, searched, 8)
	require.Equal(t, "library 0", searched[0], "in order")
	require.Equal(t, "library 7", searched[7])
}
