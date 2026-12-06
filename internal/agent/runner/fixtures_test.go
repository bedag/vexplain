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
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/clock"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
	"github.com/bedag/vexplain/internal/agent/runner"
	"github.com/bedag/vexplain/internal/llm"
)

// These tests run the runner against a scripted model, over plain HTTP on the loopback address, which the model's
// client allows for tests alone, and against vexplain-mcp serving one case over TLS, with a ledger in memory.

// The case tools.
const (
	getCase         = "get_case"
	queryEvidence   = "query_evidence"
	searchEvidence  = "search_evidence"
	readEvidence    = "read_evidence"
	submitProposal  = "submit_proposal"
	submitNoVerdict = "submit_no_verdict"
)

// The entries that get_case writes for the default case: the finding, the SBOM and the Investigation's note. The
// presence record, which the case lets the agent ask for, is the next.
const (
	evFinding  = "ev-1"
	evSBOM     = "ev-2"
	evPresence = "ev-4"
)

// The names of arguments that several tests write.
const (
	argCase    = "case"
	argType    = "type"
	argMessage = "message"
	argUsage   = "usage"
	argModel   = "model"
	argReason  = "reason"
	argURL     = "url"
)

// modelName is the model that the scripted endpoint serves.
const modelName = "model-a"

// The JSON of the chat completions API, as far as the scripted endpoint reads it.
type (
	request struct {
		Messages   []message `json:"messages"`
		Tools      []tool    `json:"tools"`
		ToolChoice string    `json:"tool_choice"`
		MaxTokens  int       `json:"max_tokens"`
		// body is the request's body, size its length, and authorization its header.
		body          string
		size          int
		authorization string
	}
	message struct {
		Role       string     `json:"role"`
		Content    *string    `json:"content"`
		ToolCalls  []toolCall `json:"tool_calls"`
		ToolCallID string     `json:"tool_call_id"`
	}
	toolCall struct {
		ID       string `json:"id"`
		Function struct {
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"function"`
	}
	tool struct {
		Function struct {
			Name       string          `json:"name"`
			Parameters json.RawMessage `json:"parameters"`
		} `json:"function"`
	}
)

// toolNames returns the names of the request's tools.
func (r request) toolNames() []string {
	names := make([]string, 0, len(r.Tools))
	for _, t := range r.Tools {
		names = append(names, t.Function.Name)
	}
	return names
}

// toolResults returns the contents of the request's tool messages.
func (r request) toolResults() []string {
	var results []string
	for _, m := range r.Messages {
		if m.Role == "tool" {
			results = append(results, ptr.Deref(m.Content, ""))
		}
	}
	return results
}

// last returns the content of the request's last message.
func (r request) last() string { return ptr.Deref(r.Messages[len(r.Messages)-1].Content, "") }

// isLast says whether the request is the forced last call, which offers submit_no_verdict alone.
func isLast(r request) bool { return r.ToolChoice == "required" }

// answer is what the scripted endpoint answers one request with.
type answer struct {
	// status is the HTTP status; zero means 200.
	status int
	// delay is how long the endpoint takes.
	delay time.Duration
	text  string
	// calls are the tool calls: each a name and its arguments, as the model writes them.
	calls [][2]string
	// prompt and completion are the usage that it reports; zero reports 10 and 5. measured reports the request's
	// size / 4 as its prompt, as an endpoint counts what it reads.
	prompt, completion int
	measured           bool
	// noUsage reports no usage at all, as some endpoints do.
	noUsage bool
}

// call returns an answer that calls a tool with the arguments, marshalled.
func call(name string, args any) answer {
	raw, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	return answer{calls: [][2]string{{name, string(raw)}}}
}

// model is a scripted endpoint: it answers the n-th request, from 1, as script says.
type model struct {
	*httptest.Server
	script func(n int, r request) answer

	mu   sync.Mutex
	seen []request
}

func newModel(t *testing.T, script func(n int, r request) answer) *model {
	t.Helper()
	m := &model{script: script}
	m.Server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.Close)
	return m
}

func (m *model) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	var req request
	if err != nil || json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	req.body, req.size, req.authorization = string(body), len(body), r.Header.Get("Authorization")
	m.mu.Lock()
	m.seen = append(m.seen, req)
	n := len(m.seen)
	m.mu.Unlock()
	a := m.script(n, req)
	select {
	case <-time.After(a.delay):
	case <-r.Context().Done():
		return
	}
	if a.status != 0 {
		w.WriteHeader(a.status)
		return
	}
	msg := map[string]any{"role": "assistant", "content": nil}
	if a.text != "" {
		msg["content"] = a.text
	}
	var calls []map[string]any
	for i, c := range a.calls {
		calls = append(calls, map[string]any{"id": fmt.Sprintf("call_%d_%d", n, i), "type": "function",
			"function": map[string]any{"name": c[0], "arguments": c[1]}})
	}
	if calls != nil {
		msg["tool_calls"] = calls
	}
	read, written := a.prompt, a.completion
	switch {
	case a.measured:
		read = (req.size + 3) / 4
	case read == 0 && written == 0:
		read, written = 10, 5
	}
	response := map[string]any{
		"choices": []map[string]any{{"message": msg, "finish_reason": "stop"}},
		"usage":   map[string]any{"prompt_tokens": read, "completion_tokens": written},
	}
	if a.noUsage {
		delete(response, "usage")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

// requests returns the requests that the endpoint got.
func (m *model) requests() []request {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]request(nil), m.seen...)
}

// sent is one HTTP request that reached vexplain-mcp: its Authorization header, its body, and for a tools/call the
// tool and its arguments, and when it was sent by the runner's clock.
type sent struct {
	authorization string
	body          []byte
	tool          string
	arguments     map[string]any
	at            time.Time
}

// recorder records every request to vexplain-mcp before it passes it on.
type recorder struct {
	next  http.RoundTripper
	clock clock.PassiveClock
	// down makes every request fail before it reaches vexplain-mcp, as when it can't be reached.
	down atomic.Bool
	mu   sync.Mutex
	sent []sent
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	s := sent{authorization: req.Header.Get("Authorization"), at: r.clock.Now()}
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		req.Body, s.body = io.NopCloser(bytes.NewReader(body)), body
		var rpc struct {
			Method string `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		if json.Unmarshal(body, &rpc) == nil && rpc.Method == "tools/call" {
			s.tool, s.arguments = rpc.Params.Name, rpc.Params.Arguments
		}
	}
	r.mu.Lock()
	r.sent = append(r.sent, s)
	r.mu.Unlock()
	if r.down.Load() {
		return nil, errors.New("connection refused")
	}
	return r.next.RoundTrip(req)
}

// calls returns the tools/call requests that reached vexplain-mcp.
func (r *recorder) calls() []sent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var calls []sent
	for _, s := range r.sent {
		if s.tool != "" {
			calls = append(calls, s)
		}
	}
	return calls
}

// options change what run builds.
type options struct {
	// limits are the profile's; nil for the defaults.
	limits *configv1alpha1.AgentLimits
	// window is the model's context window; zero means 200000.
	window int
	// clock is the runner's; nil for a fake one at the hand-out.
	clock *clocktesting.FakeClock
	// prepare changes the served case.
	prepare []func(*mcpservertest.Setup)
	// realClock runs the runner without a clock of its own, on the real one, with the case handed out now.
	realClock bool
}

// fixture is a run of the runner on the default case.
type fixture struct {
	model  *model
	served *mcpservertest.Served
	mcp    *recorder
	clock  *clocktesting.FakeClock
	// token is the runner's token for vexplain-mcp, and key the model's API key.
	token, key string
	// deps are what Run is given, and err what it returned.
	deps runner.Deps
	err  error
}

// random returns a value from crypto/rand, as a test's token or key.
func random(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 16)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	return hex.EncodeToString(raw)
}

// run investigates the default case with the runner against the scripted model.
func run(t *testing.T, o options, script func(n int, r request) answer) *fixture {
	t.Helper()
	f := newFixture(t, o, script)
	f.start(t)
	return f
}

// newFixture serves the default case and the scripted model, for start to investigate: a script that reads the fixture
// is given one that exists before the script is called.
func newFixture(t *testing.T, o options, script func(n int, r request) answer) *fixture {
	t.Helper()
	prepare := o.prepare
	now := time.Now()
	if o.realClock {
		prepare = append(prepare, func(s *mcpservertest.Setup) { s.Assessment.Status.StartTime = ptr.To(metav1.NewTime(now)) })
	}
	if o.limits != nil {
		prepare = append(prepare, func(s *mcpservertest.Setup) { s.Profile.Spec.Limits = o.limits })
	}
	f := &fixture{model: newModel(t, script), served: mcpservertest.Serve(t, prepare...), clock: o.clock, key: random(t)}
	if f.clock == nil {
		f.clock = clocktesting.NewFakeClock(mcpservertest.Start)
	}
	if o.realClock {
		f.served.Clock.SetTime(now)
	}
	f.token = f.served.Token(t, mcpservertest.BuiltinRunner)
	f.mcp = &recorder{next: f.served.HTTP.Transport, clock: f.clock}
	window := o.window
	if window == 0 {
		window = 200000
	}
	f.deps = runner.Deps{
		Model: func(_ context.Context, modelRef string) (llm.Config, int, error) {
			if modelRef != mcpservertest.Profile {
				return llm.Config{}, 0, fmt.Errorf("no ModelConfig %q", modelRef)
			}
			return llm.Config{BaseURL: f.model.URL, Model: modelName, APIKey: llm.NewSecret(f.key)}, window, nil
		},
		Token:      func() (string, error) { return f.token, nil },
		HTTPClient: &http.Client{Transport: f.mcp},
		Clock:      f.clock,
	}
	if o.realClock {
		f.deps.Clock = nil
	}
	return f
}

// start investigates the case.
func (f *fixture) start(t *testing.T) {
	t.Helper()
	f.err = runner.Run(t.Context(), f.deps, f.served.Handle, f.served.URL)
	// The model reads neither the case's handle, which the runner sets itself, nor the runner's token.
	for i, r := range f.model.requests() {
		require.NotContains(t, r.body, f.served.Handle, "request %d", i+1)
		require.NotContains(t, r.body, f.token, "request %d", i+1)
	}
}

// entries returns the run's ledger.
func (f *fixture) entries(t *testing.T) []ledger.Entry {
	t.Helper()
	name, _, attempt, err := cases.ParseHandle(f.served.Handle)
	require.NoError(t, err)
	got, err := f.served.Ledger.Entries(t.Context(), name, attempt)
	require.NoError(t, err)
	return got
}

// submission returns the run's submission, which it must have.
func (f *fixture) submission(t *testing.T) *ledger.Submission {
	t.Helper()
	name, _, attempt, err := cases.ParseHandle(f.served.Handle)
	require.NoError(t, err)
	got, err := f.served.Ledger.Submission(t.Context(), name, attempt)
	require.NoError(t, err)
	require.NotNil(t, got, "the run has its submission")
	return got
}

// noVerdict asserts that the run ended in the ledger with no verdict for the reason, and never with a proposal.
func (f *fixture) noVerdict(t *testing.T, reason string) *ledger.Submission {
	t.Helper()
	require.NoError(t, f.err)
	s := f.submission(t)
	require.Nil(t, s.Proposal, "a limit never ends in a proposal")
	require.NotNil(t, s.NoVerdict)
	require.Equal(t, reason, s.NoVerdict.Reason)
	return s
}

// The arguments that the scripted model writes.
var (
	presence = map[string]any{argType: mcpservertest.PresenceType}
	// fail is a proposal of Fail that cites the finding.
	fail = map[string]any{"outcome": "Fail", argMessage: "libbrotli1 is installed without the fix",
		"summary": "The SBOM lists the vulnerable version.",
		"claims":  []any{map[string]any{"text": "The finding names the package.", "evidenceIDs": []string{evFinding}}}}
	// gaveUp is no verdict, as the model writes it at a limit.
	gaveUp = map[string]any{argMessage: "The records don't say which version is installed.",
		"missingEvidence": []string{"the installed version"}}
)

// searching returns the arguments of a search of the SBOM.
func searching(query string) map[string]any {
	return map[string]any{argType: mcpservertest.SBOMType, "query": query}
}

// withSBOM gives the default case an SBOM of n packages.
func withSBOM(n int) func(*mcpservertest.Setup) {
	var b strings.Builder
	b.WriteString(`{"packages":[`)
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":"library-%d","version":"1.%d"}`, i, i)
	}
	b.WriteString(`]}`)
	return func(s *mcpservertest.Setup) {
		for i := range s.Records {
			if s.Records[i].Type == mcpservertest.SBOMType {
				s.Records[i].Data = json.RawMessage(b.String())
			}
		}
	}
}
