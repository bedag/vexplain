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
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

const (
	// searchTool is a tool of another MCP server than fetchTool's.
	searchTool = "wiki__search"
	argURL     = "url"
	// source is the address that the default case's finding names, and page what is behind it.
	source = "https://security.example/CVE-2026-0001"
	page   = "CVE-2026-0001 is fixed in libbrotli1 1.0.9-2+deb12u2.\nSee also https://elsewhere.example/more"
)

// forwards is the MCP servers' tools as a test wants them: it allows each profile the tools named for it, lists them
// with the schema named for a tool, or one that takes an address, and answers a call with what answer returns, the
// page when there is none.
type forwards struct {
	offers  map[string][]string
	schemas map[string]map[string]any
	hints   *mcp.ToolAnnotations // what each tool says of itself
	answer  func(ctx context.Context, name string, arguments json.RawMessage, fromCase func(string) bool) ([]byte, error)

	mu    sync.Mutex
	calls []string // each call's tool and arguments
	lists int      // how often the MCP servers were asked for their tools
}

func (f *forwards) Allowed(_ context.Context, profile *configv1alpha1.AgentProfile) ([]string, error) {
	return slices.Sorted(slices.Values(f.offers[profile.Name])), nil
}

func (f *forwards) Tools(_ context.Context, profiles ...*configv1alpha1.AgentProfile) ([]*mcp.Tool, error) {
	f.mu.Lock()
	f.lists++
	f.mu.Unlock()
	var tools []*mcp.Tool
	for _, profile := range profiles {
		for _, name := range f.offers[profile.Name] {
			if slices.ContainsFunc(tools, func(t *mcp.Tool) bool { return t.Name == name }) {
				continue
			}
			schema := f.schemas[name]
			if schema == nil {
				schema = taking(argURL)
			}
			tools = append(tools, &mcp.Tool{Name: name, Description: "A tool of an MCP server.", InputSchema: schema,
				Annotations: f.hints})
		}
	}
	return tools, nil
}

// taking returns the schema of a tool that takes the one argument, a text.
func taking(argument string) map[string]any {
	return map[string]any{"type": "object", "additionalProperties": false, "required": []any{argument},
		"properties": map[string]any{argument: map[string]any{"type": "string"}}}
}

func (f *forwards) Call(ctx context.Context, name string, arguments json.RawMessage, fromCase func(string) bool) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, name+" "+string(arguments))
	f.mu.Unlock()
	if f.answer == nil {
		return []byte(page), nil
	}
	return f.answer(ctx, name, arguments, fromCase)
}

// listed returns how often the MCP servers were asked for their tools.
func (f *forwards) listed() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lists
}

// called returns the calls that reached the MCP servers.
func (f *forwards) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// forwarding serves the case with the MCP servers' tools that f is.
func forwarding(f *forwards) func(*mcpservertest.Setup) {
	return func(c *mcpservertest.Setup) { c.Options = func(o *mcpserver.Options) { o.Forwarder = f } }
}

// fetching returns the MCP servers' tools when the default case's profile may use fetchTool.
func fetching() *forwards {
	return &forwards{offers: map[string][]string{mcpservertest.Profile: {fetchTool}}}
}

// fetch returns the arguments of a call of fetchTool for the case.
func fetch(handle, address string) map[string]any {
	return map[string]any{argCase: handle, argURL: address}
}

// fetched calls fetchTool, which must succeed, and returns the entry that it shows.
func fetched(t *testing.T, session *mcp.ClientSession, args map[string]any) shown {
	t.Helper()
	text, isError := call(t, session, fetchTool, args)
	require.False(t, isError, text)
	var entry shown
	require.NoError(t, json.Unmarshal([]byte(text), &entry))
	return entry
}

func TestARunnerIsListedTheToolsOfItsProfilesMCPServers(t *testing.T) {
	second := &configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: "second"},
		Spec: configv1alpha1.AgentProfileSpec{Runner: configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerBuiltin,
			Builtin: &configv1alpha1.BuiltinRunner{ModelRef: configv1alpha1.ModelConfigReference{Name: "second"}}}}}
	f := &forwards{offers: map[string][]string{mcpservertest.Profile: {fetchTool}, second.Name: {fetchTool, searchTool}}}
	s := mcpservertest.Serve(t, forwarding(f), func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects, external("foreign"), second)
	})

	listed, err := s.Session(t, mcpservertest.BuiltinRunner).ListTools(t.Context(), nil)
	require.NoError(t, err)
	var names []string
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
		if tool.Name != fetchTool {
			continue
		}
		require.Equal(t, "A tool of an MCP server.", tool.Description)
		schema, isObject := tool.InputSchema.(map[string]any)
		require.True(t, isObject)
		require.Equal(t, []any{argCase, argURL}, schema["required"], "the tool names its case first, then what the server requires")
		require.Contains(t, schema["properties"], argCase)
		require.Contains(t, schema["properties"], argURL)
	}
	require.ElementsMatch(t, append([]string{fetchTool, searchTool}, caseTools...), names,
		"the tools of every profile that the runner serves, each once")
	require.Equal(t, 1, f.listed(), "the MCP servers are asked once for a list, however many profiles name them")

	// The foreign agent's profile names no MCP server, and nobody else is a runner.
	listed, err = s.Session(t, foreignRunner).ListTools(t.Context(), nil)
	require.NoError(t, err)
	require.Len(t, listed.Tools, len(caseTools))
	listed, err = s.Session(t, "system:serviceaccount:team-a:someone").ListTools(t.Context(), nil)
	require.NoError(t, err)
	require.Empty(t, listed.Tools)
}

func TestAForwardedCallIsOneToolResult(t *testing.T) {
	f := fetching()
	s := mcpservertest.Serve(t, forwarding(f))
	session := s.Session(t, mcpservertest.BuiltinRunner)

	entry := fetched(t, session, fetch(s.Handle, source))
	require.Equal(t, shown{ID: ev1, Kind: "ToolResult", Excerpt: page, Bytes: len(page), Total: len(page)}, entry)
	require.Equal(t, []string{fetchTool + ` {"url":"` + source + `"}`}, f.called(), "the server gets the tool's own arguments, without the case")

	stored := entries(t, s)
	require.Len(t, stored, 1)
	require.Equal(t, fleetv1alpha1.LedgerEntryToolResult, stored[0].Kind)
	require.Equal(t, fetchTool, stored[0].Tool)
	require.True(t, stored[0].OK)
	require.JSONEq(t, `{"url":"`+source+`"}`, string(stored[0].Arguments))
	require.Equal(t, page, string(stored[0].Output))
}

// A tool is the case's only when the profile that the case was handed out to allows it, whatever the runner's other
// profiles allow, and only for the case's runner.
func TestAToolThatTheCasesProfileDoesNotAllowIsRefused(t *testing.T) {
	other := external("foreign")
	f := &forwards{offers: map[string][]string{mcpservertest.Profile: {searchTool}, other.Name: {fetchTool}}}
	s := mcpservertest.Serve(t, forwarding(f), func(c *mcpservertest.Setup) { c.Objects = append(c.Objects, other) })
	session := s.Session(t, mcpservertest.BuiltinRunner)

	// The answer names the tool, and not the case, whose handle a runner keeps from its model.
	require.Equal(t, "the case's profile allows no tool "+fetchTool, refused(t, session, fetchTool, fetch(s.Handle, source)))
	require.Contains(t, refused(t, session, "advisories__nothing", fetch(s.Handle, source)), "allows no tool")
	require.Contains(t, refused(t, session, fetchTool, map[string]any{argURL: source}), "name no case")
	require.Equal(t, fmt.Sprintf("no case with the handle %q is handed to the caller", s.Handle),
		refused(t, s.Session(t, foreignRunner), fetchTool, fetch(s.Handle, source)))

	// A call passes the gate like every case tool.
	s.Clock.SetTime(mcpservertest.Start.Add(901 * time.Second))
	require.Contains(t, refused(t, session, searchTool, fetch(s.Handle, source)), "deadline")

	require.Empty(t, f.called(), "no server was asked")
	require.Empty(t, entries(t, s), "a refused call leaves nothing")
}

// A call that failed is in the ledger as failed, with its error, so that no claim can rest on it.
func TestAForwardedCallThatFailsIsAFailedEntry(t *testing.T) {
	f := fetching()
	f.answer = func(context.Context, string, json.RawMessage, func(string) bool) ([]byte, error) {
		return []byte("half an answer"), errors.New("the server answered " + strings.Repeat("no ", 600))
	}
	s := mcpservertest.Serve(t, forwarding(f))
	session := s.Session(t, mcpservertest.BuiltinRunner)

	text := refused(t, session, fetchTool, fetch(s.Handle, source))
	require.Contains(t, text, ev1, "the agent learns which entry records the failure")
	require.Contains(t, text, "the server answered no")

	stored := entries(t, s)
	require.Len(t, stored, 1)
	require.Equal(t, fleetv1alpha1.LedgerEntryToolResult, stored[0].Kind)
	require.False(t, stored[0].OK)
	require.Contains(t, stored[0].Error, "the server answered no")
	require.LessOrEqual(t, utf8.RuneCountInString(stored[0].Error), 1024, "the error fits a ledger entry")
	require.Empty(t, stored[0].Output, "what came with an error is no answer")

	// A pass that cites the failed call is refused.
	readCase(t, s, session)
	require.Contains(t, refused(t, session, submitProposal, proposal(s.Handle, pass, ev1, "ev-3")), ev1)
}

func TestAForwardedAnswerIsCutToTheToolResultsLimit(t *testing.T) {
	long := strings.Repeat("A line of an advisory.\n", 400)
	f := fetching()
	f.answer = func(context.Context, string, json.RawMessage, func(string) bool) ([]byte, error) {
		return []byte(long), nil
	}
	s := mcpservertest.Serve(t, forwarding(f), withLimits(configv1alpha1.AgentLimits{ToolResultMaxTokens: ptr.To(int32(256))}))

	entry := fetched(t, s.Session(t, mcpservertest.BuiltinRunner), fetch(s.Handle, source))
	require.LessOrEqual(t, entry.Bytes, 1024)
	require.Equal(t, len(long), entry.Total)
	require.Equal(t, long, string(entries(t, s)[0].Output), "the ledger holds what the answer cut")
}

// An address is the case's when an Evidence entry of the run holds it: the finding or a record. One that only a
// tool's answer holds is whoever wrote that answer's.
func TestOnlyEvidenceMakesAnAddressTheCases(t *testing.T) {
	const onThePage = "https://elsewhere.example/more"
	f := fetching()
	fromTheCase := map[string]bool{}
	f.answer = func(_ context.Context, _ string, arguments json.RawMessage, fromCase func(string) bool) ([]byte, error) {
		var args map[string]string
		if err := json.Unmarshal(arguments, &args); err != nil {
			return nil, err
		}
		f.mu.Lock()
		fromTheCase[args[argURL]] = fromCase(args[argURL])
		f.mu.Unlock()
		return []byte(page), nil
	}
	s := mcpservertest.Serve(t, forwarding(f))
	session := s.Session(t, mcpservertest.BuiltinRunner)

	fetched(t, session, fetch(s.Handle, "https://unread.example/"))
	readCase(t, s, session)
	require.Contains(t, fetched(t, session, fetch(s.Handle, source)).Excerpt, onThePage)
	fetched(t, session, fetch(s.Handle, onThePage))
	require.Equal(t, map[string]bool{"https://unread.example/": false, source: true, onThePage: false}, fromTheCase)
}

// The same call twice returns the first entry, and the server is asked once. A call that failed is asked again.
func TestTheSameForwardedCallTwiceAsksTheServerOnce(t *testing.T) {
	f := fetching()
	var down atomic.Bool
	down.Store(true)
	f.answer = func(context.Context, string, json.RawMessage, func(string) bool) ([]byte, error) {
		if down.Load() {
			return nil, errors.New("the server is down")
		}
		return []byte(page), nil
	}
	s := mcpservertest.Serve(t, forwarding(f))
	session := s.Session(t, mcpservertest.BuiltinRunner)

	refused(t, session, fetchTool, fetch(s.Handle, source))
	down.Store(false)
	first := fetched(t, session, fetch(s.Handle, source))
	require.Equal(t, ev2, first.ID)
	require.Equal(t, first, fetched(t, session, map[string]any{argURL: source, argCase: s.Handle}))
	require.Len(t, f.called(), 2, "the failed call and the first that succeeded")
	require.Len(t, entries(t, s), 2)

	require.Equal(t, "ev-3", fetched(t, session, fetch(s.Handle, "https://security.example/other")).ID,
		"other arguments are another call")
}

func TestTheSameForwardedCallAtOnceWritesOneEntry(t *testing.T) {
	f := fetching()
	f.answer = func(context.Context, string, json.RawMessage, func(string) bool) ([]byte, error) {
		time.Sleep(20 * time.Millisecond)
		return []byte(page), nil
	}
	s := mcpservertest.Serve(t, forwarding(f))

	outcomes := atOnce(t, s, 8, fetchTool, fetch(s.Handle, source))
	require.Zero(t, toolErrors(outcomes))
	require.Len(t, entries(t, s), 1)
	for _, o := range outcomes {
		require.Contains(t, o.text, `"id":"ev-1"`)
	}
}

// A server is asked outside the run's lock, so a slow one holds up no other call of the run. The run can then end
// meanwhile, and an answer that outlives its run changes nothing: the ledger's last entry stays the submission.
func TestAnAnswerThatOutlivesItsRunIsNotWritten(t *testing.T) {
	f := fetching()
	asked, answerNow := make(chan struct{}), make(chan struct{})
	f.answer = func(ctx context.Context, _ string, _ json.RawMessage, _ func(string) bool) ([]byte, error) {
		close(asked)
		select {
		case <-answerNow:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return []byte(page), nil
	}
	s := mcpservertest.Serve(t, forwarding(f))
	// Whatever fails below, the held call is let go before the server closes, which waits for it.
	release := sync.OnceFunc(func() { close(answerNow) })
	t.Cleanup(release)

	late := make(chan outcome, 1)
	fetcher := s.Session(t, mcpservertest.BuiltinRunner)
	go func() {
		result, err := fetcher.CallTool(t.Context(), &mcp.CallToolParams{Name: fetchTool, Arguments: fetch(s.Handle, source)})
		if err != nil {
			late <- outcome{text: err.Error(), isError: true}
			return
		}
		late <- outcome{text: result.Content[0].(*mcp.TextContent).Text, isError: result.IsError}
	}()
	select {
	case <-asked:
	case got := <-late:
		t.Fatalf("the call was answered before any server was asked: %s", got.text)
	}

	// The run's other calls are served while the server is still asked, and one of them ends the run.
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)
	require.Equal(t, ended, answer(t, session, submitNoVerdict, arguments(s.Handle)[submitNoVerdict]))

	release()
	got := <-late
	require.True(t, got.isError, got.text)
	require.Equal(t, fmt.Sprintf("the run %q has ended: it has its submission", s.Handle), got.text)
	stored := entries(t, s)
	require.Len(t, stored, 4, "the case and the submission")
	require.Equal(t, fleetv1alpha1.LedgerEntrySubmission, stored[3].Kind)
}

// rawCall posts a call of fetchTool with the arguments as they are written, which the SDK's client can't send, as
// vexplain's runner, and returns the response's body.
func rawCall(t *testing.T, s *mcpservertest.Served, arguments string) string {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + fetchTool + `","arguments":` + arguments +
		`,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},` +
		`"io.modelcontextprotocol/clientInfo":{"name":"test","version":"v0"}}}}`
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.URL, strings.NewReader(body))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	// The call is one of the protocol without sessions, as the SDK's client writes it; one that names no protocol is an
	// older client's, which opens a session first.
	request.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	request.Header.Set("Mcp-Method", "tools/call")
	request.Header.Set("Mcp-Name", fetchTool)
	request.Header.Set("Authorization", "Bearer "+s.Token(t, mcpservertest.BuiltinRunner))
	response, err := s.HTTP.Do(request)
	require.NoError(t, err)
	defer func() { require.NoError(t, response.Body.Close()) }()
	text, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return string(text)
}

// The arguments are checked as one reading of them, and a server may read them otherwise: of a name that is there
// twice it may take either. So a call names each argument once, and its case under that name alone.
func TestAForwardedCallNamesEachArgumentOnce(t *testing.T) {
	f := fetching()
	s := mcpservertest.Serve(t, forwarding(f))
	handle, _ := json.Marshal(s.Handle)

	// The same call, written as the SDK's client writes it, is served: the raw call itself is no reason to refuse.
	require.Contains(t, rawCall(t, s, `{"case":`+string(handle)+`,"url":"`+source+`"}`), ev1)
	for name, arguments := range map[string]string{
		"an argument twice":      `{"case":` + string(handle) + `,"url":"https://security.example/a","url":"https://security.example/b"}`,
		"the case twice":         `{"case":"another.1","case":` + string(handle) + `,"url":"https://security.example/a"}`,
		"the case in capitals":   `{"case":` + string(handle) + `,"Case":"another.1","url":"https://security.example/a"}`,
		"no object":              `[` + string(handle) + `]`,
		"a case that is no text": `{"case":1,"url":"https://security.example/a"}`,
	} {
		require.Contains(t, rawCall(t, s, arguments), `"isError":true`, name)
	}
	require.Len(t, f.called(), 1, "no server was asked for a call that was refused")
	require.Len(t, entries(t, s), 1)
}

// Which tools a profile may use is in the Kubernetes API. Only a list of the tools, which needs their schemas, asks
// the MCP servers: the case and a call are served whatever state the servers are in.
func TestOnlyAListAsksTheMCPServersForTheirTools(t *testing.T) {
	f := fetching()
	s := mcpservertest.Serve(t, forwarding(f))
	session := s.Session(t, mcpservertest.BuiltinRunner)

	require.Equal(t, []string{fetchTool}, readCase(t, s, session).Tools)
	fetched(t, session, fetch(s.Handle, source))
	require.Zero(t, f.listed())
}

// A tool that takes an argument named case of its own can't be given it: the name is the handle's, which the server
// never sees. So such a tool is not listed, under whatever spelling of the name.
func TestAToolWithACaseOfItsOwnIsNotListed(t *testing.T) {
	f := &forwards{offers: map[string][]string{mcpservertest.Profile: {fetchTool, searchTool, "wiki__convert"}},
		schemas: map[string]map[string]any{searchTool: taking(argCase), "wiki__convert": taking("Case")}}
	s := mcpservertest.Serve(t, forwarding(f))

	listed, err := s.Session(t, mcpservertest.BuiltinRunner).ListTools(t.Context(), nil)
	require.NoError(t, err)
	names := make([]string, 0, len(listed.Tools))
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
	}
	require.ElementsMatch(t, append([]string{fetchTool}, caseTools...), names)
}

// noting returns the MCP servers' tools when the default case's profile may use fetchTool, and what says whether the
// address of the last call of it was the case's.
func noting() (*forwards, func() bool) {
	f := fetching()
	var wasTheCases atomic.Bool
	f.answer = func(_ context.Context, _ string, arguments json.RawMessage, fromCase func(string) bool) ([]byte, error) {
		var args map[string]string
		if err := json.Unmarshal(arguments, &args); err != nil {
			return nil, err
		}
		wasTheCases.Store(fromCase(args[argURL]))
		return []byte(page), nil
	}
	return f, wasTheCases.Load
}

// What counts as the case's is what the agent was shown of it. The ledger keeps a record whole, with the fields that
// its type withholds from a model: were an address in such a field the case's, a model could learn the field by
// asking which of its guesses the check lets through. And an entry of which nothing can be shown gives no address.
func TestAnAddressIsTheCasesOnlyAsTheAgentWasShownIt(t *testing.T) {
	const (
		shownToTheAgent = "https://docs.example/web"
		withheld        = "https://owner.example/team-a"
		inTheSBOM       = "https://packages.example/libbrotli1"
	)
	f, wasTheCases := noting()
	var gone atomic.Bool
	s := mcpservertest.Serve(t,
		withData(mcpservertest.PresenceType, json.RawMessage(`{"workloads":[{"namespace":"shop","name":"web",`+
			`"homepage":"`+shownToTheAgent+`","labels":{"runbook":"`+withheld+`"}}]}`)),
		withData(mcpservertest.SBOMType, json.RawMessage(`{"packages":[{"name":"libbrotli1","homepage":"`+inTheSBOM+`"}]}`)),
		func(c *mcpservertest.Setup) {
			c.Options = func(o *mcpserver.Options) { o.Forwarder, o.Evidence = f, unserved{Reader: o.Evidence, gone: &gone} }
		})
	session := s.Session(t, mcpservertest.BuiltinRunner)
	readCase(t, s, session)
	require.Len(t, records(t, session, map[string]any{argCase: s.Handle, argType: mcpservertest.PresenceType}), 1)
	require.Contains(t, string(entries(t, s)[3].Output), withheld, "the ledger keeps the record whole")

	fetched(t, session, fetch(s.Handle, shownToTheAgent))
	require.True(t, wasTheCases())
	fetched(t, session, fetch(s.Handle, withheld))
	require.False(t, wasTheCases(), "an address in a field that the agent isn't shown is not the case's")
	fetched(t, session, fetch(s.Handle, inTheSBOM))
	require.True(t, wasTheCases())

	gone.Store(true)
	again := fetch(s.Handle, inTheSBOM)
	again["note"] = "another call"
	fetched(t, session, again)
	require.False(t, wasTheCases(), "an entry that can't be shown gives no address")
}

// strict is the run's ledger when it does nothing for a call that has ended, as the hub does nothing for one.
type strict struct{ ledger.Ledger }

func (l strict) Append(ctx context.Context, assessment string, attempt int32, e ledger.Entry) (ledger.Entry, error) {
	if err := ctx.Err(); err != nil {
		return ledger.Entry{}, err
	}
	return l.Ledger.Append(ctx, assessment, attempt, e)
}

func (l strict) Entries(ctx context.Context, assessment string, attempt int32) ([]ledger.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return l.Ledger.Entries(ctx, assessment, attempt)
}

// A call whose context ends while its server is asked still leaves its entry: what a server was asked for a case is
// on record, whoever waits for the answer. The SDK's handler detaches a call from its HTTP request, so the test calls
// the forwarding path itself, over what the fixture serves.
func TestACallThatEndsWhileItsServerIsAskedIsStillInTheLedger(t *testing.T) {
	f := fetching()
	ctx, hangUp := context.WithCancel(t.Context())
	f.answer = func(context.Context, string, json.RawMessage, func(string) bool) ([]byte, error) {
		hangUp()
		return nil, errors.New("the agent hung up")
	}
	var served mcpserver.Options
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Options = func(o *mcpserver.Options) {
			o.Forwarder, o.Ledger = f, strict{o.Ledger}
			served = *o
		}
	})
	arguments, err := json.Marshal(fetch(s.Handle, source))
	require.NoError(t, err)

	_, err = mcpserver.New(served).Forward(ctx, mcpservertest.BuiltinRunner, fetchTool, arguments)
	require.ErrorContains(t, err, ev1, "the call is answered as any failed call")
	require.Error(t, ctx.Err())
	stored := entries(t, s)
	require.Len(t, stored, 1)
	require.Equal(t, fleetv1alpha1.LedgerEntryToolResult, stored[0].Kind)
	require.False(t, stored[0].OK)
	require.Contains(t, stored[0].Error, "the agent hung up")
}
