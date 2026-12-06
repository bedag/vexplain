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

package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bedag/vexplain/internal/agent/prompt"
	"github.com/bedag/vexplain/internal/llm"
)

// The case tools of vexplain-mcp.
const (
	toolGetCase         = "get_case"
	toolQueryEvidence   = "query_evidence"
	toolSearchEvidence  = "search_evidence"
	toolReadEvidence    = "read_evidence"
	toolSubmitProposal  = "submit_proposal"
	toolSubmitNoVerdict = "submit_no_verdict"
)

// offeredCaseTools are the case tools that the model is offered: not get_case, since the runner has read the case and
// gives it in the first message.
var offeredCaseTools = []string{toolQueryEvidence, toolSearchEvidence, toolReadEvidence, toolSubmitProposal,
	toolSubmitNoVerdict}

// The arguments that the runner sets itself, whatever the model writes: the case of every call, and of a submission
// what the run took of its model and, at a limit, which limit ended it. vexplain-mcp counts the reason of vexplain's
// own runner as a limit, so a model must never name one. Any other tool's arguments of those names are its own.
const (
	argCase   = "case"
	argUsage  = "usage"
	argModel  = "model"
	argReason = "reason"
)

// runnerArgs returns the arguments of the tool that the runner sets.
func runnerArgs(tool string) []string {
	if isSubmission(tool) {
		return []string{argCase, argUsage, argModel, argReason}
	}
	return []string{argCase}
}

// isSubmission says whether the tool ends a run.
func isSubmission(tool string) bool { return tool == toolSubmitProposal || tool == toolSubmitNoVerdict }

// connect opens a session on vexplain-mcp, whose every request carries the runner's token and nothing else of the
// runner's.
func connect(ctx context.Context, d Deps, url string) (*mcp.ClientSession, error) {
	next := http.DefaultTransport
	if d.HTTPClient != nil && d.HTTPClient.Transport != nil {
		next = d.HTTPClient.Transport
	}
	return mcp.NewClient(&mcp.Implementation{Name: "vexplain-agent", Version: prompt.ContractVersion}, nil).
		Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint: url,
			HTTPClient: &http.Client{
				Transport:     bearer{token: d.Token, next: next},
				CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
			},
			// A stateless server sends nothing on its own, and a request that failed has failed.
			DisableStandaloneSSE: true,
			MaxRetries:           -1,
		}, nil)
}

var errRedirect = errors.New("vexplain-mcp answered with a redirect, which the runner doesn't follow")

// bearer adds the runner's token to every request, which must go over HTTPS.
type bearer struct {
	token func() (string, error)
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" {
		return nil, errors.New("vexplain-mcp is reached over HTTPS alone")
	}
	token, err := b.token()
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+token)
	return b.next.RoundTrip(r)
}

// offered returns the tools that the model is offered, as the endpoint takes them: the case tools but get_case, and
// the tools of MCP servers that the case's profile allows, as vexplain-mcp lists them, without the arguments that the
// runner sets. A tool that the profile allows and vexplain-mcp doesn't list can't be called, and one that it lists for
// another profile of the runner's isn't this case's.
func offered(ctx context.Context, session *mcp.ClientSession, allowed []string) ([]llm.Tool, error) {
	var tools []llm.Tool
	for t, err := range session.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		if !slices.Contains(offeredCaseTools, t.Name) && !slices.Contains(allowed, t.Name) {
			continue
		}
		parameters, err := withoutRunnerArgs(t.Name, t.InputSchema)
		if err != nil {
			return nil, fmt.Errorf("the schema of the tool %s: %w", t.Name, err)
		}
		tools = append(tools, llm.Tool{Name: t.Name, Description: t.Description, Parameters: parameters})
	}
	return tools, nil
}

// withoutRunnerArgs returns a tool's schema without the arguments of the tool that the runner sets.
func withoutRunnerArgs(tool string, schema any) (json.RawMessage, error) {
	set := runnerArgs(tool)
	raw, err := json.Marshal(schema)
	if err != nil {
		return nil, err
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, err
	}
	if properties, isObject := object["properties"].(map[string]any); isObject {
		for _, name := range set {
			delete(properties, name)
		}
	}
	if required, isList := object["required"].([]any); isList {
		object["required"] = slices.DeleteFunc(required, func(name any) bool {
			s, isString := name.(string)
			return isString && slices.Contains(set, s)
		})
	}
	return json.Marshal(object)
}

// mcpTries is how often a call that can't reach vexplain-mcp is made.
const mcpTries = 3

// vexplainMCP is the run's session on vexplain-mcp, and how to open another.
type vexplainMCP struct {
	session *mcp.ClientSession
	dial    func(ctx context.Context) (*mcp.ClientSession, error)
}

// call calls a tool, and makes the call again, mcpTries times in all, while it can't reach vexplain-mcp. A session
// whose request failed may be broken for good, so each try after the first opens another, where it can.
func (m *vexplainMCP) call(ctx context.Context, name string, arguments any) (string, bool, error) {
	for try := 1; ; try++ {
		text, isError, err := callTool(ctx, m.session, name, arguments)
		if err == nil || ctx.Err() != nil || try == mcpTries {
			return text, isError, err
		}
		if session, err := m.dial(ctx); err == nil {
			_ = m.session.Close()
			m.session = session
		}
	}
}

func (m *vexplainMCP) close() { _ = m.session.Close() }

// callTool calls a tool of vexplain-mcp, and returns the text of its result and whether that is a tool error.
func callTool(ctx context.Context, session *mcp.ClientSession, name string, arguments any) (string, bool, error) {
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		return "", false, err
	}
	var b strings.Builder
	for _, content := range result.Content {
		if text, isText := content.(*mcp.TextContent); isText {
			b.WriteString(text.Text)
		}
	}
	return b.String(), result.IsError, nil
}
