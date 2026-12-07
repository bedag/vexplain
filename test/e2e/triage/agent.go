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

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"strings"

	core "github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2asrv"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bedag/vexplain/internal/agent/a2a"
	"github.com/bedag/vexplain/internal/agent/identity"
)

// agent is the foreign agent: an A2A server on the SDK that works the case of each message through vexplain-mcp, as
// its script says, and answers the message only once the run has its submission, with a message and no task, as an
// agent does that holds the call until it is done. It reaches vexplain-mcp with its own ServiceAccount's token for
// vexplain-mcp's audience, and trusts vexplain's authority for vexplain-mcp's certificate.
type agent struct {
	token      func() (string, error)
	bundleFile string
	scripts    func(ctx context.Context) ([]script, error)
}

func newAgent(tokenFile, bundleFile string, scripts func(ctx context.Context) ([]script, error)) http.Handler {
	a := &agent{token: identity.FileToken(tokenFile), bundleFile: bundleFile, scripts: scripts}
	jsonrpc := a2asrv.NewJSONRPCHandler(a2asrv.NewHandler(a))
	// The agent takes a message with a bearer token alone, which a foreign agent would review; the suite's stand-in
	// checks no more than that one comes.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); !found || token == "" {
			http.Error(w, "a bearer token is required", http.StatusUnauthorized)
			return
		}
		jsonrpc.ServeHTTP(w, r)
	})
}

// Execute works the case of the message, and only then answers with a message that says how the run ended.
func (a *agent) Execute(ctx context.Context, execCtx *a2asrv.ExecutorContext) iter.Seq2[core.Event, error] {
	return func(yield func(core.Event, error) bool) {
		said := "The run has its submission."
		if err := a.work(ctx, execCtx.Message); err != nil {
			slog.Error("The run failed", "error", err)
			said = "The run failed: " + err.Error()
		}
		yield(core.NewMessage(core.MessageRoleAgent, core.NewTextPart(said)), nil)
	}
}

// Cancel has nothing to stop: the agent names no task.
func (a *agent) Cancel(_ context.Context, execCtx *a2asrv.ExecutorContext) iter.Seq2[core.Event, error] {
	return func(yield func(core.Event, error) bool) {
		yield(core.NewStatusUpdateEvent(execCtx, core.TaskStateCanceled, nil), nil)
	}
}

// work reads the case that the message hands out, and calls the tools of its script's steps, with the case's handle,
// until vexplain-mcp takes a submission.
func (a *agent) work(ctx context.Context, message *core.Message) error {
	h, err := handoutOf(message)
	if err != nil {
		return err
	}
	session, err := a.connect(ctx, h.MCPURL)
	if err != nil {
		return fmt.Errorf("connect to vexplain-mcp: %w", err)
	}
	defer func() { _ = session.Close() }()
	file, failed, err := call(ctx, session, "get_case", map[string]any{"case": h.Case})
	switch {
	case err != nil:
		return err
	case failed:
		return fmt.Errorf("get_case refused: %s", file)
	}
	scripts, err := a.scripts(ctx)
	if err != nil {
		return err
	}
	s, err := pick(scripts, file)
	if err != nil {
		return err
	}
	for _, st := range s.Steps {
		if st.Tool == "" {
			continue
		}
		arguments := maps.Clone(st.Arguments)
		if arguments == nil {
			arguments = map[string]any{}
		}
		arguments["case"] = h.Case
		text, failed, err := call(ctx, session, st.Tool, arguments)
		switch {
		case err != nil:
			return err
		case !failed && (st.Tool == "submit_proposal" || st.Tool == "submit_no_verdict"):
			return nil
		case failed:
			slog.Info("A tool refused a call", "tool", st.Tool, "answer", text)
		}
	}
	return errors.New("the script ended without a submission that vexplain-mcp took")
}

// handoutOf returns the case and vexplain-mcp's address that the message's data part names.
func handoutOf(message *core.Message) (a2a.Handout, error) {
	if message != nil {
		for _, part := range message.Parts {
			if part == nil || part.Data() == nil {
				continue
			}
			raw, err := json.Marshal(part.Data())
			var h a2a.Handout
			if err == nil && json.Unmarshal(raw, &h) == nil && h.Case != "" && h.MCPURL != "" {
				return h, nil
			}
		}
	}
	return a2a.Handout{}, errors.New("the message names no case")
}

// connect opens a session on vexplain-mcp at url, with the agent's token and vexplain's authority.
func (a *agent) connect(ctx context.Context, url string) (*mcp.ClientSession, error) {
	bundle, err := os.ReadFile(a.bundleFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(bundle) {
		return nil, errors.New("the authority's bundle holds no certificate")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	return mcp.NewClient(&mcp.Implementation{Name: "e2e-foreign-agent", Version: "v0"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: url, DisableStandaloneSSE: true,
			HTTPClient: &http.Client{Transport: bearer{token: a.token, next: transport}}}, nil)
}

// bearer adds the agent's token to every request.
type bearer struct {
	token func() (string, error)
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	token, err := b.token()
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+token)
	return b.next.RoundTrip(r)
}

// call calls a tool, and returns the text of its answer and whether the tool refused the call.
func call(ctx context.Context, session *mcp.ClientSession, name string, arguments map[string]any) (string, bool,
	error) {
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		return "", false, fmt.Errorf("call %s: %w", name, err)
	}
	var text strings.Builder
	for _, c := range result.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			text.WriteString(t.Text)
		}
	}
	return text.String(), result.IsError, nil
}
