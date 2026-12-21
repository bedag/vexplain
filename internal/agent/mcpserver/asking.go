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

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bedag/vexplain/internal/agent/ask"
	"github.com/bedag/vexplain/internal/agent/identity"
)

// confirm is the key of the question in a result that asks, and of the person's answer in the call that repeats it.
const confirm = "confirm"

// What a person's answer can be, as MCP's elicitation names it: only accept writes.
const accepted = "accept"

// The notes of an answer that wrote nothing.
const (
	cantAsk = "This client can't ask the person, so nothing was written. Show the person the manifest: if they want " +
		"it, they apply it with the command, as themselves."
	declined = "The person declined or closed the question, so nothing was written. Don't ask again by yourself: only " +
		"when the person asks for it."
)

// unwritten is the answer of a tool that wrote nothing, and why; manifest and command for a client that can't ask.
type unwritten struct {
	Written  bool   `json:"written"`
	Manifest string `json:"manifest,omitempty"`
	Command  string `json:"command,omitempty"`
	Note     string `json:"note"`
}

// asking asks the person q, unless the request answers it, and then writes. A client that can't ask gets manifest and
// its command, and nothing is written.
//
// The question goes back as the call's result, with a state that binds it to the person, the tool and what q is
// about. A client of the latest protocol repeats the call with the answer and the state; for a client of an older
// one, the SDK asks through its session and calls the tool again within the same request. Either way the answer
// comes here. A state that isn't the caller's own for the tool, or is too old, is asked anew, so nobody's answer is
// taken for another's. A yes writes once: what it led to is remembered, and a repeat of it, also one that arrives
// while the first writes or after the write changed what q is about, gets that answer again. Only when its yes is
// unspent does a changed q ask anew.
func (s *Server) asking(ctx context.Context, request *mcp.CallToolRequest, who identity.Caller, tool string,
	q ask.Question, manifest, command string, write func(context.Context) (any, error)) (*mcp.CallToolResult, error) {
	if capabilities := request.ClientCapabilities(); capabilities == nil || capabilities.Elicitation == nil {
		return s.result(ctx, unwritten{Manifest: manifest, Command: command, Note: cantAsk}, nil), nil
	}
	state := request.Params.RequestState
	answer, answered := request.Params.InputResponses[confirm].(*mcp.ElicitResult)
	if !answered || answer == nil {
		return s.question(who, tool, q), nil
	}
	checked := s.asker.Check(state, who, tool, q)
	if errors.Is(checked, ask.ErrRefused) {
		return s.question(who, tool, q), nil
	}

	s.asker.Lock()
	defer s.asker.Unlock()
	if first, spent := s.asker.Spent(state); spent {
		again := first.(mcp.CallToolResult) // a copy each time: the SDK marks the result it sends
		return &again, nil
	}
	if checked != nil {
		return s.question(who, tool, q), nil
	}
	if answer.Action != accepted {
		return s.result(ctx, unwritten{Note: declined}, nil), nil
	}
	written, err := write(ctx)
	// A write that failed is spent too: it may have written before it failed.
	result := s.result(ctx, written, err)
	s.asker.Spend(state, *result)
	if err != nil {
		return nil, err
	}
	return result, nil
}

// question returns the result that asks the person q, in three lines, with the state that binds a yes to it.
func (s *Server) question(who identity.Caller, tool string, q ask.Question) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		RequestState: s.asker.State(who, tool, q),
		InputRequests: mcp.InputRequestMap{confirm: &mcp.ElicitParams{
			Message: strings.Join(q.Lines[:], "\n"),
			// Nothing to fill in: the answer is the action alone.
			RequestedSchema: json.RawMessage(`{"type": "object", "properties": {}}`),
		}},
	}
}
