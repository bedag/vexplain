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

// spent is what a yes, or a no, led to: the result of the call, or the error of a write that failed.
type spent struct {
	result mcp.CallToolResult
	err    error
}

// attempt is a write tried as a dry run in the person's name: its manifest, the command that applies it, and refused,
// the answer that stands in place of a question when the API server refused to let vexplain-mcp act for the person.
type attempt struct {
	manifest, command string
	refused           any
}

// asking asks the person the question, unless the request answers it, and then writes. Before every question, the
// first and each one asked again, it tries the write as try says, so that nobody is asked about what can't be written;
// a refused try is answered in place of the question. A client that can't ask gets the tried manifest and its command,
// and nothing is written.
//
// The question goes back as the call's result, with a state that binds it to the person, the tool and the question.
// A client of the latest protocol repeats the call with the answer and the state; for a client of an older one, the
// SDK asks through its session and calls the tool again within the same request. Either way the answer comes here.
// The question is read again, the state checked and the write made one call at a time, so that what a write changes
// is seen by the next. A state that isn't the caller's own for the tool, or is too old, is asked anew, so nobody's
// answer is taken for another's. An answer counts once: what it led to is remembered, and a repeat of it, also one
// after the write changed the question or a question can't be had any more, gets that answer again. A no is spent
// whatever the question is now; a yes to a changed question, unspent, asks anew.
func (s *Server) asking(ctx context.Context, request *mcp.CallToolRequest, who identity.Caller, tool string,
	question func(context.Context) (ask.Question, error), try func(context.Context) (attempt, error),
	write func(context.Context) (any, error)) (*mcp.CallToolResult, error) {
	if !canAsk(request.ClientCapabilities()) {
		tried, err := try(ctx)
		switch {
		case err != nil:
			return nil, err
		case tried.refused != nil:
			return s.result(ctx, tried.refused, nil), nil
		}
		return s.result(ctx, unwritten{Manifest: tried.manifest, Command: tried.command, Note: cantAsk}, nil), nil
	}
	if !answers(request) {
		return s.asksAfter(ctx, who, tool, nil, try, question)
	}
	action := request.Params.InputResponses[confirm].(*mcp.ElicitResult).Action
	var result *mcp.CallToolResult
	var err error
	s.asker.Serially(func() {
		result, err = s.answered(ctx, request.Params.RequestState, action, who, tool, question, try, write)
	})
	return result, err
}

// asksAfter tries the write, and asks the person q, or the question that question returns when q is nil, unless the
// try was refused or failed.
func (s *Server) asksAfter(ctx context.Context, who identity.Caller, tool string, q *ask.Question,
	try func(context.Context) (attempt, error), question func(context.Context) (ask.Question, error)) (
	*mcp.CallToolResult, error) {
	tried, err := try(ctx)
	switch {
	case err != nil:
		return nil, err
	case tried.refused != nil:
		return s.result(ctx, tried.refused, nil), nil
	}
	if q == nil {
		asked, err := question(ctx)
		if err != nil {
			return nil, err
		}
		q = &asked
	}
	return s.asks(who, tool, *q), nil
}

// answers says whether the call carries the person's answer to a question, which asking then serves.
func answers(request *mcp.CallToolRequest) bool {
	answer, ok := request.Params.InputResponses[confirm].(*mcp.ElicitResult)
	return ok && answer != nil
}

// answered serves the answer to the state, within the Asker's Serially.
func (s *Server) answered(ctx context.Context, state, action string, who identity.Caller, tool string,
	question func(context.Context) (ask.Question, error), try func(context.Context) (attempt, error),
	write func(context.Context) (any, error)) (*mcp.CallToolResult, error) {
	// A question that can't be had, such as one about what a spent yes has since changed, still lets the caller's own
	// state find its first answer: the person and the tool are checked before what the question was about.
	q, unasked := question(ctx)
	checked := s.asker.Check(state, who, tool, q)
	if errors.Is(checked, ask.ErrRefused) {
		if unasked != nil {
			return nil, unasked
		}
		return s.asksAfter(ctx, who, tool, &q, try, question)
	}
	if first, wasSpent := s.asker.Spent(state); wasSpent {
		earlier, ok := first.(spent)
		if !ok {
			return nil, errors.New("vexplain-mcp could not read what the answer led to: ask the person again")
		}
		if earlier.err != nil {
			return nil, earlier.err
		}
		again := earlier.result // a copy each time: the SDK marks the result it sends
		return &again, nil
	}
	if action != accepted {
		// A no is spent too, also to a question that has changed since, so that the same state with a yes later
		// writes nothing, whatever the question is by then.
		result := s.result(ctx, unwritten{Note: declined}, nil)
		s.asker.Spend(state, spent{result: *result})
		return result, nil
	}
	if unasked != nil {
		return nil, unasked
	}
	if checked != nil {
		return s.asksAfter(ctx, who, tool, &q, try, question)
	}
	written, err := write(ctx)
	if err != nil {
		// A write that failed is spent too: it may have written before it failed.
		s.asker.Spend(state, spent{err: err})
		return nil, err
	}
	result := s.result(ctx, written, nil)
	s.asker.Spend(state, spent{result: *result})
	return result, nil
}

// canAsk says whether a client can ask its person a question with a form: one that offers only a URL can't.
func canAsk(capabilities *mcp.ClientCapabilities) bool {
	if capabilities == nil || capabilities.Elicitation == nil {
		return false
	}
	return capabilities.Elicitation.Form != nil || capabilities.Elicitation.URL == nil
}

// asks returns the result that asks the person q, in three lines, with the state that binds an answer to it.
func (s *Server) asks(who identity.Caller, tool string, q ask.Question) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		RequestState: s.asker.State(who, tool, q),
		InputRequests: mcp.InputRequestMap{confirm: &mcp.ElicitParams{
			Message: strings.Join(q.Lines[:], "\n"),
			// Nothing to fill in: the answer is the action alone.
			RequestedSchema: json.RawMessage(`{"type": "object", "properties": {}}`),
		}},
	}
}
