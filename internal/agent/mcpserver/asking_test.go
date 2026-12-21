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
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/internal/agent/ask"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// What the writing tool of these tests writes, and how.
const (
	writeTool = "write_for_test"
	manifest  = "apiVersion: triage.vexplain.bedag.ch/v1alpha1\nkind: Investigation\n"
	command   = "kubectl create -f -"
	alice     = "idp:alice"
	slowWrite = 200 * time.Millisecond
)

// writing serves a people's tool that asks before it writes, and returns how often it wrote. What its question is
// about holds that count, so that its own write changes the question, as a write changes the numbers of a real one.
func writing(t *testing.T) (*mcpservertest.Served, *atomic.Int32) {
	t.Helper()
	var writes atomic.Int32
	s := persons(t, func(setup *mcpservertest.Setup) {
		setup.Server = func(server *mcpserver.Server) {
			server.AddAsking(writeTool, func() ask.Question {
				n := writes.Load()
				return ask.Question{
					Lines: [3]string{"Start an investigation of 12 cases.", fmt.Sprintf("Written %d times before.", n),
						"Note: only images that serve HTTP/2."},
					About: fmt.Appendf([]byte(manifest), "%d\n", n),
				}
			}, manifest, command, func(context.Context) (any, error) {
				time.Sleep(slowWrite) // so that a repeat sent at once arrives while the first writes
				return map[string]any{"written": writes.Add(1)}, nil
			})
		}
	})
	return s, &writes
}

// asks connects as the person with a client that can ask, which answers with action, and whose answers a test sends
// itself unless the protocol is an older one.
func asks(t *testing.T, s *mcpservertest.Served, person, action, protocol string,
	asked func(*mcp.ElicitRequest)) *mcp.ClientSession {
	t.Helper()
	token := s.Token(t, person, soc)
	return s.Connect(t, func() string { return token }, &mcp.ClientOptions{
		MultiRoundTrip: &mcp.MultiRoundTripOptions{Disabled: true},
		ElicitationHandler: func(_ context.Context, request *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			if asked != nil {
				asked(request)
			}
			return &mcp.ElicitResult{Action: action}, nil
		},
	}, &mcp.ClientSessionOptions{ProtocolVersion: protocol})
}

// question calls the tool without an answer, and returns what the person is asked and the state to send back.
func question(t *testing.T, session *mcp.ClientSession) (string, string) {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: writeTool})
	require.NoError(t, err)
	require.True(t, result.NeedsInput(), "the call asks")
	require.Empty(t, result.Content)
	require.NotEmpty(t, result.RequestState)
	confirm, ok := result.InputRequests["confirm"].(*mcp.ElicitParams)
	require.True(t, ok, "the question is an elicitation")
	return confirm.Message, result.RequestState
}

// answered calls the tool with the person's answer to the state, and returns the text of its result.
func answered(t *testing.T, session *mcp.ClientSession, action, state string) (*mcp.CallToolResult, string) {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: writeTool, RequestState: state,
		InputResponses: mcp.InputResponseMap{"confirm": &mcp.ElicitResult{Action: action}}})
	require.NoError(t, err)
	if result.NeedsInput() {
		return result, ""
	}
	require.Len(t, result.Content, 1)
	text, ok := result.Content[0].(*mcp.TextContent)
	require.True(t, ok)
	return result, text.Text
}

// Review focus: a yes writes once, also when a client repeats it after a timeout, after its own write changed the
// numbers, or twice at once; and it is the person's alone.
func TestAYesWritesOnce(t *testing.T) {
	s, writes := writing(t)
	session := asks(t, s, alice, "accept", "", nil)

	message, state := question(t, session)
	require.Equal(t, "Start an investigation of 12 cases.\nWritten 0 times before.\n"+
		"Note: only images that serve HTTP/2.", message)
	require.Zero(t, writes.Load(), "asking writes nothing")
	s.Clock.SetTime(s.Clock.Now().Add(time.Second)) // the same question at the same time has the same state
	_, before := question(t, session)

	bob := asks(t, s, "idp:bob", "accept", "", nil)
	result, _ := answered(t, bob, "accept", state)
	require.True(t, result.NeedsInput(), "bob's call with alice's yes asks bob")
	require.Zero(t, writes.Load())

	_, first := answered(t, session, "accept", state)
	require.JSONEq(t, `{"written": 1}`, first)
	_, again := answered(t, session, "accept", state)
	require.Equal(t, first, again, "the repeat gets the first answer, though the write changed the question")
	require.Equal(t, int32(1), writes.Load())
	result, _ = answered(t, session, "accept", before)
	require.True(t, result.NeedsInput(), "a yes to what has changed since is asked anew")
	require.Equal(t, int32(1), writes.Load())

	_, state = question(t, session)
	var wg sync.WaitGroup
	results := make([]*mcp.CallToolResult, 2)
	errs := make([]error, 2)
	for i := range results {
		wg.Go(func() {
			results[i], errs[i] = session.CallTool(t.Context(), &mcp.CallToolParams{Name: writeTool, RequestState: state,
				InputResponses: mcp.InputResponseMap{"confirm": &mcp.ElicitResult{Action: "accept"}}})
		})
	}
	wg.Wait()
	require.NoError(t, errors.Join(errs...))
	require.Equal(t, int32(2), writes.Load(), "two repeats at once write once")
	require.Equal(t, results[0].Content, results[1].Content)
	require.JSONEq(t, `{"written": 2}`, results[0].Content[0].(*mcp.TextContent).Text)
}

func TestDeclinedAndClosedWriteNothing(t *testing.T) {
	s, writes := writing(t)
	for _, action := range []string{"decline", "cancel"} {
		session := asks(t, s, alice, action, "", nil)
		_, state := question(t, session)
		result, text := answered(t, session, action, state)
		require.False(t, result.IsError, text)
		require.Contains(t, text, "nothing was written")
		require.Contains(t, text, "Don't ask again")
	}
	require.Zero(t, writes.Load())
}

func TestAClientThatCantAskGetsTheManifest(t *testing.T) {
	s, writes := writing(t)
	result := answer(t, s.Session(t, alice, soc), writeTool, nil)
	require.Equal(t, false, result["written"])
	require.Equal(t, manifest, result["manifest"])
	require.Equal(t, command, result["command"])
	require.Contains(t, result["note"], "can't ask")
	require.Zero(t, writes.Load())
}

func TestAnOlderClientIsAskedToo(t *testing.T) {
	s, writes := writing(t)
	var asked []string
	session := asks(t, s, alice, "accept", olderProtocol, func(request *mcp.ElicitRequest) {
		asked = append(asked, request.Params.Message)
	})
	require.NotEmpty(t, session.ID(), "a client of an older protocol keeps a session")

	result := answer(t, session, writeTool, nil)
	require.Equal(t, []string{"Start an investigation of 12 cases.\nWritten 0 times before.\n" +
		"Note: only images that serve HTTP/2."}, asked, "elicitation/create, once")
	require.EqualValues(t, 1, result["written"])
	require.Equal(t, int32(1), writes.Load())

	declining := asks(t, s, alice, "decline", olderProtocol, nil)
	require.Contains(t, answer(t, declining, writeTool, nil)["note"], "nothing was written")
	require.Equal(t, int32(1), writes.Load())
}
