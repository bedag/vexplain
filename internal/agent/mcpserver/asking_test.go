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
	// confirmKey is the key of the question, and of the person's answer.
	confirmKey = "confirm"
	// accept is the person's yes.
	accept = "accept"
)

// writes counts what the tool of writing wrote, and makes its writes fail after they wrote while failing is set.
type writes struct {
	atomic.Int32
	failing atomic.Bool
	changed atomic.Bool // changes the question without a write
}

// writing serves a people's tool that asks before it writes, and returns what it wrote. Its question holds the count
// of writes, so that its own write changes the question, as a write changes the numbers of a real one.
func writing(t *testing.T) (*mcpservertest.Served, *writes) {
	t.Helper()
	var w writes
	s := persons(t, func(setup *mcpservertest.Setup) {
		setup.Server = func(server *mcpserver.Server) {
			server.AddAsking(writeTool, func(context.Context) (ask.Question, error) {
				n := w.Load()
				return ask.Question{
					Lines: [3]string{"Start an investigation of 12 cases.", fmt.Sprintf("Written %d times before.", n),
						"Note: only images that serve HTTP/2."},
					About: fmt.Appendf([]byte(manifest), "%d %t\n", n, w.changed.Load()),
				}, nil
			}, manifest, command, func(context.Context) (any, error) {
				time.Sleep(slowWrite) // so that a call sent at once arrives while the first writes
				n := w.Add(1)
				if w.failing.Load() {
					return nil, fmt.Errorf("the write %d failed", n)
				}
				return map[string]any{"written": n}, nil
			})
		}
	})
	return s, &w
}

// answeredAtOnce sends the calls with the answer action at once, and returns their results.
func answeredAtOnce(t *testing.T, session *mcp.ClientSession, action string, states ...string) []*mcp.CallToolResult {
	t.Helper()
	var wg sync.WaitGroup
	results := make([]*mcp.CallToolResult, len(states))
	errs := make([]error, len(states))
	for i, state := range states {
		wg.Go(func() {
			results[i], errs[i] = session.CallTool(t.Context(), &mcp.CallToolParams{Name: writeTool, RequestState: state,
				InputResponses: mcp.InputResponseMap{confirmKey: &mcp.ElicitResult{Action: action}}})
		})
	}
	wg.Wait()
	require.NoError(t, errors.Join(errs...))
	return results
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
	confirm, ok := result.InputRequests[confirmKey].(*mcp.ElicitParams)
	require.True(t, ok, "the question is an elicitation")
	return confirm.Message, result.RequestState
}

// answered calls the tool with the person's answer to the state, and returns the text of its result.
func answered(t *testing.T, session *mcp.ClientSession, action, state string) (*mcp.CallToolResult, string) {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: writeTool, RequestState: state,
		InputResponses: mcp.InputResponseMap{confirmKey: &mcp.ElicitResult{Action: action}}})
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
	session := asks(t, s, alice, accept, "", nil)

	message, state := question(t, session)
	require.Equal(t, "Start an investigation of 12 cases.\nWritten 0 times before.\n"+
		"Note: only images that serve HTTP/2.", message)
	require.Zero(t, writes.Load(), "asking writes nothing")
	s.Clock.SetTime(s.Clock.Now().Add(time.Second)) // the same question at the same time has the same state
	_, before := question(t, session)

	bob := asks(t, s, "idp:bob", accept, "", nil)
	result, _ := answered(t, bob, accept, state)
	require.True(t, result.NeedsInput(), "bob's call with alice's yes asks bob")
	require.Zero(t, writes.Load())

	_, first := answered(t, session, accept, state)
	require.JSONEq(t, `{"written": 1}`, first)
	_, again := answered(t, session, accept, state)
	require.Equal(t, first, again, "the repeat gets the first answer, though the write changed the question")
	require.Equal(t, int32(1), writes.Load())
	result, _ = answered(t, session, accept, before)
	require.True(t, result.NeedsInput(), "a yes to what has changed since is asked anew")
	require.Equal(t, int32(1), writes.Load())

	result, _ = answered(t, session, accept, state[:10]+"\n"+state[10:])
	require.True(t, result.NeedsInput(), "the yes with a line break in its state is no answer")
	require.Equal(t, int32(1), writes.Load())

	_, state = question(t, session)
	results := answeredAtOnce(t, session, accept, state, state)
	require.Equal(t, int32(2), writes.Load(), "two repeats at once write once")
	require.Equal(t, results[0].Content, results[1].Content)
	require.JSONEq(t, `{"written": 2}`, results[0].Content[0].(*mcp.TextContent).Text)
}

// Review focus: two yeses to the same question, asked twice, write once when they arrive together; the later one is
// asked again, about what the first changed.
func TestTwoYesesToOneQuestionWriteOnce(t *testing.T) {
	s, writes := writing(t)
	session := asks(t, s, alice, accept, "", nil)
	_, first := question(t, session)
	s.Clock.SetTime(s.Clock.Now().Add(time.Second))
	_, second := question(t, session)
	require.NotEqual(t, first, second)

	results := answeredAtOnce(t, session, accept, first, second)
	require.Equal(t, int32(1), writes.Load())
	asked := 0
	for _, r := range results {
		if r.NeedsInput() {
			asked++
			require.Contains(t, r.InputRequests[confirmKey].(*mcp.ElicitParams).Message, "Written 1 times before.")
		}
	}
	require.Equal(t, 1, asked, "one yes writes, the other is asked again")
}

func TestAFailedWriteIsAnsweredTheSameToARepeat(t *testing.T) {
	s, writes := writing(t)
	writes.failing.Store(true)
	session := asks(t, s, alice, accept, "", nil)
	_, state := question(t, session)

	first, text := answered(t, session, accept, state)
	require.True(t, first.IsError)
	require.Contains(t, text, "the write 1 failed")
	again, repeated := answered(t, session, accept, state)
	require.True(t, again.IsError)
	require.Equal(t, text, repeated)
	require.Equal(t, int32(1), writes.Load(), "a failed write may have written: it isn't made twice")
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
		_, yes := answered(t, session, accept, state)
		require.Equal(t, text, yes, "a yes after a no with the same state")
	}
	require.Zero(t, writes.Load())
}

func TestANoToAChangedQuestionIsSpentToo(t *testing.T) {
	s, writes := writing(t)
	session := asks(t, s, alice, "decline", "", nil)
	_, state := question(t, session)

	writes.changed.Store(true)
	result, text := answered(t, session, "decline", state)
	require.False(t, result.NeedsInput(), "a no to a changed question isn't asked again")
	require.Contains(t, text, "nothing was written")

	writes.changed.Store(false)
	_, yes := answered(t, session, accept, state)
	require.Equal(t, text, yes, "the same state with a yes, once the question is as asked again")
	require.Zero(t, writes.Load())
}

func TestAClientThatCantAskGetsTheManifest(t *testing.T) {
	s, writes := writing(t)
	result := answer(t, s.Session(t, alice, soc), writeTool, nil)
	require.Equal(t, false, result["written"])
	require.Equal(t, manifest, result["manifest"])
	require.Equal(t, command, result["command"])
	require.Contains(t, result["note"], "can't ask")

	token := s.Token(t, alice, soc)
	byURL := s.Connect(t, func() string { return token }, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{URL: &mcp.URLElicitationCapabilities{}}},
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			return &mcp.ElicitResult{Action: accept}, nil
		},
	}, nil)
	require.Equal(t, manifest, answer(t, byURL, writeTool, nil)["manifest"], "a client that asks by a URL alone")
	require.Zero(t, writes.Load())
}

func TestAnOlderClientIsAskedToo(t *testing.T) {
	s, writes := writing(t)
	var asked []string
	session := asks(t, s, alice, accept, olderProtocol, func(request *mcp.ElicitRequest) {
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
