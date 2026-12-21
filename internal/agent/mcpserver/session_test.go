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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"

	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

const (
	// olderProtocol is a protocol that keeps a session, and soc the group of the SOC's analysts.
	olderProtocol = "2025-06-18"
	soc           = "idp:soc"

	sessionHeader = "Mcp-Session-Id"

	initialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + olderProtocol +
		`","capabilities":{},"clientInfo":{"name":"test","version":"v0"}}}`
	initialized = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	listTools   = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
)

// older connects as a client of an older protocol.
var older = &mcp.ClientSessionOptions{ProtocolVersion: olderProtocol}

// message returns a request that sends the JSON-RPC message to the URL with the token, in the session unless it is "",
// as a client of the older protocol sends it.
func message(t *testing.T, url, token, session, body string) *http.Request {
	t.Helper()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(body))
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	if session != "" {
		request.Header.Set(sessionHeader, session)
		request.Header.Set("Mcp-Protocol-Version", olderProtocol)
	}
	return request
}

func TestAnOlderClientGetsASession(t *testing.T) {
	s := mcpservertest.Serve(t)
	token := s.Token(t, mcpservertest.BuiltinRunner)

	session := s.Connect(t, func() string { return token }, nil, older)
	require.NotEmpty(t, session.ID())
	readCase(t, s, session)

	require.Empty(t, s.Session(t, mcpservertest.BuiltinRunner).ID(), "a client of the latest protocol keeps no session")
}

// Review focus: a session is its opener's, and each call is the caller's as its own token says now.
func TestASessionChangesNoHands(t *testing.T) {
	s := persons(t)
	grant(t, rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: soc},
		right{verbList, triageGroup, resVerdicts})
	var token atomic.Value
	token.Store(s.Token(t, "idp:alice", soc))
	session := s.Connect(t, func() string { return token.Load().(string) }, nil, older)
	answer(t, session, listVerdicts, nil)

	response, err := s.HTTP.Do(message(t, s.URL, s.Token(t, "idp:bob", soc), session.ID(), listTools))
	require.NoError(t, err)
	_ = response.Body.Close()
	require.Equal(t, http.StatusForbidden, response.StatusCode, "bob's token on alice's session")

	token.Store(s.Token(t, "idp:alice"))
	require.Contains(t, refused(t, session, listVerdicts, nil), "list verdicts",
		"alice's renewed token no longer holds the group")
}

func TestASessionEndsAfterAnHourIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		verify := func(context.Context, string, *http.Request) (*auth.TokenInfo, error) {
			return &auth.TokenInfo{UserID: mcpservertest.BuiltinRunner}, nil
		}
		handler := mcpserver.New(mcpserver.Options{BuiltinRunner: mcpservertest.BuiltinRunner}).Handler(verify, nil)
		send := func(session, body string) *httptest.ResponseRecorder {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, message(t, "/mcp", "token", session, body))
			return response
		}

		opened := send("", initialize)
		require.Equal(t, http.StatusOK, opened.Code, opened.Body.String())
		id := opened.Header().Get(sessionHeader)
		require.NotEmpty(t, id)
		require.Equal(t, http.StatusAccepted, send(id, initialized).Code)

		time.Sleep(59 * time.Minute)
		require.Equal(t, http.StatusOK, send(id, listTools).Code, "a call within the hour")
		time.Sleep(59 * time.Minute)
		require.Equal(t, http.StatusOK, send(id, listTools).Code, "the hour starts again at each request")

		time.Sleep(61 * time.Minute)
		gone := send(id, listTools)
		require.Equal(t, http.StatusNotFound, gone.Code)
		body, err := io.ReadAll(gone.Body)
		require.NoError(t, err)
		require.Contains(t, string(body), "session not found")
	})
}
