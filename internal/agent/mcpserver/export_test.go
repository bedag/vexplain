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
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/internal/agent/ask"
	"github.com/bedag/vexplain/internal/agent/identity"
)

// Forward answers a call of a tool of an MCP server as the server does, for a test that ends the call's context
// itself: the SDK's handler detaches a call from its HTTP request, so no request through it can.
func (s *Server) Forward(ctx context.Context, caller, name string, arguments json.RawMessage) (any, error) {
	return s.forward(ctx, identity.Caller{Name: caller}, name, arguments)
}

// CutOutOfCycleAt makes a list of what needs action read at most n results of OutOfCycle, until the test ends.
func CutOutOfCycleAt(t interface{ Cleanup(func()) }, n int) {
	was := maxOutOfCycle
	maxOutOfCycle = n
	t.Cleanup(func() { maxOutOfCycle = was })
}

// AddAsking gives the people's view a tool that takes no arguments, asks the caller the question that question
// returns, as a tool that writes does, and then calls write.
func (s *Server) AddAsking(name string, question func(context.Context) (ask.Question, error), manifest, command string,
	write func(context.Context) (any, error)) {
	s.people = append(s.people, personTool{
		definition: &mcp.Tool{Name: name, InputSchema: json.RawMessage(schemaObject)},
		serve: func(ctx context.Context, call *mcp.CallToolRequest, who identity.Caller) (any, error) {
			return s.asking(ctx, call, who, name, question, func(context.Context) (attempt, error) {
				return attempt{manifest: manifest, command: command}, nil
			}, write)
		},
	})
}

// ActingFor returns the client that writes in who's name.
func (s *Server) ActingFor(who identity.Caller) (client.Client, error) { return s.actingFor(who) }

// ShortenTheWait makes take_case look for its hand-out every interval, until the test ends.
func ShortenTheWait(t interface{ Cleanup(func()) }, interval time.Duration) {
	was := takePoll
	takePoll = interval
	t.Cleanup(func() { takePoll = was })
}

// Take calls take_case for who with the Investigation, as the server does, for a test that ends the call's context
// itself: the SDK's handler detaches a call from its HTTP request.
func (s *Server) Take(ctx context.Context, who identity.Caller, namespace, name string) (any, error) {
	var args takeArgs
	raw, _ := json.Marshal(map[string]any{"investigation": map[string]string{"namespace": namespace, "name": name}})
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	return s.takeCase(ctx, who, "test", args)
}

// Return calls return_case for who, whoever the caller is.
func (s *Server) Return(ctx context.Context, who identity.Caller, handle string) (any, error) {
	return s.returnCase(ctx, who, handle)
}
