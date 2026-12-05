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
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/ledger"
)

// The methods of MCP that the tools of MCP servers are served in.
const (
	methodListTools = "tools/list"
	methodCallTool  = "tools/call"
)

// What a ledger entry takes of a call, in characters. A forwarded call must fit before its server is asked, since a
// call that can't be written is one that nobody can account for.
const (
	maxEntryToolLength      = 127
	maxEntryArgumentsLength = 65536
	maxEntryErrorLength     = 1024
)

// listTheTools is the step that failed when the MCP servers of a profile can't be asked for their tools.
const listTheTools = "list the tools of the profile's MCP servers"

// forwarding returns the middleware that serves the tools of MCP servers to the caller, a runner: tools/list names
// them after the case tools, and a call of a tool that is no case tool is forwarded. They are no tools of the SDK's
// server, which is made anew for every request: to add them there, every request would ask every MCP server for its
// tools, and only these two need them.
func (s *Server) forwarding(caller string) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, request mcp.Request) (mcp.Result, error) {
			switch method {
			case methodListTools:
				result, err := next(ctx, method, request)
				if listed, isList := result.(*mcp.ListToolsResult); isList && err == nil {
					listed.Tools = append(listed.Tools, s.forwardedTools(ctx, caller)...)
				}
				return result, err
			case methodCallTool:
				params, isCall := request.GetParams().(*mcp.CallToolParamsRaw)
				if isCall && !slices.ContainsFunc(s.tools, func(t tool) bool { return t.definition.Name == params.Name }) {
					answer, err := s.forward(ctx, caller, params.Name, params.Arguments)
					return s.result(ctx, answer, err), nil
				}
			}
			return next(ctx, method, request)
		}
	}
}

// forwardedTools returns the tools of the MCP servers of every AgentProfile whose runner the caller is, each once,
// with the case added to its arguments. Which of them a case may use is its own profile's to say, and get_case says
// it. A profile whose servers can't be asked, and a tool whose schema can't take the case, are left out and logged:
// the case tools are served all the same.
func (s *Server) forwardedTools(ctx context.Context, caller string) []*mcp.Tool {
	log := logf.FromContext(ctx)
	var profiles configv1alpha1.AgentProfileList
	if err := s.o.Client.List(ctx, &profiles); err != nil {
		log.Error(err, "Could not list the AgentProfiles, so a runner is listed no tool of an MCP server")
		return nil
	}
	var tools []*mcp.Tool
	for i := range profiles.Items {
		profile := &profiles.Items[i]
		if runnerOf(profile, s.o.BuiltinRunner) != caller {
			continue
		}
		offered, err := s.o.Forwarder.Tools(ctx, profile)
		if err != nil {
			log.Error(err, "Could not "+listTheTools, "profile", profile.Name)
			continue
		}
		for _, offer := range offered {
			if slices.ContainsFunc(tools, func(t *mcp.Tool) bool { return t.Name == offer.Name }) {
				continue
			}
			schema, err := json.Marshal(offer.InputSchema)
			if err == nil {
				schema, err = withCase(schema)
			}
			if err != nil {
				log.Error(err, "A tool of an MCP server has a schema that can't take the case", "tool", offer.Name)
				continue
			}
			tools = append(tools, &mcp.Tool{Name: offer.Name, Description: offer.Description, InputSchema: json.RawMessage(schema)})
		}
	}
	return tools
}

// forward answers a call of <server>__<tool> for a case: it passes the call at the gate, asks the server, and writes
// the one ToolResult entry of the call, which it shows. The entry is a failed one, which no claim can rest on,
// whenever the answer is in doubt: the server couldn't be asked, the tool reported an error, the answer was past the
// cap, or an address wasn't the case's. A call that the gate or the case's profile refuses writes nothing.
//
// The server is asked outside the run's lock, where a slow one would hold up the run's other calls. So the call
// passes the gate twice: before the server is asked, and again, under the lock, before the entry is written. A run
// that ended, was handed out again or timed out meanwhile gets the gate's answer and no entry.
func (s *Server) forward(ctx context.Context, caller, name string, arguments json.RawMessage) (any, error) {
	// One object that names each argument once: the case is read from what the server will be sent the rest of.
	args, err := gateway.Object(arguments)
	if err != nil {
		return nil, err
	}
	var handle string
	if json.Unmarshal(args["case"], &handle) != nil || handle == "" {
		return nil, fmt.Errorf("the arguments of %s name no case", name)
	}
	for argument := range args {
		if argument != "case" && strings.EqualFold(argument, "case") {
			return nil, fmt.Errorf("the arguments of %s name their case as %q too: write it as case alone", name, argument)
		}
	}
	// The server gets the tool's own arguments: the case is none of its business.
	delete(args, "case")
	own, err := json.Marshal(args)
	if err != nil {
		return nil, errArguments
	}
	if utf8.RuneCountInString(name) > maxEntryToolLength || utf8.RuneCount(own) > maxEntryArgumentsLength {
		return nil, fmt.Errorf("the name or the arguments of %s are longer than a ledger entry takes", clip(name, maxEntryToolLength))
	}

	r, unlock, err := s.gated(ctx, caller, handle)
	if err != nil {
		return nil, err
	}
	unlock()
	// The same call twice returns the first entry, and the server isn't asked again.
	if first, found := s.sameCall(r, name, own); found {
		return first, nil
	}
	offered, err := s.o.Forwarder.Tools(ctx, r.profile)
	if err != nil {
		return nil, s.unavailable(ctx, listTheTools, err)
	}
	if !slices.ContainsFunc(offered, func(t *mcp.Tool) bool { return t.Name == name }) {
		return nil, fmt.Errorf("the profile of the case %q allows no tool %s", handle, name)
	}
	start := s.o.Clock.Now()
	output, callErr := s.o.Forwarder.Call(ctx, name, own, fromCase(r.entries))
	entry := ledger.Entry{Kind: fleetv1alpha1.LedgerEntryToolResult, Tool: name, Arguments: own, OK: true, Output: output,
		Duration: s.o.Clock.Since(start)}

	if r, unlock, err = s.gated(ctx, caller, handle); err != nil {
		return nil, err
	}
	defer unlock()
	// The same call may have been answered meanwhile: its entry is the first, and this answer is dropped.
	if first, found := s.sameCall(r, name, own); found {
		return first, nil
	}
	entry.Time = s.o.Clock.Now()
	if callErr == nil {
		// The store may take less than the cap, as of an answer that doesn't compress. Such an answer is a failed call
		// too, and no call without its entry.
		if entry.ID, err = s.write(ctx, r, entry); errors.Is(err, ledger.ErrTooLarge) {
			callErr = err
		} else if err != nil {
			return nil, err
		}
	}
	if callErr != nil {
		// What came with an error is no answer.
		entry.OK, entry.Output, entry.Error = false, nil, clip(callErr.Error(), maxEntryErrorLength)
		if entry.ID, err = s.write(ctx, r, entry); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("the call of %s failed, as %s records, and supports nothing: %s", name, entry.ID, entry.Error)
	}
	budget := r.limits.ToolResultMaxTokens * 4
	return s.show(r, entry, &budget), nil
}

// gated takes the lock of the caller's run, passes the call at the gate and returns the run, with what gives the lock
// back. A call that the gate refuses holds no lock.
func (s *Server) gated(ctx context.Context, caller, handle string) (*run, func(), error) {
	unlock, err := s.runs.lock(ctx, runKey{caller: caller, handle: handle})
	if err != nil {
		return nil, nil, err
	}
	r, err := s.gate(ctx, caller, handle)
	if err != nil {
		unlock()
		return nil, nil, err
	}
	return r, unlock, nil
}

// sameCall returns the entry of an earlier call of the tool with the same arguments that succeeded, as a tool shows
// it. A call that failed is no such entry: it is made again.
func (s *Server) sameCall(r *run, name string, own json.RawMessage) (shown, bool) {
	first, found := ledger.Same(r.entries, name, own)
	if !found || first.Kind != fleetv1alpha1.LedgerEntryToolResult {
		return shown{}, false
	}
	budget := r.limits.ToolResultMaxTokens * 4
	return s.show(r, first, &budget), true
}

// fromCase returns the check that an address appears in an Evidence entry of the run: the finding, or a record. An
// address that only a tool's answer holds is one that whoever wrote the answer chose, and is not the case's. The
// entries are read when a check first asks, which only a tool with an address does.
func fromCase(entries []ledger.Entry) func(address string) bool {
	held := sync.OnceValue(func() map[string]bool {
		addresses := map[string]bool{}
		for _, e := range entries {
			if e.Kind == fleetv1alpha1.LedgerEntryEvidence {
				maps.Copy(addresses, gateway.Addresses(e.Output))
			}
		}
		return addresses
	})
	return func(address string) bool { return held()[address] }
}
