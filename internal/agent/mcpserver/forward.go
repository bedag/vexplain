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
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/identity"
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

// recordTimeout bounds the second pass at the gate and the write of a call's entry, which the end of the call's own
// context doesn't end.
const recordTimeout = 15 * time.Second

// readTheAllowedTools is the step that failed when the MCPServers that a profile names can't be read.
const readTheAllowedTools = "read which tools of MCP servers the profile allows"

// forwarding returns the middleware that serves the tools of MCP servers to the caller of each request, a runner or,
// with person, a person: tools/list names them after the tools that the server serves, and a call of any other tool
// is forwarded. They are no tools of the SDK's server, which is made anew for every request or session: to add them
// there, each would ask every MCP server for its tools, which only a list of them needs.
func (s *Server) forwarding(served []string, person bool) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, request mcp.Request) (mcp.Result, error) {
			who, known := callerOf(request.GetExtra())
			switch method {
			case methodListTools:
				result, err := next(ctx, method, request)
				if listed, isList := result.(*mcp.ListToolsResult); isList && err == nil && known {
					listed.Tools = append(listed.Tools, s.forwardedTools(ctx, who.Name, person)...)
				}
				return result, err
			case methodCallTool:
				params, isCall := request.GetParams().(*mcp.CallToolParamsRaw)
				if isCall && !slices.Contains(served, params.Name) {
					if !known {
						return s.result(ctx, nil, errNoCaller), nil
					}
					answer, err := s.forward(ctx, who, params.Name, params.Arguments)
					return s.result(ctx, answer, err), nil
				}
			}
			return next(ctx, method, request)
		}
	}
}

// forwardedTools returns the tools of the MCP servers of every AgentProfile whose runner the caller is, or for a
// person of every Interactive one, each once, with the case added to its arguments. Which of them a case may use is
// its own profile's to say, and get_case says it. A tool whose schema can't take the case, as one with an argument
// named case of its own, is left out and logged, since it couldn't be called. The case tools are served whatever the
// MCP servers do.
func (s *Server) forwardedTools(ctx context.Context, caller string, person bool) []*mcp.Tool {
	log := logf.FromContext(ctx)
	var list configv1alpha1.AgentProfileList
	if err := s.o.Client.List(ctx, &list); err != nil {
		log.Error(err, "Could not list the AgentProfiles, so a caller is listed no tool of an MCP server")
		return nil
	}
	var profiles []*configv1alpha1.AgentProfile
	for i := range list.Items {
		if person && list.Items[i].Spec.Runner.Type == configv1alpha1.RunnerInteractive ||
			!person && runnerOf(&list.Items[i], s.o.BuiltinRunner) == caller {
			profiles = append(profiles, &list.Items[i])
		}
	}
	if len(profiles) == 0 {
		return nil
	}
	offered, err := s.o.Forwarder.Tools(ctx, profiles...)
	if err != nil {
		log.Error(err, "Could not list the tools of the MCP servers, so a caller is listed none of them")
		return nil
	}
	tools := make([]*mcp.Tool, 0, len(offered))
	for _, offer := range offered {
		schema, err := json.Marshal(offer.InputSchema)
		if err == nil {
			schema, err = withCase(schema)
		}
		if err != nil {
			log.Error(err, "A tool of an MCP server is not listed: its schema can't take the case", "tool", offer.Name)
			continue
		}
		tools = append(tools, &mcp.Tool{Name: offer.Name, Description: offer.Description,
			InputSchema: json.RawMessage(schema), Annotations: offer.Annotations})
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
//
// Once the server was asked, the second pass and the write no longer end with the call's context.
func (s *Server) forward(ctx context.Context, who identity.Caller, name string, arguments json.RawMessage) (any,
	error) {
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

	r, unlock, err := s.gated(ctx, who, handle)
	if err != nil {
		return nil, err
	}
	unlock()
	// The same call twice returns the first entry, and the server isn't asked again.
	if first, found := s.sameCall(r, name, own); found {
		return first, nil
	}
	// What the profile allows is in the Kubernetes API: no MCP server is asked before the one that is called.
	allowed, err := s.o.Forwarder.Allowed(ctx, r.profile)
	if err != nil {
		return nil, s.unavailable(ctx, readTheAllowedTools, err)
	}
	if !slices.Contains(allowed, name) {
		return nil, fmt.Errorf("the case's profile allows no tool %s", name)
	}
	start := s.o.Clock.Now()
	output, callErr := s.o.Forwarder.Call(ctx, name, own, s.fromCase(r.entries))
	// Only a tool that the profile allows is counted, so that the series are the admin's and not the caller's text.
	count(gateway.ServerOf(name), name, callErr)
	entry := ledger.Entry{Kind: fleetv1alpha1.LedgerEntryToolResult, Tool: name, Arguments: own, OK: true, Output: output,
		Duration: s.o.Clock.Since(start)}

	// The server was asked, so the call is written whatever became of its caller: what a server was asked for a case
	// is on record, also when the agent has hung up meanwhile.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	if r, unlock, err = s.gated(ctx, who, handle); err != nil {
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
		why := entry.Error
		if r.interactive {
			// A server words its error as it likes, and a person's agent reads it quoted.
			quoted, _ := json.Marshal(quote(why)) // a text can't fail to marshal
			why = string(quoted)
		}
		return nil, fmt.Errorf("the call of %s failed, as %s records, and supports nothing: %s", name, entry.ID, why)
	}
	budget := r.limits.ToolResultMaxTokens * 4
	return s.show(r, entry, &budget), nil
}

// gated takes the lock of the caller's run, passes the call at the gate and returns the run, with what gives the lock
// back. A call that the gate refuses holds no lock.
func (s *Server) gated(ctx context.Context, who identity.Caller, handle string) (*run, func(), error) {
	unlock, err := s.runs.lock(ctx, runKey{caller: who.Name, handle: handle})
	if err != nil {
		return nil, nil, err
	}
	r, err := s.gate(ctx, who, handle)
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

// fromCase returns the check that an address appears in an Evidence entry of the run, the finding or a record, as a
// tool shows the entry: whole, and without the fields that its type withholds. Were an address in a withheld field
// the case's, an agent could learn the field by asking which of its guesses the check lets through. An entry of
// which nothing can be shown gives no address, and neither does a tool's answer: an address that only an answer
// holds is one that whoever wrote the answer chose. The entries are read when a check first asks, which only a tool
// with an address does.
func (s *Server) fromCase(entries []ledger.Entry) func(address string) bool {
	held := sync.OnceValue(func() map[string]bool {
		addresses := map[string]bool{}
		for _, e := range entries {
			if e.Kind != fleetv1alpha1.LedgerEntryEvidence {
				continue
			}
			if shown, err := s.text(e); err == nil {
				maps.Copy(addresses, gateway.Addresses(shown))
			}
		}
		return addresses
	})
	return func(address string) bool { return held()[address] }
}
