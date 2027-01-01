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
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// outcome is how one of several calls at once ended.
type outcome struct {
	text    string
	isError bool
}

// atOnce calls the tool n times at once as vexplain's runner, each call through a session of its own, as a client
// that retries does, and returns how each ended.
func atOnce(t *testing.T, s *mcpservertest.Served, n int, tool string, args map[string]any) []outcome {
	t.Helper()
	sessions := make([]*mcp.ClientSession, n)
	for i := range sessions {
		sessions[i] = s.Session(t, mcpservertest.BuiltinRunner)
	}
	outcomes, failures := make([]outcome, n), make([]error, n)
	var wg sync.WaitGroup
	for i, session := range sessions {
		wg.Go(func() {
			result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
			if err != nil {
				failures[i] = err
				return
			}
			outcomes[i] = outcome{text: result.Content[0].(*mcp.TextContent).Text, isError: result.IsError}
		})
	}
	wg.Wait()
	for _, err := range failures {
		require.NoError(t, err)
	}
	return outcomes
}

// slow is the hub's evidence when every read of it takes a while, as a read of the hub does: it keeps a call busy
// between its look at the ledger and its writes, which is where two calls of one run cross.
type slow struct{ evidence.Reader }

func (r slow) Records(ctx context.Context, evidenceType string, subject fleetv1beta1.ObjectRef) ([]evidence.Record, error) {
	time.Sleep(20 * time.Millisecond)
	return r.Reader.Records(ctx, evidenceType, subject)
}

// slowHub is the hub when every list of it takes a while.
type slowHub struct{ client.Reader }

func (r slowHub) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	time.Sleep(20 * time.Millisecond)
	return r.Reader.List(ctx, list, opts...)
}

// slowly serves the case over a hub that is slow to read.
func slowly(c *mcpservertest.Setup) {
	c.Options = func(o *mcpserver.Options) { o.Evidence, o.Hub = slow{o.Evidence}, slowHub{o.Hub} }
}

// toolErrors counts the outcomes that are tool errors.
func toolErrors(outcomes []outcome) int {
	n := 0
	for _, o := range outcomes {
		if o.isError {
			n++
		}
	}
	return n
}

// A client that retries get_case, or a runner that calls it twice at once, must not double the case: doubled records
// are shown twice, and their hash never equals the one that the triage controller computes.
func TestGetCaseAtOnceWritesTheCaseOnce(t *testing.T) {
	s := mcpservertest.Serve(t, slowly)
	outcomes := atOnce(t, s, 8, getCase, map[string]any{argCase: s.Handle})
	require.Zero(t, toolErrors(outcomes))
	require.Len(t, entries(t, s), 3)

	var first caseFile
	require.NoError(t, json.Unmarshal([]byte(outcomes[0].text), &first))
	require.Len(t, first.Records, 1)
	for _, o := range outcomes {
		var file caseFile
		require.NoError(t, json.Unmarshal([]byte(o.text), &file))
		require.Equal(t, first, file)
	}
}

func TestTheSameQueryAtOnceWritesOneEntry(t *testing.T) {
	s := mcpservertest.Serve(t, slowly)
	readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))

	outcomes := atOnce(t, s, 8, queryEvidence, arguments(s.Handle)[queryEvidence])
	require.Zero(t, toolErrors(outcomes))
	require.Len(t, entries(t, s), 4)
	for _, o := range outcomes {
		require.Contains(t, o.text, `"id":"ev-4"`)
	}
}

// Two proposals that the check refuses, sent at once, are the first and the second: one comes back for its repair, and
// the other ends the run. Neither is a second first proposal.
func TestTwoRejectedProposalsAtOnceCountOneRepair(t *testing.T) {
	s := mcpservertest.Serve(t, slowly)
	readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))

	outcomes := atOnce(t, s, 2, submitProposal, proposal(s.Handle, pass, ev1))
	require.Equal(t, 1, toolErrors(outcomes), "one of the two comes back for its repair")
	for _, o := range outcomes {
		if !o.isError {
			require.Contains(t, o.text, `"reason":"ValidatorRejected"`)
		}
	}
	stored := entries(t, s)
	require.Len(t, stored, 5)
	require.Equal(t, fleetv1alpha1.LedgerEntryToolResult, stored[3].Kind)
	require.False(t, stored[3].OK)
	require.Equal(t, fleetv1alpha1.LedgerEntrySubmission, stored[4].Kind)
	got := submission(t, s)
	require.Equal(t, "ValidatorRejected", got.NoVerdict.Reason)
	require.Equal(t, int32(1), got.Repairs)
}

// slowLedger is the run's ledger when every write takes a while, as a write to the hub does.
type slowLedger struct{ ledger.Ledger }

func (l slowLedger) Append(ctx context.Context, assessment string, attempt int32, e ledger.Entry) (ledger.Entry, error) {
	time.Sleep(20 * time.Millisecond)
	return l.Ledger.Append(ctx, assessment, attempt, e)
}

// The second of two submissions at once is told by the gate that the run has ended, as any later call is, and never
// that it ended it. A ledger refuses a second submission too, in other words, but the hub's can take two written at
// once, so the answer must not be left to it.
func TestTwoSubmissionsAtOnceEndTheRunOnce(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Options = func(o *mcpserver.Options) { o.Ledger = slowLedger{o.Ledger} }
	})
	outcomes := atOnce(t, s, 8, submitNoVerdict, arguments(s.Handle)[submitNoVerdict])
	require.Equal(t, 7, toolErrors(outcomes))
	for _, o := range outcomes {
		if o.isError {
			require.Equal(t, fmt.Sprintf("the run %q has ended: it has its submission", s.Handle), o.text)
		} else {
			require.JSONEq(t, `{"ended":true}`, o.text)
		}
	}
	require.Len(t, entries(t, s), 1)
}

// stuckHub is the hub when a list of it doesn't return until the test lets it: it holds a call inside its tool, and
// so inside its run's lock, for as long as the test needs.
type stuckHub struct {
	client.Reader
	entered chan struct{} // gets a value when a list starts
	release chan struct{} // closed to let every list go on
}

func (h stuckHub) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	h.entered <- struct{}{}
	select {
	case <-h.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	return h.Reader.List(ctx, list, opts...)
}

// A caller that isn't a case's runner neither waits behind the runner's calls nor holds them up: a wait would tell
// it, by its length, that the case exists and is being worked on, and a queue of its calls could keep the runner out
// until the deadline.
func TestACallForAnotherRunnersCaseNeverWaitsForTheRunner(t *testing.T) {
	hub := stuckHub{entered: make(chan struct{}, 8), release: make(chan struct{})}
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Objects = append(c.Objects, external("foreign"))
		c.Options = func(o *mcpserver.Options) { hub.Reader = o.Hub; o.Hub = hub }
	})
	// Whatever fails below, the held call is let go before the server closes, which waits for it.
	release := sync.OnceFunc(func() { close(hub.release) })
	t.Cleanup(release)
	runner, other := s.Session(t, mcpservertest.BuiltinRunner), s.Session(t, foreignRunner)

	// The runner's call is in its tool, and holds the run.
	held := make(chan error, 1)
	go func() {
		result, err := runner.CallTool(t.Context(), &mcp.CallToolParams{Name: getCase, Arguments: map[string]any{argCase: s.Handle}})
		if err == nil && result.IsError {
			err = errors.New(result.Content[0].(*mcp.TextContent).Text)
		}
		held <- err
	}()
	<-hub.entered

	// The other runner's call on the same handle is answered while the runner's is still held.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, tool := range caseTools {
		result, err := other.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: arguments(s.Handle)[tool]})
		require.NoError(t, err, "%s waited for the runner's call", tool)
		require.True(t, result.IsError)
		require.Equal(t, fmt.Sprintf("no case with the handle %q is handed to the caller", s.Handle),
			result.Content[0].(*mcp.TextContent).Text, tool)
	}
	select {
	case err := <-held:
		t.Fatalf("the runner's call was not held: %v", err)
	default:
	}

	release()
	require.NoError(t, <-held)
	require.Len(t, entries(t, s), 3)
}
