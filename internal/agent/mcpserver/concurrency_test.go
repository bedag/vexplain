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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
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

func (r slow) Records(ctx context.Context, evidenceType string, subject fleetv1alpha1.ObjectRef) ([]evidence.Record, error) {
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

	outcomes := atOnce(t, s, 2, submitProposal, proposal(s.Handle, "Pass", ev1))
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

// The ledger takes the first submission alone, so the second of two at once is told that the run has ended, and not
// that it ended it.
func TestTwoSubmissionsAtOnceEndTheRunOnce(t *testing.T) {
	s := mcpservertest.Serve(t)
	outcomes := atOnce(t, s, 8, submitNoVerdict, arguments(s.Handle)[submitNoVerdict])
	require.Equal(t, 7, toolErrors(outcomes))
	for _, o := range outcomes {
		if o.isError {
			require.True(t, strings.Contains(o.text, "has ended"), o.text)
		} else {
			require.JSONEq(t, `{"ended":true}`, o.text)
		}
	}
	require.Len(t, entries(t, s), 1)
}
