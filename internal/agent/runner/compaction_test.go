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

package runner_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// investigating is a script of five tool calls, then a submission: the first and the fourth read the presence record,
// which is an entry, and the others search and read on, which name no entry of their own.
func investigating(n int, _ request) answer {
	switch n {
	case 1, 4:
		return call(queryEvidence, presence)
	case 2:
		return call(searchEvidence, searching("lib"))
	case 3:
		return call(readEvidence, map[string]any{"id": evSBOM})
	case 5:
		return call(searchEvidence, searching("zlib"))
	}
	return call(submitNoVerdict, gaveUp)
}

// compacting are limits whose compaction starts at 1 percent of the context window: from the first request on.
func compacting(percent int32) *configv1alpha1.AgentLimits {
	return &configv1alpha1.AgentLimits{Compaction: &configv1alpha1.AgentCompaction{
		TriggerPercent: ptr.To(percent), KeepRecentToolResults: ptr.To(int32(3))}}
}

// marshalled returns each message as JSON.
func marshalled(t *testing.T, messages []message) []string {
	t.Helper()
	out := make([]string, 0, len(messages))
	for _, m := range messages {
		raw, err := json.Marshal(m)
		require.NoError(t, err)
		out = append(out, string(raw))
	}
	return out
}

// Below the threshold, each request is the previous one with the new messages after it, so a prompt cache keeps hitting.
func TestBelowTheThresholdNoRequestChanges(t *testing.T) {
	f := run(t, options{}, investigating)
	require.NoError(t, f.err)
	requests := f.model.requests()
	require.Len(t, requests, 6)
	for i := 1; i < len(requests); i++ {
		earlier, later := marshalled(t, requests[i-1].Messages), marshalled(t, requests[i].Messages)
		require.Equal(t, earlier, later[:len(earlier)], "request %d starts with request %d, byte for byte", i+1, i)
		require.Equal(t, requests[i-1].Tools, requests[i].Tools)
	}
}

func TestAboveItOldToolResultsBecomeOneLine(t *testing.T) {
	f := run(t, options{limits: compacting(1), window: 100000}, investigating)
	require.NoError(t, f.err)
	requests := f.model.requests()
	require.Len(t, requests, 6)

	var queried struct {
		Records []struct {
			ID    string `json:"id"`
			Total int    `json:"total"`
		} `json:"records"`
	}
	require.NoError(t, json.Unmarshal([]byte(requests[1].toolResults()[0]), &queried))
	require.Equal(t, evPresence, queried.Records[0].ID)

	results := requests[5].toolResults()
	require.Len(t, results, 5)
	require.Equal(t, fmt.Sprintf("[%s: %s, %d tokens in the ledger. Call read_evidence with id %s if you need it.]",
		evPresence, queryEvidence, (queried.Records[0].Total+3)/4, evPresence), results[0])
	require.Contains(t, results[1], searchEvidence, "a result that names no entry of its own names its tool")
	require.Contains(t, results[1], "again")
	require.NotContains(t, results[1], "\n")
	require.True(t, strings.HasPrefix(results[1], "["))
	for i, whole := range results[2:] {
		require.Equal(t, requests[i+3].toolResults()[i+2], whole, "the last three stay whole")
		require.False(t, strings.HasPrefix(whole, "["))
	}

	// Only the tool results change: the prompt, the case and the assistant's messages stay as they were.
	assistant := func(r request) []message {
		return slices.DeleteFunc(slices.Clone(r.Messages), func(m message) bool { return m.Role == "tool" })
	}
	require.Equal(t, marshalled(t, assistant(requests[4])), marshalled(t, assistant(requests[5]))[:len(assistant(requests[4]))])
	require.Equal(t, marshalled(t, requests[0].Messages[:2]), marshalled(t, requests[5].Messages[:2]))
}

func TestTheLedgerKeepsWhatCompactionRemoved(t *testing.T) {
	f := run(t, options{limits: compacting(1), window: 100000}, investigating)
	require.NoError(t, f.err)
	require.True(t, strings.HasPrefix(f.model.requests()[5].toolResults()[0], "["+evPresence+":"))

	var data json.RawMessage
	for _, r := range mcpservertest.Default().Records {
		if r.Type == mcpservertest.PresenceType {
			data = r.Data
		}
	}
	i := slices.IndexFunc(f.entries(t), func(e ledger.Entry) bool { return e.ID == evPresence })
	require.GreaterOrEqual(t, i, 0)
	require.JSONEq(t, string(data), string(f.entries(t)[i].Output), "the ledger holds the record whole")
}

func TestZeroTurnsCompactionOff(t *testing.T) {
	f := run(t, options{limits: compacting(0), window: 100000}, investigating)
	require.NoError(t, f.err)
	for i, r := range f.model.requests() {
		for _, result := range r.toolResults() {
			require.False(t, strings.HasPrefix(result, "["), "request %d: %s", i+1, result)
		}
	}
}
