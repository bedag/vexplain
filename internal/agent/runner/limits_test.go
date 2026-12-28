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
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// ownMessage is the message of the runner's own no verdict at a limit.
func ownMessage(limit string) string {
	return fmt.Sprintf("The run ended at %s before the agent could say what it had established.", limit)
}

// steps returns limits of n steps, and the defaults otherwise.
func steps(n int32) *configv1alpha1.AgentLimits {
	return &configv1alpha1.AgentLimits{MaxSteps: ptr.To(n)}
}

func TestAtTheStepLimitOneLastCallOffersOnlyNoVerdict(t *testing.T) {
	f := run(t, options{limits: steps(5)}, func(n int, r request) answer {
		if isLast(r) {
			// The model names a reason of its own, which the runner replaces with the limit.
			args := map[string]any{argReason: "ValidatorRejected"}
			maps.Copy(args, gaveUp)
			return call(submitNoVerdict, args)
		}
		return call(searchEvidence, searching(fmt.Sprint("library ", n)))
	})
	s := f.noVerdict(t, "MaxSteps")

	requests := f.model.requests()
	require.Len(t, requests, 6, "maxSteps calls, then the last one")
	last := requests[5]
	require.Equal(t, []string{submitNoVerdict}, last.toolNames(), "the last call offers no verdict alone")
	require.Equal(t, "required", last.ToolChoice)
	require.Equal(t, 4000, last.MaxTokens, "it answers from reservedTokens")
	require.Contains(t, last.last(), "MaxSteps")
	// As compaction does: the last keepRecentToolResults stay whole, the older ones are stubs.
	results := last.toolResults()
	require.Len(t, results, 5)
	for _, stub := range results[:2] {
		require.True(t, strings.HasPrefix(stub, "[") && !strings.Contains(stub, "\n"), "a one-line stub: %s", stub)
	}
	for _, whole := range results[2:] {
		require.JSONEq(t, `{"matches":[],"total":0}`, whole, "the last three stay whole")
	}
	require.Equal(t, gaveUp[argMessage], s.NoVerdict.Message, "the model's arguments are sent on")
	require.Equal(t, int32(5), s.Usage.Steps)
	require.Equal(t, int64(60), s.Usage.InputTokens, "the last call's tokens count too")
}

// The model's last call ends 15 seconds before the gate closes, and those seconds are the submissions' alone: a last
// call that hangs still leaves the runner time to submit no verdict itself.
func TestTheLastCallLeavesTimeForTheSubmissions(t *testing.T) {
	for name, tc := range map[string]struct {
		limits *configv1alpha1.AgentLimits
		// before moves the runner's clock in the first step, and during in the last call.
		before, during time.Duration
		reason         string
	}{
		// The runner's deadline is 870 seconds after the hand-out, the last call's end 885, the gate's 900.
		"at Timeout":                        {before: 880 * time.Second, during: 10 * time.Second, reason: "Timeout"},
		"at MaxSteps close to the deadline": {limits: steps(1), before: 865 * time.Second, during: 22 * time.Second, reason: "MaxSteps"},
	} {
		t.Run(name, func(t *testing.T) {
			clock := clocktesting.NewFakeClock(mcpservertest.Start)
			start := time.Now()
			f := run(t, options{clock: clock, limits: tc.limits}, func(n int, r request) answer {
				if isLast(r) {
					// The model thinks on past the last call's end, and would long past the gate's.
					clock.Step(tc.during)
					return answer{delay: 20 * time.Second, text: "still thinking"}
				}
				if n == 1 {
					clock.Step(tc.before)
				}
				return call(queryEvidence, presence)
			})
			require.Less(t, time.Since(start), 10*time.Second, "the last call ends at its own end")
			s := f.noVerdict(t, tc.reason)
			require.Equal(t, ownMessage(tc.reason), s.NoVerdict.Message)
		})
	}
}

// A runner without a clock of its own runs on the real one.
func TestARunnerWithoutAClockRunsOnTheRealOne(t *testing.T) {
	f := run(t, options{realClock: true}, func(int, request) answer { return call(submitNoVerdict, gaveUp) })
	require.NoError(t, f.err)
	require.Equal(t, "GaveUp", f.submission(t).NoVerdict.Reason)
}

// An endpoint that reports no usage is counted by the estimate of what it read and wrote, so that maxTokens holds for
// every endpoint.
func TestMaxTokensHoldsForAnEndpointThatReportsNoUsage(t *testing.T) {
	limits := &configv1alpha1.AgentLimits{MaxTokens: ptr.To(int32(30000)), ReservedTokens: ptr.To(int32(500))}
	f := run(t, options{limits: limits}, func(n int, r request) answer {
		a := call(searchEvidence, searching(fmt.Sprint("library ", n)))
		if isLast(r) {
			a = call(submitNoVerdict, gaveUp)
		}
		a.noUsage = true
		return a
	})
	s := f.noVerdict(t, "MaxTokens")
	require.Less(t, int(s.Usage.Steps), 15)
	read := 0
	for _, r := range f.model.requests() {
		read += (r.size + 3) / 4
	}
	require.LessOrEqual(t, read, 30000+30000/10, "what the endpoint read stays within maxTokens")
}

func TestWhenTheLastCallFailsTheRunnerSubmitsItself(t *testing.T) {
	for name, last := range map[string]answer{
		"an error of the endpoint": {status: http.StatusInternalServerError},
		"a submission that the schema refuses": call(submitNoVerdict,
			map[string]any{argMessage: strings.Repeat("x", 300)}),
		"a claim of no entry": call(submitNoVerdict, map[string]any{argMessage: "Nothing settles it.",
			"claims": []any{map[string]any{"text": "A record says so.", "evidenceIDs": []string{"ev-99"}}}}),
		"another tool":       call(searchEvidence, searching("lib")),
		"arguments not JSON": {calls: [][2]string{{submitNoVerdict, `{"message": `}}},
	} {
		t.Run(name, func(t *testing.T) {
			f := run(t, options{limits: steps(2)}, func(_ int, r request) answer {
				if isLast(r) {
					return last
				}
				return call(queryEvidence, presence)
			})
			s := f.noVerdict(t, "MaxSteps")
			require.Equal(t, ownMessage("MaxSteps"), s.NoVerdict.Message)
			require.LessOrEqual(t, len(s.NoVerdict.Message), 256, "it fits the schema of no verdict")
			require.Len(t, f.model.requests(), 3, "the last call is made once")
		})
	}
}

func TestWhenTheLastCallReturnsProseTheRunnerSubmitsItself(t *testing.T) {
	const prose = "Everything checks out: Pass."
	f := run(t, options{limits: steps(1)}, func(_ int, r request) answer {
		if isLast(r) {
			return answer{text: prose}
		}
		return call(queryEvidence, presence)
	})
	s := f.noVerdict(t, "MaxSteps")
	require.Equal(t, ownMessage("MaxSteps"), s.NoVerdict.Message)
	require.Empty(t, s.NoVerdict.Claims)
	for _, e := range f.entries(t) {
		require.NotContains(t, string(e.Output), "checks out", "the prose is in no entry")
	}
}

// The least timeout that a profile takes, 30 seconds, still leaves the loop time to work: the runner stops a quarter of
// the timeout before the gate closes when that is less than 30 seconds.
func TestTheLeastTimeoutLeavesTheLoopTimeToWork(t *testing.T) {
	f := run(t, options{limits: &configv1alpha1.AgentLimits{TimeoutSeconds: ptr.To(int32(30))}},
		func(int, request) answer { return call(submitNoVerdict, gaveUp) })
	require.NoError(t, f.err)
	require.NotNil(t, f.submission(t).NoVerdict)
	require.False(t, isLast(f.model.requests()[0]), "the first request is the loop's, not the last call at a limit")
}

func TestTheTokenBudgetAndTheTimeoutAreLimitsToo(t *testing.T) {
	t.Run("maxTokens", func(t *testing.T) {
		limits := &configv1alpha1.AgentLimits{MaxTokens: ptr.To(int32(20000)), ReservedTokens: ptr.To(int32(500))}
		f := run(t, options{limits: limits}, func(n int, r request) answer {
			a := call(searchEvidence, searching(fmt.Sprint("library ", n)))
			if isLast(r) {
				a = call(submitNoVerdict, gaveUp)
			}
			a.measured, a.completion = true, 50
			return a
		})
		s := f.noVerdict(t, "MaxTokens")
		require.Less(t, int(s.Usage.Steps), 15)
		require.Positive(t, s.Usage.Steps)
		require.LessOrEqual(t, s.Usage.InputTokens+s.Usage.OutputTokens, int64(20000),
			"the steps and the last call stay within maxTokens")
		requests := f.model.requests()
		require.Equal(t, 500, requests[len(requests)-1].MaxTokens)
	})

	t.Run("timeoutSeconds", func(t *testing.T) {
		clock := clocktesting.NewFakeClock(mcpservertest.Start)
		start := time.Now()
		f := run(t, options{clock: clock}, func(n int, r request) answer {
			switch {
			case isLast(r):
				return call(submitNoVerdict, gaveUp)
			case n == 2:
				// Past the runner's deadline, 30 seconds before the gate's, while the model still thinks.
				clock.Step(880 * time.Second)
				return answer{delay: 5 * time.Second, text: "too late"}
			}
			return call(queryEvidence, presence)
		})
		require.Less(t, time.Since(start), 5*time.Second, "the run ends at its deadline, not the request's")
		f.noVerdict(t, "Timeout")
		require.Len(t, f.model.requests(), 3, "the last call comes after the deadline")
	})

	// A case that reached its runner late has less time left than the profile's timeout from the runner's start.
	t.Run("a hand-out that arrived late", func(t *testing.T) {
		clock := clocktesting.NewFakeClock(mcpservertest.Start)
		handedOut := func(s *mcpservertest.Setup) {
			s.Assessment.Status.StartTime = ptr.To(metav1.NewTime(mcpservertest.Start.Add(-10 * time.Minute)))
		}
		f := run(t, options{clock: clock, prepare: []func(*mcpservertest.Setup){handedOut}}, func(n int, r request) answer {
			switch {
			case isLast(r):
				return call(submitNoVerdict, gaveUp)
			case n == 2:
				clock.Step(4*time.Minute + 40*time.Second)
				return answer{delay: 5 * time.Second, text: "too late"}
			}
			return call(queryEvidence, presence)
		})
		f.noVerdict(t, "Timeout")
		require.Len(t, f.model.requests(), 3)
	})
}

// A request that, with reservedTokens, would no longer fit the model's context window isn't made.
func TestTheContextWindowIsALimitToo(t *testing.T) {
	const window, reserved = 20000, 500
	limits := &configv1alpha1.AgentLimits{ReservedTokens: ptr.To(int32(reserved)),
		Compaction: &configv1alpha1.AgentCompaction{TriggerPercent: ptr.To(int32(0))}}
	f := run(t, options{limits: limits, window: window, prepare: []func(*mcpservertest.Setup){withSBOM(1000)}},
		func(n int, r request) answer {
			if isLast(r) {
				return call(submitNoVerdict, gaveUp)
			}
			// Each step reads a page of the SBOM, which fills the context.
			return call(readEvidence, map[string]any{"id": evSBOM, "offset": 16000 * (n - 1)})
		})
	s := f.noVerdict(t, "ContextLimit")
	require.Less(t, int(s.Usage.Steps), 15)
	require.Positive(t, s.Usage.Steps)
	for i, r := range f.model.requests() {
		require.LessOrEqual(t, (r.size+3)/4+reserved, window+window/10, "request %d fits the window, with the reserve", i+1)
	}
	// The last call keeps fewer results whole than keepRecentToolResults, since they wouldn't fit.
	requests := f.model.requests()
	last := requests[len(requests)-1]
	require.True(t, isLast(last))
	require.LessOrEqual(t, len(last.toolResults()), 3)
	require.True(t, strings.HasPrefix(last.toolResults()[0], "[A result of "+readEvidence), "the oldest result is a stub")
}

func TestAModelErrorThatStaysEndsWithModelError(t *testing.T) {
	// stepRetries moves the clock on whenever the runner waits to try again: the run's deadline is one waiter, and a
	// wait for a retry is another.
	stepRetries := func(t *testing.T, clock *clocktesting.FakeClock) {
		done := make(chan struct{})
		t.Cleanup(func() { close(done) })
		go func() {
			for {
				select {
				case <-done:
					return
				case <-time.After(time.Millisecond):
				}
				if clock.Waiters() >= 2 {
					clock.Step(time.Minute)
				}
			}
		}()
	}

	t.Run("an error that stays", func(t *testing.T) {
		clock := clocktesting.NewFakeClock(mcpservertest.Start)
		stepRetries(t, clock)
		f := run(t, options{clock: clock}, func(int, request) answer { return answer{status: http.StatusBadGateway} })
		s := f.noVerdict(t, "ModelError")
		require.Equal(t, ownMessage("ModelError"), s.NoVerdict.Message)
		requests := f.model.requests()
		require.Len(t, requests, 4, "three tries, then the last call")
		require.True(t, isLast(requests[3]))
	})

	t.Run("an error that a retry cures", func(t *testing.T) {
		clock := clocktesting.NewFakeClock(mcpservertest.Start)
		stepRetries(t, clock)
		f := run(t, options{clock: clock}, func(n int, _ request) answer {
			if n == 1 {
				return answer{status: http.StatusServiceUnavailable}
			}
			return call(submitProposal, fail)
		})
		require.NoError(t, f.err)
		require.NotNil(t, f.submission(t).Proposal)
		require.Len(t, f.model.requests(), 2)
	})
}
