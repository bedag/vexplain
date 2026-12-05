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
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// everyToolRefuses calls each case tool with the handle as caller, and requires a tool error that holds each of the
// reason's words, and a ledger that gained nothing.
func everyToolRefuses(t *testing.T, s *mcpservertest.Served, caller, handle string, reason ...string) {
	t.Helper()
	before := len(entries(t, s))
	session := s.Session(t, caller)
	for _, tool := range caseTools {
		text := refused(t, session, tool, arguments(handle)[tool])
		for _, word := range reason {
			require.Contains(t, text, word, tool)
		}
	}
	require.Len(t, entries(t, s), before)
}

func TestOnlyARunnerGetsTheCaseTools(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) { c.Objects = append(c.Objects, external("foreign")) })
	for _, runner := range []string{mcpservertest.BuiltinRunner, foreignRunner} {
		listed, err := s.Session(t, runner).ListTools(t.Context(), nil)
		require.NoError(t, err)
		var names []string
		for _, tool := range listed.Tools {
			names = append(names, tool.Name)
			schema, isObject := tool.InputSchema.(map[string]any)
			require.True(t, isObject, tool.Name)
			require.Equal(t, argCase, schema["required"].([]any)[0], "%s names its case first", tool.Name)
			require.Contains(t, schema["properties"], argCase, tool.Name)
		}
		require.ElementsMatch(t, caseTools, names, runner)
	}

	listed, err := s.Session(t, "system:serviceaccount:team-a:someone").ListTools(t.Context(), nil)
	require.NoError(t, err)
	require.Empty(t, listed.Tools, "a caller that is no runner gets no tool")
}

func TestACallOfAnEarlierAttemptIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) { c.Assessment.Status.Attempt = ptr.To(int32(2)) })
	earlier := cases.Handle(s.Assessment.Name, 1)
	everyToolRefuses(t, s, mcpservertest.BuiltinRunner, earlier, "attempt 1", "attempt 2")

	for _, attempt := range []int32{1, 2} {
		got, err := s.Ledger.Entries(t.Context(), s.Assessment.Name, attempt)
		require.NoError(t, err)
		require.Empty(t, got, "attempt %d", attempt)
	}
}

func TestACallForAnotherRunnersCaseIsRefused(t *testing.T) {
	t.Run("a foreign agent calls for a case of vexplain's runner", func(t *testing.T) {
		s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) { c.Objects = append(c.Objects, external("foreign")) })
		everyToolRefuses(t, s, foreignRunner, s.Handle, "runner")
	})
	t.Run("vexplain's runner calls for a case of a foreign agent", func(t *testing.T) {
		s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) { c.Profile.Spec = external("default").Spec })
		everyToolRefuses(t, s, mcpservertest.BuiltinRunner, s.Handle, "runner")

		readCase(t, s, s.Session(t, foreignRunner))
	})
}

func TestACallAfterTheDeadlineIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t) // the profile's timeoutSeconds is the default, 900
	s.Clock.SetTime(mcpservertest.Start.Add(900 * time.Second))
	readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))

	s.Clock.SetTime(mcpservertest.Start.Add(901 * time.Second))
	everyToolRefuses(t, s, mcpservertest.BuiltinRunner, s.Handle, "deadline")
}

func TestACallForARunWithoutAStartIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) { c.Assessment.Status.StartTime = nil })
	everyToolRefuses(t, s, mcpservertest.BuiltinRunner, s.Handle, "deadline")
}

func TestACallAfterTheSubmissionIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	require.Equal(t, map[string]any{"ended": true}, answer(t, session, submitNoVerdict, arguments(s.Handle)[submitNoVerdict]))

	everyToolRefuses(t, s, mcpservertest.BuiltinRunner, s.Handle, "ended")
}

func TestACallWhileTheAgentIsDisabledIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t)
	s.Disabled.Store(true)
	everyToolRefuses(t, s, mcpservertest.BuiltinRunner, s.Handle, "disabled")
}

func TestACallForACaseThatIsNotRunningIsRefused(t *testing.T) {
	for _, reason := range []string{triagev1alpha1.ReasonQueued, triagev1alpha1.ReasonJudged} {
		t.Run(reason, func(t *testing.T) {
			s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) { c.Assessment.Status.Conditions[0].Reason = reason })
			everyToolRefuses(t, s, mcpservertest.BuiltinRunner, s.Handle, "running")
		})
	}
	t.Run("no condition", func(t *testing.T) {
		s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) { c.Assessment.Status.Conditions = []metav1.Condition{} })
		everyToolRefuses(t, s, mcpservertest.BuiltinRunner, s.Handle, "running")
	})
}

func TestACallForACaseThatDoesNotExistIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t)
	everyToolRefuses(t, s, mcpservertest.BuiltinRunner, cases.Handle("container-cves-0000", 1), "no case")
}

func TestATokenForAnotherAudienceGetsNoTools(t *testing.T) {
	s := mcpservertest.Serve(t)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for name, authorization := range map[string]string{
		"a token that the verifier refuses": "Bearer " + strings.Repeat("0", 32),
		"no token":                          "",
	} {
		t.Run(name, func(t *testing.T) {
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.URL, strings.NewReader(body))
			require.NoError(t, err)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Accept", "application/json, text/event-stream")
			if authorization != "" {
				request.Header.Set("Authorization", authorization)
			}
			response, err := s.HTTP.Do(request)
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			require.Equal(t, http.StatusUnauthorized, response.StatusCode)
		})
	}
}

func TestAHandleThatIsGarbageIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t)
	for _, handle := range []string{"../x", "", strings.Repeat("a", 2000), s.Assessment.Name, s.Handle + ".1", s.Assessment.Name + ".01"} {
		everyToolRefuses(t, s, mcpservertest.BuiltinRunner, handle)
	}
}
