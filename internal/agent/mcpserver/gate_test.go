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
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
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
	earlier := cases.Handle(s.Assessment.Name, s.Assessment.UID, 1)
	everyToolRefuses(t, s, mcpservertest.BuiltinRunner, earlier, "attempt 1", "attempt 2")

	for _, attempt := range []int32{1, 2} {
		got, err := s.Ledger.Entries(t.Context(), s.Assessment.Name, attempt)
		require.NoError(t, err)
		require.Empty(t, got, "attempt %d", attempt)
	}
}

// A caller learns nothing of a case that it doesn't run: not that it exists, nor how it stands. An Assessment's name
// is made of its playbook, subject and finding, so any other answer would tell a runner which subject has which open
// finding. Every such call gets one answer, whatever keeps the case from being the caller's.
func TestACallForAnotherRunnersCaseIsRefused(t *testing.T) {
	withForeign := func(c *mcpservertest.Setup) { c.Objects = append(c.Objects, external("foreign")) }
	also := func(change func(*mcpservertest.Setup)) []func(*mcpservertest.Setup) {
		return []func(*mcpservertest.Setup){withForeign, change}
	}
	own := func(s *mcpservertest.Served) string { return s.Handle }
	for name, tc := range map[string]struct {
		prepare []func(*mcpservertest.Setup)
		caller  string
		handle  func(*mcpservertest.Served) string
		disable bool
	}{
		"no such case": {caller: foreignRunner, prepare: also(func(*mcpservertest.Setup) {}),
			handle: func(s *mcpservertest.Served) string { return cases.Handle("container-cves-0000", s.Assessment.UID, 1) }},
		"no such case, for vexplain's runner": {caller: mcpservertest.BuiltinRunner,
			handle: func(s *mcpservertest.Served) string { return cases.Handle("container-cves-0000", s.Assessment.UID, 1) }},
		"a name that no object has": {caller: mcpservertest.BuiltinRunner,
			handle: func(s *mcpservertest.Served) string { return cases.Handle("Not_A/Name", s.Assessment.UID, 1) }},
		"a running case of vexplain's runner": {caller: foreignRunner, prepare: also(func(*mcpservertest.Setup) {}), handle: own},
		// A runner that a deleted Assessment was handed to holds a handle of the same name and attempt, and another UID.
		"an Assessment of the same name created again": {caller: mcpservertest.BuiltinRunner,
			handle: func(s *mcpservertest.Served) string {
				return cases.Handle(s.Assessment.Name, "0f0f0f0f-0000-4000-8000-000000000009", 1)
			}},
		"a handle without the Assessment's UID": {caller: mcpservertest.BuiltinRunner,
			handle: func(s *mcpservertest.Served) string { return s.Assessment.Name + ".1" }},
		"a case of vexplain's runner that isn't running": {caller: foreignRunner, handle: own,
			prepare: also(func(c *mcpservertest.Setup) { c.Assessment.Status.Conditions[0].Reason = triagev1alpha1.ReasonQueued })},
		"an earlier attempt of a case of vexplain's runner": {caller: foreignRunner,
			prepare: also(func(c *mcpservertest.Setup) { c.Assessment.Status.Attempt = ptr.To(int32(2)) }),
			handle:  func(s *mcpservertest.Served) string { return cases.Handle(s.Assessment.Name, s.Assessment.UID, 1) }},
		"a case of vexplain's runner without a start": {caller: foreignRunner, handle: own,
			prepare: also(func(c *mcpservertest.Setup) { c.Assessment.Status.StartTime = nil })},
		"a case of vexplain's runner while the agent is disabled": {caller: foreignRunner, handle: own, disable: true,
			prepare: also(func(*mcpservertest.Setup) {})},
		"a case of a foreign agent, for vexplain's runner": {caller: mcpservertest.BuiltinRunner, handle: own,
			prepare: []func(*mcpservertest.Setup){func(c *mcpservertest.Setup) { c.Profile.Spec = external("default").Spec }}},
		"a case that was handed to no profile": {caller: mcpservertest.BuiltinRunner, handle: own,
			prepare: []func(*mcpservertest.Setup){func(c *mcpservertest.Setup) { c.Assessment.Status.AgentProfile = nil }}},
		"a case whose profile is gone": {caller: mcpservertest.BuiltinRunner, handle: own,
			prepare: []func(*mcpservertest.Setup){func(c *mcpservertest.Setup) { c.Assessment.Status.AgentProfile = ptr.To("gone") }}},
		"a case whose profile has a runner of an unknown type": {caller: mcpservertest.BuiltinRunner, handle: own,
			prepare: []func(*mcpservertest.Setup){func(c *mcpservertest.Setup) { c.Profile.Spec.Runner.Type = "Hosted" }}},
	} {
		t.Run(name, func(t *testing.T) {
			s := mcpservertest.Serve(t, tc.prepare...)
			s.Disabled.Store(tc.disable)
			handle := tc.handle(s)
			session := s.Session(t, tc.caller)
			for _, tool := range caseTools {
				text := refused(t, session, tool, arguments(handle)[tool])
				require.Equal(t, fmt.Sprintf("no case with the handle %q is handed to the caller", handle), text, tool)
			}
			require.Empty(t, entries(t, s))
		})
	}

	t.Run("the foreign agent's own case is served to it", func(t *testing.T) {
		s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) { c.Profile.Spec = external("default").Spec })
		readCase(t, s, s.Session(t, foreignRunner))
	})
}

// noGet is the Kubernetes API of a test in which nothing may be read from it.
type noGet struct {
	client.Client
	t *testing.T
}

func (n noGet) Get(_ context.Context, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	n.t.Errorf("%s was read from the Kubernetes API", key)
	return errors.New("nothing is to be read")
}

// A name that no object can have is the caller's own text, which is never sent to the API server.
func TestAMalformedNameIsRefusedBeforeAnyRead(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Options = func(o *mcpserver.Options) {
			api := noGet{Client: o.Client, t: t}
			o.Client, o.Reader = api, api
		}
	})
	session := s.Session(t, mcpservertest.BuiltinRunner)
	for _, name := range []string{"Not_A/Name", "a..b", "-a", "a b", strings.Repeat("a", 254)} {
		handle := cases.Handle(name, s.Assessment.UID, 1)
		for _, tool := range caseTools {
			text := refused(t, session, tool, arguments(handle)[tool])
			require.Equal(t, fmt.Sprintf("no case with the handle %q is handed to the caller", handle), text, tool)
		}
	}
}

// A run belongs to the profile that it was handed out to, which the Assessment's status names: a playbook that is
// edited during a run hands the run to nobody else, and changes neither its deadline nor its limits.
func TestARunStaysWithTheProfileItWasHandedOutTo(t *testing.T) {
	short := external("foreign")
	short.Spec.Limits = &configv1alpha1.AgentLimits{TimeoutSeconds: ptr.To(int32(60))}

	t.Run("the playbook names another profile now", func(t *testing.T) {
		s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
			c.Objects = append(c.Objects, short.DeepCopy())
			c.Playbook.Spec.Triage.AgentProfileRef.Name = "foreign"
		})
		s.Clock.SetTime(mcpservertest.Start.Add(61 * time.Second))
		file := readCase(t, s, s.Session(t, mcpservertest.BuiltinRunner))
		require.InDelta(t, 900, file.Limits["timeoutSeconds"], 0)
		require.Equal(t, mcpservertest.Profile, file.ModelRef)

		text := refused(t, s.Session(t, foreignRunner), getCase, map[string]any{argCase: s.Handle})
		require.Contains(t, text, "is handed to the caller")
	})
	t.Run("the deadline is the profile's of the hand-out", func(t *testing.T) {
		s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
			c.Objects = append(c.Objects, short.DeepCopy())
			c.Assessment.Status.AgentProfile = ptr.To("foreign")
		})
		s.Clock.SetTime(mcpservertest.Start.Add(60 * time.Second))
		file := readCase(t, s, s.Session(t, foreignRunner))
		require.InDelta(t, 60, file.Limits["timeoutSeconds"], 0)
		require.Empty(t, file.ModelRef)

		s.Clock.SetTime(mcpservertest.Start.Add(61 * time.Second))
		everyToolRefuses(t, s, foreignRunner, s.Handle, "deadline")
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

// A case whose Assessment is being deleted runs no more: the triage controller deletes its ledger, and no entry may
// follow, so the gate refuses every call as for a case that isn't running, an answer that ends the run.
func TestACallForACaseThatIsBeingDeletedIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Assessment.Finalizers = []string{"triage.vexplain.bedag.ch/ledger"}
		c.Assessment.DeletionTimestamp = &metav1.Time{Time: mcpservertest.Start}
	})
	everyToolRefuses(t, s, mcpservertest.BuiltinRunner, s.Handle, "running")
	_, over := mcpserver.RunOver(fmt.Sprintf("the case %q is not running", s.Handle))
	require.True(t, over)
}

func TestACallForACaseWhosePlaybookLostItsTriageIsRefused(t *testing.T) {
	s := mcpservertest.Serve(t)
	playbook := &configv1beta1.Playbook{}
	require.NoError(t, s.Client.Get(t.Context(), client.ObjectKey{Name: mcpservertest.Playbook}, playbook))
	playbook.Spec.Triage = nil
	require.NoError(t, s.Client.Update(t.Context(), playbook))
	everyToolRefuses(t, s, mcpservertest.BuiltinRunner, s.Handle, "triage")

	require.NoError(t, s.Client.Delete(t.Context(), playbook))
	everyToolRefuses(t, s, mcpservertest.BuiltinRunner, s.Handle, "playbook")
}

// The server answers 401 to a token that its verifier refuses, and to none. That a token for another audience is one
// that the verifier refuses is identity.Review's to check, and its tests do: the verifier here is the fixture's.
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

// failingReader is a Kubernetes API whose reads of an Assessment fail.
type failingReader struct{ client.Reader }

func (failingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("the API server is unavailable")
}

// A runner stops at the gate's first word that the run can't go on, and RunOver is how it tells that word from any
// other tool error: every refusal of the gate, through every tool, except that a read failed, after which the call
// may be made again.
func TestRunOverRecognisesEveryRefusalOfTheGate(t *testing.T) {
	type state struct {
		prepare func(*mcpservertest.Setup)
		change  func(*mcpservertest.Served)
		caller  string
		handle  func(*mcpservertest.Served) string
		ended   bool
	}
	withForeign := func(c *mcpservertest.Setup) { c.Objects = append(c.Objects, external("foreign")) }
	for name, tc := range map[string]state{
		"a case that isn't the caller's": {caller: foreignRunner, prepare: withForeign},
		"no such case":                   {handle: func(s *mcpservertest.Served) string { return cases.Handle("container-cves-0000", s.Assessment.UID, 1) }},
		"a text that is no handle":       {handle: func(s *mcpservertest.Served) string { return s.Assessment.Name }},
		"the agent disabled":             {change: func(s *mcpservertest.Served) { s.Disabled.Store(true) }},
		"a case that isn't running": {prepare: func(c *mcpservertest.Setup) {
			c.Assessment.Status.Conditions[0].Reason = triagev1alpha1.ReasonQueued
		}},
		"an earlier attempt": {prepare: func(c *mcpservertest.Setup) { c.Assessment.Status.Attempt = ptr.To(int32(2)) },
			handle: func(s *mcpservertest.Served) string { return cases.Handle(s.Assessment.Name, s.Assessment.UID, 1) }},
		"a case without a start": {prepare: func(c *mcpservertest.Setup) { c.Assessment.Status.StartTime = nil }},
		"the deadline passed": {change: func(s *mcpservertest.Served) {
			s.Clock.SetTime(mcpservertest.Start.Add(901 * time.Second))
		}},
		"a playbook without triage": {change: func(s *mcpservertest.Served) {
			playbook := &configv1beta1.Playbook{}
			require.NoError(t, s.Client.Get(t.Context(), client.ObjectKey{Name: mcpservertest.Playbook}, playbook))
			playbook.Spec.Triage = nil
			require.NoError(t, s.Client.Update(t.Context(), playbook))
		}},
		"a playbook that is gone": {change: func(s *mcpservertest.Served) {
			require.NoError(t, s.Client.Delete(t.Context(),
				&configv1beta1.Playbook{ObjectMeta: metav1.ObjectMeta{Name: mcpservertest.Playbook}}))
		}},
		"the run ended": {ended: true, change: func(s *mcpservertest.Served) {
			_, isError := call(t, s.Session(t, mcpservertest.BuiltinRunner), submitNoVerdict, arguments(s.Handle)[submitNoVerdict])
			require.False(t, isError)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			prepare := []func(*mcpservertest.Setup){forwarding(fetching())}
			if tc.prepare != nil {
				prepare = append(prepare, tc.prepare)
			}
			s := mcpservertest.Serve(t, prepare...)
			if tc.change != nil {
				tc.change(s)
			}
			handle := s.Handle
			if tc.handle != nil {
				handle = tc.handle(s)
			}
			session := s.Session(t, cmp.Or(tc.caller, mcpservertest.BuiltinRunner))
			args := arguments(handle)
			args[fetchTool] = fetch(handle, "https://security.example/CVE-2026-0001")
			for _, tool := range append(slices.Clone(caseTools), fetchTool) {
				text := refused(t, session, tool, args[tool])
				ended, over := mcpserver.RunOver(text)
				require.True(t, over, "%s: %s", tool, text)
				require.Equal(t, tc.ended, ended, "%s: %s", tool, text)
			}
		})
	}

	t.Run("a read that failed", func(t *testing.T) {
		s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
			c.Options = func(o *mcpserver.Options) { o.Forwarder, o.Reader = fetching(), failingReader{o.Reader} }
		})
		session := s.Session(t, mcpservertest.BuiltinRunner)
		args := arguments(s.Handle)
		args[fetchTool] = fetch(s.Handle, "https://security.example/CVE-2026-0001")
		for _, tool := range append(slices.Clone(caseTools), fetchTool) {
			text := refused(t, session, tool, args[tool])
			require.Contains(t, text, "try again", tool)
			ended, over := mcpserver.RunOver(text)
			require.False(t, over || ended, "%s: %s", tool, text)
		}
	})

	t.Run("a tool's own refusal", func(t *testing.T) {
		s := mcpservertest.Serve(t)
		text := refused(t, s.Session(t, mcpservertest.BuiltinRunner), queryEvidence,
			map[string]any{argCase: s.Handle, argType: "ch.bedag.vexplain.unnamed.v1alpha1"})
		ended, over := mcpserver.RunOver(text)
		require.False(t, over || ended, text)
	})
}
