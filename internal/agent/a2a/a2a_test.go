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

package a2a_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	core "github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2aclient"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/internal/agent/a2a"
	"github.com/bedag/vexplain/internal/agent/identity"
)

const (
	handle   = "container-cves-3f9c8a12.1"
	mcpURL   = "https://vexplain-mcp.vexplain-system.svc/mcp"
	audience = "vexplain-agent"
	// manager is the caller that the server takes messages from.
	manager = "system:serviceaccount:vexplain-system:vexplain-controller-manager"
	// within bounds how long a test waits for something that must happen.
	within = 10 * time.Second
)

// tokenFor returns a client's token function that gives token for the audience, and fails for any other.
func tokenFor(token string) func(context.Context, string) (string, error) {
	return func(_ context.Context, got string) (string, error) {
		if got != audience {
			return "", errors.New("no token for that audience")
		}
		return token, nil
	}
}

// rootsOf returns a pool that holds the certificate of the test server alone.
func rootsOf(server *httptest.Server) *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return roots
}

// tlsTrusting is a client's TLS configuration that trusts roots alone.
func tlsTrusting(roots *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
}

// received is a JSON-RPC request as the stand-in agent got it.
type received struct {
	header http.Header
	body   string
	method string
	params map[string]any
}

// standIn is an agent that answers each method as its test says, and records what it got.
type standIn struct {
	server *httptest.Server
	mu     sync.Mutex
	got    []received
	// answer returns the result of a request, or a JSON-RPC error code. It may hold the call.
	answer func(r *http.Request, method string, params map[string]any) (any, int)
}

func startStandIn(t *testing.T, answer func(*http.Request, string, map[string]any) (any, int)) *standIn {
	t.Helper()
	s := &standIn{answer: answer}
	s.server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.server.Close)
	return s
}

func (s *standIn) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var request struct {
		ID     any            `json:"id"`
		Method string         `json:"method"`
		Params map[string]any `json:"params"`
	}
	_ = json.Unmarshal(body, &request)
	s.mu.Lock()
	s.got = append(s.got, received{header: r.Header.Clone(), body: string(body), method: request.Method,
		params: request.Params})
	s.mu.Unlock()

	result, code := s.answer(r, request.Method, request.Params)
	response := map[string]any{"jsonrpc": "2.0", "id": request.ID}
	if code != 0 {
		response["error"] = map[string]any{"code": code, "message": "refused"}
	} else {
		response["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(response)
}

func (s *standIn) received() []received {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]received(nil), s.got...)
}

func (s *standIn) target() a2a.Target { return a2a.Target{URL: s.server.URL, Audience: audience} }

// taskIn returns the answer to SendMessage with a task of the state.
func taskIn(id string, state core.TaskState) any {
	return core.StreamResponse{Event: &core.Task{ID: core.TaskID(id), ContextID: handle,
		Status: core.TaskStatus{State: state}}}
}

// atOnce answers every message at once with a working task.
func atOnce(_ *http.Request, _ string, _ map[string]any) (any, int) {
	return taskIn("task-1", core.TaskStateWorking), 0
}

func TestTheMessageNamesTheCaseInTextAndInData(t *testing.T) {
	agent := startStandIn(t, atOnce)
	_, _, err := a2a.NewClient(tokenFor(rand.Text()), rootsOf(agent.server)).Send(t.Context(), agent.target(), handle, mcpURL)
	require.NoError(t, err)

	got := agent.received()
	require.Len(t, got, 1)
	require.Equal(t, "SendMessage", got[0].method)
	require.Equal(t, "1.0", got[0].header.Get("A2A-Version"))
	message, _ := got[0].params["message"].(map[string]any)
	require.Equal(t, "ROLE_USER", message["role"])
	require.Equal(t, handle, message["contextId"])
	parts, _ := message["parts"].([]any)
	require.Len(t, parts, 2)
	require.Equal(t, a2a.Text(handle, mcpURL), parts[0].(map[string]any)["text"])
	require.Equal(t, map[string]any{"case": handle, "mcpURL": mcpURL}, parts[1].(map[string]any)["data"])
	require.Equal(t, map[string]any{"returnImmediately": true}, got[0].params["configuration"])
}

func TestTheTextNamesTheCaseTheServerAndTheFirstTool(t *testing.T) {
	require.Equal(t, "Investigate vexplain case `"+handle+"`. Use the MCP server at "+mcpURL+
		": start with the tool get_case, and pass the case's name to every tool.", a2a.Text(handle, mcpURL))
}

func TestNoCredentialTravelsInTheMessage(t *testing.T) {
	token := rand.Text()
	agent := startStandIn(t, atOnce)
	_, _, err := a2a.NewClient(tokenFor(token), rootsOf(agent.server)).Send(t.Context(), agent.target(), handle, mcpURL)
	require.NoError(t, err)

	got := agent.received()
	require.Len(t, got, 1)
	require.Equal(t, "Bearer "+token, got[0].header.Get("Authorization"))
	require.NotContains(t, got[0].body, token)
}

func TestSendReturnsTheTaskOfARunnerThatAnswersAtOnce(t *testing.T) {
	agent := startStandIn(t, atOnce)
	taskID, contextID, err := a2a.NewClient(tokenFor(rand.Text()), rootsOf(agent.server)).
		Send(t.Context(), agent.target(), handle, mcpURL)
	require.NoError(t, err)
	require.Equal(t, "task-1", taskID)
	require.Equal(t, handle, contextID)
}

func TestSendBlocksOnARunnerThatHoldsTheCall(t *testing.T) {
	release := make(chan struct{})
	agent := startStandIn(t, func(r *http.Request, _ string, _ map[string]any) (any, int) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		return taskIn("task-held", core.TaskStateCompleted), 0
	})
	client := a2a.NewClient(tokenFor(rand.Text()), rootsOf(agent.server))

	type sent struct {
		taskID string
		err    error
	}
	done := make(chan sent, 1)
	go func() {
		taskID, _, err := client.Send(t.Context(), agent.target(), handle, mcpURL)
		done <- sent{taskID, err}
	}()
	select {
	case <-done:
		t.Fatal("Send returned while the runner held the call")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case got := <-done:
		require.NoError(t, got.err)
		require.Equal(t, "task-held", got.taskID)
	case <-time.After(within):
		t.Fatal("Send did not return once the runner answered")
	}

	// A cancelled context returns at once.
	held := startStandIn(t, func(r *http.Request, _ string, _ map[string]any) (any, int) {
		<-r.Context().Done()
		return nil, 0
	})
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, _, err := a2a.NewClient(tokenFor(rand.Text()), rootsOf(held.server)).Send(ctx, held.target(), handle, mcpURL)
	require.ErrorIs(t, err, context.Canceled)
	require.Less(t, time.Since(start), within)
}

// Every state of A2A is read by its name. A state that the client can't read is a failed task, which the triage
// controller cancels and hands out again rather than wait for the deadline.
func TestTaskMapsTheStates(t *testing.T) {
	// The states as the wire writes them, by task.
	states := map[string]string{
		"submitted": "TASK_STATE_SUBMITTED", "working": "TASK_STATE_WORKING",
		"input-required": "TASK_STATE_INPUT_REQUIRED", "auth-required": "TASK_STATE_AUTH_REQUIRED",
		"completed": "TASK_STATE_COMPLETED", "failed": "TASK_STATE_FAILED", "canceled": "TASK_STATE_CANCELED",
		"rejected": "TASK_STATE_REJECTED", "unspecified": "TASK_STATE_UNSPECIFIED", "unknown": "TASK_STATE_OF_A_LATER_SPEC",
	}
	agent := startStandIn(t, func(_ *http.Request, method string, params map[string]any) (any, int) {
		id, _ := params["id"].(string)
		state, known := states[id]
		if method != "GetTask" || !known {
			return nil, -32001 // task not found
		}
		return map[string]any{"id": id, "contextId": handle, "status": map[string]any{"state": state}}, 0
	})
	client := a2a.NewClient(tokenFor(rand.Text()), rootsOf(agent.server))

	for id, want := range map[string]a2a.State{
		"submitted": a2a.StateWorking, "working": a2a.StateWorking, "input-required": a2a.StateWorking,
		"auth-required": a2a.StateWorking, "completed": a2a.StateCompleted, "failed": a2a.StateFailed,
		"canceled": a2a.StateFailed, "rejected": a2a.StateFailed, "unspecified": a2a.StateFailed,
		"unknown": a2a.StateFailed, "gone": a2a.StateUnknown,
	} {
		got, err := client.Task(t.Context(), agent.target(), id)
		require.NoError(t, err, id)
		require.Equal(t, want, got, id)
	}
}

// server is vexplain's runner behind a test server, and a client that calls it as the manager.
type server struct {
	target a2a.Target
	client a2a.Client
	roots  *x509.CertPool
	// token is the manager's, and intruder that of a ServiceAccount that the cluster knows too. unreviewable is a
	// token whose review can't run.
	token, intruder, unreviewable string
}

func startServer(t *testing.T, run func(ctx context.Context, handle, mcpURL string) error) *server {
	t.Helper()
	s := &server{token: rand.Text(), intruder: rand.Text(), unreviewable: rand.Text()}
	verify := func(_ context.Context, token string) (identity.Caller, error) {
		switch token {
		case s.token:
			return identity.Caller{Name: manager}, nil
		case s.intruder:
			return identity.Caller{Name: "system:serviceaccount:team-a:intruder"}, nil
		case s.unreviewable:
			return identity.Caller{}, identity.ErrReviewFailed
		}
		return identity.Caller{}, fmt.Errorf("%w: the token is not valid", auth.ErrInvalidToken)
	}
	httpServer := httptest.NewUnstartedServer(nil)
	httpServer.Config.Handler = a2a.NewHandler(run, verify, manager, "https://vexplain-agent.vexplain-system.svc")
	httpServer.StartTLS()
	t.Cleanup(httpServer.Close)
	s.roots = rootsOf(httpServer)
	s.target = a2a.Target{URL: httpServer.URL, Audience: audience}
	s.client = a2a.NewClient(tokenFor(s.token), s.roots)
	return s
}

// awaitState waits until the task is in the state.
func (s *server) awaitState(t *testing.T, taskID string, want a2a.State) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got, err := s.client.Task(t.Context(), s.target, taskID)
		require.NoError(c, err)
		require.Equal(c, want, got)
	}, within, 20*time.Millisecond)
}

func TestTheServerRunsOneRunPerHandle(t *testing.T) {
	var runs atomic.Int32
	release := make(chan struct{})
	s := startServer(t, func(context.Context, string, string) error {
		runs.Add(1)
		<-release
		return nil
	})

	first, contextID, err := s.client.Send(t.Context(), s.target, handle, mcpURL)
	require.NoError(t, err)
	require.Equal(t, handle, contextID)
	second, _, err := s.client.Send(t.Context(), s.target, handle, mcpURL)
	require.NoError(t, err)
	require.Equal(t, first, second, "a second message for a running case joins its task")
	s.awaitState(t, first, a2a.StateWorking)
	require.EqualValues(t, 1, runs.Load())

	close(release)
	s.awaitState(t, first, a2a.StateCompleted)
	require.EqualValues(t, 1, runs.Load())
}

func TestTheServerRefusesAnotherCaller(t *testing.T) {
	var runs atomic.Int32
	s := startServer(t, func(context.Context, string, string) error {
		runs.Add(1)
		return nil
	})

	for name, token := range map[string]string{"another ServiceAccount": s.intruder, "no valid token": rand.Text()} {
		_, _, err := a2a.NewClient(tokenFor(token), s.roots).Send(t.Context(), s.target, handle, mcpURL)
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), token, name)
	}
	require.Zero(t, runs.Load())
}

// A caller learns why it was refused: its token isn't valid, it is valid and someone else's, or it couldn't be reviewed
// now, which is worth a retry. Nothing runs.
func TestTheServerAnswersEachRefusalWithItsStatus(t *testing.T) {
	var runs atomic.Int32
	s := startServer(t, func(context.Context, string, string) error {
		runs.Add(1)
		return nil
	})
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsTrusting(s.roots)}}
	for token, want := range map[string]int{
		"":             http.StatusUnauthorized,
		rand.Text():    http.StatusUnauthorized,
		s.intruder:     http.StatusForbidden,
		s.unreviewable: http.StatusServiceUnavailable,
		s.token:        http.StatusOK,
	} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.target.URL,
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"no-such-task"}}`))
		require.NoError(t, err)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("A2A-Version", "1.0")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response, err := httpClient.Do(request)
		require.NoError(t, err)
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		require.Equal(t, want, response.StatusCode, "%s", body)
		if token != "" {
			require.NotContains(t, string(body), token)
		}
	}
	require.Zero(t, runs.Load())
}

// Two messages for one case at the same time start one run, and both get its task.
func TestTwoMessagesForOneCaseAtOnceStartOneRun(t *testing.T) {
	var runs atomic.Int32
	release := make(chan struct{})
	s := startServer(t, func(context.Context, string, string) error {
		runs.Add(1)
		<-release
		return nil
	})
	defer close(release)

	start := make(chan struct{})
	tasks := make(chan string, 2)
	var sent sync.WaitGroup
	for range 2 {
		sent.Go(func() {
			<-start
			taskID, _, err := s.client.Send(t.Context(), s.target, handle, mcpURL)
			assert.NoError(t, err)
			tasks <- taskID
		})
	}
	close(start)
	sent.Wait()
	first, second := <-tasks, <-tasks
	require.NotEmpty(t, first)
	require.Equal(t, first, second)
	s.awaitState(t, first, a2a.StateWorking)
	require.EqualValues(t, 1, runs.Load())
}

func TestTheServerRejectsAMessageWithoutACase(t *testing.T) {
	var runs atomic.Int32
	s := startServer(t, func(context.Context, string, string) error {
		runs.Add(1)
		return nil
	})
	// The SDK's own client sends a message with the text part alone.
	sdk, err := a2aclient.NewFromEndpoints(t.Context(),
		[]*core.AgentInterface{core.NewAgentInterface(s.target.URL, core.TransportProtocolJSONRPC)},
		a2aclient.WithJSONRPCTransport(&http.Client{Transport: &http.Transport{TLSClientConfig: tlsTrusting(s.roots)}}))
	require.NoError(t, err)
	ctx := a2aclient.AttachServiceParams(t.Context(), a2aclient.ServiceParams{"Authorization": {"Bearer " + s.token}})
	message := core.NewMessage(core.MessageRoleUser, core.NewTextPart(a2a.Text(handle, mcpURL)))
	result, err := sdk.SendMessage(ctx, &core.SendMessageRequest{Message: message,
		Config: &core.SendMessageConfig{ReturnImmediately: true}})
	require.NoError(t, err)
	task, isTask := result.(*core.Task)
	require.True(t, isTask)

	require.EventuallyWithT(t, func(c *assert.CollectT) {
		got, err := sdk.GetTask(ctx, &core.GetTaskRequest{ID: task.ID})
		require.NoError(c, err)
		require.Equal(c, core.TaskStateRejected, got.Status.State)
	}, within, 20*time.Millisecond)
	s.awaitState(t, string(task.ID), a2a.StateFailed)
	require.Zero(t, runs.Load())
}

func TestCancellingTheTaskCancelsTheRun(t *testing.T) {
	cancelled := make(chan error, 1)
	s := startServer(t, func(ctx context.Context, _, _ string) error {
		<-ctx.Done()
		cancelled <- ctx.Err()
		return ctx.Err()
	})
	taskID, _, err := s.client.Send(t.Context(), s.target, handle, mcpURL)
	require.NoError(t, err)
	s.awaitState(t, taskID, a2a.StateWorking)

	require.NoError(t, s.client.Cancel(t.Context(), s.target, taskID))
	select {
	case err := <-cancelled:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(within):
		t.Fatal("the run's context did not end with its task")
	}
	s.awaitState(t, taskID, a2a.StateFailed)
	require.NoError(t, s.client.Cancel(t.Context(), s.target, taskID), "a task that has ended is cancelled already")
}

func TestAFailedRunIsAFailedTask(t *testing.T) {
	s := startServer(t, func(context.Context, string, string) error { return errors.New("vexplain-mcp took no submission") })
	taskID, _, err := s.client.Send(t.Context(), s.target, handle, mcpURL)
	require.NoError(t, err)
	s.awaitState(t, taskID, a2a.StateFailed)
}

func TestARunnerThatDoesntKnowTheTaskSaysSo(t *testing.T) {
	s := startServer(t, func(context.Context, string, string) error { return nil })
	got, err := s.client.Task(t.Context(), s.target, "no-such-task")
	require.NoError(t, err)
	require.Equal(t, a2a.StateUnknown, got)
}

func TestTheServerHandsTheRunTheCaseAndTheMCPServer(t *testing.T) {
	type call struct{ handle, mcpURL string }
	calls := make(chan call, 1)
	s := startServer(t, func(_ context.Context, handle, mcpURL string) error {
		calls <- call{handle, mcpURL}
		return nil
	})
	_, _, err := s.client.Send(t.Context(), s.target, handle, mcpURL)
	require.NoError(t, err)
	select {
	case got := <-calls:
		require.Equal(t, call{handle, mcpURL}, got)
	case <-time.After(within):
		t.Fatal("no run started")
	}
}

func TestTheAgentCardIsServedWithoutAToken(t *testing.T) {
	s := startServer(t, func(context.Context, string, string) error { return nil })
	response, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: tlsTrusting(s.roots)}}).
		Get(s.target.URL + "/.well-known/agent-card.json")
	require.NoError(t, err)
	defer func() { _ = response.Body.Close() }()
	require.Equal(t, http.StatusOK, response.StatusCode)
	var card core.AgentCard
	require.NoError(t, json.NewDecoder(response.Body).Decode(&card))
	require.Equal(t, "vexplain-agent", card.Name)
	require.Len(t, card.SupportedInterfaces, 1)
	require.Equal(t, "https://vexplain-agent.vexplain-system.svc", card.SupportedInterfaces[0].URL)
	require.Equal(t, core.TransportProtocolJSONRPC, card.SupportedInterfaces[0].ProtocolBinding)
	require.True(t, strings.HasPrefix(string(card.SupportedInterfaces[0].ProtocolVersion), "1."))
}
