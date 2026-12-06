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

package a2a

import (
	"context"
	"errors"
	"iter"
	"net/http"
	"strings"
	"sync"

	core "github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2asrv"
	"github.com/modelcontextprotocol/go-sdk/auth"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/prompt"
)

// NewHandler serves A2A for vexplain's runner: it starts run for each message, and reports the task done when run
// returns. It takes a request only from the caller allow, whose token verify reviews, and serves its agent card, which
// names publicURL, to anyone. verify's error wraps auth.ErrInvalidToken for a token that isn't valid; any other error
// says that the review couldn't run.
//
// Its tasks are in the SDK's store in memory: a restarted runner knows none of them, which the triage controller reads
// as StateUnknown, and hands the case out again.
func NewHandler(run func(ctx context.Context, handle, mcpURL string) error,
	verify func(ctx context.Context, token string) (identity.Caller, error), allow string, publicURL string) http.Handler {
	card := &core.AgentCard{
		Name:                "vexplain-agent",
		Description:         "vexplain's runner: it investigates one vexplain case through the MCP server that the message names.",
		Version:             prompt.ContractVersion,
		SupportedInterfaces: []*core.AgentInterface{core.NewAgentInterface(publicURL, core.TransportProtocolJSONRPC)},
		DefaultInputModes:   []string{"text/plain", "application/json"},
		DefaultOutputModes:  []string{"text/plain"},
		Skills: []core.AgentSkill{{ID: "investigate", Name: "Investigate a case",
			Description: "Investigates the vexplain case that the message names, and submits its outcome to vexplain-mcp.",
			Tags:        []string{"vexplain"}}},
	}
	// The card says that the runner neither streams nor pushes, and the enforcer refuses a request for either: a
	// stream would pass by the join of a running case.
	enforcer, err := a2asrv.NewAgentCardEnforcer(card)
	if err != nil {
		panic(err) // the card above is fixed
	}
	s := &server{run: run, running: map[string]core.TaskID{}}
	// shortcut: the SDK's store in memory keeps every task until the process restarts, one per case handed out; move
	// to a store that forgets ended tasks, or one that the replicas share, once the runner runs for long or on more
	// than one replica.
	s.RequestHandler = a2asrv.NewHandler(s, a2asrv.WithCallInterceptors(enforcer))

	mux := http.NewServeMux()
	mux.Handle(a2asrv.WellKnownAgentCardPath, a2asrv.NewStaticAgentCardHandler(card))
	mux.Handle("/", authorized(verify, allow, a2asrv.NewJSONRPCHandler(s)))
	return mux
}

// authorized passes on a request whose bearer token verify finds to be the caller allow's. No token reaches a log or an
// answer.
func authorized(verify func(ctx context.Context, token string) (identity.Caller, error), allow string,
	next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !found || token == "" {
			http.Error(w, "a ServiceAccount token for the audience "+identity.AudienceAgent+" is required",
				http.StatusUnauthorized)
			return
		}
		caller, err := verify(r.Context(), token)
		switch {
		case errors.Is(err, auth.ErrInvalidToken):
			logf.FromContext(r.Context()).Info("Refused a request whose token is not valid", "reason", err.Error())
			http.Error(w, "the token is not valid", http.StatusUnauthorized)
			return
		case err != nil:
			// The review couldn't run, which says nothing of the token: the caller may try again.
			logf.FromContext(r.Context()).Error(err, "Could not review the token of a request")
			http.Error(w, "the token can't be reviewed now", http.StatusServiceUnavailable)
			return
		}
		if caller.Name != allow {
			logf.FromContext(r.Context()).Info("Refused a request of a caller that may not hand out cases",
				"caller", caller.Name)
			http.Error(w, "the caller may not hand out cases", http.StatusForbidden)
			return
		}
		// The SDK keeps a request's headers with its task, and the token has served its purpose.
		r.Header.Del("Authorization")
		next.ServeHTTP(w, r)
	})
}

// server is the SDK's request handler, which serves the tasks, and the executor that runs a case for each.
type server struct {
	a2asrv.RequestHandler
	run func(ctx context.Context, handle, mcpURL string) error
	// sends lets one message in at a time, so that a message finds the task of a case that one before it started.
	sends sync.Mutex
	// mu guards running, the task of each case whose run hasn't returned.
	mu      sync.Mutex
	running map[string]core.TaskID
}

// SendMessage starts a task for the case that the message names, or answers with the task of that case's run if one
// is running. vexplain's runner answers at once, whatever the caller asked, so a message waits for the one before it
// only until that one has its task.
func (s *server) SendMessage(ctx context.Context, req *core.SendMessageRequest) (core.SendMessageResult, error) {
	s.sends.Lock()
	defer s.sends.Unlock()
	if h, found := handoutOf(req.Message); found {
		s.mu.Lock()
		taskID, running := s.running[h.Case]
		s.mu.Unlock()
		if running {
			return s.GetTask(ctx, &core.GetTaskRequest{ID: taskID})
		}
	}
	immediate := *req
	immediate.Config = &core.SendMessageConfig{}
	if req.Config != nil {
		*immediate.Config = *req.Config
	}
	immediate.Config.ReturnImmediately = true
	return s.RequestHandler.SendMessage(ctx, &immediate)
}

// Execute runs the case that the message names, and ends its task completed when the run returns with no error, and
// failed when it returns one. A message that names no case is rejected. The run's context ends when the task is
// cancelled, and its error then says nothing more.
func (s *server) Execute(ctx context.Context, execCtx *a2asrv.ExecutorContext) iter.Seq2[core.Event, error] {
	return func(yield func(core.Event, error) bool) {
		h, found := handoutOf(execCtx.Message)
		if found {
			// The case is running before its task is answered, so that the next message finds it.
			s.mu.Lock()
			s.running[h.Case] = execCtx.TaskID
			s.mu.Unlock()
			defer func() {
				s.mu.Lock()
				delete(s.running, h.Case)
				s.mu.Unlock()
			}()
		}
		if execCtx.StoredTask == nil && !yield(core.NewSubmittedTask(execCtx, execCtx.Message), nil) {
			return
		}
		if !found {
			yield(core.NewStatusUpdateEvent(execCtx, core.TaskStateRejected,
				says(execCtx, "The message names no case: it holds no data part with a case and the MCP server's URL.")), nil)
			return
		}
		if !yield(core.NewStatusUpdateEvent(execCtx, core.TaskStateWorking, nil), nil) {
			return
		}
		err := s.run(ctx, h.Case, h.MCPURL)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			yield(core.NewStatusUpdateEvent(execCtx, core.TaskStateFailed, says(execCtx, err.Error())), nil)
			return
		}
		yield(core.NewStatusUpdateEvent(execCtx, core.TaskStateCompleted,
			says(execCtx, "The run has ended with its submission to vexplain-mcp.")), nil)
	}
}

// Cancel ends the task canceled, which ends the context of its run.
func (s *server) Cancel(_ context.Context, execCtx *a2asrv.ExecutorContext) iter.Seq2[core.Event, error] {
	return func(yield func(core.Event, error) bool) {
		yield(core.NewStatusUpdateEvent(execCtx, core.TaskStateCanceled, nil), nil)
	}
}

// says returns the agent's message of text, for the status of the task.
func says(task core.TaskInfoProvider, text string) *core.Message {
	return core.NewMessageForTask(core.MessageRoleAgent, task, core.NewTextPart(text))
}
