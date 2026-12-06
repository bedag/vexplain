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

package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"k8s.io/utils/clock"

	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/agent/prompt"
	"github.com/bedag/vexplain/internal/llm"
)

// The limits that end a run, as the reasons of its no verdict.
const (
	limitMaxSteps     = string(triagev1alpha1.NoVerdictMaxSteps)
	limitMaxTokens    = string(triagev1alpha1.NoVerdictMaxTokens)
	limitTimeout      = string(triagev1alpha1.NoVerdictTimeout)
	limitContextLimit = string(triagev1alpha1.NoVerdictContextLimit)
	limitModelError   = string(triagev1alpha1.NoVerdictModelError)
)

const (
	// maxCalls is the most tool calls of one message that the runner makes: each result goes into the next request.
	maxCalls = 8
	// modelTries is how often a request to the model is made before its error is a limit, and retryWait the wait
	// between two tries.
	modelTries = 3
	retryWait  = 30 * time.Second
)

// The texts of the last call and of the runner's own no verdict.
const (
	lastCall = "The run reached its limit %s. You can call no tool but submit_no_verdict: say in it what you " +
		"established, citing the entries' IDs, and what evidence would settle the case."
	ownNoVerdict = "The run ended at %s before the agent could say what it had established."
	// runEnded is how vexplain-mcp's gate refuses a call of a run that has its submission.
	runEnded = "has ended: it has its submission"
)

// run is one investigation of a case.
type run struct {
	clock        clock.Clock
	session      *mcp.ClientSession
	model        *llm.Client
	modelName    string
	handle       string
	limits       profile.Limits
	window       int
	tools        []llm.Tool
	deadline     time.Time
	conversation conversation
	// steps counts the model's calls in the loop, and usage what the endpoint reported for every call.
	steps int
	usage llm.Usage
}

// investigate runs the loop, and at a limit the last call.
func (r *run) investigate(ctx context.Context) error {
	limit, err := r.loop(ctx)
	if err != nil || limit == "" {
		return err
	}
	return r.last(ctx, limit)
}

// loop calls the model until a call ends the run with its submission, which returns no limit, or a limit is reached,
// which it returns. Before each step it checks that the next request leaves room within the limits for the last call.
func (r *run) loop(ctx context.Context) (string, error) {
	ctx, cancel := until(ctx, r.clock, r.deadline)
	defer cancel()
	for {
		messages := r.messages()
		next := estimate(messages, r.tools)
		switch {
		case r.steps >= r.limits.MaxSteps:
			return limitMaxSteps, nil
		case ctx.Err() != nil:
			return ended(ctx)
		case r.window > 0 && next+r.limits.ReservedTokens > r.window:
			return limitContextLimit, nil
		case r.usage.PromptTokens+r.usage.CompletionTokens+2*next+r.limits.ReservedTokens > r.limits.MaxTokens:
			return limitMaxTokens, nil
		}
		response, err := r.complete(ctx, llm.Request{Messages: messages, Tools: r.tools, ToolChoice: "auto",
			MaxTokens: prompt.StepMaxTokens})
		switch {
		case ctx.Err() != nil:
			return ended(ctx)
		case err != nil:
			return limitModelError, nil
		}
		r.steps++
		r.add(response.Usage)
		if r.answer(ctx, response.Message) {
			return "", nil
		}
	}
}

// ended returns the limit Timeout when the run's deadline ended ctx, and the cause when its caller did.
func ended(ctx context.Context) (string, error) {
	if cause := context.Cause(ctx); !errors.Is(cause, errDeadline) {
		return "", cause
	}
	return limitTimeout, nil
}

// messages returns the conversation as the next request carries it: whole while its estimate is below the trigger of
// compaction, and compacted from there on.
func (r *run) messages() []llm.Message {
	l := r.limits
	if l.CompactionTriggerPercent > 0 && r.window > 0 &&
		estimate(r.conversation.messages, r.tools)*100 >= r.window*l.CompactionTriggerPercent {
		return compacted(r.conversation, l.KeepRecentToolResults)
	}
	return r.conversation.messages
}

// complete makes a request to the model, and tries it again after an error, modelTries times in all.
func (r *run) complete(ctx context.Context, req llm.Request) (*llm.Response, error) {
	for try := 1; ; try++ {
		response, err := r.model.Complete(ctx, req)
		if err == nil || ctx.Err() != nil || try == modelTries {
			return response, err
		}
		select {
		case <-r.clock.After(retryWait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// add adds what the endpoint reported for a request.
func (r *run) add(u llm.Usage) {
	r.usage.PromptTokens += u.PromptTokens
	r.usage.CompletionTokens += u.CompletionTokens
}

// answer adds the model's message to the conversation, makes each of its tool calls and adds each result, and says
// whether a call ended the run with its submission. A message without a tool call gets a reminder. A call whose
// arguments aren't a JSON object is made with {}, and goes into the conversation so, since some endpoints parse the
// replayed arguments and refuse the whole request. Every call of the message gets its answer, also one that wasn't
// made.
func (r *run) answer(ctx context.Context, m llm.Message) bool {
	replayed := llm.Message{Role: roleAssistant, Content: m.Content}
	args := make([]map[string]json.RawMessage, len(m.ToolCalls))
	malformed := make([]bool, len(m.ToolCalls))
	for i, call := range m.ToolCalls {
		var isObject bool
		args[i], isObject = argumentsOf(call.Arguments)
		if malformed[i] = !isObject; malformed[i] {
			call.Arguments = "{}"
		}
		replayed.ToolCalls = append(replayed.ToolCalls, call)
	}
	r.conversation.add(replayed, "")
	if len(m.ToolCalls) == 0 {
		r.conversation.add(llm.Message{Role: roleUser, Content: reminder}, "")
		return false
	}
	ended := false
	for i, call := range m.ToolCalls {
		var result, stub string
		switch {
		case ended || ctx.Err() != nil:
			result = notRun
		case i >= maxCalls:
			result = tooMany
		case !slices.ContainsFunc(r.tools, func(t llm.Tool) bool { return t.Name == call.Name }):
			result = fmt.Sprintf(noTool, call.Name)
		default:
			result, stub, ended = r.call(ctx, call.Name, args[i], "")
			if malformed[i] {
				result = notJSON + result
			}
		}
		r.conversation.add(llm.Message{Role: roleTool, ToolCallID: call.ID, Content: result}, stub)
	}
	return ended
}

// call calls a tool of vexplain-mcp with the model's arguments, of which it sets the case, and of a submission what
// the run took of its model and the limit that ended it, if any. It returns the result as the model reads it, the line
// that stands for it once compacted, and whether the run has its submission. A call that doesn't answer within
// toolTimeoutSeconds is a tool error.
func (r *run) call(ctx context.Context, name string, args map[string]json.RawMessage, reason string) (
	string, string, bool) {
	withoutRunnerArgsOf(args)
	sent := make(map[string]any, len(args)+4)
	for argument, value := range args {
		sent[argument] = value
	}
	sent[argCase] = r.handle
	if isSubmission(name) {
		sent[argUsage] = ledger.Usage{Steps: int32(r.steps), InputTokens: int64(r.usage.PromptTokens),
			OutputTokens: int64(r.usage.CompletionTokens)}
		if r.modelName != "" {
			sent[argModel] = r.modelName
		}
		if reason != "" {
			sent[argReason] = reason
		}
	}
	timed, cancel := context.WithTimeout(ctx, time.Duration(r.limits.ToolTimeoutSeconds)*time.Second)
	defer cancel()
	text, isError, err := callTool(timed, r.session, name, sent)
	switch {
	case err != nil && ctx.Err() != nil:
		return notRun, "", false
	case err != nil && timed.Err() != nil:
		return fmt.Sprintf("%sThe call of %s did not answer within %d seconds (toolTimeoutSeconds).", failed, name,
			r.limits.ToolTimeoutSeconds), stubOf(name, "", true), false
	case err != nil:
		return fmt.Sprintf("%sThe call of %s failed: %v", failed, name, err), stubOf(name, "", true), false
	case isError:
		return failed + text, stubOf(name, text, true), strings.Contains(text, runEnded)
	}
	var answered struct {
		Ended bool `json:"ended"`
	}
	ended := isSubmission(name) && json.Unmarshal([]byte(text), &answered) == nil && answered.Ended
	return text, stubOf(name, text, false), ended
}

// last makes the one last call at a limit, which offers submit_no_verdict alone, and sends on what the model submits
// with the limit as its reason. When that call fails, answers without the tool, or vexplain-mcp refuses what it
// submits, the runner submits no verdict itself. The model's prose is never submitted: nothing reads structure out of
// it. The last call and the submissions end when the gate closes.
func (r *run) last(ctx context.Context, limit string) error {
	ctx, cancel := until(ctx, r.clock, r.deadline.Add(margin))
	defer cancel()
	if i := slices.IndexFunc(r.tools, func(t llm.Tool) bool { return t.Name == toolSubmitNoVerdict }); i >= 0 {
		messages := append(compacted(r.conversation, 0), llm.Message{Role: roleUser, Content: fmt.Sprintf(lastCall, limit)})
		response, err := r.model.Complete(ctx, llm.Request{Messages: messages, Tools: r.tools[i : i+1],
			ToolChoice: "required", MaxTokens: r.limits.ReservedTokens})
		if err == nil {
			r.add(response.Usage)
			if args, isObject := submitted(response.Message); isObject {
				if _, _, ended := r.call(ctx, toolSubmitNoVerdict, args, limit); ended {
					return nil
				}
			}
		}
	}
	message, _ := json.Marshal(fmt.Sprintf(ownNoVerdict, limit)) // a string always marshals
	text, _, ended := r.call(ctx, toolSubmitNoVerdict, map[string]json.RawMessage{"message": message}, limit)
	if ended {
		return nil
	}
	return fmt.Errorf("the run ended at %s, and vexplain-mcp took no submission: %s", limit, text)
}

// submitted returns the arguments of the message's call of submit_no_verdict, and false when it has none, or its
// arguments are no JSON object.
func submitted(m llm.Message) (map[string]json.RawMessage, bool) {
	for _, call := range m.ToolCalls {
		if call.Name == toolSubmitNoVerdict {
			return argumentsOf(call.Arguments)
		}
	}
	return nil, false
}
