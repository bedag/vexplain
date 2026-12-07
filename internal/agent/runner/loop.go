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
	"time"

	"k8s.io/utils/clock"

	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/profile"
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
)

// outcome is what a call of vexplain-mcp means for the run.
type outcome int

const (
	// goOn: the run goes on.
	goOn outcome = iota
	// submitted: the run has its submission.
	submitted
	// stopped: the run has no submission and can't go on, as vexplain-mcp's gate said or because vexplain-mcp can't
	// be reached. Every further call, of the model or of a tool, would be spent for nothing.
	stopped
)

// run is one investigation of a case.
type run struct {
	clock     clock.Clock
	mcp       *vexplainMCP
	model     *llm.Client
	modelName string
	handle    string
	limits    profile.Limits
	window    int
	tools     []llm.Tool
	deadline  time.Time
	// margin is how long before the gate closes deadline is: the time of the last call and the submissions.
	margin       time.Duration
	conversation conversation
	// steps counts the model's calls in the loop, and usage what the endpoint reported for every call. spent is what
	// counts towards maxTokens: what the endpoint reported, or where it reported nothing, the estimate of what it read
	// and wrote.
	steps int
	usage llm.Usage
	spent int
	// stop says why the run stopped, once a call's outcome was stopped.
	stop error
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
		case r.spent+2*next+r.limits.ReservedTokens > r.limits.MaxTokens:
			return limitMaxTokens, nil
		}
		// An answer gets the reserve that the window check counts, so that an endpoint that checks a request's prompt and
		// max_tokens against the window agrees with the check.
		response, err := r.complete(ctx, llm.Request{Messages: messages, Tools: r.tools, ToolChoice: "auto",
			MaxTokens: r.limits.ReservedTokens})
		switch {
		case ctx.Err() != nil:
			return ended(ctx)
		case err != nil:
			return limitModelError, nil
		}
		r.steps++
		r.add(response, next)
		switch r.answer(ctx, response.Message) {
		case submitted:
			return "", nil
		case stopped:
			return "", r.stop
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

// add adds what the endpoint reported for a request whose estimate is sent, and counts towards maxTokens, where it
// reported nothing, the estimate of the request and of the answer in its place.
func (r *run) add(response *llm.Response, sent int) {
	u := response.Usage
	r.usage.PromptTokens += u.PromptTokens
	r.usage.CompletionTokens += u.CompletionTokens
	if u.PromptTokens == 0 && u.CompletionTokens == 0 {
		r.spent += sent + estimate([]llm.Message{response.Message}, nil)
		return
	}
	r.spent += u.PromptTokens + u.CompletionTokens
}

// answer adds the model's message to the conversation, makes each of its tool calls and adds each result, and returns
// the outcome of the last call that it made: once a call ended or stopped the run, no further call is made. A message
// without a tool call gets a reminder. A call whose arguments aren't a JSON object is made with {}, and goes into the
// conversation so, since some endpoints parse the replayed arguments and refuse the whole request. Every call of the
// message gets its answer, also one that wasn't made.
func (r *run) answer(ctx context.Context, m llm.Message) outcome {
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
		return goOn
	}
	out := goOn
	for i, call := range m.ToolCalls {
		var result, stub string
		switch {
		case out != goOn || ctx.Err() != nil:
			result = notRun
		case i >= maxCalls:
			result = tooMany
		case !slices.ContainsFunc(r.tools, func(t llm.Tool) bool { return t.Name == call.Name }):
			result = fmt.Sprintf(noTool, call.Name)
		default:
			result, stub, out = r.call(ctx, call.Name, args[i], "")
			if malformed[i] {
				result = notJSON + result
			}
		}
		r.conversation.add(llm.Message{Role: roleTool, ToolCallID: call.ID, Content: result}, stub)
	}
	return out
}

// call calls a tool of vexplain-mcp with the model's arguments, of which it sets the case, and of a submission what
// the run took of its model and the limit that ended it, if any. It returns the result as the model reads it, the line
// that stands for it once compacted, and what the call means for the run: a refusal of the gate that says the run
// can't go on, or a call that can't reach vexplain-mcp, stops it, and r.stop says why. A call that doesn't answer
// within toolTimeoutSeconds is a tool error.
func (r *run) call(ctx context.Context, name string, args map[string]json.RawMessage, reason string) (
	string, string, outcome) {
	withoutRunnerArgsOf(name, args)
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
	text, isError, err := r.mcp.call(ctx, time.Duration(r.limits.ToolTimeoutSeconds)*time.Second, name, sent)
	switch {
	case err != nil && ctx.Err() != nil:
		return notRun, "", goOn
	case errors.Is(err, errToolTimeout):
		return fmt.Sprintf("%sThe call of %s did not answer within %d seconds (toolTimeoutSeconds).", failed, name,
			r.limits.ToolTimeoutSeconds), stubOf(name, "", true), goOn
	case err != nil:
		r.stop = fmt.Errorf("vexplain-mcp could not be reached for %s: %w", name, err)
		return notRun, "", stopped
	case isError:
		switch ended, over := mcpserver.RunOver(text); {
		case ended:
			return failed + text, "", submitted
		case over:
			r.stop = fmt.Errorf("vexplain-mcp refused %s, and the run can't go on: %s", name, text)
			return failed + text, "", stopped
		}
		return failed + text, stubOf(name, text, true), goOn
	}
	var answered struct {
		Ended bool `json:"ended"`
	}
	out := goOn
	if isSubmission(name) && json.Unmarshal([]byte(text), &answered) == nil && answered.Ended {
		out = submitted
	}
	return text, stubOf(name, text, false), out
}

// last makes the one last call at a limit, which offers submit_no_verdict alone, and sends on what the model submits
// with the limit as its reason. When that call fails, answers without the tool, or vexplain-mcp refuses what it
// submits, the runner submits no verdict itself; a refusal that stops the run ends it there. The model's prose is never
// submitted: nothing reads structure out of it. The submissions end when the gate closes.
func (r *run) last(ctx context.Context, limit string) error {
	args, isObject := r.lastCall(ctx, limit)
	ctx, cancel := until(ctx, r.clock, r.deadline.Add(r.margin))
	defer cancel()
	if isObject {
		switch _, _, out := r.call(ctx, toolSubmitNoVerdict, args, limit); out {
		case submitted:
			return nil
		case stopped:
			return r.stop
		}
	}
	message, _ := json.Marshal(fmt.Sprintf(ownNoVerdict, limit)) // a string always marshals
	switch text, _, out := r.call(ctx, toolSubmitNoVerdict, map[string]json.RawMessage{"message": message}, limit); out {
	case submitted:
		return nil
	case stopped:
		return r.stop
	default:
		return fmt.Errorf("the run ended at %s, and vexplain-mcp took no submission: %s", limit, text)
	}
}

// lastCall makes the model's last call, and returns the arguments of its call of submit_no_verdict, and false when it
// made none. The call ends half the margin before the gate closes, so that the time after it is the submissions'. Its
// tool results are compacted as compaction does, and fewer of them stay whole where the request would otherwise not fit
// the window with reservedTokens left.
func (r *run) lastCall(ctx context.Context, limit string) (map[string]json.RawMessage, bool) {
	i := slices.IndexFunc(r.tools, func(t llm.Tool) bool { return t.Name == toolSubmitNoVerdict })
	if i < 0 {
		return nil, false
	}
	ctx, cancel := until(ctx, r.clock, r.deadline.Add(r.margin/2))
	defer cancel()
	tools := r.tools[i : i+1]
	var messages []llm.Message
	for keep := r.limits.KeepRecentToolResults; keep >= 0; keep-- {
		messages = append(compacted(r.conversation, keep), llm.Message{Role: roleUser, Content: fmt.Sprintf(lastCall, limit)})
		if r.window <= 0 || estimate(messages, tools)+r.limits.ReservedTokens <= r.window {
			break
		}
	}
	response, err := r.model.Complete(ctx, llm.Request{Messages: messages, Tools: tools, ToolChoice: "required",
		MaxTokens: r.limits.ReservedTokens})
	if err != nil {
		return nil, false
	}
	r.add(response, estimate(messages, tools))
	return noVerdictOf(response.Message)
}

// noVerdictOf returns the arguments of the message's call of submit_no_verdict, and false when it has none, or its
// arguments are no JSON object.
func noVerdictOf(m llm.Message) (map[string]json.RawMessage, bool) {
	for _, call := range m.ToolCalls {
		if call.Name == toolSubmitNoVerdict {
			return argumentsOf(call.Arguments)
		}
	}
	return nil, false
}
