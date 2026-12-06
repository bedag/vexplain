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
	"bytes"
	"encoding/json"
	"strings"

	"github.com/bedag/vexplain/internal/agent/prompt"
	"github.com/bedag/vexplain/internal/llm"
)

// The roles of the messages.
const (
	roleSystem    = "system"
	roleUser      = "user"
	roleAssistant = "assistant"
	roleTool      = "tool"
)

// The texts that the runner adds to the conversation.
const (
	caseLead = "You hold the case already: the runner read it with get_case, and it follows. The runner passes the " +
		"case to every tool itself.\n"
	reminder = "Call a tool. End the case with submit_proposal once the evidence settles it, or with " +
		"submit_no_verdict when it can't be settled."
	notJSON = "The arguments were not a JSON object, so the call was made with {}. The tool answered:\n"
	failed  = "The tool answered an error:\n"
	// notRun answers a call that the runner didn't make, so that every call of a message has its answer.
	notRun  = "This call was not run: the run ended before it."
	tooMany = "This call was not run: a message makes at most 8 tool calls. Make it again in your next message."
	noTool  = "This call was not run: there is no tool %q. Call one of the tools that you are offered."
)

// conversation is the history of a run, which every request carries, since the endpoint keeps no state. It is never
// changed: compaction changes a request alone.
type conversation struct {
	messages []llm.Message
	// stubs are the lines that stand for the tool results that compaction may replace, by their index in messages.
	stubs map[int]string
}

// add appends a message, and for a tool result the line that stands for it once it is compacted.
func (c *conversation) add(m llm.Message, stub string) {
	if stub != "" {
		if c.stubs == nil {
			c.stubs = map[int]string{}
		}
		c.stubs[len(c.messages)] = stub
	}
	c.messages = append(c.messages, m)
}

// argumentsOf returns the arguments of a tool call as a JSON object, and false when they are none. Empty arguments are
// the empty object, as some models send them.
func argumentsOf(raw string) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 {
		return map[string]json.RawMessage{}, true
	}
	var args map[string]json.RawMessage
	if trimmed[0] != '{' || json.Unmarshal(trimmed, &args) != nil || args == nil {
		return map[string]json.RawMessage{}, false
	}
	return args, true
}

// withoutRunnerArgsOf drops what the model wrote of the arguments of the tool that the runner sets, in whatever
// letters' case: vexplain-mcp would refuse a call with them, and a model must not set them.
func withoutRunnerArgsOf(tool string, args map[string]json.RawMessage) {
	for name := range args {
		for _, own := range runnerArgs(tool) {
			if strings.EqualFold(name, own) {
				delete(args, name)
			}
		}
	}
}

// estimate returns the tokens of what a request carries, as bytes / 4 rounded up, as every cap of the agent counts
// them: the messages and the tools' definitions, as JSON, close to the request's body.
func estimate(messages []llm.Message, tools []llm.Tool) int {
	// A request of strings and of tool schemas that json.Marshal made always marshals.
	raw, _ := json.Marshal(llm.Request{Messages: messages, Tools: tools})
	return prompt.EstimateTokens(string(raw))
}
