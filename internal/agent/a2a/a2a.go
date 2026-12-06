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

// Package a2a hands a case to a runner over A2A 1.0, with JSON-RPC: the client with which the triage controller hands
// a case out, and the server through which vexplain's own runner takes one. The message names the case and the MCP
// server that serves it, and nothing more: the case itself comes from the tool get_case. The caller's token travels in
// the Authorization header alone, never in a message.
package a2a

import (
	"encoding/json"

	core "github.com/a2aproject/a2a-go/v2/a2a"
)

// Target is the runner that a case is handed to.
type Target struct {
	// URL is the runner's A2A endpoint, which speaks JSON-RPC. HTTPS alone.
	URL string
	// Audience is that of the token that the client presents.
	Audience string
	// CABundle holds the PEM certificates that alone check the runner's certificate; nil: the roots of the client.
	CABundle []byte
}

// State is what the triage controller needs to know of a task.
type State string

const (
	// StateWorking is a task that the runner has not ended.
	StateWorking State = "Working"
	// StateCompleted is a task that the runner has ended.
	StateCompleted State = "Completed"
	// StateFailed is a task that failed, was cancelled or was rejected.
	StateFailed State = "Failed"
	// StateUnknown is a task that the runner doesn't know, such as one of a runner that has restarted since.
	StateUnknown State = "Unknown"
)

// Text is the message's text part, which any agent can read.
func Text(handle, mcpURL string) string {
	return "Investigate vexplain case `" + handle + "`. Use the MCP server at " + mcpURL +
		": start with the tool get_case, and pass the case's name to every tool."
}

// Handout is the message's data part: the same facts as its text, for a runner that reads data.
type Handout struct {
	Case   string `json:"case"`
	MCPURL string `json:"mcpURL"`
}

// handoutOf returns the message's first data part that names a case.
func handoutOf(message *core.Message) (Handout, bool) {
	if message == nil {
		return Handout{}, false
	}
	for _, part := range message.Parts {
		if part == nil || part.Data() == nil {
			continue
		}
		raw, err := json.Marshal(part.Data())
		if err != nil {
			continue
		}
		var h Handout
		if json.Unmarshal(raw, &h) == nil && h.Case != "" {
			return h, true
		}
	}
	return Handout{}, false
}
