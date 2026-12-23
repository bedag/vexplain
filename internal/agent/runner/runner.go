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

// Package runner is vexplain's own runner: it drives a model through one case, entirely through vexplain-mcp's tools,
// within the limits of the profile that the case was handed out to. vexplain-mcp holds the case, records every call
// in the ledger and checks a proposal, so the runner says nothing of a case itself: the model ends a run with a
// submission, and at a limit the runner gives it one last call that can only end the run without a verdict, or
// submits no verdict itself.
//
// The model's API key goes to the model's endpoint alone, and the runner's token to vexplain-mcp alone.
package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"k8s.io/utils/clock"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/agent/prompt"
	"github.com/bedag/vexplain/internal/llm"
)

// Deps are what a run needs besides its case.
type Deps struct {
	// Model returns the config of the ModelConfig that a case names, and the model's context window in tokens, 0 for
	// unknown.
	Model func(ctx context.Context, modelRef string) (llm.Config, int, error)
	// Token returns the runner's token for vexplain-mcp, of the audience identity.AudienceMCP.
	Token func() (string, error)
	// HTTPClient reaches vexplain-mcp, and trusts vexplain's authority.
	HTTPClient *http.Client
	// Observe is told of every request to a model, with the name of the ModelConfig; nil for nobody.
	Observe func(modelConfig string, o llm.Observation)
	// Clock times the run; nil for the real clock.
	Clock clock.Clock
}

// maxMargin is how long before the gate closes the runner stops its work at most: the last call and a submission must
// land before vexplain-mcp refuses them. A quarter of the profile's timeout is the margin where that is less, so that
// the least timeout, 30 seconds, leaves the loop time to work.
const maxMargin = 30 * time.Second

// caseFile is what the runner reads of get_case's result.
type caseFile struct {
	Instructions struct {
		Contract      string `json:"contract"`
		Playbook      string `json:"playbook"`
		Profile       string `json:"profile"`
		Investigation string `json:"investigation"`
	} `json:"instructions"`
	Limits   configv1alpha1.AgentLimits `json:"limits"`
	ModelRef string                     `json:"modelRef"`
	Tools    []string                   `json:"tools"`
	Deadline time.Time                  `json:"deadline"`
}

// Run investigates one case and returns once the run has a submission. An error means it has none: get_case failed,
// the model's config couldn't be read, ctx ended, vexplain-mcp said that the run can't go on or couldn't be reached,
// or it took no submission, not even the runner's own.
func Run(ctx context.Context, d Deps, handle, mcpURL string) error {
	if d.Clock == nil {
		d.Clock = clock.RealClock{}
	}
	start := d.Clock.Now()
	dial := func(ctx context.Context) (*mcp.ClientSession, error) { return connect(ctx, d, mcpURL) }
	session, err := dial(ctx)
	if err != nil {
		return fmt.Errorf("connect to vexplain-mcp: %w", err)
	}
	conn := &vexplainMCP{session: session, dial: dial, clock: d.Clock}
	defer conn.close()

	// The case is read before anything is submitted: a run that can't read it has nothing to end, and the case is
	// handed out again.
	text, failed, err := conn.call(ctx, 0, toolGetCase, map[string]any{argCase: handle})
	switch {
	case err != nil:
		return fmt.Errorf("call %s: %w", toolGetCase, err)
	case failed:
		return fmt.Errorf("%s refused: %s", toolGetCase, text)
	}
	var c caseFile
	if err := json.Unmarshal([]byte(text), &c); err != nil {
		return fmt.Errorf("read the result of %s: %w", toolGetCase, err)
	}
	firstMessage, err := withoutInstructions(text)
	if err != nil {
		return fmt.Errorf("read the result of %s: %w", toolGetCase, err)
	}
	config, window, err := d.Model(ctx, c.ModelRef)
	if err != nil {
		return fmt.Errorf("read the model %q of the case: %w", c.ModelRef, err)
	}
	tools, err := offered(ctx, conn.session, c.Tools)
	if err != nil {
		return fmt.Errorf("list the tools of vexplain-mcp: %w", err)
	}

	limits := profile.LimitsOf(&c.Limits)
	deadline := start.Add(time.Duration(limits.TimeoutSeconds) * time.Second)
	if !c.Deadline.IsZero() && c.Deadline.Before(deadline) {
		deadline = c.Deadline
	}
	margin := min(maxMargin, time.Duration(limits.TimeoutSeconds)*time.Second/4)
	var options []llm.Option
	if d.Observe != nil {
		options = append(options, llm.WithObserver(func(o llm.Observation) { d.Observe(c.ModelRef, o) }))
	}
	r := &run{
		clock: d.Clock, mcp: conn, model: llm.New(config, options...), modelName: config.Model,
		handle: handle, limits: limits, window: window, tools: tools, deadline: deadline.Add(-margin), margin: margin,
		conversation: conversation{messages: []llm.Message{
			{Role: roleSystem, Content: prompt.System(c.Instructions.Contract, c.Instructions.Playbook,
				c.Instructions.Profile, c.Instructions.Investigation)},
			{Role: roleUser, Content: caseLead + firstMessage},
		}},
	}
	return r.investigate(ctx)
}

// withoutInstructions returns get_case's result without what the system prompt or the runner holds: the
// instructions, which the system prompt marks for what they are, and what only the runner reads.
func withoutInstructions(text string) (string, error) {
	var file map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &file); err != nil {
		return "", err
	}
	for _, member := range []string{"instructions", "modelRef", "inputHash", "tools"} {
		delete(file, member)
	}
	raw, err := json.Marshal(file)
	return string(raw), err
}

// errDeadline ends the work of a run at its deadline.
var errDeadline = errors.New("the run reached its deadline")

// until returns a context that ends with ctx or at the time at by c, whichever comes first, with errDeadline as its
// cause at that time.
func until(ctx context.Context, c clock.Clock, at time.Time) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	left := at.Sub(c.Now())
	if left <= 0 {
		cancel(errDeadline)
		return ctx, func() {}
	}
	timer := c.NewTimer(left)
	go func() {
		select {
		case <-timer.C():
			cancel(errDeadline)
		case <-ctx.Done():
		}
	}()
	return ctx, func() { timer.Stop(); cancel(context.Canceled) }
}
