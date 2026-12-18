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

// Package metrics holds the operator's own Prometheus metrics.
//
// They are package-level collectors, registered with controller-runtime's registry when the
// package is first imported. vexplain-agent serves the LLM series with its own metrics: it is the
// binary that talks to the models, so the series carry the name of the ModelConfig and the model,
// and no cluster, which the scraper knows. The collectors are global: code that records a metric
// imports this package and uses the collector it needs.
package metrics

import (
	"slices"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// The outcomes of a request to a model and of a call of a tool.
const (
	OutcomeOK           = "ok"
	OutcomeError        = "error"
	OutcomeUnauthorized = "unauthorized" // of a request alone
	OutcomeTimeout      = "timeout"      // of a request alone
	OutcomeRefused      = "refused"      // of a call alone
)

// The values of the kind label of LLMTokensTotal.
const (
	KindPrompt     = "prompt"
	KindCompletion = "completion"
)

// nameLabel is the label of the LLM metrics that names the ModelConfig.
const nameLabel = "name"

// modelLabel is the label of the LLM metrics that names the model of the endpoint.
const modelLabel = "model"

// toolLabel is the label of the tool-call counter that names the tool as the agent calls it.
const toolLabel = "tool"

// kindLabel is the label of the token counters that says whether the model read the tokens or wrote them.
const kindLabel = "kind"

var (
	// LLMRequestsTotal counts the requests that the LLM client made to a model endpoint, by ModelConfig,
	// model and outcome: ok for an answer, unauthorized for an HTTP 401 or 403, timeout for a request that ran
	// out of time, and error for any other failure. It changes when a request ends. A call that
	// never got one of the request slots made no request and isn't counted, and neither are the
	// probes of a ModelConfig, which are checks and not model work.
	LLMRequestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vexplain_llm_requests_total",
		Help: "Requests to the model endpoint, by ModelConfig, model and outcome: ok, unauthorized (HTTP 401 or 403), " +
			"timeout, or error for any other failure.",
	}, []string{nameLabel, modelLabel, "outcome"})

	// LLMRequestDurationSeconds is the time of one request to a model endpoint, from sending it to
	// reading the whole answer, whatever the outcome. It doesn't include the wait for a free request
	// slot. The buckets reach 300 seconds, because a call to a model runs from well under a second
	// to minutes, where the default buckets stop at 10 seconds.
	LLMRequestDurationSeconds = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "vexplain_llm_request_duration_seconds",
		Help:    "Duration of a request to the model endpoint, until the whole answer was read, in seconds.",
		Buckets: []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300},
	}, []string{nameLabel, modelLabel})

	// LLMTokensTotal counts the tokens that a model endpoint reports for the requests that got an
	// answer, by ModelConfig, model and kind: prompt for the tokens it read, completion for the tokens it wrote.
	// They are the numbers in the usage of the answers, so an endpoint that reports none adds nothing.
	LLMTokensTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vexplain_llm_tokens_total",
		Help: "Tokens that the model endpoint reported, by ModelConfig, model and kind: prompt for the tokens read, " +
			"completion for the tokens written.",
	}, []string{nameLabel, modelLabel, kindLabel})

	// ToolCallsTotal counts the calls of a tool by what became of each, by MCPServer, tool and outcome: ok for a
	// call that was answered, refused for one that was itself wrong, so that nothing was asked, and error for any
	// other. The name is that of the MCPServer, and empty for the tools of vexplain-mcp itself. The tool is not the
	// caller's text: only tools that exist are counted.
	ToolCallsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vexplain_tool_calls_total",
		Help: "Calls of a tool, by MCPServer (empty for vexplain-mcp's own), tool and outcome: ok, refused for a call " +
			"that was itself wrong, or error for any other.",
	}, []string{nameLabel, toolLabel, "outcome"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(LLMRequestsTotal, LLMRequestDurationSeconds, LLMTokensTotal, ToolCallsTotal)
}

// started holds the model that each ModelConfig's series name.
var (
	startedMu sync.Mutex
	started   = map[string]string{}
)

// StartModel starts the series of the ModelConfig's model at 0, and ends those of the model that it named before.
func StartModel(modelConfig, model string) {
	startedMu.Lock()
	defer startedMu.Unlock()
	if before, ok := started[modelConfig]; ok && before != model {
		end(modelConfig, before)
	}
	started[modelConfig] = model
	for _, outcome := range []string{OutcomeOK, OutcomeError, OutcomeUnauthorized, OutcomeTimeout} {
		LLMRequestsTotal.WithLabelValues(modelConfig, model, outcome)
	}
	for _, kind := range []string{KindPrompt, KindCompletion} {
		LLMTokensTotal.WithLabelValues(modelConfig, model, kind)
	}
	LLMRequestDurationSeconds.WithLabelValues(modelConfig, model)
}

// EndModel ends the series of a ModelConfig that is gone.
func EndModel(modelConfig string) {
	startedMu.Lock()
	defer startedMu.Unlock()
	delete(started, modelConfig)
	end(modelConfig, "")
}

// end deletes the series of the ModelConfig, those of one model, or all when model is empty.
func end(modelConfig, model string) {
	match := prometheus.Labels{nameLabel: modelConfig}
	if model != "" {
		match[modelLabel] = model
	}
	LLMRequestsTotal.DeletePartialMatch(match)
	LLMTokensTotal.DeletePartialMatch(match)
	LLMRequestDurationSeconds.DeletePartialMatch(match)
}

// toolOutcomes are the outcomes that a call of a tool has.
var toolOutcomes = []string{OutcomeOK, OutcomeError, OutcomeRefused}

// startedTools holds the tools that each server's series name.
var (
	startedToolsMu sync.Mutex
	startedTools   = map[string][]string{}
)

// StartTools starts the series of an MCPServer's tools at 0, "" for vexplain-mcp's own, and ends those of the tools
// that it had before and tools lacks. A tool has the name that the agent calls, as in advisories__fetch.
func StartTools(server string, tools []string) {
	startedToolsMu.Lock()
	defer startedToolsMu.Unlock()
	for _, before := range startedTools[server] {
		if !slices.Contains(tools, before) {
			ToolCallsTotal.DeletePartialMatch(prometheus.Labels{nameLabel: server, toolLabel: before})
		}
	}
	if len(tools) == 0 {
		delete(startedTools, server)
	} else {
		startedTools[server] = slices.Clone(tools)
	}
	for _, tool := range tools {
		for _, outcome := range toolOutcomes {
			ToolCallsTotal.WithLabelValues(server, tool, outcome)
		}
	}
}
