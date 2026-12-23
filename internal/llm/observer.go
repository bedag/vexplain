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

package llm

import "github.com/bedag/vexplain/internal/metrics"

// Record records an observation of a request to the model of the named ModelConfig in the LLM metrics: the request by
// outcome, its duration, and the tokens that the endpoint reported.
func Record(modelConfig string, o Observation) {
	metrics.LLMRequestsTotal.WithLabelValues(modelConfig, o.Model, o.Outcome).Inc()
	metrics.LLMRequestDurationSeconds.WithLabelValues(modelConfig, o.Model).Observe(o.Duration.Seconds())
	// A counter panics on a negative value, and the endpoint decides what its usage says. A request without usage,
	// such as a failed one, adds nothing.
	if o.Usage.PromptTokens > 0 {
		metrics.LLMTokensTotal.WithLabelValues(modelConfig, o.Model, metrics.KindPrompt).Add(float64(o.Usage.PromptTokens))
	}
	if o.Usage.CompletionTokens > 0 {
		completion := float64(o.Usage.CompletionTokens)
		metrics.LLMTokensTotal.WithLabelValues(modelConfig, o.Model, metrics.KindCompletion).Add(completion)
	}
}
