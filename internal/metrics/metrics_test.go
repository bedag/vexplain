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

package metrics_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/bedag/vexplain/internal/metrics"
)

// seriesOf returns the "model/second label" of every series of the LLM metrics that the ModelConfig has, with its
// value for the counters.
func seriesOf(t *testing.T, modelConfig string) map[string]float64 {
	t.Helper()
	families, err := ctrlmetrics.Registry.Gather()
	require.NoError(t, err)
	got := map[string]float64{}
	for _, family := range families {
		switch family.GetName() {
		case "vexplain_llm_requests_total", "vexplain_llm_tokens_total", "vexplain_llm_request_duration_seconds":
		default:
			continue
		}
		for _, m := range family.GetMetric() {
			labels := map[string]string{}
			for _, pair := range m.GetLabel() {
				labels[pair.GetName()] = pair.GetValue()
			}
			if labels["name"] != modelConfig {
				continue
			}
			key := family.GetName() + "/" + labels["model"] + "/" + labels["outcome"] + labels["kind"]
			got[key] = m.GetCounter().GetValue()
		}
	}
	return got
}

func TestAModelsSeriesStartAtZero(t *testing.T) {
	metrics.StartModel("start", "model-a")

	got := seriesOf(t, "start")
	for _, outcome := range []string{"ok", "error", "unauthorized", "timeout"} {
		require.Contains(t, got, "vexplain_llm_requests_total/model-a/"+outcome)
		require.Zero(t, got["vexplain_llm_requests_total/model-a/"+outcome])
	}
	for _, kind := range []string{"prompt", "completion"} {
		require.Contains(t, got, "vexplain_llm_tokens_total/model-a/"+kind)
		require.Zero(t, got["vexplain_llm_tokens_total/model-a/"+kind])
	}
	require.Contains(t, got, "vexplain_llm_request_duration_seconds/model-a/")
}

func TestAModelsSeriesEndWithIt(t *testing.T) {
	metrics.StartModel("default", "model-a")
	metrics.StartModel("other", "model-a")
	metrics.LLMRequestsTotal.WithLabelValues("default", "model-a", metrics.OutcomeOK).Inc()

	metrics.StartModel("default", "model-a")
	require.Equal(t, 1.0, seriesOf(t, "default")["vexplain_llm_requests_total/model-a/ok"],
		"a start again keeps the count")

	metrics.StartModel("default", "model-b")
	for key := range seriesOf(t, "default") {
		require.Contains(t, key, "/model-b/", "nothing names model-a any more")
	}
	require.NotEmpty(t, seriesOf(t, "default"))
	require.Contains(t, seriesOf(t, "other"), "vexplain_llm_requests_total/model-a/ok",
		"the other ModelConfig keeps its series")

	metrics.EndModel("default")
	require.Empty(t, seriesOf(t, "default"))
	require.NotEmpty(t, seriesOf(t, "other"))
	metrics.EndModel("other")
}

// toolSeries returns the "tool/outcome" of every series of the tool calls that the server has, with its count.
func toolSeries(t *testing.T, server string) map[string]float64 {
	t.Helper()
	families, err := ctrlmetrics.Registry.Gather()
	require.NoError(t, err)
	got := map[string]float64{}
	for _, family := range families {
		if family.GetName() != "vexplain_tool_calls_total" {
			continue
		}
		for _, m := range family.GetMetric() {
			labels := map[string]string{}
			for _, pair := range m.GetLabel() {
				labels[pair.GetName()] = pair.GetValue()
			}
			if labels["name"] == server {
				got[labels["tool"]+"/"+labels["outcome"]] = m.GetCounter().GetValue()
			}
		}
	}
	return got
}

func TestToolsSeriesStartAtZeroAndEnd(t *testing.T) {
	const fetch, search = "advisories__fetch", "advisories__search"
	metrics.StartTools("", []string{"get_case"})
	metrics.StartTools("advisories", []string{fetch, search})

	got := toolSeries(t, "advisories")
	for _, tool := range []string{fetch, search} {
		for _, outcome := range []string{"ok", "error", "refused"} {
			require.Contains(t, got, tool+"/"+outcome)
			require.Zero(t, got[tool+"/"+outcome])
		}
	}
	require.Len(t, got, 6, "no outcome of a request alone")

	metrics.ToolCallsTotal.WithLabelValues("advisories", fetch, metrics.OutcomeOK).Inc()
	metrics.StartTools("advisories", []string{fetch})
	got = toolSeries(t, "advisories")
	require.Equal(t, 1.0, got["advisories__fetch/ok"], "a tool that stays keeps its count")
	require.Len(t, got, 3, "the tool that the server lacks ended")

	metrics.StartTools("advisories", nil)
	require.Empty(t, toolSeries(t, "advisories"))
	require.NotEmpty(t, toolSeries(t, ""), "the series of vexplain-mcp's own stay")
}
