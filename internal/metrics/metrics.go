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
// package is first imported, so the manager serves them with its own metrics. The collectors are
// global: code that records a metric imports this package and uses the collector it needs.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// clusterLabel is the label that every metric carries: the name of the cluster as set in its
// OperatorConfig, so that a hub that collects the metrics of several clusters can tell them apart.
const clusterLabel = "cluster"

// collectorLabel is the label that names a collector.
const collectorLabel = "collector"

// modelLabel is the label of the LLM metrics that names the model of the endpoint.
const modelLabel = "model"

// kindLabel is the label of the token counters that says whether the model read the tokens or wrote them.
const kindLabel = "kind"

var (
	// LLMRequestsTotal counts the requests that the LLM client made to a model endpoint, by model and
	// outcome: ok for an answer, unauthorized for an HTTP 401 or 403, timeout for a request that ran
	// out of time, and error for any other failure. It changes when a request ends. A call that
	// never got one of the request slots made no request and isn't counted, and neither are the
	// probes of a ModelConfig, which are checks and not model work.
	LLMRequestsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vexplain_llm_requests_total",
		Help: "Requests to the model endpoint, by model and outcome: ok, unauthorized (HTTP 401 or 403), " +
			"timeout, or error for any other failure.",
	}, []string{clusterLabel, modelLabel, "outcome"})

	// LLMRequestDurationSeconds is the time of one request to a model endpoint, from sending it to
	// reading the whole answer, whatever the outcome. It doesn't include the wait for a free request
	// slot. The buckets reach 300 seconds, because a call to a model runs from well under a second
	// to minutes, where the default buckets stop at 10 seconds.
	LLMRequestDurationSeconds = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "vexplain_llm_request_duration_seconds",
		Help:    "Duration of a request to the model endpoint, until the whole answer was read, in seconds.",
		Buckets: []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300},
	}, []string{clusterLabel, modelLabel})

	// CollectorContractBreaksTotal counts the streams and the calls of a collector that vexplain ended because the
	// collector passed a bound of what it may send (design 5.9), by collector and bound: snapshot_time for a snapshot
	// that didn't end within a minute, snapshot_size for one that held more than 64 MiB, answer_events for an answer
	// with more events than it may hold, answer_size for one that held more than 128 MiB, and deadline for an
	// evidence request that the collector didn't answer within its deadline.
	CollectorContractBreaksTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vexplain_collector_contract_breaks_total",
		Help: "Streams and calls of a collector that vexplain ended because the collector passed a bound of what it " +
			"may send, by collector and bound: snapshot_time, snapshot_size, answer_events, answer_size or deadline.",
	}, []string{clusterLabel, collectorLabel, "bound"})

	// LLMTokensTotal counts the tokens that a model endpoint reports for the requests that got an
	// answer, by model and kind: prompt for the tokens it read, completion for the tokens it wrote.
	// They are the numbers in the usage of the answers, so an endpoint that reports none adds nothing.
	LLMTokensTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "vexplain_llm_tokens_total",
		Help: "Tokens that the model endpoint reported, by model and kind: prompt for the tokens read, " +
			"completion for the tokens written.",
	}, []string{clusterLabel, modelLabel, kindLabel})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		CollectorContractBreaksTotal,
		LLMRequestsTotal, LLMRequestDurationSeconds, LLMTokensTotal,
	)
}
