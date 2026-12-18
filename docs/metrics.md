# Metrics

This guide is for the admin who lets a Prometheus scrape vexplain. The design, with the alerts and the reasons for
them, is in [metrics and alerts](design/metrics.md).

## Switching the scraping on

The install ships the objects that a Prometheus Operator needs, a ServiceMonitor for each thing to scrape, a
ServiceAccount for the scraper with its token in a Secret, and the right to read `/metrics`. They are off by default,
since their kinds come with the Prometheus Operator's CRDs. In a checkout, uncomment the lines marked `[PROMETHEUS]` in
the kustomization of each part's manager:

- the hub's, `config/hub/part/manager/kustomization.yaml`, which also scrapes `vexplain-agent` and `vexplain-mcp`;
- the spoke's, `config/spoke/part/manager/kustomization.yaml`.

Then apply the install as before.

The pods of vexplain take scrapes from namespaces that carry the label `metrics: enabled`, and from no other. Label the
namespace of your Prometheus:

```sh
kubectl label namespace <prometheus-namespace> metrics=enabled
```

What the Prometheus then reaches:

| Pod | Port | How |
|---|---|---|
| the manager | `https` (8443) | HTTPS, with the token of the scraper's ServiceAccount |
| `vexplain-agent` and `vexplain-mcp` | `metrics` (8444) | HTTPS, with the same token |
| a collector | 8081 | plain HTTP, without a token |

The token needs the right to `get` the non-resource URL `/metrics`, which the ClusterRole `vexplain-metrics-reader`
gives. A call without a token gets 401. The pods sign their certificates themselves, so the ServiceMonitors skip their
verification. Port 8443 of `vexplain-agent` and `vexplain-mcp`, where they take cases and calls, is not for Prometheus.

## The series

All names begin with `vexplain_`. No label holds a vulnerability, an image, a workload, a namespace, an Investigation,
or text that a model, a caller or a collector chose. A counter starts at 0 before its first event, and a series that is
missing means that its value is not known, where 0 means 0.

Add a row to this table for every series that vexplain gains: the name in backticks, what it counts, and its labels.

| Series | What it counts | Labels |
|---|---|---|
| `vexplain_llm_requests_total` | requests to a model endpoint | `name`, the ModelConfig; `model`; `outcome`: `ok`, `unauthorized` (HTTP 401 or 403), `timeout`, `error` |
| `vexplain_llm_tokens_total` | tokens that the endpoint reported | `name`; `model`; `kind`: `prompt` for the tokens read, `completion` for those written |
| `vexplain_llm_request_duration_seconds` | how long a request took, until the whole answer was read (histogram) | `name`; `model` |
| `vexplain_tool_calls_total` | calls of a tool, of `vexplain-mcp` and of the registered MCP servers | `name`, the MCPServer, empty for `vexplain-mcp`'s own; `tool`, for a forwarded tool its full name, such as `advisories__fetch`; `outcome`: `ok`, `refused` for a call that was itself wrong, `error` |
| `vexplain_collector_requests_total` | calls of a collector's API | `cluster`; `method`; `code` |
| `vexplain_scanner_scans_total` | scans of images | `cluster`; `result`: `Succeeded`, the reason of the failure, or `Error` for a scan that couldn't run |
| `vexplain_scanner_scan_duration_seconds` | how long a scan held its slot (histogram) | `cluster`; `result` |
| `vexplain_containers_without_digest` | containers in scope whose image has no digest | `cluster`; `reason`: `Unparsable`, `Pending` |
| `vexplain_up_to_date_timestamp_seconds` | when a part of the picture was last up to date. For `part="collector"`, when the collector last gave a sign of life, as its heartbeat says; a time from before the hub's leader began is told as the start of the leader, so that a replica that waited as the standby does not tell days of age. For `part="results"`, when no record was last left to index and no subject to judge; for `part="decisions"`, when no Investigation, Assessment or Verdict was last left to take up. A record, a run or a reconcile that hangs or fails again and again holds the time, and neither part has a series until the hub has loaded its records, or the triage controllers run. For `part="evidence"`, when the hub had last heard from the cluster, of its evidence and of its Namespaces, by a list, a change or the bookmark that an API server sends every minute, and nothing of its evidence was left to copy; a cluster whose list of its Namespaces is refused falls behind, though its records are copied. For `part="reports"`, when the hub had last written into a cluster's reports all that its results say, as of the start of that comparison, or had looked at them and found nothing to write while no change of the results waited; a report that the cluster refuses for good, as too large or invalid, holds nothing up, while a write that fails otherwise, a list of the reports that fails and a list of the results that hangs hold the time. Both start when the hub first sees the Spoke, also one that is never Ready, and stand while its workers are stopped, as while the Spoke is not Ready; a restart of the hub starts them anew. With the fleet view, `part="rows"` joins | `part`, here `collector`, `evidence`, `reports`, `results`, `decisions`, `rows`; `cluster`; `name`, the collector; `name` empty for `evidence` and `reports`, both empty for `results` and `decisions` |
| `vexplain_ready` | 1 for an object whose `Ready` condition is `True` and whose status speaks about its latest change, else 0: Spokes, Rules, Playbooks, ModelConfigs, MCPServers, and the Collectors of every cluster while the hub reads them (those of a cluster whose Spoke is not Ready have no series) | `kind`; `name`; `cluster`, the Spoke's name for a Spoke, the cluster of a Collector, else empty |
| `vexplain_records_refused_total` | records of a collector that its cluster's manager refused, or that the hub did not copy; a counter that only grows. The hub offers a refused record again every 10 minutes and counts it each time, so one record counts many times. What was refused before the hub knew the cluster does not show as an increase: the series appears with that sum, and an increase counts from a series' first value | `cluster`; `name`, the Collector |
| `vexplain_verdict_awaited_since_timestamp_seconds` | when the oldest proposal of a playbook that waits for a person's verdict was made; a playbook with none has no series | `playbook` |
| `vexplain_rows_missing_records` | with the fleet view: records that the hub's rows lack | set with the fleet view |

The model's series come from `vexplain-agent`, and the tool calls from `vexplain-mcp`. A ModelConfig that has not asked
yet shows its requests at 0, and a tool that is allowed shows its calls at 0.
