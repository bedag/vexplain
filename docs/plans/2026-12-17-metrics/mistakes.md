# Deliberate mistakes in the alert rules

Each row breaks the rules of `alerts.yaml` in one place and leaves the rest as it is. promtool takes the broken rules as valid each
time, and at least one of the 56 situations then fails. All 54 were tried on 2026-12-17 with promtool v0.316.0.

To try one, replace the text in the alert's rule in `config/prometheus-hub/alerts.yaml`, or in the series that its rule reads, and run `go test ./hack/ -run
Alerts`, which runs the two files of situations in `hack/testdata/`. Text that has several lines in the file is on one line here.

## VexplainOutOfDate

| The broken rule … | Replace | With | Caught by the situation |
|---|---|---|---|
| raises an alert for each part | `max by (cluster) ( time()` | `max by (cluster, part, name) ( time()` | the hub hears nothing of one cluster's evidence any more (and 6 more) |
| also fires while the Spoke isn't Ready | `unless on (cluster) max by (cluster) (vexplain_ready{kind="Spoke"}) == 0` | nothing | a cluster out of reach alerts once, through its Spoke (and 2 more) |
| also fires for a Collector that isn't Ready | `unless on (cluster, name) max by (cluster, name) (vexplain_ready{kind="Collector"}) == 0` | nothing | a collector that is down alerts once, as one that isn't Ready |
| fires after 7 minutes | `> 10 * 60` | `> 2 * 60` | the hub hears nothing of one cluster's evidence any more (and 2 more) |
| fires at once when a cluster comes back | `for: 5m` | `for: 0m` | the hub hears nothing of one cluster's evidence any more (and 3 more) |
| ends with a scrape that fails | `max_over_time(vexplain_up_to_date_timestamp_seconds{part=~"collector\|evidence\|reports\|rows"}[5m])` | `vexplain_up_to_date_timestamp_seconds{part=~"collector\|evidence\|reports\|rows"}` | a scrape fails while alerts fire, and none of them ends |
| ignores the rows | `max_over_time(vexplain_up_to_date_timestamp_seconds{part=~"collector\|evidence\|reports\|rows"}` | `max_over_time(vexplain_up_to_date_timestamp_seconds{part=~"collector\|evidence\|reports"}` | the rows are behind |

## VexplainHubBehind

| The broken rule … | Replace | With | Caught by the situation |
|---|---|---|---|
| fires after two hours | `> 60 * 60` | `> 120 * 60` | the engine may take an hour (and 1 more) |
| ignores the decisions | `part=~"results\|decisions"` | `part="results"` | a Verdict isn't taken up |
| hides one part behind the other | `time() - max by (part) (` | `time() - max by () (` | the engine may take an hour (and 1 more) |

## VexplainVulnerabilitiesOld

| The broken rule … | Replace | With | Caught by the situation |
|---|---|---|---|
| fires for every collector with a feed | `{part="answers", name="vulnerabilities"}` | `{part="answers"}` | the oldest vulnerability data in use is five days old |
| fires after a week | `> 5 * 24 * 60 * 60` | `> 7 * 24 * 60 * 60` | the oldest vulnerability data in use is five days old |

## VexplainNotReady

| The broken rule … | Replace | With | Caught by the situation |
|---|---|---|---|
| fires after 5 minutes | `for: 10m` | `for: 0m` | a cluster out of reach alerts once, through its Spoke (and 2 more) |
| ends with a scrape that fails | `max_over_time(vexplain_ready[5m])) == 0` | `vexplain_ready) == 0` | a cluster out of reach alerts once, through its Spoke (and 3 more) |

## VexplainNotJudged

| The broken rule … | Replace | With | Caught by the situation |
|---|---|---|---|
| starts anew with a restart of the hub | `sum by (playbook, cluster) (vexplain_results{` | `sum by (playbook, cluster, pod) (vexplain_results{` | an image can't be judged for a day, across a restart of the hub (and 3 more) |
| also fires during an outage | `and on (playbook, cluster) max by (playbook, cluster) (vexplain_results_needing_action)` | nothing | every result is an error in an outage of two days, and only the outage's own alert speaks (and 1 more) |
| takes the most errors of half an hour | `min_over_time(( sum` | `max_over_time(( sum` | new images wait for their first scan, and sometimes none does |
| also fires when everything was judged in between | `and min_over_time(playbook_cluster:vexplain_results:errors[1d]) > 0` | nothing | new images wait for their first scan, and sometimes none does |
| fires on a cluster's first day | `and last_over_time(playbook_cluster:vexplain_results:errors[1w] offset 1d) > 0` | nothing | a cluster that comes with holes has a day too |
| goes on while nothing is known | `max_over_time(playbook_cluster:vexplain_results:errors[1h]) > 0 and min` | `max_over_time(playbook_cluster:vexplain_results:errors[1d]) > 0 and min` | a hole on a cluster that is shut down every night |

## VexplainRecordRefused

| The broken rule … | Replace | With | Caught by the situation |
|---|---|---|---|
| never ends | `increase(vexplain_records_refused_total[1d])` | `vexplain_records_refused_total` | records are refused, and the restarts of both managers around it say nothing (and 1 more) |
| fires for a week | `vexplain_records_refused_total[1d]` | `vexplain_records_refused_total[1w]` | records are refused, and the restarts of both managers around it say nothing (and 1 more) |

## VexplainVerdictOverdue

| The broken rule … | Replace | With | Caught by the situation |
|---|---|---|---|
| fires after four days | `> 3 * 24 * 60 * 60` | `> 4 * 24 * 60 * 60` | a proposal has waited for three days |
| ends with a scrape that fails | `max_over_time(vexplain_verdict_awaited_since_timestamp_seconds[5m])` | `vexplain_verdict_awaited_since_timestamp_seconds` | a scrape fails while alerts fire, and none of them ends |

## VexplainActionNeeded

| The broken rule … | Replace | With | Caught by the situation |
|---|---|---|---|
| takes a restart of the hub for news | `max by (playbook, cluster) (vexplain_results_needing_action{urgency` | `max by (playbook, cluster, pod) (vexplain_results_needing_action{urgency` | a scrape fails while something new is told (and 10 more) |
| also counts what is `OutOfCycle` | `(vexplain_results_needing_action{urgency="Immediate"})` | `(vexplain_results_needing_action)` | what is out of cycle raises none |
| takes the most of half an hour, and so a short peak | `max_over_time(( min_over_time(( max` | `max_over_time(( max_over_time(( max` | a scrape fails while something new is told (and 3 more) |
| counts what has been there for a minute | `{urgency="Immediate"}) )[30m:1m]) and on (playbook, cluster) vexplain_results_needing_action{urgency="Immediate"} offset 30m` | `{urgency="Immediate"}) )[1m:1m]) and on (playbook, cluster) vexplain_results_needing_action{urgency="Immediate"} offset 1m` | a scrape fails while something new is told (and 3 more) |
| compares with the day that it is about | `playbook_cluster:vexplain_results_needing_action:immediate[1d] offset 1d)` | `playbook_cluster:vexplain_results_needing_action:immediate[1d])` | a scrape fails while something new is told (and 9 more) |
| takes what comes back after an outage for news | `or max_over_time(playbook_cluster:vexplain_results_needing_action:immediate[1w] offset 1d)` | nothing | a cluster is away for two days, and comes back as it was (and 1 more) |
| stays silent on a cluster's first day | `or playbook_cluster:vexplain_results_needing_action:immediate * 0` | nothing | a scrape fails while something new is told (and 2 more) |
| ends with each rollout | `offset 30m )[1h:5m])` | `offset 30m )[1m:1m])` | rollouts while something new is told don't end it |
| counts a series from its first sample on | `and on (playbook, cluster) vexplain_results_needing_action{urgency="Immediate"} offset 30m` | nothing | a cluster that is back after two days and a new one count too many for ten minutes, until every record has come |

## VexplainActionOverdue

| The broken rule … | Replace | With | Caught by the situation |
|---|---|---|---|
| also counts what is `OutOfCycle` | `(vexplain_results_needing_action{urgency="Immediate"})` | `(vexplain_results_needing_action)` | what is out of cycle raises none |
| also fires during an outage | `and playbook_cluster:vexplain_results_needing_action:immediate` | nothing | a cluster that is shut down every night: new in the daytime, and still open after three days |
| takes the most of the three days | `min_over_time(playbook_cluster:vexplain_results_needing_action:immediate[3d])` | `max_over_time(playbook_cluster:vexplain_results_needing_action:immediate[3d])` | a backlog of five, and all of three more are fixed in time (and 2 more) |
| counts what is new when a cluster comes back as old | `min_over_time(playbook_cluster:vexplain_results_needing_action:immediate[3d]) < last_over_time(playbook_cluster:vexplain_results_needing_action:immediate[1w] offset 3d) or last_over_time(playbook_cluster:vexplain_results_needing_action:immediate[1w] offset 3d)` | `min_over_time(playbook_cluster:vexplain_results_needing_action:immediate[3d]) and last_over_time(playbook_cluster:vexplain_results_needing_action:immediate[1w] offset 3d)` | a cluster is off for the weekend, and comes back with two new ones |
| starts the three days anew with each rollout | `offset 30m )[1h:5m])` | `offset 30m )[1m:1m])` | open for three days, across a restart of the hub, a rollout and two outages |
| fires after two days | `min_over_time(playbook_cluster:vexplain_results_needing_action:immediate[3d]) < last_over_time(playbook_cluster:vexplain_results_needing_action:immediate[1w] offset 3d) or last_over_time(playbook_cluster:vexplain_results_needing_action:immediate[1w] offset 3d)` | `min_over_time(playbook_cluster:vexplain_results_needing_action:immediate[2d]) < last_over_time(playbook_cluster:vexplain_results_needing_action:immediate[1w] offset 2d) or last_over_time(playbook_cluster:vexplain_results_needing_action:immediate[1w] offset 2d)` | a cluster that is shut down every night: new in the daytime, and still open after three days (and 6 more) |
| fires for as long as anything is overdue | `max_over_time(playbook_cluster:vexplain_results_needing_action:overdue[1d] offset 1d) or max_over_time(playbook_cluster:vexplain_results_needing_action:overdue[1w] offset 1d) or playbook_cluster:vexplain_results_needing_action:overdue * 0` | `playbook_cluster:vexplain_results_needing_action:overdue * 0` | a cluster that is shut down every night: new in the daytime, and still open after three days (and 4 more) |
| compares with the day that it is about | `playbook_cluster:vexplain_results_needing_action:overdue[1d] offset 1d)` | `playbook_cluster:vexplain_results_needing_action:overdue[1d])` | a cluster that is shut down every night: new in the daytime, and still open after three days (and 6 more) |
| stays silent when the first ones are overdue | `or playbook_cluster:vexplain_results_needing_action:overdue * 0` | nothing | a cluster that is shut down every night: new in the daytime, and still open after three days (and 2 more) |

## VexplainModelFailing

| The broken rule … | Replace | With | Caught by the situation |
|---|---|---|---|
| also fires when the model answered within the hour | `[1h])) >= 10 unless on (name, model) sum by (name, model) (increase(vexplain_llm_requests_total{outcome="ok"}[1h])) > 0` | `[1h])) >= 10` | one model fails in four cases within a minute, and its namesake at another endpoint works |
| also fires when the model answered within the day | `[1d])) >= 10 unless on (name, model) sum by (name, model) (increase(vexplain_llm_requests_total{outcome="ok"}[1d])) > 0` | `[1d])) >= 10` | one model fails in four cases within a minute, and its namesake at another endpoint works (and 1 more) |
| looks at the last hour alone | `[1d])) >= 10` | `[1d])) >= 10000` | one model fails in four cases within a minute, and its namesake at another endpoint works (and 2 more) |
| looks at the last day alone | `[1h])) >= 10` | `[1h])) >= 10000` | a model worked in the morning and fails since, while its namesake at another endpoint works |
| also fires while the ModelConfig isn't Ready | `unless on (name) max by (name) (vexplain_ready{kind="ModelConfig"}) == 0` | nothing | a model whose ModelConfig isn't Ready is told once |
| fires after three failures, which one case can make | `[1h])) >= 10` | `[1h])) >= 3` | a model worked in the morning and fails since, while its namesake at another endpoint works (and 1 more) |
| takes the answer of another ModelConfig's model of the same name | `unless on (name, model) sum by (name, model) (increase(vexplain_llm_requests_total{outcome="ok"}[1h]` | `unless on (model) sum by (model) (increase(vexplain_llm_requests_total{outcome="ok"}[1h]` | a model worked in the morning and fails since, while its namesake at another endpoint works |
| goes on for a day after an admin took the model off | `and on (name, model) last_over_time(vexplain_llm_requests_total[5m])` | nothing | a model and a tool that only fail, until an admin takes the tool off and names another model |

## VexplainToolFailing

| The broken rule … | Replace | With | Caught by the situation |
|---|---|---|---|
| counts refusals as failures | `vexplain_tool_calls_total{outcome="error"}[1h]` | `vexplain_tool_calls_total{outcome!="ok"}[1h]` | a tool fails, and another refuses the agent's own mistakes |
| looks at the last hour alone | `[1d])) >= 3` | `[1d])) >= 10000` | one case every two hours, each with one call of a tool that fails (and 1 more) |
| also fires while the MCPServer isn't Ready | `unless on (name) max by (name) (vexplain_ready{kind="MCPServer"}) == 0` | nothing | a tool whose server isn't Ready is told once |
| goes on for a day after an admin took the tool off | `and on (name, tool) last_over_time(vexplain_tool_calls_total[5m])` | nothing | a model and a tool that only fail, until an admin takes the tool off and names another model |
