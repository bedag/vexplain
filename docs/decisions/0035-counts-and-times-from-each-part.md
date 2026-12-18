# 0035 vexplain tells Prometheus counts and times, each from the part that knows them

- **Status:** Accepted on 2026-12-17, from the owner's design session on metrics.
- **Design:** [metrics](../design/metrics.md), sections 3 to 8 and 10.

## Context

Before V1, vexplain told Prometheus every open finding as a series of its own, so the series grew with the findings. V1
tells it nothing of its own yet. Live installs have shown what is missed: more than once, the fleet looked clean or
vexplain looked healthy while the hub saw less than it seemed to.

## Decision

- **Counts and times, never lists.** No label names a vulnerability, an image, a workload, a namespace or an
  Investigation, and none holds a text that a collector chooses.
- **One count follows the fleet:** the results, by playbook, cluster, outcome and the rule that decided. A second one
  counts what needs action, by its urgency.
- **Each part of the picture says when it was last up to date:** each collector, what the hub reads of each cluster, its
  reports, the results, what triage decides, the fleet view's rows and the known vulnerabilities. A part with nothing
  to do is up to date. One that hangs, that fails or that hears nothing isn't.
- **A record that vexplain refuses is counted,** since no result shows that it is missing.
- **Each object of the configuration says whether it is in effect:** Ready, for its latest change.
- **Each part reports its own numbers.** The hub's manager reports everything about the fleet, `vexplain-agent` its
  model requests and tokens, `vexplain-mcp` the tool calls, and the hub API server its rows.
- **A missing series means "not known",** and 0 means none. After a restart, a count is missing until it is complete.
  What needs action is missing during an outage too, while a collector that the playbook reads is away: findings that
  somebody passed are open again then, and none of it is news.

## Consequences

- The number of series grows with the clusters, the playbooks and their rules, and not with the findings.
- `vexplain-agent` and `vexplain-mcp` each serve a second port, for metrics alone. The port on which `vexplain-agent`
  takes cases stays the hub's manager's.
- The names and labels of the series are a contract: dashboards and an admin's own rules rest on them.
- Which findings are behind a number is for the fleet view, the reports and the labels on the results to say.

**Considered:**

- A series for each finding, as before V1.
- Labels that each playbook names, as Red Hat's ACS lets an admin list them: more flexible, and it needs a cap.
- The hub's manager reporting the agent's numbers from finished runs: no new port, but a run that ends without a
  submission leaves no token count.
- kube-state-metrics for what is Ready: no code, but every admin has to configure it, and the feature is frozen.
- The metrics of client-go's work queues for what is behind: they read 0 while the hub hears nothing.

**Precedents:** Gatekeeper tells a total and leaves the list to its API; Trivy Operator leaves the series for each
vulnerability off by default; Prometheus' remote write tells up to which time it has sent.
