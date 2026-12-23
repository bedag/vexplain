# 0044 Teams read their reports, and a report carries its urgency

- **Status:** Accepted on 2026-12-23, from the owner's joint review on kind of 2026-12-22, which re-cut a draft that gave teams the SOC's dashboards on the hub. It builds on
  [0010](0010-one-report-per-resource.md) and [0041](0041-one-label-for-what-needs-action.md).
- **Design:** [the view for namespace users](../design/namespace-view.md), sections 4 to 6 and 8, and the
  [data plane](../design/data-plane.md), section 7.1.

## Context

Teams own workloads in namespaces on several clusters. The hub writes a report per resource into the resource's
namespace on its cluster, which whoever may view the namespace reads with kubectl, also while the hub is down
([0010](0010-one-report-per-resource.md)). A report doesn't say whether it holds something that needs action: kubectl
shows its name and age, and its rows lie inside it, where no server filters them. The draft gave teams the SOC's
dashboards on the hub, cut to their namespaces, with a kind for a namespace of the fleet and rights by its name: a new
kind, rights on the hub, and one owner for each namespace name on every cluster.

## Decision

- **Teams read their `ResourceReport`s with kubectl,** cluster by cluster, with the `view` that they hold. Their rights
  don't change.
- **Each report, and each `ClusterResourceReport`, carries the label `cluster.vexplain.bedag.ch/urgency`:** the most
  urgent step among its results that are neither pass nor skip, counted over all of them as its summary counts them,
  rows cut or not: `Immediate`, `OutOfCycle`, `Scheduled` or `Defer`. A report without such a step carries none. The
  hub's report builder sets it.
- **What needs action is `urgency in (Immediate,OutOfCycle)`,** the steps of [0041](0041-one-label-for-what-needs-action.md):
  `kubectl get resourcereports -l 'cluster.vexplain.bedag.ch/urgency in (Immediate,OutOfCycle)'`.
- **The spoke's API server shows a report's table in words that teams know:** KIND, RESOURCE, URGENCY, FAILED (fail),
  OPEN (warn), NOT CHECKED (error) and AGE, each with a description, and PASSED and SKIPPED with `-o wide`.
- **One view of a team's namespaces across clusters, on the hub, is parked** until teams ask for one.

## Consequences

- Nothing new to grant, and nothing on the hub for teams; what a team reads stays readable while the hub is down.
- A team asks each of its clusters, and gets no lookups of the fleet's evidence, such as the packages of its images.
- A report carries `Immediate` or `OutOfCycle` exactly when one of its results needs action by the rule that sets the
  hub's `fleet.vexplain.bedag.ch/needs-action`, so a team's list and the SOC's agree for every resource that has a
  report. One that can't be placed and had no report before, or whose namespace is gone, has none.
- A report whose step changes is written again, as when its rows change.
- A report that holds an error row in place of its rows, since the spoke refused it or its resource can't be placed,
  carries the step of the results that it stands for, so that a team that lists by urgency doesn't miss the resource.

**Considered:**

- The SOC's dashboards cut to a team's namespaces, at addresses on the hub with rights by the namespace's name: parked,
  with what the draft found.
- Grafana reading the reports: the API and a token on every cluster, a data source per cluster, and whole reports, up
  to 8 MiB each, in each panel.
- A label that says only whether a report needs action: it says less than its name, and nothing of what can wait.
- `priority` as the label's name: vexplain's priority is the order of rules ([0007](0007-rule-order-and-priority.md)).
- Columns in OpenReports' words, as Kyverno prints them: words that teams don't know.

**Precedents:** Kyverno's PolicyReports and Trivy Operator's VulnerabilityReports, read with kubectl namespace by
namespace, with their counts in the table, Trivy Operator's behind `-o wide`; kubectl, which leaves out a column whose
priority isn't 0 unless asked for `-o wide`.
