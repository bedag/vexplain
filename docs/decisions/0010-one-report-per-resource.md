# 0010 One report per resource, in OpenReports' shape, on the resource's cluster

- **Status:** Accepted on 2026-11-27, from the owner's design session; the kinds renamed on 2026-12-10
  ([0023](0023-names-say-whose-server.md)); who writes a remote cluster's reports settled on 2026-12-11, from the
  owner's remote-spokes design session.
- **Design:** [data plane](../design/data-plane.md), section 7.

## Decision

- **Each reported resource has one report** in its own namespace on its own cluster, holding the results of every
  playbook and subject that touch it.
- **It follows OpenReports' Report in shape,** in vexplain's own API group, until OpenReports leaves alpha. Its kinds
  are vexplain's own, so that no other group's `reports` is mistaken for it: `ResourceReport` and, for a cluster-scoped
  resource, `ClusterResourceReport`.
- **Its name derives from its resource's group, kind and name,** and the hub labels each report it writes
  `app.kubernetes.io/managed-by: vexplain`: it compares, rewrites and deletes only the reports that carry the label.
- **Owners find a resource's report with field selectors** on `scope.kind` and `scope.name`, rather than with labels:
  a label value holds at most 63 characters, while a resource's name can hold 253.
- **The hub builds each report and writes it into the resource's cluster,** through that cluster's Spoke
  ([0026](0026-workers-per-spoke.md)), for the hub's own cluster and every remote one alike. The cluster's spoke API
  server only stores what the hub writes.
- **A report is written whole,** with an update, as Kyverno and Trivy Operator write theirs. Sending only the changed
  rows as a patch waits until a fleet shows that the traffic hurts; the change would stay inside the report builder.
- **The SOC's fleet view** is served by the hub, from the results and reports it holds.

## Consequences

- Owners read their reports with kubectl, and keep reading them while the hub is down.
- A lookup by resource reads the namespace's reports to filter them.
- Moving to OpenReports later changes the group and the kind, not the shape.
- A report that someone else writes into the group stays as it is, unless the hub needs its name.
- Two copies of each result: the hub's `Result`, and its row in its resource's report. Both live in API servers'
  stores, not in etcd.
- A changed row sends its whole report to the cluster, at most 10000 rows or 8 MiB; batching folds a run's changes to
  one report into one write.

**Considered:**

- The hub publishing each result to its cluster, and a builder on the spoke storing the reports from them: three
  copies of each result, and a loop on every spoke.
- The hub publishing each result to its cluster, and the spoke API server assembling the reports when they are read:
  two copies, but no reports project works that way, and vexplain would invent a report's resource version, its
  paging and its watch events.
- The spoke reading its results from the hub: every spoke would hold a credential for the hub
  ([0012](0012-hub-and-spoke.md)), and its reports would fail with the hub.

**Precedents:** Kyverno writes one report per resource, merged from per-resource intermediates that it then deletes, with each result naming its policy, and labels the reports it
manages `app.kubernetes.io/managed-by: kyverno`. `kubectl describe` finds a resource's Events with field selectors on
their `involvedObject`.
