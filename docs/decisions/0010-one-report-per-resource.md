# 0010 One report per resource, in OpenReports' shape, on the resource's cluster

- **Status:** Accepted on 2026-11-27, from the owner's design session; the kinds renamed on 2026-12-10
  ([0023](0023-names-say-whose-server.md)).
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
- **The SOC's fleet view** is served by the hub, from the results and reports it holds.

## Consequences

- Owners read their reports with kubectl, and keep reading them while the hub is down.
- A lookup by resource reads the namespace's reports to filter them.
- Moving to OpenReports later changes the group and the kind, not the shape.
- A report that someone else writes into the group stays as it is, unless the hub needs its name.

**Precedents:** Kyverno writes one report per resource, with each result naming its policy, and labels the reports it
manages `app.kubernetes.io/managed-by: kyverno`. `kubectl describe` finds a resource's Events with field selectors on
their `involvedObject`.
