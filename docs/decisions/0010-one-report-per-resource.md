# 0010 One report per resource, in OpenReports' shape, on the resource's cluster

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [data plane](../design/data-plane.md), section 7.

## Decision

- **Each reported resource has one report** in its own namespace on its own cluster, holding the results of every
  playbook and subject that touch it.
- **It follows OpenReports' Report** in vexplain's own API group, until OpenReports leaves alpha.
- **The SOC's fleet view** is served by the hub, from the results and reports it holds.

## Consequences

- Owners read their reports with kubectl, and keep reading them while the hub is down.
- Moving to OpenReports later changes the group, not the shape.

**Precedents:** Kyverno writes one report per resource, with each result naming its policy.
