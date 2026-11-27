# 0009 The hub runs every playbook, once per subject, and rebuilds reports at the end of a run

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [data plane](../design/data-plane.md), section 6.

## Decision

- **The engine runs in the hub controller.** It runs each playbook once per subject, for every resource the subject
  touches, workload rules included.
- **A run ends by rebuilding** the report of each touched resource from all of its results, of every playbook and
  subject, and writing it into the resource's cluster when it changed. Reports are never written before a run ends,
  and never merged with what a spoke holds.

## Consequences

- One engine, in one place; each subject is judged once for the fleet.
- A playbook or rule change queues only that playbook's subjects.

**Precedents:** the controller pattern: a work queue keyed by subject, and a map from any changed record to the keys
that depend on it.
