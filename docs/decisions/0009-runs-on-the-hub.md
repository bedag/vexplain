# 0009 The hub runs every playbook, once per subject, and rebuilds reports from the stored results

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [data plane](../design/data-plane.md), sections 6 and 7.2.

## Decision

- **The engine runs in the hub controller.** It runs each playbook once per subject, for every resource the subject
  touches, workload rules included.
- **Reports follow the stored results.** A report builder beside the engine reads the results alone. Once a cluster's
  results have stopped changing for a moment, it rebuilds the report of each touched resource from all of its results,
  of every playbook and subject, and writes it into the resource's cluster when it changed. Reports are never merged
  with what a spoke holds.
- **The engine is the only writer of Results,** and the hub API server checks them: a Result's name and its labels
  derive from its fields, which are its playbook, subject, resource and cluster, and the fields of its finding
  ([0031](0031-labels-that-find-results.md)). The server refuses a Result whose labels disagree with its fields, or
  whose name isn't of the form `<playbook>-<40 lowercase hex digits>`; it doesn't recompute the hash, since the engine
  hashes the finding before fitting it into the Result's bounds. The report builder lists a cluster's Results by the
  cluster label.

## Consequences

- One engine, in one place; each subject is judged once for the fleet.
- A playbook or rule change queues only that playbook's subjects.
- The engine and the report builder share nothing but the results, so each is tested on its own, and results that the
  garbage collector deletes with their playbook leave the reports as surely as those a run deletes.

**Precedents:** the controller pattern: a work queue keyed by subject, and a map from any changed record to the keys
that depend on it. The EndpointSlice controller batches a burst of pod changes into fewer writes.
