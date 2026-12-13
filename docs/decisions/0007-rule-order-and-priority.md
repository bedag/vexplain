# 0007 Rules run in list order, unless a priority says otherwise; the first that settles wins

- **Status:** Accepted on 2026-11-27, from the owner's design session. Refined by [0027](0027-rules-are-expressions.md)
  on 2026-12-13 (proposed): a rule whose outcome reads evidence also runs after a finding is settled.
- **Design:** [data plane](../design/data-plane.md), section 4.3.

## Context

The most cautious outcome won, whatever the order. So a workload's own mitigation could never settle a finding that
a rule on the image's evidence marked as affected.

## Decision

- **A playbook's rules run in list order.** The list is atomic, so Kubernetes keeps its order, and each rule appears
  once.
- **A priority may reorder them:** it defaults to 0, a higher priority runs first, and equal priorities keep their list
  order. It belongs to the playbook's entry, not to the Rule.
- **The first rule that settles a finding decides it.** Notes, rules without an outcome, always run.

## Consequences

- A mitigation in one workload can settle a finding there, ahead of a rule on the image.
- The order of a playbook carries part of the safety against a false pass; a pass still needs a rule that saw its
  evidence (0008).

**Precedents:** firewall rule lists and init containers keep their list order; Kubernetes' PriorityClass ranks by a
number where higher wins.
