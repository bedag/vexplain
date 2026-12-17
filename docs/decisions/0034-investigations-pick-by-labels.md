# 0034 An Investigation picks its results by labels, and narrows them with CEL

- **Status:** Proposed on 2026-12-17, from the owner's design session on the SOC's casework. It builds on
  [0031](0031-labels-that-find-results.md) and [0041](0041-one-label-for-what-needs-action.md).
- **Design:** [the SOC's casework](../design/soc-casework.md), section 7.1.

## Context

An Investigation names its cases with CEL conditions alone. The hub can't tell from an expression which results it
needs, so for each Investigation it reads every result of the playbook, every minute, and one evidence record more for
each open case where a condition reads the finding. In a big fleet, one such look takes minutes.

## Decision

- **An Investigation gets an optional `resultSelector`,** a Kubernetes label selector over the Results. A case is picked
  when one of its results matches, and keeps the counts of all of them.
- **The CEL conditions stay,** and narrow what the selector picked.
- **The order of the waiting cases is worked out from their own results,** and not from all of the playbook's.

## Consequences

- An Investigation about one vulnerability reads only what is about it, and so does one about everything that needs
  action, or about one cluster.
- No use case's word is in the API: a finding's labels are named after the fields of its playbook.
- An analyst's agent needs no label. `vexplain-mcp` writes the selector from the value that they name.
- An Investigation without a selector still reads everything.

**Considered:**

- A field for the finding, such as `vulnerabilityID`: it reads as made for one use case, and playbooks name their
  findings as they like.
- CEL alone, with a hub that understands which expressions are simple: nobody could tell from an expression whether it
  is fast.

**Precedents:** the Verdict's `assessmentSelector`; Services and NetworkPolicies, which pick by labels; Kubernetes'
admission policies, which take a label selector first and CEL after it.
