# 0039 A rule says how soon to act on a finding, in SSVC's four steps

- **Status:** Accepted on 2026-12-17, from the owner's design session on what needs action. It refines
  [0027](0027-rules-are-expressions.md).
- **Design:** [what needs action now](../design/needs-action.md), sections 3, 4 and 7.

## Context

Dashboards, alerts and the analyst's agent each need to know which findings can't wait. A sample note set the property
`urgency` to `high` on exposed workloads. The word said how bad something is and not when to act, nothing in the API
told the author of another use case that it meant anything, and no code read it. Any evidence could set it too: an
agent's proposed fail counts at once, and its properties come along.

## Decision

- **A Rule has a fourth expression for its conclusion, `urgencyExpression`,** which gives `Immediate`, `OutOfCycle`,
  `Scheduled`, `Defer`, or `''` when the rule can't say. Any other value fails the rule. The steps are SSVC's set
  `ssvc:DSOI:1.0.0`, which the field's documentation names.
- **The first rule that gives one decides,** by priority and then by the list, as for the outcome. So a rule can lower
  what a later one would rate higher.
- **The engine writes it into the result,** as the property `urgency`. A result that needs action
  ([0041](0041-one-label-for-what-needs-action.md)) also names the rule that gave it, as `urgencyRule`, and the type
  of evidence that a rule before it lacked, as `urgencyMissingEvidence`: its urgency is then only assumed. A rule's
  own property of these names gives way, so neither evidence nor an agent sets them.
- **A rule that fails ends the verdict and not the search for the urgency:** the rules go on as if it weren't there. A
  rule that passes or skips the finding gives none.
- **When several records deliver one finding, the most urgent step stands,** whichever outcome does.
- **No field after this one, and no second form.** A fixed step is written as an expression, as a fixed outcome is.

## Consequences

- Every use case marks its findings in its own rules. What no rule marks has no urgency.
- A finding that doesn't need action doesn't say which rule rated it. In return, a collector's outage doesn't rewrite
  every result of its cluster.
- A rule that gives `urgency` as a property still compiles, and the property is dropped until the rule is rewritten.
- Where the urgency rules stand among a playbook's other rules doesn't matter, only their order among themselves.
- A use case whose urgency rests on evidence ends with a rule that needs none, where it can. Otherwise its findings
  have no urgency while that evidence is missing.

**Considered:**

- An ordinary property that the hub reads: no new field, but an agent could lower the urgency of an exploited
  vulnerability wherever a playbook runs the triage rule first.
- An expression in the playbook, as `triage.matchConditions`: it sees no evidence, such as a workload's exposure.
- A plain word beside the expression, as ValidatingAdmissionPolicy has `message` and `messageExpression`: easier to
  read, and two ways to write one thing.
- SSVC's own word for the outcome, priority: a playbook's rules have a `priority` already, for their order.

**Precedents:** SSVC's steps for whoever applies patches; the field with which a Falco rule, a Sigma rule and a policy
of Red Hat's ACS each say how much they matter.
