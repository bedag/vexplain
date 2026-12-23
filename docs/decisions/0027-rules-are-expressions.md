# 0027 A rule states its outcome, message and properties in CEL

- **Status:** Accepted on 2026-12-13, from the owner's design session on the triage collector. It refines
  [0007](0007-rule-order-and-priority.md) and [0008](0008-missing-evidence.md). Refined by
  [0039](0039-a-rule-says-how-soon-to-act.md) on 2026-12-17: a fourth expression says how soon to act.
- **Design:** [data plane](../design/data-plane.md), sections 3, 4.3 and 6.4.

## Context

A Rule's outcome was a fixed value, and its properties a list of fixed keys, each with a CEL value. Evidence that
carries a decision about a finding, such as the triage collector's record of what counts, holds the outcome and an open
map of properties that a person wrote. With fixed fields, a playbook needed one rule per outcome, four of them and a
note, and could hand on only the property keys that its author knew in advance.

## Decision

- **A Rule's conclusion is three CEL expressions:** `outcomeExpression`, which gives `Pass`, `Fail`, `Skip` or `Warn`,
  `messageExpression`, and `propertiesExpression`, which gives a map of strings to strings. They replace `outcome` and
  `properties`.
- **A rule without an `outcomeExpression` is a note;** one whose `outcomeExpression` gives `''` is a note for that
  finding alone. Any other value fails the rule, and so does a property value that isn't a string, or more than 32
  entries.
- **A constant outcome points one way before the rule runs,** as a fixed outcome did, so 0007 and 0008 hold for it as
  they did.
- **An outcome that reads evidence counts as towards fail while the rule can't run,** so missing evidence never moves
  a finding towards pass. With several records it settles towards fail or warn when any record gives one, the most
  cautious, and towards pass or skip only when every record gives that same outcome. It runs also after a finding is
  settled, since it may be a note for that finding.

## Consequences

- One rule hands on what a record decides: its outcome, its message and its properties alike.
- A rule can give one property per item it found, and hand on a map that a collector delivers.
- Every existing rule changes form: `outcome: Fail` becomes `outcomeExpression: "'Fail'"`, and each list of properties
  a map literal. The API is alpha, so the samples, the use cases' rules and the fixtures move at once.
- A playbook that lists a rule whose outcome reads evidence holds its passes open while that evidence is missing.

**Precedents:** Trivy and Grype take a finding's fate from a VEX statement's status, not from a fixed rule; Prometheus
alerting rules template their labels; OpenReports' result `properties` is an open map.
