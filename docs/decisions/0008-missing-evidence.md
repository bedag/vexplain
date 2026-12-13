# 0008 Missing evidence never settles; only the findings source is required

- **Status:** Accepted on 2026-11-27, from the owner's design session; its amendments of 2026-11-28 await the owner's
  confirmation. Refined by [0027](0027-rules-are-expressions.md) on 2026-12-13 (proposed): a rule whose outcome reads
  evidence counts as towards fail while it can't run.
- **Design:** [data plane](../design/data-plane.md), sections 6.3 and 6.4.

## Context

Images that couldn't be scanned read as clean on some clusters, because no evidence meant no finding. And a list of
rules that falls through past a guard whose evidence is missing lets a later rule pass a finding that the guard would
have held open.

## Decision

- **A rule whose input is missing or stale doesn't settle.** After a rule towards pass or skip, the next rule decides.
  A rule towards fail or warn that can't run holds the finding open: the first later rule that settles ends the walk,
  a pass or skip that it gives turns into warn, naming the rule that couldn't run and the input it lacked, and a fail
  or warn that it gives stands. Missing evidence never moves an outcome towards pass.
- **The findings source is required.** When a subject has none, its result is error, with the missing type named.
  When it covers less of the subject than the playbook's minimum, the subject reads as partly checked, even with no
  findings. The minimum is 100 unless the playbook sets one, and a record that doesn't state its coverage counts as 0.
- **There is no Required or Optional per rule.**

## Consequences

- What can't be shown reads as an error, never as a pass.
- A playbook stays Ready while some of its rules have no collector; its status lists them. A rule towards fail or warn
  that no collector feeds holds every finding open.

**Precedents:** XACML's first-applicable rule combining: a rule that can't be evaluated is indeterminate, and the
policy doesn't fall through to a later permit.
