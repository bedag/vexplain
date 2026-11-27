# 0008 Missing evidence never settles; only the findings source is required

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [data plane](../design/data-plane.md), sections 6.3 and 6.4.

## Context

Images that couldn't be scanned read as clean on some clusters, because no evidence meant no finding.

## Decision

- **A rule whose input is missing or stale doesn't settle.** The next rule decides; since a pass needs a rule that saw
  its evidence, the fallback is the cautious one.
- **The findings source is required.** When a subject has none, its result is error, with the missing type named.
  When it covers less of the subject than the playbook's minimum, the subject reads as partly checked, even with no
  findings.
- **There is no Required or Optional per rule.**

## Consequences

- What can't be shown reads as an error, never as a pass.
- A playbook stays Ready while some of its rules have no collector; its status lists them.
