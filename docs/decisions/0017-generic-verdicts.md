# 0017 The agent proposes in an Assessment; one Verdict per case is what a person reviews

- **Status:** Proposed on 2026-12-04, with the triage plane's design. It is accepted once the owner approves that
  design.
- **Design:** [triage plane](../design/triage-plane.md), sections 3, 8, 9 and 10.

## Context

Before V1, an agent's "not affected" or "fixed" became a VexStatement that a person reviewed, a kind for CVEs alone.
V1's playbooks share one set of outcomes, and a use case's words are properties (0005).

## Decision

- **The agent's run ends in an Assessment,** which holds its proposal with its claims, or no verdict. The agent never
  writes what counts.
- **A Verdict replaces the VexStatement,** for every playbook and every outcome: pass, fail, warn or skip, with a
  reason and properties such as `vex.status`.
- **One Verdict per case.** It takes its case's name, so the API server refuses a second one. The hub opens it for a
  proposal, and a person may write one.
- **A person reviews the Verdict.** A fail counts while it waits; a pass or a skip counts once accepted. A wrong
  Verdict is deleted, or rejected with the reason.
- **A Verdict counts only for the evidence it was decided on.**
- **Verdicts come back as evidence** (0001), through a collector built with the SDK, with one record about every
  subject, "no verdicts" included (0021).

## Consequences

- One review serves every use case, and nothing has to rule which of several verdicts stands.
- A rule that reads verdicts finds its input for every subject, so it can run above a playbook's guards (0008).
- When a case is judged again, its earlier Verdict is replaced; the earlier run's ledger stays.

**Precedents:** RHACS's vulnerability exceptions, requested and then approved; Kyverno's PolicyException, written by
hand and guarded by RBAC; OpenVEX's statuses, carried as properties.
