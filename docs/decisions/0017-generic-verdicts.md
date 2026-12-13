# 0017 The agent proposes in an Assessment; a person's Verdict decides, for one Assessment or for many

- **Status:** Accepted on 2026-12-04, with the triage plane's design. Refined by
  [0028](0028-triage-decisions-as-evidence.md) on 2026-12-13 (proposed): what counts comes back through the triage
  collector, one record per subject.
- **Design:** [triage plane](../design/triage-plane.md), sections 3, 8, 9 and 10.

## Context

Before V1, the hub proposed one VexStatement for each agent's "not affected" or "fixed", a kind for CVEs alone, and a
person reviewed each. V1's playbooks share one set of outcomes (0005), and one decision about a vulnerability has to
cover every image it concerns.

## Decision

- **The agent's run ends in an Assessment,** one per case, which holds its proposal with its claims, or no verdict.
  The agent never writes what counts.
- **A Verdict replaces the VexStatement,** for every playbook and every outcome. A person writes it, never the hub.
- **A Verdict selects Assessments with a label selector,** one or thousands, also those that match later, and states
  the outcome for them. It holds no case of its own, and it stays editable.
- **A Verdict can overrule the agent,** in either direction, so the SOC can rule a finding out and close it. An
  overruling shows in the Verdict's status and in the Assessment's.
- **A proposed fail counts at once;** a pass or a skip counts once a Verdict says so. When Verdicts disagree, the
  more cautious outcome counts.
- **An Assessment counts only for the evidence it was made on.**
- **What counts comes back as evidence** (0001), through a collector that is designed after the rest is built.
- **What the agent learns from earlier decisions** is designed after the rest is built, too.

## Consequences

- One decision serves every case of a finding, and every use case.
- A Verdict is a standing decision: a new Assessment that its selector matches is decided without a new look.
- A selector that is too wide can pass what the agent found to fail; selecting on the proposal's outcome prevents
  it.

**Precedents:** RHACS's vulnerability exceptions, whose scope runs from one image to every image; Kubernetes' label
selectors; Dependency-Track's vulnerability policies, which apply an analysis to whatever matches.
