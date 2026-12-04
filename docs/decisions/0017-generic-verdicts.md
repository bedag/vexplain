# 0017 The agent proposes in an Assessment; a person's Verdict accepts or rejects proposals

- **Status:** Proposed on 2026-12-04, with the triage plane's design. It is accepted once the owner approves that
  design.
- **Design:** [triage plane](../design/triage-plane.md), sections 3, 8, 9 and 10.

## Context

Before V1, the hub proposed one VexStatement for each agent's "not affected" or "fixed", a kind for CVEs alone, and a
person reviewed each. V1's playbooks share one set of outcomes (0005), and one decision about a vulnerability has to
cover every image it concerns.

## Decision

- **The agent's run ends in an Assessment,** one per case, which holds its proposal with its claims, or no verdict.
  The agent never writes what counts.
- **A Verdict replaces the VexStatement,** for every playbook and every outcome. A person writes it, never the hub.
- **A Verdict selects Assessments with a label selector,** one or thousands, also those that match later, and says
  whether their proposals are accepted or rejected. It holds no case of its own, and it stays editable.
- **A Verdict states no outcome of its own.** Nothing passes that the agent didn't propose and a person didn't
  accept.
- **A proposed fail counts at once;** a pass or a skip counts once accepted. When Verdicts disagree, the more
  cautious result counts.
- **An Assessment counts only for the evidence it was made on.**
- **What counts comes back as evidence** (0001), through a collector that is designed after the rest is built.

## Consequences

- One decision serves every case of a finding, and every use case.
- A Verdict is a standing decision: a new Assessment that its selector matches is decided without a new look.
- A person can't close a finding that the agent couldn't settle; that takes a rule.

**Precedents:** RHACS's vulnerability exceptions, whose scope runs from one image to every image; Kubernetes' label
selectors; Dependency-Track's vulnerability policies, which apply an analysis to whatever matches.
