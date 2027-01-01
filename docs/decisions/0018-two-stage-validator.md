# 0018 A deterministic validator checks every proposal; a playbook says what a pass needs

- **Status:** Accepted on 2026-12-04, with the triage plane's design. Refined by
  [0059](0059-validations-read-evidence-by-name.md), proposed on 2027-01-01: validations read the evidence by name.
- **Design:** [triage plane](../design/triage-plane.md), sections 3 and 12.

## Context

Before V1, the validator was Go code for container CVEs, and a "not affected" needed one collector's answer. V1 serves
any playbook, V1's collectors answer nothing about a fix, and the agent may use tools of registered MCP servers.

## Decision

- **`vexplain-mcp` checks every proposal before a run may end,** in two deterministic stages.
- **For every playbook, in code:** each claim cites entries of the run's ledger that didn't fail, and a pass or a skip
  cites at least one fresh record or one tool's result. Context, a stale record or a failed call supports nothing.
- **For each playbook, in CEL:** its `validations` say what a pass or a skip needs. A playbook without any gets no
  pass and no skip from the agent.
- **A tool's result may support a pass.** Registering an MCP server is the administrator's decision that it may.
- **One repair,** then the run ends with no verdict.
- **The validator decides what reaches a person, never what counts.** A pass still waits for a Verdict.

## Consequences

- A new playbook gets fail and warn from the agent at once, and a pass once it says what a pass needs.
- A page that is wrong or was planted can reach a reviewer as part of a proposed pass; the reviewer is the gate.
- For the proposals that a standing Verdict accepts unread, the validator is the one check.

**Precedents:** Kubernetes' ValidatingAdmissionPolicy, CEL over the object with a message per rule; Dependency-Track's
vulnerability policies in CEL.
