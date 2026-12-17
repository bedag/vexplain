# 0016 Cases are handed to runners over A2A

- **Status:** Accepted on 2026-12-04, with the triage plane's design. It replaces the pull model that
  the owner chose before V1. [0042](0042-a-persons-agent-works-a-case.md), proposed on 2026-12-17, adds a second way:
  a person's own agent takes its cases through `vexplain-mcp`.
- **Design:** [triage plane](../design/triage-plane.md), sections 3 and 14.

## Context

Before V1, vexplain's workers claimed cases through the Kubernetes API with a lease, which survived restarts and
served vexplain's own runner alone. The owner wants A2A built in from the start, so that an agent on Agent Substrate,
which kagent hosts behind A2A, can take vexplain's cases.

## Decision

- **The triage controller hands each case to a runner over A2A 1.0,** vexplain's own runner included.
- **The message names the case and nothing more.** The runner gets the case, its instructions and its limits from
  `vexplain-mcp`. No credential travels in a message: each side authenticates with its own ServiceAccount token.
- **A run ends with its submission in the ledger,** not with the A2A task's state. The task's ID is kept in the
  Assessment's status when the runner names it, and nothing depends on it.
- **A failed or silent run is handed out again,** five times at most, then the case ends with no verdict.

## Consequences

- A restart of the hub's manager drops no case, and no lease is written to etcd.
- vexplain's runner is an A2A server like any other, so the path that foreign agents use is tested from the start.
- V1 calls an agent on Agent Substrate; it doesn't host its own runner there.

**Precedents:** A2A 1.0, the Linux Foundation's protocol between agents; kagent serves each of its agents behind it.
