# 0013 CRDs hold configuration and what can't be rebuilt

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [architecture](../design/architecture.md), section 6.

## Decision

- **Configuration is CRDs:** Collectors, Rules, Playbooks, Spokes and the agent's settings.
- **The triage plane's records are CRDs:** Investigations, Assessments and Verdicts. The agent's ledger is a kind of
  the hub API server, kept apart from what can be rebuilt.
- **Everything else is in the aggregated API servers** (0011), and can be rebuilt.

## Consequences

- `ImageInventory`, `ImageVerdicts` and the Evidence CRD go.
- etcd's backup and the hub's kept store cover everything that can't be rebuilt.
