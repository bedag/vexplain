# 0013 CRDs hold configuration and durable review records; bulky triage state lives in its own SQL database

- **Status:** Accepted on 2026-11-27; revised on 2026-12-03 for the triage plane design.
- **Design:** [architecture](../design/architecture.md), section 6; [triage plane](../design/triage-plane.md).

## Decision

- **Configuration is CRDs:** Collectors, Rules, Playbooks, Spokes, `AgentProfile`, `ModelConfig` and `MCPServer`.
- **Small, durable triage records are CRDs:** `Investigation`, `Assessment` (lean status only, ~3 writes per run with A2A dispatch), and `Verdict` (human-reviewable, GitOps-friendly, backed up with etcd).
- **Bulky and high-churn triage state lives in its own SQL database** (`vexplain_triage`, or `triage.db` on SQLite) on the same database server as the hub: **Ledgers** (full tool outputs), async runner task/queue state, and the hybrid RAG index.
- **Everything in the data plane** (`Evidence`, `Result`, `Report`) lives in the aggregated API servers' own database (`vexplain_data` / `data.db`, 0011) and can be rebuilt without touching `vexplain_triage`.

## Consequences

- `ImageInventory`, `ImageVerdicts` and the Evidence CRD go.
- etcd never carries multi-megabyte ledgers or high-frequency queue/lease writes, while operators still maintain only one database server.
- Backups cover etcd (config and `Verdict`s) plus `vexplain_triage`; `vexplain_data` needs no backup and can be wiped independently.
