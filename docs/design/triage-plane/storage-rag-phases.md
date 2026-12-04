# Triage plane — Storage, Security, RAG Hooks, Testing & Phases

Companion to [triage-plane.md](../triage-plane.md), [api-and-crds.md](api-and-crds.md), and [mcp-validator-runner.md](mcp-validator-runner.md).

---

## 1. Storage: `vexplain_triage` SQL & etcd boundary (0013)

Both planes share **one database server** (SQLite locally; one PostgreSQL cluster in production) via two independent databases and DSNs (`--data-db-dsn` vs. `--triage-db-dsn`):

| Store | Holds | Wipeable? | Backup? |
|---|---|---|---|
| **etcd (CRDs)** | `AgentProfile`, `ModelConfig`, `MCPServer`, `Investigation`, lean `Assessment`, `Verdict` | No | Yes (standard etcd backup / GitOps) |
| **`vexplain_data` (`data.db`)** | `fleet.Evidence`, `fleet.Result`, fleet views (Data Plane) | **Yes** — rebuilt completely from spokes and scans | **No** |
| **`vexplain_triage` (`triage.db`)** | `Ledger` entries (compressed full outputs), async A2A task state & retry counters, short-lived Case Session Tokens, *(post-V1)* hybrid RAG index | **No** (holds audit ledgers & episodic memory) | **Yes** |

- **Zero lock contention on SQLite:** separate files (`data.db` and `triage.db`) keep data-plane collector ingestion from blocking agent ledger writes.
- **Scale-out escape hatch:** pointing `--triage-db-dsn` at a dedicated PostgreSQL instance later requires zero code changes.
- **Staleness watcher & `inputHash` **[call]**:** `inputHash` hashes only the Case's findings and stored `evidence.include` facts—never `evidence.prefetch`—so detecting staleness never triggers expensive on-demand collectors. The Triage Controller continuously watches `fleet.Evidence` for subjects with active `Verdict`s and sets `Verdict.status.superseded: true` immediately when `inputHash` changes, even with no active `Investigation`.
- **Cleanup:** `Verdict` CRDs and their associated `Ledger` records are retained as audit history and future episodic memory even if a subject leaves the fleet (configurable retention TTL **[call]**).

---

## 2. Security & governance summary

- **Strict Secret isolation (opt-in labels, operator namespace only):**
  - `vexplain.bedag.ch/llm-api-key: "true"` — read **only** by `vexplain-agent` (never by Hub manager or `vexplain-mcp`).
  - `vexplain.bedag.ch/mcp-headers: "true"` — read **only** by `vexplain-mcp` for upstream `MCPServer` calls in `/mcp/cases/{assessmentId}` (never proxied in `/mcp` interactive mode).
  - `vexplain.bedag.ch/runner-auth: "true"` — read **only** by Hub Triage Controller for external A2A runners (e.g. `kagent`).
- **No collector credentials on triage pods:** neither `vexplain-mcp` nor `vexplain-agent` holds collector mTLS client certificates or access to `vexplain-collector-ca` (0015).
- **Kill switch:** `OperatorConfig.spec.triage.state: Disabled` halts all new A2A dispatches, cancels in-flight tasks, revokes active Case Session Tokens, and emits `TriageDisabled`; `Investigation.status.impact` still computes deterministically with 0 tokens.
- **Transport hardening:** HTTPS-only (loopback HTTP allowed for tests), redirects refused on all LLM, A2A, and MCP clients, response-size caps, and secret-value redaction across errors and ledger outputs.

---

## 3. Post-V1 Extension Hooks: RAG / Episodic Memory

RAG is **intentionally deferred until after the V1 triage plane ships**, but V1 builds the exact three seams so RAG drops in with zero redesign:

1. **Case File `precedents` slot & Pre-Fetch interface:** the Triage Controller's pre-fetch pipeline accepts an optional `PrecedentRetriever` interface (no-op in V1). Once enabled, it injects the top 3–5 compact human-reviewed precedents (≤ 1500 tokens, `trust: Context`) into the Case File *before Turn 1*.
2. **Same `vexplain_triage` database:** V1 already runs SQLite (`FTS5`-capable) and PostgreSQL (`tsvector` + `pgvector`-capable). Three-stage hybrid matching works out of the box without requiring an embedding model (1: SQL metadata filter on `playbook` + `subjectKind` + `findingKey`/package; 2: lexical `FTS5`/`tsvector`; 3: optional semantic `pgvector` via `EmbeddingConfig`).
3. **Anti-hallucination indexing contract (decided now):**
   - **Index ONLY human-reviewed `Verdict`s** (`Accepted` as positive precedents + `Rejected` with `spec.review.comment` as negative precedents) and curated runbooks (Git/ConfigMap).
   - **NEVER index unreviewed `Proposed` agent verdicts** (prevents self-reinforcing hallucination loops).
   - **Trust invariant:** RAG results are always `trust: Context` (directs investigation and remediation; never proves `pass`/`skip` on its own).
   - Exposed in the loop as `knowledge__search` on `vexplain-mcp` (available in both `/mcp/cases/{assessmentId}` and `/mcp`).

---

## 4. Testing, offline replay & metrics

- **Unit & contract tests:** two-stage CEL validator, `vexplain-mcp` auth/endpoint isolation (`/mcp` vs. `/mcp/cases/{id}`), URL-provenance guard, threshold compaction, A2A async resume/crash recovery, SQLite + PostgreSQL parity for `vexplain_triage`.
- **Offline `agent-replay` CLI:** exports a Case File + recorded `Ledger` (zero secrets, zero owner PII) and replays against any candidate model/prompt/instructions using `vexplain-mcp`'s Go package in-process—measuring steps, tokens, peak context, compaction triggers, validator rejections, and outcome regressions before rollout.
- **Kind E2E scenarios (growing the V1 E2E suite):**
  - `container-cves` case with mocked LLM + `advisories` MCPServer: `pass` rejected without `Trusted` `vulnerability-details` proof, accepted once cited, waits in `Proposed`, flows back as `Evidence` only after human sets `review.state: Accepted`.
  - `role-review` case on the exact same triage plane with zero Go changes: `fail` active immediately, `pass` rejected under fail-closed default when no validation rule exists.
  - External A2A runner test (mock A2A server mimicking `kagent`) + hub restart resuming an in-flight `taskId`.
  - `/mcp` interactive RBAC test verifying user `SubjectAccessReview` enforcement and zero upstream `MCPServer` credential leakage.
- **Metrics (bounded labels only, zero free-text labels):** assessments by `{playbook, outcome, runner}`, validator rejections by `{playbook, rule}`, token usage & latency by `{model}`, compaction trigger count, A2A dispatch/retry counts, and active `Verdict`s by `{playbook, review_state}`.

---

## 5. Build phases (V1 Phase 7)

1. **7a — Core Triage Contracts & `vexplain_triage` Store:** CRDs (`AgentProfile`, `MCPServer`, `Investigation`, `Assessment`, `Verdict`, `Playbook.spec.triage`), `vexplain_triage` SQL schema (SQLite + Postgres), `RunnerClient` A2A interface, built-in triage collector emitting `Verdict`s as `fleet.Evidence`.
2. **7b — `vexplain-mcp` (Case Mode) & Two-Stage Validator:** `/mcp/cases/{assessmentId}`, Case Session Tokens, built-in tools (`query_evidence`, `search_evidence`, `request_evidence`, `read_evidence`, `search_tools`, `submit_verdict`, `submit_no_verdict`), upstream `MCPServer` proxy + URL provenance guard, Core + Playbook CEL validator.
3. **7c — Triage Controller, `vexplain-agent` & Replay:** `Investigation` CEL selection, deterministic Pre-Fetch, async A2A dispatch & restart recovery, `vexplain-agent` A2A runner with threshold compaction + forced `submit_no_verdict`, `agent-replay`, Kind E2E (`container-cves` + `role-review`).
4. **7d — Interactive `/mcp` Mode & `kagent` Interop:** enable `/mcp` with Kubernetes `TokenReview`/`SAR` for `agy`/Claude, add the static `/mcp/cases` token-passthrough route (`KAGENT_PROPAGATE_TOKEN=true`), and verify `kagent` live as an `External` A2A runner.
5. **Post-V1 (Phase 8+):** RAG / Episodic Memory (`PrecedentRetriever` + `knowledge__search` on `vexplain_triage`, auto-indexing `Accepted`/`Rejected` `Verdict`s + runbooks).

---

## 6. Left to the builder

- Exact SQL table schemas and migration versioning for `vexplain_triage`.
- Exact Kubernetes CRD print columns, short names, and RBAC ClusterRole manifests (`view`/SOC aggregation).
- Concrete wire-level A2A JSON-RPC mapping behind the narrow `RunnerClient` Go interface.
- Default `advisories` `MCPServer` domain allowlist and HTML-to-text conversion details.
- Exact `Ledger` retention TTL default and garbage-collection schedule.
- How `request_evidence` signals the Hub controller (internal RPC vs. Hub API request object) while staying strictly internal between `vexplain-mcp` and the Hub.
