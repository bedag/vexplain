# vexplain: the triage plane

- **Status:** draft for owner approval (2026-12-04). Built on the [architecture](architecture.md), the [data plane](data-plane.md) and the [collector API](collector-api.md) for V1.
- **Part of:** the [architecture](architecture.md). The draft was written before the collector API was approved, and the owner hasn't reviewed it yet: nothing in it is decided until the owner approves it. Statements marked **[call]** are the designer's proposals. Section 6 lists what changed where the draft met the collector API; each of those changes is a **[call]** too. Section 8 lists what the draft would change in approved documents, and the earlier rulings of the owner that it departs from.
- **Decisions:** [0001](../decisions/0001-two-planes.md), [0013](../decisions/0013-what-stays-a-crd.md), [0015](../decisions/0015-mcp-deployment-and-collector-boundary.md), [0016](../decisions/0016-a2a-dispatch-for-triage.md), [0017](../decisions/0017-generic-verdicts.md), [0018](../decisions/0018-two-stage-validator.md); from the collector API, [0019](../decisions/0019-vexplain-writes-every-record.md) and [0021](../decisions/0021-no-is-an-answer.md). Canonical terms live in [GLOSSARY.md](../../GLOSSARY.md).
- **Covers:** Cases, Investigations, Assessments, Verdicts, `vexplain-mcp` (safety core and interactive gateway), A2A dispatch to runners (`vexplain-agent` and external runners such as `kagent`), the two-stage deterministic validator, external `MCPServer`s, storage (`vexplain_triage`), and the extension hooks for RAG / episodic memory.

---

## 1. In one paragraph

The **data plane** continuously evaluates every **Subject** with deterministic **Rules** and stores `Result`s in `fleet.vexplain.bedag.ch`. When a SOC engineer (or a scheduled/continuous rule) creates an **Investigation**, the hub's **triage controller** selects open **Cases**—each uniquely `(playbook, subject, findingKey)`—builds a deterministic **Case File** (with optional on-demand pre-fetch), creates a lean **Assessment**, and dispatches the work asynchronously over **A2A** to the configured runner (`vexplain-agent` or `kagent`). The runner connects to a single standalone MCP gateway, **`vexplain-mcp`**, at `/mcp/cases/{assessmentId}` using a short-lived case session token. `vexplain-mcp` serves built-in trusted tools over `fleet.*`, proxies allowlisted external **`MCPServer`** tools as untrusted external data, records every tool call verbatim in an immutable **Ledger** in `vexplain_triage`, and validates every proposed verdict through a two-stage deterministic validator before ending the run. Active **`Verdict`**s re-enter the data plane solely as evidence: the **verdict collector**, a part of the hub's manager, keeps one record about every subject, which the playbook's rules read.

---

## 2. Goals, non-goals, anti-goals

### Goals
- **Use-case agnostic:** one triage plane serves container CVEs, RBAC role reviews, certificate checks, VMs, and any future playbook without core Go changes.
- **Spend tokens only where asked:** the SOC controls scope, trigger, and case caps through `Investigation` resources; each **Case** is investigated once across the fleet.
- **Safety independent of the runner:** the ledger, trust model, URL/tool allowlists, and deterministic validator live in `vexplain-mcp`, not inside the LLM loop.
- **First-class `kagent` & human interoperability:** runners plug in over standard **A2A** + **MCP**; humans (`agy`, Claude) connect to the same `vexplain-mcp` deployment over `/mcp` with Kubernetes RBAC.
- **Clean operational footprint:** one database server serves both `vexplain_data` (rebuildable) and `vexplain_triage` (persistent), while etcd holds only small config and review CRDs.
- **RAG-ready without blocking V1:** the Case File, pre-fetch pipeline, and `vexplain_triage` database include clean hooks so episodic memory (past human-reviewed `Verdict`s + runbooks) layers on immediately after V1.

### Non-goals (for V1)
- **RAG / episodic memory implementation:** designed for clean layering ([Storage](triage-plane/storage-rag-phases.md), section 3), built immediately *after* the V1 triage plane lands.
- **Auto-acceptance (`ReviewPolicy`):** every agent `pass`/`skip` waits for human acceptance until review agreement rates justify selective auto-acceptance.
- **Resource-scoped cases (`triage.scope: Resource`) and per-resource `Verdict` conditions:** V1 cases are strictly `(playbook, subject, findingKey)` and `Verdict`s are subject-wide. Per-resource mitigations stay in ordinary deterministic data-plane `Rule`s; both can be added non-breaking later if needed.
- **Operator-wide daily token budgets:** per-`Investigation` `maxCases` + `OperatorConfig.spec.triage.state: Disabled` cover V1.
- **Sandbox execution:** deferred until after V1 triage + RAG.
- **Direct gRPC from triage plane to data-plane collectors:** collectors stay 100% data plane (0015, 0019). The triage plane reads their records in `fleet.*`, and asks vexplain on the hub when it needs one more.

### Anti-goals (failure even if it works)
- **A false `pass` or `skip`:** the worst error vexplain can make. External MCP outputs, fetched pages, investigation context, or future RAG snippets can never settle `pass`/`skip` on their own, and every validated agent `pass`/`skip` waits in `Proposed` for a person.
- **A guess at a limit:** hitting `maxSteps`, `maxTokens`, `timeoutSeconds`, or `contextWindowTokens` ends in `NoVerdict` via forced structured `submit_no_verdict`, never a verdict.
- **Etcd churn or oversized CRDs:** multi-megabyte ledgers and in-flight task state never enter etcd.
- **Prompt-parsing fragility:** no regex scraping of ledger IDs from prose, no markdown-heading splitting on limit hits, no word-overlap heuristics.
- **Confused-deputy credential leaks:** `/mcp` interactive human sessions never proxy shared external `MCPServer` service-account secrets.

---

## 3. Constraints

- **Kubernetes API conventions:** kubebuilder markers, generated CRD schemas as contract, `kube-api-linter`, open enums, units in field names, no floats in spec, `metav1.Condition` (`Ready`, `Reconciling`, `Stalled` for kstatus, no `phase` field), CEL validation and `oldSelf` immutability from day one.
- **Data plane independence (0001):** wiping `vexplain_data` never touches `vexplain_triage` or `triage.*` CRDs; triage outcomes re-enter the data plane only as `Evidence`.
- **Secrets & egress:** LLM API keys, external runner tokens, and `MCPServer` headers live in labelled Secrets in the operator namespace; HTTP clients refuse redirects and plain HTTP (except loopback for tests); secret and env-var values never reach the model, logs, status, or ledgers.
- **On-prem OpenAI-compatible models:** must support tool calling (and `tool_choice: required` or JSON-schema structured output for limit summaries). Proxy settings stay process-wide env vars.

---

## 4. Approaches considered

### 4.1 Case identity
| Approach | Trade-off | Decision |
|---|---|---|
| **`(playbook, subject, findingKey)`** | 1:1 with data-plane `Result`s, constant token cost per subject across hundreds of workloads, clean isolation between playbooks with different rules/validations | **chosen** |
| `(subject, findingKey)` shared across playbooks | Collides when two playbooks apply different rules, instructions, or pass-validation thresholds to the same subject | rejected |
| `(playbook, subject, findingKey, resource)` | Multiplies token and human review cost by workload count (e.g. 200x for one image) | deferred (non-breaking later if needed) |

### 4.2 Runner dispatch & queue coordination (0016)

This reverses a ruling: before V1, after the live run, the owner chose the pull model (section 8). It is a **[call]** until the owner confirms it.

| Approach | Trade-off | Decision |
|---|---|---|
| **Async A2A push dispatch from hub triage controller** | Zero etcd lease churn; one protocol for both `vexplain-agent` and `kagent`; requires async `taskId` tracking in `vexplain_triage` and controller leader election | **chosen** |
| Pull-based CRD claim/lease queue in `Assessment.status` | Constant 20s etcd status writes, optimistic-lock retries, 30s lease sweeps, incompatible with `kagent`'s A2A model | dropped |
| Synchronous HTTP call per case | Breaks on proxy timeouts and hub restarts during 1–15 minute investigations | rejected |

### 4.3 Collector vs. MCP boundary (0015)
| Approach | Trade-off | Decision |
|---|---|---|
| **Collectors = pure data-plane gRPC; one standalone `vexplain-mcp` Deployment; external tools = `MCPServer` CRDs** | Clean two-plane boundary; runners never hold collector TLS/CA credentials; humans (`agy`/Claude) and agents share one MCP surface; what `request_evidence` asks for lands in `fleet.*` as a record, for rules too | **chosen** |
| Collectors expose agent operations directly + `Collector.spec.mcp` | Blurs planes, forces collector mTLS access on agent pods, mixes unstructured LLM tools with typed data-plane collectors | dropped |
| Wrap each collector individually in its own MCP server | Multiplies deployments and still loses centralized safety-core governance | rejected |

### 4.4 Validator architecture (0018)
| Approach | Trade-off | Decision |
|---|---|---|
| **Two-stage deterministic validator (Core invariants + Playbook CEL gating `pass`/`skip`, fail-closed default) + human review** | Reuses CEL engine, zero Go code per new playbook, blocks weakly grounded `pass` proposals before they hit the SOC | **chosen** |
| Core invariants + mandatory human review only | Simpler, but floods the SOC with weakly grounded `Proposed pass` verdicts when a model over-interprets external text alongside an SBOM | rejected |
| LLM-as-a-Judge | Non-deterministic, doubles token cost/latency, shares blind spots | rejected |
| External webhook/gRPC validator plugins | Too heavy for V1; clean future extension path alongside CEL | deferred |

### 4.5 Storage split (0013)

This departs from the approved decision 0013, which keeps the triage plane's records in CRDs, the agent's tool outputs included (section 8). It is a **[call]** until the owner confirms it.

| Approach | Trade-off | Decision |
|---|---|---|
| **Lean CRDs in etcd (`Investigation`, `Assessment`, `Verdict`, config) + `vexplain_triage` SQL DB on same server (`Ledger`, task queue, case tokens, future RAG)** | One DB server to operate, clean wipe/backup boundary between `vexplain_data` and `vexplain_triage`, native `kubectl` for config/reviews/assessments, zero etcd bloat | **chosen** |
| All triage records including Ledgers in etcd | Hits etcd 1.5 MiB object cap and cannot back hybrid RAG queries | dropped |
| Separate aggregated API server for all `triage.*` kinds | Extra API server to operate; loses native etcd backup for human reviews | rejected |

### 4.6 How verdicts come back as evidence (0017)
| Approach | Trade-off | Decision |
|---|---|---|
| **The verdict collector is a part of the hub's manager. It answers as an `EverySubject` operation: one record per subject, "no verdicts" included** | Its subject kinds follow the playbooks that have a triage section, which a package can't declare. A rule towards fail that reads verdicts can run for every subject, so it can sit above the guards (0008, 0021). Costs one small record per subject | **chosen [call]** |
| A packaged collector in `collectors/`, deployed like the others | Nothing of the triage plane inside the manager's data path. A package declares its kinds once, so each new use case would need a new build, or the collector API a way to declare kinds from settings | rejected |
| Records only about subjects that have a verdict | Fewer records. A rule towards fail then lacks its input for every other subject, and the engine holds their passes open as warn (data plane, section 6.4) | rejected |

### 4.7 How `vexplain-mcp` asks for evidence (0015)
| Approach | Trade-off | Decision |
|---|---|---|
| **Through `vexplain_triage`: `vexplain-mcp` records the request, and the triage controller, which runs beside the hub's operations runtime, asks** | No new network path and no new credential: both already share that database for tokens, ledgers and outcomes. A request survives a restart of either. The triage controller polls for requests | **chosen [call]** |
| A request kind in the hub API server, as a CertificateSigningRequest asks a controller | Visible with kubectl and guarded by RBAC. One more kind with storage, validation and a role, for a request that lives seconds | rejected |
| `vexplain-mcp` calls the hub's manager | A new endpoint with its own authentication, and only the elected leader holds the runtime | rejected |

---

## 5. Architecture & end-to-end flow

```mermaid
flowchart LR
  SOC["SOC Analyst\n(agy / Claude)"] -->|"User Token (RBAC)\n/mcp"| VMCP
  TC["Hub Triage Controller\n(leader-elected)"] -->|"A2A tasks/send\n(mcpURL + caseToken)"| RUN["Runner\n(vexplain-agent OR kagent)"]
  RUN <--> LLM[("LLM Endpoint")]
  RUN -->|"Case Session Token\n/mcp/cases/{assessmentId}"| VMCP

  subgraph VMCP["Deployment: vexplain-mcp (stateless, HA)"]
    CORE["Built-in Trusted Tools\nquery_evidence · request_evidence\nread_evidence · search_tools\nsubmit_verdict · submit_no_verdict"]
    VAL["Two-Stage Validator\n(Core + Playbook CEL)"]
    PROXY["MCP Gateway Proxy\n(watches MCPServer CRDs)"]
  end

  CORE -->|"reads fleet.*"| HUB[("Hub API Server\nfleet.* (vexplain_data)")]
  VMCP <-->|"Ledger · Case Tokens · Task State\nEvidence requests"| TDB[("DB: vexplain_triage\n(same DB server as Hub)")]
  TC <--> TDB
  PROXY -->|"proxied, trust=External"| EXT["MCPServer CRDs\n(advisories, wiki, CMDB…)"]
  TC -->|"writes Assessment & Verdict CRDs"| ETCD[("Kubernetes API / etcd")]
  TC -->|"asks for prefetch and requests"| OPS["Operations runtime\n(hub controller)"]
  ETCD -->|"active Verdicts"| VC["Verdict collector\n(in the hub's manager)"]
  OPS -->|"asks every subject"| VC
  OPS -->|"writes the answers"| HUB
```

### Component responsibilities

| Component | Deployment | Holds secrets for | Responsibility |
|---|---|---|---|
| **Triage controller** | `vexplain-manager-hub` (leader-elected) | Runner A2A auth (`runner-auth: "true"`) | Reconciles `Investigation`, `Assessment`, `Verdict`; selects Cases from `fleet.Result`; builds Case File + pre-fetch; issues Case Session Tokens; dispatches & tracks A2A tasks; enforces `maxConcurrent` and caps; asks the hub's operations runtime for `prefetch` types and for the evidence requests that `vexplain-mcp` records |
| **`vexplain-mcp`** | Dedicated Deployment (`vexplain-mcp`, stateless, HA) | `MCPServer` headers (`mcp-headers: "true"`) | Serves `/mcp/cases/{assessmentId}` (Case Session Mode) and `/mcp` (Interactive RBAC Mode); reads `fleet.*`, and says of each record whether it is fresh; records evidence requests in `vexplain_triage`; writes `Ledger` to `vexplain_triage`; runs two-stage validator; proxies allowlisted `MCPServer` tools |
| **`vexplain-agent`** | Dedicated Deployment (`vexplain-agent`, stateless) | LLM API keys (`llm-api-key: "true"`) | Built-in A2A runner on `internal/llm`; runs tool loop against `/mcp/cases/{assessmentId}` with threshold-triggered context compaction; runs `ModelConfig` readiness probe on elected leader |
| **External runner (e.g. `kagent`)** | User-managed | Own model credentials | Receives identical A2A tasks from Triage Controller and connects back to `/mcp/cases/{assessmentId}` |
| **Verdict collector** | In `vexplain-manager-hub`, beside the triage controller **[call]** | None (reads `Verdict` CRDs) | Answers the hub's operations runtime for every subject with the active `Verdict`s about it: `Accepted` ones, and an agent's `fail` at once. vexplain writes each answer into `fleet.Evidence`, "no verdicts" included, so playbook rules read verdicts like any evidence |

### Step-by-step lifecycle of one Case

```mermaid
sequenceDiagram
  participant SOC as SOC / GitOps
  participant TC as Triage Controller
  participant HUB as Hub API (fleet.*)
  participant TDB as vexplain_triage (SQL)
  participant RUN as Runner (vexplain-agent / kagent)
  participant MCP as vexplain-mcp

  SOC->>TC: Create Investigation (playbookRef, matchConditions, maxCases)
  TC->>HUB: List fleet.Result for playbook; group by (playbook, subject, findingKey)
  TC->>TC: Filter by Playbook + Investigation matchConditions; sort by priority tier
  TC->>HUB: Read Case File evidence (include); ask the operations runtime for prefetch types
  TC->>TDB: Create task record + short-lived Case Session Token
  TC->>TC: Create/update lean Assessment CRD (Ready=False, Reconciling=True)
  TC->>RUN: A2A tasks/send (caseFile, instructions, mcpURL, caseToken, limits)
  loop Agent turns
    RUN->>MCP: MCP tools/call (/mcp/cases/{assessmentId}, Bearer caseToken)
    MCP->>TDB: Append ev-N entry (full output, trust, duration)
    MCP-->>RUN: Bounded output + ev-N pointer
  end
  RUN->>MCP: submit_verdict(...) or submit_no_verdict(...)
  MCP->>MCP: Two-stage validation (Core + Playbook CEL); allow 1 repair on reject
  MCP->>TDB: Persist final outcome
  MCP-->>RUN: Ending result
  RUN-->>TC: A2A task completed
  TC->>TDB: Revoke caseToken
  TC->>TC: Update Assessment CRD + create Verdict CRD (fail active; pass/skip Proposed)
  TC->>HUB: The verdict collector answers again for the subject; the engine runs its playbooks
```

---

## 6. Where the triage plane meets the collector API

These are the places where the triage plane stands on the [collector API](collector-api.md). The owner approved that
design after this draft was written, so each of them was changed to fit it, and each is a **[call]**.

- **Collectors offer no tools** (0019). The agent's evidence tools are `vexplain-mcp`'s own, over the records in
  `fleet.*`. What the advisories collector fetched for the agent becomes an `MCPServer` that vexplain ships
  ([API & CRDs](triage-plane/api-and-crds.md), section 4).
- **Reading:** `query_evidence`, `search_evidence` and the Case File list a type's records about a subject by the
  hub's labels of subject and type, and read compressed data decoded. Each record is one ledger entry with the
  record's own envelope ([`vexplain-mcp`](triage-plane/mcp-validator-runner.md), section 1).
- **Freshness:** a record past its type's maximum age, or whose collector's heartbeat is stale, counts as missing for
  rules (collector API, section 10). So it can't prove a pass for the agent either: `vexplain-mcp` keeps the catalog
  from the heartbeats in `fleet.*`, as the engine does, and gives a stale record the trust `Stale`, which the
  validator never takes as `Trusted`.
- **Asking:** `prefetch` and `request_evidence` ask an `OnRequest` operation through the hub's operations runtime,
  about the Case's subject or about a key, as the engine asks for a rule's key. Only the triage controller calls the
  runtime; `vexplain-mcp` hands it requests through `vexplain_triage` (section 4.7). A failure comes back as the
  operation's gRPC status and is no evidence.
- **The catalog decides what a playbook may name:** a type under `include` needs a producer, and a type under
  `prefetch` or `onDemand` an `OnRequest` operation that answers it
  ([API & CRDs](triage-plane/api-and-crds.md), section 2).
- **Verdicts come back through the verdict collector** (section 4.6), which keeps one record about every subject,
  since a missing record is never a "no" (0021) ([API & CRDs](triage-plane/api-and-crds.md), section 7).
- **`inputHash` leaves out what moves without the facts changing:** a record's time and its resources
  ([Storage](triage-plane/storage-rag-phases.md), section 1).
- **The build order:** the parts that stand on the collector API come last in phase 7, so that phase 3 can finish
  first ([Storage](triage-plane/storage-rag-phases.md), section 5).

---

## 7. Companion documents

| Document | Covers |
|---|---|
| [API & CRDs](triage-plane/api-and-crds.md) | `InstructionsSource`, `Playbook.spec.triage`, `AgentProfile`, `MCPServer`, `Investigation`, `Assessment`, `Verdict`, and the `Verdict` → `Evidence` feedback loop |
| [`vexplain-mcp`, Validator & Runner](triage-plane/mcp-validator-runner.md) | `/mcp/cases/{assessmentId}` and `/mcp`, built-in tools, structured `submit_*` schemas, two-stage validator, 3-layer prompt, A2A runner & threshold compaction |
| [Storage, Security, RAG Hooks & Phases](triage-plane/storage-rag-phases.md) | `vexplain_triage` SQL vs. etcd split, Secret isolation, post-V1 RAG/episodic memory hooks, testing/`agent-replay`, V1 phases & items left to the builder |

---

## 8. What this design changes elsewhere, and the rulings it departs from

Approved documents keep their approved text until the owner approves this design. These are the changes it would
bring:

- **Decision [0013](../decisions/0013-what-stays-a-crd.md)** says that the triage plane's records are CRDs, "including
  whatever they cite, such as the agent's tool outputs". Section 4.5 moves the ledgers, and the state of running
  cases, out of etcd. Investigations, Assessments and Verdicts stay CRDs.
- **The architecture, section 4:** the row "Investigations, agent workers" becomes four parts: the triage controller,
  `vexplain-mcp`, the agent runner and the verdict collector.
- **The architecture, section 6:** the row of the triage plane's records splits in two, as 0013 would.
- **The data plane, section 5:** gains a pointer to how verdicts come back
  ([API & CRDs](triage-plane/api-and-crds.md), section 7).
- **`AGENTS.md`:** the list of design documents gains this one, and the layout and the roles gain the new binaries.

The owner ruled on the agent before V1, in the design of the agent on image cases and after its live run. V1 keeps
only V1's final decisions, so those rulings bind nothing by themselves; they are still the owner's last word on their
questions. This design departs from them here:

| The owner's earlier ruling | This design |
|---|---|
| Agent workers in a Deployment of their own claim cases through the Kubernetes API, with a lease on the Assessment: the pull model, chosen after the live run, when manager restarts dropped running cases | The triage controller pushes each case to a runner over A2A, and keeps the task's state itself (section 4.2) |
| kagent is an optional runner for later; vexplain's own runner comes first | kagent and the built-in runner are served alike from the start, over A2A |
| The safety core runs in the worker's process, behind vexplain's own MCP server | `vexplain-mcp` is a Deployment of its own, which also serves people (section 4.3) |
| The switch is "agent disabled": `OperatorConfig.spec.agent.state`, reason `AgentDisabled`, and not a "kill switch" | `OperatorConfig.spec.triage.state`, called a kill switch in the storage document |
| Assessments are created by the hub, never by the SOC | Unchanged for Assessments; a person may create a Verdict, which starts Accepted ([API & CRDs](triage-plane/api-and-crds.md), section 7) |
| The ledger and the agent's full outputs live in a store for bulky data, with a lean towards an aggregated API server | A SQL database, `vexplain_triage`, that the hub's manager and `vexplain-mcp` both open (section 4.5) |
