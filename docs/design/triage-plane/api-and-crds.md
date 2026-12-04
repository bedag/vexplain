# Triage plane — API & CRDs

Companion to [triage-plane.md](../triage-plane.md). Defines the Kubernetes API resources of the V1 triage plane across `config.vexplain.bedag.ch/v1alpha1` and `triage.vexplain.bedag.ch/v1alpha1`.

---

## 1. Shared types

### `InstructionsSource`
Used identically on `Playbook.spec.triage.instructions` and `AgentProfile.spec.instructions`. At most one field may be set (enforced via CEL). When omitted: `AgentProfile` uses the binary's built-in default org instructions; `Playbook` adds no extra instructions.

```yaml
instructions:
  inline: |                    # max 16 KiB
    ...
  # OR (mutually exclusive):
  configMapRef:                # must live in operator namespace
    name: my-instructions
    key: instructions.md
```

---

## 2. `Playbook.spec.triage` (`config.vexplain.bedag.ch/v1alpha1`)

Extends [data-plane.md](../data-plane.md) `Playbook` with an optional `triage` section. A playbook without `triage` sends no cases to the triage plane (`Investigation` reports `Ready=False`, reason `TriageNotEnabled`).

```yaml
spec:
  triage:
    profileRef: {name: default}
    instructions:
      configMapRef: {name: container-cves-instructions, key: instructions.md}
    evidence:
      include:                                  # already in fleet.* → seeded as ev-1..ev-N in Case File
      - {type: ch.bedag.vexplain.sbom.v1alpha1}                     # key omitted → case.subject
      - {type: ch.bedag.vexplain.scanner.image-contents.v1alpha1}
      prefetch:                                 # fetched on-demand via Hub BEFORE Turn 1, seeded into Ledger
      - type: ch.bedag.vexplain.vulnerability-details.v1alpha1
        key: case.finding.vulnerabilityID                           # optional CEL key for non-subject evidence
      onDemand:                                 # optional: agent may trigger via request_evidence
      - {type: ch.bedag.vexplain.scanner.symbol-analysis.v1alpha1}
    matchConditions:                            # CEL over case (section 5.1)
    - name: only-warn
      expression: case.results.warn > 0
    priorityExpression: |                       # optional integer CEL over case (higher runs first)
      (case.finding.knownExploited ? 1000 : 0) +
      ("high" in case.results.propertyValues["urgency"] ? 500 : 0) +
      case.results.warn
    validations:                                # gates silencing outcomes (pass, skip) ONLY
    - name: sbom-completeness
      expression: |
        ledger.exists(e,
          e.trust == "Trusted" &&
          e.type == "ch.bedag.vexplain.sbom.v1alpha1" &&
          e.coveragePercent >= 90
        )
      message: "SBOM coverage is below 90%; cannot settle pass or skip."
    - name: pass-needs-fix-proof
      expression: |
        verdict.cited.exists(e,
          e.trust == "Trusted" &&
          e.type == "ch.bedag.vexplain.vulnerability-details.v1alpha1" &&
          e.data.package == case.finding.packageName &&
          e.data.fixedForInstalled == "Yes"
        ) && !ledger.exists(e,
          e.type == "ch.bedag.vexplain.vulnerability-details.v1alpha1" &&
          e.data.fixedForInstalled == "No"
        )
      message: "A pass verdict requires trusted vulnerability-details showing fixedForInstalled == Yes and no No in the ledger."
```

- **Evidence keys:** each entry in `include`, `prefetch`, and `onDemand` is `{type, key?}`. When `key` is omitted, it targets `case.subject`; when set, the CEL expression derives the target key from `case` (mirroring `data-plane.md` `Rule.spec.inputs`).
- **Priority fallback:** when `priorityExpression` is omitted (or on ties), Cases are ordered by **most `warn` resources → most clusters → oldest first** **[call]**.
- **Implicit allowlist for `request_evidence`:** the agent may only request types listed in `evidence.onDemand` or `evidence.prefetch` of the active playbook. If neither lists on-demand types, `request_evidence` is omitted from the tool list.
- **Fail-closed default (0018):** if `validations` is empty, agent `pass` and `skip` proposals are rejected (only `fail` and `warn` analysis is permitted). Coverage/completeness guards live directly in `validations` rather than adding a guard flag to data-plane `Rule`s.

---

## 3. `AgentProfile` (`config.vexplain.bedag.ch/v1alpha1`, cluster-scoped)

One `default` profile serves most installations; additional profiles are created only when a different runner, model, or tool policy is required.

```yaml
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: AgentProfile
metadata:
  name: default
spec:
  runner:
    type: Builtin                               # Builtin (vexplain-agent over A2A) | External (e.g. kagent over A2A)
    builtin:
      modelRef: {name: default}                 # required only for Builtin
    # external:                                 # used when type == External
    #   protocol: A2A                           # open enum; default A2A
    #   endpoint: https://kagent-controller.kagent.svc:8083/api/a2a/kagent/triage-agent
    #   authSecretRef: {name: kagent-a2a-token, key: token}   # label vexplain.bedag.ch/runner-auth: "true"
  instructions:                                 # optional; omitted = embedded default org instructions
    configMapRef: {name: org-instructions, key: instructions.md}
  mcpServers:
  - name: advisories
    allowedTools: [fetch]                       # optional narrowing of MCPServer.spec.policy.allowedTools
  - name: confluence-wiki
    allowedTools: [search_pages]
  limits:
    maxConcurrentCases: 2                       # [call] default 2; capped by ModelConfig.maxConcurrentRequests for Builtin
    maxSteps: 15                                # 1–50
    maxTokens: 300000                           # 1000–10000000
    timeoutSeconds: 900                         # 30–7200 (outer deadline enforced by Hub for all runners)
    toolTimeoutSeconds: 120                     # 1–1800
    reservedTokens: 4000                        # 0–32768 (final forced submit_no_verdict call)
    toolResultMaxTokens: 4000                   # 256–32768
    caseFileMaxTokens: 16000                    # 1000–131072
    compaction:
      triggerPercent: 60                        # 0 disables; 10–90; default 60
      keepRecentToolResults: 3                  # 1–10; default 3
```

---

## 4. `MCPServer` (`config.vexplain.bedag.ch/v1alpha1`, cluster-scoped)

Registers an upstream/external interactive MCP server proxied behind `vexplain-mcp` (0015). `vexplain-mcp` itself is **not** an `MCPServer` CRD; its URL is operator config (`OperatorConfig.spec.triage.mcpEndpoint`) passed to runners in A2A tasks. Built-in upstream helpers such as `advisories` *are* shipped as `MCPServer` CRDs.

```yaml
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: MCPServer
metadata:
  name: confluence-wiki
spec:
  description: Read-only access to internal engineering runbooks
  url: https://wiki-mcp.internal.example/mcp    # HTTPS only (loopback HTTP allowed for tests)
  protocol: StreamableHTTP                      # open enum; default StreamableHTTP
  timeoutSeconds: 30                            # 1–300
  headersFrom:
  - name: Authorization
    valueFrom:
      secretKeyRef: {name: confluence-mcp-auth, key: token}   # operator ns; label vexplain.bedag.ch/mcp-headers: "true"
  tls:
    caCertSecretRef: {name: internal-ca, key: ca.crt}         # optional corporate CA
  policy:
    allowedTools: [search_pages, get_page]      # required safety ceiling (1–64 tool names)
    trust: External                             # open enum; default External (never settles pass/skip alone)
    urlProvenanceArgs: []                       # [call] optional list of {tool, arg} requiring trusted URL provenance (e.g. [{tool: fetch, arg: url}] on advisories)
```

`status` reports `conditions` (`Ready`, `Reconciling`, `Stalled`), `observedGeneration`, and `discoveredTools` (names and descriptions probed from the server, flagging any `allowedTools` missing on the server).

---

## 5. `Investigation` (`triage.vexplain.bedag.ch/v1alpha1`, namespaced)

Created by the SOC (or GitOps) in any namespace on the hub cluster; RBAC alone governs who may create one and spend tokens.

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Investigation
metadata:
  name: cve-2026-0001
  namespace: soc
spec:
  playbookRef: {name: container-cves}
  matchConditions:                              # optional CEL over case: {subject, finding, results}; max 16
  - name: target-cve
    expression: case.finding.vulnerabilityID in ["CVE-2026-0001"]
  - name: open-only
    expression: case.results.warn > 0
  trigger:
    type: Once                                  # Once (default) | Schedule | Continuous
    # schedule: "0 */6 * * *"                   # required when type == Schedule (5-field UTC cron)
  state: Enabled                                # Enabled (default) | Disabled
  triage:
    maxCases: 50                                # required, 1–1000; caps newly dispatched Cases per run (lifetime for Continuous)
    verdictMaxAgeSeconds: 604800                # optional; verdicts older than this are treated as stale
    judgePolicy: IfStale                        # IfStale (default) | IfJudgedElsewhere | Always (Continuous allows IfStale only)
    context: |                                  # optional, immutable (CEL oldSelf), max 4096 bytes; non-evidentiary
      Only images built with HTTP/2 enabled are affected. Mitigation is disabling http2 in server blocks.
```

### 5.1 The `case` CEL object
Shared consistently across `Playbook.spec.triage.{matchConditions, priorityExpression, evidence[].key, validations}` and `Investigation.spec.matchConditions`:

```yaml
case:
  playbook: "container-cves"                    # Playbook name
  subject:                                      # mirrors fleet.Evidence.subject
    group: "vexplain.bedag.ch"                  # empty for core K8s kinds
    kind: "Image"
    cluster: ""                                 # empty for Fleet-scoped kinds; cluster name for Cluster-scoped
    namespace: ""                               # empty for cluster/fleet-scoped kinds
    name: "sha256:aa11…"
  finding: {}                                   # [call] raw finding entry from Playbook.spec.findings.type fleet.Evidence
                                                # (e.g. vulnerabilityID, packageID, packageName, knownExploited, epssPermille);
                                                # empty map {} when the Playbook has no findings line
  results:                                      # aggregated across all Kubernetes resources for this Case in fleet.Result
    pass: 1
    fail: 0
    warn: 199
    skip: 0
    error: 0
    clusters: 3
    namespaces: 14
    resources: 200
    propertyValues:                             # [call] distinct values per Result.properties key across resources
      urgency: ["high", "medium"]
```

- **`judgePolicy` semantics:**
  - `IfStale` (default): dispatch when no fresh `Verdict` exists for the current `inputHash` (or older than `verdictMaxAgeSeconds`). Cases whose latest outcome is `Rejected` or `NoVerdict` for the same `inputHash` are **not** re-dispatched under `IfStale`.
  - `IfJudgedElsewhere`: as `IfStale`, plus re-dispatch if the latest `Assessment` was judged for a different `Investigation` (by `uid`) or for none.
  - `Always`: re-dispatch unless judged for this `Investigation` in the current run (`>= startTime`). Forbidden on `Continuous` investigations via CEL.
- **Cap (`charged`) & cancellation **[call]**:** `status.cases.charged` counts every Case handed off to A2A dispatch (including runs that later end in `NoVerdict` or `RunnerError`), preventing crashing runs from bypassing caps. Setting `state: Disabled` or deleting an `Investigation` stops new dispatches and cancels in-flight A2A tasks that no other enabled `Investigation` still selects.
- **Status:** kstatus `conditions`, `observedGeneration`, `startTime`, `completionTime`, `lastScheduleTime`, `impact` (counts across matched cases, computed with 0 tokens), `cases` (`total`, `queued`, `running`, `judged`, `reused`, `skipped`, `charged`), `summary` (OpenReports counts), `usage` (`promptTokens`, `completionTokens`), and top 20 prioritized `results` (`omitted` counts the rest).

---

## 6. `Assessment` (`triage.vexplain.bedag.ch/v1alpha1`, cluster-scoped, lean CRD)

One lean CRD per active or completed **Case** `(playbook, subject, findingKey)` (0013). Created exclusively by the hub triage controller; `spec` is immutable (`self == oldSelf`).

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Assessment
metadata:
  name: container-cves-3f9c8a12…               # deterministic hash of (playbook, subject, findingKey)
  labels:
    vexplain.bedag.ch/playbook: container-cves
spec:                                           # immutable
  playbook: container-cves
  subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11…"}
  findingKey: {vulnerabilityID: CVE-2026-0001, packageID: "pkg:deb/debian/libbrotli1@1.0.9"}
status:
  conditions: [...]                             # Ready, Reconciling (Running/Queued), Stalled
  observedGeneration: 1
  inputHash: "sha256:…"                         # deterministic hash of Case File facts (excludes exposure/timestamps)
  ledgerID: "ldg-01J…"                          # key in vexplain_triage SQL store
  verdictRef: {name: "…"}                       # set when a Verdict CRD was produced
  investigationRef: {namespace: soc, name: cve-2026-0001, uid: "…"}
  runner: {type: Builtin}
  model: {modelConfig: default, model: "…", corePromptVersion: "v1"}
  validation: {result: Passed, repairs: 0}
  noVerdict: {}                                 # set instead of verdictRef when no verdict was reached
  usage: {steps: 5, promptTokens: 14200, completionTokens: 1850, durationSeconds: 42}
  judgedAt: "2026-12-04T09:12:00Z"
```

Because A2A push dispatch tracks in-flight `taskId`s in `vexplain_triage` (0016), `Assessment.status` writes only ~3 times per run (`Queued` → `Running` → `Judged`/`NoVerdict`).

---

## 7. `Verdict` (`triage.vexplain.bedag.ch/v1alpha1`, cluster-scoped)

Replaces `VexStatement` (0017). Durable, human-reviewable, subject-wide judgment for one **Case** (no per-resource `conditions` in V1; per-resource mitigations remain deterministic data-plane `Rule`s).

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Verdict
metadata:
  name: container-cves-3f9c8a12-01j9k2m4p8      # [call] assessment name + short ULID (no collision after Rejected + re-assessment)
spec:
  # Immutable judgment facts (enforced by CEL oldSelf):
  playbook: container-cves
  subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11…"}
  findingKey: {vulnerabilityID: CVE-2026-0001, packageID: "pkg:deb/debian/libbrotli1@1.0.9"}
  inputHash: "sha256:…"                         # required for origin=Agent; optional for origin=Human [call]
  origin: Agent                                 # Agent | Human
  assessmentRef: {name: container-cves-3f9c8a12…}   # optional for origin=Human [call]
  ledgerID: "ldg-01J…"                          # [call] permanent link to the Ledger in vexplain_triage; optional for origin=Human
  outcome: pass                                 # pass | fail | warn | skip
  reason: "libbrotli1 1.0.9-2+deb12u2 on debian-12 includes the fix for CVE-2026-0001"
  summary: "…"
  claims:                                       # evidenceIds optional for origin=Human [call]
  - text: "Image installs pkg:deb/debian/libbrotli1@1.0.9-2+deb12u2 on debian-12."
    evidenceIds: [ev-1]
  remediation:                                  # optional; omitted on pass
    category: update                            # update | change | mitigate | investigate
    description: "…"
    references: []
  properties:
    vex.status: not_affected
    vex.justification: vulnerable_code_not_present
  # Mutable review section (human / GitOps-owned; controller NEVER mutates spec):
  review:
    state: Proposed                             # Proposed | Accepted | Rejected
    comment: ""
status:
  conditions: [...]                             # Ready (False/Superseded when stale), Reconciling, Stalled
  observedGeneration: 1
  activeInDataPlane: false                      # true when active and not superseded
  superseded: false                             # controller-managed staleness (never mutates spec.review)
  supersededAt: null
```

### How `Verdict` flows back into the data plane (0001)
1. **Asymmetric safety & review states:**
   - Every agent-created `Verdict` starts with `spec.review.state: Proposed` (so future RAG never indexes unreviewed agent output).
   - Agent **`fail`** verdicts are active in the data plane immediately while `Proposed` or `Accepted` (`activeInDataPlane: true`); if a human sets `spec.review.state: Rejected`, they deactivate immediately (`activeInDataPlane: false`).
   - Agent **`warn`** verdicts do not alter data-plane outcomes (open findings are already `warn`) and are not emitted to overwrite outcomes.
   - Agent **`pass`** and **`skip`** verdicts remain inactive while `Proposed` and become active in the data plane **only** when a human sets `spec.review.state: Accepted`.
   - Human-created verdicts (`origin: Human`) start `Accepted` and do not auto-supersede when `inputHash` is omitted **[call]**.
2. **Staleness without fighting GitOps:** when a Case's `inputHash` changes (or a newer verdict replaces it), the controller sets `status.superseded: true`, `status.supersededAt`, and `status.activeInDataPlane: false` without mutating `spec.review`.
3. **Built-in triage collector & `triage-verdict` schema **[call]**:** watches `Verdict` CRDs and emits **one** `fleet.Evidence` record per `(type=ch.bedag.vexplain.triage-verdict.v1alpha1, subject, source=triage)` containing all currently active verdicts for that subject as a list `data.verdicts[]` (each entry carrying `playbook`, `findingKey`, `verdictName`, `outcome`, `reason`, `properties`, `origin`, `reviewState`). Playbooks match their own `playbook` and `findingKey` entries via ordinary CEL `Rule`s—never via direct `Result` writes.
