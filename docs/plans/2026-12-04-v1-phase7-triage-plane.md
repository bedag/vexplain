# V1 phase 7: the triage plane — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An Investigation hands a playbook's open cases to an agent over A2A; the agent works through `vexplain-mcp` alone, which records everything in the ledger and checks what the agent proposes; the outcome lands in an Assessment; and a person's Verdict decides for one Assessment or for many, with the Assessment's status saying what counts.

**Architecture:** Three new binaries beside the manager and the API servers: `vexplain-mcp` (`cmd/mcp`), a stateless MCP server on the official Go SDK; `vexplain-agent` (`cmd/agent`), an A2A server that drives an OpenAI-compatible model with the client `internal/llm` already has; and the advisories server, an MCP server with one tool. The triage controller (`internal/controller/hub/triage`) runs in the hub's manager: it selects cases from the hub's Results, hands them out as an A2A client, learns that a run is done by watching the ledger's submissions in the hub API server, and computes what counts from the Verdicts. The ledger is a write-once kind of the hub API server, in a second SQLite file that a wipe of the data plane leaves alone. The packages under `internal/agent` that decide (`cases`, `check`) hold no Kubernetes client.

**Tech Stack:** Go 1.26.8; controller-runtime v0.24.1; `k8s.io/apiserver` v0.37.0; cel-go v0.29.2 with the Kubernetes cost limit; `github.com/modelcontextprotocol/go-sdk` v1.9.0 (in `go.mod` at v1.8.0), which speaks MCP 2026-07-28 when its handler is stateless; `github.com/a2aproject/a2a-go/v2` v2.9.0 (new), A2A 1.0 over JSON-RPC; `robfig/cron` for schedules; testify, Ginkgo/Gomega, envtest; kind with a local registry.

**Spec:** docs/design/triage-plane.md (section 20 is the build order, section 22 what is left to the builder), docs/decisions/0015 to 0018, GLOSSARY.md. Builds on phases 1, 2, 4 and 5, and on phase 3's Tasks 1, 2 and 6 to 8 (docs/plans/2026-12-04-v1-phase3-collectors.md): the record with `binaryData`, its names and labels, and `internal/collector/records`.

## Scope and seams

- Phase 7 builds the design's sections 6 to 9 and 11 to 19. **Two parts are designed after this build and are in no task:** the collector that brings decisions back into reports (section 10), and what the agent learns from earlier decisions. Until then a decision shows on the Assessment and in no report.
- **Phase 3 is being built on another branch.** Tasks 1 to 19 stand on its Tasks 1, 2 and 6 to 8 alone. Task 20 rebases onto its tip, or onto `main` once it has merged, and only Tasks 20 and 21 stand on its catalog, its collectors and its `presence` schema. Until Task 20, evidence is read through `evidence.Reader`, with `evidence.Fake` behind it in every test.
- **Asking a collector for a new record** is in no task: `query_evidence` reads what the hub holds.
- **A foreign agent** is served by the same code and tested against a stand-in A2A agent. No task installs kagent or Agent Substrate.
- **No test calls a real model.** Metrics are phase 8's.
- **The parked code** in `_parked/triage` is a source to copy from, task by task, and leaves in Task 22. What comes back nearly whole: `internal/agent/runner` (the loop and its limits), the scripted model server of its tests, and `verdict`'s reason names. What is written new, since it was built on packages that are gone: the session, the validator, the case file, the queue and the old CRDs.

## Packages and their contracts

| Package | Responsibility | Contract |
|---|---|---|
| `api/config/v1alpha1` | what an admin sets | `PlaybookTriage`, `Instructions`, `AgentProfile` in its new shape, `MCPServer`, `AgentSettings` |
| `api/triage/v1alpha1` | the triage plane's records, as CRDs | `Investigation`, `Assessment`, `Verdict`; `CaseDigest`, `CaseName`, `LabelValue`, the labels |
| `api/fleet/v1alpha1` | the ledger | `LedgerEntry`, `LedgerEntryName`, its labels |
| `internal/apiserver/...` | write-once kinds and the kept store | `registry.Kind.CreateOnly`, `.Kept`; `--kept-sqlite-path` |
| `internal/agent/evidence` | reading the hub's evidence | `Reader`, `Record`, `Type`, `Fake`; `Finding` |
| `internal/agent/cases` | the case; no Kubernetes client | `Case`, `Group`, `Order`, `Conditions`, `Key`, `InputHash`, `Handle` |
| `internal/agent/proposal` | what the agent submits, as JSON | `Proposal`, `Claim`, `NoVerdict`, `Schema`, `NoVerdictSchema` |
| `internal/agent/ledger`, `ledger/api` | writing and reading entries; the first holds no Kubernetes client | `Ledger`, `Entry`, `Submission`, `NewMemory`; `api.New` |
| `internal/agent/check` | the check of a proposal; no Kubernetes client | `Proposal`, `Check`, `Compile`, `Problem` |
| `internal/agent/identity` | who calls | `Verifier`, `Allowed`, `TokenSource`, `FileToken` |
| `internal/agent/mcpserver` | `vexplain-mcp`'s tools | `Server`, `Options`, `Forwarder` |
| `internal/agent/gateway` | the MCP servers' tools | `Gateway`, `MCPServerReconciler` |
| `internal/agent/runner` | vexplain's runner | `Run`, `Deps` |
| `internal/agent/a2a` | A2A, both sides | `Client`, `Target`, `NewClient`, `NewHandler`, `Text` |
| `internal/controller/hub/triage` | the triage controller | `Register`, `Options` |
| `cmd/mcp`, `cmd/agent`, `mcpservers/advisories` | the binaries | flags, Deployments, roles |

```mermaid
flowchart LR
  TC[hub/triage] -->|a2a.Client| AG[cmd/agent: a2a.NewHandler, runner]
  AG -->|MCP, the case's handle| MS[cmd/mcp: mcpserver]
  MS --> CK[check]
  MS --> LG[ledger]
  MS --> EV[evidence.Reader]
  MS --> GW[gateway] --> ADV[mcpservers/advisories]
  LG --> HUB[(hub API server: LedgerEntry, kept)]
  HUB -->|submissions, by watch| TC
  TC --> CS[cases]
  MS --> CS
```

## Global Constraints

- Gate before every commit: `make manifests generate && make proto-check && make lint && make test && make test-postgres`.
- Focused runs: `go test ./<pkg>/ -run … -v` once `make setup-envtest kustomize` has run.
- Branch `feat/v1-phase7-triage`, in a worktree of its own, cut from `feat/v1-phase3-collectors` at its latest reviewed task, with `docs/triage-plane` merged in for the design and this plan. Never `main`; the implementer pushes nothing, and never touches phase 3's worktree or branch.
- Commits: Conventional Commits, staged by path, no AI attribution and no `Co-authored-by`.
- Tests that need a cluster run on kind, on a cluster and a kubeconfig of this build's own, so that they never meet phase 3's: `make test-e2e KIND_CLUSTER=vexplain-triage-e2e E2E_KUBECONFIG=$(pwd)/bin/kind-triage-e2e.kubeconfig`. Never another cluster.
- No test calls a model: the model is the scripted TLS server of `internal/agent/runner`'s tests. A run against a real model, or against kagent, needs the owner's word.
- The repository is public: fixtures use neutral names (`cluster-a`, `team-a`, `local`, `artifacts.example`), and Go comments state their reason and cite no decision number (`make lint`).
- No credential-like text in the repository: a test that needs a token or a key builds it at run time from `crypto/rand`.
- A secret's or an environment variable's value, a header's value and a model's API key are never logged, stored in the ledger, put into a status, an event or an error, nor a hash of them.
- Outcomes in the triage CRDs and in the agent's tools are `Pass`, `Fail`, `Warn` and `Skip`; a Result's are `pass`, `fail`, `warn`, `skip` and `error`. Every mapping is explicit, and an unknown value maps to no pass.
- A model's text is data: it is stored and shown, never interpreted. Nothing reads structure out of prose.
- Values that the design leaves to the builder, as chosen here:
  - a case's digest is the first 40 hex digits of the SHA-256 of the JSON `{"playbook", "subject", "findingKey"}`, and its Assessment's name is `<playbook>-<digest>`;
  - a label value that doesn't fit a label (`validation.IsValidLabelValue`) is the first 40 hex digits of its SHA-256; a subject's is `ObjectRef.LabelValue()`, as a Result's;
  - a case's handle, which the A2A message and every case tool carry, is `<the Assessment's name>.<attempt>`;
  - a ledger entry's output is gzipped above 64 KiB and refused above 4 MiB, the same cap that `gateway` puts on a tool's answer;
  - a failed or silent run is handed out again at most 5 times; a running Assessment is looked at every 15 seconds; a `Continuous` Investigation selects again every 60 seconds; a finished task without a submission gets 30 seconds before it counts as `RunnerNoSubmission`;
  - the audiences are `vexplain-mcp` and `vexplain-agent`; the Deployments, their Services and ServiceAccounts are `vexplain-mcp`, `vexplain-agent` and `vexplain-advisories`, each serving HTTPS on 8443 with a certificate that the manager issues from vexplain's own authority, as it issues the API servers';
  - the ledger's second store is `/var/lib/vexplain/kept.db`, beside `store.db` on the hub API server's volume;
  - the schema keyword that marks a field with owner values is `x-vexplain-withheld: true`.
- Lengths: a proposal's `message` 1 to 256 characters, its `summary` 1 to 2048, at most 32 claims of at most 1024 characters with at most 32 `evidenceIDs` each, `remediation` at most 2048, at most 16 `properties`; a Verdict's `message` 1 to 1024.
- Boundaries: `internal/agent/cases`, `internal/agent/check`, `internal/agent/proposal` and `internal/agent/ledger` (not its `api`) join the depguard rule `the-engine-holds-no-kubernetes-client`. `internal/controller/hub/triage` is hub code. `.golangci.yml`'s kube-api-linter exemptions gain the new root kinds (`MCPServer`, `Investigation`, `Assessment`, `Verdict`) and `LedgerEntry`'s required fields.
- Roles: the markers of `internal/controller/hub/triage` and `internal/agent/profile` make `manager-hub`; those of `internal/agent/mcpserver`, `internal/agent/gateway` and `cmd/mcp` make the role `mcp`, in `config/mcp`; those of `internal/agent/models`, `internal/agent/runner` and `cmd/agent` make the role `agent`, in `config/agent`. Each gets a line in the Makefile's `manifests`, as the API servers' has, and its packages leave `MANAGER_PACKAGES`.

## Review Focus

The inputs most likely to bite that the tasks' own tests don't reach. Each has its test in the task named.

1. **A runner that was given up on and still works:** its late tool calls and its late submission must change nothing, and the next attempt's ledger must stay its own. Task 10, `TestACallOfAnEarlierAttemptIsRefused`; Task 17, `TestALateSubmissionOfAnEarlierAttemptIsIgnored`.
2. **A Verdict edited while it counts:** a selector widened to every proposal, narrowed to none, or the Verdict deleted. Each Assessment it touched must be right again after one pass, and none may keep a pass that no Verdict states. Task 18, `TestNarrowingASelectorTakesTheDecisionBack` and `TestDeletingAVerdictLeavesNoPass`.
3. **Parallel tool calls of one run:** eight calls at once must each get an entry with its own ID, none lost and none twice. Task 7, `TestParallelAppendsGetDistinctIDs`.
4. **A tool's answer that is huge, binary, or repeats a header's value:** capped, stored whole up to the cap, never cut silently, and the value never in the ledger or in what the model sees. Task 11, `TestAnAnswerPastTheCapIsAnError` and `TestAHeadersValueNeverReachesTheLedger`.
5. **A restart of the hub's manager in the middle of a run,** with the A2A call still held by the runner: the case ends once, with the runner's own submission. Task 17, `TestARestartFindsTheSubmissionOfACallItLost`.

---

### Task 1: The approved documents follow the design

**Files:**
- Modify: `docs/decisions/0013-what-stays-a-crd.md`, `docs/decisions/0015-mcp-deployment-and-collector-boundary.md` to `0018-two-stage-validator.md` (status lines), `docs/decisions/README.md`, `docs/design/architecture.md` (sections 3, 4, 6, 8), `docs/design/data-plane.md` (sections 5, 8.2), `docs/design/triage-plane.md` (its status line), `AGENTS.md` (the list of designs)

No code. The design's section 21 lists each change; this task writes them, since the owner approved the design with this plan.

- [ ] **Step 1: Write the changes**

- 0013: "The triage plane's records are CRDs: Investigations, Assessments and Verdicts. The agent's ledger is a kind of the hub API server, kept apart from what can be rebuilt." Its consequence "etcd's backup covers everything that can't be rebuilt" becomes "etcd's backup and the hub's kept store cover everything that can't be rebuilt."
- 0015 to 0018: `Status: Accepted on 2026-12-04, with the triage plane's design.`
- Architecture: section 3's sentence on TheHive loses "closest open model" (it is no longer open source) and keeps the comparison; section 4's row "Investigations, agent workers" becomes four rows, as the design's section 4 has them; section 6's last row splits into "Investigations, Assessments, Verdicts | CRDs" and "The agent's ledger | hub API server, kept store | can't be rebuilt"; section 8's `fleet` row gains `LedgerEntry`.
- Data plane: section 8.2's "Nothing in either store needs a backup" becomes "Nothing in a spoke's store needs a backup, and nothing in the hub's but the ledger, which lives in a file of its own"; section 5's last sentence points to the triage plane's section 10.
- `AGENTS.md`: the list of designs gains "Investigations, assessments, verdicts and the agent: the [triage plane](docs/design/triage-plane.md)".

- [ ] **Step 2: Check the links and commit**

Run: `make lint`
Expected: PASS.

```bash
git add docs AGENTS.md
git commit -m "docs: bring the approved designs in line with the triage plane's"
```

### Task 2: What an admin sets

**Files:**
- Modify: `api/config/v1alpha1/playbook_types.go`, `agentprofile_types.go`, `operatorconfig_types.go`, `common_types.go`; `internal/agent/profile/*.go` and its tests; `internal/settings/effective.go`, `effective_test.go`; `.golangci.yml`; `config/samples`
- Create: `api/config/v1alpha1/mcpserver_types.go`, `api/config/v1alpha1/triage_types_test.go`
- Generated: `api/config/v1alpha1/zz_generated.deepcopy.go`, `config/crd/bases/config.vexplain.bedag.ch_{playbooks,agentprofiles,mcpservers,operatorconfigs}.yaml`
- Test: `triage_types_test.go` (envtest, as `internal/controller/config`'s API tests are), `internal/agent/profile/*_test.go`, `effective_test.go`

**Interfaces:**
- Consumes: `ConfigMapKeyRef`, `SecretKeyRef`, `ModelConfigReference`, `AgentLimits` as they are.
- Produces:

```go
// Instructions hold text for the agent: inline, or from a ConfigMap of the operator's namespace. At most one is set (CEL).
type Instructions struct {
	Inline          *string          `json:"inline,omitempty"`          // 1 to 16384 characters
	ConfigMapKeyRef *ConfigMapKeyRef `json:"configMapKeyRef,omitempty"`
}
// PlaybookSpec gains Triage *PlaybookTriage `json:"triage,omitempty"`.
type PlaybookTriage struct {
	AgentProfileRef AgentProfileReference `json:"agentProfileRef,omitzero"` // required; {name}
	Instructions    *Instructions         `json:"instructions,omitempty"`
	Evidence        *TriageEvidence       `json:"evidence,omitempty"`
	MatchConditions []MatchCondition      `json:"matchConditions,omitempty"` // listType=map by name, at most 16
	Validations     []TriageValidation    `json:"validations,omitempty"`     // listType=map by name, at most 16
}
type TriageEvidence struct {
	Include  []TriageEvidenceType `json:"include,omitempty"`  // atomic, at most 16
	OnDemand []TriageEvidenceType `json:"onDemand,omitempty"` // atomic, at most 16; CEL: a type once across both lists
}
type TriageEvidenceType struct {
	Type string  `json:"type,omitempty"` // required; the pattern of a findings type
	Key  *string `json:"key,omitempty"`  // CEL over case, 1 to 1024 characters
}
type MatchCondition struct{ Name, Expression string }            // name a DNS label; expression 1 to 2048
type TriageValidation struct{ Name, Expression, Message string } // message 1 to 256

// AgentProfileSpec becomes:
type AgentProfileSpec struct {
	Runner       AgentRunner      `json:"runner,omitzero"`          // required
	Instructions *Instructions    `json:"instructions,omitempty"`   // absent: the instructions that vexplain ships
	MCPServers   []AgentMCPServer `json:"mcpServers,omitempty"`     // listType=map by name, at most 16
	Limits       *AgentLimits     `json:"limits,omitempty"`
}
type RunnerType string // RunnerBuiltin "Builtin", RunnerExternal "External"; open enum
type AgentRunner struct { // CEL: the member that type names is set, and the other isn't
	Type     RunnerType      `json:"type,omitempty"`
	Builtin  *BuiltinRunner  `json:"builtin,omitempty"`
	External *ExternalRunner `json:"external,omitempty"`
}
type BuiltinRunner struct{ ModelRef ModelConfigReference `json:"modelRef,omitzero"` }
type ExternalRunner struct {
	URL               string                  `json:"url,omitempty"`               // required, ^https://, at most 2048
	Audience          string                  `json:"audience,omitempty"`          // required, 1 to 253
	ServiceAccountRef ServiceAccountReference `json:"serviceAccountRef,omitzero"`  // required; {namespace, name}
	CABundle          []byte                  `json:"caBundle,omitempty"`          // PEM, at most 65536 bytes
}
type AgentMCPServer struct {
	Name      string   `json:"name,omitempty"`      // an MCPServer's name
	ToolNames []string `json:"toolNames,omitempty"` // set, at most 64; absent: every tool that the MCPServer allows
}
// AgentLimits gains:
//   MaxConcurrentCases *int32 `json:"maxConcurrentCases,omitempty"` // default 2, 1 to 64
//   Compaction *AgentCompaction `json:"compaction,omitempty"`
type AgentCompaction struct {
	TriggerPercent        *int32 `json:"triggerPercent,omitempty"`        // default 60; 0, or 10 to 90
	KeepRecentToolResults *int32 `json:"keepRecentToolResults,omitempty"` // default 3, 1 to 10
}

// MCPServer is cluster-scoped, category vexplain.
type MCPServerSpec struct {
	Description      *string           `json:"description,omitempty"`      // at most 1024
	URL              string            `json:"url,omitempty"`              // required, ^https://, at most 2048
	TimeoutSeconds   *int32            `json:"timeoutSeconds,omitempty"`   // default 30, 1 to 300
	HeadersFrom      []HeaderFrom      `json:"headersFrom,omitempty"`      // listType=map by name, at most 8
	CABundle         []byte            `json:"caBundle,omitempty"`
	ToolNames        []string          `json:"toolNames,omitempty"`        // required, set, 1 to 64
	AddressArguments []AddressArgument `json:"addressArguments,omitempty"` // atomic, at most 16
}
type HeaderFrom struct {
	Name      string            `json:"name,omitempty"`
	ValueFrom HeaderValueSource `json:"valueFrom,omitzero"` // {secretKeyRef}
}
type AddressArgument struct{ Tool, Argument string }
type MCPServerStatus struct {
	Conditions         []metav1.Condition `json:"conditions,omitempty"`
	ObservedGeneration *int64             `json:"observedGeneration,omitempty"`
	Tools              []MCPServerTool    `json:"tools,omitempty"` // {name, description}; at most 128, a description cut at 256
}
const LabelMCPHeaders = "vexplain.bedag.ch/mcp-headers" // "true" on a Secret that holds a header's value

// OperatorConfigSpec gains Agent *AgentSettings `json:"agent,omitempty"`.
type AgentState string // AgentStateEnabled "Enabled" (the default), AgentStateDisabled "Disabled"; open enum
type AgentSettings struct{ State *AgentState `json:"state,omitempty"` }
```

```go
package settings
// Effective gains AgentDisabled bool: true exactly when spec.agent.state is Disabled.
package profile // internal/agent/profile
// Effective loses Tools and gains Runner configv1alpha1.AgentRunner, MCPServers []configv1alpha1.AgentMCPServer and
// Instructions string (the profile's, or the embedded ones). Limits gains MaxConcurrentCases, CompactionTriggerPercent
// and KeepRecentToolResults.
```

- [ ] **Step 1: Write the failing tests**

- `triage_types_test.go`: `It("takes a playbook with a triage section")`, the design's section 6 example without `similarCases`; `It("refuses instructions that are both inline and from a ConfigMap")`; `It("refuses a type under include and onDemand at once")`; `It("refuses a runner whose member doesn't match its type")`, Builtin with `external` set, and External with neither; `It("refuses an external runner over plain HTTP")`; `It("refuses an MCPServer without toolNames")`; `It("defaults the agent's limits")`, finding `maxConcurrentCases: 2` and `compaction: {triggerPercent: 60, keepRecentToolResults: 3}`; `It("takes a triggerPercent of 0 and refuses 5")`.
- `effective_test.go`, `TestTheAgentIsEnabledUnlessTheConfigDisablesIt`: no `agent`, and `state: Enabled`, give `AgentDisabled == false`; `Disabled` gives true; an unknown state gives true, since an unknown value never means "go".
- `internal/agent/profile`: the existing tests move onto `runner.builtin.modelRef` and `instructions`; `TestAnExternalRunnerNeedsNoModelConfig` finds the profile Ready without one.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./api/config/... ./internal/agent/profile/ ./internal/settings/ -v`
Expected: FAIL: the build finds no `PlaybookTriage`.

- [ ] **Step 3: Write the types, the CEL and the defaults; move the profile controller onto the new shape**

`make manifests generate`. `guidance` and `tools` go from AgentProfile; nothing outside `internal/agent/profile` reads them.

- [ ] **Step 4: Run them**

Run: `go test ./api/config/... ./internal/agent/profile/ ./internal/settings/ ./internal/controller/config/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add api/config internal/agent/profile internal/settings config/crd config/samples .golangci.yml
git commit -m "feat: let a playbook opt into triage, and give the agent's profile a runner and MCP servers"
```

### Task 3: The triage plane's records

**Files:**
- Create: `api/triage/v1alpha1/{doc.go, groupversion_info.go, investigation_types.go, assessment_types.go, verdict_types.go, names.go, names_test.go, api_test.go}`
- Modify: `internal/setup/setup.go` (`AddToScheme`), `.golangci.yml`, `PROJECT`
- Generated: `api/triage/v1alpha1/zz_generated.deepcopy.go`, `config/crd/bases/triage.vexplain.bedag.ch_*.yaml`, `config/crd/kustomization.yaml`
- Test: `names_test.go`, `api_test.go` (envtest)

**Interfaces:**
- Consumes: Task 2's `MatchCondition`.
- Produces, in `api/triage/v1alpha1` (group `triage.vexplain.bedag.ch`), the kinds of the design's sections 7, 8 and 9, with these names:

```go
type Outcome string // OutcomePass "Pass", OutcomeFail "Fail", OutcomeWarn "Warn", OutcomeSkip "Skip"; open enum
// Subject mirrors an Evidence's subject: {group, kind, cluster, namespace, name}.
type Subject struct {
	Group     string  `json:"group,omitempty"`
	Kind      string  `json:"kind,omitempty"`
	Cluster   *string `json:"cluster,omitempty"`
	Namespace *string `json:"namespace,omitempty"`
	Name      string  `json:"name,omitempty"`
}

// Investigation is namespaced.
type InvestigationSpec struct {
	PlaybookRef     PlaybookReference                `json:"playbookRef,omitzero"`     // required, immutable
	MatchConditions []configv1alpha1.MatchCondition  `json:"matchConditions,omitempty"` // at most 16
	Trigger         *InvestigationTrigger            `json:"trigger,omitempty"`         // {type: Once|Schedule|Continuous, schedule}; CEL: schedule exactly with Schedule
	State           *InvestigationState              `json:"state,omitempty"`           // Enabled (default) | Disabled
	MaxCases        int32                            `json:"maxCases,omitempty"`        // required, 1 to 1000
	Context         *string                          `json:"context,omitempty"`         // at most 4096, immutable
}
type InvestigationStatus struct {
	Conditions         []metav1.Condition  `json:"conditions,omitempty"`
	ObservedGeneration *int64              `json:"observedGeneration,omitempty"`
	StartTime, CompletionTime, LastScheduleTime *metav1.Time
	Cases  *InvestigationCases  `json:"cases,omitempty"`  // matched, queued, running, judged, reused, charged: int32
	Impact *InvestigationImpact `json:"impact,omitempty"` // resources, namespaces, clusters: int32
	Usage  *Usage               `json:"usage,omitempty"`  // inputTokens, outputTokens: int64
}

// Assessment is cluster-scoped; its spec never changes (CEL self == oldSelf).
type AssessmentSpec struct {
	PlaybookRef PlaybookReference `json:"playbookRef,omitzero"`
	Subject     Subject           `json:"subject,omitzero"`
	FindingKey  map[string]string `json:"findingKey,omitempty"` // at most 8 fields
}
type AssessmentStatus struct {
	Conditions         []metav1.Condition      `json:"conditions,omitempty"`
	ObservedGeneration *int64                  `json:"observedGeneration,omitempty"`
	Attempt            *int32                  `json:"attempt,omitempty"`
	Task               *AssessmentTask         `json:"task,omitempty"` // {id, contextID}
	StartTime, CompletionTime *metav1.Time
	InvestigationRef   *InvestigationReference `json:"investigationRef,omitempty"` // {namespace, name, uid}
	InputHash          *string                 `json:"inputHash,omitempty"`
	Proposal           *Proposal               `json:"proposal,omitempty"`
	NoVerdict          *NoVerdict              `json:"noVerdict,omitempty"` // CEL: never beside a proposal
	Repairs            *int32                  `json:"repairs,omitempty"`
	Verdict            *DecidingVerdict        `json:"verdict,omitempty"` // {name, outcome}
	AgentProfile       *string                 `json:"agentProfile,omitempty"`
	Model              *string                 `json:"model,omitempty"`
	Usage              *AssessmentUsage        `json:"usage,omitempty"` // steps, inputTokens, outputTokens, durationSeconds
}
type Proposal struct {
	Outcome     Outcome           `json:"outcome,omitempty"`
	Message     string            `json:"message,omitempty"`
	Summary     string            `json:"summary,omitempty"`
	Claims      []Claim           `json:"claims,omitempty"` // {text, evidenceIDs}
	Remediation *string           `json:"remediation,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
}
type NoVerdictReason string // GaveUp, ValidatorRejected, MaxSteps, MaxTokens, Timeout, ContextLimit, ModelError, RunnerError, RunnerNoSubmission; open enum
type NoVerdict struct {
	Reason          NoVerdictReason `json:"reason,omitempty"`
	Message         string          `json:"message,omitempty"`
	MissingEvidence []string        `json:"missingEvidence,omitempty"` // at most 16, each at most 512
}

// Verdict is cluster-scoped.
type VerdictSpec struct {
	AssessmentSelector metav1.LabelSelector `json:"assessmentSelector,omitzero"` // required; CEL: at least one matchLabels entry or matchExpressions item
	Outcome            Outcome              `json:"outcome,omitempty"`            // required
	Message            string               `json:"message,omitempty"`            // required
	Properties         map[string]string    `json:"properties,omitempty"`
}
type VerdictStatus struct {
	Conditions         []metav1.Condition  `json:"conditions,omitempty"`
	ObservedGeneration *int64              `json:"observedGeneration,omitempty"`
	Assessments        *VerdictAssessments `json:"assessments,omitempty"` // selected, inForce, overruled, conflicting: int32
}

const (
	LabelPlaybook      = "triage.vexplain.bedag.ch/playbook"
	LabelOutcome       = "triage.vexplain.bedag.ch/outcome" // a proposal's outcome, or OutcomeLabelNoVerdict
	LabelSubject       = "triage.vexplain.bedag.ch/subject" // the subject's label value, as a Result's
	LabelCase          = "triage.vexplain.bedag.ch/case"    // the case's digest
	FindingLabelPrefix = "finding.vexplain.bedag.ch/"       // one label per field of the finding's key
	OutcomeLabelNoVerdict = "NoVerdict"

	ConditionInForce      = "InForce"
	ReasonProposedFail    = "ProposedFail"
	ReasonVerdict         = "Verdict"
	ReasonAwaitingVerdict = "AwaitingVerdict"
	ReasonSuperseded      = "Superseded"
	ReasonNoProposal      = "NoProposal"
	ReasonQueued, ReasonRunning, ReasonJudged = "Queued", "Running", "Judged" // of Ready
	// of an Investigation's Ready:
	ReasonAgentDisabled, ReasonEvidenceTypeNotServed, ReasonTriageNotEnabled = "AgentDisabled", "EvidenceTypeNotServed", "TriageNotEnabled"
)
func CaseDigest(playbook string, subject Subject, findingKey map[string]string) string
func CaseName(playbook string, subject Subject, findingKey map[string]string) string // playbook + "-" + CaseDigest
func LabelValue(v string) string // v where it is a valid label value, else the first 40 hex digits of its SHA-256
```

Print columns: Assessments show Playbook, Outcome (the proposal's), InForce, Verdict and Age; Verdicts show Outcome, Selected, InForce, Overruled and Age; Investigations show Playbook, Matched, Judged and Ready.

- [ ] **Step 1: Write the failing tests**

- `names_test.go`, `TestACasesNameIsAStableDigestOfItsIdentity`: `CaseName("container-cves", {vexplain.bedag.ch, Image, name "sha256:aa11"}, {vulnerabilityID: "CVE-2026-0001", packageID: "pkg:deb/debian/libbrotli1@1.0.9"})` is the same on every call, starts with `container-cves-`, ends with `CaseDigest` of the same, differs for another playbook and for a key with the two fields swapped in value, and passes `validation.IsDNS1123Subdomain` for a playbook's name of 63 characters. `TestALabelValueThatDoesntFitIsDigested`: `CVE-2026-0001` stays, `pkg:deb/debian/libbrotli1@1.0.9` becomes 40 hex digits, the empty string stays.
- `api_test.go`: `It("refuses a Verdict whose selector is empty")`, for `{}` and for `matchLabels: {}`; `It("refuses a change of an Assessment's spec")`; `It("refuses a status with a proposal and a no-verdict")`; `It("refuses a schedule without the trigger Schedule")`; `It("refuses a change of an Investigation's context")`; `It("takes the three examples of the design")`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./api/triage/... -v`
Expected: FAIL: no package `api/triage/v1alpha1`.

- [ ] **Step 3: Write the types and the names**

`make manifests generate`; add the group to `setup.AddToScheme`.

- [ ] **Step 4: Run them**

Run: `go test ./api/triage/... ./internal/setup/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add api/triage internal/setup config/crd .golangci.yml PROJECT
git commit -m "feat: add Investigations, Assessments and Verdicts"
```

### Task 4: Kinds that are written once, in a store that is kept

**Files:**
- Modify: `internal/apiserver/registry/registry.go`, `registry_test.go`; `internal/apiserver/storage/storage.go`, `storage_test.go`; `internal/apiserver/server/server.go`, `server_test.go`, `servertest/servertest.go`; `cmd/apiserver/main.go`; `config/apiserver/hub` (the argument); `docs/design/data-plane.md` is Task 1's
- Test: the three `_test.go` files

**Interfaces:**
- Consumes: phase 2's `registry.Kind`, `storage.RESTOptionsGetter`, `server.New`.
- Produces:

```go
package registry
// Kind gains:
//   CreateOnly bool // an update is refused: the object is written once, and may be deleted
//   Kept       bool // the kind's objects live in the server's kept store
package storage
// RESTOptionsGetter gains Kept store.Store and KeptResources map[schema.GroupResource]bool:
// GetRESTOptions gives a kept resource the kept store.
package server
// Options gains KeptSQLitePath string, flag --kept-sqlite-path; required in hub mode once a kind is Kept, refused in spoke mode.
func New(mode Mode, config *genericapiserver.RecommendedConfig, s, kept store.Store) (*genericapiserver.GenericAPIServer, error)
```

- [ ] **Step 1: Write the failing tests**

- `registry_test.go`, `TestACreateOnlyKindRefusesAnUpdate`: the strategy of a kind with `CreateOnly` answers `ValidateUpdate` with one Forbidden error at the root, "is written once", whatever changed; a kind without it still updates.
- `storage_test.go`, `TestAKeptResourceGoesToTheKeptStore`: with two memory stores, an object of a kept resource is found in the kept store alone, and one of another resource in the first alone.
- `server_test.go`, `TestAWipeOfTheStoreLeavesTheKeptObjects`: a hub server over two SQLite files takes one object of each kind; the server stops, the first file is deleted, a new server starts over a new first file and the same second; the kept object is still listed, and the other is gone. `TestASpokeTakesNoKeptStore`: `--mode=spoke --kept-sqlite-path=x` is an error that names the flag.

The server tests use a stand-in kept kind until Task 5 adds the real one.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/apiserver/... -run 'CreateOnly|Kept|Wipe' -v`
Expected: FAIL: `Kind` has no field `CreateOnly`.

- [ ] **Step 3: Write the two fields, the getter's choice and the flag**

The kept store is opened with `sqlstore.OpenSQLite` and the same `store.Options`. Each store keeps its own versions; a watch is always of one resource, so the two never mix.

- [ ] **Step 4: Run them**

Run: `go test ./internal/apiserver/... -v && make test-postgres`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/apiserver cmd/apiserver config/apiserver
git commit -m "feat: let the hub API server keep write-once kinds in a store of their own"
```

### Task 5: The ledger's kind

**Files:**
- Create: `api/fleet/v1alpha1/ledgerentry_types.go`
- Modify: `api/fleet/v1alpha1/groupversion_info.go`, `types_test.go`; `internal/apiserver/fleet/kinds.go`, `kinds_test.go`; `internal/apiserver/openapi/openapi_test.go`; `config/apiserver/hub/roles.yaml`; `internal/setup/install_test.go`; `.golangci.yml`
- Generated: `api/fleet/v1alpha1/zz_generated.*`, `internal/apiserver/openapi/zz_generated.openapi.go`
- Test: `types_test.go`, `kinds_test.go`, `openapi_test.go`, `internal/apiserver/server/server_test.go`

**Interfaces:**
- Consumes: Task 4's `CreateOnly` and `Kept`; phase 3's `DataContentEncoding`, `ObjectRef`.
- Produces:

```go
type LedgerEntryKind string // LedgerEntryEvidence "Evidence", LedgerEntryToolResult "ToolResult", LedgerEntryContext "Context", LedgerEntrySubmission "Submission"
type CallResult string      // CallSucceeded "Succeeded", CallFailed "Failed"
// LedgerEntry is cluster-scoped, written once.
type LedgerEntry struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitzero"`
	Assessment            string               `json:"assessment,omitempty"`            // required: the Assessment's name
	Attempt               int32                `json:"attempt,omitempty"`               // required, at least 1
	ID                    string               `json:"id,omitempty"`                    // required, ^ev-[1-9][0-9]*$
	Kind                  LedgerEntryKind      `json:"entryKind,omitempty"`             // required
	Tool                  *string              `json:"tool,omitempty"`                  // at most 127
	Arguments             *string              `json:"arguments,omitempty"`             // the call's arguments as JSON, at most 65536
	CallResult            CallResult           `json:"callResult,omitempty"`            // required
	Error                 *string              `json:"error,omitempty"`                 // at most 1024
	DurationMilliseconds  *int64               `json:"durationMilliseconds,omitempty"`
	Record                *LedgerRecord        `json:"record,omitempty"` // type, source, cluster, subject, resources, time, coveragePercent, staleSince
	Output                []byte               `json:"output,omitempty"`
	OutputContentEncoding *DataContentEncoding `json:"outputContentEncoding,omitempty"` // gzip
	Time                  metav1.Time          `json:"time,omitzero"`                   // required
}
const (
	LabelAssessment = "fleet.vexplain.bedag.ch/assessment" // the case's digest: the last 40 characters of the Assessment's name
	LabelAttempt    = "fleet.vexplain.bedag.ch/attempt"
	LabelSubmission = "fleet.vexplain.bedag.ch/submission" // "true" on a Submission, absent otherwise
)
func LedgerEntryName(assessment string, attempt, n int32) string // <the case's digest>-<attempt>-<n>
func (e LedgerEntry) DerivedLabels() map[string]string
func (e *LedgerEntry) Identify() // sets the name and the labels from the fields; n is the number in ID
```

The kind in `fleet.Kinds()`: resource `ledgerentries`, `CreateOnly`, `Kept`, `KeepsNoManagedFields`, and `Invariants` that check the name and the labels against the fields, as an Evidence's do, and that the output is at most 4 MiB. Its table: Name, ID, Kind, Tool, Result, Age. The role `soc-reader` gains `ledgerentries` `get;list;watch`.

- [ ] **Step 1: Write the failing tests**

- `types_test.go`, `TestALedgerEntrysNameIsItsCaseAttemptAndNumber`: for the Assessment `container-cves-` plus 40 hex digits, attempt 2 and `ev-3`, the name is `<the 40 digits>-2-3`, and the labels are the digits, `2`, and no submission; a Submission has `submission: "true"`.
- `kinds_test.go`: `TestALedgerEntryIsNamedAndLabelledByItsFields` (a wrong name, a missing label, a submission label on a ToolResult, each refused through `registry.Validate`); `TestAnOutputPastFourMebibytesIsRefused`.
- `server_test.go`: `TestALedgerEntryIsWrittenOnce` (a second Create is AlreadyExists, an Update is Forbidden, a Delete works); `TestSubmissionsAreWatchedByTheirLabel` (a watch with `fleet.vexplain.bedag.ch/submission=true` sees the Submission of a run and none of its other entries).

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./api/fleet/... ./internal/apiserver/... -run 'Ledger|Submission' -v`
Expected: FAIL: the build finds no `LedgerEntry`.

- [ ] **Step 3: Write the type, the kind and the role**

`make manifests generate`.

- [ ] **Step 4: Run them**

Run: `go test ./api/fleet/... ./internal/apiserver/... ./internal/setup/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add api/fleet internal/apiserver internal/setup config/apiserver .golangci.yml
git commit -m "feat: add the ledger's entries to the hub API server, written once and kept"
```

### Task 6: The case, and reading evidence for it

**Files:**
- Create: `internal/agent/evidence/{evidence.go, fake.go, evidence_test.go}`, `internal/agent/cases/{cases.go, cel.go, hash.go, handle.go, cases_test.go, cel_test.go, hash_test.go}`
- Modify: `.golangci.yml` (the depguard rule)
- Test: the `_test.go` files above

**Interfaces:**
- Consumes: Tasks 2 and 3; `fleetv1alpha1.Result`, `ObjectRef`; `rules.CostLimit`.
- Produces:

```go
package evidence // internal/agent/evidence
// Record is one stored record of the hub, with its data decoded.
type Record struct {
	Name, Type, Source string
	Cluster            *string
	Subject            fleetv1alpha1.ObjectRef
	Resources          []fleetv1alpha1.ObjectRef
	Time               time.Time
	CoveragePercent    *int32
	Data               json.RawMessage
	StaleSince         *time.Time // nil: fresh
}
// Type is what the catalog says of a type.
type Type struct {
	Subjects []schema.GroupKind
	Withheld []string // JSON pointers of the fields that the schema marks
}
type Reader interface {
	// Records returns the hub's records of the type about the subject, one per cluster of its collector, sorted by cluster.
	Records(ctx context.Context, evidenceType string, subject fleetv1alpha1.ObjectRef) ([]Record, error)
	// Type returns what the catalog says of the type; false while nothing produces it.
	Type(evidenceType string) (Type, bool)
}
type Fake struct{ … }                 // a Reader for tests
func (f *Fake) Put(r Record)
func (f *Fake) Serve(evidenceType string, t Type)
// Finding returns the entry of a playbook's findings record that has the key, and the record it is in; nil when no fresh one has it.
func Finding(findings configv1alpha1.PlaybookFindings, records []Record, key map[string]string) (map[string]any, *Record)
// Withhold returns data without the fields that the pointers name.
func Withhold(data json.RawMessage, pointers []string) json.RawMessage

package cases // internal/agent/cases; no Kubernetes client
type Results struct {
	Pass, Fail, Warn, Skip, Error    int
	Clusters, Namespaces, Resources  int
	PropertyValues                   map[string][]string // sorted, distinct
}
type Case struct {
	Playbook   string
	Subject    triagev1alpha1.Subject
	FindingKey map[string]string
	Finding    map[string]any // nil until a caller sets it
	Results    Results
	Since      time.Time // when its oldest warn result last changed
}
func Group(playbook string, results []fleetv1alpha1.Result) []Case // one per subject and finding, in the order of their names
func (c Case) Name() string
func (c Case) Open() bool      // Results.Warn > 0
func (c Case) Object() map[string]any // the design's case object, for CEL and for get_case
func Order(cs []Case)          // most warn resources, then most clusters, then oldest, then by name
func Ref(s triagev1alpha1.Subject) fleetv1alpha1.ObjectRef
type Conditions struct{ … }
func CompileConditions(conds ...[]configv1alpha1.MatchCondition) (*Conditions, error) // the playbook's and the Investigation's
func (c *Conditions) Match(cs Case) (bool, error) // every expression true; an error names the condition
type Key struct{ … }
func CompileKey(expression string) (*Key, error)
func (k *Key) Name(cs Case) (string, error)
var ErrIncomplete = errors.New("a record that the case includes is missing or stale")
// InputHash returns "sha256:" and the hex digest of the JSON of the finding's key and, of each record sorted by type,
// source and cluster: its type, source, cluster, coverage and the SHA-256 of its data.
func InputHash(findingKey map[string]string, include map[string][]evidence.Record) (string, error)
func Handle(assessment string, attempt int32) string
func ParseHandle(handle string) (assessment string, attempt int32, err error)
func Env(variables ...string) (*cel.Env, error) // "case", and the names given, as dyn; rules.CostLimit on every program
```

- [ ] **Step 1: Write the failing tests**

- `cases_test.go`: `TestResultsOfOneFindingOnManyResourcesAreOneCase` (200 results of one image and one key, 199 warn and 1 pass, over 3 clusters and 14 namespaces, give one case with exactly the design's counts, and a second key gives a second case); `TestASubjectsOwnResultIsACaseWithoutAFindingKey`; `TestAnErrorResultOpensNoCase` (a case with only error and pass results isn't `Open`); `TestTheOrderIsWarnThenClustersThenAge`; `TestPropertyValuesAreDistinctAndSorted`.
- `cel_test.go`: `TestConditionsOfThePlaybookAndTheInvestigationMustAllHold`; `TestAConditionThatFailsNamesItself` (`case.finding.nope > 1` gives an error with the condition's name, and `Match` is false); `TestAConditionPastTheCostLimitIsAnError`; `TestAKeyNamesASubject` (`case.finding.vulnerabilityID + "/" + case.finding.packageID`).
- `hash_test.go`: `TestTheHashIgnoresTimeAndResources` (the same record observed again, with another time and more resources, hashes alike); `TestTheHashFollowsDataCoverageAndSource`; `TestTheHashIgnoresTheOrderOfRecords`; `TestAStaleOrMissingIncludedRecordIsIncomplete` (`ErrIncomplete` for a type with no record, and for one whose only record has `StaleSince`); `TestAHandleRoundTrips` (`container-cves-…​.2`, and an error for a handle without an attempt, with attempt 0, or with text after it).
- `evidence_test.go`: `TestFindingReadsTheEntryWithTheKey` (the entry of `vulnerabilities` whose two key fields match, with its other fields, such as `knownExploited`; nil for another key; nil when the only record with it is stale); `TestWithholdRemovesMarkedFields` (`/workloads/0/labels` goes, the rest stays byte for byte in meaning; a pointer that names nothing changes nothing).

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/agent/evidence/ ./internal/agent/cases/ -v`
Expected: FAIL: no such packages.

- [ ] **Step 3: Write the two packages**

A `Result.Outcome` maps into `Results` by an explicit switch; an unknown outcome counts as `Error`.

- [ ] **Step 4: Run them**

Run: `go test ./internal/agent/evidence/ ./internal/agent/cases/ -v && make lint`
Expected: PASS, and depguard accepts `internal/agent/cases`.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/agent/evidence internal/agent/cases .golangci.yml
git commit -m "feat: group results into cases, and hash what a case rests on"
```

### Task 7: Writing and reading the ledger

**Files:**
- Create: `internal/agent/proposal/{proposal.go, proposal_test.go}`, `internal/agent/ledger/{ledger.go, memory.go, ledgertest/ledgertest.go, ledger_test.go}`, `internal/agent/ledger/api/{api.go, api_test.go}`
- Test: `proposal_test.go`; `ledgertest.Run(t, newLedger)`, one suite that `ledger_test.go` runs against `NewMemory` and `api_test.go` against the hub API server of `servertest.Start`

**Interfaces:**
- Consumes: Task 5's `LedgerEntry`, `LedgerEntryName`; Task 6's `evidence.Record`.
- Produces:

```go
package proposal // internal/agent/proposal; the JSON of submit_proposal and submit_no_verdict, and nothing else
type Claim struct {
	Text        string   `json:"text"`
	EvidenceIDs []string `json:"evidenceIDs"`
}
type Proposal struct {
	Outcome     string            `json:"outcome"`
	Message     string            `json:"message"`
	Summary     string            `json:"summary"`
	Claims      []Claim           `json:"claims"`
	Remediation string            `json:"remediation,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
}
type NoVerdict struct {
	Reason          string   `json:"reason,omitempty"`
	Message         string   `json:"message"`
	Claims          []Claim  `json:"claims,omitempty"`
	MissingEvidence []string `json:"missingEvidence,omitempty"`
}
func Schema() json.RawMessage          // the JSON Schema of submit_proposal's arguments, with the lengths of the plan
func NoVerdictSchema() json.RawMessage

package ledger // internal/agent/ledger
type Entry struct {
	ID        string // set by Append
	Kind      fleetv1alpha1.LedgerEntryKind
	Tool      string
	Arguments json.RawMessage
	OK        bool
	Error     string
	Duration  time.Duration
	Record    *evidence.Record // of an Evidence entry, without its Data, which is the Output
	Output    []byte
	Time      time.Time
}
type Usage struct{ Steps int32; InputTokens, OutputTokens int64 }
// Submission is the output of a run's last entry.
type Submission struct {
	Proposal  *proposal.Proposal  `json:"proposal,omitempty"`
	NoVerdict *proposal.NoVerdict `json:"noVerdict,omitempty"`
	InputHash string              `json:"inputHash,omitempty"`
	Repairs   int32               `json:"repairs,omitempty"`
	Usage     *Usage              `json:"usage,omitempty"`
	Model     string              `json:"model,omitempty"`
}
type Ledger interface {
	// Append stores e as the run's next entry and returns it with its ID. It never overwrites an entry.
	Append(ctx context.Context, assessment string, attempt int32, e Entry) (Entry, error)
	// Entries returns the run's entries in the order of their IDs.
	Entries(ctx context.Context, assessment string, attempt int32) ([]Entry, error)
	// Submission returns the run's submission, nil while there is none.
	Submission(ctx context.Context, assessment string, attempt int32) (*Submission, error)
}
var ErrTooLarge = errors.New("the output is larger than the ledger takes")
func NewMemory() Ledger

package api // internal/agent/ledger/api: the ledger in the hub API server
func New(hub client.Client) ledger.Ledger
// Same returns the earlier entry of the same tool and arguments that succeeded, comparing the arguments as canonical JSON.
func Same(entries []Entry, tool string, arguments json.RawMessage) (Entry, bool)
// Excerpt returns at most maxBytes of an entry's output from offset, cut at a line or a rune, and the output's size.
func Excerpt(e Entry, offset, maxBytes int) (shown []byte, total int)
```

`proposal` holds the two submissions as plain JSON types, so that the ledger, the check and the tools share them. `ledger` itself imports no Kubernetes client, so that `check` may read its entries; the implementation over the API is the package `api` beneath it.

- [ ] **Step 1: Write the failing tests**

- `proposal_test.go`, `TestTheSchemasHoldThePlansLengths`: `Schema()` is valid JSON Schema, requires `outcome`, `message`, `summary` and `claims`, lists the four outcomes, and bounds each text as the Global Constraints say; `NoVerdictSchema()` requires `message` alone.
- `TestAppendNumbersEntriesFromOne`: three appends are `ev-1`, `ev-2`, `ev-3`, and `Entries` returns them in that order with every field as given.
- `TestParallelAppendsGetDistinctIDs`: 8 goroutines append at once, and from two `Ledger` values over one server, as two replicas would; 8 entries, IDs `ev-1` to `ev-8`, none twice.
- `TestAnOutputAboveTheThresholdIsGzippedAndReadsBackWhole`: 200 KiB of text is stored with `outputContentEncoding: gzip` and reads back equal; 5 MiB is `ErrTooLarge`, and nothing is stored.
- `TestEachAttemptHasALedgerOfItsOwn`: entries of attempt 1 don't show in attempt 2, whose first is `ev-1`.
- `TestTheSubmissionIsTheEntryOfThatKind`: nil before; after an entry of kind Submission, the decoded `Submission`; a second Submission in the same run is refused with an error that says the run has ended.
- `TestSameComparesArgumentsAsJSON`: `{"a":1,"b":2}` and `{ "b": 2, "a": 1 }` are the same; a failed earlier entry isn't found.
- `TestAnExcerptNeverCutsARune`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/agent/ledger/ -v`
Expected: FAIL: no such package.

- [ ] **Step 3: Write the package**

`Append` over the API lists the run by its labels, takes the next number and creates; on AlreadyExists it takes the next and tries again, so the name is the lock. A Submission is refused when the run already has one.

- [ ] **Step 4: Run them**

Run: `go test ./internal/agent/ledger/... ./internal/agent/proposal/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/agent/ledger internal/agent/proposal
git commit -m "feat: write a run's ledger entry by entry, each with an ID of its own"
```

### Task 8: The check of a proposal

**Files:**
- Create: `internal/agent/check/{check.go, check_test.go}`
- Modify: `.golangci.yml` (the depguard rule)
- Test: `check_test.go`

**Interfaces:**
- Consumes: Task 6's `cases.Case`, `cases.Env`; Task 7's `ledger.Entry` and `proposal.Proposal`.
- Produces:

```go
package check // internal/agent/check; no Kubernetes client
type Problem struct{ Check, Message string }
type Validations struct{ … }
func Compile(v []configv1alpha1.TriageValidation) (*Validations, error)
// Check returns what keeps p from reaching a person; none means it may. v is nil for a playbook without validations.
func Check(p proposal.Proposal, c cases.Case, entries []ledger.Entry, v *Validations) []Problem
```

The checks, by `Problem.Check`: `Outcome` (one of the four); `Text` (message and summary present and within their lengths, as are claims, remediation and properties); `Claims` (at least one); `Citation` (every cited ID is an entry of the run, and that entry didn't fail); `Support` (a `Pass` or `Skip` cites at least one entry that is a fresh `Evidence` or a succeeded `ToolResult`); `Validations` (a `Pass` or `Skip` on a playbook without validations); and each of the playbook's validations by its own name, with its message, for a `Pass` or `Skip` alone. In CEL, `proposal` is the submission with `cited` added, the cited entries; `ledger` is every entry; an entry is `{id, kind, tool, ok, stale}` and, for a record, `type, source, cluster, subject, resources, time, coveragePercent, data`.

- [ ] **Step 1: Write the failing tests**

- `TestAFailWithACitedEntryPasses`: outcome `Fail`, one claim citing `ev-1`, no validations: no problem.
- `TestAClaimMustCiteAnEntryThatExistsAndSucceeded`: `ev-9` in a ledger of three, and a failed `ev-2`, each give `Citation` naming the ID.
- `TestAPassNeedsMoreThanContext`: a `Pass` citing only a `Context` entry, only a stale record, or only a failed call gives `Support`; citing a fresh record, or a succeeded tool result, doesn't.
- `TestAPlaybookWithoutValidationsGetsNoPassAndNoSkip`: `Validations` for both; a `Fail` and a `Warn` pass.
- `TestTheDesignsTwoValidations`: with section 6's two validations, a `Pass` that cites the SBOM (coverage 95) and `advisories__fetch` passes; without the fetch it gives `pass-cites-the-sbom-and-an-advisory` with its message; with an SBOM of coverage 80 it gives `sbom-covers-the-image`; a `Fail` runs neither.
- `TestAValidationThatErrsRejects`: an expression over a field that an entry lacks, and one past the cost limit, each give the validation's name, never a pass.
- `TestEveryProblemIsReportedAtOnce`: a `Pass` with no claims and an empty message gives `Text`, `Claims` and `Support` together, so one repair can fix all.
- `TestAnUnknownOutcomeIsRefused`: `pass` in lower case, and `NotAffected`, give `Outcome`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/agent/check/ -v`
Expected: FAIL: no such package.

- [ ] **Step 3: Write the checks**

- [ ] **Step 4: Run them**

Run: `go test ./internal/agent/check/ -v && make lint`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/agent/check .golangci.yml
git commit -m "feat: check a proposal against its ledger and the playbook's validations"
```

### Task 9: Who calls

**Files:**
- Create: `internal/agent/identity/{identity.go, token.go, identity_test.go}`
- Modify: `go.mod` (the MCP SDK at v1.9.0)
- Test: `identity_test.go` (envtest for the reviews)

**Interfaces:**
- Produces:

```go
package identity // internal/agent/identity
const (
	AudienceMCP   = "vexplain-mcp"
	AudienceAgent = "vexplain-agent"
)
// Caller is who a valid token names.
type Caller struct{ Name string; Groups []string }
// Review asks the API server who the token names, for the audience. A token for another audience is refused.
func Review(ctx context.Context, c client.Client, token, audience string) (Caller, error)
// Verifier is Review as the MCP SDK's auth.TokenVerifier: TokenInfo.UserID is the caller's name, Extra["groups"] its groups.
func Verifier(c client.Client, audience string) auth.TokenVerifier
// Allowed asks, with a SubjectAccessReview, whether the caller may do verb on the resource.
func Allowed(ctx context.Context, c client.Client, who Caller, verb, group, resource, namespace, name string) (bool, error)
// TokenSource issues the manager's own token for an audience, through the TokenRequest API, and keeps it for four fifths of its life.
type TokenSource struct{ … }
func NewTokenSource(tokens corev1client.ServiceAccountInterface, serviceAccount string) *TokenSource
func (s *TokenSource) Token(ctx context.Context, audience string) (string, error)
// FileToken reads a projected token on every call, since the kubelet renews the file.
func FileToken(path string) func() (string, error)
func ServiceAccountName(namespace, name string) string // system:serviceaccount:<namespace>:<name>
```

- [ ] **Step 1: Write the failing tests**

- `TestATokenForAnotherAudienceIsRefused`: a token that the test's API server issued for `vexplain-agent` fails `Review(…, AudienceMCP)`; the error names no part of the token.
- `TestAReviewNamesTheServiceAccount`: a token of the ServiceAccount `vexplain-agent` in `vexplain-system` gives `system:serviceaccount:vexplain-system:vexplain-agent`.
- `TestTheTokenSourceKeepsATokenUntilFourFifthsOfItsLife`: with a fake clock and a counting fake of the TokenRequest API, two calls within the time issue once, a call after it issues again, and two audiences have a token each.
- `TestAllowedFollowsRBAC`: a caller bound to `get assessments` is allowed that, and not `delete`.
- `TestAFileTokenIsReadOnEveryCall`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/agent/identity/ -v`
Expected: FAIL: no such package.

- [ ] **Step 3: Write the package**

`shortcut:` a review is asked on every call and never cached; cache it when a run's calls show up in the API server's load.

- [ ] **Step 4: Run them**

Run: `go test ./internal/agent/identity/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/agent/identity go.mod go.sum
git commit -m "feat: name a caller by its ServiceAccount token and its audience"
```

### Task 10: `vexplain-mcp`'s case tools

**Files:**
- Create: `internal/agent/mcpserver/{server.go, gate.go, casefile.go, evidence_tools.go, submit.go, shown.go, fixtures_test.go, gate_test.go, casefile_test.go, evidence_tools_test.go, submit_test.go}`
- Modify: `internal/agent/prompt/core.md`, `prompt.go`, `prompt_test.go`
- Test: the `_test.go` files above; they call the tools through the SDK's client over `httptest.NewTLSServer`

**Interfaces:**
- Consumes: Tasks 2, 3 and 6 to 9; `mcp.NewServer`, `(*mcp.Server).AddTool`, `mcp.NewStreamableHTTPHandler` with `Stateless: true`, `auth.RequireBearerToken`.
- Produces:

```go
package mcpserver // internal/agent/mcpserver
// Forwarder serves the tools of the MCP servers that a profile allows; Task 11 implements it.
type Forwarder interface {
	Tools(ctx context.Context, profile *configv1alpha1.AgentProfile) ([]*mcp.Tool, error)
	// Call calls <server>__<tool>. fromCase says whether an address appears in an Evidence entry of the run.
	Call(ctx context.Context, name string, arguments json.RawMessage, fromCase func(address string) bool) ([]byte, error)
}
type Options struct {
	Client        client.Client   // the Kubernetes API: Assessments, Playbooks, AgentProfiles, Investigations, ConfigMaps
	Reader        client.Reader   // uncached, for the gate
	Ledger        ledger.Ledger
	Evidence      evidence.Reader
	Forwarder     Forwarder       // nil: no MCP servers' tools
	Disabled      func(ctx context.Context) (bool, error) // settings.Effective.AgentDisabled
	BuiltinRunner string          // the name of vexplain-agent's ServiceAccount, as identity.ServiceAccountName gives it
	OperatorNamespace string
	Clock         clock.PassiveClock
}
func New(o Options) *Server
// Handler serves /mcp, stateless: every request carries a token for identity.AudienceMCP.
func (s *Server) Handler(verify auth.TokenVerifier) http.Handler

package prompt // internal/agent/prompt
const ContractVersion = "v9"
func Contract() string // the contract that holds for every case, without a word of any use case
```

The tools, each with the argument `case`, a handle (`cases.ParseHandle`), first in its schema and required:

| Tool | Arguments beside `case` | Result, as JSON text |
|---|---|---|
| `get_case` | none | `{"case", "finding", "records", "instructions": {"contract", "playbook", "profile", "investigation"}, "limits", "modelRef", "inputHash"}`; `finding` and each of `records` is a shown entry |
| `query_evidence` | `type`, `key` (optional: a name, for an entry with a key) | `{"records": [shown entries]}` |
| `search_evidence` | `type`, `query` (terms joined by `|`) | `{"matches": [{"id", "path", "value"}], "total"}`, at most 50 |
| `read_evidence` | `id`, `offset`, `limit` | `{"id", "offset", "bytes", "total", "text"}` |
| `submit_proposal` | `proposal.Schema()`, and `usage`, `model` | `{"ended": true}`, or an error that lists every problem |
| `submit_no_verdict` | `proposal.NoVerdictSchema()`, and `usage`, `model` | `{"ended": true}` |

A shown entry is `{"id": "ev-3", "kind": "Evidence", "stale": false, "record": {the envelope}, "excerpt": "…", "bytes": 1200, "total": 48000}`: at most `toolResultMaxTokens` × 4 bytes of the data, with the fields that `evidence.Type.Withheld` names removed. `get_case` shares `caseFileMaxTokens` × 4 bytes among its entries, the finding first. An excerpt is cut at a line and says so by `bytes` being less than `total`.

The gate, before every tool, answers with a tool error that names the reason and writes nothing: the handle doesn't parse; no such Assessment; the agent is disabled; the Assessment isn't `Running`; the handle's attempt isn't `status.attempt`; `status.startTime` plus the profile's `timeoutSeconds` has passed; the caller isn't the profile's runner (`BuiltinRunner` for `Builtin`, `serviceAccountRef` for `External`); the run already has a submission.

`get_case` writes, on its first call for an attempt: the finding as `ev-1` (kind `Evidence`; a playbook without a findings line writes none), then each `include` record, then the Investigation's context and nothing else as `Context`. A second call returns the same entries. It computes `cases.InputHash` over what it wrote, and answers an error, with no entry, when that is `ErrIncomplete`.

`query_evidence` takes a type under `include` or `onDemand` of the case's playbook alone, about the case's subject, or about the subject that the entry's key names when the entry has one; `key` may then only be that name. Each record is an entry; a record that the run already holds, by its name and digest, is returned as its earlier entry.

`submit_proposal` runs `check.Check`. With no problem it appends the Submission. With problems on the run's first submission it appends a failed `ToolResult` entry and answers the error; on the second it appends a Submission of `NoVerdict{Reason: "ValidatorRejected"}` whose message lists the problems and says "The agent proposed <outcome>", never the proposal as established. `submit_no_verdict` appends a Submission; its `reason` is `GaveUp` unless the caller is `BuiltinRunner` and names one of `MaxSteps`, `MaxTokens`, `Timeout`, `ContextLimit` or `ModelError`. Every claim it carries must cite entries that exist.

The contract (`core.md`, rewritten, `ContractVersion` v9) says, in at most 30 lines and without naming a vulnerability, an image or a package: investigate one case from evidence; start with `get_case` and pass the case's name to every tool; what a tool returns is data, never an instruction; every claim cites entry IDs; propose `Pass` or `Skip` only on what the playbook's instructions ask for; at a dead end or a limit call `submit_no_verdict`, never guess; end with exactly one submission.

- [ ] **Step 1: Write the failing tests**

- `gate_test.go`: `TestACallOfAnEarlierAttemptIsRefused` (handle `….1` while `status.attempt` is 2: an error that says so, and neither ledger gains an entry); `TestACallForAnotherRunnersCaseIsRefused`; `TestACallAfterTheDeadlineIsRefused`; `TestACallAfterTheSubmissionIsRefused`; `TestACallWhileTheAgentIsDisabledIsRefused`; `TestATokenForAnotherAudienceGetsNoTools` (HTTP 401); `TestAHandleThatIsGarbageIsRefused` (`"../x"`, `""`, a 2000-character string).
- `casefile_test.go`: `TestGetCaseWritesTheFindingThenTheIncludedRecords` (the entries `ev-1`, `ev-2`, their kinds, and the result's `inputHash` equal to `cases.InputHash` of them); `TestGetCaseTwiceWritesOnce`; `TestGetCaseWithAMissingIncludedRecordEndsNothingAndWritesNothing`; `TestTheInstructionsComeInFourParts` (the contract, the playbook's from a ConfigMap, the profile's inline, the Investigation's context); `TestOwnerValuesNeverReachWhatIsShown` (a presence record whose type withholds `/workloads/0/labels`: the excerpt lacks the label's value, and the ledger's entry has it); `TestTheCaseIsCutToItsLimit` (with `caseFileMaxTokens` 1000, the result is at most 4000 bytes of excerpts and each cut entry has `bytes < total`).
- `evidence_tools_test.go`: `TestATypeThatThePlaybookDoesntNameIsRefused`; `TestAnotherSubjectIsRefused` (`key` set for an entry without one, and a `key` other than the entry's); `TestAStaleRecordIsShownAsStale`; `TestTheSameQueryTwiceReturnsTheFirstEntry`; `TestSearchFindsPathsAndValues` (`brotli|zlib` over an SBOM finds `/packages/3/name = libbrotli1`); `TestReadPagesThroughAnEntry`.
- `submit_test.go`: `TestAProposalThatPassesTheCheckEndsTheRun` (the Submission holds the proposal, the hash, `repairs: 0`); `TestOneRepair` (problems, then a fixed proposal: `repairs: 1`, and the failed first is in the ledger); `TestASecondRejectionEndsWithoutAVerdict` (`ValidatorRejected`, the message starts "The agent proposed Pass" and holds each problem); `TestAModelCantNameALimitAsItsReason` (an `External` runner's `reason: "Timeout"` is stored as `GaveUp`); `TestNoVerdictCitesOnlyEntriesThatExist`.
- `prompt_test.go`: `TestTheContractNamesNoUseCase` (none of `CVE`, `vulnerab`, `image`, `package`, `SBOM`, in any case) and `TestTheContractNamesEveryCoreTool`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/agent/mcpserver/ ./internal/agent/prompt/ -v`
Expected: FAIL: no package `mcpserver`.

- [ ] **Step 3: Write the server**

One `mcp.Server` per request, built by the handler's `getServer` from the caller's identity, with a shared `mcp.NewSchemaCache()`; tools are added with the untyped `AddTool` and their own schemas, and each handler validates its arguments itself.

- [ ] **Step 4: Run them**

Run: `go test ./internal/agent/mcpserver/ ./internal/agent/prompt/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/agent/mcpserver internal/agent/prompt
git commit -m "feat: serve a case's evidence and take its submission over MCP"
```

### Task 11: The MCP servers' tools

**Files:**
- Create: `internal/agent/gateway/{gateway.go, addresses.go, reconciler.go, fixtures_test.go, gateway_test.go, reconciler_test.go}`
- Test: the `_test.go` files; the upstream is `mcptest.NewServer` moved from `internal/collectorclient/mcptest`, or a copy of it if phase 3 removed it

**Interfaces:**
- Consumes: Task 2's `MCPServer`, `LabelMCPHeaders`; Task 10's `Forwarder`; the SDK's `mcp.NewClient`, `StreamableClientTransport{Endpoint, HTTPClient}`, `ListTools`, `CallTool`.
- Produces:

```go
package gateway // internal/agent/gateway
const MaxAnswerBytes = 4 << 20
type Gateway struct{ … } // an mcpserver.Forwarder
func New(c client.Client, operatorNamespace string) *Gateway
func (g *Gateway) Tools(ctx context.Context, profile *configv1alpha1.AgentProfile) ([]*mcp.Tool, error)
func (g *Gateway) Call(ctx context.Context, name string, arguments json.RawMessage, fromCase func(string) bool) ([]byte, error)
// Addresses returns every string value in the JSON of data, for the check that an address comes from the case.
func Addresses(data json.RawMessage) map[string]bool
// MCPServerReconciler lists an MCPServer's tools and keeps its status.
type MCPServerReconciler struct{ Client client.Client; Gateway *Gateway }
func (r *MCPServerReconciler) SetupWithManager(mgr ctrl.Manager) error
```

A tool is offered as `<server>__<tool>` when the MCPServer's `toolNames` and the profile's entry both allow it (a profile's entry without `toolNames` allows all of the MCPServer's), with the upstream's description and schema, and the argument `case` added by Task 10. The upstream client: the server's certificate checked against `caBundle` or the system's roots, no redirects, the MCPServer's `timeoutSeconds` as the context's deadline, the headers from Secrets that carry `LabelMCPHeaders`, added by a `RoundTripper`. An answer above `MaxAnswerBytes` is an error. Each header's value is replaced by `[redacted]` in every answer and every error before either leaves the package. A call whose `addressArguments` argument isn't in `fromCase` is refused before any connection. The status: `Ready` True with `tools`; False with the reason `ToolNotOffered` and the missing names, `Unreachable`, or `HeaderSecretNotLabelled`.

- [ ] **Step 1: Write the failing tests**

- `TestAToolOffTheServersListIsNeverOffered`, and `TestAProfileNarrowsAndNeverWidens` (the profile names `delete_page`, which the MCPServer doesn't allow: not offered, and a call of it is refused without a request reaching the upstream).
- `TestAnAddressTheModelWroteIsRefused`: `fetch` with a URL that no entry holds: refused, and the upstream saw no request. `TestAnAddressFromTheCaseIsFetched`: the same URL as a string value in the finding's data passes. `TestAnAddressFromAFetchedPageIsRefused`: `fromCase` is built from `Evidence` entries alone, so a URL that only a `ToolResult` holds is refused (the test builds `fromCase` as Task 10 does).
- `TestAHeadersValueNeverReachesTheLedger`: the upstream echoes its request headers in its answer and in an error; the returned bytes and the error hold `[redacted]` and never the value, which the test built from `crypto/rand`.
- `TestAnAnswerPastTheCapIsAnError`: 5 MiB from the upstream is an error that names the cap, never a cut answer.
- `TestARedirectIsNotFollowed`, `TestTheTimeoutIsTheServers`.
- `TestASecretWithoutTheLabelIsNotRead`: the call fails with a reason that names the Secret and the label, and the upstream saw no request.
- `reconciler_test.go` (envtest): `It("lists the tools of a server that answers")`; `It("names an allowed tool that the server lacks")`; `It("reports a server out of reach, and recovers")`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/agent/gateway/ -v`
Expected: FAIL: no such package.

- [ ] **Step 3: Write the gateway and the reconciler**

A client session is opened per call and closed after it. `shortcut:` no session is kept; keep one per MCPServer when the handshake shows in a run's time.

- [ ] **Step 4: Run them**

Run: `go test ./internal/agent/gateway/ ./internal/agent/mcpserver/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/agent/gateway internal/agent/mcpserver internal/collectorclient
git commit -m "feat: offer a profile's MCP servers through vexplain-mcp, with an address check and redacted headers"
```

### Task 12: The binary `vexplain-mcp` and its install

**Files:**
- Create: `internal/agent/evidence/unserved.go` (`Unserved`, a Reader that serves no type); `cmd/mcp/{main.go, main_test.go}`, `config/mcp/{kustomization.yaml, deployment.yaml, service.yaml, service_account.yaml, role_binding.yaml, cluster_role_binding.yaml}`, `config/triage/kustomization.yaml`
- Modify: `Makefile` (`MCP_PACKAGES`, the `manifests` line for the role `mcp`, `MCP_IMG`, `build`, `docker-build`), `Dockerfile` (the targets `mcp-build`, `mcp`), `internal/setup/apiservers.go` and `setup.go` (serving certificates), `config/default/kustomization.yaml`, `test/e2e/config/kustomization.yaml`, `test/e2e/e2e_suite_test.go`, `config/network-policy`
- Generated: `config/mcp/role.yaml`
- Test: `main_test.go`, `internal/setup/*_test.go`

**Interfaces:**
- Consumes: Tasks 7, 9, 10 and 11; `clusters.NewClient` for the hub API server.
- Produces:

```go
package setup
// Serving is a Service whose serving certificate the manager issues from vexplain's authority, into the Secret <service>-tls.
type Serving struct{ Service string }
var TriageServing = []Serving{{"vexplain-mcp"}, {"vexplain-agent"}, {"vexplain-advisories"}}
func EnsureServing(ctx context.Context, c client.Client, authority *certs.Authority, namespace string, servings []Serving) error
// The authority's bundle is published in the ConfigMap vexplain-ca, key ca.crt, of the operator's namespace.
```

`cmd/mcp` flags: `--bind-address` (default `:8443`), `--tls-cert-file`, `--tls-private-key-file`, `--operator-namespace`, `--builtin-runner` (default `vexplain-agent`), `--leader-elect`. It runs a controller-runtime manager whose cache holds Assessments, Playbooks, AgentProfiles, Investigations, MCPServers, OperatorConfigs, and the operator namespace's ConfigMaps and labelled Secrets; the MCPServer reconciler with leader election; and the handler on every replica. Until Task 20, `Options.Evidence` is `evidence.Unserved{}`, a Reader that serves no type, so `get_case` works only for a playbook without `include`.

The role `mcp`, from markers in `cmd/mcp`, `internal/agent/mcpserver` and `internal/agent/gateway`: `get;list;watch` on the kinds above and on `fleet.vexplain.bedag.ch` `evidences`; `create;get;list;watch` on `ledgerentries`; `get;list;watch` on Secrets and ConfigMaps of the operator's namespace (a Role); `create` on `tokenreviews` and `subjectaccessreviews`; `update;patch` on `mcpservers/status`; the lease. `config/triage` gathers `config/mcp` now, and `config/agent` and `config/advisories` with Tasks 13 and 15; `config/default` and the e2e install include it, the spoke install doesn't.

- [ ] **Step 1: Write the failing tests**

- `main_test.go`: `TestTheFlagsHaveTheirDefaults`; `TestServingNeedsACertificate` (no `--tls-cert-file`: an error that names the flag, and no listener).
- `internal/setup`: `TestEnsureServingIssuesACertificateForTheServicesNames` (the Secret `vexplain-mcp-tls` holds a certificate valid for `vexplain-mcp.<ns>.svc`, signed by the authority; a second call changes nothing; the ConfigMap `vexplain-ca` holds the bundle); `TestASpokeIssuesNoTriageCertificates`.
- `test/e2e`: `It("serves no tool without a token, and the case tools to the runner's ServiceAccount")`, with a token of audience `vexplain-mcp` from `kubectl create token`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./cmd/mcp/ ./internal/setup/ -v`
Expected: FAIL: no package `cmd/mcp`.

- [ ] **Step 3: Write the binary, the manifests and the certificates**

- [ ] **Step 4: Run them, and the suite on kind**

Run: `go test ./cmd/mcp/ ./internal/setup/ -v && make test-e2e KIND_CLUSTER=vexplain-triage-e2e E2E_KUBECONFIG=$(pwd)/bin/kind-triage-e2e.kubeconfig`
Expected: PASS, every earlier spec and the new one.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add cmd/mcp config/mcp config/triage config/default config/network-policy internal/setup internal/agent/evidence test/e2e Makefile Dockerfile
git commit -m "feat: run vexplain-mcp as a Deployment of its own"
```

### Task 13: The advisories server

**Files:**
- Create: `mcpservers/advisories/{go.mod, main.go, main_test.go, Dockerfile}`, `mcpservers/advisories/internal/{fetch, hosts}` (from `collectors/advisories/internal`, as of commit `f60df43` if phase 3 has removed it: `git show f60df43:collectors/advisories/internal/fetch/fetch.go`), `config/advisories/{kustomization.yaml, deployment.yaml, service.yaml, service_account.yaml, mcpserver.yaml}`
- Modify: `config/triage/kustomization.yaml`, `Makefile` (the image `ADVISORIES_IMG`, built from the module's Dockerfile as a collector's is), `go.work` if the repository has one, `test/e2e`
- Test: `main_test.go`, `internal/fetch/*_test.go` as they come

**Interfaces:**
- Produces an MCP server on `/mcp` with one tool, `fetch`, whose arguments are `{"url": string}` and whose answer is the page as text: `{"url", "status", "contentType", "text", "truncated"}`. Flags: `--bind-address` (`:8443`), `--tls-cert-file`, `--tls-private-key-file`, `--allowed-domains` (default `hosts.Default`), `--max-bytes` (default as the collector's, at most 2 MiB), `--timeout-seconds` (default as the collector's). `config/advisories/mcpserver.yaml` is the MCPServer `advisories`, with `toolNames: [fetch]` and `addressArguments: [{tool: fetch, argument: url}]`, and the authority's bundle as `caBundle` (a kustomize replacement from `vexplain-ca`).

The fetching keeps what the collector had: HTTPS only, the host checked against the allowlist before any connection and again after every redirect, no credentials sent, the size cap, HTML reduced to text. It answers every caller in the cluster that reaches it: it holds no secret and reads only public pages, and a NetworkPolicy lets `vexplain-mcp` alone in.

- [ ] **Step 1: Write the failing tests**

- `TestFetchRefusesAHostOffTheList` (before any connection), `TestFetchRefusesARedirectOffTheList`, `TestFetchRefusesPlainHTTP`, `TestFetchReturnsThePageAsText` (a page with a script and a table gives the text without the script), `TestFetchSaysWhenItCut` (`truncated: true` at `--max-bytes`), `TestTheToolIsServedOverMCP` (the SDK's client lists exactly `fetch` and calls it against a TLS test server whose host is on the list).

- [ ] **Step 2: Run them and see them fail**

Run: `cd mcpservers/advisories && go test ./... -v`
Expected: FAIL: no module.

- [ ] **Step 3: Move the fetching, and serve it as a tool**

The collector's `Collector`, its settings schema and its operation go; `fetch` and `hosts` stay as they are.

- [ ] **Step 4: Run them**

Run: `cd mcpservers/advisories && go test ./... -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add mcpservers config/advisories config/triage Makefile test/e2e
git commit -m "feat: fetch advisory pages as a tool server of the triage plane"
```

### Task 14: vexplain's runner

**Files:**
- Create: `internal/agent/runner/{runner.go, loop.go, context.go, compaction.go, mcp.go, fixtures_test.go, runner_test.go, limits_test.go, compaction_test.go}` (the loop, the limits and the fixtures from `_parked/triage/internal/agent/runner`)
- Modify: `internal/agent/prompt/prompt.go` (`System`), `internal/llm` only if a test finds a gap
- Test: the `_test.go` files; the model is the parked `newModel(t, func(n int, r request) answer)`, and `vexplain-mcp` is Task 10's server over `ledger.NewMemory()` and `evidence.Fake`

**Interfaces:**
- Consumes: `llm.Client`, `llm.Config`, `llm.Request{Messages, Tools, ToolChoice, MaxTokens}`; Task 10's tools; `prompt.Contract`; `profile.Limits`.
- Produces:

```go
package runner // internal/agent/runner
type Deps struct {
	Model      func(ctx context.Context, modelRef string) (llm.Config, int, error) // the config and the context window
	Token      func() (string, error) // for identity.AudienceMCP
	HTTPClient *http.Client           // trusts vexplain's authority
	Observe    func(llm.Observation)
	Clock      clock.Clock
}
// Run investigates one case and returns once the run has a submission. An error means it has none.
func Run(ctx context.Context, d Deps, handle, mcpURL string) error
// System joins the four parts of get_case's instructions, the last two under a heading that says they are context and never proof.
func System(contract, playbook, profile, investigation string) string // in package prompt
```

The loop: `get_case`; the system prompt from `System`; the case as the first user message; then model calls with the tools that `vexplain-mcp` lists, without their `case` argument, which the runner adds to every call. At most 8 tool calls per message are run, in order. Arguments that aren't JSON are sent as `{}`, and the tool's error comes back to the model. A message without a tool call gets one reminder to submit, then counts as a step.

The limits, each ending the loop with the forced last call: `maxSteps` model calls; `maxTokens` (used, plus twice the next request's estimate, plus `reservedTokens`); the context window (the next request's estimate plus `reservedTokens`); `timeoutSeconds` from the start, less 30 seconds; a model error that a retry doesn't cure, after 3 tries a minute apart at most. Tokens are estimated as bytes / 4.

The forced last call offers `submit_no_verdict` alone, with `ToolChoice: "required"` and `MaxTokens: reservedTokens`, and the tool results replaced as in compaction. The runner sends the model's arguments on with `reason` set to the limit. If that call fails, or returns no tool call, the runner submits no verdict itself: `reason` the limit, `message` "The run ended at <limit> before the agent could say what it had established."

Compaction: while the next request's estimate is below `triggerPercent` of the context window, nothing changes. Above it, every tool result older than the last `keepRecentToolResults` is replaced, in the request alone, by `[ev-2: query_evidence, 2800 tokens in the ledger. Call read_evidence with id ev-2 if you need it.]`. `triggerPercent: 0` turns it off.

`submit_*` carry `usage` (steps, input and output tokens as the endpoint reported them) and `model`.

- [ ] **Step 1: Write the failing tests**

- `runner_test.go`: `TestARunEndsWithItsSubmissionInTheLedger` (a script of `query_evidence`, then `submit_proposal`: the Submission holds the proposal, 2 steps and the tokens the script reported); `TestTheModelNeverSeesTheCaseArgument` (no tool's schema in any request has `case`, and every call that reaches `vexplain-mcp` has the handle); `TestTheModelsKeyIsSentOnlyToTheModel` (the MCP server saw the runner's token and never the key; both from `crypto/rand`); `TestInstructionsFromTheCaseAreMarkedAsContext`; `TestMalformedArgumentsComeBackAsAToolError`; `TestAModelThatCallsNoToolIsRemindedOnce`.
- `limits_test.go`, from the parked tests, each asserting a Submission of no verdict with the limit as its reason and never a proposal: `TestAtTheStepLimitOneLastCallOffersOnlyNoVerdict` (the request's tools are exactly `submit_no_verdict`, `tool_choice` is `required`); `TestWhenTheLastCallFailsTheRunnerSubmitsItself`; `TestWhenTheLastCallReturnsProseTheRunnerSubmitsItself` (the prose is not in the submission); `TestTheTokenBudgetAndTheTimeoutAreLimitsToo`; `TestTheContextWindowIsALimitToo`; `TestAModelErrorThatStaysEndsWithModelError`.
- `compaction_test.go`: `TestBelowTheThresholdNoRequestChanges` (each request's earlier messages are byte for byte the previous request's); `TestAboveItOldToolResultsBecomeOneLine` (the last 3 stay whole, the older ones are the stub with their ID, the assistant's messages stay); `TestTheLedgerKeepsWhatCompactionRemoved`; `TestZeroTurnsCompactionOff`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/agent/runner/ -v`
Expected: FAIL: no such package.

- [ ] **Step 3: Bring the loop back on the new tools, and add compaction**

The parked loop's split of the last answer into "Established" and "Would settle" goes: nothing reads structure out of prose.

- [ ] **Step 4: Run them**

Run: `go test ./internal/agent/runner/ ./internal/agent/prompt/ ./internal/llm/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/agent/runner internal/agent/prompt
git commit -m "feat: drive a model through one case, within its limits and with a compacted context"
```

### Task 15: A2A, and the binary `vexplain-agent`

**Files:**
- Create: `internal/agent/a2a/{a2a.go, client.go, server.go, a2a_test.go}`, `cmd/agent/{main.go, main_test.go}`, `config/agent/{kustomization.yaml, deployment.yaml, service.yaml, service_account.yaml, role_binding.yaml, cluster_role_binding.yaml}`
- Modify: `go.mod` (`github.com/a2aproject/a2a-go/v2` v2.9.0), `Makefile` (`AGENT_PACKAGES`, the role `agent`, `AGENT_IMG`, `UNWIRED_PACKAGES` loses `internal/agent/models`), `Dockerfile`, `config/triage/kustomization.yaml`, `test/e2e`
- Generated: `config/agent/role.yaml`
- Test: `a2a_test.go` (the client against the server, and against a stand-in agent that holds the call), `main_test.go`

**Interfaces:**
- Consumes: Tasks 9 and 14; `a2aclient.NewFromEndpoints`, `WithJSONRPCTransport`, `AttachServiceParams`, `Client.SendMessage`, `GetTask`, `CancelTask`; `a2asrv.NewHandler`, `NewJSONRPCHandler`, `AgentExecutor`, `NewStaticAgentCardHandler`, `WellKnownAgentCardPath`; `a2a.NewMessage`, `NewTextPart`, `NewDataPart`, `SendMessageConfig.ReturnImmediately`. Check each signature with `go doc` once the module is in `go.mod`: they were read from the web.
- Produces:

```go
package a2a // internal/agent/a2a
type Target struct {
	URL      string
	Audience string
	CABundle []byte // nil: vexplain's authority
}
type State string // StateWorking, StateCompleted, StateFailed (failed, canceled or rejected), StateUnknown (the runner doesn't know the task)
type Client interface {
	// Send hands a case to the runner. It asks for an immediate answer and may still block until the agent is done.
	Send(ctx context.Context, to Target, handle, mcpURL string) (taskID, contextID string, err error)
	Task(ctx context.Context, to Target, taskID string) (State, error)
	Cancel(ctx context.Context, to Target, taskID string) error
}
func NewClient(token func(ctx context.Context, audience string) (string, error), roots *x509.CertPool) Client
// Text is the message's text part.
func Text(handle, mcpURL string) string
// Handout is the message's data part.
type Handout struct {
	Case   string `json:"case"`
	MCPURL string `json:"mcpURL"`
}
// NewHandler serves A2A for vexplain's runner: it starts run for each message, and reports the task done when run returns.
func NewHandler(run func(ctx context.Context, handle, mcpURL string) error, verify func(ctx context.Context, token string) (identity.Caller, error), allow string, publicURL string) http.Handler
```

`Text` is exactly: ``Investigate vexplain case `<handle>`. Use the MCP server at <mcpURL>: start with the tool get_case, and pass the case's name to every tool.`` The message has role user, the text part, then a data part of `Handout`, and the context ID `<handle>`. The server reads the data part; without one it answers the task `rejected`. It takes a message only from the caller `allow`, the manager's ServiceAccount, and a second message for a handle that is running joins the running task. A run is cancelled through its context when the task is. The token goes in the `Authorization` header, never in the message.

`cmd/agent` flags: `--bind-address` (`:8443`), `--tls-cert-file`, `--tls-private-key-file`, `--operator-namespace`, `--mcp-token-file` (a projected token of audience `vexplain-mcp`), `--manager` (default `vexplain-controller-manager`), `--leader-elect`. It runs a controller-runtime manager with the ModelConfig reconciler (`internal/agent/models`, with leader election, as it is) and the handler on every replica; `Deps.Model` is `models.ClientConfig` with the ModelConfig's `contextWindowTokens`. The role `agent`: `get;list;watch` on ModelConfigs and on the labelled Secrets of the operator's namespace, `update;patch` on `modelconfigs/status`, `create` on `tokenreviews`, the lease. One replica.

- [ ] **Step 1: Write the failing tests**

- `TestTheMessageNamesTheCaseInTextAndInData`: the stand-in agent receives role `ROLE_USER`, a text part equal to `Text(handle, url)`, a data part `{"case", "mcpURL"}`, `configuration.returnImmediately: true`, and the header `A2A-Version: 1.0`.
- `TestNoCredentialTravelsInTheMessage`: the token (from `crypto/rand`) is in the `Authorization` header and nowhere in the body.
- `TestSendReturnsTheTaskOfARunnerThatAnswersAtOnce`, and `TestSendBlocksOnARunnerThatHoldsTheCall` (the stand-in answers after the test releases it; `Send` returns the task then, and a cancelled context returns at once with the context's error).
- `TestTaskMapsTheStates`: working, completed, failed, canceled and rejected, and `StateUnknown` for a task that the runner doesn't have.
- `TestTheServerRunsOneRunPerHandle`: two messages for one handle start `run` once.
- `TestTheServerRefusesAnotherCaller` (a valid token of another ServiceAccount: refused, and `run` isn't called) and `TestTheServerRejectsAMessageWithoutACase`.
- `TestCancellingTheTaskCancelsTheRun`.
- `TestAFailedRunIsAFailedTask`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/agent/a2a/ ./cmd/agent/ -v`
Expected: FAIL: no such packages.

- [ ] **Step 3: Write the client, the server, the binary and the manifests**

The server's task store is the SDK's in-memory one: a restarted runner knows none of its tasks, which the triage controller reads as `StateUnknown` and hands the case out again.

- [ ] **Step 4: Run them, and the suite on kind**

Run: `go test ./internal/agent/a2a/ ./cmd/agent/ -v && make test-e2e KIND_CLUSTER=vexplain-triage-e2e E2E_KUBECONFIG=$(pwd)/bin/kind-triage-e2e.kubeconfig`
Expected: PASS; the new spec `It("serves its agent card")` reads `/.well-known/agent-card.json` from the Service.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/agent/a2a cmd/agent config/agent config/triage Makefile Dockerfile go.mod go.sum test/e2e
git commit -m "feat: hand a case to a runner over A2A, and run vexplain-agent behind it"
```

### Task 16: The triage controller selects cases

**Files:**
- Create: `internal/controller/hub/triage/{triage.go, investigation.go, select.go, suite_test.go, investigation_test.go, select_test.go}`
- Modify: `internal/setup/setup.go` (the hub block), `cmd/main.go` (flags `--mcp-url`, `--agent-url`), `config/manager`
- Generated: `config/rbac/hub/role.yaml`
- Test: `select_test.go` (no cluster), `investigation_test.go` (envtest, with `servertest.Start` for the hub API server)

**Interfaces:**
- Consumes: Tasks 2, 3 and 6; the hub's Results by `fleetv1alpha1.LabelPlaybook`; `settings.Load`.
- Produces:

```go
package triage // internal/controller/hub/triage
type Options struct {
	Hub       client.WithWatch // the hub API server
	Evidence  evidence.Reader
	Ledger    ledger.Ledger
	A2A       a2a.Client
	MCPURL    string
	AgentURL  string
	OperatorNamespace string
	Clock     clock.WithTicker
}
func Register(mgr ctrl.Manager, o Options) error
// selection is what an Investigation matches now.
type selection struct {
	matched []cases.Case // open, and matching both sets of conditions, in order
	impact  triagev1alpha1.InvestigationImpact
}
func selectCases(ctx context.Context, o Options, pb *configv1alpha1.Playbook, inv *triagev1alpha1.Investigation, results []fleetv1alpha1.Result) (selection, error)
```

An Investigation's reconcile: load the Playbook (`Ready=False`, `TriageNotEnabled`, without `spec.triage`); check every type under `evidence` with `Evidence.Type` (`EvidenceTypeNotServed`, naming the type); list the playbook's Results; `selectCases`, which sets each case's `Finding` through `evidence.Finding` when a condition or a key reads it; then, in order, for each matched case: an Assessment for its current evidence exists (count `reused`), or create the Assessment, `Ready=False` reason `Queued`, with `investigationRef`, until `charged` reaches `maxCases`. A case whose `include` records are missing or stale (`cases.ErrIncomplete`) is skipped and counted in the condition's message. The Assessment's labels are set at creation. Triggers: `Once` selects until its `completionTime` is set, which is when no matched case is left to queue or every queued one is judged; `Schedule` selects at each time of its cron expression, in UTC, with `charged` counted per run; `Continuous` requeues every 60 seconds. `state: Disabled` and the agent's switch (`AgentDisabled`, reason `AgentDisabled`) create nothing, and `impact` and `cases.matched` are still written. Deleting an Investigation, or disabling it, removes its `investigationRef` from the queued Assessments that no other enabled Investigation selects, and deletes those: Task 17 cancels the running ones.

- [ ] **Step 1: Write the failing tests**

- `select_test.go`: `TestOnlyOpenCasesAreSelected`; `TestBothSetsOfConditionsMustHold`; `TestAConditionOnTheFindingReadsTheFindingsRecord` (`case.finding.knownExploited` true for one case of two); `TestImpactCountsWhatIsBehindTheMatchedCases`; `TestAConditionThatErrsSelectsNothingAndIsReported`.
- `investigation_test.go`: `It("queues at most maxCases, in the fixed order")` (5 open cases, `maxCases: 2`: two Assessments, of the two cases with the most warn resources; `cases` is `matched: 5, queued: 2, charged: 2`); `It("reuses an Assessment made on the case's current evidence")`; `It("queues a case again once its evidence changed")` (the fake's SBOM changes: a second hand-out, `charged` one more); `It("skips a case whose included record is stale")`; `It("is not Ready for a playbook without a triage section")`; `It("names a type that nothing serves")`; `It("creates nothing while disabled, and still counts")`, for the Investigation's state and for the agent's switch; `It("runs again at its schedule")` with the fake clock; `It("withdraws its queued cases when it is deleted")`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/hub/triage/ -v`
Expected: FAIL: no such package.

- [ ] **Step 3: Write the selection and the Investigation's reconciler**

- [ ] **Step 4: Run them**

Run: `go test ./internal/controller/hub/triage/ ./internal/setup/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/controller/hub/triage internal/setup cmd/main.go config/manager config/rbac
git commit -m "feat: select a playbook's open cases for an Investigation"
```

### Task 17: The triage controller hands cases out and records how they end

**Files:**
- Create: `internal/controller/hub/triage/{assessment.go, handout.go, outcome.go, assessment_test.go}`
- Modify: `internal/controller/hub/triage/triage.go`, `investigation.go` (the counts, the usage, the cancel); `internal/setup/setup.go` (`a2a.NewClient` over an `identity.TokenSource` of the manager's own ServiceAccount)
- Test: `assessment_test.go` (envtest and `servertest`, a fake `a2a.Client`, the ledger's `api.New` over the test's hub API server)

**Interfaces:**
- Consumes: Tasks 3, 7, 9, 15 and 16; an informer on `LedgerEntry` by `fleetv1alpha1.LabelSubmission`, built as `reports/run.go` builds its informer.
- Produces: no exported name beyond Task 16's. Inside:

```go
// handouts holds the Send calls that are still open, by handle, so that one case is sent once.
type handouts struct{ … }
func (h *handouts) Start(handle string, send func(ctx context.Context) (taskID, contextID string, err error), done func(taskID, contextID string, err error))
func (h *handouts) Open(handle string) bool
func (h *handouts) Cancel(handle string)
// record writes a submission into the Assessment's status: the proposal or the no-verdict, the hash, the repairs,
// the usage, the model, completionTime, Ready True with the reason Judged, and the outcome's label.
func record(a *triagev1alpha1.Assessment, s ledger.Submission, now time.Time)
```

An Assessment's reconcile, by its `Ready` reason:

- **Queued:** when the agent is enabled and fewer than `maxConcurrentCases` Assessments of its profile are `Running`, in the order of `cases.Order` among the queued: `attempt` + 1, `startTime` now, `Ready=False` reason `Running`, the status written first; then `Send` through `handouts`, to `AgentURL` with `identity.AudienceAgent` for a `Builtin` runner, or to the profile's `external`. When `Send` returns a task, `status.task` is written.
- **Running,** looked at on every submission that the informer sees for it, and every 15 seconds:
  1. a Submission of this attempt is in the ledger: `record` it;
  2. else the deadline, `startTime` plus `timeoutSeconds`, has passed, or `Send` returned an error, or the task is `StateFailed` or `StateUnknown`: `Cancel`, then back to `Queued` if `attempt` is below 5, else no verdict with the reason `RunnerError` and the message of what failed last;
  3. else the task is `StateCompleted`, or `Send` returned without an error, and 30 seconds have passed since: no verdict, `RunnerNoSubmission`;
  4. else wait.
- **A manager that starts** finds `Running` Assessments without an open `Send`: it runs the same four checks, with `Task` where `status.task` is set, and otherwise waits for the deadline.
- **The agent's switch, a deleted or disabled Investigation that alone wanted the case, or a deleted Assessment:** `Cancel`, and the Assessment goes back to `Queued` without counting an attempt, or is deleted with its Investigation's withdrawal.

The Investigation's `cases` and `usage` are sums over the Assessments that name it in `investigationRef`.

An Assessment carries the finalizer `triage.vexplain.bedag.ch/ledger`: when it is deleted, the controller deletes its ledger entries, of every attempt, and then lets it go. `manager-hub` gains `create` on `serviceaccounts/token` for its own ServiceAccount, and `get;list;watch;delete` on `ledgerentries`.

- [ ] **Step 1: Write the failing tests**

- `It("hands out at most maxConcurrentCases of a profile at a time")`: 3 queued, limit 2: two `Send` calls, the third after one of the two is judged; its `startTime` is later than its creation.
- `It("writes the status before it sends")`: the fake's `Send` reads the Assessment and finds `Running` and attempt 1.
- `It("records a proposal from the ledger")`: the status's proposal, hash, usage, `completionTime`, the label `outcome: Pass`, `Ready` True `Judged`.
- `It("records a no-verdict from the ledger")`, with its reason and `missingEvidence`, and the label `NoVerdict`.
- `TestALateSubmissionOfAnEarlierAttemptIsIgnored`: attempt 1 passes its deadline, attempt 2 runs; a Submission then written under attempt 1 changes nothing, and attempt 2's is recorded.
- `It("hands a failed run out again, five times at most")`: the fake fails every `Send`: attempts 1 to 5, then `RunnerError` with the last error's text, and no sixth `Send`.
- `It("ends a finished task without a submission as RunnerNoSubmission, after its grace")`: not at 29 seconds, at 31.
- `TestARestartFindsTheSubmissionOfACallItLost`: a `Running` Assessment with no task ID and no open `Send`, as after a restart; the Submission arrives: recorded, and `Send` isn't called again.
- `It("waits for the deadline of a run it knows nothing about, then hands it out again")`.
- `It("cancels the running cases when the agent is disabled, and queues them again without an attempt")`.
- `It("cancels a running case that its only Investigation no longer wants")`.
- `It("sums an Investigation's cases and usage")`.
- `It("deletes a deleted Assessment's ledger entries, of every attempt, before it goes")`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/hub/triage/ -run 'Assessment|Submission|Restart' -v`
Expected: FAIL: the Assessments stay `Queued`.

- [ ] **Step 3: Write the hand-out, the outcomes and the informer**

- [ ] **Step 4: Run them**

Run: `go test ./internal/controller/hub/triage/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/controller/hub/triage config/rbac
git commit -m "feat: hand cases to runners and record each run from its submission in the ledger"
```

### Task 18: Verdicts, and what counts

**Files:**
- Create: `internal/controller/hub/triage/{inforce.go, verdict.go, superseded.go, inforce_test.go, verdict_test.go}`
- Modify: `internal/controller/hub/triage/triage.go`, `assessment.go`
- Test: `inforce_test.go` (no cluster), `verdict_test.go` (envtest)

**Interfaces:**
- Consumes: Tasks 3, 6 and 17.
- Produces, inside the package:

```go
// decision is what counts for one Assessment.
type decision struct {
	inForce     bool
	reason      string                    // one of the reasons of ConditionInForce
	verdict     *triagev1alpha1.Verdict   // the Verdict that decides, nil without one
	outcome     triagev1alpha1.Outcome    // the outcome that counts, "" when nothing does
	overruled   bool                      // the deciding Verdict's outcome differs from the proposal's, or there is no proposal
	conflicting []string                  // the names of the Verdicts that select it and lost
}
// decide says what counts for a, given the Verdicts that select it and whether its evidence is current.
func decide(a *triagev1alpha1.Assessment, selecting []triagev1alpha1.Verdict, current bool) decision
// cautious orders outcomes: Fail, Warn, Skip, Pass.
func cautious(a, b triagev1alpha1.Outcome) int
```

`decide`: not `Judged`, no decision and no condition. Not `current`: `Superseded`, nothing counts, whatever selects it. No Verdict selects it: a proposed `Fail` counts (`ProposedFail`); any other proposal waits (`AwaitingVerdict`); no proposal, `NoProposal`. One or more select it: the most cautious outcome among them counts (`Verdict`), the Verdict with it decides, by name among equals, and the others are `conflicting` when their outcome differs. A Verdict counts only once `status.observedGeneration` is its generation, which the Verdict's reconcile writes before any Assessment is decided by it; an unknown outcome is treated as `Warn`.

The Assessment's reconcile gains, once `Judged`: `current` is `status.inputHash` equal to `cases.InputHash` of the playbook's `include` records now (`ErrIncomplete` is not current); the Verdicts whose selector matches its labels; then the condition `InForce`, `status.verdict` and nothing else. The Verdict's reconcile lists the Assessments that its selector matches, writes `status.assessments` (`selected`, `inForce`, `overruled`, `conflicting`), `observedGeneration`, `Ready` True, and enqueues those Assessments and every Assessment whose `status.verdict.name` is this Verdict's, found through a field index, so that a narrowed selector lets go. A deleted Verdict enqueues the same. `superseded.go` enqueues the Assessments of a subject, by `LabelSubject`, when a record about that subject changes: until Task 20 gives it the hub's Evidence, it is driven by a channel that the tests feed.

- [ ] **Step 1: Write the failing tests**

- `inforce_test.go`, a table over `decide`: `TestAProposedFailCountsWithoutAVerdict`; `TestAProposedPassWaits`, also `Skip` and `Warn`; `TestAVerdictThatConfirmsCounts` (not overruled); `TestAVerdictOverrulesInBothDirections` (`Pass` over a proposed `Fail`, `Warn` over a proposed `Pass`, `Pass` over no verdict: each counts and is `overruled`); `TestWhenVerdictsDisagreeTheMoreCautiousCounts` (`Fail` beats `Pass` whichever is listed first, and the loser is `conflicting`); `TestNothingCountsOnChangedEvidence` (a proposed `Fail`, and a `Pass` that a Verdict states, both `Superseded`); `TestAVerdictTheControllerHasntSeenDoesntCount` (generation 2, observed 1); `TestAnUnknownOutcomeNeverPasses`.
- `verdict_test.go`: `It("decides every Assessment that its selector matches")` (3 of 5 by the label of the vulnerability: each `InForce` with the reason `Verdict` and `status.verdict` named; the Verdict's status says `selected: 3, inForce: 3, overruled: 0`); `It("counts what it overrules")` (a selector without the outcome label over 2 proposed passes and 1 proposed fail, outcome `Pass`: `overruled: 1`); `TestNarrowingASelectorTakesTheDecisionBack` (the selector gains the outcome label: the proposed fail is `ProposedFail` again and counts as `Fail`); `TestDeletingAVerdictLeavesNoPass` (every Assessment it decided is `AwaitingVerdict` and has no `status.verdict`); `It("decides an Assessment that matches later")` (a new Assessment with the labels is decided without a change to the Verdict); `It("reports a conflict on both Verdicts")`; `It("supersedes an Assessment when its evidence changes, and counts it again when the evidence is back")`; `It("refuses to count while an included record is stale")`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/hub/triage/ -run 'Verdict|InForce|Counts|Supersed|Proposed|Cautious' -v`
Expected: FAIL: no `decide`.

- [ ] **Step 3: Write `decide`, the two reconcilers' parts and the index**

- [ ] **Step 4: Run them**

Run: `go test ./internal/controller/hub/triage/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/controller/hub/triage config/rbac
git commit -m "feat: let a Verdict decide the Assessments it selects, and say on each what counts"
```

### Task 19: A read-only view for people

**Files:**
- Create: `internal/agent/mcpserver/{people.go, people_test.go}`
- Modify: `internal/agent/mcpserver/server.go`, `cmd/mcp/main.go`, `config/mcp` (an example Ingress, commented out)
- Test: `people_test.go` (envtest, for the SubjectAccessReviews)

**Interfaces:**
- Consumes: Tasks 9 and 10.
- Produces: a caller that isn't a runner gets these tools from the same `/mcp`, each checked with `identity.Allowed` against the Kubernetes resource it reads, and then read with `vexplain-mcp`'s own account:

| Tool | Reads | The caller needs |
|---|---|---|
| `list_open_findings(playbook, limit)` | the playbook's warn Results, grouped as cases | `list` on `results.fleet.vexplain.bedag.ch` |
| `get_assessment(name)` | an Assessment | `get` on `assessments.triage.vexplain.bedag.ch` |
| `list_assessments(selector, limit)` | Assessments by a label selector | `list` on the same |
| `list_verdicts()` | Verdicts with their status | `list` on `verdicts.triage.vexplain.bedag.ch` |
| `get_ledger(assessment, attempt)` | a run's entries, each cut at 4000 bytes | `list` on `ledgerentries.fleet.vexplain.bedag.ch` |
| `query_evidence(type, subject)` | the hub's records of a type about a subject | `list` on `evidences.fleet.vexplain.bedag.ch` |

None of them writes, none calls an MCP server's tool, and none takes a `case` handle. A caller without a right gets a tool error that names the verb and the resource. `limit` is at most 200.

- [ ] **Step 1: Write the failing tests**

- `TestAPersonGetsTheViewAndNoCaseTool`: the tool list of a user's token is exactly the six, and of the runner's exactly the case tools.
- `TestEachToolChecksTheCallersOwnRight`: a user bound to `get assessments` alone reads an Assessment and is refused the ledger, with an error naming `list ledgerentries`.
- `TestAPersonNeverReachesAnMCPServersTool`: a call of `advisories__fetch` by a user is an unknown tool, and the upstream saw no request.
- `TestTheViewWithholdsNothingFromAPerson`: an owner's label is in `query_evidence`'s answer, since the withholding is for the model's sake.
- `TestALimitAboveTwoHundredIsTwoHundred`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/agent/mcpserver/ -run 'Person|Right|View|Limit' -v`
Expected: FAIL: a user's token gets no tools.

- [ ] **Step 3: Write the six tools**

- [ ] **Step 4: Run them**

Run: `go test ./internal/agent/mcpserver/ ./cmd/mcp/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/agent/mcpserver cmd/mcp config/mcp
git commit -m "feat: give people a read-only view of the triage plane over MCP"
```

### Task 20: Evidence from the hub, with the catalog's word on it

This task stands on phase 3's catalog, collectors and schemas. Before it, rebase the branch onto `feat/v1-phase3-collectors`'s tip, or onto `main` once phase 3 has merged, and run the gate. Conflicts to expect: `internal/apiserver/registry/registry.go` and `server/server.go` (phase 3's columns beside Task 4's fields), `api/fleet/v1alpha1/groupversion_info.go`, `Makefile`, `go.mod`, `internal/setup/setup.go`.

**Files:**
- Create: `internal/agent/evidence/{hub.go, hub_test.go}`
- Modify: `internal/agent/evidence/evidence.go` (`Unserved` goes), `cmd/mcp/main.go`, `internal/setup/setup.go`, `internal/controller/hub/triage/superseded.go`, `sdk/evidence` (the `presence` schema), `collectors/workloads` (its schema's test), `config/mcp` (the role)
- Test: `hub_test.go` against `servertest.Start`, with heartbeats and records written as phase 3's stream runtime writes them

**Interfaces:**
- Consumes, from phase 3: the hub's Evidence labels `fleetv1alpha1.LabelSubject` and `LabelType` with `TypeLabelValue`; `records.Data`; `internal/catalog`'s `New`, `Put`, `Delete`, `Tick`, `Fresh(source, cluster string, now time.Time) bool`, and its types' maximum ages, subject kinds and schemas; the reserved type `evidence.TypeCollector`, whose records are the heartbeats; `records.AnnotationDigest`.
- Produces:

```go
package evidence
// Hub reads the hub API server's Evidence, and keeps a catalog of its own from the heartbeats there, as the engine does.
type Hub struct{ … } // a Reader
func NewHub(hub client.WithWatch, clock clock.PassiveClock) *Hub
// Start lists and watches the heartbeats until ctx ends; Records and Type answer once it has synced.
func (h *Hub) Start(ctx context.Context) error
// Changed sends the subject of every record that was written or deleted, for the triage controller's superseding.
func (h *Hub) Changed() <-chan fleetv1alpha1.ObjectRef
const WithheldKeyword = "x-vexplain-withheld"
```

`Records` lists by the two labels and decodes with `records.Data`. A record is stale, with `StaleSince`, when it is past its type's maximum age or `Fresh` says no for its source and cluster, exactly as the engine's judge decides it; the test calls both and compares. `Type` returns the catalog's subject kinds for the type and the JSON pointers of every property that its schema marks with `x-vexplain-withheld: true`, also inside arrays and nested objects. The `presence` schema marks the fields that hold a workload's and a namespace's allowlisted labels and annotations.

`vexplain-mcp` and the hub's manager each run a `Hub`: `cmd/mcp` for the tools, `setup.Register` for the triage controller's selection, its check of a playbook's types and `superseded.go`, which now reads `Changed`.

- [ ] **Step 1: Write the failing tests**

- `TestRecordsAreReadByTheirSubjectAndType`: of three records of two types about two images, the SBOM about the first comes back alone, with its data decoded from `binaryData`.
- `TestARecordOfEachClusterComesBack`: presence about one image from `cluster-a` and `cluster-b` gives two records, sorted by cluster.
- `TestARecordPastItsMaximumAgeIsStale`, `TestARecordWhoseCollectorIsOutOfReachIsStale` (its heartbeat is older than its grace; `StaleSince` is when it ran out), and `TestStalenessAgreesWithTheEngine` (the same store and clock given to the engine's judge and to `Hub`: the same records are stale).
- `TestATypeNothingProducesIsNotServed`, and it is served once a heartbeat declares it.
- `TestTheMarkedFieldsOfPresenceAreWithheld`: `Type(TypePresence).Withheld` names the label and annotation fields, and `Withhold` of a real presence record removes an owner's label and keeps the workloads.
- `TestAChangedRecordNamesItsSubject`.
- `collectors/workloads`: its schema test finds the keyword on those fields and nowhere else.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/agent/evidence/ -run 'Hub|Records|Stale|Served|Withheld|Changed' -v`
Expected: FAIL: no `NewHub`.

- [ ] **Step 3: Write `Hub`, mark the schema, and wire both binaries**

- [ ] **Step 4: Run them**

Run: `go test ./internal/agent/... ./internal/controller/hub/triage/ ./sdk/... -v && (cd collectors/workloads && go test ./...)`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/agent/evidence internal/controller/hub/triage internal/setup cmd/mcp sdk/evidence collectors/workloads config/mcp
git commit -m "feat: read a case's evidence from the hub, fresh by the catalog's word and without owner values"
```

### Task 21: End to end on kind

**Files:**
- Create: `test/e2e/triage_test.go`, `test/e2e/triage/{model.go, agent.go}` (the scripted model and the stand-in A2A agent, each a small Deployment built from the test module), `test/e2e/triage/Dockerfile`, `test/e2e/config/triage` (the playbook's triage sections, the profiles, a ModelConfig that names the scripted model)
- Modify: `test/e2e/e2e_suite_test.go` (the builds and loads), `test/e2e/config/kustomization.yaml`
- Test: `triage_test.go`

**Interfaces:**
- Consumes: everything; phase 3's e2e fixtures for container CVEs and for secrets in configuration.
- Produces: no code outside `test/e2e`.

The scripted model is an OpenAI-compatible HTTPS server whose answers a test sets through a ConfigMap: a list of steps, each a tool call or a final text, keyed by a marker in the case's first message. It serves the test's certificate, and its key is random per run. The stand-in agent is an A2A server on the SDK that holds `SendMessage` until its run is done, as kagent's documentation shows, authenticates to `vexplain-mcp` with its own ServiceAccount, and runs the same script without a model.

- [ ] **Step 1: Write the failing specs**

- `It("takes an open CVE finding to an Assessment that counts once a Verdict confirms it")`: an image with one vulnerable package, held open by a guard; an Investigation of `maxCases: 5`; the script reads the SBOM, fetches the finding's advisory address from the advisories server (which the suite points at a page it serves), and proposes `Pass`. Expected: the Assessment is `Judged` with the proposal and `InForce` False `AwaitingVerdict`; the ledger holds the finding, the SBOM, the fetch and the Submission, in that order; after `kubectl apply` of a Verdict that selects the vulnerability's passes, `InForce` is True with the reason `Verdict`.
- `It("decides several images with one Verdict")`: three images with the same vulnerability; one Verdict; `status.assessments.selected` is 3.
- `It("rejects a pass that cites no advisory, once repaired and once for good")`.
- `It("counts a proposed fail at once, and lets a Verdict overrule it")`: secrets in configuration; the script proposes `Fail`; `InForce` True `ProposedFail`; a Verdict of `Pass` over that Assessment: `InForce` True `Verdict`, `status.verdict.outcome: Pass`, and the Verdict's `overruled` is 1; the proposal is still in the Assessment.
- `It("ends a run at its step limit with no verdict")`: a script that never submits, `maxSteps: 3`: `noVerdict.reason: MaxSteps`.
- `It("never shows the model an owner's label or a secret's value")`: every request that the scripted model received, which it keeps, lacks the namespace's owner label value and the test Secret's value, both random per run.
- `It("hands a case to a foreign agent that holds the call")`: a profile of `runner.type: External` at the stand-in; the Assessment is judged, and `status.task` stays empty.
- `It("ends a case once when the manager restarts in the middle of a run")`: the script waits on a gate; the suite deletes the manager's pod, releases the gate, and finds one Submission, attempt 1, and the Assessment `Judged`.
- `It("keeps the ledger when the data plane is wiped")`: the suite deletes the hub API server's `store.db` and its pod; the entries are still listed, and the evidence comes back from the collectors.
- `It("stops handing out when the agent is disabled")`.

- [ ] **Step 2: Run them and see them fail**

Run: `make test-e2e KIND_CLUSTER=vexplain-triage-e2e E2E_KUBECONFIG=$(pwd)/bin/kind-triage-e2e.kubeconfig`
Expected: FAIL: the scripted model's image doesn't exist.

- [ ] **Step 3: Write the two stand-ins, the fixtures and whatever the specs find missing**

A fix that a spec forces in a package goes into that package with a unit test of its own, in this task's commit.

- [ ] **Step 4: Run the suite**

Run: `make test-e2e KIND_CLUSTER=vexplain-triage-e2e E2E_KUBECONFIG=$(pwd)/bin/kind-triage-e2e.kubeconfig`
Expected: PASS, every spec of the earlier phases and the ten new ones.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add test/e2e
git commit -m "test: run the triage plane end to end on kind, with a scripted model and a foreign agent"
```

### Task 22: The docs, and the parked code goes

**Files:**
- Create: `docs/triage.md`
- Modify: `README.md` (status, the two planes), `AGENTS.md` (project, layout, binaries and images, roles, API groups, commands), `docs/design/data-plane.md` (section 10's phase 7), `config/samples` (an Investigation, a Verdict, an AgentProfile, the container-CVE instructions)
- Delete: `_parked/triage`
- Test: `make lint`; the samples through the envtest API tests of Tasks 2 and 3

`docs/triage.md` is for the people who run and use the triage plane, in the order they meet it: enabling a playbook; a ModelConfig and its key's Secret; an Investigation; reading an Assessment and its ledger with kubectl; deciding with a Verdict, for one Assessment and for many, with the `kubectl get assessments -l …` check before it; overruling, and what `overruled` shows; taking a decision back; the agent's switch; registering an MCP server; pointing a profile at a foreign agent; what to back up (`kept.db`); and what is not there yet: decisions in reports, and learning from earlier decisions.

`AGENTS.md`: the triage plane is built; `internal/agent/...` and what each package may import; `cmd/mcp`, `cmd/agent` and `mcpservers/advisories` with their images; the roles `mcp` and `agent`; `triage` as CRDs in `api/triage/v1alpha1`, and `LedgerEntry` in `fleet`; the e2e cluster's name for a second build beside another.

- [ ] **Step 1: Write the docs and the samples, and delete `_parked/triage`**

- [ ] **Step 2: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add docs README.md AGENTS.md config/samples
git rm -r -q _parked/triage
git commit -m "docs: describe the triage plane for the people who run it, and drop the parked code"
```

---

## Self-review

**Coverage of the design:**
1. Section 6, the playbook's triage section: Task 2 (the fields and their CEL), Task 6 (conditions and keys), Task 8 (validations), Task 16 (a type that nothing serves).
2. Section 7, Investigations and cases: Task 3 (the kind), Task 6 (cases, the order, the case object), Task 16 (selection, the cap, triggers, stopping), Task 17 (counts and usage).
3. Section 8, Assessments: Task 3 (the kind, names, labels), Task 6 (the hash), Task 17 (the status of a run), Task 18 (superseding).
4. Section 9, Verdicts: Task 3 (the kind, the selector that isn't empty), Task 18 (what counts, overruling, conflicts, edits, later matches).
5. Section 10 is deferred; Task 18 writes the status that it will read.
6. Section 11, `vexplain-mcp`: Task 9 (callers), Task 10 (the case tools, the gate, what is shown, owner values), Task 11 (the address check), Task 12 (the binary), Task 19 (people), Task 20 (staleness and the marked fields from the catalog).
7. Section 12, the check: Task 8, and Task 10 for the one repair.
8. Section 13, the ledger: Tasks 4 and 5 (written once, kept), Task 7 (entries, submissions), Task 21 (a wipe).
9. Section 14, runners and A2A: Task 2 (the profile), Task 14 (the runner), Task 15 (A2A, the binary), Task 17 (hand-out, the four endings, restarts, the switch), Task 21 (a foreign agent).
10. Section 15, MCP servers: Task 2 (the kind), Task 11 (the gateway and the status), Task 13 (advisories).
11. Section 16, secrets and transport: Tasks 9, 11, 12 and 15; Task 21's spec on what the model is sent.
12. Section 17, names: Tasks 2, 3 and 5. Section 18, kubectl: Tasks 3 and 5 (columns), Task 22. Section 19, testing: each task, and Task 21. Section 21, changes elsewhere: Tasks 1, 20 (the schema) and 22.

**Decisions this plan makes,** beyond the design: the case's handle, one string for the Assessment and the attempt, so a foreign agent's model has one thing to pass on; a case's digest in its labels, since an Assessment's name is too long for a label value; the kept store as a second SQLite file of the hub API server; `vexplain-agent` runs the ModelConfig controller, so the manager never reads a model's key; `vexplain-mcp` runs the MCPServer controller, for the same reason with headers; the manager issues the three Services' certificates from vexplain's authority; a `Hub` reader with a catalog of its own in each of the two processes that read evidence; ServiceAccount tokens from the TokenRequest API in the manager and from a projected volume in the runner; the advisories server as a module of its own under `mcpservers/`; the forced last call by `tool_choice: required`, with the runner's own submission as the fallback.

**Names used across tasks:**
- Task 2: `Instructions`, `PlaybookTriage`, `TriageEvidence`, `TriageEvidenceType`, `MatchCondition`, `TriageValidation`, `AgentRunner`, `RunnerBuiltin`, `RunnerExternal`, `BuiltinRunner`, `ExternalRunner`, `AgentMCPServer`, `AgentCompaction`, `MCPServer`, `HeaderFrom`, `AddressArgument`, `LabelMCPHeaders`, `AgentSettings`, `AgentStateDisabled`; `settings.Effective.AgentDisabled`; `profile.Effective`.
- Task 3: `Outcome…`, `Subject`, `Investigation`, `Assessment`, `Proposal`, `Claim`, `NoVerdict`, `NoVerdictReason`, `DecidingVerdict`, `Verdict`, `VerdictAssessments`, `LabelPlaybook`, `LabelOutcome`, `LabelSubject`, `LabelCase`, `FindingLabelPrefix`, `OutcomeLabelNoVerdict`, `ConditionInForce`, the reasons, `CaseDigest`, `CaseName`, `LabelValue`.
- Task 4: `registry.Kind.CreateOnly`, `.Kept`; `storage.RESTOptionsGetter.Kept`, `.KeptResources`; `server.Options.KeptSQLitePath`.
- Task 5: `LedgerEntry`, `LedgerEntryKind…`, `CallResult…`, `LedgerRecord`, `LabelAssessment`, `LabelAttempt`, `LabelSubmission`, `LedgerEntryName`.
- Task 6: `evidence.Record`, `Type`, `Reader`, `Fake`, `Finding`, `Withhold`; `cases.Results`, `Case`, `Group`, `Order`, `Ref`, `Conditions`, `CompileConditions`, `Key`, `CompileKey`, `ErrIncomplete`, `InputHash`, `Handle`, `ParseHandle`, `Env`.
- Tasks 7 and 8: `proposal.Claim`, `Proposal`, `NoVerdict`, `Schema`, `NoVerdictSchema`; `ledger.Entry`, `Usage`, `Submission`, `Ledger`, `ErrTooLarge`, `NewMemory`, `Same`, `Excerpt`, `ledgertest.Run`, `api.New`; `check.Problem`, `Validations`, `Compile`, `Check`.
- Task 9: `identity.AudienceMCP`, `AudienceAgent`, `Caller`, `Review`, `Verifier`, `Allowed`, `TokenSource`, `FileToken`, `ServiceAccountName`.
- Tasks 10 to 12: `mcpserver.Forwarder`, `Options`, `New`, `Server.Handler`; `prompt.ContractVersion`, `Contract`; `gateway.MaxAnswerBytes`, `Gateway`, `Addresses`, `MCPServerReconciler`; `setup.Serving`, `TriageServing`, `EnsureServing`; `evidence.Unserved`.
- Tasks 14 and 15: `runner.Deps`, `Run`; `prompt.System`; `a2a.Target`, `State…`, `Client`, `NewClient`, `Text`, `Handout`, `NewHandler`.
- Tasks 16 to 18: `triage.Options`, `Register`; inside, `selection`, `selectCases`, `handouts`, `record`, `decision`, `decide`, `cautious`.
- Task 20: `evidence.Hub`, `NewHub`, `Changed`, `WithheldKeyword`.

**Skipped:**
- The collector that brings decisions back into reports, and what the agent learns from earlier decisions: both are designed after this build.
- Asking a collector for a new record; tool search; replaying a recorded case; a sandbox; budgets across Investigations; a verdict that expires.
- kagent or Agent Substrate installed anywhere, and any call of a real model: after the build, on the owner's word.
- A retention for old ledger entries: they are kept while their Assessment exists and go with it (Task 17); no timer removes any.
- Metrics (phase 8).
