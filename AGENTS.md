# AGENTS.md

Instructions for AI coding agents, and for humans, working on vexplain. This file is tool-neutral on purpose: agent instructions live here, not in tool-specific files.

## Project

vexplain is a Kubernetes framework that turns security data about a fleet's resources into short, explained verdicts. It has two planes, joined by the playbook:

- the data plane: collectors deliver evidence, rules judge it deterministically, playbooks turn the results into a report per resource
- the triage plane: an LLM agent investigates what the rules leave open, and people review what it proposes

The [README's status](README.md#status) says what is built, and the [build phases](docs/design/data-plane.md#10-build-phases) say what each phase brings. The triage plane is built.

## Design documents

The design is the source of truth. Read the part you touch before changing anything:

- **Before any change:** the [architecture](docs/design/architecture.md) and the [index of decision records](docs/decisions/README.md).
- **Evidence, rules, playbooks, outcomes and the engine:** the [data plane](docs/design/data-plane.md), sections [2, evidence](docs/design/data-plane.md#2-evidence), [3, rules](docs/design/data-plane.md#3-rules), [4, playbooks](docs/design/data-plane.md#4-playbooks), [5, outcomes](docs/design/data-plane.md#5-outcomes) and [6, the engine](docs/design/data-plane.md#6-the-engine).
- **Investigations, assessments, verdicts and the agent:** the [triage plane](docs/design/triage-plane.md); for how people run and use it, [`docs/triage.md`](docs/triage.md).
- **Collectors, their records and the catalog:** the [collector API](docs/design/collector-api.md); to write or change a collector, [`docs/collectors.md`](docs/collectors.md), which also says how a type marks the fields that an agent must not see.
- **Results and reports:** [data plane, section 7](docs/design/data-plane.md#7-results-and-reports).
- **The API servers and their storage:** [data plane, section 8](docs/design/data-plane.md#8-the-api-servers), and the architecture's [where the data lives](docs/design/architecture.md#6-where-the-data-lives).
- **Hub and spokes:** the architecture's [section 5](docs/design/architecture.md#5-where-it-runs-hub-and-spokes), and decision [0012](docs/decisions/0012-hub-and-spoke.md).
- **How a change becomes a report, end to end:** the architecture's [section 7](docs/design/architecture.md#7-how-a-change-becomes-a-report).
- **Tests:** [data plane, section 9](docs/design/data-plane.md#9-testing).
- **A phase's tasks:** its plan in [`docs/plans/`](docs/plans/); V1's plans carry `v1` in their file name.

Older material describes vexplain before V1. It is history, not the contract: the plans without `v1` in their name, [`docs/measurements/`](docs/measurements/), and [`docs/remote-spokes.md`](docs/remote-spokes.md), which phase 6 rewrites.

## How work happens

- **Design first.** A change in behaviour or API goes into the design and a decision record before any code. Until V1, the records hold only V1's final decisions: when the owner changes one, rewrite it in place. From V1 on, a changed decision gets a note in its status line, or a new record that refines or supersedes it.
- **Plans.** Each phase has a plan in `docs/plans/`. Implement it task by task, test first. A task is done when its tests pass, it is committed and it has been reviewed. Don't implement anything without an approved plan.
- **Tests run on a local kind cluster.** `make test` uses envtest, and anything that needs a real cluster uses kind. Never run tests, tools or experiments against any other cluster, such as one from a developer's kubeconfig, unless the owner asks for it. Give the kind cluster its own kubeconfig file (`KUBECONFIG=<file>`), so a developer's kubeconfig is neither used nor changed. A second build's end-to-end suite beside another's names its own cluster and kubeconfig: `make test-e2e KIND_CLUSTER=<name> E2E_KUBECONFIG=<file>`, and `make cleanup-test-e2e` with the same two.
- **Branches.** Never commit to `main`. Work on a feature branch and open a pull request.
- **Commits and pull requests.** Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`), small and focused. No AI co-author trailers or attribution lines, in commits or in pull requests.
- **Diagrams** are Mermaid, inside the Markdown.

## Commands

| Command | Does |
|---|---|
| `make manifests generate` | Regenerate CRDs, RBAC, deepcopy code and the OpenAPI definitions of `cluster` and `fleet` after changing API types or markers |
| `make proto` | Regenerate the Go code of the collector API (`sdk/api`) after changing `sdk/proto` |
| `make proto-check` | Check that `sdk/api` is what `sdk/proto` generates, as CI does |
| `make lint` | golangci-lint, including kube-api-linter, and the comment check (`hack/check-comments.sh`) |
| `make test` | Unit and envtest tests |
| `make test-postgres` | The SQL store's suite and the API server's tests against a throwaway PostgreSQL in docker |
| `make test-e2e` | End-to-end tests on their own kind cluster, `KIND_CLUSTER` (`vexplain-test-e2e`), with its own kubeconfig, `E2E_KUBECONFIG` (`bin/kind-e2e.kubeconfig`), and a local registry, `vexplain-e2e-registry` on `127.0.0.1:5001`. Set the two variables to run a second build's suite beside another |
| `make cleanup-test-e2e` | Delete that kind cluster, its kubeconfig and the registry (give it the same `KIND_CLUSTER` and `E2E_KUBECONFIG`) |
| `go run ./sdk/cmd/vexplain-conformance` | The conformance kit against a collector at an address, such as one in another language ([`docs/collectors.md`](docs/collectors.md#the-conformance-kit)) |

Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit.

`make install`, `make deploy` and `make run` act on the cluster of the current kubeconfig: run them only when the owner asks.

## Code conventions

- **Layout:** Go with the kubebuilder multi-group layout, `api/<group>/v1alpha1` and `internal/controller/<group>`, with two exceptions:
  - what only the hub runs lives under `internal/controller/hub`: the hub controller's package itself, which belongs to no API group, `internal/controller/hub/config` with the Rule, Playbook and Spoke controllers, `internal/controller/hub/reports` with the report builder, `internal/controller/hub/clusters` with the provider of the hub's clusters, `internal/controller/hub/copier`, which copies the hub's own cluster's evidence into the hub API server, `internal/controller/hub/heartbeats`, which keeps a `CollectorHeartbeat` of each Collector of the hub's own cluster in the hub API server, `internal/controller/hub/operations`, which asks the collectors' operations, `internal/controller/hub/cabundle`, which publishes the certificate of vexplain's authority for the callers of the triage plane's servers, and `internal/controller/hub/triage`, the triage controller, with its Investigation, Assessment and Verdict controllers. What every mode runs is `internal/controller/config`, the OperatorConfig controller and the Collector deployer with its scheduler, and `internal/collector/records` and `internal/collector/streams`, the records as vexplain stores them and the collectors' streams, whose workers report each role's state and renewal, which the deployer writes into the Collector's status;
  - `internal/rules`, `internal/playbook`, `internal/engine` and `internal/catalog` are no controllers.
- **The engine:** `internal/rules` (one Rule's CEL), `internal/playbook` (a playbook's plan and the judgement of a subject), `internal/engine` (the index of the hub's evidence and the runs), `internal/catalog` (what the collectors declare, gathered from the hub's `CollectorHeartbeat`s) and, of the triage plane, `internal/agent/cases`, `internal/agent/proposal`, `internal/agent/check` and `internal/agent/ledger`, but for `internal/agent/ledger/api`, which holds the ledger's client of the hub API server, hold no Kubernetes client, and the depguard rule `the-engine-holds-no-kubernetes-client` checks it. `internal/controller/hub` runs the engine and owns the catalog in the hub controller; the Rule and Playbook controllers are in `internal/controller/hub/config`. The engine watches `HubEvidence` metadata-only and the `CollectorHeartbeat`s whole, and reads records and results through the API reader, never the cache.
- **The triage plane's code** is `internal/agent/...`, in packages that import each other in one direction ([triage plane, section 4](docs/design/triage-plane.md#4-parts-and-where-they-run)):
  - `proposal`, `identity`, `prompt` and `serving` import nothing of vexplain's. `proposal` is what an agent submits and its schemas, `identity` the token review and the access review, `prompt` the contract and the guidance that the agent is told, `serving` how the servers that ask for a token serve.
  - `evidence` reads the hub's evidence through `internal/catalog`, `internal/playbook` and `internal/collector/records`, and withholds the fields that a type marks. `ledger` imports `evidence` and `proposal`, `cases` imports `evidence`, `ledger` and `internal/rules`, and `check`, the check of a proposal, imports `cases`, `ledger` and `proposal`.
  - `profile` resolves an AgentProfile, and imports `prompt`. `a2a` hands a case to a runner, and imports `identity` and `prompt`. `gateway` reaches the MCP servers that an admin registered, and imports `identity`, `ledger` and `prompt`.
  - `mcpserver` is vexplain-mcp, and imports `cases`, `check`, `evidence`, `gateway`, `identity`, `ledger`, `profile`, `prompt` and `proposal`. It never imports `models` or `runner`, so it never reads a model's key.
  - `models`, the ModelConfig controller, and `runner`, vexplain's runner, are imported by `cmd/agent` alone: the manager, which imports `profile`, `a2a`, `identity`, `evidence`, `cases`, `proposal`, `ledger` and `ledger/api`, never reads a model's key.
  - `internal/controller/hub/triage` is the triage controller, in the manager's hub block. It imports these packages and no code of the binaries.
- **The reports:** `internal/controller/hub/reports` keeps each cluster's `ResourceReport`s and `ClusterResourceReport`s equal to the hub's results. It reads the results through the hub API server, by their cluster label, and each cluster's reports through that cluster's spoke API server. It reaches the clusters through `clusters.Clusters`, in `internal/controller/hub/clusters`, whose `Local` gives the hub's own cluster until phase 6 implements it for remote spokes; the Playbook controller asks the same provider through `clusters.Kinds`, which answers the engine's port `playbook.Kinds`. It compares, rewrites and deletes only reports labelled `app.kubernetes.io/managed-by: vexplain`, and adopts an unlabelled report only when it needs that report's name. It falls under the depguard rule `hub-imports-no-spoke-code` by its path, and the depguard rule `the-report-builder-shares-only-the-results` keeps it from importing the engine's packages, `internal/settings` and `internal/controller/hub/config`: the report builder imports no engine package itself, and reaches the clusters only through `internal/controller/hub/clusters`.
- **Binaries and images:**
  - the manager, `cmd/main.go`, is the root `Dockerfile`'s target `manager`, built as `IMG`;
  - the API servers, `cmd/apiserver`, are one binary in two modes (`--mode=spoke`, `--mode=hub`): the root `Dockerfile`'s target `apiserver`, built as `APISERVER_IMG`;
  - the triage plane's vexplain-mcp, `cmd/mcp`, and vexplain-agent, `cmd/agent`, are the root `Dockerfile`'s targets `mcp` and `agent`, built as `MCP_IMG` and `AGENT_IMG`;
  - the advisories server, an MCP server with one tool, is `mcpservers/advisories`, a module and an image of its own with its own `Dockerfile`, built as `ADVISORIES_IMG`;
  - each built-in collector is `collectors/<name>`, with a `Dockerfile` of its own.
- **Roles:**
  - the markers of every package make `manager-role`, the role of what every mode runs, except the four below; the collectors' streams write the spoke's `SpokeEvidence` with it;
  - those of `internal/controller/hub/...` make `manager-hub`, in `config/rbac/hub` with its bindings, which the default install, and so the hub's, and the e2e install bind besides `manager-role`; the spoke install binds `manager-role` alone, so a spoke's manager holds no hub rights but one: `manager-role` grants nothing on the `fleet` and `triage` groups, nor on Rules, Playbooks, Spokes, ModelConfigs and AgentProfiles, and until phase 6 it still grants get and patch on the APIServices of both API groups by name, the hub's `v1alpha1.fleet.vexplain.bedag.ch` among them. The copier, the collectors' operations and the hub's streams write the hub's `HubEvidence` with `manager-hub`, and the copier reads the spoke's;
  - those of `internal/remote/hubaccess` make the hub's `hub-reader` on a spoke, in `config/rbac/hub-access`;
  - those of `internal/apiserver/...` make the API servers' role `apiserver`, in `config/apiserver/base`, and no other role takes them; the roles that carry an aggregation label are YAML;
  - those of `cmd/mcp`, `internal/agent/mcpserver` and `internal/agent/gateway` make vexplain-mcp's role `mcp`, in `config/mcp`, and those of `cmd/agent`, `internal/agent/models` and `internal/agent/runner` make vexplain-agent's role `agent`, in `config/agent`: the manager holds neither, so no other part reads a model's key; those of `internal/agent/profile` make `manager-hub`, since the AgentProfile controller runs in the manager's hub block.
- **API groups** under `vexplain.bedag.ch` ([architecture, section 8](docs/design/architecture.md#8-api-groups)):
  - `config`: admin-owned kinds, as CRDs (`api/config/v1alpha1`)
  - `cluster` and `fleet`: evidence (`SpokeEvidence` in `cluster`, `HubEvidence` in `fleet`), results, the collectors' `CollectorHeartbeat` and the ledger's `LedgerEntry` in `fleet`, and the reports `ResourceReport` and `ClusterResourceReport` in `cluster` (each kind's resource name says whose server holds it, and no two groups serve one name; `api/cluster/v1alpha1`, `api/fleet/v1alpha1`), never CRDs (`+kubebuilder:skip`); the OpenAPI is in `internal/apiserver/openapi`, served by the spoke and hub API servers, whose strategies validate against it
  - `triage`: the triage plane's Investigation, Assessment and Verdict, as CRDs in `api/triage/v1alpha1`
- **API rules:**
  - the generated schema is the contract, and kube-api-linter must pass
  - optional fields by default; fields arrive with the phase that uses them
  - open enums instead of booleans; no floats in `spec`; units in field names
  - `metav1.Condition` with `observedGeneration`; every reconciled kind also has `status.observedGeneration` and the conditions `Ready`, `Reconciling` and `Stalled`, for kstatus
  - strict validation with CEL from the start
- **RBAC only through `+kubebuilder:rbac` markers.** Markers can't generate bindings, so those live as YAML in `config/rbac`, and so do the collectors' ceilings, `vexplain-collector` and `vexplain-collector-namespaced` in `config/rbac/collector.yaml`, whose defaults hold exactly what the built-in collectors declare; the scanner's are in `config/rbac/scanner`, which the spoke install leaves out. The manager holds the ceilings, since Kubernetes lets it grant only what it holds, so what a built-in collector declares is the manager's right too, such as config-secrets' get, list and watch on ConfigMaps in the whole cluster.
- **Hub and spoke stay separate** ([decision 0012](docs/decisions/0012-hub-and-spoke.md)). Hub code never imports spoke code, and the spoke's versioned API is the only contract between them. `internal/controller/hub` and the packages below it join the depguard rule `hub-imports-no-spoke-code`, and the depguard rule `every-mode-imports-no-hub-code` keeps `internal/controller/config` and `internal/collector/...` from importing them.
- `internal/apiserver/cluster` and `internal/apiserver/fleet` never import each other; the depguard rules `spoke-imports-no-hub-code` and `hub-imports-no-spoke-code` check it.
- **Evidence, results and reports** are read and written only through the aggregated API servers ([decision 0011](docs/decisions/0011-aggregated-api-servers.md)).
- **Storage:** the API servers keep their objects behind `internal/apiserver/store.Store`, and every store passes `storetest.Run`. Stores take `store.Options`. The hub keeps `LedgerEntry`, which can't be rebuilt, in a second database of its own, `--kept-sqlite-path`, that a wipe of the data plane leaves alone: it is the one thing of the hub's that needs a backup.

## Safety rules

These are not negotiable; the architecture's [section 9](docs/design/architecture.md#9-safety-rules) states them for every playbook.

- **Read-only towards workloads:** get, list and watch only. Never write to analysed workloads, and never `exec` into pods.
- **Secret values** are never logged, emitted in status, events or metrics, or stored. Secret and environment-variable values are never sent to the LLM.
- **A false pass is the worst possible error,** such as a false "not affected" in a vulnerability playbook. A pass needs proof: only a rule whose evidence is present can settle a finding, and a missing tool, collector or record never moves an outcome towards pass.
- **Hitting a limit means "no verdict":** an error with its reason, never a guess.
- **Proposals move only towards caution on their own.** An agent's proposed fail shows at once; a proposed pass waits for a person.

## Repository hygiene

The repository must not contain private data:

- no internal hostnames, URLs, or cluster, team or customer names
- no links to internal wikis, and no internal ticket or ADR numbers
- no model or vendor names from a specific deployment
- no figures from real platforms; real data exports stay outside the repository
- test fixtures use neutral names such as `cluster-a`, `team-a` and `artifacts.example`

A comment states its reason in its own words. The link to a decision record belongs in the commit message or the pull request, where it stays fixed in time; Go comments carry no decision numbers, since records are rewritten until V1. `make lint` checks the comments of Go files.
