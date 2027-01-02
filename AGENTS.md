# AGENTS.md

If `AGENTS.local.md` exists at the root of the repository, read it before you start: it holds your own working rules, and Git ignores it.

Instructions for AI coding agents, and for humans, working on vexplain. This file is tool-neutral on purpose: agent instructions live here, not in tool-specific files.

## Project

vexplain is a Kubernetes framework that turns security data about a fleet's resources into short, explained verdicts. It has two planes, joined by the playbook:

- the data plane: collectors deliver evidence, rules judge it deterministically, playbooks turn the results into a report per resource
- the triage plane: an LLM agent investigates what the rules leave open, and people review what it proposes

The [README's status](README.md#status) says what is built, and the [build phases](docs/design/data-plane.md#10-build-phases) say what each phase brings. Phases 1 to 7 are built.

## Design documents

The design is the source of truth. Read the part you touch before changing anything:

- **Before any change:** the [architecture](docs/design/architecture.md) and the [index of decision records](docs/decisions/README.md).
- **Evidence, rules, playbooks, outcomes and the engine:** the [data plane](docs/design/data-plane.md), sections [2, evidence](docs/design/data-plane.md#2-evidence), [3, rules](docs/design/data-plane.md#3-rules), [4, playbooks](docs/design/data-plane.md#4-playbooks), [5, outcomes](docs/design/data-plane.md#5-outcomes) and [6, the engine](docs/design/data-plane.md#6-the-engine).
- **Investigations, assessments, verdicts and the agent:** the [triage plane](docs/design/triage-plane.md); for how people run and use it, [`docs/triage.md`](docs/triage.md).
- **What people do through `vexplain-mcp`: signing in, looking up, investigating, deciding, and cases for their own agent:** [the SOC's casework](docs/design/soc-casework.md).
- **What `vexplain-mcp`'s lookups answer, and what a model reads of results and rules:** [casework after the analyst trial](docs/design/casework-after-trial.md).
- **Collectors, their records and the catalog:** the [collector API](docs/design/collector-api.md); to write or change a collector, [`docs/collectors.md`](docs/collectors.md), which also says how a type marks the fields that an agent must not see.
- **How soon to act on a finding, and the list of what needs action:** [what needs action now](docs/design/needs-action.md).
- **Results and reports:** [data plane, section 7](docs/design/data-plane.md#7-results-and-reports).
- **The fleet's evidence as rows, who may read which type, and finding results by a finding:** the [fleet view](docs/design/fleet-view.md).
- **The API servers and their storage:** [data plane, section 8](docs/design/data-plane.md#8-the-api-servers), and the architecture's [where the data lives](docs/design/architecture.md#6-where-the-data-lives); how they answer a list, and the bound on one: [the bound on a list](docs/design/list-bound.md).
- **Hub and spokes:** the architecture's [section 5](docs/design/architecture.md#5-where-it-runs-hub-and-spokes), decision [0012](docs/decisions/0012-hub-and-spoke.md), and the design of [remote spokes](docs/design/remote-spokes.md) with decisions [0024](docs/decisions/0024-reach-through-kube-apiserver.md), [0025](docs/decisions/0025-a-spoke-for-every-cluster.md) and [0026](docs/decisions/0026-workers-per-spoke.md); for how admins install the hub and add clusters, [`docs/remote-spokes.md`](docs/remote-spokes.md).
- **A field, a kind, an evidence type or a check that gets stricter:** [the versions of the APIs](docs/design/api-versions.md), for what vexplain promises and from when.
- **A permission on Secrets or on another namespace, a collector's permissions, and the namespaces of an install:** [who can read which Secrets](docs/design/secrets.md).
- **What vexplain tells Prometheus, and its alerts:** [metrics and alerts](docs/design/metrics.md).
- **What the SOC looks up in Grafana, and how an admin connects Grafana to the hub:** [the SOC's dashboards](docs/design/dashboards.md).
- **How a change becomes a report, end to end:** the architecture's [section 7](docs/design/architecture.md#7-how-a-change-becomes-a-report).
- **Tests:** [data plane, section 9](docs/design/data-plane.md#9-testing).
- **A phase's tasks:** its plan in [`docs/plans/`](docs/plans/); V1's plans carry `v1` in their file name.

Older material describes vexplain before V1. It is history, not the contract: the plans without `v1` in their name, and [`docs/measurements/`](docs/measurements/).

## How work happens

- **Design first.** A change in behaviour or API goes into the design and a decision record before any code. Until V1, the records hold only V1's final decisions: when a maintainer changes one, rewrite it in place. From V1 on, a changed decision gets a note in its status line, or a new record that refines or supersedes it.
- **Plans.** A larger change gets a plan in `docs/plans/`, which a maintainer approves before any code. Write the tests first.
- **Agree on the problem first.** Before designing a larger change, agree with a maintainer that it's worth solving. Say who is affected, whether it was seen in practice, and what happens if nothing is done. A rare fault with a simple way out is documented, not fixed. A possible false pass, lost data or a security hole always goes to a maintainer.
- **Keep designs small.** A design names its non-goals, the alternatives, and every new dependency between parts. A maintainer approves it before any code. A small fix needs neither a design nor a plan.
- **Tests run on a local kind cluster.** `make test` uses envtest, and anything that needs a real cluster uses kind. Never run tests, tools or experiments against any other cluster, such as one from a developer's kubeconfig, unless you were explicitly asked to. Give the kind cluster its own kubeconfig file (`KUBECONFIG=<file>`), so a developer's kubeconfig is neither used nor changed. The end-to-end suite runs on two kind clusters, the hub's and a remote one, each with its own kubeconfig. A second build's suite beside another's names its own: `make test-e2e KIND_CLUSTER=<name> E2E_KUBECONFIG=<file>`, which the remote cluster's `KIND_REMOTE_CLUSTER` (`<name>-b`) and `E2E_REMOTE_KUBECONFIG` (`<file>` with `-b` before its extension) follow unless set, and `make cleanup-test-e2e` with the same variables.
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
| `make test` | Unit and envtest tests: `make test-unit`, `test-race` and `test-modules`, which CI runs side by side |
| `make test-postgres` | The SQL store's suite and the API server's tests against a throwaway PostgreSQL in docker |
| `make test-e2e` | End-to-end tests on two kind clusters of their own, the hub's, `KIND_CLUSTER` (`vexplain-test-e2e`), and a remote one, `KIND_REMOTE_CLUSTER` (`$(KIND_CLUSTER)-b`), each with its own kubeconfig, `E2E_KUBECONFIG` (`bin/kind-e2e.kubeconfig`) and `E2E_REMOTE_KUBECONFIG` (`bin/kind-e2e-b.kubeconfig`, which follows `E2E_KUBECONFIG`), and a local registry, `vexplain-e2e-registry` on `127.0.0.1:5001`. Set `KIND_CLUSTER` and `E2E_KUBECONFIG` to run a second build's suite beside another; `E2E_LABELS=triage`, `remote` or `storage` runs one part. `E2E_SPOKE_CHECKOUT=<folder>` names a checkout of an earlier version, whose spoke's part the specs of remote spokes install on the remote cluster and then upgrade; not beside another suite, which would load the earlier images, since their tags are the same |
| `make cleanup-test-e2e` | Delete both kind clusters, their kubeconfigs and the registry (give it the same variables) |
| `go run ./sdk/cmd/vexplain-conformance` | The conformance kit against a collector at an address, such as one in another language ([`docs/collectors.md`](docs/collectors.md#the-conformance-kit)) |

Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit.

After changing a dependency in any `go.mod`, run `go work sync`, then `GOWORK=off go mod tidy` in every module of `go.work`, and commit what changes. The tests run in the workspace, on its highest versions, while the images of the collectors and the advisories server build outside it: only aligned modules ship what was tested.

On a pull request, CI leaves out the tests of the SDK, the collectors and the advisories server when only `api/`, `cmd/`, `hack/`, `internal/`, `test/` or documentation changes, and runs the unit tests alone when only documentation does. On `main` it runs everything, but nothing at all for a push of documentation alone, and of several merges that wait for a run only the newest is tested. A test in one of those modules that starts to read a file of a directory named here needs that directory taken off the list in `.github/workflows/test.yml`.

`make install`, `make deploy` and `make run` act on the cluster of the current kubeconfig: run them only when you were explicitly asked to.

## Code conventions

- **Layout:** Go with the kubebuilder multi-group layout, `api/<group>/<version>` and `internal/controller/<group>`, with two exceptions:
  - what only the hub's manager runs lives under `internal/controller/hub`: the hub controller's package itself, which belongs to no API group; `internal/controller/hub/config` with the Rule, Playbook and Spoke controllers; `internal/controller/hub/workers`, the workers controller, which runs a set of workers for each Ready Spoke and cleans up after a deleted one; the workers of a set, each for its one cluster: `internal/controller/hub/copier`, which copies the cluster's evidence into the hub API server, `internal/controller/hub/reports`, the report builder, which writes the cluster's reports, and the readers of its namespaces and its discovery; `internal/controller/hub/clusters`, whose `clusters.Registry` keeps in memory what each set last read of its cluster, the labels of its namespaces and a snapshot of its discovery, which stay while the cluster is out of reach; `internal/controller/hub/heartbeats`, whose `heartbeats.Writer` keeps a `CollectorHeartbeat` in the hub API server of each Collector of one cluster and one role, labelled `fleet.vexplain.bedag.ch/role`: each Ready Spoke's set runs one for its cluster's Collectors of the role `Spoke` (queue `heartbeats-<cluster>`), and the hub's manager one on its own client for its own Collectors of the role `Hub` (queue `hub-heartbeats`); `internal/controller/hub/operations`, which asks the collectors' operations; `internal/controller/hub/cabundle`, which publishes the certificate of vexplain's authority for the callers of the triage plane's servers; `internal/controller/hub/metrics`, the one Prometheus collector of the hub's manager, which reads the manager's cache alone at each scrape and tells `vexplain_ready` and `vexplain_verdict_awaited_since_timestamp_seconds`; and `internal/controller/hub/triage`, the triage controller, with its Investigation, Assessment and Verdict controllers. What both managers run is `internal/controller/config`, the Collector deployer with its scheduler, which deploys the Collectors of its manager's role alone, and the OperatorConfig controller, which only the spoke's manager runs, and `internal/collector/records` and `internal/collector/streams`, the records as vexplain stores them and the collectors' streams, whose workers report their role's state and renewal, which the deployer writes into the Collector's status. `internal/remote` builds a cluster's clients from its Spoke's credential (`remote.SpokeConfig`, then `remote.NewClients`), and renews the hub's tokens; calls to a cluster and reads of the hub's Secrets run under `remote.Quiet`, and messages pass through `remote.Withhold`, so that no token reaches a log, an event, a status or an error;
  - `internal/rules`, `internal/playbook`, `internal/engine` and `internal/catalog` are no controllers.
- **The engine:** `internal/rules` (one Rule's CEL), `internal/playbook` (a playbook's plan and the judgement of a subject), `internal/engine` (the index of the hub's evidence and the runs), `internal/catalog` (what the collectors declare, gathered from the hub's `CollectorHeartbeat`s), `internal/evidenceschema` (what a type's JSON Schema marks) and, of the triage plane, `internal/agent/cases`, `internal/agent/proposal`, `internal/agent/check` and `internal/agent/ledger`, but for `internal/agent/ledger/api`, which holds the ledger's client of the hub API server, hold no Kubernetes client, and the depguard rule `the-engine-holds-no-kubernetes-client` checks it. `internal/controller/hub` runs the engine and owns the catalog in the hub controller; the Rule and Playbook controllers are in `internal/controller/hub/config`. The engine watches `HubEvidence` metadata-only and the `CollectorHeartbeat`s whole, and reads records and results through the API reader, never the cache.
- **The triage plane's code** is `internal/agent/...`, in packages that import each other in one direction ([triage plane, section 4](docs/design/triage-plane.md#4-parts-and-where-they-run)):
  - `proposal`, `identity`, `prompt` and `serving` import nothing of vexplain's. `proposal` is what an agent submits and its schemas, `identity` the token review, the identity providers' tokens and the access review, `prompt` the contract and the guidance that the agent is told, `serving` how the servers that ask for a token serve.
  - `ask` imports `identity` alone: it signs the question that vexplain-mcp asks a person before it writes in their name, and binds their yes to it.
  - `evidence` reads the hub's evidence through `internal/catalog`, `internal/playbook` and `internal/collector/records`, reads a type's marks through `internal/evidenceschema`, and withholds the fields that a type marks. `ledger` imports `evidence` and `proposal`, `cases` imports `evidence`, `ledger` and `internal/rules`, and `check`, the check of a proposal and of a playbook's triage section, imports `cases`, `ledger`, `proposal` and `internal/rules`. `selection` picks an Investigation's cases, and imports `cases`, `evidence` and `internal/fleetclient`.
  - `profile` resolves an AgentProfile, and imports `prompt`. `a2a` hands a case to a runner, and imports `identity` and `prompt`. `gateway` reaches the MCP servers that an admin registered, and imports `identity`, `ledger` and `prompt`.
  - `mcpserver` is vexplain-mcp, and imports `internal/catalog`, `internal/evidenceschema` and `internal/playbook` besides `ask`, `cases`, `check`, `evidence`, `gateway`, `identity`, `ledger`, `profile`, `prompt`, `proposal` and `selection`. It never imports `models` or `runner`, so it never reads a model's key.
  - `models`, the ModelConfig controller, and `runner`, vexplain's runner, are imported by `cmd/agent` alone: the manager, which imports `profile`, `a2a`, `identity`, `evidence`, `cases`, `check`, `selection`, `proposal`, `ledger` and `ledger/api`, never reads a model's key.
  - `internal/controller/hub/triage` is the triage controller, in the manager's hub block. It imports these packages, `selection` among them, and no code of the binaries.
  - The Playbook controller, in `internal/controller/hub/config`, imports nothing of `internal/agent`. `internal/setup` hands it the check of the triage section, `check.Triage`, and it writes the condition `TriageValid`. The triage controller and `mcpserver` depend on that condition and don't check the section again.
- **The reports:** `internal/controller/hub/reports` keeps one cluster's `ResourceReport`s and `ClusterResourceReport`s equal to the hub's results. It reads the results through the hub API server, by their cluster label, and the cluster's reports through the client of the `cluster` group that the cluster's set of workers hands it, which reaches the spoke API server through the cluster's kube-apiserver. The Playbook controller asks `clusters.Kinds`, which answers the engine's port `playbook.Kinds` from the registry's snapshots of the clusters' discovery and calls no cluster. The report builder compares, rewrites and deletes only reports labelled `app.kubernetes.io/managed-by: vexplain`, and adopts an unlabelled report only when it needs that report's name. It falls under the depguard rule `hub-imports-no-spoke-code` by its path, and the depguard rule `the-report-builder-shares-only-the-results` keeps it from importing the engine's packages, `internal/settings` and `internal/controller/hub/config`: it learns its cluster from its set, not from the OperatorConfig.
- **Binaries and images:**
  - the manager, `cmd/main.go`, is the root `Dockerfile`'s target `manager`, built as `IMG`;
  - the API servers, `cmd/apiserver`, are one binary in two modes (`--mode=spoke`, `--mode=hub`): the root `Dockerfile`'s target `apiserver`, built as `APISERVER_IMG`;
  - the triage plane's vexplain-mcp, `cmd/mcp`, and vexplain-agent, `cmd/agent`, are the root `Dockerfile`'s targets `mcp` and `agent`, built as `MCP_IMG` and `AGENT_IMG`;
  - the advisories server, an MCP server with one tool, is `mcpservers/advisories`, a module and an image of its own with its own `Dockerfile`, built as `ADVISORIES_IMG`;
  - each built-in collector is `collectors/<name>`, with a `Dockerfile` of its own: workloads, network-reach and config-secrets run in every cluster, and the scanner, vulnerabilities and triage on the hub. The triage collector delivers what the triage plane decides as evidence, one record per subject, which a playbook's triage rule reads ([triage plane, section 10](docs/design/triage-plane.md#10-how-decisions-come-back)).
- **Roles:**
  - the markers of every package make `manager-role`, which both managers hold, except the six below; the collectors' streams write the spoke's `SpokeEvidence` with it. It grants nothing on the `fleet` and `triage` groups, nor on Rules, Playbooks, Spokes, ModelConfigs and AgentProfiles, and gets and patches one APIService by name, the `cluster` group's, `v1beta1.cluster.vexplain.bedag.ch`;
  - those of `internal/controller/hub/...` make `manager-hub`, in `config/rbac/hub` with its bindings, which only the hub's manager holds, as `vexplain-hub-manager-hub` in the installs, besides `manager-role`. It gets and patches the `fleet` group's two APIServices, `v1alpha1.fleet.vexplain.bedag.ch` and `v1beta1.fleet.vexplain.bedag.ch`, alone, and holds nothing on the `cluster` group: the copier, the collectors' operations and the hub's streams write the hub's `HubEvidence` with it, and a set's workers reach their cluster with that cluster's `hub-reader` token;
  - those of `internal/remote/hubaccess` make `hub-reader`, the hub's role on every cluster, in `config/rbac/hub-access`, which the spoke's part binds to the ServiceAccount `vexplain-hub`: what [data plane, section 8.3](docs/design/data-plane.md#83-what-the-hubs-credential-on-a-spoke-allows) lists, and the creation of that account's own token;
  - those of `internal/remote/owntoken` make `hub-own-token`, in `config/rbac/own-token`, a Role beside `vexplain-hub` that lets the hub's manager request that account's token on its own cluster; only `config/components/own-cluster` includes it;
  - those of `internal/remote/triageaccess` make what one part of the hub's install needs in another's namespace, `manager-triage` and `mcp-instructions`, in `config/rbac/triage-access`, which only `config/components/triage` takes in;
  - those of `internal/apiserver/...` make the API servers' role `apiserver`, in `config/apiserver/base`, and no other role takes them; the roles that carry an aggregation label are YAML;
  - those of `cmd/mcp`, `internal/agent/mcpserver` and `internal/agent/gateway` make vexplain-mcp's role `mcp`, in `config/mcp`, and those of `cmd/agent`, `internal/agent/models` and `internal/agent/runner` make vexplain-agent's role `agent`, in `config/agent`: the manager holds neither, so no other part reads a model's key; those of `internal/agent/profile` make `manager-hub`, since the AgentProfile controller runs in the manager's hub block;
  - the people's roles are YAML, as `soc-reader` in `config/apiserver/hub` is, since no code holds them: `soc-investigator` and `soc-decider` for writing, in `config/triage/people/people-roles.yaml`, which no install binds (the sample `config/samples/rbac_v1_soc_bindings.yaml` binds all three), and the component's ClusterRole `vexplain-mcp-acts-for-people`, which lets vexplain-mcp write Investigations and Verdicts in a person's name, in `config/components/mcp-acts-for-people`. vexplain-mcp never gets a right of its own to write these kinds. The admission policy `vexplain-author`, which records who wrote an Investigation or a Verdict, is in `config/triage/people/author.yaml`. The people's roles and that policy are the hub's part's, so every install of the hub has the policy, a hub without the agent too, and the hub's cluster needs Kubernetes 1.36.
- **API groups** under `vexplain.bedag.ch` ([architecture, section 8](docs/design/architecture.md#8-api-groups)):
  - each kind has one version, and a Go package holds the kinds of one version of a group: `api/<group>/v1beta1` those that work without the agent, and `api/<group>/v1alpha1` the preview's and CollectorHeartbeat, which only vexplain reads. A type that both use is in `v1beta1`. `Kind.Version` (`internal/apiserver/registry`) names the version of a kind of the API servers
  - `config`: admin-owned kinds, as CRDs (`api/config/v1beta1`; AgentProfile, ModelConfig and MCPServer in `api/config/v1alpha1`)
  - `cluster` and `fleet`: evidence (`SpokeEvidence` in `cluster`, `HubEvidence` in `fleet`), results, the collectors' `CollectorHeartbeat` and the ledger's `LedgerEntry` in `fleet`, and the reports `ResourceReport` and `ClusterResourceReport` in `cluster` (each kind's resource name says whose server holds it, and no two groups serve one name; `api/cluster/v1beta1`, `api/fleet/v1beta1`; CollectorHeartbeat and LedgerEntry in `api/fleet/v1alpha1`), never CRDs (`+kubebuilder:skip`); the OpenAPI is in `internal/apiserver/openapi`, served by the spoke and hub API servers, whose strategies validate against it
  - `triage`: the triage plane's Investigation, Assessment and Verdict, as CRDs in `api/triage/v1alpha1`
- **API rules:**
  - the generated schema is the contract, and kube-api-linter must pass
  - optional fields by default; fields arrive with the phase that uses them
  - open enums instead of booleans; no floats in `spec`; units in field names
  - `metav1.Condition` with `observedGeneration`; every reconciled kind also has `status.observedGeneration` and the conditions `Ready`, `Reconciling` and `Stalled`, for kstatus
  - strict validation with CEL from the start
- **RBAC only through `+kubebuilder:rbac` markers.** Markers can't generate bindings, so those live as YAML in `config/rbac`, and so do the permissions of the built-in collectors. The operator grants a collector nothing and holds nothing for it: each that reads the Kubernetes API has a file with its account, role and binding, in `config/rbac/spoke-collectors` or `config/rbac/hub-collectors`. A collector that starts to read another kind needs it in that role too. The scanner's permission on teams' pull secrets has a file of its own, since an admin can leave its binding out. That binding is in `config/rbac/scanner-pull-secrets`, which `config/components/own-cluster` brings in. The tests of the three collectors on spokes run with these roles. After a change to a role, run them with `-count=1`: Go's test cache doesn't see files outside a module.
- **Hub and spoke stay separate** ([decision 0012](docs/decisions/0012-hub-and-spoke.md)). Hub code never imports spoke code, and the spoke's versioned API is the only contract between them. `internal/controller/hub` and the packages below it join the depguard rule `hub-imports-no-spoke-code`, which also denies `internal/controller/config`, and the depguard rule `every-mode-imports-no-hub-code` keeps `internal/controller/config` and `internal/collector/...` from importing them.
- `internal/apiserver/cluster` and `internal/apiserver/fleet` never import each other; the depguard rules `spoke-imports-no-hub-code` and `hub-imports-no-spoke-code` check it.
- **The fleet view:** `internal/apiserver/fleet/rows` keeps the hub's evidence as rows and serves the read-only kind `EvidenceRow`, which `fleet.Kinds` leaves out, since no generic registry stores it. A follower in the hub API server keeps the rows equal to the hub's store and the collectors' heartbeats; each list waits for it and reads one snapshot, and asks the cluster for `get` on each type's row for the caller. Nothing of the rows takes a lock of the store, and none of their errors reaches a write, readiness or liveness. `internal/evidenceschema` reads what a type's schema marks and the tables that its data makes.
- **Evidence, results and reports** are read and written only through the aggregated API servers ([decision 0011](docs/decisions/0011-aggregated-api-servers.md)).
- **Storage:** the API servers keep their objects behind `internal/apiserver/store.Store`, and every store passes `storetest.Run`. Stores take `store.Options`. The hub keeps `LedgerEntry`, which can't be rebuilt, in a second database of its own, `--kept-sqlite-path`, that a wipe of the data plane leaves alone: it is the one thing of the hub's that needs a backup. Its evidence as rows lies in a third SQLite file, `--rows-sqlite-path`, which stays SQLite whatever the store is, and which the hub makes again whenever it is missing or broken.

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
