# vexplain: architecture

- **Status:** approved by the owner on 2026-11-27. It replaces the earlier designs as the source of truth for V1. The
  amendments of 2026-12-10, from the owner's data-plane design session, were approved by the owner that day: the names of the
  kinds in section 8, the hub's reading of the spokes' Collectors in section 5, and section 11. The amendments of
  2026-12-11, from the owner's remote-spokes design session, were approved by the owner that day: sections 4,
  5, 6 and 11. Those of 2026-12-17, from the owner's session on the [fleet view](fleet-view.md), were
  approved by the owner that day: what the hub API server serves, in sections 4, 6, 8 and 12. So were those of the same
  day from the owner's session on [the SOC's casework](soc-casework.md): the triage plane's parts in section 4. Those of
  2026-12-30 and of 2027-01-01 are from the [versions of the APIs](api-versions.md): the versions in section 8, and how
  a cluster gets a newer release in section 11.
- **Covers:** what vexplain is, its two planes, its parts, where they run and where their data lives. The
  [data plane](data-plane.md) designs the core in detail, and the [collector API](collector-api.md) the contract
  between collectors and vexplain. The triage plane and metrics follow as designs of their own.
- **Decisions:** [docs/decisions](../decisions/README.md). Statements marked **[call]** were the designer's proposals.
  The owner approved them with the design, so they stand, and they are the first candidates to revisit.

## 1. What vexplain is

Platforms collect far more security data than anyone can read, and little of it says where the real issues are.
vexplain is a framework that turns that data into short, explained verdicts about the resources in a fleet of
Kubernetes clusters:

1. **Collectors** deliver evidence: what is, in a structured, trusted form.
2. **Rules** answer one question each about that evidence, deterministically.
3. **Playbooks** combine rules into a use case, and say what each verdict is about and where it is reported.
4. **An agent** investigates what the rules leave open, and people review what it proposes.

The first use case is container CVEs: which of the vulnerabilities that scanners report affect a workload, and how
urgent they are. The second is a review of RBAC roles. Neither is built into the core: both are collectors, rules and
playbooks.

**Users:**

- **The SOC** looks across the fleet: an inventory of what runs where, and how far an incident has got.
- **Resource owners** read the report on their resource in their own namespace, with kubectl or any tool that reads
  Kubernetes objects.
- **Admins** choose the collectors, rules and playbooks a cluster runs, as they would choose Crossplane providers.

## 2. Goals, non-goals, anti-goals

**Goals**

- A use case is added with collectors, rules and a playbook, without changing the core.
- Each subject is judged once for the fleet: an image that runs in two hundred workloads is one case, not two hundred.
- A verdict can still differ per resource, where the resource's own evidence says so.
- Every verdict names the rule or the review that decided it, and why.
- Owners keep reading their reports when the hub is down.
- Everything the data plane holds can be rebuilt from its sources.

**Non-goals**

- Not a scanner, and not a policy engine. vexplain reads scanners' results through collectors, and leaves admission
  to Kyverno and its kind.
- No writes to analysed workloads, no `exec` into their pods, no automatic fixes.
- No backwards compatibility with the releases before V1.
- vexplain deploys no MCP server but its own. An `MCPServer` registers a server that runs elsewhere, by its URL, and
  the `CollectorRuntimeConfig` shapes collectors alone.

**Anti-goals** (failure even if it works)

- A false "not affected". It is the worst error vexplain can make.
- A guess when a limit is hit. A limit means "no verdict", with the reason.
- Missing evidence that reads as clean. What can't be shown is reported as an error, never as a pass.
- The same subject judged again and again across clusters.
- Metrics whose cardinality grows with resources times findings.

## 3. Two planes, joined by the playbook

```mermaid
flowchart LR
  subgraph data[Data plane: always on, deterministic]
    C[Collectors] -->|evidence| E[(Evidence)]
    E --> R[Rules]
    R --> P[Playbook]
    P -->|results| Rep[Reports]
  end
  subgraph triage[Triage plane: on demand]
    I[Investigations] --> A[Agent]
    A --> As[Assessments]
    As --> V[Accepted verdicts]
  end
  P -->|open findings| I
  V -->|reviewed outcomes| P
```

- **The data plane** gathers evidence and judges it with rules, continuously. Its output is a result per finding and
  a report per resource. It holds nothing that can't be rebuilt.
- **The triage plane** takes the findings no rule settled, lets the agent investigate them, and keeps what people
  accept. Its records can't be rebuilt without model calls and reviews, so they live apart from the data plane.
- **The playbook joins them.** It decides which findings are open and so may go to the agent, and it reports what
  the triage plane decided: what the triage plane decides comes back into the data plane only as evidence that a
  collector produces, which a playbook's rules read, never as results.

The names follow the SOC: triage is the first analyst's work on a case, and the agent does that work. TheHive's
cases, observables and analyzers are a model of it; OASIS CACAO is the standard for security
playbooks, to be read when the triage plane is designed.

## 4. Parts

| Part | Plane | Runs on | Does |
|---|---|---|---|
| Collectors | data | spokes or hub | Packages called over gRPC that deliver evidence, which vexplain writes; they offer no tools to the agent. Stream collectors watch a cluster; operation collectors are asked for one subject, such as an image to scan |
| Spoke manager | data | every cluster | Runs its cluster's Spoke-role collectors and keeps their evidence in the spoke API server |
| Spoke API server | data | every cluster | Serves that cluster's evidence and its reports (`cluster.vexplain.bedag.ch`) |
| Hub manager | data | hub | Runs a set of workers per Spoke, which copies that cluster's evidence and writes its reports; runs the Hub-role collectors, such as the scanner, and the engine |
| Engine | data | hub, in the hub manager | Runs each playbook once per subject and stores the results |
| Report builder | data | hub, in each Spoke's workers | Rebuilds the report of each resource whose results changed, and writes it into the resource's cluster |
| Hub API server | data | hub | Serves the fleet's evidence, as records and as rows, and the results (`fleet.vexplain.bedag.ch`) |
| Triage controller | triage | hub, in the hub's manager | Selects open cases for Investigations, hands them to runners over A2A or leaves them to people's own agents, and records each run's outcome in an Assessment |
| `vexplain-mcp` | triage | hub | The agent's only way to evidence and tools; writes the ledger and checks every proposal. People look cases up through it, start Investigations and decide |
| `vexplain-agent` | triage | hub | vexplain's runner: an A2A server that drives a model through one case at a time |
| Advisories server | triage | hub | Fetches advisory pages from an allowlist of domains, as a registered MCP server |

The spoke and hub API servers are one binary in two modes. Both are Kubernetes aggregated API servers: kubectl, RBAC
and watch work as for any resource, while their data stays out of etcd.

The hub manager and the spoke manager are two Deployments, each with a package tree, a role and a namespace of its
own; section 5 says why.

## 5. Where it runs: hub and spokes

```mermaid
flowchart TB
  subgraph hubcluster[Hub cluster]
    subgraph hubns[vexplain-hub]
      HC[Hub manager: engine, workers per Spoke] --> HA[(Hub API server)]
    end
    subgraph triagens[vexplain-triage]
      AG[vexplain-agent]
      MC[vexplain-mcp]
      AD[Advisories server]
    end
    HC -->|cases| AG
    K0[kube-apiserver]
    subgraph spokens0[vexplain-system]
      SC0[Spoke manager] --> SA0[(Spoke API server)]
    end
    HC -->|Spoke of its own cluster| K0 --> SA0
  end
  subgraph remote[Remote cluster]
    K1[kube-apiserver]
    subgraph spokens1[vexplain-system]
      SC1[Spoke manager] --> SA1[(Spoke API server)]
    end
    K1 --> SA1
  end
  HC -->|Spoke of the remote cluster| K1
```

- **Every cluster runs a spoke and has a `Spoke` on the hub,** the hub's own included. The hub reaches each through
  that cluster's kube-apiserver, with that Spoke's credential: the same client, the same workers and the same reports
  for every cluster ([decision 0012](../decisions/0012-hub-and-spoke.md),
  [0024](../decisions/0024-reach-through-kube-apiserver.md)). Red Hat ACM's `local-cluster` and RHACS's secured cluster
  beside Central work the same way.
- **A Spoke's credential is a narrow ServiceAccount's token,** `vexplain-hub` on its cluster, which lives a day and
  which the hub renews at half its lifetime. A remote cluster's admin gives the first token; the install declares the
  Spoke of the hub's own cluster, whose token the hub requests itself
  ([0025](../decisions/0025-a-spoke-for-every-cluster.md)).
- **Hub and spoke are separate controllers, in two Deployments,** each with its own API server and store: the hub's
  manager in mode `Hub`, the spoke's in mode `Spoke`. Lint rules keep the hub's controllers from importing the
  spoke's API server and `internal/controller/config`, and keep what every mode runs from importing the hub's
  controllers. The versioned API of the spoke's group, and the status of its Collectors, are the only contract between
  them.
- **Each part has a namespace that its admin chooses,** `vexplain-hub`, `vexplain-triage` and `vexplain-system` by
  default, so that the programs that handle text from outside can't read the hub's Secrets, and `vexplain-system` looks
  the same on every cluster. One name for all puts them together, at that cost
  ([0055](../decisions/0055-the-agents-servers-have-a-namespace-of-their-own.md),
  [0056](../decisions/0056-only-the-scanner-reads-secrets-of-other-namespaces.md)).
- **The hub's controllers have a package tree and a role of their own.** Rule, Playbook, Spoke, the engine, the
  workers of each Spoke and the triage controller live apart, with the role `manager-hub`. The spoke's manager runs
  the OperatorConfig controller and the Collector deployer under `manager-role`, and holds no hub rights. Each
  manager deploys the Collectors whose `spec.role` it runs, with one and the same deployer.
- **The hub runs a set of workers per Spoke, while the Spoke is Ready:** the copier, the heartbeat writer, the report
  builder and the Namespace watch of that cluster. A cluster out of reach holds up only its own set, and its records
  go stale once its collectors' grace has passed ([0026](../decisions/0026-workers-per-spoke.md)).
- **The hub connects out; spokes never call the hub.** The hub watches each spoke's evidence, reports, namespaces and
  Collectors, whose status says what each collector declares and whether its streams are alive, and writes each
  spoke's reports. Its credential on a spoke allows exactly that. No spoke holds a credential for the
  hub.
- **The hub decides.** It runs every playbook, so each subject is judged once for the fleet and the engine runs in one
  place.
- **Collectors run where their data is:** stream collectors on each spoke, watching its cluster; operation
  collectors that pull images or query databases on the hub, once for the fleet. The
  [collector API](collector-api.md) settles the details.

When the hub is down, owners still read their reports from their spoke; the reports stop changing until it is back.

## 6. Where the data lives

| Data | Where | Rebuilt from |
|---|---|---|
| Configuration: Collectors, Rules, Playbooks, Spokes, agent settings | CRDs | Git, as any configuration |
| A spoke's own evidence | spoke API server | the spoke's collectors, which send a full snapshot when they start |
| The last pod of each CronJob | a file on the volume of the `workloads` collector | the cluster's pods, as they run |
| A spoke's reports | spoke API server | the hub, which writes them again |
| Copies of every spoke's evidence, and the evidence the hub produces (scans, SBOMs) | hub API server | the spokes, and scanning again |
| What each cluster's collectors declare, and whether they are available: in each Collector's status, and on the hub as `CollectorHeartbeat`s | Collector CRDs; hub API server | each cluster's manager asking its collectors |
| The hub's token for each cluster | a Secret in the hub's namespace, which the cluster's Spoke owns | a remote cluster's admin; for the hub's own cluster, its TokenRequest API |
| Results | hub API server | running the playbooks again |
| The rows of the [fleet view](fleet-view.md) | hub API server, a file of their own | the hub's evidence |
| Investigations, Assessments, Verdicts | CRDs | can't be rebuilt without model calls and reviews |
| The agent's ledger | hub API server, kept store | can't be rebuilt |

- **The data plane can be wiped without touching the triage plane.** A case is keyed by playbook, subject and finding,
  such as an image digest and a CVE, so after a rebuild the same keys come back and the triage plane's records attach
  to them again. A verdict stays fresh while the evidence it was judged on is unchanged, so a rebuild costs model
  calls only where the evidence really changed.
- **Whatever the triage plane cites lives with the triage plane,** including the agent's whole tool outputs.

## 7. How a change becomes a report

```mermaid
sequenceDiagram
  participant Col as Collector (spoke)
  participant SA as Spoke API server
  participant Hub as Hub controller and engine
  participant HA as Hub API server
  Col->>SA: evidence about a subject
  Hub->>SA: watch evidence
  Hub->>HA: copy, then run operation collectors (scan)
  Hub->>Hub: run each matching playbook for the subject
  Hub->>HA: store the results
  Hub->>SA: rewrite the report of each touched resource
```

A run covers one subject, such as one image, and every resource it touches. Once the run's results are stored, the
report builder rebuilds the report of each touched resource whole from all of that resource's results, and writes it
only when it changed. The [data plane](data-plane.md) designs the run and the reports.

## 8. API groups

All under `vexplain.bedag.ch`:

| Group | Served by | Holds |
|---|---|---|
| `config` | CRDs | Admin-owned configuration: Collectors, Rules, Playbooks, Spokes; the agent's settings |
| `triage` | CRDs | The triage plane's records |
| `cluster` | each spoke API server | `SpokeEvidence` of that cluster; `ResourceReport` and `ClusterResourceReport` |
| `fleet` | the hub API server | The fleet's `HubEvidence`, `EvidenceRow`, `Result`, `LedgerEntry` and `CollectorHeartbeat` |

- **No resource name is served by two groups** ([decision 0023](../decisions/0023-names-say-whose-server.md)), of
  vexplain's or of a project that clusters commonly run beside it, such as OpenReports' `reports`. A resource's name
  is its kind's, lowercased and in the plural, as the Kubernetes API conventions have it, so the kinds say whose
  server holds them: `spokeevidences` (short `sev`), `hubevidences` (`hev`), `resourcereports` (`rr`) and
  `clusterresourcereports` (`crr`). A bare `kubectl get evidence` or `kubectl get report` finds nothing of vexplain's.
- **The groups stay** as they are: they say whose data it is, and the hub's own cluster serves the `cluster` group
  too.
- **What works without the agent is beta,** `v1beta1`, and what exists only for the agent and for decisions is a
  preview, `v1alpha1` ([decision 0049](../decisions/0049-beta-is-what-works-without-the-agent.md)). Each kind has one
  version. The [versions of the APIs](api-versions.md) say which kind is which, and what vexplain promises.

The API rules of the earlier designs stand: kubebuilder markers for CRDs, the generated schema as the contract,
kube-api-linter, open enums instead of booleans, units in field names, `metav1.Condition` with the conditions
`Ready`, `Reconciling` and `Stalled` for kstatus, and CEL validation from the start.

## 9. Safety rules

- **Read-only towards workloads:** get, list and watch only. Never `exec` into pods.
- **Secret values** are never logged, emitted in status, events or metrics, or stored. Secret and environment-variable
  values are never sent to a model.
- **A pass needs proof.** Only a rule whose evidence is present can settle a finding, and missing evidence never
  moves an outcome towards pass.
- **A limit means no verdict:** an error with the reason, never a guess.
- **Proposals move only towards caution on their own.** An agent's proposed fail shows at once; a proposed pass waits
  for a person.

## 10. Approaches

**How it gets built.** The owner chose to build the core layer by layer, with the contracts between the layers written
first: the API types, the storage interface, the collector API and the engine's input and output. One end-to-end test
on kind grows with each layer, with fakes for the layers not built yet. Each layer is one phase with its own plan.

| Approach | Trade-off | |
|---|---|---|
| Layer by layer, contracts first | Clean separation, each layer tested on its own; the end-to-end test catches flaws where layers meet early | **chosen** |
| A walking skeleton first, then widen | The design meets reality earliest; the thin first slice tends to blur the layers | |
| Reshape today's code in place | Keeps things working, which V1 doesn't need, and keeps the couplings this design removes | dropped |

**How the API servers are built.** Both build on `k8s.io/apiserver` directly, with vexplain's own storage in SQL:
SQLite embedded first, PostgreSQL later through the same SQL, tested on both from the first day.

| Option | Trade-off | |
|---|---|---|
| `k8s.io/apiserver` with own SQL storage | What metrics-server, Kyverno's reports-server and Kubescape's storage do; indexes for the fleet view; watch and resource versions are vexplain's to implement | **chosen** |
| `sigs.k8s.io/apiserver-runtime` | Less setup code; no release since 2022, so projects that use it run a fork | |
| Kine under the generic registry | No SQL of our own; objects are opaque blobs, so fleet queries scan | |

## 11. Installing and releasing

- **CI publishes the images** to `ghcr.io/bedag/vexplain/<name>`, one for each of the manager, the API server,
  vexplain-mcp, vexplain-agent, the advisories server and the six built-in collectors. A merge to `main` tags `main`
  and `sha-<short sha>`, unless it changes only documentation; a tag `v*` tags its version, and its release carries the `install.yaml` that names that
  version's images **[call]**. The images are built for amd64 and aren't signed: arm64 and signing with cosign come when
  someone needs them, and nothing changes for those who pull the images now.
- **Placement is the installer's,** as with any operator, in three places: a patch of the install places vexplain's
  own Deployments; the `default` CollectorRuntimeConfig, or the one a Collector names, places each collector's
  Deployment; the scanner's `scanPod` setting places its scan Jobs. vexplain ships no node selector, since a node pool's
  label is the platform's own.
- **Three installs** ([0012](../decisions/0012-hub-and-spoke.md)): `config/default` on the hub's cluster, with both
  managers and the Spoke of the hub's own cluster, under the cluster's name, which an admin who changes it patches in
  the OperatorConfig and the Spoke alike; `config/spoke` on every other cluster; `config/hub` alone for a hub that
  doesn't watch its own cluster. Each part's namespace is its admin's to choose. `config/default` and `config/hub` have
  the agent's servers. Uninstalling deletes the Spokes before the managers, since a Spoke's finalizer needs the hub's.
- **Until version 1 no install is upgraded:** it is removed and the newer release is installed, the same one on every
  cluster ([the versions of the APIs](api-versions.md), section 9). From then on an upgrade has to work, and section 10
  there says how one goes.
- **Every sample rule and playbook turns Ready on a plain install:** they read only evidence that the built-in
  collectors make. The other samples, such as a Spoke or a ModelConfig, are examples to fill in with an admin's own
  endpoints and keys.

## 12. What comes next

| Design | Covers |
|---|---|
| [Data plane](data-plane.md) | Evidence, rules, playbooks, the engine, results, reports, the API servers |
| [Collector API](collector-api.md) | The collector contract: the package, streams, operations, schedules, feeds, the record, kinds and the catalog |
| [Triage plane](triage-plane.md) | Investigations, Cases, Assessments, Verdicts, `vexplain-mcp`, A2A runners and review |
| [Remote spokes](remote-spokes.md) | Phase 6: every cluster as a Spoke, the hub's workers per Spoke, a cluster out of reach, the two Deployments and the installs |
| [Fleet view](fleet-view.md) | The fleet's evidence as rows, who may read which type, the cache behind the rows, and the labels that find a vulnerability's results |
| [What needs action now](needs-action.md) | How soon to act on a finding, how a rule says so, and the label that dashboards, alerts and the agent read |
| [Metrics and alerts](metrics.md) | Phase 8: the counts and times that each part tells Prometheus, and the alerts that say when the picture can't be trusted |
| [The SOC's casework](soc-casework.md) | How an analyst signs in to `vexplain-mcp`, looks a vulnerability up, starts Investigations and decides, with an agent of their own |
| [Casework after the analyst trial](casework-after-trial.md) | What an analyst's agent may read, what `vexplain-mcp`'s lookups answer, and the check that keeps a withheld field out of what rules write |
| [The bound on a list](list-bound.md) | How the API servers answer a list, a page or one without a limit, so that no client takes a server past its memory |
| [The SOC's dashboards](dashboards.md) | What the SOC looks up in Grafana, and how Grafana reads the hub with each person's own token |
| [The versions of the APIs](api-versions.md) | Which kinds are beta and what vexplain promises for them, the names of the evidence types, and how a cluster gets a newer release before version 1 |
| [The view for namespace users](namespace-view.md) | How a team finds what needs action in its reports with kubectl, the label and the columns that say how urgent a report is, and the namespace label on results that the SOC's dashboards narrow by |
| [A finding that vanishes](vanished-findings.md) | The line in the hub's log when a finding goes although its image still runs |
| [Who can read which Secrets](secrets.md) | The namespace of `vexplain-mcp`, `vexplain-agent` and the advisories server, who may read the Secrets of other namespaces, and who gives a collector its permissions |
