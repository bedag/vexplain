# vexplain: architecture

- **Status:** approved by the owner on 2026-11-27. It replaces the earlier designs as the source of truth for V1.
- **Covers:** what vexplain is, its two planes, its parts, where they run and where their data lives. The
  [data plane](data-plane.md) designs the core in detail, and the [collector API](collector-api.md) the contract
  between collectors and vexplain. The [triage plane](triage-plane.md) has a design of its own, a draft until the
  owner approves it; metrics follow.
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
cases, observables and analyzers are the closest open model of it; OASIS CACAO is the standard for security
playbooks, to be read when the triage plane is designed.

## 4. Parts

| Part | Plane | Runs on | Does |
|---|---|---|---|
| Collectors | data | spokes or hub | Packages called over gRPC that deliver evidence, which vexplain writes; they offer no tools to the agent. Stream collectors watch a cluster; operation collectors are asked for one subject, such as an image to scan |
| Spoke controller | data | every cluster | Runs its cluster's collectors and keeps their evidence in the spoke API server |
| Spoke API server | data | every cluster | Serves that cluster's evidence and its reports (`cluster.vexplain.bedag.ch`) |
| Hub controller | data | hub | Copies each spoke's evidence, runs operation collectors such as the scanner, runs the engine, writes reports into each spoke |
| Engine | data | hub, in the hub controller | Runs each playbook once per subject and stores the results |
| Report builder | data | hub, in the hub controller | Rebuilds the report of each resource whose results changed, and writes it into the resource's cluster |
| Hub API server | data | hub | Serves the fleet's evidence, the results and the fleet view (`fleet.vexplain.bedag.ch`) |
| Triage controller | triage | hub | Selects the open findings that an Investigation asks for, hands each case to an agent runner, and keeps Assessments and Verdicts |
| `vexplain-mcp` | triage | hub | Serves the agent's tools: reads the fleet's evidence, records every call in the ledger, and checks each proposed verdict |
| Agent runner | triage | hub, or the user's own | Runs the model's loop on one case: the built-in `vexplain-agent`, or an external runner such as kagent |
| Verdict collector | triage | hub, in the manager | Delivers the active verdicts about each subject as evidence, which the playbooks' rules read |

The spoke and hub API servers are one binary in two modes. Both are Kubernetes aggregated API servers: kubectl, RBAC
and watch work as for any resource, while their data stays out of etcd.

The controllers only the hub runs, which are Rule, Playbook, Spoke, the engine and the report builder, have a package
tree and a role of their own, `manager-hub`; section 5 says why.

## 5. Where it runs: hub and spokes

```mermaid
flowchart TB
  subgraph hubcluster[Hub cluster]
    HC[Hub controller and engine] --> HA[(Hub API server)]
    SC0[Spoke controller] --> SA0[(Spoke API server)]
    HC -->|pull evidence, write reports| SA0
  end
  subgraph remote[Remote cluster]
    SC1[Spoke controller] --> SA1[(Spoke API server)]
  end
  HC -->|pull evidence, write reports| SA1
```

The diagram shows the target, which phase 6 builds. Until then the hub pulls evidence from no spoke, writes its own
cluster's reports from the manager, as the bullet on the manager's credential says, and writes none into a remote
cluster.

- **Every cluster runs a spoke,** the hub's own cluster included. The hub reaches each cluster's spoke the same way:
  through that cluster's Kubernetes API, with the same client and the same credential. Red Hat ACM's `local-cluster`
  and RHACS's secured cluster beside Central work the same way. This is the target; it lands in phase 6, and the bullet
  on the manager's credential says what holds until then.
- **Hub and spoke are separate controllers,** each with its own API server and store. Hub code never imports spoke
  code; a lint rule checks it. The versioned API of the spoke's group is the only contract between them. Today they
  are separate packages with separate roles in one manager process by default; in phase 6 they become separate
  Deployments.
- **The hub's controllers have a package tree and a role of their own.** The controllers only the hub runs (Rule,
  Playbook, Spoke, the engine and the report builder) live apart, with the role `manager-hub`. What every mode runs,
  the OperatorConfig controller and the Collector deployer (a hub runs collectors too), keeps the manager's role, so
  a spoke-only manager holds no hub rights but one: until phase 6, the manager's role still grants get and patch on
  the hub's APIService by name, since the code that sets the APIServices' CA bundles runs in every mode and names
  both. In phase 6 they run as two Deployments, and the hub's own cluster becomes a cluster entry like any other, with
  labels of its own **[call]**.
- **The hub connects out; spokes never call the hub.** The hub watches each spoke's evidence, reports and namespaces,
  and writes each spoke's reports. Its credential on a spoke allows exactly that. No spoke holds a credential for the
  hub.
- **Until phase 6 builds remote spokes on this path,** the hub writes its own cluster's reports with the manager's
  credential, whose role `manager-hub` holds the report writes and is bound only by the installs that run the hub, not
  by a spoke's, and lists those reports to compare them rather than watching them **[call]**.
- **The hub decides.** It runs every playbook, so each subject is judged once for the fleet and the engine runs in one
  place.
- **Collectors run where their data is:** stream collectors on each spoke, watching its cluster; operation
  collectors that pull images or query databases on the hub, once for the fleet. The [collector API](collector-api.md)
  settles the details.

When the hub is down, owners still read their reports from their spoke; the reports stop changing until it is back.

## 6. Where the data lives

| Data | Where | Rebuilt from |
|---|---|---|
| Configuration: Collectors, Rules, Playbooks, Spokes, agent settings | CRDs | Git, as any configuration |
| A spoke's own evidence | spoke API server | the spoke's collectors, which send a full snapshot when they start |
| A spoke's reports | spoke API server | the hub, which writes them again |
| Copies of every spoke's evidence, and the evidence the hub produces (scans, SBOMs) | hub API server | the spokes, and scanning again |
| Results and the fleet view | hub API server | running the playbooks again |
| Investigations, Assessments, Verdicts | CRDs, in the triage plane | can't be rebuilt without model calls and reviews |
| The agent's ledgers, the state of running cases | the triage plane's own database, `vexplain_triage`, on the hub's database server | can't be rebuilt without model calls |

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
| `cluster` | each spoke API server | `Evidence` of that cluster; `Report` and `ClusterReport` **[call]** |
| `fleet` | the hub API server | The fleet's `Evidence`, `Result`, and the fleet view **[call]** |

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

## 11. What comes next

| Design | Covers |
|---|---|
| [Data plane](data-plane.md) | Evidence, rules, playbooks, the engine, results, reports, the API servers |
| [Collector API](collector-api.md) | The collector contract: the package, streams, operations, schedules, feeds, the record, kinds and the catalog |
| [Triage plane](triage-plane.md) | Investigations, Cases, Assessments, Verdicts, `vexplain-mcp`, A2A runners and review |
| Metrics | What the fleet's metrics count, once the fleet view exists |
