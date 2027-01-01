# vexplain

Platforms collect far more security data than anyone can read, and little of it says where the real issues are.
vexplain is a Kubernetes framework that turns that data into short, explained verdicts about the resources of a fleet
of clusters. It has two planes, joined by the playbook:

- the data plane: collectors deliver evidence, rules judge it deterministically, and playbooks turn the results into a
  report per resource
- the triage plane: an LLM agent investigates what the rules leave open, and people review what it proposes

The first use case is container CVEs. Neither it nor any other is built into the core: each is collectors, rules and a
playbook. The [architecture](docs/design/architecture.md) has the whole picture.

## Status

The kinds that work without the agent are beta, `v1beta1`, and so is the collector API. The agent and its kinds are a
preview, `v1alpha1` ([what vexplain promises](docs/design/api-versions.md#4-what-vexplain-promises)).

V1 is built layer by layer. Phase 1 laid the contracts: the `config` kinds, the Go types of the `cluster` and `fleet`
API groups, the storage contract of the API servers, and an end-to-end harness on kind. Phase 2 added the aggregated API
servers: the spoke's serves `cluster.vexplain.bedag.ch` in every cluster, and the hub's `fleet.vexplain.bedag.ch`. Both
keep their objects in SQLite on a volume claim, with certificates from vexplain's own authority. A request may carry up
to 32 MiB on the spoke's server and 50 MiB on the hub's, as their memory allows (`--max-request-bytes`), and so may a
stored object. The groups offer no protobuf, so clients that ask for it get JSON. Phase 4 added rules, playbooks and the
engine. The hub runs each playbook once per subject over the evidence in its API server and stores the results there,
readable with `kubectl get results.fleet.vexplain.bedag.ch -l fleet.vexplain.bedag.ch/playbook=<name>`, and, to find
everything decided about one vulnerability, with `-l finding.vexplain.bedag.ch/vulnerabilityID=<CVE>`. The results about
one namespace's resources are found with `-l fleet.vexplain.bedag.ch/namespace=<namespace>`; a result about a
cluster-scoped resource has no such label.

What can't wait carries the label `fleet.vexplain.bedag.ch/needs-action`, as `Immediate` or `OutOfCycle`:
`kubectl get results -l fleet.vexplain.bedag.ch/needs-action=Immediate`. The findings of a playbook that isn't Ready
aren't on it.

Phase 5 added the reports. The hub keeps a `ResourceReport` per resource in the resource's namespace, readable by the
namespace's viewers with `kubectl get resourcereports -n <namespace>`, and a `ClusterResourceReport` per
cluster-scoped resource for admins and the SOC. Each lists the resource's results with a summary that counts them.
kubectl shows each report's resource, its step and its counts, as KIND, RESOURCE, URGENCY, FAILED, OPEN (what no rule
settled yet), NOT CHECKED and AGE, and with `-o wide` also PASSED and SKIPPED. An owner finds the report of one resource
by the resource's kind and name:

```sh
kubectl get resourcereports -n team-a --field-selector scope.kind=Deployment,scope.name=shop
```

Each report, a `ClusterResourceReport` too, carries the most urgent step of its results as the label
`cluster.vexplain.bedag.ch/urgency`, so a namespace's viewers list the reports that need action by it. A result that
passed or was skipped doesn't count, and a report without a step has no label.

```sh
kubectl get resourcereports -n team-a -l 'cluster.vexplain.bedag.ch/urgency in (Immediate,OutOfCycle)'
```

A report whose checks couldn't run may have no step, as while a playbook isn't Ready or when an image couldn't be
scanned, so an empty list alone isn't an all-clear: look at NOT CHECKED and OPEN in the whole list too.

Each kind's name says whose server holds it, so `kubectl get evidence` or `kubectl get report` finds nothing of vexplain's. A report that would be too large
for the spoke keeps the most cautious results, failures first, and its summary still counts every result. The hub
writes each cluster's reports into that cluster. It needs Kubernetes 1.34 or later: from 1.34 the garbage collector
never deletes a result that the engine has just given to a re-created playbook.

Phase 3 moved the collectors to the collector API, `vexplain.collector.v1beta1`, and they deliver the evidence now.
vexplain checks each record that a collector delivers against what the collector declared, and writes it into the
spoke API server of the collector's cluster. The hub copies every cluster's records into the hub API server, and asks
the collectors' operations there, such as the scan of an image. The catalog of what the collectors declare, which the
engine and the Playbook controller read, comes from the collectors' heartbeats: each Collector's status, which the hub
keeps as a `CollectorHeartbeat`, and which turns unavailable once the collector is out of reach, its records stale
with it. The install ships six collectors: workloads, network-reach and config-secrets in each cluster, and the
scanner, vulnerabilities and triage on the hub.
kubectl lists each record with its type, subject, source, coverage and age:

```sh
kubectl get spokeevidences -l cluster.vexplain.bedag.ch/source=workloads
```

On the hub, `hubevidences` holds the fleet's evidence, with each record's cluster. [How to write a collector](docs/collectors.md) describes the
contract and the built-in collectors.

- The manager runs in one of two modes, `Hub` or `Spoke`, which its `--mode` names; there is no default. In both it
  runs the controller of `Collector`, which reads `CollectorRuntimeConfig`, and the collectors' streams, for the
  Collectors of its own role, with the role `manager-role`. In `Spoke` it also runs the controller of `OperatorConfig`.
  In `Hub` it also runs the controllers of `Spoke`, `Rule`, `Playbook` and `AgentProfile`, the workers of each Spoke,
  the engine, the collectors' operations and the triage controller, with the role `manager-hub` besides.
  `manager-role` grants nothing on the `fleet` and `triage` groups, nor on Rules, Playbooks, Spokes, ModelConfigs and
  AgentProfiles, and gets and patches the APIServices `v1alpha1.cluster.vexplain.bedag.ch` and
  `v1beta1.cluster.vexplain.bedag.ch` alone; `manager-hub` gets and patches `v1alpha1.fleet.vexplain.bedag.ch` and
  `v1beta1.fleet.vexplain.bedag.ch`.
- A `Rule` reports Ready once it compiles, and a `Playbook` once the engine has loaded the hub's evidence and compiled
  it.

Phase 6 added remote spokes. Every cluster, the hub's own included, runs a spoke: a manager in the mode `Spoke`, which
deploys the cluster's Collectors of the role `Spoke`, and the spoke API server. The hub runs a manager in the mode
`Hub`, with the hub API server, the Collectors of the role `Hub`, the engine and the triage plane. The hub has a `Spoke`
for each cluster, named after it, and reaches the cluster only through its kube-apiserver, with the token of the
ServiceAccount `vexplain-hub` there, which the hub renews itself. For each Ready Spoke it runs a set of workers, which
copy the cluster's records into the hub, keep its collectors' heartbeats, read its namespaces and write its reports.
The default install puts both managers on one cluster, the hub in `vexplain-hub` and the spoke in `vexplain-system`,
with the Spoke `local` of that cluster:

```sh
kubectl get spokes
```

A cluster out of reach keeps its reports and its results, and its records go stale, so the findings that rest on them
are held open, never passed. [Remote spokes](docs/remote-spokes.md) walks through installing, adding a cluster and
removing one.

Phase 7 added the triage plane. A playbook with a `triage` section sends the findings that its rules leave open to an
agent, once an Investigation selects them. The agent works through `vexplain-mcp`, which gives it the case, reads
evidence and calls tools for it, records everything in a ledger of the hub API server and checks every proposal. Its
run ends in an `Assessment`: a proposal with its reasons, or no verdict. A proposed fail counts at once, and a pass waits
until a person decides with a `Verdict`, for one Assessment or for thousands:

```sh
kubectl get assessments -l triage.vexplain.bedag.ch/outcome=Pass
kubectl get verdicts
```

The triage plane runs on the hub, in the default and the hub install: `vexplain-mcp`, `vexplain-agent`, which drives a
model that speaks the OpenAI API, and an advisories server. It needs a `ModelConfig` and the API key in a Secret, and
spends tokens only for an Investigation. [Running the triage plane](docs/triage.md) walks through it.

What the triage plane decides reaches the reports as evidence: the triage collector delivers the cases about each
subject, and a playbook's triage rule reads them, as the sample playbook `container-cves` does. A report then shows
each finding decided, by a person or by an agent's fail that counts at once, awaiting a person's review, being
investigated, or without a verdict. The agent doesn't learn from earlier decisions yet. An analyst's own agent can look
a vulnerability up and see the state of its cases, and what the answer can't tell
([Look a vulnerability up](docs/triage.md#look-a-vulnerability-up)). Where a playbook leaves its cases to people, it
also takes a case and works it as vexplain's agent would, with no model of the site's
([Work cases with your own agent](docs/triage.md#work-cases-with-your-own-agent)).

Phase 8 added metrics and alerts: every part tells Prometheus how current its picture is, what the results count and what
the agent spends, and the hub's alerts say when the picture can't be trusted. [Metrics](docs/metrics.md) says what to do
when each fires.

The fleet view shows the hub's evidence as rows. For each evidence type that the caller may read, the overview counts
how many subjects are current, partial, stale and missing:

```sh
kubectl get evidencerows
```

The right to a type is `get` on its row, by the type's name. [The fleet view](docs/fleet-view.md) says what the
overview counts, and who may read which type.

## Installing

CI publishes the eleven images to `ghcr.io/bedag/vexplain/<name>`, for amd64: `manager`, `apiserver`, `mcp`, `agent`,
`advisories`, `workloads`, `scanner`, `vulnerabilities`, `network-reach`, `config-secrets` and `triage`. A push to
`main` tags `main` and `sha-<short sha>`, unless it changes only documentation, and a tag `v*` tags its version. To
install a release, apply the `install.yaml` that the release carries; it names that version's images:

```sh
kubectl apply -f https://github.com/bedag/vexplain/releases/download/<version>/install.yaml
```

**Kubernetes 1.36 for the hub.** From this release on, the hub's cluster needs Kubernetes 1.36 or later. Every install
of the hub holds an admission policy that records who wrote an Investigation or a Verdict, and `vexplain-mcp` writes in
a person's name with a limited right to act for them; both come with 1.36
([let `vexplain-mcp` act for people](docs/triage.md#let-vexplain-mcp-act-for-people)). The spokes' clusters need 1.34
or later, as before.

**Monitoring.** A release also carries `monitoring.yaml`: the ServiceMonitors, the scraper's account and token, and the
alerts, for both parts. Apply it after `install.yaml`, once the Prometheus Operator's CRDs are in the cluster, since
`install.yaml` has to work without them. The namespace of your Prometheus needs the label `metrics=enabled`, or the pods
refuse its scrapes ([metrics](docs/metrics.md)):

```sh
kubectl apply -f https://github.com/bedag/vexplain/releases/download/<version>/monitoring.yaml
```

**Dashboards.** A release also carries the SOC's six dashboards for Grafana, as JSON files such as `needs-action.json`;
[their guide](docs/dashboards.md) connects a Grafana to the hub.

**Upgrading from a release before `v1beta1`.** Read [upgrading](docs/upgrading.md) first: six evidence types have new
names, and the hub goes before the other clusters.

**Upgrading from a release before the renamed kinds.** The API servers keep each object under the name of its
resource, so an install upgraded in place keeps every object of the old resources, SBOM-sized evidence and the old
heartbeat records among them, which no server serves or deletes any more. Once the release is applied, wipe the data
plane: scale each API server's Deployment, `vexplain-spoke-apiserver` and, where the hub runs, `vexplain-hub-apiserver`,
to zero, delete `store.db` with its `-wal` and `-shm` files from its volume claim of the same name, and scale it back
to one. Keep the hub's `kept.db`, which holds the ledger ([what to back up](docs/triage.md#what-to-back-up)). The
collectors and the playbooks fill the stores again. Roles and scripts of your own that name the old resources need the
new names:

| Before | Now |
|---|---|
| `evidences.cluster.vexplain.bedag.ch` | `spokeevidences.cluster.vexplain.bedag.ch` |
| `reports.cluster.vexplain.bedag.ch` | `resourcereports.cluster.vexplain.bedag.ch` |
| `clusterreports.cluster.vexplain.bedag.ch` | `clusterresourcereports.cluster.vexplain.bedag.ch` |
| `evidences.fleet.vexplain.bedag.ch` | `hubevidences.fleet.vexplain.bedag.ch` |

The collectors' heartbeats, records of the type `ch.bedag.vexplain.collector.v1alpha1` before, are
`collectorheartbeats.fleet.vexplain.bedag.ch` on the hub.

**Storage.** Each volume claim of an install takes the cluster's default storage class: 10 GiB for each API server,
20 GiB for the vulnerability database and 1 GiB for the collector `workloads`. Where the cluster has no default class,
name one for all of them in [an overlay](docs/remote-spokes.md#installing-on-one-cluster). Otherwise the claims stay
`Pending`, and the API servers and these two collectors don't start:

```yaml
patches:
- target: {kind: PersistentVolumeClaim}
  patch: |-
    - op: add
      path: /spec/storageClassName
      value: <class>
```

If you applied the install already, apply the overlay over it: a claim without a class takes one later. One that names
a class which doesn't exist has to be deleted first, since a class can't be changed.

**Placement.** The installer places vexplain's pods, in three places. A patch of the install places vexplain's own
Deployments. The `default` CollectorRuntimeConfig, or the one a Collector names, places each collector's Deployment.
The collectors `workloads` and `vulnerabilities` each name one of their own, so what you set in `default`, such as a
node pool or a proxy, you set there too. kustomize replaces a list in it, so a patch that lists `containers` has to
repeat what the list holds: for `workloads` the mount of `/state`, without which it keeps nothing across a restart.
The scanner's `scanPod` setting places its scan Jobs. In each, a node selector such as `example.com/pool: services`
puts the pods on the nodes of that pool; vexplain ships none, since a node pool's label is the platform's own.

## Development

You need Go 1.26, docker, kind and kubectl.

```sh
make test                      # unit and envtest tests
make lint                      # golangci-lint and the comment check
make test-postgres             # the SQL store's and the API server's tests against a throwaway PostgreSQL in docker
make test-e2e                  # end-to-end tests on two kind clusters of their own
make deploy IMG=<image> APISERVER_IMG=<image>   # deploy vexplain to the current cluster
```

The default install runs both API servers, the hub install the hub's, and the spoke install the spoke's. Each has a
volume claim of 10 GiB. `make undeploy` removes the Investigations and the Assessments first, then the Spokes, the
Collectors and the APIServices, and then the rest. It deletes people's work for good:
[uninstalling](docs/remote-spokes.md#uninstalling) says what, and what to back up.

`make deploy` also deploys the six built-in Collectors, under their default image names such as `scanner:latest`
unless the `*_IMG` variables name others, and the vulnerabilities collector's database: a volume claim of 20 GiB, which
the collector fills by download and updates every six hours. The `workloads` collector gets a volume claim of 1 GiB for
the file in which it keeps the last pod of each CronJob.

The default and hub installs also deploy the triage plane's `vexplain-mcp`, `vexplain-agent` and advisories server, under
`mcp:latest`, `agent:latest` and `advisories:latest` unless `MCP_IMG`, `AGENT_IMG` and `ADVISORIES_IMG` name others.

`make test-e2e` runs on two kind clusters of its own, the hub's `vexplain-test-e2e` and a remote one,
`vexplain-test-e2e-b`, each with its own kubeconfig, `bin/kind-e2e.kubeconfig` and `bin/kind-e2e-b.kubeconfig`, and a
local registry, `vexplain-e2e-registry` on `127.0.0.1:5001`. A passing run deletes the clusters, the kubeconfigs and the
registry, and `make cleanup-test-e2e` deletes them after a failing one. `KIND_CLUSTER` and `E2E_KUBECONFIG` name another
cluster and kubeconfig, to run a second checkout's suite beside this one, and the remote cluster's names follow them
with `-b`. Run `make help` for every target.

## Documentation

- [Architecture](docs/design/architecture.md) and the [data plane](docs/design/data-plane.md)
- [The versions of the APIs](docs/design/api-versions.md): what you may rely on
- [How to write a collector](docs/collectors.md), on the [collector API](docs/design/collector-api.md)
- [Running the triage plane](docs/triage.md), on its [design](docs/design/triage-plane.md)
- [Remote spokes](docs/remote-spokes.md), for admins who add clusters, on its [design](docs/design/remote-spokes.md)
- [Upgrading](docs/upgrading.md), for admins who move an install to a newer release
- [Metrics](docs/metrics.md), for admins who scrape vexplain, on its [design](docs/design/metrics.md)
- [The fleet view](docs/fleet-view.md), for the SOC and the admins who give rights to evidence, on its
  [design](docs/design/fleet-view.md)
- [The SOC's dashboards](docs/dashboards.md), for admins who connect Grafana, on its [design](docs/design/dashboards.md)
- [Decision records](docs/decisions/README.md)
- [Implementation plans](docs/plans/), one per phase
- [AGENTS.md](AGENTS.md), the conventions for contributors and coding agents

## License

Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
