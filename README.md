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

V1 is built layer by layer. Phase 1 laid the contracts: the `config` kinds, the Go types of the `cluster` and `fleet`
API groups, the storage contract of the API servers, and an end-to-end harness on kind. Phase 2 added the aggregated API
servers: the spoke's serves `cluster.vexplain.bedag.ch` in every cluster, and the hub's `fleet.vexplain.bedag.ch`. Both
keep their objects in SQLite on a volume claim, with certificates from vexplain's own authority. A request may carry up
to 32 MiB on the spoke's server and 50 MiB on the hub's, as their memory allows (`--max-request-bytes`), and so may a
stored object. The groups offer no protobuf, so clients that ask for it get JSON. Phase 4 added rules, playbooks and the
engine. The hub runs each playbook once per subject over the evidence in its API server and stores the results there,
readable with `kubectl get results.fleet.vexplain.bedag.ch -l fleet.vexplain.bedag.ch/playbook=<name>`. The engine
writes results; evidence is still written by hand until collectors move to the new contract.

Phase 5 added the reports. The hub keeps a `Report` per resource in the resource's namespace, readable by the
namespace's viewers with `kubectl get reports.cluster.vexplain.bedag.ch -n <namespace>`, and a `ClusterReport` per
cluster-scoped resource for admins and the SOC. Each lists the resource's results with a summary that counts them. An
owner finds the report of one resource by the resource's kind and name:

```sh
kubectl get reports.cluster.vexplain.bedag.ch -n team-a --field-selector scope.kind=Deployment,scope.name=shop
```

Write the full resource name, since `reports` alone can mean another group's kind. A report that would be too large
for the spoke keeps the most cautious results, failures first, and its summary still counts every result. The hub
writes the reports of its own cluster; remote spokes' come with phase 6. It needs Kubernetes 1.34 or later: from 1.34
the garbage collector never deletes a result that the engine has just given to a re-created playbook.

- In every mode, the manager runs the controllers of `OperatorConfig` and `Collector`, which reads
  `CollectorRuntimeConfig`, with the role `manager-role`. In the modes that run the hub, the default `HubAndSpoke` and
  `Hub`, it also runs the controllers of `Spoke`, `Rule` and `Playbook`, the engine and the report builder, with the
  role `manager-hub`. The default and hub installs bind the manager both roles, and the spoke install only
  `manager-role`, so a spoke's manager holds no hub rights but one: until phase 6, `manager-role` still grants get and
  patch on the hub's APIService, `v1alpha1.fleet.vexplain.bedag.ch`, by name.
- A `Rule` reports Ready once it compiles, and a `Playbook` once the engine has loaded the hub's evidence and compiled
  it.
- The triage plane returns in phase 7. Its code is parked in `_parked/triage`, outside every build, and the manager
  runs no `ModelConfig` and no `AgentProfile` controller until then.
- [`docs/collectors.md`](docs/collectors.md) and [`docs/remote-spokes.md`](docs/remote-spokes.md) describe the system
  as it was before V1, and phases 3 and 6 rewrite them.

## Development

You need Go 1.26, docker, kind and kubectl.

```sh
make test                      # unit and envtest tests
make lint                      # golangci-lint and the comment check
make test-postgres             # the SQL store's and the API server's tests against a throwaway PostgreSQL in docker
make test-e2e                  # end-to-end tests on their own kind cluster
make deploy IMG=<image> APISERVER_IMG=<image>   # deploy vexplain to the current cluster
```

The default and hub installs run both API servers, and the spoke install runs the spoke's. Each has a volume claim of
10 GiB. `make undeploy` removes the APIServices first.

`make deploy` also deploys the five built-in Collectors, under their default image names such as `scanner:latest`
unless the `*_IMG` variables name others, and the vulnerabilities collector's database: a volume claim of 8 GiB, which
the collector fills by download and updates every six hours.

`make test-e2e` uses its own kubeconfig, `bin/kind-e2e.kubeconfig`, and deletes the cluster after a passing run. Run
`make help` for every target.

## Documentation

- [Architecture](docs/design/architecture.md) and the [data plane](docs/design/data-plane.md)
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
