# 0012 Hub and spoke are separate everywhere; the hub connects to each spoke

- **Status:** Accepted on 2026-11-27, from the owner's design session; the hub reads the spokes' Collectors since
  2026-12-10 ([0022](0022-collector-status-and-hub-heartbeats.md)); the two Deployments, their namespaces and the hub's
  own cluster as a Spoke rewritten on 2026-12-11, from the owner's remote-spokes design session; a third namespace, for
  the agent's servers, since 2026-12-30 ([0055](../decisions/0055-the-agents-servers-have-a-namespace-of-their-own.md)).
- **Design:** [architecture](../design/architecture.md), sections 5 and 11.

## Decision

- **Every cluster runs a spoke,** the hub's own included, and the hub reaches each the same way: through the cluster's
  Kubernetes API, with that cluster's Spoke and credential ([0024](0024-reach-through-kube-apiserver.md),
  [0025](0025-a-spoke-for-every-cluster.md)).
- **Hub and spoke are separate controllers, in two Deployments,** each with its own API server and store. The hub's
  manager runs in mode `Hub`, the spoke's in mode `Spoke`, and `HubAndSpoke` goes. Two lint rules check it: the hub's
  controllers import neither the spoke's API server nor `internal/controller/config`, the package that the spoke's
  manager runs, and what every mode runs imports no hub controller. vexplain's versioned APIs are the only contract
  between them: the spoke's `cluster` group, and the status of the spoke's Collectors, which the hub reads and never
  writes.
- **A Collector names the role it runs as on its cluster:** `spec.role`, `Spoke` by default, and immutable. The
  manager that runs that role deploys it and is the only writer of its status and its finalizer: the hub's manager the
  Hub-role Collectors, such as the scanner, the spoke's manager the Spoke-role ones. Both run one and the same
  deployer, given the role it runs. A Collector whose package doesn't declare its role is `WrongRole`; one whose role
  no manager of its cluster runs stays undeployed.
- **Each part has a namespace of its own, which its admin chooses:** `vexplain-hub` for the hub, `vexplain-triage` for
  the agent's servers and `vexplain-system` for the spoke by default, so that `vexplain-system` looks the same on every
  cluster. One name for all puts them in one namespace, where the spoke's manager and the agent's servers can read the
  hub's Secrets.
- **The hub's controllers have a package tree and a role of their own.** Rule, Playbook, Spoke, the engine, the
  workers of each Spoke and the triage controller run only in the hub's manager, under the role `manager-hub`. The
  spoke's manager runs the OperatorConfig controller and its Collector deployer under `manager-role`, and holds no hub
  rights. Each manager sets the CA bundle of its own APIServices only.
- **The hub connects out; spokes never call the hub.** The hub watches each spoke's evidence, reports, namespaces and
  Collectors, and writes its reports; its credential on a spoke allows that and the renewal of its own token, nothing
  else.

## Consequences

- One path for every cluster, so no second renderer and no second path for the hub's own cluster.
- The hub holds write access to the spokes' reports.
- A spoke's manager fails or restarts without the hub's, and the other way round.
- The installs: `config/default` for the hub's cluster, with both managers and the hub's own Spoke; `config/spoke`
  for any other cluster; `config/hub` for a hub that doesn't watch its own cluster.
- Each install ships its Collectors with their role: `config/hub` the scanner and vulnerabilities, `config/spoke` the
  others. A collector that needs both roles on the hub's cluster gets two Collectors.
- An install from before the split is installed again.

**Considered:**

- One manager in `HubAndSpoke`, as before: one failure domain for both, and a manager that holds the hub's rights on
  every cluster that runs the hub.
- Each manager learning a Collector's role from the package it deployed, and withdrawing the ones it doesn't run:
  both managers would deploy every Collector first. A label that the install sets instead of a field: a weaker
  contract that every admin's own Collectors would have to remember.
- Both managers in one namespace by default: the spoke's manager needs a Role on Secrets for its certificates and
  collectors, and RBAC can't narrow that Role to some Secrets, so it would read every cluster's hub token and the
  model keys.

**Precedents:** a field that names the controller in charge, as Ingress's `ingressClassName`, Service's
`loadBalancerClass` and Gateway API's `controllerName` do. Red Hat ACM's `local-cluster` and RHACS's secured cluster
beside Central treat the hub's cluster like any other; Open Cluster Management runs its hub in `open-cluster-management-hub` and its agent for the same cluster in
`open-cluster-management-agent`, a namespace its Klusterlet lets the admin choose; Argo CD, Karmada's push mode and
Cluster API connect from the center to each cluster.
