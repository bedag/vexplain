# 0012 Hub and spoke are separate everywhere; the hub connects to each spoke

- **Status:** Accepted on 2026-11-27, from the owner's design session; the hub reads the spokes' Collectors since
  2026-12-10 ([0022](0022-collector-status-and-hub-heartbeats.md)).
- **Design:** [architecture](../design/architecture.md), section 5.

## Decision

- **Every cluster runs a spoke,** the hub's own included, and the hub reaches each the same way: through the cluster's
  Kubernetes API, with the same client and credential. Until phase 6, the consequences below say what holds.
- **Hub and spoke are separate controllers,** each with its own API server and store, and in phase 6 separate
  Deployments. Hub code never imports spoke code, and a lint rule checks it. vexplain's versioned APIs are the only
  contract between them: the spoke's `cluster` group, and the status of the spoke's Collectors, which the hub reads
  and never writes.
- **The hub's controllers have a package tree and a role of their own.** Rule, Playbook, Spoke, the engine and the
  report builder run only on the hub, under the role `manager-hub`. What every mode runs, the OperatorConfig
  controller and the Collector deployer, keeps the manager's role, so a spoke-only manager holds no hub rights but one:
  until phase 6, the manager's role still grants get and patch on both APIServices, the spoke's and the hub's, by
  name. In phase 6 they run as
  two Deployments, and the hub's own cluster becomes a cluster entry like any other, as Red Hat ACM's `local-cluster`,
  with labels of its own.
- **The hub connects out; spokes never call the hub.** The hub watches each spoke's evidence, reports, namespaces and
  Collectors, and writes its reports; its credential on a spoke allows that and the renewal of its own token, nothing
  else.

## Consequences

- One path for every cluster, so no second renderer for remote clusters.
- The hub holds write access to the spokes' reports.
- Until remote spokes are built on this path, the hub writes its own cluster's reports with the manager's credential,
  whose role `manager-hub` holds the report writes and is bound only by the installs that run the hub, and lists those
  reports to compare them rather than watching them.

**Precedents:** Red Hat ACM's `local-cluster` and RHACS's secured cluster beside Central treat the hub's cluster like
any other; Argo CD, Karmada's push mode and Cluster API connect from the center to each cluster.
