# 0012 Hub and spoke are separate everywhere; the hub connects to each spoke

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [architecture](../design/architecture.md), section 5.

## Decision

- **Every cluster runs a spoke,** the hub's own included, and the hub reaches each the same way: through the cluster's
  Kubernetes API, with the same client and credential.
- **Hub and spoke are separate controllers and Deployments,** each with its own API server and store. Hub code never
  imports spoke code, and a lint rule checks it. The spoke's versioned API is the only contract between them.
- **The hub connects out; spokes never call the hub.** The hub watches each spoke's evidence, reports and namespaces,
  and writes its reports; its credential on a spoke allows that and the renewal of its own token, nothing else.

## Consequences

- One path for every cluster, so no second renderer for remote clusters.
- The hub holds write access to the spokes' reports.

**Precedents:** Red Hat ACM's `local-cluster` and RHACS's secured cluster beside Central treat the hub's cluster like
any other; Argo CD, Karmada's push mode and Cluster API connect from the center to each cluster.
