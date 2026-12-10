# 0023 Each kind of vexplain's API servers has a name of its own

- **Status:** Accepted on 2026-12-10, from the owner's data-plane design session.
- **Design:** [architecture](../design/architecture.md), section 8; [data plane](../design/data-plane.md), sections 2.1,
  7.1 and 8.1.

## Decision

- **No resource name is served by two groups,** of vexplain's or of a project that clusters commonly run beside it. A
  bare `kubectl get evidence` or `kubectl get report` resolves to nothing of vexplain's.
- **Resources follow the Kubernetes convention:** a resource's name is its kind's, lowercased and in the plural. So the
  kinds themselves say whose server holds them:

  | Group | Kind | Resource | Short name |
  |---|---|---|---|
  | `cluster` | `SpokeEvidence` | `spokeevidences` | `sev` |
  | `fleet` | `HubEvidence` | `hubevidences` | `hev` |
  | `cluster` | `ResourceReport` | `resourcereports` | `rr` |
  | `cluster` | `ClusterResourceReport` | `clusterresourcereports` | `crr` |

- **The groups stay:** `cluster` and `fleet` say whose data it is, and the hub's own cluster runs a spoke API server
  too.
- **Nothing a rule or a collector names changes:** evidence types, record fields, rule inputs and labels stay. The
  ledger's entry kind `Evidence` is a kind of ledger entry, not an API kind, and stays too.

## Consequences

- People type `kubectl get spokeevidences` on any cluster, `kubectl get hubevidences` on the hub and `kubectl get
  resourcereports -n team-a` in their namespace, and never land on another group's kind.
- The reports keep OpenReports' shape but no longer its kinds ([0010](0010-one-report-per-resource.md)): a move to
  OpenReports changes the group and the kind.
- `Result`, `LedgerEntry` and `CollectorHeartbeat`, which only the hub serves, are unique already.
- The Go types, the OpenAPI definitions, the roles and the docs are renamed. V1 isn't released and the data plane is
  rebuilt from its sources, so nothing stored is migrated.

**Considered:**

- Short names alone: a bare `evidence` would still resolve, to whichever group discovery ranks first.
- New resource names over the old kinds, such as `spokeevidences` holding the kind `Evidence`: the resource and the
  kind would disagree, as metrics-server's do.
- `clusterevidences` and `fleetevidences`, after the groups: in Kubernetes a `Cluster` prefix means cluster-scoped, and
  both kinds of evidence are.

**Precedents:** the Kubernetes API conventions make a resource's name its kind's in the plural, and tools rely on it.
metrics-server's `pods.metrics.k8s.io`, which holds the kind `PodMetrics`, shows how a mismatch confuses. Kubernetes
prefixes a cluster-scoped twin with `Cluster` (Role and ClusterRole), as `ClusterResourceReport` does.
