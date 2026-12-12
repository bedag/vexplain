# 0022 Each cluster's Collectors answer in their status; the hub alone keeps CollectorHeartbeats

- **Status:** Accepted on 2026-12-10, from the owner's data-plane design session; the two managers' writes and the
  remote clusters' heartbeats added on 2026-12-11, from the owner's remote-spokes design session.
- **Design:** [collector API](../design/collector-api.md), sections 7 and 11; [data plane](../design/data-plane.md),
  section 6.7.

## Decision

- **A Collector's status is its cluster's answer:** what the collector declares, its types' schemas included, and the
  state of each of its streams: `streams`, one entry per role, with `state`, `since` and `renewTime`. The manager of
  the Collector's cluster asks the collector and writes the answer: each stream worker renews its role once a minute,
  as a kubelet renewed its Node's status before Lease, and reports it, as the runtimes report what they refused; the
  deployer, the status's only writer, writes it at its next check: the deployer of the manager that runs the
  Collector's role ([0012](0012-hub-and-spoke.md)).
- **The hub reads each cluster's Collectors,** through that cluster's Kubernetes API, as it reads its evidence and
  namespaces, and never writes them.
- **The hub alone holds `CollectorHeartbeat`s,** in the `fleet` group of the hub API server: one per cluster and
  Collector, written only by the hub from what it read. The engine's catalog and vexplain-mcp read the declarations
  and the heartbeats there, and nowhere else.
- **A role's stream is available** while its `renewTime` is younger than the Collector's grace, on the hub's clock.
  While it isn't, that collector's records from that cluster count as **stale**. "Available" is the word for a
  collector, "stale" the word for records.
- **The reserved evidence type `ch.bedag.vexplain.collector.v1alpha1` goes,** and with it every place that kept it
  apart from real evidence.
- **Each Collector has one heartbeat writer on the hub:** the hub's manager itself for the Collectors it deploys,
  and a Spoke's workers, while that Spoke is Ready, for its cluster's Spoke-role Collectors
  ([0026](0026-workers-per-spoke.md)). Both run one and the same writer, given a client and a role.
- **Phase 6 summarises each cluster's heartbeats on its Spoke:** the condition `CollectorsAvailable`, with the reason
  `Available`, `Unavailable`, `Unknown` or `None`, the count `availableCollectors`, such as `3/4`, and a line per
  collector.

## Consequences

- No heartbeat sits among evidence: the copier, the hub's record workers, the operations runtime, the agent's evidence
  reader and the SDK's check of reserved types lose their special case.
- vexplain-mcp reads one more kind of the hub API server, and holds no right on any spoke.
- The hub's credential on a spoke gains get, list and watch on Collectors ([0012](0012-hub-and-spoke.md)).
- etcd takes one status patch per Collector and role a minute on each cluster; the hub API server one write per
  Collector and cluster a minute.
- When a cluster's manager dies, its Collectors keep their last status; their `renewTime` ages, and the hub's
  heartbeats turn unavailable once it passes the grace.
- Deleting a Collector deletes its heartbeat, and takes its declaration out of the catalog.

**Considered:**

- Evidence of a reserved type, as before: it worked, but five places had to keep it apart from real evidence, and it
  crowded the evidence listing.
- A `CollectorHeartbeat` on every cluster, in the `cluster` group: the hub would copy it like evidence, but each
  cluster's admins would find what a collector declares in two objects.
- The Collector's status alone, read by everything that needs it: vexplain-mcp would then need a credential on every
  spoke.
- The hub asking each spoke live, which asks its collectors: a new endpoint on every spoke, reachable only through an
  aggregated API or `services/proxy`, polled where a watch already tells the hub of every change.
- A Kubernetes Lease for liveness: two objects to read, for a scale that Lease was made for and vexplain doesn't have.

**Precedents:** the kubelet answers the control plane through its Node's status, and renewed it as a heartbeat before
Lease took that over for thousands of nodes renewing every 10 seconds. Red Hat ACM keeps a `ManagedClusterAddOn` on the hub for each cluster and
add-on, and reports its health there as `Available`; Karmada's control plane writes each member's health into that
member's `Cluster` object. Prometheus marks a target's series stale once its scrapes stop.
