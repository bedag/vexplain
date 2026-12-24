# 0026 The hub runs a set of workers per Spoke, while the Spoke is Ready

- **Status:** Accepted on 2026-12-11, from the owner's remote-spokes design session; what tells of a worker that is
  stuck rewritten on 2026-12-17, from the owner's design session on metrics; the copier's wait for the heartbeats added
  on 2026-12-24.
- **Design:** [architecture](../design/architecture.md), section 5; [data plane](../design/data-plane.md), sections
  4.1, 6.4, 6.6, 6.7 and 7.2.

## Decision

- **Each Spoke gets its own set of workers in the hub manager:** the copier, which copies the cluster's evidence into
  the hub; the heartbeat writer, which keeps a `CollectorHeartbeat` of each of the cluster's Spoke-role Collectors; the report
  builder, which writes the cluster's reports; and the Namespace watch, which gives the cluster's namespace labels.
  Each set has its own watches, queues and goroutines, and reaches its cluster only through that Spoke's clients
  ([0024](0024-reach-through-kube-apiserver.md)).
- **The copier copies a record once the hub holds the heartbeat of its collector,** with its declaration, and leaves the
  record and its copies as they are until then. Only the heartbeats say which kinds of subject belong to no cluster, and
  a copy under the wrong subject has the hub's operations ask about something that doesn't exist.
- **A set runs only while its Spoke is `Ready`.** A workers controller starts a Spoke's set when it turns Ready, stops
  it when it isn't, for any reason, and starts it again with a renewed token. A stopped set reads and writes nothing
  of its cluster, so its heartbeats stop renewing and its records go stale once each collector's grace has passed: a
  collector is never more available than its cluster. The Spoke's `Ready` stays about reaching the cluster.
- **A Spoke's finalizer cleans up:** the workers controller stops the set, deletes the reports the hub wrote into the
  cluster while it can reach it, then the cluster's copies and heartbeats on the hub, and lets the Spoke go. A sweep
  deletes the copies and Spoke-role heartbeats of any cluster that no Spoke names.
- **Every set writes the hub through the manager's one hub client and connection.** It has no client-side
  limit of its own: the hub API server bounds itself, with its write budget and a 429 with Retry-After, which
  client-go retries, and the hub's kube-apiserver's API Priority and Fairness bounds the rest, also in the burst after
  a restart, when every set compares its copies at once.
- **Each set's queues carry the cluster in their names,** such as `copier-cluster-b`, so that client-go's work-queue
  metrics show a worker that is stuck. The alerts rest on a time instead, at which each cluster's copy was last up to
  date ([0035](0035-counts-and-times-from-each-part.md)).
- **A Spoke's workers write the heartbeats of its cluster's Spoke-role Collectors only.** The hub's manager writes
  those of the Collectors it deploys itself, its Hub-role ones, with the same writer and no Spoke, so that a hub's
  scans never depend on its own cluster's Spoke.
- **While a Spoke isn't Ready, the hub keeps the last namespace labels and API discovery it read of its cluster,** so
  that the cluster's resources keep being judged, on records that are now stale, and their findings are held open
  rather than dropped. A resource the hub knows nothing of, as after the hub's restart, waits, and a run leaves its
  results as they are.

## Consequences

- A slow or unreachable cluster holds up only its own set.
- Watches, cached metadata and goroutines grow with the number of clusters: about a dozen goroutines and three
  watches on each cluster, its connection shared by client-go, and two watches on the hub, filtered by the cluster.
- A cluster that comes back costs one paged list for its copier and one for its report builder; unchanged records
  write nothing.
- A cluster out of reach keeps its results and its reports; the fleet view shows its findings open, naming the
  cluster and since when.
- A Spoke whose credential suddenly reaches another cluster, `IdentityChanged`, stops its set before anything of the
  other cluster is copied or filed under its name.
- A watch that hangs ends within client-go's watch timeout, 5 to 10 minutes, and a dead connection within its HTTP/2
  health check. Nothing in vexplain acts on a worker that a bug wedges, nor on a read that the cluster refuses while its
  Spoke stays Ready: only an alert tells of them ([0036](0036-alerts-on-the-hub.md)).
- Uninstalling deletes the Spokes before the managers, or their finalizers wait for a manager that is gone.

**Considered:**

- One shared set, with a queue keyed by cluster, as Argo CD's application controller shares its queues: the same
  watches per cluster, and a slow cluster holding up the workers of all.
- Clusters spread over several hub replicas, as Argo CD shards its controller: more than V1 needs; the sets per
  cluster can be sharded later.
- `sigs.k8s.io/multicluster-runtime`: alpha, and each release bound to one controller-runtime minor. If it or
  another pattern becomes the CNCF standard, the owner looks at moving to it then; the code isn't shaped for it now.
- For a copy that stops while the cluster stays reachable: a heartbeat time held back to the copy's last progress, or
  a second freshness signal that the engine and vexplain-mcp would read. Both add moving parts for a case that
  client-go's timeouts already end.

**Precedents:** Istio's multicluster controller starts and stops a set of controllers for each remote cluster's
Secret; Cilium's clustermesh runs a watcher per remote cluster; Karmada starts informers per member cluster when it
joins and stops them when it leaves. A kubelet that stops reporting turns its Node NotReady, and the node controller
then marks its pods not ready: a pod is never healthier than its node.
