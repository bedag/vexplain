# vexplain: remote spokes

- **Status:** designed in the owner's remote-spokes design session of 2026-12-10 and 2026-12-11; approved by the owner on 2026-12-11; the naming of the hub's own Spoke (section 10) settled by the owner on
  2026-12-11, from the review of the phase 6 plan. Phase 6 built it, by the plan in
  [docs/plans](../plans/2026-12-11-v1-phase6-remote-spokes.md). What tells of a copy that stopped (section 7), from the
  owner's session on [metrics](metrics.md) of 2026-12-17, was approved by the owner that day.
- **Part of:** the [architecture](architecture.md). It brings together what phase 6 builds; the details live in the
  sections it names, which it amends: the architecture's sections 4, 5, 6 and 11, the
  [data plane](data-plane.md)'s sections 4.1, 6.4, 6.6, 6.7, 7.2, 8.3, 9, 10 and 11, and the
  [collector API](collector-api.md)'s sections 4 and 5.
- **Decisions:** [0024](../decisions/0024-reach-through-kube-apiserver.md),
  [0025](../decisions/0025-a-spoke-for-every-cluster.md), [0026](../decisions/0026-workers-per-spoke.md), and the
  rewritten
  [0010](../decisions/0010-one-report-per-resource.md), [0012](../decisions/0012-hub-and-spoke.md) and
  [0022](../decisions/0022-collector-status-and-hub-heartbeats.md).

## 1. In one paragraph

One hub serves many clusters, and treats its own cluster exactly like the others. Every cluster runs a spoke, and has
a `Spoke` on the hub that names it, holds its labels and its credential. The hub reaches each cluster only through
that cluster's kube-apiserver, with a narrow token that it renews itself. For each Ready Spoke it runs a set of
workers: one copies the cluster's evidence into the hub, one keeps its collectors' heartbeats, one writes its reports,
one watches its namespaces. A cluster out of reach stops its workers, and its records go stale, so its findings are
held open, never passed. The hub and the spoke run as two Deployments, in namespaces the admin chooses, and a
first-time adopter applies one install.

## 2. Goals, non-goals, anti-goals

**Goals**

- One path for every cluster, the hub's own included: the same client, credential, workers and reports.
- Resource owners read their reports on their own cluster, with kubectl, while the hub is down too.
- The hub works in its own namespace and reaches the clusters only through their Spokes.
- A first-time adopter applies one install, and adds no token, Secret or Spoke by hand.
- Done means: the owner redoes the V1 deployment with several spokes and checks how they interact.

**Non-goals for phase 6**

- Reaching the spoke API servers directly, sending reports as patches, sharding the hub, a tunnel for clusters that
  allow no connection in, and alerting on the hub's metrics. Each has its trigger in section 12.
- A library for multi-cluster controllers: the code isn't shaped for `multicluster-runtime`; if it or another pattern
  becomes the CNCF standard, the owner looks at moving to it then.

**Anti-goals** (failure even if it works)

- A spoke that holds a credential for the hub.
- A special path for the hub's own cluster.
- A cluster out of reach whose records read as fresh, or whose findings silently drop out.

## 3. What runs where

```mermaid
flowchart TB
  subgraph hubcluster[Hub cluster]
    subgraph hubns[vexplain-hub]
      HM[Hub manager<br/>engine, workers per Spoke,<br/>Hub-role collectors] --> HA[(Hub API server)]
    end
    subgraph triagens[vexplain-triage]
      AG[vexplain-agent]
      MC[vexplain-mcp]
      AD[Advisories server]
    end
    HM -->|cases| AG
    K0[kube-apiserver]
    subgraph sns0[vexplain-system]
      SM0[Spoke manager<br/>Spoke-role collectors] --> SA0[(Spoke API server)]
    end
    HM -->|Spoke cluster-a: inCluster| K0 --> SA0
  end
  subgraph remote[cluster-b]
    K1[kube-apiserver]
    subgraph sns1[vexplain-system]
      SM1[Spoke manager] --> SA1[(Spoke API server)]
    end
    K1 --> SA1
  end
  HM -->|Spoke cluster-b: credentialsSecretRef| K1
```

| | Hub manager | Spoke manager |
|---|---|---|
| Runs on | the hub's cluster | every cluster, the hub's own included |
| Mode | `Hub` | `Spoke` |
| Namespace, by default | `vexplain-hub` | `vexplain-system` |
| API server | `fleet`: `HubEvidence`, `Result`, `CollectorHeartbeat` | `cluster`: `SpokeEvidence`, `ResourceReport` |
| Controllers | Rule, Playbook, Spoke, the workers controller, the engine, triage | OperatorConfig, the Collector deployer |
| Deploys | the Collectors with `spec.role: Hub`, such as the scanner | the Collectors with `spec.role: Spoke`, such as workloads |
| Role | `manager-hub` | `manager-role`, with no hub rights |

`HubAndSpoke` goes: each Deployment runs one mode ([0012](../decisions/0012-hub-and-spoke.md)). Both run the same
Collector deployer, given the role they run; the hub's manager runs the heartbeat writer of each role.

## 4. Reaching a cluster

- **Through its kube-apiserver,** for every call, the `cluster` group's included, which kube-apiserver proxies to the
  spoke API server. The hub's calls show in each cluster's audit log, and API Priority and Fairness shares each
  cluster's API among its callers ([0024](../decisions/0024-reach-through-kube-apiserver.md)).
- **One seam builds a cluster's clients:** one for the Kubernetes kinds (Namespaces, Collectors, the token's renewal)
  and one for the `cluster` group. Through kube-apiserver they are the same.
- **Direct reach later, without a rewrite:** a Service of the spoke API server that the hub reaches, its address in the
  serving certificate, and two optional keys of the Spoke's credential. A test keeps the spoke API server taking a
  bearer token directly.

## 5. The Spoke and its credential

A Spoke is cluster-scoped, named after its cluster, and holds exactly one credential
([0025](../decisions/0025-a-spoke-for-every-cluster.md)).

```yaml
# A remote cluster: its admin gives the first token, in a Secret on the hub.
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Spoke
metadata:
  name: cluster-b
spec:
  labels: {env: prod}
  credentialsSecretRef: {name: cluster-b-credentials}   # server, ca.crt, token
---
# The hub's own cluster: declared by config/default, under the cluster's name (section 10).
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Spoke
metadata:
  name: cluster-a
spec:
  labels: {env: prod}
  inCluster:
    serviceAccountRef: {namespace: vexplain-system, name: vexplain-hub}
```

- **The credential is `vexplain-hub`'s token,** a ServiceAccount in the spoke's namespace that may read what
  [data plane 8.3](data-plane.md#83-what-the-hubs-credential-on-a-spoke-allows) lists and renew its own token. A token
  lives a day; the hub renews it at half its lifetime, into a Secret of its own that the Spoke owns.
- **For the hub's own cluster,** the Spoke controller requests that token itself, with the address and CA bundle of its
  pod's in-cluster config. The hub's role may request tokens for `vexplain-hub` alone, so a Spoke that names another
  account gets a refusal.
- **Identity:** the first contact records the UID of the cluster's `kube-system` namespace. `IdentityChanged`,
  `IdentityInUse` stays, and so does `ClusterNameMismatch`, for the hub's own Spoke alone, against the hub's own
  OperatorConfig, which the hub's own collectors use; `NameInUse` and `OwnCluster` go. The hub reads no OperatorConfig
  of a spoke: the Spoke's name is the cluster's name on the hub.
- **Nothing recreates a deleted Spoke.** `config/hub` alone ships none for its own cluster.

## 6. A set of workers per Spoke

```mermaid
stateDiagram-v2
    [*] --> Running: Spoke Ready
    Running --> Stopped: Ready False (Unreachable, IdentityChanged, TokenExpired, …)
    Stopped --> Running: Ready again
    Running --> Running: token renewed (started again)
    Running --> [*]: Spoke deleted (finalizer cleans up)
```

- **The set:** the copier, the heartbeat writer of the cluster's Spoke-role Collectors, the report builder and the
  Namespace watch, each with its own watches, queues and goroutines, reaching the cluster only through its Spoke's
  clients ([0026](../decisions/0026-workers-per-spoke.md)).
- **The copier waits for the heartbeats:** it copies a record once the hub holds the heartbeat of the record's collector
  with its declaration, available or not, since only the heartbeats say which kinds are `Fleet`-wide. Until then it
  leaves the record and its copies as they are, and the cluster's evidence doesn't count as up to date. This matters
  when a cluster joins, when a collector is installed, and when the hub's store was emptied while the hub runs. A copy
  whose record is gone goes all the same.
- **A workers controller** reconciles Spokes on the hub's leader: it adds the finalizer, starts a set when its Spoke is
  Ready, stops it when it isn't, starts it again when the token is renewed, and on deletion stops it and cleans up.
- **Clean-up:** the reports the hub wrote into the cluster, while it can reach it, then the cluster's copies and
  heartbeats on the hub. A sweep deletes the copies and Spoke-role heartbeats of any cluster that no Spoke names.
- **One hub client and connection for all sets,** with no client-side limit: the hub API server bounds itself (its
  write budget; a 429 with Retry-After, which client-go retries), and the hub's kube-apiserver's API Priority and
  Fairness bounds the rest, also in the burst after a restart.
- **Queues named per cluster,** such as `copier-cluster-b`, so that client-go's work-queue metrics show a stuck worker.
- **The hub's own collectors** are no Spoke's: the hub's manager deploys them and writes their heartbeats itself, so
  its scans never depend on its own cluster's Spoke.

A slow cluster holds up only its own set. A set costs about a dozen goroutines, three watches on its cluster, of its
`SpokeEvidence`, its Collectors and its Namespaces, and two watches on the hub, of the cluster's heartbeats and
results, each filtered by the cluster's label; a cluster that comes back costs one paged list for its copier and one
for its report builder.

## 7. A cluster out of reach

A cluster is out of reach while its Spoke isn't Ready, whatever the reason (data plane, section 6.6):

1. its workers stop, and nothing of it is read or written;
2. its heartbeats stop renewing, and once each collector's grace has passed, its records count as stale;
3. the hub keeps the namespace labels and the API discovery it last read of the cluster, so its resources keep being
   judged, and the findings that rest on stale records are held open, never passed; after the hub's restart the labels
   are gone until the hub reaches the cluster again, its resources then wait, and a stored pass or skip that only
   stale records list is held open all the same;
4. its reports on the cluster keep their last state, and its results stay on the hub;
5. once its Spoke is Ready again, its workers list the cluster once, and everything catches up.

```console
$ kubectl get spokes
NAME        READY   REASON        COLLECTORS   AVAILABLE   AGE
cluster-a   True    Connected     Available    2/2         40d
cluster-b   False   Unreachable   Unknown      0/3         40d
```

- **No grace on the Spoke:** each Collector's grace decides, as for a collector out of reach.
- **A collector is never more available than its cluster,** as a pod is never healthier than its node.
- **A watch that hangs** ends within client-go's watch timeout, 5 to 10 minutes, and a dead connection within its
  HTTP/2 health check. A worker that a bug wedges, and a read that the cluster refuses while its Spoke stays Ready, are
  told by an alert alone ([metrics](metrics.md), section 3).
- **After the hub's restart,** a resource the hub knows nothing of yet waits, and a run leaves its results as they
  are while a current record lists it, and holds a stored pass or skip open once only stale records do.
- **After a hub outage longer than a collector's grace,** the stored heartbeats are past it when the hub starts, so a
  result judged before the clusters' workers renew them, within about a second, can show as held open and then pass
  again. Measured on kind: one result, for 0.1 s, two writes, and no case reacted. There is no restart clock, as
  Kubernetes' node controller has, which would trust old heartbeats for one more grace.
- **A token can expire** if the outage outlasts half a day; the Spoke then ends at `TokenExpired`, and the admin puts
  in a new one.

## 8. Collectors and heartbeats

- **`spec.role`** on a Collector, `Spoke` by default and immutable, says which manager deploys it. That manager alone
  writes its status and its finalizer. A package that doesn't declare the role makes the Collector `WrongRole`; a role
  no manager of the cluster runs leaves it undeployed ([0012](../decisions/0012-hub-and-spoke.md)).
- **One heartbeat writer per Collector:** the hub's manager for its own, a Spoke's workers for that cluster's
  Spoke-role ones ([0022](../decisions/0022-collector-status-and-hub-heartbeats.md)).
- **The Spoke view** (data plane, section 6.7):

```console
$ kubectl get spokes -o wide
NAME        READY   COLLECTORS    AVAILABLE   MESSAGE                                          AGE
cluster-a   True    Available     2/2                                                          40d
cluster-b   True    Unavailable   2/3         workloads: no heartbeat for 19m (grace 5m)       40d
```

## 9. Reports

- **The hub builds each report and writes it into the resource's cluster,** through that cluster's Spoke, by the
  cluster's report builder ([0010](../decisions/0010-one-report-per-resource.md)). Owners read it as before:

```console
$ kubectl --context cluster-b get rr -n team-a --field-selector scope.kind=Deployment,scope.name=shop
NAME                         KIND         NAME   PASS   FAIL   WARN   ERROR   SKIP   AGE
deployment-shop-821af51496   Deployment   shop   31     4      2      0       1      2h
```

- **Two copies of each result,** the hub's `Result` and its row in the report, both in API servers' stores, not in
  etcd.
- **Written whole,** with an update, as Kyverno and Trivy Operator write theirs. A patch of the changed rows waits until
  a fleet shows the traffic hurts.

## 10. Installs

| Install | On | Ships |
|---|---|---|
| `config/default` | the hub's cluster | both managers, the Hub- and Spoke-role Collectors, the agent's servers, the hub's own Spoke, the grant that lets the hub's manager request `vexplain-hub`'s token |
| `config/spoke` | every other cluster | the spoke manager, its Collectors, the ServiceAccount `vexplain-hub` and its role |
| `config/hub` | a hub that doesn't watch its own cluster | the hub manager and its Collectors, the agent's servers, no Spoke |

The OperatorConfig is the cluster's, and both managers read it.

A first-time adopter on one cluster:

```yaml
# my-vexplain/kustomization.yaml
resources:
- https://github.com/bedag/vexplain/config/default?ref=v1.0.0
# The install names the cluster local; naming it otherwise patches the OperatorConfig and the hub's own Spoke alike.
patches:
- target: {kind: OperatorConfig, name: default}
  patch: |-
    - op: replace
      path: /spec/clusterName
      value: cluster-a
- target: {kind: Spoke, name: local}
  patch: |-
    - op: replace
      path: /metadata/name
      value: cluster-a
```

```console
$ kubectl apply -k my-vexplain/
$ kubectl get spokes
NAME        READY   REASON      COLLECTORS   AVAILABLE   AGE
cluster-a   True    Connected   Available    5/5         1m
```

- **Namespaces are the admin's,** one setting per part, `vexplain-hub`, `vexplain-triage` and `vexplain-system` by
  default. The same name for all puts everything in one namespace, where the spoke's manager can also read and write the
  hub's Secrets. With a namespace for each, no manager reads a Secret of another namespace, but for the three
  certificates that the hub's manager writes in `vexplain-triage` ([who can read which
  Secrets](secrets.md#7-only-the-scanner-reads-secrets-of-other-namespaces)).
- **Adding a cluster:** install `config/spoke` there, create a one-hour token for `vexplain-hub`, put it into a Secret
  on the hub with the cluster's address and CA bundle, and create the Spoke. The hub's scanner pulls the cluster's
  images itself, so a private registry of that cluster needs a login in the scanner's `adminPullSecrets` on the hub:
  the cluster's own pull secrets stay on it.
- **The cluster's name is chosen at install,** `local` unless the admin names it in the OperatorConfig and the hub's own
  Spoke alike, as above. Kustomize can't derive one from the other in the admin's overlay: a replacement in
  `config/default` runs before the overlay's patches. The hub's own Spoke whose name differs from the hub's
  OperatorConfig's says so with `ClusterNameMismatch`. Renaming means applying the install again and deleting the old
  Spoke.
- **Uninstalling deletes the Spokes before the managers,** since a Spoke's finalizer needs the hub's manager.
- **An install from before phase 6** is installed again.

## 11. Approaches

| Question | Options | Chosen, and why |
|---|---|---|
| How the hub reaches a cluster | through kube-apiserver; direct to the spoke API server; a tunnel | **kube-apiserver:** audit, fairness, one address; direct later behind the same seam |
| The hub's own cluster | a special path with the manager's credential; a Spoke like any other | **a Spoke,** as ACM's `local-cluster`: one path |
| How its Spoke appears | the manager creates it; a long-lived token Secret; a bootstrap Job; by hand; declared with an in-cluster credential | **declared by the install,** with the token the hub requests and renews, as OCM's managed-serviceaccount |
| Where reports are built | hub writes them; spoke builds them from published results; spoke assembles them on read | **the hub writes them:** Kyverno's end state, Argo CD and Karmada push; two copies |
| How a report travels | whole update; patch of changed rows | **whole,** as every reports project; patches if measured |
| Work per cluster | a set per Spoke; one shared set; sharding; `multicluster-runtime` | **a set per Spoke,** as Istio, Cilium and Karmada; isolation per cluster |
| A cluster out of reach | heartbeats only; a copy-progress signal; progress folded into heartbeats; workers gated on Ready | **gated on Ready:** client-go already ends hung watches; one rule, `Ready` unchanged |
| Deployments | one manager in `HubAndSpoke`; two Deployments | **two,** as OCM's hub and agent; one failure domain each |
| Namespaces | one; two; the admin's choice | **the admin's,** as OCM, Istio and Karmada let the admin choose; one for each part by default, three in all |
| Which manager deploys a Collector | learned from the package; a label; a field | **`spec.role`,** as `ingressClassName` names its controller |

## 12. Later, with their triggers

| What | When |
|---|---|
| Direct reach to the spoke API servers | when larger rollouts need it, the owner's call |
| Reports sent as patches | when a fleet shows the traffic hurts |
| Alerts on stuck workers | phase 8, [metrics and alerts](metrics.md) |
| Sharding the hub | when one process can't carry the clusters |
| A tunnel | when a cluster allows no connection in |
| `multicluster-runtime` or its successor | if it becomes the CNCF standard |

## 13. Testing and what's left to the builder

- **End to end, on two kind clusters with their own kubeconfigs** (data plane, section 9): a remote cluster's reports
  and results; the hub's own cluster through its Spoke; a remote API server that stops and comes back; a deleted Spoke
  that takes its data with it.
- **Left to the builder** (data plane, section 11): how a set takes a renewed token, how many failed probes turn `Ready`
  False, where the last labels and discovery are kept, and how the kustomize installs set their namespaces and grant
  the hub's own Spoke its token across the two namespaces.
- **The build also rewrites** the admins' guide, [`docs/remote-spokes.md`](../remote-spokes.md), `AGENTS.md` and the
  README's status, which describe the code as it is.
