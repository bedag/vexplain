# 0025 A Spoke on the hub stands for every cluster, the hub's own included

- **Status:** Accepted on 2026-12-11, from the owner's remote-spokes design session; how the install names the hub's
  own Spoke settled by the owner on 2026-12-11, from the review of the phase 6 plan.
- **Design:** [architecture](../design/architecture.md), sections 5 and 11; [data plane](../design/data-plane.md),
  sections 4.1 and 8.3.

## Decision

- **A `Spoke` (config group, cluster-scoped) stands for one cluster,** and its name is the cluster's name on the hub, as
  the hub-side object names the member in Karmada's `Cluster`, Argo CD's cluster Secret and OCM's `ManagedCluster`:
  - `spec.labels`, the cluster's labels for a playbook's cluster match, set on the hub so that no cluster chooses the
    lenient playbook;
  - one credential: `spec.credentialsSecretRef` for a remote cluster, or `spec.inCluster` for the hub's own;
  - `status.clusterID`, the UID of the cluster's `kube-system` namespace, recorded at the first contact; a later
    contact that finds another fails with `IdentityChanged`.
- **The hub's credential is a narrow ServiceAccount's token,** `vexplain-hub` in the spoke side's namespace, which
  grants only what [data plane 8.3](../design/data-plane.md#83-what-the-hubs-credential-on-a-spoke-allows) lists. A
  token lives 24 hours, and the hub renews it at half its lifetime through the cluster's TokenRequest API, into a
  Secret of its own that the Spoke owns, so that a Secret applied again can't bring back an expired token.
- **A remote cluster's first token comes from its admin,** in a Secret on the hub with the cluster's address and CA
  bundle, which the hub never writes.
- **The hub's own cluster is declared by the install.** `config/default` ships its Spoke under the cluster's name,
  `local` as its OperatorConfig ships it, with `spec.inCluster.serviceAccountRef` naming `vexplain-hub` in the spoke
  side's namespace. An admin who names the cluster patches the OperatorConfig's `clusterName` and the Spoke's name
  alike: kustomize can't derive one from the other in the admin's overlay, since a replacement in `config/default` runs
  before the overlay's patches, and the hub's own Spoke, whose name differs from the hub's OperatorConfig's, says so with `ClusterNameMismatch`: the
  hub's own collectors use that name, and the hub reads no spoke's OperatorConfig. The Spoke controller
  requests that account's token itself, takes the address and CA bundle of its own pod's in-cluster config, and
  requests every renewal the same way, through the manager's grant, where a remote cluster's renewal goes through the
  Spoke's own token. The hub's role may request tokens for `vexplain-hub` alone, so a Spoke that names another
  account gets a refusal, never its token.
- **A CEL rule allows exactly one credential** on a Spoke.
- **Nothing recreates a deleted Spoke.** An install of `config/hub` alone ships no Spoke for its own cluster.

## Consequences

- The hub treats its own cluster like any other: the same client, credential, workers and reports. The guards that
  kept a Spoke off the hub's own cluster, `NameInUse` and `OwnCluster`, go; `IdentityInUse` still stops a second Spoke
  for one cluster, and `ClusterNameMismatch` the hub's own Spoke whose name the hub's OperatorConfig disagrees with.
- The hub's own cluster gets labels of its own, so a playbook's cluster match treats it like any cluster.
- A first-time adopter applies one install and adds no Spoke, token or Secret by hand.
- The cluster's name is chosen at install: renaming it means applying the install again and deleting the old Spoke.
- No credential lives longer than a day unless the hub renews it. Revoking the hub's access means deleting the
  ServiceAccount or its binding on the cluster. A token that expires before the hub renews it, such as after an outage
  longer than half a day, ends at `TokenExpired`, and the admin puts in a new one.

**Considered:**

- The hub manager creating its own Spoke at start, as Red Hat ACM's hub creates `local-cluster`: hidden code that
  decides what the install should declare.
- A Secret of type `service-account-token` that Kubernetes fills: a token that never expires, which Kubernetes no
  longer recommends.
- A Job in the install that writes the first token: a script and a Job for one Secret.
- The admin adding the hub's own Spoke by hand, like a remote one: a step every install would need, and a hub that
  stops reporting on its own cluster when it is forgotten.
- Federated identity, such as cloud workload identity or the ClusterProfile API's credential plugins: each cluster's
  API server would have to trust the hub, which vexplain can't set up itself.

**Precedents:** Open Cluster Management's managed-serviceaccount add-on declares a narrow account and rotates its
token on the hub; Argo CD declares its `in-cluster` destination as a cluster Secret; Red Hat ACM treats its hub's
cluster as `local-cluster`. OCM's `ManagedCluster`, Karmada's `Cluster` and SIG Multicluster's `ClusterProfile` are
records of a cluster on the hub, and keep secrets out of them.
