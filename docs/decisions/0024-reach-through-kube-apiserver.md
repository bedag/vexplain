# 0024 The hub reaches each cluster through its Kubernetes API, behind one seam

- **Status:** Accepted on 2026-12-10, from the owner's remote-spokes design session.
- **Design:** [architecture](../design/architecture.md), section 5; [data plane](../design/data-plane.md), section 8.3.

## Decision

- **Every call of the hub to a cluster goes through that cluster's kube-apiserver,** the `cluster` group's included,
  which kube-apiserver proxies to the spoke API server. The hub verifies the server's certificate against the CA bundle
  of the Spoke's credential, always.
- **One seam builds a cluster's clients** from its Spoke: one client for the Kubernetes kinds (Namespaces, Collectors,
  the token's renewal) and one for the `cluster` group. Through kube-apiserver both are the same; every reader and
  writer of the `cluster` group takes the second.
- **Going direct to the spoke API server comes when larger rollouts need it,** and needs no rewrite: a Service of the
  spoke API server that the hub reaches (a ClusterIP Service on its own cluster, a LoadBalancer elsewhere), the
  address in its serving certificate, and two optional keys of the Spoke's credential, the address and its CA bundle.
  The owner decides when; there is no measured trigger.
- **A cluster that allows no connection in** gets a tunnel behind the same seam later, such as Konnectivity.

## Consequences

- The hub's calls show in each cluster's audit log, and API Priority and Fairness shares each cluster's API among its
  callers, vexplain's included.
- Each cluster has one address and one CA bundle for the hub, which its admins already publish.
- kube-apiserver carries every record the hub copies and every report it writes, on top of its own load.
- The spoke API server accepts a bearer token directly, since it delegates authentication and authorization to its
  cluster: a test keeps that true, so that the direct path stays a configuration change.

**Considered:**

- Direct to the spoke API server now, through a LoadBalancer per cluster, as Cilium's clustermesh-apiserver and
  Istio's east-west gateways are reached: a Service, an address in the certificate and a firewall opening per
  cluster, with nothing measured yet that needs it.
- A tunnel of vexplain's own, as Rancher and Clusternet build theirs: a protocol of our own to secure, which no
  cluster needs yet.
- The spoke pushing to the hub, as RHACS's sensors and Thanos Receive do: every spoke would hold a credential for the
  hub ([0012](0012-hub-and-spoke.md)).

**Precedents:** Argo CD, Karmada's push mode and Cluster API reach each cluster through its kube-apiserver; Istio and
Linkerd read remote clusters' APIs the same way, and send data-plane traffic through an east-west gateway.
