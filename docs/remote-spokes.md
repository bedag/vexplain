# Remote spokes

One vexplain hub serves a fleet of clusters, its own among them. This guide is for the admin who installs the hub and
adds the clusters. The design is in [remote spokes](design/remote-spokes.md).

Every cluster runs a spoke: a manager in the mode `Spoke`, which deploys the cluster's Collectors of the role `Spoke`,
such as `workloads`, and the spoke API server, which keeps their records and the cluster's reports. The hub runs a
manager in the mode `Hub`, the hub API server, the Collectors of the role `Hub`, the scanner, the vulnerabilities
collector and the triage collector, the engine and the triage plane.

The hub has a `Spoke` for each cluster, named after the cluster. It reaches the cluster only through the cluster's
kube-apiserver, with a token of the ServiceAccount `vexplain-hub` there. For each `Spoke` that is Ready it runs a set of
workers: they copy the cluster's records into the hub API server, keep a `CollectorHeartbeat` of each of the cluster's
Collectors, read its namespaces, and write its reports. A spoke never calls the hub.

Below, `kubectl --context cluster-b` runs on a remote cluster, and plain `kubectl` on the hub's.

## Installing on one cluster

`config/default` installs everything on the hub's cluster: the hub in the namespace `vexplain-hub`, the agent's servers
in `vexplain-triage`, the spoke in `vexplain-system`, the six built-in Collectors, and the cluster's own `Spoke`,
`local`. The hub reaches its own cluster as it reaches any other, with a token of `vexplain-hub` that it requests there
itself, so you add nothing by hand. A release's `install.yaml` is this install ([installing](../README.md#installing));
its `monitoring.yaml` adds what a Prometheus Operator needs to scrape the hub, the agent's servers and the spoke, which
you apply after it ([metrics](metrics.md)). The first `kubectl apply` on a cluster can end with `no matches for kind`,
since the same file brings the CRDs: run it again.

The install names the cluster `local`, in the `OperatorConfig default` and in the `Spoke`. To name it otherwise, patch
both alike in an overlay; the hub's own `Spoke` named otherwise than the hub's `OperatorConfig` stays
`ClusterNameMismatch`:

```yaml
# my-vexplain/kustomization.yaml
resources:
- https://github.com/bedag/vexplain/releases/download/<version>/install.yaml
patches:
- target:
    kind: OperatorConfig
    name: default
  patch: |-
    - op: replace
      path: /spec/clusterName
      value: cluster-a
- target:
    kind: Spoke
    name: local
  patch: |-
    - op: replace
      path: /metadata/name
      value: cluster-a
```

```console
$ kubectl apply -k my-vexplain/
$ kubectl get spokes
NAME        READY   REASON      COLLECTORS   AVAILABLE   AGE
cluster-a   True    Connected   Available    6/6         2m
```

In a checkout, the overlay names `config/default` instead, and `make deploy DEPLOY_CONFIG=<the overlay's directory>`
applies it with the images, as the [README](../README.md#development) shows.

`COLLECTORS` and `AVAILABLE` sum up the heartbeats of the cluster's collectors, on the hub's cluster its scanner and
vulnerabilities collector among them, and `kubectl get spokes -o wide` adds a message that names the unavailable
ones. Each start of a cluster's set of workers shows in the hub manager's log:

```sh
kubectl logs -n vexplain-hub deployment/vexplain-hub-controller-manager | grep "Started the workers"
```

## Namespaces

- **Three, by default:** `vexplain-hub` for the hub, `vexplain-triage` for `vexplain-mcp`, `vexplain-agent` and the
  advisories server with the Secrets that you write for them, and `vexplain-system` for the spoke. On the hub's cluster
  no manager can read a Secret of another namespace, but for the three certificates that the hub's manager writes in
  `vexplain-triage`. Of vexplain's other parts only the scanner can, for [private registries](#private-registries).
  Each of these answers `no`, unless a binding of your own gives the permission:

  ```sh
  for manager in vexplain-hub:vexplain-hub-controller-manager vexplain-system:vexplain-controller-manager; do
    kubectl auth can-i get secrets -A --as system:serviceaccount:$manager
  done
  ```

- **One, shared:** an overlay of the install that sets one namespace, drops the other two Namespaces, and sets again the
  namespaces that the install takes from its accounts; add `monitoring.yaml` to `resources` if you install it. The
  repository's render tests check this overlay on `config/default` and `config/monitoring`, as
  `internal/setup/testdata/one-namespace`:

  ```yaml
  namespace: vexplain
  resources:
  - https://github.com/bedag/vexplain/releases/download/<version>/install.yaml
  patches:
  - target: {kind: Namespace, name: vexplain-system|vexplain-triage}
    patch: |-
      $patch: delete
      apiVersion: v1
      kind: Namespace
      metadata:
        name: removed
  replacements:
  - source: {kind: ServiceAccount, name: vexplain-hub-controller-manager, fieldPath: metadata.namespace}
    targets:
    - select: {kind: RoleBinding, labelSelector: app.kubernetes.io/name=vexplain}
      fieldPaths: [subjects.0.namespace]
    - select: {kind: ClusterRoleBinding, labelSelector: app.kubernetes.io/name=vexplain}
      fieldPaths: [subjects.0.namespace]
    - select: {kind: Spoke, name: local}
      fieldPaths: [spec.inCluster.serviceAccountRef.namespace]
    - select: {kind: Deployment, name: vexplain-hub-controller-manager}
      fieldPaths: ["spec.template.spec.containers.[name=manager].env.[name=TRIAGE_NAMESPACE].value"]
    - select: {kind: Deployment, name: vexplain-mcp}
      fieldPaths: ["spec.template.spec.containers.[name=mcp].env.[name=HUB_NAMESPACE].value"]
    - select: {kind: Deployment, name: vexplain-agent}
      fieldPaths: ["spec.template.spec.containers.[name=agent].env.[name=HUB_NAMESPACE].value"]
    - select: {kind: NetworkPolicy, name: vexplain-allow-manager-to-agent}
      fieldPaths: ["spec.ingress.0.from.0.namespaceSelector.matchLabels.[kubernetes.io/metadata.name]"]
    - select: {kind: ServiceMonitor, name: vexplain-hub-triage}
      fieldPaths: [spec.namespaceSelector.matchNames.0]
  ```

  Keep these replacements when you build on a checkout. Without them, the permission on the pull secrets goes to an
  account in `vexplain-hub`, a namespace that isn't yours then. Whoever creates that account can read every Secret of
  the cluster by its name.

  It costs this: `vexplain-mcp` and `vexplain-agent`, which handle text from outside, can then read every Secret of the
  namespace, the clusters' credentials and the key of vexplain's own authority among them; the spoke's manager can read,
  create, change and delete the hub's Secrets, each by its name; both managers' network policies for the collectors
  select every collector of the namespace, so each manager's pods may reach every collector's API port; and the hub's
  and the spoke's ServiceMonitors for the collectors, once you enable them, each select every collector, so each is
  scraped twice.
- **Three of your own:** compose the parts, each in an overlay that sets a namespace of its own, with the CRDs,
  `config/shared` and the components `config/components/own-cluster` and `config/components/triage`. The component
  `own-cluster` declares the `Spoke` `local`, grants the hub's manager its token and binds the scanner's permission on
  the [pull secrets](#private-registries). Both components take the namespaces from the parts' accounts:

  ```yaml
  # my-vexplain/kustomization.yaml, beside a checkout in vexplain/
  resources:
  - ../vexplain/config/crd
  - ../vexplain/config/shared
  - hub     # hub/kustomization.yaml: namespace security-hub, resources [../../vexplain/config/hub/part]
  - spoke   # spoke/kustomization.yaml: namespace security-spoke, resources [../../vexplain/config/spoke/part]
  - triage  # triage/kustomization.yaml: namespace security-triage, resources [../../vexplain/config/triage/part]
  components:
  - ../vexplain/config/components/own-cluster
  - ../vexplain/config/components/triage
  ```

  The component `triage` tells the hub's manager where the servers are, and lets it write their certificates there. To
  run a hub without the agent, leave out the part and that component, both of them, and the ServiceMonitor
  `vexplain-hub-triage` if you switched the metrics on. Otherwise Prometheus sends its token to matching pods in a
  namespace called `vexplain-triage`, whoever owns it. Investigations are then created, and no case is handed out.
- **A hub that doesn't watch its own cluster:** `config/hub` installs the hub's part and the agent's servers, with no
  `Spoke`. Nothing writes the status of its `OperatorConfig default` there, since that controller runs in the spoke's
  manager; both managers read the cluster's OperatorConfig. The hub reads it for the cluster of its Hub-role heartbeats,
  its collectors' context and the agent's state. `config/hub` has the ClusterRole `vexplain-scanner-pull-secrets`, and
  binds it to nobody: the scanner reads the pods of the hub's own cluster alone. The overlay for one namespace fits it
  too. For namespaces of your own, leave out `spoke` and `own-cluster`.

The hub's namespace holds its Secrets: the clusters' credentials, the hub's tokens, the key of vexplain's own authority
and the scanner's registry logins. The models' keys and the MCP servers' headers are in `vexplain-triage`, and
`vexplain-mcp` and `vexplain-agent` can read every Secret there, so put nothing else into it
([what each part can reach](triage.md#what-each-part-can-reach)).

## Adding a cluster

A cluster needs:

- **A way from the hub:** the hub's manager must reach the cluster's kube-apiserver at its address, directly or through
  the proxy that `HTTPS_PROXY` names in the manager's environment, as client-go does.
- **Clocks in step,** as NTP keeps them. A cluster dates its evidence and its collectors' signs of life with its own
  clock, and the hub reads them by its own. With a clock that is behind, evidence reads as out of date. With one that is
  ahead, evidence that has a maximum age counts for longer than it should, by as much as the clock is wrong. For as
  long, the Spoke shows a collector that is gone as available, and `VexplainOutOfDate` waits. Evidence with a maximum
  age from a clock more than 5 minutes ahead reads as out of date at first, and counts too long only afterwards.
- **A default storage class** for its volume claims, or the patch under Storage in the
  [README](../README.md#installing).

To add it:

1. **Install `config/spoke` on the cluster,** with the cluster's name in an overlay. `config/spoke` ships the name
   `local`, and applying it again resets the name, so the patch belongs in the overlay:

   ```yaml
   # cluster-b/kustomization.yaml, beside a checkout in vexplain/
   resources:
   - ../vexplain/config/spoke
   patches:
   - target:
       kind: OperatorConfig
       name: default
     patch: |-
       - op: replace
         path: /spec/clusterName
         value: cluster-b
   ```

   A remote spoke's `clusterName` only labels its own metrics and its collectors' context. The hub names the cluster
   by its `Spoke`, so set it to the `Spoke`'s name, `cluster-b`, for the dashboards to match.

   In the checkout, with kubectl's current context on cluster-b:

   ```sh
   make deploy DEPLOY_CONFIG=../cluster-b IMG=<manager image> APISERVER_IMG=<apiserver image> \
     WORKLOADS_IMG=<workloads image> NETWORK_REACH_IMG=<network-reach image> CONFIG_SECRETS_IMG=<config-secrets image>
   ```

   If it ends with `no matches for kind`, run it again, as on the hub's cluster. The install runs the spoke's manager and
   API server in `vexplain-system`, the three Collectors of the role `Spoke`, and the ServiceAccount `vexplain-hub`, the
   hub's account there.

2. **Create a token for the hub,** valid for an hour, and keep the cluster's CA bundle. The token goes into a file, so
   that it stays out of the arguments of every process:

   ```sh
   (umask 077; kubectl --context cluster-b create token vexplain-hub -n vexplain-system --duration=1h > cluster-b.token)
   kubectl config view --raw --minify --context cluster-b \
     -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > cluster-b-ca.crt
   ```

3. **Create the Secret on the hub,** in the hub's namespace, with the keys `server`, the address of the cluster's
   kube-apiserver, `ca.crt` and `token`:

   ```sh
   kubectl create secret generic cluster-b-credentials -n vexplain-hub \
     --from-literal=server=https://cluster-b.example:6443 \
     --from-file=ca.crt=cluster-b-ca.crt --from-file=token=cluster-b.token
   rm cluster-b.token
   ```

   To put a new token into it later, run the same command with `--dry-run=client -o yaml | kubectl apply -f -` at its
   end.

4. **Create the `Spoke`** within the hour that the token lives. Its name is the cluster's, and its labels are the ones
   that the playbooks' cluster match reads:

   ```yaml
   apiVersion: config.vexplain.bedag.ch/v1beta1
   kind: Spoke
   metadata:
     name: cluster-b
   spec:
     labels:
       env: prod
     credentialsSecretRef:
       name: cluster-b-credentials
   ```

The hub checks each `Spoke` every minute. At the first check it records the cluster's identity, the UID of its
`kube-system` namespace, in `status.clusterID`. The `Spoke` then turns Ready, and its set of workers starts:

```console
$ kubectl get spokes
NAME        READY   REASON      COLLECTORS   AVAILABLE   AGE
cluster-a   True    Connected   Available    6/6         2d
cluster-b   True    Connected   Available    3/3         1m
```

**The token.** The hub renews the token at half its lifetime, from then on with tokens that live a day, into a Secret
of its own in its namespace, `spoke-cluster-b-token`, which the `Spoke` owns. It never writes yours, so a pipeline that
applies yours again brings back no old token. `status.tokenExpirationTime` says when the hub's token ends. The hub
never logs or shows a token.

**What the hub may do on the cluster.** The role `vexplain-hub-reader` grants the hub's account this, and nothing else
([data plane, section 8.3](design/data-plane.md#83-what-the-hubs-credential-on-a-spoke-allows)):

- get, list and watch on the cluster's `SpokeEvidence`, its reports, its Namespaces and its
  Collectors;
- create, update and delete on its reports, `ResourceReport` and `ClusterResourceReport`;
- create on `serviceaccounts/token` for `vexplain-hub` alone, to renew its token.

The hub reads no Secret and no workload there, and it always verifies TLS against `ca.crt`.

## Private registries

**On the hub's own cluster** the scanner pulls an image with the pull secrets of a pod that runs it, which it looks
for among 16 of them at most. So it can scan a team's private image without a login from you. For this the install
lets it read pods, ServiceAccounts and Secrets in the whole cluster, each by its name, with the ClusterRoleBinding
`vexplain-scanner-pull-secrets`. No other part of vexplain has this permission, but whoever takes over the hub's manager
can use the scanner's ([limits](design/secrets.md#8-limits)).

If you don't want that, or run no scanner, leave the binding out in your overlay:

```yaml
patches:
- patch: |-
    $patch: delete
    apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRoleBinding
    metadata:
      name: vexplain-scanner-pull-secrets
```

Where it is applied already, delete it too: `kubectl delete clusterrolebinding vexplain-scanner-pull-secrets`.
`config/hub` doesn't have this binding, so an overlay over it needs no patch.

To allow it in single namespaces, bind the same role there, with your hub's namespace if it isn't `vexplain-hub`:

```sh
kubectl create rolebinding scanner-pull-secrets -n team-a \
  --clusterrole=vexplain-scanner-pull-secrets --serviceaccount=vexplain-hub:vexplain-collector-scanner
```

An image that runs in more than 16 pods can fail even so, since the scanner may look at those of other namespaces
alone.

If the scanner runs under another account, since its Collector has another name or its CollectorRuntimeConfig names
one, bind both of its roles to that account. For a Collector of another name, the account is
`vexplain-collector-<name>`, which vexplain creates. One that a CollectorRuntimeConfig names you create yourself. Use
your hub's namespace if it isn't `vexplain-hub`.

```sh
kubectl create rolebinding scanner -n vexplain-hub \
  --role=vexplain-collector-scanner --serviceaccount=vexplain-hub:<account>
kubectl create clusterrolebinding scanner-pull-secrets \
  --clusterrole=vexplain-scanner-pull-secrets --serviceaccount=vexplain-hub:<account>
```

If no scanner runs under the install's own account any more, leave out the binding that the install brings, with the
patch above.

An image that was never scanned and that the scanner can't pull has no findings. In a playbook that lists findings, each
workload that runs it then has an error as its result. What was scanned before stays. A login in `adminPullSecrets`, as
below, lets the scanner pull the image. After a login or a binding is added, it can take up to an hour until vexplain
has a failed image scanned again, or about a minute once you restart the hub's manager. [What can't be
judged](upgrading.md#what-cant-be-judged) has the command that lists these workloads, with the reason.

**The remote clusters.** The hub's scanner pulls every cluster's images itself, so a private registry of a remote
cluster needs a login on the hub. The pull secrets of the cluster's workloads stay on the cluster. A login is a Secret
of the type `kubernetes.io/dockerconfigjson` in the hub's namespace, named in the scanner's `adminPullSecrets`, at most
16 ([the scanner](collectors.md#scanner)):

```sh
kubectl create secret generic registry-b -n vexplain-hub \
  --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson=registry-b.json
```

Name it in your overlay's patches, so that applying the install again keeps it:

```yaml
- patch: |-
    apiVersion: config.vexplain.bedag.ch/v1beta1
    kind: Collector
    metadata:
      name: scanner
      namespace: vexplain-hub   # the hub's, which the install gives its Collectors
    spec:
      settings:
        adminPullSecrets:
        - registry-b
```

A registry that takes none of the logins fails the image's scan with `PermissionDenied`, and the message names the
registry.

## A cluster out of reach

A cluster is out of reach while its `Spoke` isn't Ready, whatever the reason:

- **What stops:** the cluster's set of workers. Nothing of the cluster is read or written, its heartbeats stop
  renewing, and its `Spoke` shows its collectors as `Unknown`.
- **What stays:** the hub's copies of the cluster's records, the cluster's results on the hub, its reports on the
  cluster at their last state, and the labels of its namespaces and its kinds as the hub last read them, so its
  resources keep being judged. A hub that restarts meanwhile has lost those labels and kinds until the cluster is
  back: the cluster's resources wait, and keep their results.
- **What goes stale:** each collector's records, once its Collector's grace has passed since its last heartbeat, 300
  seconds unless `spec.graceSeconds` says otherwise. The findings that rest on them are held open, never passed, with
  an error that names the collector and its cluster.
- **When it's back,** its set lists the cluster once, and everything catches up.

The `Spoke`'s `READY` and `REASON` say why:

| Reason | What the hub found | What to do |
|---|---|---|
| `Unreachable` | The call to the cluster failed. The `Spoke` is `Reconciling` for two minutes, then `Stalled`. | Restore the connection; the hub tries again at each check. |
| `CredentialsInvalid` | The Secret can't be used, the cluster's certificate doesn't verify against `ca.crt`, or the cluster refuses the token. | Fix the Secret, as in step 3. |
| `TokenExpired` | The hub holds no valid token. | Put a new token into the Secret, as in steps 2 and 3. |
| `IdentityChanged` | The Secret reaches another cluster than the one in `status.clusterID`. | Point the Secret back, or accept the other cluster, below. |
| `IdentityInUse` | Another `Spoke` records that cluster already. A cluster has one `Spoke`. | Point the Secret at this `Spoke`'s cluster, or delete the other `Spoke`. |
| `ClusterNameMismatch` | The hub's own `Spoke` is named otherwise than the hub's `OperatorConfig` names the cluster. | Name both alike in your overlay. |

**A token can expire** during an outage, or while the hub refuses a `Spoke`, since it renews no token then. A token
lives a day, and the hub renews it at half its lifetime, so an outage of more than half a day can outlast it. The
`Spoke` then turns `TokenExpired`, and needs a new token, as in steps 2 and 3. The hub's own cluster needs none: the
hub requests its token there itself.

**To accept another cluster behind a `Spoke`,** clear its `status.clusterID`. It takes the right to patch
`spokes/status`, which the ClusterRole `vexplain-config-spoke-admin-role` grants:

```sh
kubectl patch spoke cluster-b --subresource=status --type=merge -p '{"status":{"clusterID":null}}'
```

## Removing, revoking, renaming

- **Removing a cluster:** delete its `Spoke` with `kubectl delete spoke cluster-b`. Its finalizer,
  `vexplain.bedag.ch/spoke-workers`, holds it until the hub's manager has stopped the cluster's set, deleted the
  reports that it wrote into the cluster, and deleted the cluster's copies and heartbeats on the hub. A cluster out of
  reach keeps its reports, and the clean-up waits a minute for it at most. The hub's token Secret goes with the
  `Spoke`, and the cluster's results go once no record names their resources. Then uninstall the spoke there, as
  below.
- **Revoking the hub's access:** delete the ServiceAccount `vexplain-hub` on the cluster, which invalidates every token
  issued for it. Deleting only its bindings, `vexplain-hub-reader`, stops the access while they are gone and
  invalidates no token: the hub's token, and any stolen copy, works again once the bindings come back, as when the
  install is applied again. Either way the `Spoke` turns `CredentialsInvalid`. Granting the access again after deleting
  the ServiceAccount takes the install applied again and a new token, as in steps 2 and 3.
- **Renaming a cluster:** change its name in your overlay's patches, and apply it again. The hub's own `Spoke` must
  carry the hub's `clusterName`, and both are `local` by default, so rename both. For the hub's own cluster
  that creates the `Spoke` of the new name; for a remote one, create it on the hub, with a new token in its Secret, as
  in steps 2 to 4. Then delete the old `Spoke`. The new one stays `IdentityInUse` until then, and takes the cluster
  over at its next check. Renaming the hub's own cluster leaves the heartbeats of the hub's collectors under the old
  name, stale, until the hub's manager starts again and deletes them. The cluster's reports are gone from the old
  `Spoke`'s clean-up until the new set's first comparison, usually within a minute.

## Uninstalling

**Uninstalling the hub deletes for good** every rule, playbook, Investigation, Assessment and Verdict, everything else
of vexplain's own kinds, such as AgentProfiles, and the ledger. **Back up before the first command,** since deleting an
Assessment already deletes its entries in the ledger:

- the ledger, as [what to back up](triage.md#what-to-back-up) says;
- what you wrote into `vexplain-hub` and `vexplain-triage`, unless you have it elsewhere, since it goes with the
  namespaces: Secrets, the ConfigMaps of instructions and of the sign-in, an Ingress and network policies;
- the objects, unless Git or a backup of etcd has them. Applying this file later doesn't bring back what is under
  `status`, such as what the agent proposed in an Assessment:

  ```sh
  kubectl get rules,playbooks,investigations,assessments,verdicts -A -o yaml > vexplain-backup.yaml
  ```

Uninstall in this order, as `make undeploy` does:

1. the Investigations and then the Assessments, while the hub's manager and API server run, since their finalizers need
   them. One that is left behind keeps its CRD from going, and the next install then loses that CRD;
2. the `Spoke`s, while the hub's manager and both API servers run, since a `Spoke`'s finalizer needs them;
3. the Collectors, while their managers and API servers run, since a Collector's finalizer deletes its records
   through its API server;
4. the APIServices, since deleting a namespace waits while an APIService names a server that is gone;
5. the rest.

```sh
kubectl delete investigations --all --all-namespaces
kubectl delete assessments --all
kubectl delete spokes --all
kubectl delete collectors --all
kubectl delete apiservices v1beta1.cluster.vexplain.bedag.ch v1alpha1.fleet.vexplain.bedag.ch \
  v1beta1.fleet.vexplain.bedag.ch
kubectl delete --ignore-not-found -k my-vexplain/
```

The last command also names what the ones before it deleted, so it takes `--ignore-not-found`. For an install without an
overlay, run `kubectl delete --ignore-not-found -f <the install.yaml that you applied>` in its place. If
`monitoring.yaml` was applied, delete it the same way before that, or before `make undeploy`: its two
ClusterRoleBindings are in no namespace, and stay behind otherwise.

A remote cluster has no Investigations and no Assessments. Delete its `Spoke` on the hub first. On the cluster,
`make undeploy DEPLOY_CONFIG=../cluster-b ignore-not-found=true` in the checkout does the rest, or by hand:

```sh
kubectl --context cluster-b delete collectors --all
kubectl --context cluster-b delete apiservices v1beta1.cluster.vexplain.bedag.ch
kubectl --context cluster-b delete --ignore-not-found -k cluster-b/
```

If `monitoring.yaml` was applied there too, delete it with `kubectl --context cluster-b` before `make undeploy`, or
before the last command.

**Then delete the roles and bindings that you added for collectors,** on each cluster. They outlive the install,
and whoever gets a namespace of that name could create the account and have its permissions. This lists the
bindings:

```sh
kubectl get rolebindings,clusterrolebindings -A -o wide | grep -E 'vexplain-(hub|triage|system)/'
```

If your namespaces have other names, put yours into the command. On a remote cluster, run it with
`kubectl --context cluster-b`.

**A `Spoke` that won't go,** because the hub's manager is gone for good, as when the hub was uninstalled first, keeps
its finalizer. Remove it by hand:

```sh
kubectl patch spoke cluster-b --type=merge -p '{"metadata":{"finalizers":null}}'
```

The hub then cleans up nothing for that cluster: the reports that it wrote there stay until the cluster's spoke is
uninstalled.

## Moving to a newer release

Until version 1, vexplain isn't upgraded: uninstall it on every cluster, and install the newer release. All clusters run
the same release. [Moving to a newer release](upgrading.md) has the steps.
