# vexplain: who can read which Secrets

- **Status:** approved by the owner on 2026-12-30. Statements marked **[call]** were the designer's proposals. The owner
  approved them with the design, so they stand, and they are the first candidates to revisit. Section 6 came later: the
  owner picked it on 2027-01-01, and agreed the same day that each collector notices by itself when it can't read. The
  [plan](../plans/2027-01-01-secrets.md) builds it all, and the owner approved it on that day too.
- **Part of:** the [architecture](architecture.md). It adds a namespace to those of decision
  [0012](../decisions/0012-hub-and-spoke.md).
- **Covers:** which program of vexplain can read which Secrets, the namespace of `vexplain-mcp`, `vexplain-agent` and
  the advisories server, and who gives a collector its permissions.
- **Decisions:** [0055](../decisions/0055-the-agents-servers-have-a-namespace-of-their-own.md) for the namespace,
  [0056](../decisions/0056-only-the-scanner-reads-secrets-of-other-namespaces.md) for the Secrets of other namespaces,
  [0058](../decisions/0058-whoever-installs-a-collector-binds-its-permissions.md) for the collectors' permissions.

## 1. In short

**Each part of vexplain gets only the Secrets that it needs.** Today that isn't so in two places:

- **`vexplain-mcp` and `vexplain-agent`** handle text from outside, and both can list every Secret in the hub's
  namespace, among them the hub's token for each cluster and the key of its certificate authority. So they move into a
  namespace of their own, `vexplain-triage`, with the Secrets that they need.
- **Both managers** can read any Secret of the hub's cluster by its name, and need none of the teams'. They hold that
  permission only because the hub's manager grants it to the scanner, and Kubernetes lets it grant only what it holds.
  So vexplain stops granting. The install binds the permissions of the built-in collectors, whoever adds another
  collector binds that one's, and both managers lose them.

## 2. Goals and non-goals

**Goals**

- **Each part of vexplain can read only the Secrets that it needs,** as far as Kubernetes can draw that line (section
  3). So a program that handles text from outside can't reach the hub's tokens and keys, and a mistake in a manager's
  code can't read a team's Secret.
- Whoever installs a collector decides what it may do, and can read it in one file.
- An admin gives a Secret any name, as today.
- A team's private image is scanned as today, with no login to add.
- Nothing here moves a result towards pass: a permission or a Secret that is missing ends as an error.
- A newer version can be applied over this one. The install holds no Secret, so it overwrites nobody's keys, and the
  names stay.

**Non-goals**

- Keeping the Secrets of `vexplain-mcp` and `vexplain-agent` from each other. One namespace holds both.
- Holding back somebody who has taken over the hub's manager (section 8).
- The other clusters. vexplain holds no permission there on Secrets of other namespaces, today either.
- **Moving an install from before this change.** Until version 1, every install can be removed and made again, as the
  owner decided on 2027-01-01. That deletes everything in it, people's decisions and the ledger too. From then on, such
  a change would need steps that copy the Secrets and delete the former programs, since `kubectl apply` deletes nothing.

## 3. Which Secrets each part needs, and which it can read

Through the Kubernetes API, on the hub's cluster. What is mounted into a pod, such as its own certificate, isn't in the
table.

| | Needs | Can read today | Can read with this design |
|---|---|---|---|
| The hub's manager | the clusters' tokens, its authority's key and the certificates that it issues | any, by its name | those in `vexplain-hub`, and three certificates in `vexplain-triage`, by their names |
| The spoke's manager | its authority's key and the certificates that it issues | any, by its name | those in `vexplain-system`, by their names |
| The scanner | the pull secrets of the pods that run an image, and the registry logins that an admin adds | any, by its name | the same |
| `vexplain-agent` | the models' keys | all in `vexplain-hub` | all in `vexplain-triage` |
| `vexplain-mcp` | the MCP servers' headers | all in `vexplain-hub` | all in `vexplain-triage` |
| A collector that somebody adds | what its author says | any, by its name, if it asks for it | what an admin binds to it |
| The advisories server, the pods that unpack images | none | none | none |

**Kubernetes can't draw the line more finely.** A permission on Secrets holds for the cluster, for a namespace, or for
names that are known beforehand, and never for a label or a type. So each namespace holds only what its own parts need.
The scanner is the one part that can read far more than it needs, since a pull secret lies in any namespace and has any
name. An admin can narrow that down (section 7).

## 4. The namespace `vexplain-triage`

```mermaid
flowchart LR
  subgraph hub [vexplain-hub]
    manager["The hub's manager"]
    hubapi["Hub API server"]
    scanner["Scanner and its scan pods"]
    hubcollectors["vulnerabilities, triage"]
    hubsecrets[("The clusters' tokens<br/>The authority's key<br/>The scanner's registry logins")]
  end
  subgraph triage [vexplain-triage]
    agent[vexplain-agent]
    mcp[vexplain-mcp]
    advisories["Advisories server"]
    triagesecrets[("The models' keys<br/>The MCP servers' headers<br/>The three certificates")]
  end
  subgraph spoke [vexplain-system]
    spokemanager["The spoke's manager"]
    spokeapi["Spoke API server"]
    spokecollectors["The other collectors"]
    spokesecrets[("Its own certificates")]
  end
  manager -- cases --> agent
  agent --> mcp
  mcp --> advisories
```

- **All three programs run there by default,** and the Secrets that an admin writes for them lie there: the models' keys
  and the MCP servers' headers. So does what else an admin adds for them: the ConfigMap for the sign-in of people, the
  Ingress with its Secret, and network policies. The name is a **[call]**.
- **A Secret has any name, and keeps its label** **[call]**. Without the label, whoever may write a ModelConfig could
  name any Secret of the namespace and have it sent to the endpoint that the ModelConfig names. ModelConfig and
  MCPServer keep their fields.
- **The hub's manager writes the three certificates there,** and the ConfigMap with its authority's certificate. Its
  Role in the namespace lets it create Secrets and ConfigMaps, which Kubernetes can't limit to a name, and read and
  change those four objects by name.
- **The instructions stay in `vexplain-hub`** **[call]**. Playbooks name such ConfigMaps too, and playbooks are the
  hub's. `vexplain-mcp` gets a Role there that reads ConfigMaps and no Secret.
- **One connection crosses the namespaces directly:** the hub's manager hands the cases to `vexplain-agent`, whose
  network policy lets in that manager's pods from the hub's namespace alone. Everything else between the parts goes
  through the Kubernetes API.
- **A Prometheus that scrapes vexplain has to see this namespace too.** The ServiceMonitor for the three programs stays
  beside its token in `vexplain-hub`, and points to `vexplain-triage`.
- **A hub without the agent leaves the part out.** Its manager then hands out no case and writes none of the
  certificates. The people's roles for Investigations and Verdicts, and the policy that records who wrote one, belong to
  the hub, so they stay. The owner approved this on 2027-01-01.

## 5. Other names, and everything in one namespace

An admin can name every namespace. The guide on [remote spokes](../remote-spokes.md#namespaces) shows both ways, as it
does today:

- **Everything in one,** with an overlay over `install.yaml`. `vexplain-mcp` and `vexplain-agent` can then read the
  clusters' tokens and the authority's key, as today, and the guide says so.
- **Namespaces of one's own,** by composing the parts. There is now a third one, `config/triage/part`, and a component
  that connects it with the hub's, `config/components/triage`.

No binding may name an account in a namespace that the install doesn't own, since whoever gets a namespace of that name
could create the account and have its permissions. So the install takes each namespace from an account that it ships,
and a test looks through both ways for a default name that was left behind.

## 6. Whoever installs a collector binds its permissions

Until now a collector told vexplain which permissions it needs, and vexplain granted them, within two ceilings that the
built-in collectors set. So any collector got what one of these has, by asking: `get` on every Secret by its name, and
`list` on every ConfigMap. Both managers held all of it, since Kubernetes lets them grant only what they hold.

**vexplain grants nothing any more, and a collector declares nothing.** Whoever installs a collector binds a role to its
account, `vexplain-collector-<name>`:

| Who | Does what |
|---|---|
| The author | builds the collector's image, and ships one YAML file with it. The file holds the `Collector`. If the collector reads the Kubernetes API, it also holds a role with the permissions that it needs, and the binding to its account |
| An admin | reads in that file what the collector may do, and applies it: on each cluster that it reads for the role `Spoke`, on the hub's cluster for the role `Hub` |
| vexplain | makes the Deployment, the Service, the account and the certificate |

- **The built-in collectors work the same way.** Their files come with the install, and also hold the account, so that
  each binding follows it into any namespace. The `vulnerabilities` collector reads nothing of the Kubernetes API, so it
  has no role.
- **Both managers lose what they held only to grant it:** the permissions on Secrets, pods and ConfigMaps of every
  namespace, and those to change roles and bindings.
- **What goes:** `spec.collectors` of the OperatorConfig, with the mode and the deny list; both ceilings and their
  labels; the reason `PermissionsNotAllowed`; the rule that keeps three names from Collectors; the permissions that a
  collector declares, and the manager's check of them every 30 seconds, with the reason `MissingPermissions`.

**A collector notices by itself when it can't read its cluster,** whether a permission, its token or the network is the
reason. vexplain asks each collector every 30 seconds whether it is healthy, as today. From now on, the SDK reads one
object of each kind that the collector watches before it answers, and leaves out what the object holds.

- **An author adds one line** that gives the SDK the collector's access to its cluster. The SDK sees in the collector's
  own requests what it watches. So there is no list to write, and none to keep up to date. It knows these requests by
  the way in which client-go's informers ask. Nobody promises that way, so a test fails if a new version of client-go
  asks in another.
- **If a read fails, the collector is `CollectorFailing`,** with the API server's message. vexplain closes its stream,
  and its records count as stale once its grace is over, 300 seconds by default. The findings that rest on them are then
  held open, so no old pass stands.
- **After a failure, it is healthy again only once its own watches have started again.** That can take a minute longer,
  or as long as the answer's `Retry-After` asked for. Until then the collector holds its old records, and vexplain would
  take them for current ones.
- **A 404 fails the check too, as long as the collector goes on watching the kind.** It can come from a proxy in front
  of the API server, and the collector then still holds its old records. Once the collector stops that watch, the check
  leaves the kind out after 90 seconds.
- **This is a health check, and it controls nothing.** An author can leave the line out, just as any program can give a
  wrong answer to a readiness probe. The old records of such a collector then go on counting after a failure. What a
  collector may do is up to the role that an admin binds, and whether it tells the truth is up to its author. So an
  admin installs only collectors that they trust.
- **A collector with another source,** such as a repository, can give the SDK a check of its own.

## 7. Only the scanner reads Secrets of other namespaces

**The scanner is the one part that needs them.** It pulls a team's private image with the pull secret of a pod that runs
it. The managers need no Secret of another namespace, but for the three certificates that the hub's manager writes into
`vexplain-triage`. So only the scanner gets that permission.

- **The install binds the ClusterRole `vexplain-scanner-pull-secrets` to the scanner's account,** with a
  ClusterRoleBinding of the same name, where the hub watches its own cluster. A hub that doesn't watch it gets no
  binding: the scanner reads the pods of the hub's own cluster alone.
- **The scanner works without it too,** and is healthy then. It watches nothing, and reads a pull secret only while it
  scans an image. If no login works, that scan fails. Its health check lists one Job of its own namespace, and fails
  when the API server refuses that, since without its role there it can't scan at all. A network fault doesn't fail it.
  What it found before stays right, and each image that it can't scan then says why.

**An admin who wants less** leaves the binding out, or binds the same ClusterRole in single namespaces. Where the
scanner may not read a pod that runs the image, it goes on:

- It takes the logins in `adminPullSecrets`, and those of a pod that it may read.
- In the hub's own namespace it can always read pods, ServiceAccounts and Secrets, since its own Role allows it. The
  clusters' tokens and the key of vexplain's own authority are among them.
- Without a pod to go by, it tries up to four of the image's repositories, those of the hub's own cluster first.
  Otherwise an image could fail that this cluster pulls without any login.
- If the pull fails, its error says so: `registry artifacts.example: no credentials worked, no pull secret holds a login
  for it; the scanner isn't allowed to read some of the pods that run the image`. The same sentence can come for a pod
  that is gone, since without the permission the API server answers alike.

An image that was never scanned and that the scanner can't pull has no findings. In a playbook that lists findings, each
workload that runs it then has an error as its result. This lists what couldn't be judged, these workloads among it:

```sh
kubectl get results.fleet.vexplain.bedag.ch -l fleet.vexplain.bedag.ch/finding=none | awk 'NR == 1 || $4 == "error"'
```

**Version 1 promises what the settings of the built-in collectors do** ([the versions of the
APIs](api-versions.md#4-what-vexplain-promises)). Teams' pull secrets are the default then.

## 8. Limits

- **Whoever takes over the hub's manager can still get at what the scanner may read.** The manager itself may not read a
  team's Secret any more. But it starts the scanner's pods, and in Kubernetes, whoever may start pods in a namespace can
  use every account there. So an attacker who controls the manager could start a pod of their own with the scanner's
  account, or have Kubernetes write a token of that account into a Secret. Both worked when tried. For the scanner
  nothing changes: it keeps its permission, and the manager can't widen it. Where an admin leaves the scanner's binding
  out, there is nothing to get at. The spoke's manager can't do this, as long as the hub has a namespace of its own.
- **The hub's manager can create a Secret under any name in `vexplain-triage`,** and read none but the three there.
  Whoever takes it over before those three exist can have Kubernetes write a token of `vexplain-agent` into one of them,
  and read every Secret there with it. Where the scanner has its binding, the point above already reaches these Secrets
  by their names.
- **A collector under another name or another account needs a binding of its own.** The permissions don't follow the
  `Collector`. For the scanner that is the one on pull secrets too.
- **Deleting a `Collector` leaves its role and its binding.** `kubectl delete -f` with the collector's file takes them
  along. A built-in collector comes back with the next `kubectl apply` of the install.
- **An update that needs more permissions needs its file too.** Until that is applied, the collector is
  `CollectorFailing`, and `VexplainNotReady` reports it after 15 minutes.
- **After each start of its pod, `config-secrets`, `network-reach` or `workloads` is Ready until the next check, even if
  it can't read its cluster.** That is 30 seconds later by default. They ask for nothing until vexplain opens their
  stream, so the first check has nothing to read. Their records aren't renewed in that time. But
  `kubectl wait --for=condition=Ready` can succeed too early, and the 15 minutes of `VexplainNotReady` start anew.
- **Right after a repair, an old record can still count for a moment,** if vexplain asks while the first answer to the
  collector's watch is still coming in.
- **In one rare case it can count for up to a minute after the repair.** For that, the collector's connections have to
  be refused, not dropped, for longer than its grace, while the API server goes on for others. The collector then asks
  for its old watch again. If that is too old to go on, the API server answers with success first and sends the error
  after it, so the check takes the watch for one that runs. Some 20 lines could close this, but only by a guess from how
  soon a watch ends. The same can happen after a time in which the API server answered `429 Too Many Requests`.
- **A collector that goes on watching a kind that was removed on purpose stays `CollectorFailing`,** until its pod
  restarts or the kind is back. `network-reach`, the one built-in collector that watches kinds that a cluster may not
  have, stops such a watch by itself.
- **The check can't see every broken answer.** If something in front of the API server answers with status 200 and a
  page of its own, breaks the answers off midway, or fails each long list after its first page, old records can count
  for as long as that lasts, and up to a minute after, or as long as a `Retry-After` asked for. The same goes for a
  request that is never answered and for a watch that goes silent while its connection stays alive: the collector then
  looks healthy for as long as that lasts. client-go's own informers don't notice it either.
- **A collector's health now depends on its cluster's API server.** When that restarts, all collectors there that watch
  it can become `CollectorFailing` at once, and they send all their records again afterwards. Within the grace, no
  result changes.
- **Whoever may write a `Collector` or a `CollectorRuntimeConfig` can run an image of their own with a collector's
  permissions,** as today. Both are only for people who are trusted with vexplain's namespaces.
- **The scanner looks at 16 pods of an image at most,** as today. Bound in single namespaces, it can miss the one whose
  login works, when the image runs in many others. The scan then fails.
- **Without a pod to go by, the scanner tries four repositories of an image at most, those of the hub's own cluster
  first.** If that cluster has four or more and the scanner can pull from none of the four, it never gets to another
  cluster's repository, even with a login for it in `adminPullSecrets`. The scan then fails, and says why. A login for
  the hub's own registry there solves it.

## 9. What people see

An admin writes the same Secrets in the new namespace:

```sh
kubectl create secret generic llm-api-key -n vexplain-triage --from-file=api-key=./api-key
kubectl label secret llm-api-key -n vexplain-triage vexplain.bedag.ch/llm-api-key=true
```

If one is missing, the ModelConfig says where it was looked for: `the Secret vexplain-triage/llm-api-key does not exist,
or does not carry the label vexplain.bedag.ch/llm-api-key=true that the operator requires`. A ModelConfig says so at
once, and an MCPServer at its next check, some minutes later. Until the model's key is there, a case ends after five
tries, about four minutes, as `NoVerdict`, and its finding stays as it was.

Whoever adds a collector applies its file, with the `Collector`, its role and the binding. Without the role, the
`Collector` says so within half a minute: `the collector can't read its source: read /api/v1/pods: pods is forbidden:
User "system:serviceaccount:vexplain-system:vexplain-collector-hello" cannot list resource "pods" in API group "" at the
cluster scope`.

Teams see nothing of this. The address of `vexplain-mcp` inside the cluster is `vexplain-mcp.vexplain-triage.svc`. The
address that people use stays, since the Ingress keeps its host name.

## 10. Approaches

| Way | For | Against | |
|---|---|---|---|
| **One namespace for both programs, with their Secrets** | the line that Kubernetes draws itself; a Secret has any name; hub and spoke work like this | each program can read the other's Secrets | chosen |
| A namespace for each program | neither reads the other's Secrets | one more namespace | the owner chose one for both |
| The Secrets named in the Roles | no new namespace | another name for a Secret needs a change of a Role | dropped |
| A namespace for the Secrets alone, with a setting for it | the programs stay where they are | a setting that few use | the owner found it too much |
| **Whoever installs a collector binds its permissions** | vexplain holds none of them; an admin can read them in one file; fewer settings | that file has to be applied at an update too | the owner's pick |
| vexplain grants them, without the deny list | a collector needs no file for it | any collector gets what a built-in one has, and both managers hold it all | dropped |
| vexplain binds roles that the install brings | the same | both managers hold all of it, or may bind it to any account, their own too | dropped |
| **A collector notices by itself that it can't read,** at its start and while it runs | sees a missing permission, a refused token and a broken network; an author lists nothing | an author can leave it out | the owner's pick |
| The manager compares what a collector declares with what its account holds | it needs no help from the collector | it sees no token and no network, and no permission that an author forgot to declare; some 80 questions to the API server every 30 seconds | the owner found it too much |
| A check at the collector's start alone | the least work | a permission or the network can also go while the collector runs, and then an old pass stands | dropped |
| **The permission on pull secrets, bound to the scanner by the install** | nothing to add for teams' images; both managers lose it | the permission no longer follows the Collector | the owner's idea, chosen |
| A scanner that uses only the admin's logins | no permission on other namespaces at all | every private image on the hub's cluster loses its findings until an admin adds a login for it | dropped; an admin can still choose it |
| The managers keep the permission | nothing changes | a mistake in either can read every Secret of the cluster | dropped |

**Precedents.**

- Tekton runs its resolvers, which fetch from outside, in [a namespace of their
  own](https://github.com/tektoncd/pipeline/tree/v1.20.0/config/resolvers).
- Cilium's agent reads Secrets only in [a namespace made for
  them](https://github.com/cilium/cilium/blob/v1.20.6/install/kubernetes/cilium/values.yaml).
- In the Prometheus Operator, an admin [creates and binds the
  role](https://github.com/prometheus-operator/prometheus-operator/blob/v0.96.0/Documentation/platform/rbac.md) of the
  Prometheus pods.
- Crossplane 1 granted a provider the permissions that it asked for, within an admin's limit. Version 2 [took that
  out](https://github.com/crossplane/crossplane/issues/6487), since its maintainers knew of no use. The Kubernetes
  provider's example has [a binding beside the
  provider](https://github.com/crossplane-contrib/provider-kubernetes/blob/v1.5.0/examples/cluster/provider/provider-in-cluster.yaml).
- Crossplane doesn't check a provider's permissions. A provider is healthy when [its Deployment is
  available](https://github.com/crossplane/crossplane/blob/v2.5.0/internal/controller/pkg/runtime/runtime_provider.go#L197-L213),
  and the rest is up to the provider.
- kube-state-metrics and the Prometheus Operator count their own failed reads while they run, and ship
  [alerts](https://github.com/kubernetes/kube-state-metrics/blob/v2.21.0/jsonnet/kube-state-metrics-mixin/alerts.libsonnet)
  [on them](https://github.com/prometheus-operator/prometheus-operator/blob/v0.96.0/jsonnet/mixin/alerts/alerts.libsonnet).
- OpenTelemetry Operator's chart doesn't let it [grant its collectors
  anything](https://github.com/open-telemetry/opentelemetry-helm-charts/blob/opentelemetry-operator-0.132.0/charts/opentelemetry-operator/values.yaml)
  by default.
- Trivy Operator reads teams' pull secrets by default, and has [a value that turns it
  off](https://github.com/aquasecurity/trivy-operator/blob/v0.37.0/deploy/helm/values.yaml).
- Kyverno 1.18 reads the pull secrets of a pod where an admin [bound the permission in that
  namespace](https://release-1-18-0.kyverno.io/docs/policy-types/cluster-policy/verify-images/overview/).

## 11. What was tried, and what the build tests

**Tried** between 2026-12-30 and 2027-01-01, in a throwaway copy, on kind clusters with one node and Kubernetes 1.36,
with a fake model, a fake MCP server and a registry that asks for a login.

The namespace, with a new version over an earlier one:

- **The default layout:** a case ends with a proposal, and a team's private image is scanned with the team's pull
  secret. Both managers are refused the Secrets of other namespaces.
- **Everything in one namespace,** with the guide's overlay: the same works. What the overlay selects has changed since.
  It gives the same objects, but for one label of the Namespace.
- **A missing Secret:** the messages and the case of section 9.
- **The scanner without its binding, with one in a single namespace, and with an admin's login:** it ends as an error,
  works there and nowhere else, and works.
- **No Secret's value** was in any log or in any object but the Secrets.

The collectors' permissions, as a first install on an empty cluster:

- **Every built-in collector that ran was Ready within seconds.** Both managers were refused roles, bindings, and the
  Secrets, pods and ConfigMaps of other namespaces. A team's private image was scanned here too.
- **A collector from elsewhere,** `network-reach` from a file of its own: not ready without its role, Ready within 30
  seconds after it came, and nothing was left after `kubectl delete -f`. The manager still made its check then.
- **Removing vexplain** left no role, no binding and no namespace of it.

A collector that can't read its cluster any more:

- **Without a check of its own, an old pass stood** for as long as the trial lasted, three and a half minutes each,
  although the ConfigMap had got a key named `db_password`: once after a permission went that the collector hadn't
  declared, and once with its network cut.
- **With the check, and its network cut,** `config-secrets` was `CollectorFailing` after 13 seconds, and the pass was
  gone after 127, with a grace of 120. The result was held open until the network was back, and right 30 seconds later.
- **Its binding deleted:** it was no longer ready after 10 seconds. The watch that was open still brought the next
  change.
- **The four others that ran** stayed healthy all the while. Those that watch had the check too.
- **Three collectors at once, with the API server restarted:** `config-secrets` had lost its binding, `workloads` its
  token and `network-reach` its network. Seven seconds later none of the three was ready, and each said why. The pass
  was gone 112 seconds after the failure, with a grace of 120. `workloads`, whose token was refused, was ready again
  only with a new pod.
- **After the repair, the old pass came back for 32 seconds** in that trial, since the check didn't wait for the watches
  yet. Now it does, and in the same trial the result went from held open straight to the right warning.
  `config-secrets` was healthy again after 76 seconds. Against an API server alone it took 20 seconds once its
  permission was back, and one second once its network was. Both times its first stream held the new record.
- **Two hundred simulated repairs for each kind of failure,** with client-go's own informer, after seven minutes each:
  without the wait, old records came back in almost half of them, for up to 48 seconds. With it they came back in none,
  but for the rare case of section 8. A repaired collector was healthy again after some 28 seconds in the median and 83
  at most, where it had been some 15 and 30.
- **Against an API server alone:** a token that is refused, and a collector that never had its permission, fail the
  check too. Connections that break every few seconds don't.
- **A collector that sends everything again:** 10,000 unchanged records of 1 KB took the manager half a second, and it
  wrote none of them. That was in one process, with the records in memory.

**Tried with what was built,** on 2027-01-02, with both halves together: two new kind clusters, installed by the guides as
they are written, and the same stand-ins.

- **A first install of both clusters:** every collector was Ready, `vulnerabilities` among them. Both managers were
  refused other namespaces' Secrets, and a case ended with a proposal. A team's private image was scanned with the
  team's pull secret, and one of the other cluster with an admin's login.
- **Without the scanner's binding:** the scan's message said that the scanner may not read some of the pods, and the
  result was an error. An admin's login made it work, and so did a binding in one namespace, there alone.
- **A collector that loses its permission, its network or its token,** one after the other, with a grace of 120 seconds:
  `config-secrets` said so after 29, 12 and 0 seconds, and why. The old pass was gone after 91, 118 and 108, as held
  open. The access then came back, and the result went to the right warning 30 to 50 seconds later. The old pass
  didn't show again. Nor did one of 600 ConfigMaps that had all changed meanwhile.
- **A kind that goes away:** with the HTTPRoute's CRD deleted, `network-reach` failed its check after 27 seconds and named
  the kind. It was healthy again 91 seconds later, in the same pod.
- **No Secret's value** was in a log, in an object but the Secrets, in a metric or in the ledger. The logs of the scans'
  pods weren't searched, since these pods are gone within seconds.
- **The rest worked as designed:** a Secret that comes later, a collector from elsewhere, an apply over the running
  install, vexplain removed and installed again, everything in one namespace, and names of one's own.
- **The end-to-end suite,** which CI runs on every pull request, passes in the new layout.

**Tried against test servers only, and not on a cluster:** the answer 404 from something in front of the API server, and
`Retry-After`.

**Not tried:** the collectors' own check on a large cluster, where a collector sends all its records again after each
failure, the order of the repositories on a cluster, a change between two releases, a real registry, sign-in through an
Ingress, a real Prometheus, and a GitOps tool.

## 12. Size, and the documents that change

Three pull requests: the namespace, the collectors' permissions with their own check, and the scanner's. Without
documents, tests and generated files, the first adds some 180 lines, the second takes out some 900 more than it adds,
and the third adds some 70. The check itself takes some 180 lines in the SDK, and a line in each of the four built-in
collectors that watch.

- **Guides:** `docs/remote-spokes.md`, on namespaces, private registries and uninstalling. `docs/triage.md`, every
  `vexplain-hub` that means a Secret of the agent's side, and "What each part can reach". `docs/collectors.md`, on
  permissions, the health check and the scanner. `docs/metrics.md` and `README.md`, the namespace. `AGENTS.md` and
  the collector template's `README.md`, who gives a collector its permissions.
- **Designs:** [the architecture](architecture.md), sections 5, 11 and 12; [the triage plane](triage-plane.md),
  sections 15, 16 and 21; [remote spokes](remote-spokes.md), sections 3 and 10; [CronJobs](cronjobs.md), sections 6
  and 7; decision [0012](../decisions/0012-hub-and-spoke.md), its status line.
- **The collector API:** [its design](collector-api.md), section 5, which loses the declared permissions, and section 7,
  which says when a collector is healthy. The `.proto` file says it too, since authors in other languages see only that.
- **The Helm chart, when it comes:** a value for the namespace's name and one for not creating it, one switch for the
  whole part, and a value that leaves the scanner's binding out. Each built-in collector comes with its account, its
  role and its binding, and one that is switched off takes them along. An uninstall keeps the namespace, since an
  admin's Secrets lie in it.
