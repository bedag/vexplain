# vexplain: who can read which Secrets

- **Status:** approved by the owner on 2026-12-30. Statements marked **[call]** were the designer's proposals. The owner
  approved them with the design, so they stand, and they are the first candidates to revisit. Section 6 came later: the
  owner picked it on 2027-01-01. The [plan](../plans/2027-01-01-secrets.md) builds both.
- **Part of:** the [architecture](architecture.md). It adds a namespace to those of decision
  [0012](../decisions/0012-hub-and-spoke.md).
- **Covers:** which program of vexplain can read which Secrets, the namespace of `vexplain-mcp`, `vexplain-agent` and
  the advisories server, and who gives a collector its rights.
- **Decisions:** [0055](../decisions/0055-the-agents-servers-have-a-namespace-of-their-own.md) for the namespace,
  [0056](../decisions/0056-only-the-scanner-reads-secrets-of-other-namespaces.md) for the Secrets of other namespaces,
  [0058](../decisions/0058-whoever-installs-a-collector-binds-its-rights.md) for the collectors' rights.

## 1. In one paragraph

`vexplain-mcp` and `vexplain-agent` handle text from outside, and both can list every Secret in the hub's namespace,
among them the hub's token for each cluster and the key of its certificate authority. So they move into a namespace of
their own, `vexplain-triage`, with the Secrets that they need. Both managers can read any Secret of the hub's cluster by
its name, for one reason: the hub's manager grants that right to the scanner, and Kubernetes lets it grant only what it
holds. So vexplain stops granting. The install binds the rights of the built-in collectors, whoever adds another
collector binds that one's, and both managers lose them.

## 2. Goals and non-goals

**Goals**

- A program that handles text from outside can't reach the hub's tokens and keys.
- A mistake in a manager's code can't read a Secret of another namespace.
- Whoever installs a collector decides what it may do, and can read it in one file.
- An admin gives a Secret any name, as today.
- A team's private image is scanned as today, with no login to add.
- Nothing here moves a result towards pass: a right or a Secret that is missing ends as an error.
- A newer version can be applied over this one. The install holds no Secret, so it overwrites nobody's keys, and the
  names stay.

**Non-goals**

- Keeping the Secrets of `vexplain-mcp` and `vexplain-agent` from each other. One namespace holds both.
- Holding back somebody who has taken over the hub's manager (section 8).
- The other clusters. vexplain holds no right there on Secrets of other namespaces, today either.
- **Moving an install from before this change.** Until version 1, every install can be removed and made again, as the
  owner decided on 2027-01-01. That deletes everything in it, people's decisions and the ledger too. From then on, such
  a change would need steps that copy the Secrets and delete the former programs, since `kubectl apply` deletes nothing.

## 3. Who reads which Secrets on the hub's cluster

Through the Kubernetes API. What is mounted into a pod, such as its own certificate, isn't in the table.

| | Today | With this design |
|---|---|---|
| The hub's manager | any, by its name | those in `vexplain-hub`, and the three certificates in `vexplain-triage`, by their names |
| The spoke's manager | any, by its name | those in `vexplain-system`, by their names |
| The scanner | any, by its name | the same |
| A collector that somebody adds | any, by its name, if it asks for it | what an admin binds to it |
| `vexplain-agent`, `vexplain-mcp` | lists all in `vexplain-hub` | lists all in `vexplain-triage` |
| The advisories server, the pods that unpack images | none | none |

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
could create the account and have its rights. So the install takes each namespace from an account that it ships, and a
test looks through both ways for a default name that was left behind.

## 6. Whoever installs a collector binds its rights

A collector declares what it needs from the Kubernetes API. Until now vexplain granted it, within two ceilings that the
built-in collectors set. So any collector got what one of these has, by asking: `get` on every Secret by its name, and
`list` on every ConfigMap. Both managers held all of it, since Kubernetes lets them grant only what they hold.

**vexplain grants nothing any more.** Whoever installs a collector binds a role with the rights that it declares to its
account, `vexplain-collector-<name>`. vexplain asks the API server every 30 seconds whether the account holds them.
While one is missing, the collector is `MissingPermissions`, with the list, and vexplain uses nothing of it.

- **The install does this for the built-in collectors.** It ships a file for each, with its account, its role and the
  binding, and the manager takes the account over.
- **A collector from elsewhere brings such a file itself,** with its `Collector` in it. An admin can read there what it
  may do, before they apply it.
- **Both managers lose what they held only to grant it:** the rights on Secrets, pods and ConfigMaps of every namespace,
  and the writes on roles and bindings.
- **What goes:** `spec.collectors` of the OperatorConfig, with the mode and the deny list; both ceilings and their
  labels; the reason `PermissionsNotAllowed`; and the rule that keeps three names from Collectors.
- **Some names stay as they are from version 1 on,** since others write them into files of their own: that of the
  account, those of the managers' namespaces, and those of the roles `vexplain-collector-<name>` and
  `vexplain-scanner-pull-secrets`.

**A declared right that goes missing never leads to a pass.** The collector's stream ends, and its records count as
stale once its grace is over, 300 seconds by default. The findings that rest on them are then held open.

**One that isn't declared can.** vexplain looks at the declared rights alone. If a role gives its collector more, and
the collector loses that part while it runs, its old records go on counting, and a pass that rests on them stands until
the collector starts again. Until now this took an admin who binds more than a collector declares. From now on, whoever
writes a collector's role has to keep the two alike:

- For each built-in collector, a test compares its role with what it declares, in both directions. The one exception is
  the scanner's right on pull secrets (section 7).
- The guide tells authors to declare every right that they use. The SDK's conformance kit makes the same comparison, for
  a test of their own.
- **What remains is an author who does neither.**

## 7. Only the scanner reads Secrets of other namespaces

**The rule:** a manager reads no Secret of another namespace, but for the three certificates in `vexplain-triage`. Of
the collectors that the install brings, only the scanner does, for an image that it scans.

- **The install binds the ClusterRole `vexplain-scanner-pull-secrets` to the scanner's account,** with a
  ClusterRoleBinding of the same name, where the hub watches its own cluster. A hub that doesn't watch it gets no
  binding: the scanner reads the pods of the hub's own cluster alone.
- **The scanner doesn't declare this right,** since it also works without it. That is safe here: it only reads while it
  scans an image, and a read that is refused fails that scan.

**An admin who wants less** leaves the binding out, or binds the same ClusterRole in single namespaces. Where the
scanner may not read a pod that runs the image, it goes on:

- It takes the logins in `adminPullSecrets`, and those of a pod that it may read.
- Without a pod to go by, it tries up to four of the image's repositories, those of the hub's own cluster first.
  Otherwise an image could fail that this cluster pulls without any login.
- If the pull fails, its error says so: `registry artifacts.example: no credentials worked, no pull secret holds a login
  for it; the scanner isn't allowed to read some of the pods that run the image`.

The image then has no findings, and each workload that runs it has an error as its result. This lists what couldn't be
judged, these workloads among it:

```sh
kubectl get results.fleet.vexplain.bedag.ch -l fleet.vexplain.bedag.ch/finding=none | awk 'NR == 1 || $4 == "error"'
```

**Version 1 promises what the settings of the built-in collectors do** ([the versions of the
APIs](api-versions.md#4-what-vexplain-promises)). Teams' pull secrets are the default then.

## 8. Limits

- **The hub's manager stays one step away from the scanner's right.** It creates the scanner's Deployment and may create
  Secrets in `vexplain-hub`. So whoever takes it over can start a pod with the scanner's account, or have Kubernetes
  write a token of that account into a Secret. Both worked when tried. The spoke's manager really loses the right, as
  long as the hub has a namespace of its own.
- **The hub's manager can create a Secret under any name in `vexplain-triage`,** and read none but the three there.
  Whoever takes it over before those three exist can have Kubernetes write a token of `vexplain-agent` into one of them,
  and read every Secret there with it. Where the scanner has its binding, the point above already reaches these Secrets
  by their names.
- **A collector under another name or another account needs a binding of its own.** The rights don't follow the
  `Collector`. For the scanner that is the one on pull secrets too.
- **Deleting a `Collector` leaves its role and its binding.** `kubectl delete -f` with the collector's file takes them
  along. A built-in collector comes back with the next `kubectl apply` of the install.
- **An update that needs more rights needs its file too.** Until that is applied, the collector is `MissingPermissions`,
  and `VexplainNotReady` reports it after 15 minutes.
- **Whoever may write a `Collector` or a `CollectorRuntimeConfig` can run an image of their own with a collector's
  rights,** as today. Both are only for people who are trusted with vexplain's namespaces.
- **The scanner looks at 16 pods of an image at most,** as today. Bound in single namespaces, it can miss the one whose
  login works, when the image runs in many others. The scan then fails.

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
`Collector` says what is missing: `The service account vexplain-collector-hello lacks permissions that the collector
declares: list pods across the cluster; watch pods across the cluster.`

Teams see nothing of this. The address of `vexplain-mcp` inside the cluster is `vexplain-mcp.vexplain-triage.svc`. The
address that people use stays, since the Ingress keeps its host name.

## 10. Approaches

| Way | For | Against | |
|---|---|---|---|
| **One namespace for both programs, with their Secrets** | the line that Kubernetes draws itself; a Secret has any name; hub and spoke work like this | each program can read the other's Secrets | chosen |
| A namespace for each program | neither reads the other's Secrets | one more namespace | the owner chose one for both |
| The Secrets named in the Roles | no new namespace | another name for a Secret needs a change of a Role | dropped |
| A namespace for the Secrets alone, with a setting for it | the programs stay where they are | a setting that few use | the owner found it too much |
| **Whoever installs a collector binds its rights** | vexplain holds none of them; an admin can read them in one file; fewer settings | that file has to be applied at an update too | the owner's pick |
| vexplain grants them, without the deny list | a collector needs no file for it | any collector gets what a built-in one has, and both managers hold it all | dropped |
| vexplain binds roles that the install brings | the same | both managers hold all of it, or may bind it to any account, their own too | dropped |
| **The right on pull secrets bound to the scanner by the install** | nothing to add for teams' images; both managers lose it | the right no longer follows the Collector | the owner's idea, chosen |
| A scanner that uses only the admin's logins | no right on other namespaces at all | every private image on the hub's cluster loses its findings until an admin adds a login for it | dropped; an admin can still choose it |
| The managers keep the right | nothing changes | a mistake in either can read every Secret of the cluster | dropped |

**Precedents.**

- Tekton runs its resolvers, which fetch from outside, in [a namespace of their
  own](https://github.com/tektoncd/pipeline/tree/v1.20.0/config/resolvers).
- Cilium's agent reads Secrets only in [a namespace made for
  them](https://github.com/cilium/cilium/blob/v1.20.6/install/kubernetes/cilium/values.yaml).
- In the Prometheus Operator, an admin [creates and binds the
  role](https://github.com/prometheus-operator/prometheus-operator/blob/v0.96.0/Documentation/platform/rbac.md) of the
  Prometheus pods.
- Crossplane 1 granted a provider the rights that it asked for, within an admin's limit. Version 2 [took that
  out](https://github.com/crossplane/crossplane/issues/6487), since its maintainers knew of no use. The Kubernetes
  provider's example has [a binding beside the
  provider](https://github.com/crossplane-contrib/provider-kubernetes/blob/v1.5.0/examples/cluster/provider/provider-in-cluster.yaml).
- OpenTelemetry Operator's chart doesn't let it [grant its collectors
  anything](https://github.com/open-telemetry/opentelemetry-helm-charts/blob/opentelemetry-operator-0.132.0/charts/opentelemetry-operator/values.yaml)
  by default.
- Trivy Operator reads teams' pull secrets by default, and has [a value that turns it
  off](https://github.com/aquasecurity/trivy-operator/blob/v0.37.0/deploy/helm/values.yaml).
- Kyverno 1.18 reads the pull secrets of a pod where an admin [bound the right in that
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

The collectors' rights, as a first install on an empty cluster:

- **Every built-in collector that ran was Ready within seconds.** Both managers were refused roles, bindings, and the
  Secrets, pods and ConfigMaps of other namespaces. A team's private image was scanned here too.
- **A collector from elsewhere,** `network-reach` from a file of its own: `MissingPermissions` without its role, Ready
  within 30 seconds after it came, and nothing was left after `kubectl delete -f`.
- **A declared right that goes while the collector runs,** with a grace of 120 seconds: the pass was gone 122 seconds
  after the last heartbeat. Once the install was applied again, the result was right within 30 seconds.
- **One that isn't declared:** the pass stood until the collector was started again after three and a half minutes,
  although the ConfigMap had got a key named `db_password`.
- **Removing vexplain** left no role, no binding and no namespace of it.

**Not tried:** the end-to-end suite, a second cluster, the `vulnerabilities` collector, one namespace or other names
together with the collectors' rights, removing vexplain and installing it again, the scanner's sentence on what it may
not read and the order of the repositories on a cluster, sign-in through an Ingress, a real Prometheus, and a GitOps
tool.

**The build tests:** the end-to-end suite in the new layout, and on kind both halves together: a first install of two
clusters by the guides, a right that goes while its collector runs, a collector from elsewhere, everything in one
namespace, names of one's own, a newer version over the install, and vexplain removed and installed again, as the plan
lists it.

## 12. Size, and the documents that change

Three pull requests: the namespace, the collectors' rights, and the scanner's. Without documents, tests and generated
files, the first adds some 180 lines, the second takes out some 600 more than it adds, and the third adds some 70.

- **Guides:** `docs/remote-spokes.md`, on namespaces, private registries and uninstalling. `docs/triage.md`, every
  `vexplain-hub` that means a Secret of the agent's side, and "What each part can reach". `docs/collectors.md`, on
  permissions, the conformance kit and the scanner. `docs/metrics.md` and `README.md`, the namespace. `AGENTS.md` and
  the collector template's `README.md`, who gives a collector its rights.
- **Designs:** [the architecture](architecture.md), sections 5, 11 and 12; [the triage plane](triage-plane.md),
  sections 15, 16 and 21; [remote spokes](remote-spokes.md), sections 3 and 10; [the collector API](collector-api.md),
  section 5; [CronJobs](cronjobs.md), sections 6 and 7; [the versions of the APIs](api-versions.md), section 4, the names
  that stay, already with this design; decision [0012](../decisions/0012-hub-and-spoke.md), its status line.
- **The Helm chart, when it comes:** a value for the namespace's name and one for not creating it, one switch for the
  whole part, and a value that leaves the scanner's binding out. Each built-in collector comes with its account, its
  role and its binding, and one that is switched off takes them along. An uninstall keeps the namespace, since an
  admin's Secrets lie in it.
