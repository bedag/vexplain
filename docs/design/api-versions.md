# vexplain: the versions of the APIs

- **Status:** agreed by the owner on 2026-12-30, with the new names for the evidence types and the changes of section 7.
  The first release candidate brings it.
- **Part of:** the [architecture](architecture.md), section 8. It changes what the [data plane](data-plane.md) serves,
  the [collector API](collector-api.md), and the names of the built-in evidence types.
- **Covers:** which kinds people may rely on and what vexplain promises for them; how two versions are served side by
  side; the names of the evidence types; what changes before the promise starts; and what an install does at the
  upgrade.
- **Decisions:** [0049](../decisions/0049-beta-is-what-works-without-the-agent.md) and
  [0050](../decisions/0050-a-types-version-counts-its-schemas.md).

## 1. In one paragraph

Every kind says `v1alpha1` today, and the collector API `v1alpha2`, so nobody can tell what they may rely on. What works
without the agent becomes beta: rules, playbooks, collectors, spokes, evidence, results and reports, and the collector
API. What exists only for the agent, `vexplain-mcp` and decisions stays alpha, as a preview. The first release candidate
serves both versions of the beta kinds, with the same fields over the same objects: `kubectl`, the guides, the samples
and the dashboards use `v1beta1`, while vexplain's own programs, and what is stored, stay on `v1alpha1` for one more
release. So there is a way back, and a cluster may stay on its version while the hub moves on. The six evidence types of
the data plane are named for their schema alone, such as `ch.bedag.vexplain.sbom.v1`, and the hub understands their
former names. Three checks get stricter and a Job's labels become its own, since the promise wouldn't allow either
later.

## 2. Goals and non-goals

**Goals**

- Who writes a rule, a playbook or a collector can tell from the version what stays, and for how long.
- An upgrade takes nothing away, and a manifest or a script that names a kind's former version goes on working.
- A cluster may be upgraded later than the hub, since platforms upgrade their clusters one after the other.
- There is a way back.

**Non-goals**

- **No `v1` yet.** It comes once others have built on the beta.
- **No conversion.** Both versions have the same fields, so no webhook stands between a cluster and its objects.
- **No promise for the preview,** also where a beta kind holds a part of it.

## 3. What is beta

In Kubernetes a version belongs to a kind and not to its group, so no kind moves to another group and no RBAC role
changes.

| Group | Beta, `v1beta1` | Alpha, `v1alpha1` |
|---|---|---|
| `config` | Rule, Playbook, Collector, CollectorRuntimeConfig, OperatorConfig, Spoke | AgentProfile, ModelConfig, MCPServer |
| `cluster` | SpokeEvidence, ResourceReport, ClusterResourceReport | |
| `fleet` | HubEvidence, Result, EvidenceRow | LedgerEntry; CollectorHeartbeat, which only vexplain reads |
| `triage` | | Investigation, Assessment, Verdict |
| the collector API | `v1beta1` | |

Two beta kinds hold a part for the agent, `spec.triage` of a Playbook and `spec.agent` of the OperatorConfig. Their
descriptions say that they are a preview.

## 4. What vexplain promises

The measure is Kubernetes' [deprecation policy](https://kubernetes.io/docs/reference/using-api/deprecation-policy/).

**The promise starts with the first release candidate.** Until then a field may still change, in both versions at once,
so what the guides or the smoke tests bring up needs no further version.

**Beta**

- Within a version no field goes, changes its meaning or gets stricter. Optional fields may be added, and new values
  where the description says that more may follow.
- The same holds for what people build on it: the variables and functions that a rule may use, the fields of the
  evidence types, the settings of the built-in collectors, and the labels and properties that the guides name. A rule
  that works today works after an upgrade.
- vexplain may add properties of its own to a result, and never uses a name with a dot. So give yours one, such as
  `vex.status`.
- A change that would break this comes as a new version beside the old one. The old one is served for 9 more months or 3
  more releases, whichever is longer.

**Alpha**

- Anything may change with a release, and its notes say what to do.
- Investigations, Assessments, Verdicts and the ledger live through every upgrade all the same.

**Not covered:** metrics, the dashboards, the Go code, the text of messages, the properties that the sample rules give,
how long a result stays after its finding is gone, and the settings of the `triage` collector. The SDK for collectors
has version numbers of its own.

## 5. How both versions are served

| Part | How |
|---|---|
| **The kinds of `config`** | Each CRD of a beta kind lists `v1beta1` as a copy of `v1alpha1`, served and not stored. Kubernetes converts by changing the version's name, as the schemas are the same |
| **The kinds of the API servers** | The same storage serves both versions. Each answer names the version that was asked for |
| **The aggregation layer** | An APIService for each version, with the same Service and authority. `v1beta1` comes first in its group, so `kubectl` shows it |
| **vexplain's programs** | They ask for `v1alpha1` for one more release, and what is stored stays in it |
| **The collector API** | gRPC finds a service by its full name, which holds the version, and the messages are the same. vexplain asks under `v1beta1`. A collector built with the SDK answers under `v1alpha2` too, for a cluster that isn't upgraded yet |
| **What people read** | The guides, the samples, the install's own manifests and the dashboards use `v1beta1` for the beta kinds |

- **A collector that knows only the former name of its API** answers `Unimplemented` to a call under the new one. Its
  Collector then says `UnsupportedAPIVersion`, and to build it with the new SDK, where it would otherwise count as
  failing.
- **The hub goes first.** A record under a type's new name means nothing to a hub of the release before: its rules would
  find no evidence, and hold their findings open. A cluster may follow at any time while the hub serves both versions.

## 6. The names of the evidence types

| Before | Now |
|---|---|
| `ch.bedag.vexplain.config-secrets.v1alpha1` | `ch.bedag.vexplain.config-secrets.v1` |
| `ch.bedag.vexplain.exposure.v1alpha1` | `ch.bedag.vexplain.exposure.v1` |
| `ch.bedag.vexplain.presence.v1alpha1` | `ch.bedag.vexplain.presence.v1` |
| `ch.bedag.vexplain.sbom.v1alpha1` | `ch.bedag.vexplain.sbom.v1` |
| `ch.bedag.vexplain.scanner.image-contents.v1alpha1` | `ch.bedag.vexplain.scanner.image-contents.v1` |
| `ch.bedag.vexplain.vulnerable-packages.v1alpha1` | `ch.bedag.vexplain.vulnerable-packages.v1` |

- **The number counts schemas,** not the maturity of an API. It changes when a rule that reads the type would break. A
  collector's own types may be named so from the start.
- **`ch.bedag.vexplain.triage.v1alpha1` keeps its name,** as it belongs to the preview.
- **The hub understands the former names of what a cluster delivers:** its copy of a record and its heartbeat of a
  collector have the new name, and a maximum age that is set under the former name counts. So a cluster that stays
  behind goes on being judged.
- **A type keeps its fields for the rules while a cluster is behind.** The clusters then declare different schemas, at
  least in the name and the texts. Until now the hub read such a type without a schema, and a rule that writes one of
  its values into a property could stop compiling, with its whole playbook. Now the schema counts that holds all that
  the others do. That is the newest one, since a version only adds to a type. So the promise to rules holds for later
  releases too.
- **When the cluster follows, the hub keeps its copy.** The cluster's record comes under the new name before the one
  under the former name goes, and both are one record on the hub. While the cluster holds both, the hub copies the one
  under the new name. When one of them goes, the copy goes on as that of the other, so no finding is missing in between.
- **What is kept from before stays readable:** `vexplain-mcp` shows a ledger entry whose record has a former name, and
  what a decision was based on has the same hash as before, so decisions go on counting.
- **Rules, playbooks, roles and conditions name the new types.** A playbook whose findings have a former name turns not
  Ready, since nothing produces them, and shows errors; a rule that reads one holds its findings open. Neither passes
  anything.

## 7. What changes before the promise starts

| What | Who notices |
|---|---|
| **An admin may only shorten a maximum age.** A `spec.produces` of a Collector that is longer than the age that the collector declares makes the Collector `ProducesInvalid`. Where the collector declares none, any age is allowed | Whoever set a longer one: the Collector isn't Ready until it is corrected |
| **A record dated more than 5 minutes ahead is refused** as `Malformed`, by the clock of whoever takes it from the collector, where its type has a maximum age. Today it stays current past that age, and a pass can stand on it | Whoever runs a collector of such a type on a clock that is wrong: its subjects read as missing evidence, and its Collector's status says why. None of the built-in collectors |
| **An operation takes at most two thirds of the maximum age of what it returns,** or its answer can be out of date when it arrives. A collector that declares more is `PackageInvalid` | None of the built-in collectors |
| **A Job's labels are its own,** as a CronJob's are, and no longer those of its pods | Whoever has an allowed owner label on the pod template alone, while the Job has labels of its own |

- **The hub looks at the time too, when it judges:** a record of a type with a maximum age that is dated more than 5
  minutes ahead of the hub's clock is out of date. This covers a cluster whose clock runs ahead, which passes its own
  check, and one that isn't upgraded yet. The hub still copies such a record, since refusing it there would take away
  all evidence of a cluster whose clock is wrong.
- **Without a maximum age, a record is taken whatever its date.** The built-in types have none, so vexplain
  doesn't judge them by their date. Refusing them would take away every image of a cluster, with its open findings,
  because one clock is wrong.
- **The clocks still have to agree.** Once the hub's clock has reached such a date, the record counts by it, so it stays
  current too long by as much as the cluster's clock is wrong. The guide for remote clusters says so.
- **A collector's sign of life that is dated ahead counts from when the hub hears of it.** The built-in types have no
  maximum age: their evidence counts while its collector is alive. Until now, a collector that was gone seemed alive
  for a day longer where its cluster's clock was a day ahead, and a pass could stand on what it had said.
- **5 minutes** are what Kerberos allows two clocks to differ by default.
- **`spec.outcome` and `spec.properties` of a Rule stay in the schema,** though vexplain has refused both since rules
  became expressions. If they went from it, the API server would drop them without a word, and another rule could pass a
  finding that this one was meant to hold. The promise leaves them out, and they go with the next version.

## 8. What the descriptions have to say

A description is what vexplain promises, so these get corrected before the promise starts.

| Where | Has to say |
|---|---|
| Playbook, `match.clusters` | The hub's own cluster has the labels of its Spoke |
| Playbook, `triage`; OperatorConfig, `agent` | A preview, which may change with any release |
| Rule, `outcome` and `properties` | Refused, and not part of the promise |
| A report's `timestamp` | When the result last changed |
| An EvidenceRow's `state`; the `reason` of a subject's own result | More values may follow. `outcome`, and `result` in a report, stay closed: they are OpenReports' five words |
| OperatorConfig, `ownerAttribution.workloadLabels`; presence, `labels` | A Job's labels are those of its own object |
| presence, `pods` | The pods that run or ran the digest, or name the image where `digestKind` is `Reference`. Finished ones can count too, and one that is gone may still be listed. At most 16 are listed, among them one of each platform, and more only on more than 16 platforms |
| presence, the type and `workloads` | Every workload in vexplain's scope that runs the digest. One whose pods have finished can be listed too. A record's resources name the first 4096; `workloads` lists all |
| exposure, `external.unchecked` | More values may follow |
| exposure, an entry point's `protocol` | Absent without a port, and where the collector doesn't know the listener's |
| exposure, a widening's `reason` | A text for people, which may change |
| config-secrets, `detectors` | They can change with gitleaks' version |
| vulnerable-packages, `cvss` | The vulnerability's vectors; absent where vexplain knows none |
| vulnerable-packages, `packageID` | It changes with the package's version and its place, and can change with the scanner's version, so it names no package across images or scans |
| vulnerable-packages, `packageType` | The producer's type of the package |
| vulnerable-packages, the coverage | The SBOM's |
| sbom, the coverage | What it measures: for the scanner, the share of the image's program files that its packages own, 100 without any. Another producer may measure otherwise |
| The lists of `digestKind` and a container's `kind` (presence), `internalReach`, `unseen` and `protocol` (exposure), `via` (config-secrets) and `format` (sbom) | More values may follow |
| The enums of the collector API | More values may follow. vexplain refuses a collector that declares a role, a scope, a `when` or an `onChange` that it doesn't know |
| The events of a collector's stream | More types may follow, and more kinds of items beside an event and a feed change. vexplain ends the stream of a collector that sends one that it doesn't know, or the change in it would be lost and the old record would stand. So a collector sends a later one only when vexplain's request asks for it, as a Kubernetes client asks for bookmarks |
| The settings `nodePorts`, `hostPorts` and `hostNetwork` of network-reach, and `databaseUpdates` of vulnerabilities | More values may follow |

## 9. The upgrade

1. **Before:** build your own collectors with the new SDK, and roll them out. They answer to the old and the new
   vexplain. A collector that isn't rebuilt can't be used after the upgrade of its cluster, and its evidence goes out of
   date. One that takes or delivers one of the six types names it, so it goes together with the hub, and on another
   cluster after it. Switch the agent off, and on again after the scans: a case that an agent works on while the
   findings are gone in step 2 can end without a verdict. Then look through section 7.
2. **The hub first,** with the new type names in its rules, its playbooks, the `spec.produces` of its Collectors and the
   roles that name a type, and with the new dashboards. Its manager stands still until the new rules are there, or it
   would judge them with the old program and write every result twice. The CRDs go before the rules, on their own, since
   the release's rules say `v1beta1`. A GitOps tool that applies the manifests is paused before the manager is stopped,
   and runs again once Git holds the new release and the renamed manifests. Otherwise it starts the earlier manager on
   the new rules. A patch or a replacement of an overlay whose `target` or `select` names `v1alpha1` is left out without
   an error, and the cluster's name, for example, is `local` again. Without a version it fits both releases, as in the
   guide for remote clusters. A patch of a beta kind that is written as an object has to say `v1beta1`, and fails
   otherwise. Rules, playbooks, Investigations, Assessments, Verdicts and the ledger stay as they are. The scanner looks
   at every image again under the new names. Until it has, a report shows an error for the image in place of its
   findings. What needs action is counted too low until then, and what is overdue for three days more. The findings come
   back as new results, so how long each has been there starts over. An image that its registry no longer has can't be
   scanned again: its workload runs on, and has no findings until it gets another image. A case that waits for a
   person's agent keeps its place.
3. **The other clusters,** at any time after it.
4. **When it suits you:** write `v1beta1` in your own manifests of the beta kinds.
5. **At the end,** delete what the hub's collectors stored under the former names, which nothing reads any more. There
   can be more of it than the hub gives in one answer, so list the names first and delete them a hundred at a time.

**The way back** is the files of the version before, with the rules and the dashboards of then. The clusters that are
upgraded already go back first, since the earlier hub doesn't know the new names. While step 5 waits, the earlier SBOMs
are still there, so nothing is scanned again. What was stored under the new names goes as in step 5. Applying files
deletes nothing, so the two new APIServices go by hand, on each cluster that has them: the version before doesn't serve
them, Kubernetes takes them for broken, and the deletion of a namespace can wait for them:

```sh
kubectl delete apiservices --ignore-not-found v1beta1.cluster.vexplain.bedag.ch v1beta1.fleet.vexplain.bedag.ch
```

An object that server-side apply has written as `v1beta1`, the install's own among them, refuses the next apply once an
install no longer serves that version, until its list of who set which field names the earlier one. Emptying the list
would do too, but then the next apply drops what was set by hand, such as the agent's switch, or keeps what only the
newer manifest had. The commands name the version, since `kubectl` remembers the newer one for a while:

```sh
for kind in collectors collectorruntimeconfigs operatorconfigs playbooks rules spokes; do
  kind=$kind.v1alpha1.config.vexplain.bedag.ch
  for name in $(kubectl get $kind -o jsonpath='{.items[*].metadata.name}'); do
    fields=$(kubectl get $kind $name --show-managed-fields -o jsonpath='{.metadata.managedFields}' |
      sed 's#vexplain.bedag.ch/v1beta1#vexplain.bedag.ch/v1alpha1#g')
    kubectl patch $kind $name --type=merge -p '{"metadata":{"managedFields":'"$fields"'}}'
  done
done
```

## 10. A later release, before version 1

It moves vexplain's programs and the stored objects to `v1beta1`, and stops serving `v1alpha1` for the beta kinds. By
then:

- **Every cluster runs the first release candidate or a later version.** An earlier one doesn't serve `v1beta1`, so the
  hub couldn't read it any more.
- **A Result names its playbook with the playbook's version,** in its owner reference. The hub has to take the two
  versions for the same, or every result gets a new time.
- **The former version stays listed in the CRDs,** though no longer served. Without it, server-side apply fails for
  every object that was ever applied with it.
- **The APIServices of `v1alpha1` are deleted by hand,** since applying files deletes nothing. The `fleet` group keeps
  its own while the ledger is a preview.
- **The translation of the clusters' type names goes.** The one for the ledger and the hash of a decision stays.

## 11. Approaches

| Approach | Trade-off | |
|---|---|---|
| Beta kind by kind, both versions served | One more version in the CRDs and the API servers; a way back, and no order among the clusters | **chosen** |
| Replace `v1alpha1` at once | Kubernetes refuses it while objects are stored in it. The hub would go last and lose its store, without a way back | |
| A group of its own for the preview | A cleaner line, at the price of moving everyone's profiles and roles | |
| Make a whole group beta | It would promise the ledger and the agent's kinds too | |

**The type names:**

| Approach | Trade-off | |
|---|---|---|
| New names, now | Rules, playbooks and roles change once, and every image is scanned again | **chosen** |
| The names stay | Nothing changes, and every rule says alpha for good, with a sentence that it doesn't count | |
| Rules may use both names | Works for a rule's inputs, and not in roles, conditions and dashboards: much code for few rules | |
| Every cluster changes on the same day | No translation, and no cluster may stay behind | |
| Carry the SBOMs over to the new names | No scan at the upgrade, and an image that its registry no longer has keeps its findings, for code that runs once | |

## 12. Testing

- **Both versions of a kind are one object:** written in one and read in the other, on both API servers. The CRDs of an
  install hold both versions with one schema.
- **A cluster that stays behind:** its record arrives under the new name, and the hub's copy stays when the cluster
  follows. Its heartbeat has the new name, with the maximum age that is set there. A rule that relies on a field's type
  goes on compiling.
- **What is kept:** a ledger entry under a former name is shown, the hash of a decision is pinned to a fixed value, and
  a case that waits stays in its queue while its image is scanned again.
- **The specs of remote clusters run against a cluster of an earlier checkout** when the suite is told where it is, and
  one more upgrades that cluster while the hub reads it. So each release can be tried with the one before it.
- **An install with data is upgraded once on kind,** the hub first and then the other cluster, with the way back in
  between.
