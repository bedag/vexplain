# vexplain: the versions of the APIs

- **Status:** agreed by the owner on 2026-12-30, with the new names for the evidence types and the changes of section 7.
  On 2027-01-01 the owner decided that the first release has one version of each kind, and that the promise starts with
  version 1.
- **Part of:** the [architecture](architecture.md), section 8. It changes what the [data plane](data-plane.md) serves,
  the [collector API](collector-api.md), and the names of the built-in evidence types.
- **Covers:** which kinds people may rely on and what vexplain promises for them; the names of the evidence types; what
  changes before the promise starts; and how a cluster gets a newer release, until then and afterwards.
- **Decisions:** [0049](../decisions/0049-beta-is-what-works-without-the-agent.md) and
  [0050](../decisions/0050-a-types-version-counts-its-schemas.md).

## 1. In one paragraph

What works without the agent is beta, `v1beta1`: rules, playbooks, collectors, spokes, evidence, results and reports,
and the collector API. What exists only for the agent, `vexplain-mcp` and decisions is a preview, `v1alpha1`. Each kind
has one version, in which it is served and stored and which vexplain's own programs use. The six evidence types of the
data plane are named for their schema alone, such as `ch.bedag.vexplain.sbom.v1`. The promise starts with version 1.
Until then any release may change a field or a name, and an install isn't upgraded: it is removed, and the newer
release is installed. So vexplain knows no former version and no former name. Three checks get stricter and a Job's
labels become its own, since the promise wouldn't allow either later.

## 2. Goals and non-goals

**Goals**

- Who writes a rule, a playbook or a collector can tell from the version what will stay, and from when.
- The first release starts with one version of each kind and one name of each evidence type.
- From version 1 on, an upgrade keeps what people made.

**Non-goals**

- **No upgrade before version 1.** Every install can be removed and made again.
  [Section 10](#10-an-upgrade-from-version-1-on) says how an upgrade goes afterwards.
- **No `v1` of a kind yet.** It comes once others have built on the beta. Version 1 of vexplain may still serve
  `v1beta1`.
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
descriptions say that they are a preview. What tells whether `spec.triage` is valid is a preview too: the Playbook's
condition `TriageValid`, the column `Triage` and the series of `vexplain_ready` with the kind `Playbook triage`.

## 4. What vexplain promises

The measure is Kubernetes' [deprecation policy](https://kubernetes.io/docs/reference/using-api/deprecation-policy/).

**The promise starts with version 1.** Until then a field may still change or go, within the same version, and
[section 9](#9-a-newer-release-before-version-1) says how a cluster gets a newer release.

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
- An upgrade keeps rules and playbooks. Evidence, results and reports may be made anew.

**Alpha**

- Anything may change with a release, and its notes say what to do.
- Investigations, Assessments, Verdicts and the ledger live through every upgrade all the same.

**Not covered:** metrics, the dashboards, the Go code, the text of messages, the properties that the sample rules give,
how long a result stays after its finding is gone, and the settings of the `triage` collector. The SDK for collectors
has version numbers of its own.

## 5. One version of each kind

| Part | How |
|---|---|
| **The CRDs,** of `config` and `triage` | Each has one version, served and stored |
| **The kinds of the API servers** | Each is served and stored in its own version. `fleet` has kinds of both, so the hub serves it in two versions, `v1beta1` first |
| **The aggregation layer** | One APIService for each version of a group: `v1beta1.cluster.vexplain.bedag.ch`, `v1beta1.fleet.vexplain.bedag.ch` and `v1alpha1.fleet.vexplain.bedag.ch` |
| **vexplain's programs** | They ask for each kind in its version. A Go package holds the kinds of one version of a group, `api/<group>/<version>`. The preview's packages take what both use from the beta's, never the other way round |
| **The collector API** | gRPC finds a service by its full name, which holds the version. vexplain asks under `v1beta1`, and the SDK answers under that name alone |
| **What people read** | The guides, the samples, the install's own manifests and the dashboards name each kind in its version |

- **A collector that knows only another version of its API** answers `Unimplemented`. Its Collector then says
  `UnsupportedAPIVersion`, and to build it with the SDK of this release, where it would otherwise count as failing.
- **Over an install that stored the beta kinds as `v1alpha1`, this release fails and says so.** Kubernetes refuses their
  CRDs, since the version in which it has stored objects is missing. An API server that finds an object in another
  version on its volume answers every list of that kind with an error, so nothing is judged, and nothing passes. Both
  were tried on 2027-01-01.

## 6. The names of the evidence types

The six types of the data plane are `ch.bedag.vexplain.config-secrets.v1`, `ch.bedag.vexplain.exposure.v1`,
`ch.bedag.vexplain.presence.v1`, `ch.bedag.vexplain.sbom.v1`, `ch.bedag.vexplain.scanner.image-contents.v1` and
`ch.bedag.vexplain.vulnerable-packages.v1`.

- **The number counts schemas,** not the maturity of an API. It changes when a rule that reads the type would break. A
  collector's own types may be named so from the start.
- **`ch.bedag.vexplain.triage.v1alpha1` says alpha,** as it belongs to the preview.
- **A type keeps its fields for the rules while clusters declare different schemas of it,** at least in the texts, as
  while a collector's new version rolls out. The schema counts that holds all that the others do. That is the newest
  one, since a version only adds to a type. Without this, the hub would read such a type without a schema, and a rule
  that writes one of its values into a property could stop compiling, with its whole playbook.
- **Rules, playbooks, roles and conditions name a type in full.** A playbook whose findings have a name that nothing
  produces turns not Ready and shows errors, and a rule that reads one holds its findings open. Neither passes anything.
  vexplain can't see a name inside a `matchConditions` expression, or one that a validation compares with `type`.

## 7. What changes before the promise starts

| What | Who notices |
|---|---|
| **An admin may only shorten a maximum age.** A `spec.produces` of a Collector that is longer than the age that the collector declares makes the Collector `ProducesInvalid`. Where the collector declares none, any age is allowed | Whoever set a longer one: the Collector isn't Ready until it is corrected |
| **A record dated more than 5 minutes ahead is refused** as `Malformed`, by the clock of whoever takes it from the collector, where its type has a maximum age. Today it stays current past that age, and a pass can stand on it | Whoever runs a collector of such a type on a clock that is wrong: its subjects read as missing evidence, and its Collector's status says why. Of the built-in collectors, `vulnerabilities`, whose answers count for five days |
| **An operation takes at most two thirds of the maximum age of what it returns,** or its answer can be out of date when it arrives. A collector that declares more is `PackageInvalid` | None of the built-in collectors |
| **A Job's labels are its own,** as a CronJob's are, and no longer those of its pods | Whoever has an allowed owner label on the pod template alone, while the Job has labels of its own |

- **The hub looks at the time too, when it judges:** a record of a type with a maximum age that is dated more than 5
  minutes ahead of the hub's clock is out of date. This covers a cluster whose clock runs ahead, which passes its own
  check. The hub still copies such a record, since refusing it there would take away all evidence of a cluster whose
  clock is wrong.
- **Without a maximum age, a record is taken whatever its date.** The built-in types have none, except the
  vulnerable packages, so vexplain doesn't judge them by their date. Refusing them would take away every image of a
  cluster, with its open findings, because one clock is wrong.
- **The clocks still have to agree.** Once the hub's clock has reached such a date, the record counts by it, so it stays
  current too long by as much as the cluster's clock is wrong. The guide for remote clusters says so.
- **A collector's sign of life that is dated ahead counts from when the hub hears of it.** The built-in types, except
  the vulnerable packages, have no maximum age: their evidence counts while its collector is alive. Until now, a
  collector that was gone seemed alive for a day longer where its cluster's clock was a day ahead, and a pass could
  stand on what it had said.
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

## 9. A newer release before version 1

- **The same way for every cluster:** vexplain is removed, and the newer release is installed, on the hub and on the
  other clusters. All of them run the same release. No other way is supported, and where a version's name stays the
  same, nothing tells an admin who applies a release over an older one that a field is gone.
- **Evidence, results and reports come back by themselves.** The scanner looks at every image again, which takes hours
  where there are hundreds. How long a finding has been there starts over.
- **Rules, playbooks, Investigations and every other object that people made come back from their files,** with the
  names and fields of the newer release.
- **Assessments, Verdicts and the ledger are gone.** Whoever needs them as a record saves them before.
- [`docs/upgrading.md`](../upgrading.md) has the steps.

## 10. An upgrade from version 1 on

None of this is built. It says how an upgrade will go, so that nothing that is built before version 1 stands in its way.
Before version 1, one from a release candidate to the next is shown on kind, and nobody relies on it yet.

| Part | How it will go | What is missing |
|---|---|---|
| **The order** | The hub first, then the clusters, one by one. A hub works with clusters of an earlier release, as a Kubernetes control plane does with its nodes | How many releases apart they may be, and a test of the hub's own upgrade. The e2e suite has one of a cluster's, after the hub |
| **The APIs** | A newer version of a kind, of the collector API or of an evidence type comes beside the older one, for as long as [section 4](#4-what-vexplain-promises) says. vexplain's own programs ask for the older one as long as a cluster may run a release that doesn't serve the newer, or a newer hub would find nothing there | A kind in two versions, with a conversion where their fields differ. A vexplain that asks an older collector under the older name. A step that deletes what the hub holds of an evidence type that is gone. It isn't used any more, and stays, such as an SBOM for each image |
| **The stored objects** | What people made stays. The first release with a newer version still stores the older one, so that the release before can read it, as [Kubernetes' rule 4b](https://kubernetes.io/docs/reference/using-api/deprecation-policy/) asks. Before the older one goes, everything is written again in the newer one, as [for any CRD](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definition-versioning/). Evidence, results and reports may be made anew | A step that writes the ledger again, as Kubernetes has one for the CRDs, on by default since 1.37. A step that drops what is made anew: as long as an object is there in a version that is gone, each list of its kind fails, and the hub judges nothing. Whether a decision still counts: it stands for the exact content of its records, so one more field in a record ends it |
| **The hub's database** | The server changes its tables when it opens the file, in one transaction, as it already adds a table that is missing. Whoever goes back restores the backup from before the upgrade | The file doesn't say which layout it has, so an older server that opens a newer file wouldn't notice. Only the older server can refuse it, so a check of that would have to come in version 1 itself |

How the install's own manifests get to a newer release comes with the Helm chart.

## 11. Approaches

| Approach | Trade-off | |
|---|---|---|
| One version of each kind, and every install made anew until version 1 | No former version or name to keep, and whoever runs an older install loses what it holds | **chosen** on 2027-01-01 |
| Both versions served over the same objects | A way back, and no order among the clusters. It takes a second version in every CRD and API server, the translation of the types' names, and an upgrade of many steps, for installs that nobody has to keep. It was built and tried, and goes before the first release; the history has it, should version 1 need it | |
| Everything stays alpha until version 1 | Nothing changes now. The first release says of rules what it says of the preview, and everyone changes them at version 1 | |
| A group of its own for the preview | A cleaner line, at the price of moving everyone's profiles and roles | |
| Make a whole group beta | It would promise the ledger and the agent's kinds too | |

**The type names:**

| Approach | Trade-off | |
|---|---|---|
| New names, now | Rules, playbooks and roles change before anybody else has written one | **chosen** |
| The names stay | Every rule says alpha for good, with a sentence that it doesn't count | |

## 12. Testing

- **Each kind has one version:** in the CRDs of an install, in its APIServices, in what the API servers list and in what
  they store. `v1beta1` comes first in `fleet`.
- **A rule that relies on a field's type** goes on compiling while clusters declare different schemas of it.
- **On kind,** both clusters get an install, lose it, and get it again.
- **For later,** the e2e suite keeps its upgrade of a cluster after the hub. It runs when it is given an earlier
  checkout.
