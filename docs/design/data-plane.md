# vexplain: the data plane

- **Status:** approved by the owner on 2026-11-27; its amendments of 2026-11-28 await the owner's confirmation, and
  those of 2026-12-04 were approved with the [collector API](collector-api.md). Those of 2026-12-10, from the owner's
  data-plane design session, were approved by the owner that day: the kinds' names (sections 2.1, 7.1 and 8.1), a collector out
  of reach (section 6.7), the hub's reading of the spokes' Collectors (section 8.3) and the samples (section 9). Those
  of 2026-12-11, from the owner's remote-spokes design session, were approved by the owner that day: sections
  4.1, 6.4, 6.6, 6.7, 7.2, 8.3, 9, 10 and 11. Those of 2026-12-13, from the owner's design session on the triage
  collector, were approved by the owner that day: rules as expressions (sections 3, 4.3 and 6.4), the property
  `missingEvidence` (section 6.4), the outcomes' table (section 5) and the build phases (section 10). Those of
  2026-12-17, from the owner's sessions on the [fleet view](fleet-view.md), on
  [what needs action](needs-action.md) and on [metrics](metrics.md), were approved by the owner that day: a Result's
  labels (section 6.2), the fleet view (section 7.3), what the hub API server serves and keeps (section 8), and the
  pointers in sections 10 and 11; how soon to act (sections 3, 4, 4.2, 4.3, 6.2, 6.4 and 7.1); and what tells of a copy
  that stopped (section 6.6). Those of 2026-12-22, a report's label of urgency and its columns (section 7.1) and the
  namespace among a Result's labels (section 6.2), come from the changes that the owner approved in that day's joint
  review on kind, with the [view for namespace users](namespace-view.md), and were approved by the owner on
  2026-12-23.
- **Part of:** the [architecture](architecture.md). Statements marked **[call]** were the designer's proposals. The
  owner approved them with the design, so they stand, and they are the first candidates to revisit.
- **Covers:** evidence, rules, playbooks, outcomes, the engine, results, reports, and the API servers that hold them.
  The [collector API](collector-api.md) and the triage plane have designs of their own.

## 1. In one paragraph

Collectors deliver **evidence**, each record about one **subject** and naming the Kubernetes **resources** it
concerns. A **playbook** names the kind of subject it judges, the kinds of resources it reports on, and an ordered
list of **rules**. The **engine** on the hub runs the playbook once per subject: rules that read only the subject's
evidence run once and hold for every resource, and rules that read a resource's evidence run per resource. The first
rule that settles a finding decides its **outcome**. Once a run's results are stored, the **report builder** beside the
engine rebuilds the **report** of each touched resource from all of its results, and writes it into the resource's
cluster.

## 2. Evidence

### 2.1 The record

Every record has the same envelope. vexplain reads `subject` and `resources`; rules read `data`.

```yaml
apiVersion: cluster.vexplain.bedag.ch/v1beta1
kind: SpokeEvidence                 # on the hub: fleet.vexplain.bedag.ch/v1beta1, HubEvidence
metadata:
  name: workloads-f6b60776fd36d890cd03b29706df08f82a3fcfbf   # the source, and a hash of type, subject and source
type: ch.bedag.vexplain.presence.v1
source: workloads                   # the Collector that delivered it
time: "2026-11-27T10:00:00Z"
coveragePercent: 100                # how much of the subject it covers
subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11…"}
resources:
- {group: apps, kind: Deployment, namespace: team-a, name: shop}
- {group: apps, kind: Deployment, namespace: team-a, name: shop-canary}
data: {}                            # the type's own schema
```

- **`subject`** is what the record is about. It is a Kubernetes object when there is one, or a thing a collector
  introduces, such as an image by its digest.
- **`resources`** are the Kubernetes objects the record concerns, in the record's cluster. They are how evidence about
  an image reaches the workloads that run it. OCSF's findings carry `resources` the same way, as do OpenReports'
  results and the `regarding` and `related` objects of Kubernetes Events.
- **On the hub,** a Kubernetes object carries the cluster it came from, in `subject` and `resources` alike: a Role
  `team-a/admin` on two clusters is two subjects. A kind a collector introduces is the same thing on every cluster
  unless its collector declares it per cluster, so an image is one subject for the whole fleet **[call]**.
- **`data` is JSON.** Above a size threshold it is stored gzipped, in `binaryData`, and `dataContentEncoding` says so;
  rules always read it decoded ([collector API](collector-api.md), section 6).
- A record keeps no history. A newer record of the same type, subject and source replaces it; on the hub, the cluster
  it came from is part of that key, so each cluster's presence record about one image stays its own.

### 2.2 Subject kinds

- **Kubernetes kinds are subjects as they are:** `rbac.authorization.k8s.io/Role`, `apps/Deployment`,
  `cert-manager.io/Certificate`.
- **A collector may introduce a kind** for a thing that is not a Kubernetes object. It names the kind like a CRD's,
  group and kind, says what its key is, and whether the kind is `Fleet`-wide, the default, or `Cluster`-local.
  vexplain doesn't interpret the key; it groups evidence by it.
  - `vexplain.bedag.ch/Image`, keyed by the digest of what runs, introduced by the built-in workloads collector.
  - A certificate that isn't managed by cert-manager, keyed by its fingerprint; a group from an identity provider,
    keyed by its name.
- **Collectors that use the same kind mean the same thing.** Their evidence about one key meets in one run, which is
  how the scanner's SBOM and the vulnerability matches meet on one image.

### 2.3 What a collector declares

The [collector API](collector-api.md) designs the contract. The data plane needs four things from
it, shown in the Collector's status:

```yaml
status:
  capabilities:
    kinds:                                   # kinds this collector introduces
    - kind: vexplain.bedag.ch/Image
      key: digest of the image that runs
      scope: Fleet
    produces:
    - type: ch.bedag.vexplain.presence.v1
      subjects: [vexplain.bedag.ch/Image]    # what its records are about, one kind or more
      resources: [apps/Deployment, apps/StatefulSet, apps/DaemonSet, batch/CronJob, batch/Job, Pod]
      maxAgeSeconds: 0                       # how long a record stays current; 0: until replaced
      schema: {}                             # the JSON Schema of the type's data
```

- **The maximum age** is the collector's; an admin may shorten it on the Collector, as today.

- **vexplain doesn't check** that a collector can read the resources it names. A collector may learn of a Service
  from a proxy's configuration rather than from the Kubernetes API.
- **Rules combine evidence. A new collector is for work that needs I/O or heavy compute,** such as pulling an image
  to build its SBOM, or checking an SBOM against a vulnerability database. A collector builds on another only through
  evidence: its operation names the types it consumes, and vexplain passes it those records
  ([collector API](collector-api.md), section 12).

## 3. Rules

A Rule answers one question about evidence. It is CEL in the style of Kubernetes' ValidatingAdmissionPolicy: a
condition, and four expressions for what the rule concludes when the condition holds: its outcome, its message, its
properties ([decision 0027](../decisions/0027-rules-are-expressions.md)) and how soon to act
([decision 0039](../decisions/0039-a-rule-says-how-soon-to-act.md)).

```yaml
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Rule
metadata:
  name: package-removed
spec:
  description: The vulnerable package is removed in a later layer of the image.
  inputs:
  - {name: contents, type: ch.bedag.vexplain.scanner.image-contents.v1}
  condition: contents.removedPackages.exists(p, p == finding.packageName)
  outcomeExpression: "'Pass'"
  messageExpression: "'the vulnerable package ' + finding.packageName + ' is removed in a later layer'"
  propertiesExpression: "{'vex.status': 'not_affected', 'vex.justification': 'component_not_present'}"
---
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Rule
metadata:
  name: urgency-not-exposed                # a note: no outcome, it settles nothing
spec:
  inputs:
  - {name: exposure, type: ch.bedag.vexplain.exposure.v1}
  condition: "!exposure.external.exposed"
  urgencyExpression: "finding.knownExploited ? 'OutOfCycle' : 'Scheduled'"
---
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Rule
metadata:
  name: read-only
spec:
  inputs:
  - {name: role, type: example.roles.grants.v1alpha1}
  condition: role.rules.all(r, r.verbs.all(v, v in ['get', 'list', 'watch']))
  outcomeExpression: "'Pass'"
  messageExpression: "'only get, list and watch'"
```

- **`outcomeExpression`** gives `Pass`, `Fail`, `Skip` or `Warn`. `Warn` makes the rule a **guard**: it holds the
  finding open for the triage plane, ahead of the rules that would settle it, as `known-exploited` does today
  **[call]**. A rule without an `outcomeExpression` is a **note**: it settles nothing and only adds properties and an
  urgency. An `outcomeExpression` that gives `''` makes the rule a note for that finding alone, so one rule can settle
  some findings and annotate others, as the triage rule does
  ([triage plane](triage-plane.md#10-how-decisions-come-back)). Any other value fails the rule, and so the finding is
  error, never pass.
  - **A constant,** such as `'Fail'`, points one way before the rule runs, as a fixed outcome did: section 6.4 and
    the rule for several records below treat it as they always have.
  - **An outcome that reads evidence** points one way only once the rule has run. While it can't run, it counts as a
    rule towards fail (section 6.4), so a missing or stale record holds the passes after it open.
- **`messageExpression`** is required on a rule with an `outcomeExpression`, so that every settled finding says why
  **[call]**.
- **`propertiesExpression`** gives a map of strings to strings, whose entries join the result's properties, and the
  report shows them as they are, as Kyverno's reports show a policy's annotations. Its keys may come from evidence,
  so a rule can hand on a map that a collector delivers, or give one property per item it found. A key is 1 to 63
  letters, digits, `-`, `_` or `.`, starting and ending with a letter or digit; a key outside that, a value that isn't
  a string, or more than 32 entries, fails the rule. VEX is a set of properties that the CVE rules add; the core knows
  nothing of VEX and checks no property's value. Their spelling is the rule author's.
- **`urgencyExpression`** gives how soon somebody has to act on the finding: `Immediate`, `OutOfCycle`, `Scheduled`,
  `Defer`, or `''` when the rule can't say. Any other value fails the rule. The engine writes it as the property
  `urgency`, and a result that needs action also names the rule that gave it, as `urgencyRule`. A rule's own property
  of one of these names gives way ([what needs action](needs-action.md), section 4).
- **What the CEL sees,** and nothing else:
  - each input by its name, standing for its record's `data`;
  - `meta.<input>`, the record's envelope: `source`, `time`, `coveragePercent`, `subject`, `resources` **[call]**. A
    renewal of an unchanged answer runs no rule, so a rule that reads `meta.<input>.time` sees the renewed time only at
    its next run, at most a third of the maximum age later. A rule that judges by the time needs a type with a maximum
    age, since without one a record can be dated far ahead;
  - `finding`, the entry being judged, when the playbook has a findings line (section 4.2);
  - `variables.<name>`, the rule's own named expressions, as in ValidatingAdmissionPolicy;
  - standard CEL and Kubernetes' CEL libraries: lists, strings, regular expressions, IP addresses and CIDRs, URLs,
    quantities.
- **Nothing in vexplain names a collector's type,** and vexplain adds no functions of its own. What is specific to one
  ecosystem, such as comparing Debian package versions, is the collector's work, and arrives as a field of its
  evidence. So vexplain works the same with no built-in collectors at all.
- **Rules are type-checked** against the schema that each producing collector declares for an input's type, so a
  misspelt field keeps the rule from compiling. A type without a schema is read untyped **[call]**. While clusters
  declare different schemas of a type, the one that holds all that the others do counts, and without such a one the
  type is read untyped ([collector API](collector-api.md), section 11).
- **Which record an input gets** follows from its type's subject kinds: the subject's record, the resource's record,
  or the record of the resource's namespace (section 6.2). For evidence about any other kind, the input says where
  its key comes from, in `key` for one record or `keys` for a list, from the finding and the inputs bound before it:

  ```yaml
  inputs:
  - {name: exposure, type: ch.bedag.vexplain.exposure.v1}            # about the workload
  - name: answers
    type: example.reverse-proxy.answer.v1alpha1                            # about host names
    keys: exposure.external.entryPoints.map(e, e.addresses).flatten()      # the addresses this workload names
  condition: answers.exists(a, a.internet)
  ---
  inputs:
  - name: exploitation
    type: example.known-exploited.v1alpha1                                 # about vulnerabilities
    key: finding.vulnerabilityID                                           # the vulnerability being judged
  condition: exploitation.exploited
  ```

  Records that point at a resource instead, such as the RoleBindings of a Role, are a second way to pick records,
  left until a use case needs it.
- **A rule never sees a missing input.** When a record is missing or older than its type's maximum age, the rule
  isn't evaluated (section 6.4). A record of a type with a maximum age that is dated more than 5 minutes ahead of the
  hub's clock counts as missing too, until that clock is within 5 minutes of its time: its cluster's clock is wrong,
  and the record would stay current past its age.
- **A rule that fails while it runs,** such as on a field a record lacks, settles the finding as error and names the
  rule. A field that a record lacks fails the rule unless the rest of the expression decides without it, as CEL's
  `&&` and `||` do: `true || role.noSuchField` holds. A limit never decides that way: a rule that hits one, in any of
  its expressions, fails. The list never falls through to a later rule **[call]**; only the search for an urgency goes
  on ([what needs action](needs-action.md), section 4). A note that fails does the same, even after a rule settled the
  finding, since its properties would otherwise be missing without a word.
- **When several records deliver one input** for a subject, such as one collector's from several clusters, the rule is
  evaluated once per record. A rule towards pass or skip settles only when it holds for every record; a rule towards
  fail or warn settles when it holds for any **[call]**. A rule whose outcome reads evidence settles towards fail or
  warn when any record gives one, with the most cautious that a record gives, and towards pass or skip only when every
  record holds and gives that same outcome. A record that leaves another input missing, such as a key with
  no record, keeps a rule towards pass or skip from settling, and doesn't keep a rule towards fail or warn from
  settling on a record that holds (section 6.4). A note adds what it gives for the first record that holds. Of the
  urgencies that a rule gives for several records, the most urgent counts.

## 4. Playbooks

A playbook is a use case. It names what is judged, where the outcome is reported, and the rules in order.

```yaml
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Playbook
metadata:
  name: container-cves
spec:
  subject: {group: vexplain.bedag.ch, kind: Image}      # a case is about an image, judged once for the fleet
  report:                                               # where the results show up
  - {group: apps, kind: Deployment}
  - {group: apps, kind: StatefulSet}
  - {group: apps, kind: DaemonSet}
  - {group: batch, kind: CronJob}
  findings:                                             # each vulnerable package is a finding
    type: ch.bedag.vexplain.vulnerable-packages.v1
    each: vulnerabilities
    key: [vulnerabilityID, packageID]
    minCoveragePercent: 90                              # below it, the image reads as partly checked [call]
  rules:
  - rule: package-removed
  - rule: fix-available
  - rule: mitigated-by-config
    priority: 10                                        # runs before the two above
  - rule: known-exploited                               # Warn: a guard
    priority: 20                                        # runs first of all
  - rule: urgency-not-exposed                           # two notes, which always run: how soon to act
  - rule: urgency
  match:
    namespaces: {matchLabels: {vexplain.bedag.ch/scan: enabled}}
---
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Playbook
metadata:
  name: role-review
spec:
  subject: {group: rbac.authorization.k8s.io, kind: Role}
  report:
  - {group: rbac.authorization.k8s.io, kind: Role}
  rules:
  - rule: platform-default                              # Skip: roles the platform puts into every namespace
  - rule: read-only                                     # Pass
```

### 4.1 Subject and report kinds

- **`subject`** is the kind of thing a finding belongs to, and what the triage plane judges once. For CVEs it is the
  image; for the role review it is the role. It is immutable: to change it, delete the playbook and create it again.
- **`report`** lists the Kubernetes kinds whose objects get a report. They must be real Kubernetes kinds. A resource
  on a cluster that doesn't serve its kind gets no new report, and a report that it already has becomes one error row
  that says why (section 7.1).
- **Which resources a subject is reported on** comes from its evidence: the `resources` of its records, of the
  playbook's report kinds. A subject that is itself of a report kind is reported on itself.
- **`match`** narrows the clusters and namespaces whose resources the playbook covers, by label selectors. Cluster
  labels come from the Spoke objects on the hub, the hub's own cluster's included. Namespace labels come from the
  hub's watch of each cluster's Namespaces, one of the workers of its Spoke
  ([decision 0026](../decisions/0026-workers-per-spoke.md)). While a cluster's Spoke isn't Ready, the hub keeps the
  labels it last read. A resource whose namespace the hub doesn't know, as after its restart, waits until it does,
  and a run leaves its results as they are while a current record lists the resource, and holds a stored pass or skip
  open once only stale records do (section 6.3) **[call]**. A Namespace's labels that change queue again only the subjects
  with resources in that cluster.
- **`match.namespaces` never leaves out a cluster-scoped resource,** such as a ClusterRole, as an admission webhook's
  `namespaceSelector` never skips one. A Namespace is matched on its own labels.

### 4.2 Findings

- **With a findings line,** each entry of the list `each` in the named type's data is a finding, and the fields of
  `key` identify it. `finding` in the rules is that entry.
- **The subject's own result.** With a findings line, each run also writes one result for the subject itself on each
  of its resources: pass, with the number of findings and the coverage of the findings source; warn when that
  coverage is below `minCoveragePercent`; error when the source is missing or stale. So an image that was only partly
  checked never reads as clean, even when nothing was found **[call]**. `minCoveragePercent` is 100 when the playbook
  sets none, and a record that doesn't state its coverage counts as 0, so a source has to say how much it covers.
- **The list must be there.** A findings record whose data holds no list `each`, or an entry without a value for one
  of the fields of `key`, makes the subject's own result error, naming the list or the entry; an empty list is no
  findings. So a misspelt `each` never reads as clean.
- **Several records of the findings type,** such as one collector's from several clusters, add up: the findings are
  the union by `key`. A finding that several sources deliver is judged once per source's entry, and the most cautious
  outcome stands, in the order fail, warn, error, pass, skip **[call]**. Of their urgencies the most urgent stands,
  whichever outcome does ([what needs action](needs-action.md), section 4). A stale record still lists its findings, but
  adds no coverage: a finding that only stale records list is held open, its pass or skip turning into warn. A finding
  that a fresh record lists is judged on the fresh records' entries alone: a stale record's entry for it is not
  walked. A source whose every record is stale, beside fresh records, makes the subject's own result warn, naming the
  first such source in record order.
- **Without a findings line,** the subject itself is the one finding, as in the role review.
- **Rules never raise findings.** They settle them or add notes.

### 4.3 The order of rules

- **The rules run in list order, unless a priority says otherwise.** `priority` defaults to 0; a higher priority runs
  first; equal priorities keep their list order. The list keeps its order because it is `listType=atomic`, and the
  schema checks that each rule appears once.
- **The first rule that settles a finding decides its outcome.** Later rules with a constant outcome don't run for
  it. A rule towards fail or warn before it that couldn't run keeps a pass or a skip from standing (section 6.4).
- **Notes always run,** wherever they sit, and their properties join the result. A rule whose outcome reads evidence
  runs after a finding is settled too, since it may be a note for that finding: its properties then join the result
  when it gives `''`, and an outcome it gives counts for nothing.
- **The first rule that sets a property key keeps it,** in the order the rules run, and so does the first that gives an
  urgency.
- The priority belongs to the playbook's entry, not to the Rule, since one rule can rank differently in two playbooks.

## 5. Outcomes

| Outcome | Means | Set by | Container CVEs |
|---|---|---|---|
| pass | settled, nothing to do | a rule; a person's Verdict, through the triage rule | not affected, fixed |
| fail | settled, needs action | a rule; an agent's proposal at once, through the triage rule | affected |
| warn | open, for the triage plane | a guard rule; the engine when no rule settles, or when a rule towards fail or warn couldn't run | under investigation |
| skip | out of scope on purpose | a rule | a CVE the policy ignores |
| error | can't be shown: evidence missing or stale, a limit hit, a rule failing | the engine, never a rule | an image that can't be scanned |

- **Every playbook speaks these five,** in the words of OpenReports' results. A use case's own words, such as VEX's,
  are properties of its results.
- **Each API group keeps its own outcome words:** a rule's `Pass`, a Result's and a report's `pass`. The mappings
  between them are explicit, and an unknown value maps to error, never to pass.
- **A warn finding is open.** The triage plane may take it; how is its design.
- **The triage plane's outcomes come back as evidence,** never as results: the triage collector produces one record
  per subject, and one rule of the playbook reads it, the triage rule. The outcomes move only towards caution on their
  own: an agent's proposed fail shows at once, a proposed pass only once a person accepts it. How they come back is in
  the [triage plane](triage-plane.md#10-how-decisions-come-back); the data plane knows nothing of the triage plane,
  and needs nothing of it beyond rules whose outcome and properties are expressions (section 3).

## 6. The engine

The engine runs in the hub controller. It is the ordinary controller pattern: a work queue keyed by playbook and
subject, and an index from each resource to the subjects whose evidence names it.

### 6.1 What queues a subject

- A record about the subject is created, changed or deleted.
- A record about one of its resources, or about the namespace of one, changes. The index finds the subject.
- A record that one of its runs read by key changes. The engine keeps which records each run read.
- The playbook or one of its rules changes: every subject of that playbook, and only of that one, is queued.
- One of its records reaches its maximum age: the engine queues the subject at the earliest expiry among its records,
  so a pass that rested on it doesn't outlive it **[call]**.
- A feed of a collector changes, such as its vulnerability database ([collector API](collector-api.md), section 9).
- A collector goes out of reach, or comes back: the subjects of its records from that cluster are queued (section 6.7)
  **[call]**.

### 6.2 A run

For one playbook and one subject:

1. **Gather** the subject's evidence of the types the rules read, and find its resources: the `resources` of its
   records, of the report kinds, within `match`.
2. **List the findings:** the entries of the findings line, or the subject itself.
3. **Bind each rule's inputs** by the subject kinds of their type:
   - a type about the playbook's subject kind, among its subject kinds, binds the subject's record, and the rule runs
     once per finding;
   - else a type about a report kind binds the resource's record, and the rule runs once per finding and resource;
   - else a type about `Namespace` binds the record of the resource's namespace **[call]**;
   - else a type binds the records that the input's `key` or `keys` name, and has one subject kind, since a key is a
     name that two kinds could each hold. A key with no record yet leaves the input missing, and the engine asks the
     operation that answers the type for that subject ([collector API](collector-api.md), section 8) **[call]**.
4. **Evaluate** per finding and resource, in the playbook's order, until a rule settles. Rules that read only the
   subject's evidence are evaluated once, and their outcome is reused for every resource.
5. **Store** the results in the hub API server: one per playbook, subject, finding and resource.
6. **The reports follow.** The report builder, a controller of its own beside the engine that reads the stored results
   alone, rebuilds the report of each touched resource from all of its results, of every playbook and subject, and
   writes it into the resource's cluster when it changed (section 7.2) **[call]**.

A run that starts while another runs for the same playbook and subject waits for it.

The engine is the only writer of Results. A Result's name and its labels derive from its fields: its playbook, subject,
resource and cluster, its resource's namespace where it has one ([the view for namespace users](namespace-view.md),
section 7), each field of its finding ([fleet view](fleet-view.md), section 7), and how soon to act where it needs
action ([what needs action](needs-action.md), section 8). The hub API server refuses a Result whose labels disagree with
its fields, or whose name isn't of the form `<playbook>-<40 lowercase hex digits>`. It doesn't recompute the hash, since
the engine hashes the finding as the rule gave it, before fitting it into the Result's bounds. The report builder lists
a cluster's Results by the cluster label.

### 6.3 Results that rules don't set

- **No rule settles a finding:** warn.
- **A rule towards fail or warn couldn't run,** and the first later rule that settles the finding gives pass or skip,
  or none settles it: warn, naming that rule and the input it lacked (section 6.4).
- **Only stale records list the finding:** it is held open, judged on their entries, and ends as warn at the best, with
  the message `held open: the finding comes only from stale records of <type>`.
- **A resource the hub can't place yet, that only stale records list,** such as after the hub's restart while its
  cluster is out of reach: its stored pass or skip becomes warn, with the message `held open: only stale records list
  the resource, and the hub doesn't know its cluster's or namespace's labels yet`, and its other results stay. Taking
  back a pass never waits on the playbook's match, as Kubernetes' node lifecycle controller marks a lost node's pods
  NotReady by their `spec.nodeName` alone.
- **A source has only stale records beside fresh ones:** the subject's own result is warn, naming the source,
  unless the subject's own result is an error (section 4.2).
- **The findings source is missing** for the subject, as for an image that can't be scanned: the subject's own result
  is error, and its message names the missing type. Until the first scan has landed, the error says that too.
- **A limit is hit,** such as the evaluation cost of a CEL expression: error, with the limit named.
- **The playbook isn't Ready,** because a rule stopped compiling, a Rule was deleted or nothing produces its findings
  type any more, as once its Collector is deleted: each of the subject's resources gets one result, error, with the
  playbook's reason, in place of the results of its findings, until the playbook is Ready and has run again. Reports
  never keep stale passes, and never fall silent **[call]**. A findings collector that is only unavailable leaves the
  playbook Ready, and its findings held open (section 6.7).

### 6.4 Missing evidence

- **A rule whose input is missing or stale doesn't settle.** After a rule towards pass or skip, the next rule decides,
  since a pass needs a rule that saw its evidence. A rule towards fail or warn that can't run holds the finding open,
  and the first later rule that settles still ends the walk: a pass or skip that it gives turns into warn, held open,
  and a fail or warn that it gives stands. With no later rule settling, the finding is warn as well. The result names
  the rule that couldn't run and the input it lacked. So missing evidence never moves an outcome towards pass, and the
  fallback is always the cautious one.
- **A rule whose outcome reads evidence counts as towards fail while it can't run,** since the evidence it lacks could
  have given a fail. So a playbook that lists the triage rule holds its passes open while the triage collector's
  record about the subject is missing or stale, as for a new image in the moments before that record arrives.
- **A warn held open for missing or stale evidence says so** **[call]**: the engine adds the property
  `missingEvidence`, the type whose record is missing or stale, to every warn that it holds open for that reason
  (sections 4.1, 4.2, 6.3 and this one), as it adds `coveragePercent` to a subject's own result. The name is this
  design's own words for it (decision 0008, and the triage plane's `noVerdict.missingEvidence`), as XACML's
  `missing-attribute` status, with its `MissingAttributeDetail`, names what an indeterminate rule lacked. So the
  triage plane can tell a finding that waits for evidence from one that is open for it: such a warn opens no case
  ([triage plane](triage-plane.md), section 7), and a collector's outage spends no runs of the agent.
- **An urgency that is only assumed says so:** when a rule that could have given one before couldn't run, the engine
  adds the property `urgencyMissingEvidence`, the type that this rule lacked, to a result that needs action
  ([what needs action](needs-action.md), section 7).
- **Only the findings source is required.** There is no Required or Optional per rule.
- **A playbook is Ready** when its rules compile, the kinds it names exist, and some collector produces its findings
  type: one whose heartbeat the hub holds, available or not, since an unavailable collector's records count as stale,
  never as missing (section 6.7). Each of its report kinds, and a subject kind that is a Kubernetes kind, must be
  served by at least one of the hub's clusters, not necessarily by the hub's own, as the hub last read their
  discovery: a cluster out of reach still counts. A hub with no Spoke has no playbook Ready. Its status lists the
  rules no installed collector feeds, without turning it red.

### 6.5 Removal

- When the last record about a subject goes, its results go, and the reports that held them are rebuilt.
- When no record names a resource any more, its results go, and the report builder deletes its report from its
  cluster.
- A CronJob without a pod is still named by the presence of the image that ran last, until it is deleted.
- **A finding that goes while its subject is still judged leaves a line in the hub's log,** with what it was and what
  is new for the same key, at most 20 for a subject in one run: the vulnerability data can change while the image
  stays ([a finding that vanishes](vanished-findings.md)).
- **An operation's answers go when nothing needs them** **[call]**. The answers about a subject go 24 hours after the
  last stream record about it went, so a rollback within a day rescans nothing. An answer asked for by key goes when
  it reaches its maximum age, and the engine asks again if a run still needs it. Reports don't wait for either: once
  no record names a resource, its results go, as above ([collector API](collector-api.md), section 8).

### 6.6 A cluster out of reach

A cluster is out of reach while its Spoke isn't `Ready`, for any reason: its API server doesn't answer, its credential
is refused or expired, or it answers as another cluster. Its Spoke's workers then stop
([decision 0026](../decisions/0026-workers-per-spoke.md)): nothing of the cluster is read or written, its heartbeats
stop renewing, and once each collector's grace has passed, its records count as stale (section 6.7). The hub keeps
the namespace labels and the API discovery it last read of the cluster, so its resources keep being judged: the
findings that rest on stale records are held open, never passed, and their results stay. After the hub's restart the
labels are gone until the hub reaches the cluster again: its resources then wait, and a stored pass or skip that only
stale records list is held open all the same. The cluster's own reports
keep their last state and time until the hub reaches it again.

- **No grace of its own:** the Spoke sets none; each Collector's grace decides, as for a collector out of reach.
- **A short failure costs little:** a probe that fails for a minute pauses the renewals for a minute, the workers
  list their cluster once when they start again, and records go stale only after the grace.
- **A watch that hangs** ends within client-go's watch timeout, and a dead connection within its HTTP/2 health check. A
  worker that a bug wedges, and a read that the cluster refuses while its Spoke stays Ready, change nothing here: the
  hub tells Prometheus when each cluster's copy was last up to date, and an alert says when that is too long ago
  ([metrics](metrics.md), section 3).

### 6.7 A collector out of reach

Each collector's heartbeat is in its Collector's status, which its cluster's manager renews once a minute for each
role ([collector API](collector-api.md), section 7; [decision 0022](../decisions/0022-collector-status-and-hub-heartbeats.md)).
The hub reads each cluster's Collectors into `CollectorHeartbeat`s that only it holds, in the hub API server, and the
engine and vexplain-mcp read those. A collector whose `renewTime` is older than its grace is **unavailable**:
its stream stopped, the collector died, or its cluster's vexplain died while its API server kept serving the old
records. The hub then treats that collector's records from that cluster as **stale** until it is available again.
Stale records count as sections 4.2, 6.3 and 6.4 say: they settle nothing, and the findings that rest on them are held
open, never passed **[call]**. The error of such a finding names the collector, its cluster and since when, such as
"collector workloads on cluster-b unavailable since 09:12, so its records count as stale".

An unavailable collector keeps its declaration in the catalog while the hub holds its heartbeat, so its types and the
kinds it introduces keep their producer: the playbooks that read them stay Ready, and their runs hold the findings open
rather than replace them with one error per resource (section 6.3). The findings that rest on its records keep their
results, their passes and skips held open as warn, and are judged again once it is available: updated, never deleted
and created again. Only a deleted Collector, or a deleted Spoke, takes the heartbeat away, and then nothing produces
its types any more ([collector API](collector-api.md), section 11) **[call]**.

Phase 6 shows each cluster's collectors on that cluster's Spoke, as a summary of its heartbeats:

```console
$ kubectl get spokes
NAME        READY   REASON        COLLECTORS    AVAILABLE   AGE
cluster-a   True    Connected     Available     4/4         40d
cluster-b   True    Connected     Unavailable   3/4         40d
cluster-c   False   Unreachable   Unknown       0/0         2d
```

```yaml
status:
  conditions:
  - type: Ready                       # the hub reaches the cluster with working credentials, as before
    status: "True"
    reason: Connected
  - type: CollectorsAvailable
    status: "False"
    reason: Unavailable               # Available | Unavailable | Unknown | None
    message: "workloads: no heartbeat for 19m (grace 5m), stream was Live"
  availableCollectors: "3/4"
  collectors:                         # each Collector of the cluster, as the hub last read its status
  - name: workloads
    version: 0.3.1
    roles:
    - {role: Spoke, state: Live, renewTime: "2026-12-10T09:12:00Z", available: "False"}   # True | False | Unknown
```

- **`COLLECTORS`** is the reason of `CollectorsAvailable`, **`AVAILABLE`** how many are, and `kubectl get spokes -o wide`
  adds the condition's message, which names the unavailable ones and for how long.
- **Unknown is not Unavailable:** while the hub can't reach a cluster, it can't know its collectors, and the Spoke's
  `Ready` says why. **None** is a cluster without Collectors.
- **A Spoke's `Ready` stays about reaching the cluster.** An unavailable collector makes part of the cluster's evidence
  stale; it doesn't make the cluster unreachable.
- **The heartbeats of a cluster renew only while its Spoke is `Ready`,** so a collector is never more available than
  its cluster, and a Spoke that isn't Ready shows its collectors as `Unknown`.
- **Each Collector has one heartbeat writer:** the hub's manager for the Collectors it deploys, its Hub-role ones,
  with no Spoke in between, and a Spoke's workers for its cluster's Spoke-role Collectors. Both run the same writer.
  So the hub's scans never depend on its own cluster's Spoke.

## 7. Results and reports

### 7.1 One report per resource

Each resource that a playbook reports on has one report in its own namespace on its own cluster, holding the results
of every playbook and subject that touch it. It follows OpenReports' Report in shape, in vexplain's own API group, so
that it can move to OpenReports once that API leaves alpha. Its kinds are vexplain's own, `ResourceReport` and
`ClusterResourceReport`, so that no other group's `reports` is mistaken for it
([decision 0023](../decisions/0023-names-say-whose-server.md)).

```yaml
apiVersion: cluster.vexplain.bedag.ch/v1beta1
kind: ResourceReport
metadata:
  name: deployment-shop-821af51496
  namespace: team-a
  labels:
    app.kubernetes.io/managed-by: vexplain
    cluster.vexplain.bedag.ch/urgency: Immediate  # the most urgent step of its results that aren't pass or skip
scope: {apiVersion: apps/v1, kind: Deployment, namespace: team-a, name: shop}
summary: {pass: 31, fail: 4, warn: 2, error: 0, skip: 1}
results:
- source: vexplain
  policy: container-cves                   # the playbook
  rule: mitigated-by-config
  result: pass
  message: the vulnerable feature is turned off in this workload's configuration
  properties:
    subject: Image.vexplain.bedag.ch/sha256:aa11…
    vulnerabilityID: CVE-2026-1111
    packageID: pkg:deb/debian/openssl@3.0.13
    vex.status: not_affected
    vex.justification: inline_mitigations_already_exist
    urgency: Scheduled
```

- **Cluster-scoped resources,** such as a ClusterRole, get a `ClusterResourceReport` **[call]**. The discovery of the
  resource's cluster says which kinds are cluster-scoped, and gives the report's `apiVersion`, since a result names a
  resource by group and kind. A resource whose kind the cluster doesn't serve, whose namespace disagrees with its kind,
  or whose report name another resource shares, gets no new report, and a report it has becomes one error row that
  says why, such as "the kind Widget.example.com isn't served by the cluster's API", keeping its scope: so it neither
  keeps a stale pass nor falls silent. A discovery that fails writes nothing **[call]**.
- **A report's name** is its resource's kind and name, lowercased, with a dash for every character but a–z and 0–9,
  and the first 10 hex digits of the SHA-256 of `<group>/<kind>/<name>`, cut to fit 253 characters: so two resources
  of one kind and name in two groups get two reports **[call]**.
- **Each row is one result:** `source` vexplain, `policy` the playbook, `rule`, `result`, `message`, `timestamp` when
  the result last changed, and `properties`: the rule's properties, the finding's key fields, and `subject`, written
  `Kind.group/namespace/name`, without the group or the namespace where the subject has none. A rule's property gives
  way to a finding's field or `subject` of the same key **[call]**.
- **A report lists every result,** passes included, so that it shows what was checked. Its `summary` counts them. A
  report holds at most 10000 results, and 8 MiB of them, what the spoke's memory allows for one write; past either it
  keeps the most cautious first, in the order fail, warn, error, pass, skip, and its `summary` still counts every result
  **[call]**.
- **The hub labels each report it writes** `app.kubernetes.io/managed-by: vexplain`, and never deletes or rewrites a
  report without the label, unless it needs that report's name **[call]**.
- **A report says how urgent it is** with the label `cluster.vexplain.bedag.ch/urgency`: the most urgent step among its
  results that are neither pass nor skip, counted over all of them as its `summary` counts them, rows cut or not:
  `Immediate`, `OutOfCycle`, `Scheduled` or `Defer`, and none without one. A report that holds one error row in place
  of its rows, since the spoke refused it or its resource can't be placed, carries the step of the results that it
  stands for. The hub sets the label as it builds the report, and the spoke doesn't check it **[call]**;
  [the view for namespace users](namespace-view.md), section 5, says why.
- **kubectl shows a report's resource, step and counts:** after its name, the columns KIND, RESOURCE, URGENCY, FAILED
  (`fail`), OPEN (`warn`), NOT CHECKED (`error`) and AGE, each with a description, and PASSED and SKIPPED with
  `-o wide` **[call]**.
- **Resource owners read their reports** through a ClusterRole that aggregates into the built-in `view` role.
- **Owners find the report of a resource** with field selectors on `scope.kind` and `scope.name`, as in
  `kubectl get resourcereports -n team-a --field-selector scope.kind=Deployment,scope.name=shop`, rather than with
  labels: a label value holds at most 63 characters, while a resource's name can hold 253. A lookup reads the
  namespace's reports to filter them. **The reports that need action** they find by the label, as in
  `kubectl get resourcereports -n team-a -l 'cluster.vexplain.bedag.ch/urgency in (Immediate,OutOfCycle)'`, the steps
  of [what needs action now](needs-action.md).

### 7.2 Built whole, never merged

The hub keeps every result in its own store, and builds each report from there. It never merges what a spoke holds
into a report. A rerun replaces its subject's results and the report is built again, so two runs that end together
can't lose each other's results, and a stale or edited copy on a spoke is simply overwritten.

The hub lists each spoke's reports only to compare them with what it holds, as any controller compares desired and
actual state: it writes the ones that differ or are missing, and deletes the ones whose resource it no longer reports
on. So a spoke whose store was wiped, and reports left behind after the hub lost its own store, both come right on
the next comparison.

The report builder compares one cluster at a time **[call]**:

- **After a change:** it watches the hub's results, and compares a cluster once that cluster's results have stayed
  unchanged for 5 seconds, and at least once a minute while they keep changing, so that a run's burst of writes
  becomes one write of each report, as the EndpointSlice controller batches a burst of pod changes into fewer writes.
- **Every minute** it lists each cluster's reports by their metadata, and compares the cluster again when a report
  went, appeared or changed since its last comparison, so that a wiped or edited report comes right within a minute.
- **Two comparisons before a delete:** it deletes a report only when two comparisons in a row whose lists completed
  find no result for its resource, even if the spoke refused a report in them, so that a list that reads past a run's
  writes never deletes a report it would write again.
- **Nothing on an error:** a comparison that can't read the results, the cluster's discovery or its reports writes and
  deletes nothing; one in which the spoke refuses a report goes on with the other reports, and still deletes the reports
  whose resources no result names any more, after two looks, since its lists were complete. A comparison that can't read
  its lists, or whose other writes fail, deletes nothing. A report that the spoke refuses as invalid or too large
  becomes one error row that names the refusal, so that it neither keeps a stale pass nor falls silent; one changed
  since it was read is written at the next comparison. A report whose namespace is gone or ending is left out until the
  namespace is back.
- **One builder per cluster:** each Ready Spoke's workers include a report builder, which reaches its cluster through
  that Spoke's clients ([decision 0026](../decisions/0026-workers-per-spoke.md)). The results of a cluster without a
  Ready Spoke wait. When a Spoke is deleted, its finalizer deletes the reports the hub wrote into the cluster, if it
  can still reach it; reports left on a cluster it can't reach carry the managed-by label, for its admin to delete.
- **Written whole:** a report is written with an update, as Kyverno and Trivy Operator write theirs. Sending only the
  changed rows as a patch waits until a fleet shows that the traffic hurts
  ([decision 0010](../decisions/0010-one-report-per-resource.md)).

### 7.3 The fleet view

The hub serves the fleet's evidence as tables, with the read-only kind `EvidenceRow`: what runs where, which images
hold a package, and which have no SBOM. The columns of a type come from the schema that its collector declares. The
Results about a vulnerability are found by the labels of their finding. The [fleet view](fleet-view.md) designs both,
who may read which type, and the cache behind the rows.

## 8. The API servers

### 8.1 One binary, two modes

| Mode | Runs on | Serves |
|---|---|---|
| spoke | every cluster | `cluster.vexplain.bedag.ch`: `SpokeEvidence`, `ResourceReport`, `ClusterResourceReport` |
| hub | the hub | `fleet.vexplain.bedag.ch`: the fleet's `HubEvidence`, `EvidenceRow`, `Result`, `CollectorHeartbeat` |

The kinds' names say whose server holds them, and no resource name is served by both groups
([decision 0023](../decisions/0023-names-say-whose-server.md)): `kubectl get spokeevidences` (`sev`),
`kubectl get hubevidences` (`hev`), `kubectl get resourcereports` (`rr`), `kubectl get clusterresourcereports` (`crr`),
and `kubectl get evidencerows` (`er`) on the hub for the [fleet view](fleet-view.md). The columns of evidence and
reports stay as built: type, subject, source, coverage and age, and on the hub the cluster.

- **Built on `k8s.io/apiserver`,** as metrics-server, Kyverno's reports-server and Kubescape's storage are. Each
  registers through APIServices, one for each version; authentication and authorization are delegated to the cluster's
  API server, so RBAC applies as usual.
- **Storage is vexplain's own,** behind the storage interface of `k8s.io/apiserver`, the route Kubescape's storage
  takes. The generic registry then gives validation, field and label selectors, and server-side apply.
- **SQLite first, PostgreSQL later.** The SQL is what both understand, and the storage tests run against both from the
  first day. An external endpoint, PostgreSQL or a SQLite elsewhere, is a setting added later.
- **Watch and resource versions** come from the store: a version that rises with every write, and watchers fed in
  the process. Watching across replicas comes with PostgreSQL.
- **An answer to a list holds at most the bound, 4 MiB of objects by default** ([the bound on a list](list-bound.md)).
  The servers keep no watch cache. A page ends at its limit or at the bound, and a list without a limit is answered
  whole only when it fits in one page; otherwise the server refuses it with 410, after which client-go's informers list
  again in pages. A read beyond the reads in flight waits for room, 5 seconds by default, before it gets 429. Both are
  settings, `--max-list-bytes` and `--inflight-wait`.
  vexplain's clients page every list themselves, informers included: client-go asks for no limit when an informer
  lists again at a version it knows, unless its first list took more than one page, and falls back to none when a
  continue token expires, as one does when the server restarts. So vexplain's informers, its manager's cache among
  them, read every list in pages of 500 whatever limit client-go asks for, and answer it whole, with no continue token;
  a token that expires fails the list, and the informer lists again from the newest version. At a version, they ask for
  a list at least as new, with `resourceVersionMatch=NotOlderThan`: beside a limit, the Kubernetes API reads a version
  without a match as exactly that one, and an informer whose watch is too old would get the same old list again until
  etcd compacts it, 5 to 10 minutes later. vexplain's manager and vexplain-mcp turn client-go's watch-list off, since
  one that fails falls back to such a list as well.
- **Objects may be larger than etcd allows.** The servers set their own request limit, large enough for an SBOM.
  client-go decodes no watch event above 16 MiB, so clients of bulky evidence watch its metadata alone and get each
  body. Evidence keeps no managed fields, since the field manager would otherwise parse its `data` again on every write:
  writers create or update evidence, and Evidence refuses server-side apply with a clear error: apply would track
  every field of a record that can be tens of MiB. Results keep none either: the engine alone writes them, so nobody
  shares their fields.
- **The SQL store indexes every label,** so a label selector with `=`, `==`, or `in` with one value reads only the rows
  it selects. With several values, or `exists`, it looks at the labels of every object and reads the objects it
  selects; `!=`, `notin`, `!`, `gt` and `lt` are still filtered after reading.

### 8.2 Availability

- With SQLite, each server runs one replica.
- **While a server is down,** deleting a namespace in its cluster waits, and discovery reports an unavailable group;
  both recover when it is back. Uninstalling removes the APIServices first.
- **Nothing in a spoke's store needs a backup, and nothing in the hub's but the ledger, which lives in a file of its
  own.** A spoke that loses its store gets its reports again from the hub and its evidence from its collectors; a hub
  that loses its store pulls and scans again. The fleet view's rows are one more file, which the hub fills again from
  its evidence. The volume of the `workloads` collector, with the last pod of each CronJob, needs no backup either: a
  lost file fills again from the cluster.

### 8.3 What the hub's credential on a spoke allows

The credential is the token of the ServiceAccount `vexplain-hub` in the spoke's namespace, which the hub uses through
the cluster's kube-apiserver, the hub's own cluster's included
([decision 0024](../decisions/0024-reach-through-kube-apiserver.md),
[0025](../decisions/0025-a-spoke-for-every-cluster.md)). It allows:

- Get, list and watch on the spoke's `SpokeEvidence` and its reports, and create, update and delete on its reports.
- Get, list and watch on its Namespaces, for their labels and the cluster's identity.
- Get, list and watch on its Collectors, whose status says what each collector declares and whether its streams are
  alive ([decision 0022](../decisions/0022-collector-status-and-hub-heartbeats.md)). The hub never writes them.
- Renewing its own token.

Nothing else in the spoke. On the hub's own cluster, the hub's manager may also request that one account's token,
and every token of the Spoke of its own cluster comes that way, its first and its renewals alike: the Spoke
controller asks for each new token through the manager's grant, with no routine renewal through the Spoke's own token.

## 9. Testing

- **The samples** in `config/samples` read only evidence that the built-in collectors make, and the end-to-end suite
  applies them and waits until every Rule and Playbook is Ready, naming the one that isn't and its condition's message.
- **Unit tests** run the API servers in the process, on SQLite and on PostgreSQL.
- **One end-to-end test on kind** grows with each phase, with fakes for the layers not built yet. Its scenarios:
  - an SBOM larger than etcd allows is stored and served;
  - the workloads of an image that can't be scanned show error, never pass;
  - an image scanned only in part, with no findings, reads as partly checked;
  - a rule that fails while it runs shows error, and no later rule settles the finding;
  - a mitigation in one workload passes there and fails in the other workload of the same image;
  - in the role review, a read-only role passes, a platform default is skipped and a broad role stays open;
  - a priority changes which rule decides;
  - with the hub stopped, owners still read their reports;
  - a spoke whose store is wiped gets its reports back;
  - a namespace's users read only their own namespace's reports;
  - on two kind clusters, each with its own kubeconfig: a remote cluster's reports are written by the hub, and its
    records reach the hub's results;
  - the hub's own cluster is reached through its own Spoke, declared by the install;
  - a remote cluster whose API server stops: its Spoke turns `Unreachable`, its records go stale and its findings are
    held open; once it is back, its Spoke turns Ready and its results recover;
  - a deleted Spoke takes its copies, heartbeats and reports with it.

## 10. Build phases

Each phase has its own plan in `docs/plans/` and ends with its end-to-end scenarios passing on kind.

1. **Contracts:** the Go types of `cluster` and `fleet`, of Rule and Playbook; the storage interface; the end-to-end
   harness. The comment check refuses decision numbers in Go comments, and the comments that still cite one are
   rewritten to state their reason.
2. **The API servers and their storage,** in both modes.
3. **Collectors on the new contract,** after the collector API's design.
4. **Rules, playbooks and the engine.**
5. **Reports;** the fleet view follows [its design](fleet-view.md).
6. **Remote spokes on the new path,** reusing the connections and token renewal built for remote spokes before: a
   set of workers per Spoke, the hub's own cluster as a Spoke declared by the install, the hub's and the spoke's
   managers as two Deployments in namespaces their admin chooses, and the guide for admins,
   [`docs/remote-spokes.md`](../remote-spokes.md), rewritten: built.
7. **The triage plane,** after [its design](triage-plane.md): built. Its way back into reports
   ([triage plane](triage-plane.md#10-how-decisions-come-back)) follows in three steps: rules as expressions
   (section 3) with the property `missingEvidence` (section 6.4), the deciding Verdict's message and properties on the
   Assessment, and the triage collector.
8. **Metrics and alerts,** after [their design](metrics.md): built.

The code of `ImageInventory`, `ImageVerdicts`, the Evidence CRD, the Assessor, both report renderers and the copier
goes in phase 1.

## 11. Left to the builder

- The SQL schema.
- How a subject is written as a string outside a report, such as in a CloudEvent's `subject` (a report's rows write
  it as section 7.1 says).
- How results are cached between runs, so that rules on a subject's evidence aren't evaluated again for an unchanged
  subject.
- How a Spoke's workers take a renewed token: starting the set again, as decision 0026 has it, or a transport that
  reads the token anew.
- How many failed probes turn a Spoke's `Ready` False, should the live tests show it flapping.
- Where the hub keeps a cluster's last namespace labels and discovery, and how a run tells a resource that waits from
  one that is gone.
- How the kustomize installs set their namespaces, and grant the hub's manager the token of `vexplain-hub` across the
  two namespaces.
