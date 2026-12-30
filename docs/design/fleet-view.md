# vexplain: the fleet view

- **Status:** approved by the owner on 2026-12-17, from the owner's design session of that day. Statements marked
  **[call]** were the designer's proposals. The owner approved them with the design, so they stand, and they are the
  first candidates to revisit. On 2026-12-28 the owner approved the search by a part of a value and the rows of values,
  in section 3.7 and in what sections 1, 2, 3.1, 3.3 to 3.5, 6.2, 6.3 and 8 to 12 say of them.
- **Part of:** the [architecture](architecture.md); it builds on the [data plane](data-plane.md) and on the
  [collector API](collector-api.md).
- **Covers:** how people and dashboards look up the fleet's evidence on the hub, who may see which of it, the cache
  behind it, and how they find the results about one finding, such as a vulnerability. The dashboards and the metrics
  are designs of their own.
- **Decisions:** [0029](../decisions/0029-evidence-as-rows.md),
  [0030](../decisions/0030-rows-in-a-file-of-their-own.md),
  [0031](../decisions/0031-labels-that-find-results.md) and
  [0048](../decisions/0048-find-by-a-part-and-count.md).

## 1. In one paragraph

The hub shows its evidence as tables. One read-only kind, `EvidenceRow`, gives a row for each record, or for each entry
of a list in it, such as each package of an SBOM. It knows no evidence type: the columns come from the JSON Schema that
a type's collector ships anyway, so a type that somebody adds later has its table at once. People choose rows with
Kubernetes' field selectors, in kubectl and in Grafana alike, and RBAC says who may see which type. A list can also
count: a row for each different value, such as each package's name, with how many subjects hold it. The rows live in a
cache, a file that the hub fills from its own evidence and that can be deleted at any time. A row says what a collector
found. What was decided about it is in the `Result`s, which get a label for each field of their finding, so that one
lookup finds everything about a vulnerability.

## 2. Goals, non-goals, anti-goals

**Goals**

- One request answers "which images hold this package?", "what runs in this namespace?" and "which images have no
  SBOM?", for the whole fleet.
- Whoever knows only a part of a package's name finds the package, and sees how many images hold it.
- Any evidence type has rows, without code for it in the hub and without extra work for its author.
- kubectl and Grafana give the same answer for the same rights.
- Every answer says what it can't speak for.
- A bigger fleet takes more disk, and hardly more memory.

**Non-goals**

- A query language. A selector chooses by a value or by a part of one, and a list can count who holds each value
  (section 3.7). There is no "or", no pattern, no sum and no join; whoever needs more takes the rows as JSON.
- Watching rows, and rows on the spokes.
- Rights by namespace. A view for namespace users is a design of its own.
- Rows made from results or reports. Results are listed themselves (section 7).

**Anti-goals** (failure even if it works)

- An empty answer that reads as good news while records are missing, stale or still being read.
- A row that is out of date.
- Evidence or results that wait for the rows, or that a full or broken cache takes down.
- vexplain-mcp showing a model a field that its type keeps from models.

## 3. Asking

### 3.1 Three levels

**Without a type, the list is a table of contents:** a row for each evidence type that the caller may read, with the
lists that it has, the number of subjects that it could be about, and how those stand (section 3.5). With
`resource.namespace=team-a`, it says the same for one namespace. The examples come from a hub with invented data about
1,000 images; some columns are left out.

```console
$ kubectl get evidencerows
NAME                                             EACH                                                 SUBJECTS   CURRENT   PARTIAL   STALE   MISSING
ch.bedag.vexplain.presence.v1alpha1              workloads,workloads.pods,workloads.pods.containers   1000       1000      0         0       0
ch.bedag.vexplain.sbom.v1alpha1                  packages,platforms,platforms.catalogerFailures       1000       969       11        0       20
ch.bedag.vexplain.vulnerable-packages.v1alpha1   vulnerabilities,vulnerabilities.cvss                 1000       974       6         0       20
```

**With `type`, it is a row per record. With `each` as well, it is a row per entry of that list:**

```console
$ kubectl get evidencerows --field-selector \
    type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,data.packages.name=log4j-core,data.packages.version=2.14.1
Warning: this search can't speak for all 1000 Images: 20 have no such record (state=Missing lists them), 11 are covered only in part (state=Partial)
SUBJECT                                                            RESOURCES                                         STATE     PACKAGE      VERSION
artifacts.example/team-n/calendar-sync:3.1.2@sha256:29cab0fb78df   cluster-a/registry/Deployment/calendar-sync +1    Current   log4j-core   2.14.1
artifacts.example/logging/logstash:6.4.5@sha256:cb5976fd2d26       cluster-b/registry/DaemonSet/logstash             Current   log4j-core   2.14.1
```

**`get` takes a type's name,** and shows which lists and fields it has, with the names that a selector takes.
`kubectl get evidencerow ch.bedag.vexplain.sbom.v1alpha1 -o yaml` answers:

```yaml
title: SBOM                                       # the schema's own title [call]
summary: {current: 969, partial: 11, stale: 0, missing: 20}
lists:
- each: packages
  fields:
  - {path: packages.name, title: Package}
  - {path: packages.version, title: Version}
```

So the kind has the verbs get and list, as metrics-server's `PodMetrics`, OLM's `PackageManifest` and Kubernetes'
`ComponentStatus` have, and nobody can write a row. Clusterpedia's `CollectionResource` also lists what one can ask
for. The short name is `er` **[call]**.

**With `by`, a list counts:** its rows are values, not records or entries (section 3.7).

### 3.2 What a row holds

```yaml
apiVersion: fleet.vexplain.bedag.ch/v1beta1
kind: EvidenceRow
metadata:
  name: scanner-b9ea17a00a6c2c04fdbdaba1612df703bcc0dfe3-86     # the record's name, and the entry's number in it
type: ch.bedag.vexplain.sbom.v1alpha1
subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:29ca…"}
subjectName: artifacts.example/team-n/calendar-sync:3.1.2       # what people call it (section 4.2)
source: scanner                                                 # and the record's cluster, when it came from one
state: Current
time: "2026-12-17T09:50:20Z"
coveragePercent: 100
resourceCount: 2
resources:                                                      # where the subject runs (section 3.4): the first 10
- {cluster: cluster-a, group: apps, kind: Deployment, namespace: registry, name: calendar-sync}
- {cluster: cluster-c, group: apps, kind: DaemonSet, namespace: team-h-vouchers, name: calendar-sync}
counts: {packages: 286, platforms: 1}                           # how long the record's lists are
each: packages
data:
  packages: {name: log4j-core, version: 2.14.1, type: java-archive, purl: "pkg:maven/log4j-core@2.14.1"}
```

- **`data` has the record's own shape,** with the one entry in place of its list, and the single values around it. The
  record's other lists of objects are left out. `counts` holds the length of each list that lies directly in each row
  up the chain, so that a pod's row counts its containers. A record's own row, with no `each`, has its own fields in
  `data` and the counts of its lists.
- **The number** counts the record's entries of that list, also where the list lies inside another one. The row of a
  subject without a record is named after the subject **[call]**.

### 3.3 Choosing rows

| Field | Chooses |
|---|---|
| `type` | the evidence type |
| `each` | the list whose entries become rows, by its path, such as `packages` or `workloads.pods` |
| `state` | `Current`, `Partial`, `Stale` or `Missing` (section 3.5) |
| `subject.name` | subjects by their key, such as an image's digest, or by their name where they are Kubernetes objects |
| `resource.cluster`, `resource.namespace`, `resource.kind`, `resource.name` | what concerns these resources (section 3.4) |
| `data.<path>` | a value, by where it is in the row's `data`, such as `data.packages.name` |
| `contains.<path>` | a part of that value, such as `contains.packages.name=log4j` |
| `by` | the fields whose different values become the rows, such as `packages.name` (section 3.7) |

- **They are field selectors,** which Kubernetes' own parser reads: `=` everywhere, `!=` for `state`, `data` and
  `contains`, and for `resource.cluster` without a value (section 3.4), and a comma for "and". A path is written as in
  `spec.nodeName`. The word `each` is the one that a playbook's findings line has.
- **Values are exact in `data.<path>`.** An empty value finds what has none, as `spec.nodeName=` finds the pods without
  a node. A field that holds several values, such as a package's platforms, matches when one of them is the value. `!=`
  returns what `=` doesn't, except a record whose data can't be read: no search finds it, `!=` and the empty value
  included **[call]**.
- **`contains.<path>` finds a part of a value** **[call]**. It takes the fields that `data.<path>` takes, a map's key
  included, asks for the same right to a withheld one, and matches a field of several values when one of them has the
  part. The letters a to z match in either case. Every other character means itself, so `*` and `%` are no patterns.
  Several parts narrow together, and `!=` returns what `=` doesn't. No index leads to the records that match, so the
  pages of such a list are often short or empty (section 3.6).
- **An empty part narrows nothing** **[call]**, with `=` and with `!=`, as if it weren't there, so that a dashboard
  whose box is empty shows everything.
- **A comma, an equals sign or a backslash in a value takes a backslash before it,** as in every field selector, such as
  in a package's purl: `data.packages.purl=pkg:deb/debian/openssl@3.0.13?arch\=amd64`. Without it, Kubernetes' parser
  only says that it can't read the value. So the hub reads the selector first, and its error says how to write it
  **[call]**.
- **A map's key follows the map's path,** dots included: `data.workloads.namespaceLabels.team=payments`.
- **A name that doesn't exist is an error** that lists those that do, so a misspelt field never gives an empty list. No
  schema knows a map's keys: for a key that no row has, the answer is empty and warns **[call]**.
- **Without a type, only `subject.name` and `resource.*` apply.** Anything else is an error that asks for the type.
- **There is no field for a record's own cluster.** An SBOM comes from the hub and has none, so such a choice would find
  no SBOM and look like a clean answer. `resource.cluster` finds the SBOMs of what runs there.

### 3.4 Where a subject runs

`resources` and `resource.*` follow one rule:

- **An entry that names one of its record's resources,** by `kind`, `namespace` and `name` as Kubernetes' references
  do, stands for that one alone. The workloads collector, for example, makes one record for each image and cluster, of
  the type presence, with an entry for each workload that runs the image. Such an entry is found by its own namespace,
  and not by that of another workload with the same image.
- **An entry that names another object** has those of the record's resources that share its namespace, or all of them
  where none does **[call]**. So it is with the workload of a custom controller, whose pods are the resources.
- **Only an entry's own single values, named exactly `kind`, `namespace` and `name`,** name an object. An entry with
  a `kind` and a `name` but no `namespace` follows the entry around it, as a pod follows its workload **[call]**, so
  that a reader of an older config-secrets collector, which names no namespace, matches both Deployments.
- **A caller without the right to withheld fields** doesn't narrow by a `kind`, `namespace` or `name` that the schema
  withholds, as it can't see them. So one entry can have different resources for two callers, and a selector on
  `resource.*` can find different entries. Nothing leaks, since each caller only gets what it may read. No built-in
  type is affected, as none withholds one of the three.
- **Any other row has its record's resources,** and its subject too where that is a Kubernetes object.
- **A record that names no resource,** such as an SBOM, has those that other records name for its subject.

So `resource.namespace=team-a` asks "what runs in team-a?" and "which SBOMs matter to team-a?" in the same way.

- **Several `resource.*` choose by one and the same resource.** `resource.cluster=cluster-a,resource.namespace=team-a`
  doesn't find an image that runs in another namespace of cluster-a and in team-a of another cluster. A row then shows
  and counts only the resources that they choose.
- **`resource.cluster!=`, without a value, chooses what runs somewhere** **[call]**, as `spec.nodeName!=` chooses the
  pods that have a node. A subject that has no resource is left out, of the rows and of the summary. An
  image that no longer runs keeps its SBOM for a day (section 3.5), and a count of the images shouldn't hold it. It can
  stand beside any other `resource.*`, and is the only `!=` among them.
- **A record that names resources never answers for others:** one cluster's record about an image says nothing about
  another cluster.

### 3.5 What an answer can't speak for

| State | The record |
|---|---|
| `Current` | is one that the engine relies on: its collector's heartbeat is fresh, and it is within its maximum age |
| `Partial` | is as well, but covers less than all of its subject: its `coveragePercent` is below 100 |
| `Stale` | settles nothing for the engine: its collector or its cluster is out of reach, it is past its maximum age, or its type has a maximum age and it is dated more than 5 minutes ahead of the hub's clock |
| `Missing` | doesn't exist, though a stream's record is about the subject, or names it among its resources |

- **The engine's own code decides between current and stale,** when somebody asks, so a row and a result never
  disagree. `Current` means no more than that: while the hub reaches a cluster but may no longer read its evidence, the
  copies that it holds stay `Current`. An alert for that is the metrics' to design.
- **A state speaks of the record alone.** Whether a record covers enough to judge an image is a playbook's to say, by
  its own minimum. A record that doesn't state its coverage reads `Current`, since most types have no part **[call]**.
- **Only a stream says that a subject exists** **[call]**, since streams watch the clusters, and answers of operations
  outlive what they are about: an image that no longer runs keeps its SBOM for a day, and nothing is missing for it.
- **A type that is only asked for on request has nothing missing** **[call]**: its records exist where a rule wanted
  one ([collector API](collector-api.md), section 8).
- **A record whose data can't be read as tables** has a row without data, and reads `Partial` **[call]**. It holds up
  no list, and no search finds it, not even with `!=`: unknown isn't none. A record whose object can't be decoded at all
  gets no rows: it is logged and left out, and so may count as missing.
- **What no record names can't be missing.** Whether every cluster's collectors deliver shows in `kubectl get spokes`.

**There are two searches, never mixed:**

- **What matches:** a list with `each`, `by`, `data.<path>` or `contains.<path>` returns the rows that match, and
  nothing else.
- **What nobody looked at:** `state=Missing` lists the subjects without a record. They need another kind of look. A
  plain list of a type's records shows them too, since there the state is what one looks for.

Both at once is an error that says why. **So that "nothing found" isn't taken for "not there",** each answer carries a
`summary`: how many of the chosen subjects are current, partial, stale and missing, whatever `data` and `state` say.
Each subject counts once, by its worst record: an image with a fresh record from one cluster and a stale one from
another is stale **[call]**. One cluster's record is enough for a subject, unless `resource.cluster` asks for another
cluster. Above a search, kubectl prints the gaps as a warning. Grafana shows no such line, so a dashboard puts these
numbers beside each search. A choice in which the hub knows nothing at all, such as a misspelt namespace, warns as
well.

### 3.6 Big answers

- **Pages,** with `limit` and `continue`, as for any Kubernetes list. kubectl reads 500 rows at a time by itself.
- **Without a limit, an answer is whole, up to 10,000 rows and the bound in bytes.** More is an error, 410, that says
  how to narrow it, and never a part of the rows. A bad `continue` token stays a 400.
- **A page and a whole answer are also bounded in bytes, by `--max-list-bytes`, 4 MiB of rows by default, the bound of
  every kind's answers** **[call]**. As many whole answers at once as the install lets in, 16 today, have to fit in half
  of the hub's memory beside evidence and results. On kind an answer took about 5.5 times its text: 16 answers of 16 MiB
  took the hub to its limit, and 16 of 4 MiB took about 400 MiB more than at rest (483 to 500 MiB anonymous in all). So
  a whole answer of rows of 1 to 1.3 KB, as the scanner's packages and libraries make, ends at 3,200 to 4,000 rows
  (about 3,200 for packages), and a longer one asks for pages.
- **A page may be short, or empty, and still carry `continue`.** A page stops at its size or its bytes, whichever comes
  first, and records whose lists give no matching entry add nothing, so the end of the answer is only known when the
  token no longer comes.
- **The order is fixed** **[call]**: by the record's name, then by the entry's number, and last the missing subjects.
- **A record that changes between two pages is read again from its first entry** **[call]**. So an entry can come twice,
  and one that was there all along never goes missing. The continue token names the record, so it outlives a restart.

### 3.7 Counting values

**With `by`, a row is a value, and says how many subjects hold it.** `by` names a field, and stands once for each field
whose values belong together. The numbers here are invented, and the column NAME is left out:

```console
$ kubectl get evidencerows --field-selector \
    type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,by=packages.name,by=packages.type,contains.packages.name=log4j,resource.cluster!=
Warning: this search can't speak for all 1000 Images: 20 have no such record (state=Missing lists them), 11 are covered only in part (state=Partial)
SUBJECTS   PACKAGE          TYPE           VALUES
41         log4j-api        java-archive   packages.modularityLabel=0,packages.purl=4,packages.version=4
38         log4j-core       java-archive   packages.modularityLabel=0,packages.purl=4,packages.version=4
2          liblog4j2-java   deb            packages.modularityLabel=0,packages.purl=1,packages.version=1
```

```yaml
metadata: {name: 34267c3b78b9df2a}                      # made from the values
type: ch.bedag.vexplain.sbom.v1alpha1
each: packages
subjectCount: 38                                        # the images that hold it, each once
valueCounts:                                            # how many different values the list's other fields have
  packages.modularityLabel: 0
  packages.purl: 4
  packages.version: 4
data:
  packages: {name: log4j-core, type: java-archive}
```

One request answers each of these, with `type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,resource.cluster!=` before
it:

| Asked | Selector |
|---|---|
| Which packages have `log4j` in their name, in how many running images and versions? | `by=packages.name,by=packages.type,contains.packages.name=log4j` |
| Which names can a dropdown offer? | `by=packages.name,contains.packages.name=log4j` |
| How many different packages are there? | `by=packages.type`: `valueCounts` holds how many names each type has. Their sum is the number in all, since a package is a name and a type |

- **`by` takes a field that holds one value,** of the list that `each` names or of one around it, or, without `each`, of
  the record itself. Any other field is an error, and a withheld one is forbidden without the right to it. The entries
  without a value there share a row, whose `data` leaves the field out. An empty text is no value, as for `data.<path>=`
  **[call]**.
- **`subjectCount` counts subjects, not entries:** an image with two versions of a package counts once.
- **`valueCounts` covers the list's other fields that hold one value,** but for those that the schema moves to `-o wide`
  and those withheld from the caller **[call]**. It names each of them, with 0 where no entry has a value. Nobody has to
  ask for them; they take about as long again as counting the subjects alone.
- **Every selector keeps its meaning,** and chooses the entries that count. Two choices are errors:
  - `state=Missing`, since a subject without a record holds no value;
  - a value for a `resource.*` on a list whose entries, or those around them, name objects of their own, such as
    presence's workloads and their pods (section 3.4) **[call]**: the hub counts by records, so it would count a
    workload for the namespace of another one with the same image.
- **`resource.cluster!=` is answered there too, and chooses whole records** **[call]**: every entry of a subject that
  runs somewhere counts, also one that names a resource without a cluster, which a plain list leaves out. No built-in
  type has such an entry.
- **A column of `by` always shows,** also where the schema moves its field to `-o wide`, and the fixed titles of this
  table are Name, Subjects and Values, so a field with one of these titles shows its path **[call]**.
- **What the counts can't speak for** comes with them, as with any list: the `summary`, and kubectl's warning. An image
  whose SBOM is stale counts with what that SBOM last said; `state!=Stale` leaves those out.
- **The values that most subjects hold come first** **[call]**, and equal ones by their values. So `limit=1000` gives
  the 1,000 most common, not the first 1,000 of the alphabet.
- **Each page is counted anew,** since the hub keeps no answer between two requests. `continue` holds how many rows came
  before, and a digest of their values, whatever their order and counts **[call]**. If the rows before a page hold other
  values by then, the hub answers 410 and the list has to start again, so that no value goes missing without a word.
  kubectl asks for 500 rows at a time, and each page costs a count, so a long list is better read in large pages, as
  that 410 says: with `--chunk-size=10000`, kubectl read the 16,500 packages of 10,000 images on kind in 6 seconds.
- **Without a limit, an answer is whole or a 410,** as in section 3.6. A row takes about 270 bytes, so the bound that it
  meets is 10,000 rows.
- **Two spellings of one text in JSON are one value** **[call]**, such as `&` and `\u0026`, whichever a collector
  writes.

## 4. From a schema to a table

### 4.1 How a schema is read

- **Each list of objects can be asked for with `each`,** a list inside another one included. A row then also has the
  values around its list: the row of a CVSS score has its vulnerability's values.
- **Every other field is a column,** named by its path, in the schema's order. Single values print by default, lists of
  plain values and maps with `-o wide`.
- **A list of `key` and `value` pairs is one map,** as OpenTelemetry writes attributes: `team=payments,tier=web`.
- **What the reading can't follow is one column that holds its JSON,** such as a `oneOf`, an object with `patternProperties` and a `$ref` that can't be followed. What a record holds beyond
  its schema isn't shown **[call]**.
- **A type has the same columns in every answer that has rows,** so that pages print as one table. A page without a
  row, though it carries `continue`, has no columns, and an answer without a row has the fixed columns alone.
- **A type with more than 1,000 columns is read as one without a schema** (section 4.4). SQLite takes 2,000.

### 4.2 What an author can add

Nothing is needed. An author who wants a better table writes it into the schema:

| In the schema, on a field | Does |
|---|---|
| `title` | names the column, such as `CVE` for `vulnerabilityID` |
| `x-vexplain-wide: true` | shows the column with `-o wide` alone, and leaves the field out of the counts of other values, in JSON too |
| `x-vexplain-subject-name: true` | says that the field holds what people call the record's subject |

```json
"vulnerabilityID": { "title": "CVE", "type": "string" },
"fixTarget":       { "title": "Fixed in", "type": "string" },
"epssDate":        { "x-vexplain-wide": true, "type": "string" }
```

- **`title` is JSON Schema's own keyword** for a short text that decorates a user interface. `x-vexplain-wide` is to a
  column what `priority` is to a CRD's printer column.
- **A selector keeps the path,** since that is where the value is: `data.vulnerabilities.vulnerabilityID=…`. A CRD's
  printer column also has a name for people, and a JSON path that selects. `kubectl get evidencerow <type>` lists both.
- **Two columns of a table with the same title both show their path,** and so does one whose title is a fixed column's,
  `Name`, `Subject`, `Resources`, `State`, `Coverage` or `Age`. Capitals don't tell titles apart, since kubectl writes the
  headers in them.
- **Changing only these makes no row again.**
- **A subject's name:** an image's key is its digest, which nobody recognizes. The type presence marks a new field,
  `references`, which holds the image as its pods write it, with the tag and without a digest. The workloads collector
  reads that text already and drops the tag. Every row about the image, of any type, then starts with
  `artifacts.example/library/nginx:1.27@sha256:b020da60ef6c`, as Kubernetes writes an image. Of several names, the
  first in alphabetical order shows **[call]**. The digest stays, since a tag says what somebody asked for and not what
  runs. An image that was never pulled has no digest, and its key is one of that text, which no registry knows.
- **The built-in types get titles** together with the kind.

### 4.3 Fields that are kept from models, and bulky ones

- **`x-vexplain-withheld` keeps a field from models, not from people.** Such fields are the labels and annotations that
  name a workload's owner, and an admin lets vexplain copy them so that whoever acts on a finding knows whom to inform.
  A row leaves them out, unless the caller's role allows them (section 5.1). So a role that forgets them shows too
  little, and never too much. Selecting by one without that right is forbidden, and the error names the right.
- **An assistant that runs kubectl as a person sees what that person may,** as in plain evidence today. The promise to
  keep a field from models is vexplain-mcp's.
- **`x-vexplain-detail` keeps a field out of every row,** since it marks what is too large to read.
- **A field with one of these two marks never names a subject,** also where `x-vexplain-subject-name` marks it, and
  neither does a field inside it **[call]**. A subject's name shows in the rows of every type, whatever the caller may
  read of the type that it comes from, so a withheld value would reach a model that way.
- **A column takes the marks of everything inside it** **[call]**, so a column of JSON never carries a marked field
  along.
- **The marks are read as vexplain-mcp reads them,** by the same code: those of every declaration that the hub holds
  count, and those of the SDK's own schema for a type that the SDK defines. Where a mark to withhold can't be placed,
  the type is read as one without a schema.

### 4.4 A type without a schema, and two versions of one

- **Without a schema, a type has rows for its records, without their data:** subject, resources, state and time. Who has
  a record, and who has none, needs no schema. Without one, nobody can tell which fields are to be kept from a model, so
  the rows hold no data, and `each` and `data.<path>` answer that the type declares no schema.
- **The Collector says so too,** with an event, `Warning NoSchema`, which names every type that has no schema, or one
  that can't be read as a table, with the reason **[call]**. vexplain writes it when `status.capabilities`
  changes. Once Kubernetes has dropped the event, a `-` under EACH in the table of contents still says it.
- **While a new version of a collector rolls out, two versions of a schema are declared.** The table then has the fields
  of both, and what a record lacks is empty. When the fields change, the type's rows are made again, and lists of that
  type fail until they are. Keeping the old rows until the new ones are ready can follow, should that time ever hurt.
- **A collector that falls silent changes no table,** since its declaration counts as long as the hub holds it. Once
  nothing declares a type any more, its rows go, and asking for the type is an error **[call]**.

## 5. Who may see what

### 5.1 Plain RBAC, for each type

**The right to a type is `get` on the type's own row.** `get` and `list` without names read every type.
`resourceNames` narrows it:

```yaml
rules:
- apiGroups: [fleet.vexplain.bedag.ch]        # may ask
  resources: [evidencerows]
  verbs: [list]
- apiGroups: [fleet.vexplain.bedag.ch]        # may read these two types
  resources: [evidencerows]
  verbs: [get]
  resourceNames: [ch.bedag.vexplain.presence.v1alpha1, ch.bedag.vexplain.sbom.v1alpha1]
- apiGroups: [fleet.vexplain.bedag.ch]        # with the fields that presence keeps from models
  resources: [evidencerows/withheld]
  verbs: [get]
  resourceNames: [ch.bedag.vexplain.presence.v1alpha1]
```

- **The hub asks RBAC a second time,** since a list's address doesn't say which type it wants: before it reads a type's
  rows, it asks the cluster whether the caller may get that type's row, as `k8s.io/apiserver` foresees for checks beyond
  the address. An answer counts for 10 seconds. Without the right, a type is forbidden, whether it exists or not, and an
  error that lists types names only those that the caller may read.
- **`kubectl auth can-i get evidencerows/<type>` answers,** since the right is an ordinary one.
- **The table of contents shows the types that the caller may read.** For somebody who may list and get nothing, it is
  empty, and a warning names the missing right.
- **The right to a type includes where its subjects run** **[call]**. A row's names, resources and gaps come from other
  types' records, whatever the caller may read of those. Otherwise `resource.namespace=team-a` would find no SBOM for
  somebody who may read SBOMs alone, and look like a clean answer.
- **vexplain-mcp never holds `evidencerows/withheld`,** and a test checks it.

### 5.2 The roles that vexplain ships

| Role | Reads | For |
|---|---|---|
| `soc-reader`, which exists | every type with all fields, beside the evidence and the results that it reads today | the SOC |
| `dashboard-reader` **[call]** | the built-in types except config-secrets, with the fields that name an owner; results | dashboards |

- **config-secrets stays out of dashboards,** since it says where credentials lie.
- **Results, which a dashboard lists.** A panel asks once, by a label selector, and the API servers answer a list
  without a limit only when it fits in one answer of 4 MiB by default, and refuse it otherwise ([the bound on a
  list](list-bound.md)), so no dashboard takes the hub's server past its memory.
- **A collector that comes later shows on dashboards once an admin adds its type,** with a ClusterRole of their own,
  bound to the same account or group.
- **vexplain binds neither role.** Who the SOC is, and how Grafana signs in, is the site's to say.

### 5.3 One token for everybody, or each person's own

The platform team chooses. vexplain is the same either way:

| | One token for everybody | Each person's own |
|---|---|---|
| Grafana sends | the token of a ServiceAccount | the token that the person signed in to Grafana with |
| The role is bound to | that ServiceAccount | a group of the identity provider, with a prefix |
| A dashboard shows | the same to everybody who can open it | what that person's groups may see |
| The audit log names | Grafana's account | the person |
| The hub's cluster needs | nothing more | a kube-apiserver that trusts the identity provider |
| With nobody signed in, as in an alert | works | has no token; alerts come from Prometheus |

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: vexplain-dashboards}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-hub-dashboard-reader}
subjects:
- {kind: ServiceAccount, name: grafana, namespace: monitoring}              # one token for everybody
- {kind: Group, name: "grafana:soc", apiGroup: rbac.authorization.k8s.io}   # or each person's own
```

**Prepared with this design:**

- The roles name nobody, so moving from one way to the other changes a binding, and neither vexplain nor a dashboard.
- Both checks of section 5.1 are made for whoever asks, by name and groups. On kind, a member of the group gets the same
  types as Grafana's account, and a member of another group is refused. The way from a sign-in at Keycloak through
  Grafana to the hub worked there too, with an earlier form of these rights.
- The cache holds rows and no answers, so nothing that one person was shown reaches another.

**Left until the first deployment can try it,** since it depends on the site: the settings of the identity provider, of
the kube-apiserver (an `AuthenticationConfiguration`) and of Grafana (its Infinity data source can pass on the person's
OAuth token), and which group gets which role. One thing is known from the validation: the kube-apiserver takes one
`jwt` entry for each issuer and reads the file with `--authentication-config`, in place of the `--oidc-*` flags. Where
kubectl already signs in through the issuer, Grafana's tokens need an issuer of their own (a second client in the same
realm keeps the issuer, and its entry would be refused), or a mapping by claim on one entry, which needs a client of
their own; the guide says how.

**These tokens need a prefix.** Grafana sends the person's token with whatever request a dashboard makes, and whoever
may edit a dashboard chooses those requests. Without a prefix, the token has all the rights of the person who opens
it: on kind, a dashboard that an editor had built made a ClusterRoleBinding with the rights of the cluster's admin who
looked at it. So the kube-apiserver puts a prefix, such as `grafana:`, before every name and group of these tokens, and
they match only the bindings that are made for them.

**Own tokens tell people apart by evidence type, and never by namespace.** The rows have no right for a namespace.

## 6. The cache

### 6.1 One file, and one snapshot

The hub's API server runs a follower: a loop that watches the server's own store and keeps the rows equal to the
evidence.

```mermaid
flowchart LR
  P[kubectl, Grafana] -- list --> A[EvidenceRow]
  subgraph server[Hub API server]
    A
    F[Follower]
  end
  E[(Evidence in the hub's store)] -- every change --> F
  H[Schemas in the heartbeats] --> F
  F -- replaces a record's rows --> R[(Rows, a file of their own)]
  A -- waits until the rows are right --> F
  A -- reads one snapshot --> R
```

- **The rows are in a SQLite file of their own,** beside the hub's store, on the same volume. It stays SQLite when the
  store moves to PostgreSQL, and each server then keeps its own. No backup needs it.
- **It holds all that an answer needs:** each list of each type as a table, with a column for each field and an index
  for each column of single values; the records without their data; and the objects that they name. So an answer reads
  one snapshot, and its rows, names, resources and gaps always fit together. The names in the database are numbers: no
  text of an author becomes SQL.
- **Of the evidence, the hub keeps nothing in memory** but the names of the records whose rows wait to be made. During
  a fill it also holds the name and version of every record, of the store and of the file.

### 6.2 How it stays right

**Nothing expires by time.** A cache needs a lifetime when it can't know that something changed. The hub sees every
change of its evidence, so the rows follow the records, as kube-apiserver's watch cache follows etcd:

| What happens | What the rows do |
|---|---|
| A record changes or goes | Its rows are replaced, or go, in one transaction. A change only notes the record's name, and the rows are made from the record as it then is |
| The hub was down meanwhile | Each record's rows know the version that they were made from. At the start, the hub compares the versions, and makes only what differs again |
| A collector falls silent | Nothing. Its rows read `Stale` from then on, which is worked out when somebody asks |
| A type's fields change | The rows of that type are made again. Another type waits for them only where it takes its subjects' names from that type |
| The file is gone | All rows are made again |

**A list holds everything that was written before it was asked.** It notes the store's version when it begins, and waits
until the rows have come that far: those of its type, and those that give it names and resources. It waits at most 3
seconds. Then it fails, says how many records are left, and asks the client to try again in a second. kube-apiserver
does the same when its watch cache is behind, with the same times. kubectl and vexplain's own clients try again by
themselves: on kind, `kubectl get` during a fill took 4 to 5 seconds and printed the right rows. Grafana shows the
error. The server counts as ready while the rows are still being made, since evidence and results don't wait for them.

**A list may wait 1 second before it needs a place.** A list that waits holds one of the reads that the server lets in
at once, and the engine's own reads need room too. So there are places for half of those reads, 8 on the hub:

- **Once it has waited 1 second in all, a list needs a place.** Where none is free, it is refused with 429, and asked to
  try again in a second. The rows of one written record are there long before that, so the lists that it holds up are
  answered, however many come at once. Measured on kind with invented SBOMs of 2,000 packages, one written each second,
  and 16 lists at once: none of 1,920 was refused, and the slowest answer took 0.4 seconds.
- **While the rows are being made, a list that has to wait needs a place at once:** at a start, or after a break of the
  file or of the watch, until the file holds what the evidence holds, and after a change of a type's fields, each time
  with the indexes. Without a file, that takes seconds, or minutes for a big fleet (section 6.3). Measured while three
  people refreshed a page of seven lists, the slowest small read took 0.05 seconds, and 0.5 to 0.8 when these lists too
  could wait without a place. kube-apiserver refuses lists at once while its watch cache fills, for the same reason.
- **`--rows-wait` sets another time,** above 0 and at most the 3 seconds after which a list gives up:

  ```console
  --rows-wait duration   How long any number of lists may wait for rows that are behind, above 0 and at most 3s.
                         Then at most half of --max-requests-inflight wait on, and one more gets 429 with
                         Retry-After. A longer wait refuses fewer lists, and lets those that wait hold up the
                         other reads for longer. (default 1s)
  ```

- **The price:** for up to that long, waiting lists can hold every read that the server lets in. The other reads, the
  engine's among them, then wait for room too, and get 429 only after 5 seconds ([the bound on a list](list-bound.md),
  section 4.6).

The owner decided on 1 second, and on a setting for it, on 2026-12-28.

**A list that counts, or that chooses by a part of a value, takes one of a few places of its own** **[call]**, since on
a large fleet it reads for seconds (section 6.3). On kind, with 10,000 images, 20 counts at once took all 16 reads, and
small reads such as the engine's got 429; beside eight counts, none did.

- **The places follow `--max-requests-inflight`:** three eighths of it, but at least one, so 6 on the hub, beside the
  half for the lists that wait for the rows. There is no setting of their own.
- **Together, the two kinds of places are fewer than the reads that the server lets in,** from 3 reads on, so the
  engine's reads still find room. That can take a second, by default, since a list that waits for the rows needs its
  place only after so long. With 1 or 2 reads, such lists can take them all for a while.
- **A list that counts or searches waits for its place up to `--inflight-wait`,** as a read does ([the bound on a
  list](list-bound.md), section 4.6), and takes none of the reads meanwhile. Then it gets 429. The wait for its place
  and the one for its read are one: together they take no longer.
- **A selector that can't be parsed takes no place,** so it gets its 400 also while every place is taken.
- **A count ends as soon as its caller has gone.**

**The number was measured** on kind on 2026-12-28, with invented SBOMs and the install's 16 reads and memory limit of
1280 MiB. Each run asked at once: 20 counts of the dearest kind; 12 clients that list the images with one exact name,
again and again; two that read one record of the hub as the engine does, the small reads; and a writer of some 20 to 40
SBOMs a second. Medians of three runs, but for the slowest and the highest:

| Images | Places | Counts answered of 20 | A count's median | The slowest count | The slowest small read | The most own memory |
|---|---|---|---|---|---|---|
| 1,000 | 1 | 8 | 4.1 s | 6.1 s | 0.03 s | 209 MiB |
| 1,000 | 2 | 12 | 3.7 s | 6.3 s | 0.02 s | 219 MiB |
| 1,000 | 4 | 20 | 3.4 s | 6.1 s | 0.5 s | 247 MiB |
| 1,000 | 6 | 20 | 2.8 s | 4.6 s | 0.5 s | 267 MiB |
| 10,000 | 1 | 1 | 13 s | 14 s | 0.02 s | 259 MiB |
| 10,000 | 2 | 2 | 12 s | 13 s | 0.03 s | 300 MiB |
| 10,000 | 4 | 4 | 16 s | 16 s | 1.3 s | 384 MiB |
| 10,000 | 6 | 6 | 19 s | 20 s | 1.6 s | 390 MiB |

- **All four passed:** no small read got a 429, and the server's own memory, without the file cache, stayed below half
  of its limit. Of them, 6 answered the most counts.
- **The counts that were not answered got 429,** not all for want of a place. With 10,000 images, the rows fell behind
  the writer: some counts were refused for that before they came to a place, and so were plain lists, as they were
  without any count.
- **With 10,000 images, 6 costs more than 4:** a count takes 19 s instead of 16, the median small read 0.16 s instead of
  0.005, and the temporary files of counts at once 1.5 GiB instead of 1.0 (section 6.4). With the 8 lists that may wait
  for the rows, 14 of the 16 reads can be held.
- **Nothing above 6 was measured.** With 10,000 images, as many counts were answered as there were places.

### 6.3 What it costs

Measured on a laptop with invented data:

| Images | Packages | Filled from nothing in | The file, beside the evidence | An answer, with its gaps, names and resources |
|---|---|---|---|---|
| 1,000 | 186,000 | 3.6 s | 70 MB, 79 MB | 0.2 to 13 ms |
| 10,000 | 1,924,000 | 62 s | 680 MB, 800 MB | 0.4 to 33 ms |

The figures come from invented data, with about 190 packages for each image and no platform's document. The file holds
no `x-vexplain-detail` document, so it stays below the size of the evidence. The fill still reads and decodes all of a
record's data. So a start without the file costs a big fleet seconds for 1,000 images and minutes for 10,000, more with
large SBOM documents, in which lists fail.

Measured again on kind, with records of the built-in scanner's shape and invented content: 1,000 images, each with its
presence, an SBOM of about 190 packages with each platform's Syft document, its contents and its matches, 0.95 GB of
data, 222 MB as the hub stores it. A start without the file made the rows in 22 seconds and their indexes in about 1.5
more, at little more than one core, while 100 results a second were written, the slowest in 79 ms. The file grew to 129
MiB, its WAL to 15 MiB and SQLite's temporary files to 2 MiB; the rows of a record of 230,000 packages took the WAL to
210 MiB and the temporary files to 58 MiB. The fill reads every record's data once, so 10,000 such images take about
four minutes, and more if their indexes grow as the laptop's did.

**A type's indexes are made after its rows when its tables are filled from nothing** **[call]**: with the indexes there
from the start, the laptop's fills took 8.6 and 178 seconds.

**Why a file of its own.** While the rows are filled, the hub goes on writing results. How long a result's write then
takes, in two runs:

| The rows are in | Filled in | 99% of the writes within | The longest |
|---|---|---|---|
| a file of their own | 3.2 to 3.6 s | 2.4 to 2.6 ms | 9 to 71 ms |
| the hub's store, 64 records at a time | 3.0 to 3.7 s | 243 to 542 ms | 0.9 to 1.1 s |
| the hub's store, one record at a time | 14 to 16 s | 22 ms | 0.4 to 0.5 s |
| nowhere: no rows are filled | | 2.4 ms | 8 to 83 ms |

**A search by a part, and a count, read every entry** that the rest of the choice leaves, since no index serves a part
of a value. Measured on kind with invented packages, one request at a time: a throwaway build of section 3.7 on
2026-12-25, with 226,000 packages in 1,000 images and 2,204,000 in 10,000, and what ships, as it was built on the
afternoon of 2026-12-28, with 221,000 and 2,163,000, the medians of five:

| Asked | 1,000 images: throwaway | built | 10,000 images: throwaway | built |
|---|---|---|---|---|
| The packages by type | 0.3 s | 0.3 s | 3.3 s | 3.2 s |
| The packages with a part in their name that about 1,100 have | 0.1 s | 0.1 s | 1.2 s | 1.0 s |
| The 1,000 most common with a part that about 3,000 have | 0.2 s | 0.2 s | 2.0 s | 1.7 s |
| The 1,000 most common of all, about 16,000 | 0.3 s | 0.3 s | 2.9 s | 3.0 s |
| For comparison: the images that hold one exact name | 0.01 s | 0.01 s | 0.1 s | 0.1 s |

- **The counts are right:** seven searches over the 10,000 images, pages included, gave what a plain walk over the
  invented packages counts, in both builds.
- **A search by a part compares a text where the hub stores it.** Asking SQLite's driver for memory for each entry made
  searches at once hold each other up. With 6 places, 20 searches at once for a rare part over 10,000 images now
  answered 12 instead of 6, in a median of 7.5 s instead of 12.1. Counts of everything are as they were.
- **Plain lists that keep coming slow a count:** beside 12 clients that list one exact name, one count over 10,000
  images took 19 to 20 s instead of 3. A test outside this build found why: SQLite's page cache has one lock for all
  connections, and those lists read every record page by page. A way around it needs a decision of its own.
- **Eight of the dearest at once,** with the throwaway build, took 1.2 s each with 1,000 images and about 14 s with
  10,000, and the server's own memory from 70 to 272 MiB. Beside them a write to the hub took 5 ms at the median instead
  of 4, and the search for one exact name 0.3 s instead of 0.1.
- **A list of the entries themselves,** without `by`, whose name holds a rare part took 2.2 s with 10,000 images,
  with that build too.
- **The file stays as it is:** no new table and no new index.
- **A rare name can become faster later** **[call]**: the hub would look for the part among a field's different values,
  by the index that each field has, and read only the entries that hold them. With the throwaway build and 10,000
  images, that took 0.3 s instead of 1.0 for a name that few images have, and saved nothing for a common part. What
  ships takes 0.7 s for a part that five names hold, so less is left to gain. It changes no answer, so it can wait until
  a fleet needs it.

### 6.4 Its limits

- **2 GiB, unless an admin sets another size,** so that the file never fills the volume that evidence and results need.
  Past it, no more rows are made, and every list whose rows are behind fails with an error that names the setting.
  Evidence and results go on.
- **Counts take more of the volume while they run:** SQLite's temporary files lie beside the rows' file. With 10,000
  images, one count took about 252 MiB of them, and six at once 1.5 GiB. The rows' WAL grew too, from at most 89 MiB at
  rest to 345 MiB beside six counts and a writer and 626 MiB beside one, so six at once took about 1.9 GiB beyond the
  rows' file. `--rows-max-bytes` doesn't bound the temporary files, so the volume needs room for them.
- **A broken file is deleted and filled again,** and so is one that another build of vexplain made: the file is made
  anew whenever the program's digest changes. One that can't be opened stops nothing else: the hub goes on trying, and
  every list says why.
- **Making rows takes little memory** **[call]**. A record's data can be 64 MiB, so it is read as a stream, and one
  large record at a time. The hub's memory limit is measured again with the largest record that it takes.

### 6.5 How far behind, for Prometheus

The hub's API server says how many records wait for their rows, and the time up to which the rows are up to date. The
time is a watermark: the scrape's time while no record waits, else when the record that has waited longest began to
wait. While the file is shut or not yet compared with the store, at least one record is behind and the time stands still.
The metrics' design names the two and alerts on them.

## 7. Finding results

A row says what a collector found, and a result what was decided about it. A row can call a package critical and
exploited while the result says that the image was built without the vulnerable part. To find the results about a
vulnerability, one has to read all results today, since no label names it.

```console
$ kubectl get results -l finding.vexplain.bedag.ch/vulnerabilityID=CVE-2021-44228
CLUSTER     RESOURCE                            OUTCOME   RULE                    MESSAGE
cluster-b   StatefulSet/gitops/archive-jobs     fail      fix-available           a fix exists: update log4j-core to 2.15.0
cluster-a   Deployment/registry/calendar-sync   pass      container-cves-triage   The image ships log4j-core without JndiLookup.class, checked in the build.
```

- **A result gets a label for each field of its finding,** `finding.vexplain.bedag.ch/<field>`, as an Assessment has
  already: the value itself where it can be a label's value, and else the first 40 hex digits of its SHA-256. A field
  whose name can't end a label's key, such as one that ends in `_`, gets none.
- **A subject's own result,** which has no finding ([data plane](data-plane.md), section 4.2), gets
  `fleet.vexplain.bedag.ch/finding: none`. Of a playbook with a findings line, those that aren't a pass name what it
  couldn't judge, or only in part, such as an image without an SBOM. For these, no vulnerability can be ruled out.
- **The labels derive from the result's fields,** as its others do, and the hub's API server refuses a result whose
  labels disagree with them.
- **The engine derives them anew for every result that it writes or keeps.** While a cluster is out of reach, it copies
  stored results: it takes back a pass, and leaves the others as they are. With the labels of before, the API server
  would refuse that copy and the pass would stay, and a lookup would miss the others.
- **`kubectl get results` shows columns,** where it prints names and ages today: cluster, resource, outcome, urgency,
  rule, message and age. The urgency is the property `urgency`, where a rule gives one. `-o wide` adds the finding.
  kubectl's own `-L finding.vexplain.bedag.ch/vulnerabilityID` adds one field of it as a column.
- **Who needs it:** an analyst's assistant, to look up what is known about a vulnerability; an Investigation about one
  vulnerability, which reads every result for it today, each minute; and dashboards, which hold no data of their own.
- **Results keep no managed fields any more.** Kubernetes records with every write which program set which field, so
  that several can share an object through server-side apply. A result has one writer, the engine, which creates and
  updates it, and nothing in vexplain applies one. Evidence, heartbeats and the ledger keep none already.
- **In the database,** two labels add about 0.9 KB to a result, and leaving the managed fields out takes about 2.2 KB
  away. A write takes 0.1 ms longer. The engine writes every result once more when the labels come, and leaves
  its time, since nothing that it says has changed: a report shows that time, and a case counts from it how long it has
  been open.

## 8. Approaches

**How the evidence is served.**

| Approach | Trade-off | |
|---|---|---|
| One kind for all evidence | kubectl, RBAC, audit and discovery work as for any kind, and a new type needs nothing. A list returns rows of several shapes | **chosen** |
| A kind for each evidence type | RBAC tells types apart by itself, and `kubectl explain` knows the fields. A pile of kinds, which come and go with collectors | dropped by the owner |
| An address without a kind | Free in its form. No kubectl, and rights of its own | dropped |
| Read access to the database | Any question in SQL. The schema becomes a contract, and rights end at the database's | dropped by the owner |

**Where the rows live.**

| Approach | Trade-off | |
|---|---|---|
| A file of their own | Filling it disturbs nothing (section 6.3), the store stays free of evidence types, and it can be thrown away. It can be behind for a moment, and each server fills its own | **chosen** |
| Tables in the hub's store | One file less, and one copy for several servers on PostgreSQL. Results wait while rows are filled, and the rows' SQL has to run on two databases. If a copy for each server ever hurts, the rows can move there, and nobody who asks for rows notices | later, if needed |
| In memory | The fastest to build. Memory grows with the fleet | dropped by the owner |
| Made at each request | Nothing to keep. Every list reads every record of its type | dropped |

**How a type's right is written.**

| Approach | Trade-off | |
|---|---|---|
| `get` on the type's own row | An ordinary right that `can-i` answers and `resourceNames` narrows | **chosen** |
| One right for all types | Simpler. Whoever sees SBOMs also sees where credentials lie, and splitting it later takes rights away | dropped |

**How a vulnerability's results are found.**

| Approach | Trade-off | |
|---|---|---|
| A label for each field of the finding | What Assessments do, and the store finds a label's value at once. Results take more room | **chosen** |
| Rows made from results | One way to ask for everything. Every result is kept twice, and the hub's controllers would rest on a view that can be behind | dropped |

**How a package is found by a part of its name, and packages are counted.**

| Approach | Trade-off | |
|---|---|---|
| A part of a value in a selector, and rows of values | Any type, with the kind, the rights and the gaps that are there. The hub counts at each request, and a list returns one more shape of row | **chosen** |
| The part alone, and Grafana counts | The least to build. A whole answer ends near 3,200 packages, so a common part such as `lib` is refused, nothing says how many there are, and no list offers names | dropped |
| A kind of its own for values | Lists of one shape. Another right in every role, and the same selectors twice | dropped |
| A kind for packages | The SOC's own words. The hub would have to know an evidence type | dropped |
| A copy of the names beside Grafana | Nothing to build in the hub. Everybody reads with the rights of one token, as late as its last run | dropped |
| Patterns in `data.<path>` | No new word. A value with a `*` in it could no longer be asked for exactly | dropped |
| An index of the texts, or a table of the names | Faster for a rare name. More to keep right, and not needed at these costs (section 6.3) | later, if needed |

## 9. What changes in vexplain

1. **Results, which can go first:** the labels in `Result.DerivedLabels` and the hub API server's check of them, the
   columns, and no managed fields. `internal/controller/hub` derives the labels anew also for the results that it keeps
   or holds open. The label's prefix and the form of its value move to where Results and Assessments both read them.
2. **Shared code:** what reads a schema, its marks and its table, goes into a package of its own, since vexplain-mcp,
   the hub's API server and the Collector controller, which writes the event, all need it. The walk for the marks is in
   `internal/agent/evidence` today. The hub's API server also links the catalog, and so `internal/collector/records`,
   which holds no client and no controller; the test that keeps the collector runtime out of that binary names the
   exception.
3. **The cache:** the rows' file, the follower and the two numbers for Prometheus; the settings `--rows-sqlite-path` and
   `--rows-max-bytes` **[call]**.
4. **The kind:** `EvidenceRow` in `fleet.vexplain.bedag.ch`, its selectors, pages, columns and warnings, the check of
   the type, and the two roles.
5. **The built-in types:** titles and `x-vexplain-wide` in their schemas; `references` in presence and in the workloads
   collector; the namespace of each reader in config-secrets, so that a reader stands for itself. The new texts count as
   another schema, so until every cluster runs them, rules read these types untyped, as with any change of a schema
   ([collector API](collector-api.md), section 11). The upgrade costs, for the release notes:
   - every presence record gets new data, so each cluster writes every image again and the engine judges it once more;
   - every config-secrets record that lists a reader is written again and judged once more, as each reader now carries
     its namespace;
   - the rows of presence and of config-secrets are made again once, at the first new heartbeat, and lists of the types
     about Image and of config-secrets wait, or ask to try again, until then;
   - this change asks for no order between collectors and hub: a record is checked against the schema of the collector
     that wrote it, and an older record stays valid, as `namespace` is not required.
6. **The event `NoSchema`** in the Collector controller.
7. **The documents:** this design's changes in the [data plane](data-plane.md), the [architecture](architecture.md) and
   the [collector API](collector-api.md); in [`docs/collectors.md`](../collectors.md), how a schema becomes a table and
   what an author can add; a guide for admins with the two ways of section 5.3.
8. **The search by a part and the rows of values, approved on 2026-12-28:** `contains.<path>`, `by` and
   `resource.cluster!=`, the fields `subjectCount` and `valueCounts` of `EvidenceRow` with their columns, the places of
   such lists (section 6.2), the guide [`docs/fleet-view.md`](../fleet-view.md), and the two dashboards that use them
   ([the SOC's dashboards](dashboards.md), sections 3.3 and 3.7). No role changes: whoever may read a type may search
   and count it.

The other dashboards, the tools in vexplain-mcp, and the bound on lists of results are others' work.

## 10. Testing

- **From a schema to a table:** every built-in schema; lists inside lists, maps, pairs, a `oneOf`, a cycle of
  references; titles that collide; marks inside a column of JSON, and marks that can't be placed; a field that is
  withheld and marked as a name, by itself and inside a withheld one; two versions of a schema.
- **The rows against the records:** for invented records of every built-in type, each answer equals what a plain walk
  over the records gives, with and without every kind of selector; values with a comma, an equals sign and a
  backslash, and the error for one without its backslash.
- **Where a subject runs:** the same image in two clusters, where neither record answers for the other; several
  `resource.*` at once; a list inside another one; the workload of a custom controller; an exposed Deployment, which is
  its own resource.
- **The two searches:** a search never returns a missing subject; the summary's numbers, with a subject of several
  records in different states; an image that no longer runs; the warnings.
- **A part of a value, and rows of values:** each answer equals what a plain walk counts, for every built-in type; both
  cases of a letter, the characters that other tools read as patterns, and an empty part; a subject with one value twice
  and with two; an entry without the value, and one with an empty text; one text spelt in two ways; an image that no
  longer runs; a withheld field in `contains`, `by` and `valueCounts`; the two refusals, also for a list inside another
  one; pages, a change between two of them that moves a value over the edge, and one that only changes counts; more
  counts at once than have a place, where one waits and is answered, one waits too long and gets 429, and a plain list
  is answered beside them; a count whose caller has gone.
- **The cache:** a change, a deletion and a change while the rows are being made; a restart with and without the file; a
  broken file, a full one, one that can't be opened, and one of another version; results that are read while lists wait;
  a list in the middle of a fill, which never answers wrongly; a record that changes, or goes, between two pages; a
  record whose data can't be read; a type whose last declaration goes; a collector that falls silent on an older schema.
- **Rights:** every rule of section 5.1, for a ServiceAccount and for a group; the withheld fields in rows, columns and
  selectors; vexplain-mcp's role.
- **Results:** the labels of each shape of finding, a result that the API server refuses, and the columns; stored
  results without the new labels whose cluster is out of reach, where a pass still turns into warn and every result gets
  its labels; one that only gains labels, which keeps its time; on SQLite and on PostgreSQL, as every test of the store.
- **On kind:** a collector from outside the repository, of which the hub knows nothing, gets its table; the hub's memory
  with the largest record that it takes, and with 16 whole answers at once while results are written; the three requests
  of section 3.7, as the dashboards send them.

## 11. Left to the builder

- The rows' SQL, and how many records one transaction takes.
- How the follower keeps up with a watch that the store closes, and how a list knows which records it waits for.
- The most bytes of a page.
- Two fields whose paths read the same, and a field that two versions of a schema read differently.
- The titles of the built-in types' fields.
- How a key that isn't a digest is shortened in the SUBJECT column.
- The SQL of the counts, and how much of `valueCounts` kubectl prints.

## 12. Sources

- **Kinds with get and list alone:** [metrics-server](https://github.com/kubernetes-sigs/metrics-server), OLM's
  `PackageManifest`, and Clusterpedia's
  [collection resources](https://clusterpedia.io/docs/usage/search/collection-resource/).
- **Columns:** [`title`](https://json-schema.org/draft/2020-12/json-schema-validation#section-9.1) in JSON Schema, and
  [`priority` and selectable fields](https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definitions/)
  of a CRD.
- **A part of a value, and what runs somewhere:** Rancher's Steve filters a list by a part of a value with an operator
  of its own, [`~`](https://github.com/rancher/steve#filter), beside `=` for the whole one; Kubernetes' [field
  selectors](https://kubernetes.io/docs/concepts/overview/working-with-objects/field-selectors/) take `!=` with an empty
  value.
- **Rights:** [`resourceNames`](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) in Kubernetes' RBAC. That
  a role may read a table without some of its fields is usual:
  [PostgreSQL](https://www.postgresql.org/docs/current/sql-grant.html) grants columns, and
  [Elasticsearch](https://www.elastic.co/docs/deploy-manage/users-roles/cluster-or-deployment-auth/controlling-access-at-document-field-level)
  fields.
- **Own tokens:** Kubernetes'
  [`AuthenticationConfiguration`](https://kubernetes.io/docs/reference/access-authn-authz/authentication/), stable since
  1.34, with a prefix for names and groups, and the
  [OAuth passthrough](https://grafana.com/docs/plugins/yesoreyeram-infinity-datasource/latest/setup/authentication/) of
  Grafana's Infinity data source.
- **The cache:** kube-apiserver's watch cache in front of etcd, which waits 3 seconds and asks to try again after one
  (`blockTimeout` and `resourceVersionTooHighRetrySeconds` in `k8s.io/apiserver`) and refuses lists at once while it
  fills ([KEP-4568](https://kep.k8s.io/4568)), and Rancher's
  [Steve](https://github.com/rancher/steve), which keeps the clusters' resources in SQLite for its dashboard.
- **Managed fields:** Kubernetes on [server-side apply](https://kubernetes.io/docs/reference/using-api/server-side-apply/).
