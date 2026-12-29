# vexplain: the SOC's dashboards

- **Status:** approved by the owner on 2026-12-23, with the changes of the joint review of 2026-12-22 on kind and the
  three that the owner asked for on 2026-12-23, which are in it: a column that names whom to inform (section 3.6), a
  fallback for a hub whose kube-apiserver can't take Grafana's tokens (sections 5.8 and 5.9), and a token setup that
  any OIDC provider fits (sections 5.2, 5.3 and 5.7). It comes from a draft of 2026-12-21, tried on kind with its
  samples, which stay on the draft's branch and are not in the repository. Statements marked **[call]** were the
  designer's proposals. The owner approved them with the design, so they stand, and they are the first candidates to
  revisit. On 2026-12-28 the owner approved the search for a package by a part of its name, in sections 3.3 and 3.7 and
  in what sections 3, 4 and 9 to 11 say of it.
- **Part of:** the [architecture](architecture.md); it builds on the [fleet view](fleet-view.md),
  [what needs action now](needs-action.md), [metrics and alerts](metrics.md) and [the bound on a list](list-bound.md).
- **Covers:** what the SOC looks up in Grafana, how a dashboard asks the hub and Prometheus, and how an admin connects
  Grafana so that each person reads with their own token. Working a case is the [SOC's casework](soc-casework.md), the
  alerts are [metrics and alerts](metrics.md), and what a team reads of its own namespaces is
  [the view for namespace users](namespace-view.md).
- **Decisions:** [0037](../decisions/0037-dashboards-read-with-each-persons-token.md),
  [0038](../decisions/0038-dashboards-say-what-they-cant-speak-for.md) and
  [0048](../decisions/0048-find-by-a-part-and-count.md).

## 1. In one paragraph

The SOC looks things up in Grafana: what needs action now, where a vulnerability is, where a package is, which images
run where, what is in them, and whether vexplain's picture can be trusted. A lookup goes to the hub's API, through the
kube-apiserver of the hub's cluster, with Grafana's Infinity data source, which passes on the token that the person
signed in with. The kube-apiserver trusts the identity provider for these tokens and puts a prefix of their own before
every name and group, so RBAC decides what each person sees, and the audit log names them. Any OIDC provider whose
access token is a JWT for Grafana's client fits; where the hub's kube-apiserver can't take Grafana's tokens, the same
dashboards read with one ServiceAccount's token, for admins alone. Health and counts come from Prometheus. vexplain
ships six dashboards as plain JSON. A page narrows to one cluster, one namespace or one image on the hub, before the
hub's bound on an answer counts. Grafana shows no warnings, so each search shows beside it what it can't speak for, a
number that Prometheus doesn't have reads "not known", a finding says what decided its urgency and whom to inform, and
the start page names the playbooks and clusters whose findings are off its list.

## 2. Goals, non-goals, anti-goals

**Goals**

- From the start page, one click to where a finding is, and on to the image and its workloads.
- A finding names whom to inform, as the site's labels say.
- The same answers as kubectl, for the same rights.
- Each person sees what their groups may read, and no token outlives the person's sign-in.
- Any Grafana with the Infinity plugin works, a managed one or the site's own, with any OIDC provider whose access
  token the kube-apiserver can check; an admin elsewhere plugs it in from the guide alone.
- Where the hub's kube-apiserver can't take Grafana's tokens, the admins still have the dashboards.
- A dashboard asks the hub little, so that people looking never take it near its limits.

**Non-goals**

- Working a case: investigating and deciding are `vexplain-mcp`'s ([SOC's casework](soc-casework.md)).
- Alerting: Prometheus alerts ([metrics and alerts](metrics.md)), since nobody is signed in when an alert is evaluated.
- A history of findings. Results have none; the counts in Prometheus do.
- What a team reads of its own namespaces: [the view for namespace users](namespace-view.md).
- A Grafana plugin of vexplain's own.

**Anti-goals** (failure even if it works)

- A 0 or an empty table where the truth is "not known", or "can't speak for these".
- A page whose panels answer for different parts of the fleet without saying so.
- A dashboard whose requests hold more rights than the person who looks at it, or than the dashboard role.
- A token in Grafana that somebody who isn't an admin can send.
- A dashboard that takes the hub down, or that a person's curiosity can take down.

## 3. What the SOC looks up

| Dashboard | Answers | Dropdowns | Requests to the hub |
|---|---|---|---|
| **Needs action now**, the start page | What can't wait, and what the list can't speak for | Cluster, Namespace, Playbook | 5 lists, and the namespaces |
| **Where a vulnerability is** | Every result about one vulnerability, what the evidence says of it, the images it can't be ruled out for | Cluster, Namespace, Playbook | 6 lists, and the namespaces |
| **Where a package is** | Each image that runs and whose SBOM lists a package, by version | Package, Namespace | 2 lists, the namespaces and the packages' names |
| **Which images run where** | Each image that runs, with its SBOM or the lack of one, the workloads that run it, what the hub knows of it | Image, Namespace | 3 lists, the namespaces and the images |
| **What is in our images** | The images by their SBOM's state and by distribution, how many packages they hold, a package by a part of its name, the packages in one image, the images without an SBOM | Image, Package contains, Package type, Namespace | 7 lists, the namespaces and the images |
| **Health** | What is Ready, when each part was last up to date, the counts, what fires | – | none: Prometheus alone |

They link to each other: a vulnerability on the start page opens its dashboard, a package there opens the package's, and
an image opens where it runs, or what is in it. A link keeps the data sources, and what the dropdowns that both pages
have say. **[call]** Six dashboards and not one with collapsed rows, since a dashboard runs the queries of every row
that is open, and each question gets an address that can be shared.

**The dropdowns** narrow a page on the hub, as the owner decided:

- **Namespace** narrows each list of the page: results by the label `fleet.vexplain.bedag.ch/namespace=<namespace>`
  ([0045](../decisions/0045-results-carry-their-namespace.md)), rows by `resource.namespace=<namespace>`, which narrows
  their summaries and counts of workloads too ([fleet view](fleet-view.md), section 3.4), the presence rows that name
  images and owners among them. Its values are the namespaces
  of the workloads in the presence rows, one request when the page opens, which took a quarter of a second for the
  mock fleet on kind. A whole answer of rows ends at the bound, about 4,000 workloads; a fleet with more gets no values,
  and its pages stay on All. The dropdown Image of the images' page and of the SBOMs' has a bound of its own, by images
  and not by workloads: it is empty too on a fleet whose images pass the bound, as with the 10,000 of the trial of
  2026-12-28 (section 11).
- **Cluster** narrows the results by `fleet.vexplain.bedag.ch/cluster=<name>`, and the rows by
  `resource.cluster=<name>`, as Namespace does. Its values are the Spokes that Prometheus knows of over the page's time
  range, `label_values(vexplain_ready{kind="Spoke"}, cluster)`, so a Spoke that is gone stays among them for that long,
  and narrows the page to none.
- **Image** narrows the page of where the images run, all three of its tables, by `subject.name=<digest>`, since the
  owner asked why every image was listed beside the one that they had chosen. It lists the images of the presence
  records by name, and finds one by any part of it; the start of the digest stands beside the name, since two images can
  have the same **[call]**. A digest that no presence record has, as from a link to an image that stopped running, stays
  as it came, and the page shows what the hub still knows. On the page of what is in the images, it chooses the image
  whose packages are listed, and the table above them stays whole, to choose from.
- **Package contains**, a text box, and **Package type** narrow the search for a package and the packages of the chosen
  image, by `contains.packages.name=<part>` and `data.packages.type=<type>` (section 3.7). An empty box narrows nothing.
- **Package**, on the page of where a package is, offers the names that hold what one types (section 3.3).
- **On the hub, not in Grafana:** the hub narrows a list before its bound counts, so a namespace's page answers where
  the fleet's list would be refused, as the dashboards of kubernetes-mixin put `namespace="$namespace"` into each
  query. A filter in Grafana would still ask the hub for the fleet's list, and a filter of a table's column would leave
  the other panels of the page as they were.
- **All narrows nothing** **[call]**: Grafana can't leave a requirement out of a selector when its variable is All, and
  no requirement holds for every object. A result of a resource without a namespace has no namespace label, so the
  label alone would leave it out, and no field of the rows takes a value that means any. So beside each dropdown a
  hidden variable turns the choice into its requirement, with the comma before it, which the selector appends, and All
  into nothing. Infinity makes it from the choice alone, with a JSONata expression, and asks nobody.
- **No choice is refused** **[call]**: a dropdown without All has no value when its query finds nothing, as Playbook
  when Prometheus doesn't answer. An empty value would select nothing and show a false none, so its hidden variable
  makes a requirement that the hub refuses (400), and the panel shows its red mark. For a field of the rows that is
  `?=`: they take a `?` alone for a value, but no equals sign without a backslash before it.
- **The panels from Prometheus say "whole fleet" in their titles:** Prometheus has no namespace label
  ([metrics](metrics.md)), so they follow neither dropdown.
- **Playbook** names the playbook whose results without a finding are the images that it can't judge (section 3.1).
  Its values are the playbooks that Prometheus knows of over the page's time range,
  `label_values(vexplain_ready{kind="Playbook"}, name)`, and it starts at the sample `container-cves` where there is
  one. A list and not a text box, since a name typed wrong gave
  "none listed", a false none.

### 3.1 Needs action now

```text
Cluster [All ▾]    Namespace [All ▾]    Playbook [container-cves ▾]
┌ Immediate ────────┬ Out of cycle ─────┬ Not judged ───────┬ Judged in part ───────────────────────────────────────┐
│        7          │       212         │         4         │        11                                             │
├ What the list can't speak for, whole fleet ───────────────────────────────────────────────────────────────────────┤
│ Playbook  base-images  not Ready: its findings are off the list                                                   │
│ Spoke     cluster-c    out of reach: its findings are as they were                                                │
├ Immediate ────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ Vulnerability  Cluster    Namespace  Kind        Workload  Owner   Image        Outcome  Findings  Why            │
│ CVE-2099-0001  cluster-a  team-a     Deployment  shop      team-a  artifacts.e… warn     2         reached from … │
├ Out of cycle, by vulnerability ───────────────────────────────────────────────────────────────────────────────────┤
│ Vulnerability   Workloads  Namespaces  Clusters  Exploited since  Latest                                          │
├ Over time ────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│ Results that need action, by step, whole fleet                │ Immediate, by cluster, now and a day ago, whole … │
└───────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

- **The four numbers** count the results that are `Immediate` and `OutOfCycle`, and the images whose own result is an
  error (not judged) or a warn (judged in part), whose own result carries `fleet.vexplain.bedag.ch/finding: none`:
  none of their findings is on the list, or not all. Such results are asked together with the playbook that the
  dropdown names, as the fleet view's label is meant to be read: a playbook without a findings line gives only such
  results, which mean nothing here and could fill the bound.
- **What the list can't speak for, whole fleet,** names, from Prometheus, the playbooks that aren't Ready, those whose
  results aren't read yet, the clusters out of reach, and each cluster that a playbook hasn't judged all of again, with
  the playbook, each with why. If Prometheus knows no playbook or no Spoke at all, it says that nothing can be checked.
- **Immediate** lists each vulnerability with `fleet.vexplain.bedag.ch/needs-action=Immediate` on each workload: where
  it runs, whom to inform (section 3.6), the image's name, the outcome, since when it is exploited, what the result
  says, and why it is that urgent.
  A vulnerability in several packages of an image has a result for each, which differ by the package's ID alone, so
  **Findings** counts them in one row **[call]**.
- **Why** says what decided a finding's urgency, from the result's `urgencyRule` ([needs action](needs-action.md),
  section 4), as the owner decided: the sample's rule `urgency-not-exposed` reads "nothing outside reaches it", and
  `urgency` reads "reached from outside, or not known", since it counts a workload without an exposure record as
  reached (section 7 there); a site's own rule shows its name. It takes the place of the draft's *Assumed*, which showed
  `urgencyMissingEvidence`; the result keeps that property, which kubectl shows.
- **Urgency explains itself** where a table shows it: a click on an urgency shows what its step means, and that the
  urgency is decided for each workload, by whether something outside the cluster reaches it, so one image can be
  `Immediate` on one workload and `OutOfCycle` on another, with Why saying what decided it. Grafana 13's table shows a
  column's description nowhere, so the words are a hidden column of the same value, mapped to words, which is the
  tooltip of the urgency's cells **[call]**. The table's description says what Why's words mean.
- **Out of cycle, by vulnerability** groups the results with `OutOfCycle`, since many workloads share a few
  vulnerabilities ([needs action](needs-action.md), section 11). **Workloads** counts a workload once, however many
  packages of its image have the vulnerability. Each workload's row is one click below, with its urgency, why and owner.
- **Over time**, from Prometheus for the whole fleet: the results that need action by step over 14 days, where a gap
  means not known, and each cluster's `Immediate` now and a day ago, the comparison that `VexplainActionNeeded` makes.
  A cluster's number is there only where every playbook has one for it, else it reads "not known"; the line over time
  drops while a playbook's count is missing, as its description says.
- It refreshes itself every 5 minutes **[call]**.

### 3.2 Where a vulnerability is

A vulnerability's ID goes into a box, or comes with a click. The dashboard shows:

- how many results name it, how many of those need action, `Immediate` or `OutOfCycle` and neither pass nor skip, as
  the label is derived, and their outcomes;
- every result that names it, in every playbook, by `finding.vexplain.bedag.ch/vulnerabilityID`, with the workload's
  owner, the image's name, the outcome and the rule that settled it, the urgency and why; a pass or a skip says why in
  its own words, such as a person's decision;
- what the vulnerabilities collector's records say of it, one row per image and package: severity, fix, EPSS, since
  when it is exploited, with the summary of that search;
- the images it can't be ruled out for: those whose own result in the playbook that the dropdown names isn't a pass,
  with each workload and its owner. An image that the playbook has no result for isn't among them, and a list without
  rows says so.

The Cluster and Namespace dropdowns narrow its results and rows, as on the start page: a widespread vulnerability whose
results the hub refuses whole comes for one cluster or one namespace.

A label holds the ID itself where it is a valid label value, as CVE and GHSA IDs are. A longer one becomes a digest,
which a dashboard can't compute: such an ID isn't found here, and the casework's lookup finds it.

### 3.3 Where a package is

A package's name, exactly as the SBOM writes it, selects the rows of the SBOMs' packages with that name, in the images
that run (`resource.cluster!=`, [fleet view](fleet-view.md), section 3.4). The dashboard shows the summary of the
search, the images and versions, and each image's first workload with the count of all, for the whole fleet or the
namespace chosen. A version is a filter of the table in Grafana. It names no owner **[call]**: its first workload is an
example of where an image runs, from the SBOM's rows, and an owner would cost a request for the presence rows; a click
on the image opens where it runs, with each workload's owner.

**The name comes from a dropdown that the hub fills while one types.** Grafana puts what is typed in place of
`${__searchFilter}`, and the dropdown's request is

```text
type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,by=packages.name,contains.packages.name=${__searchFilter},resource.cluster!=
```

It offers up to 1,000 names, those in the most images first ([fleet view](fleet-view.md), section 3.7), and an entry
that says what a list of names can't **[call]**:

| Entry | Shown when | Its value |
|---|---|---|
| Type a part of a name | nobody has typed yet: Grafana then sends the placeholder as it is | `*`, which no package is called, so the page shows its summary and no image |
| "zzz": no name holds it | no name holds what was typed, `zzz` | `*` |
| lib … more names hold it, type more of it | more than 1,000 names hold what was typed, `lib` | `?=`, which the hub refuses (400), so that nobody takes it for none |

- **The last two begin with what was typed,** since Grafana shows only the entries that match it. "No name holds it"
  puts it in quotes, so that a blank at its end can be seen. "More names hold it" begins with the typed text and a
  blank, since Grafana sorts the entries by how well they match, and one that begins with a quote was far down. It is
  still far down for some single letters.
- **A search that the hub refuses shows no red mark,** since Grafana doesn't catch its error: a circle beside the field
  keeps turning, and the names of the answer before may stay. Typing on asks again. The guide says so.
- **An empty choice is refused** **[call]**, as section 3 says. The dropdown has no value when the hub refuses the
  names, as with a 429, and the panels would then ask for packages without a name and say "none" with no red mark. So a
  hidden variable makes the panels' requirement from the choice, and `data.packages.name=?=` from an empty one.
- **The tiles for images, versions and workloads say "–" where nothing is listed,** and not "none listed", since on this
  page it can also mean that no package is chosen yet. The table says first what a red mark means, then to choose one,
  or that no image counted above holds it by that name.
- **The search looks at the packages' own names,** and a product's package can have another one: OpenSSL's library is
  `libssl3` on Alpine. The owner decided on 2026-12-28 that the pages say so, where a search finds nothing and behind
  the field's (i).
- **A late answer can take a name away again.** Grafana takes each answer for the dropdown as it comes, and cancels no
  earlier search. So on a large fleet the answer for `lib`, cut at 1,000, can come after the one for `librare`, and
  `librare1` goes from the dropdown. No entry then says that no name holds it. Typing on asks again, and the whole name
  can always be typed.
- **A name from a link stays,** and so does one that is typed whole, whether or not the dropdown lists it. Infinity's
  README and changelog don't mention `${__searchFilter}` (read on 2026-12-25). Should it stop working, the dropdown
  offers no names, and takes the full name, as the text box before it did.

### 3.4 Which images run where

Each image that runs, with its SBOM's state, coverage and number of packages, the images without one among them; the
workloads that run them, with their owners, from each cluster's presence records; and the overview of every type that
the person may read, as `kubectl get evidencerows` prints it. The image and the namespace chosen narrow all three: with
an image, the overview says which types know it and which miss it, and leaves out the types that have nothing about it,
such as exposure, which is about workloads. The SBOM of an image that stopped running stays for a while, so the images
that nothing runs are left out **[call]**, unless one of them is the image chosen.

### 3.5 Health

From Prometheus alone, for the whole fleet: the share of Spokes, Playbooks and Collectors that are Ready, and which
aren't; the rows that the hub API server has yet to make; the alerts that fire; how long the agent's oldest proposal
has waited; when each part was last up to date, by the limit after which to look
([metrics](../metrics.md#when-each-part-was-last-up-to-date)); the results by outcome over time and by cluster; the
records refused in the last day.

### 3.6 Whom to inform

The owner decided on 2026-12-23 that the tables that name workloads get an **Owner** column. The OperatorConfig's
`ownerAttribution` allows the keys of the labels and annotations that vexplain copies into the presence records: a
workload's labels, and its namespace's labels and annotations. The presence type withholds them: kept from models, not
from people ([collectors](../collectors.md#fields-that-an-agent-must-not-see)), and `vexplain-hub-dashboard-reader`
reads them.

- **One key, which the site sets** **[call]**: the dashboards' constant variable `owner` names it, `team` as
  shipped, and a site sets it before it provisions the dashboards, to the key of its `ownerAttribution` that names
  owners. A constant and not a dropdown: a site has one such key, and people shouldn't have to know it.
- **The workload's own label first** **[call]**: Owner is the key's value among the workload's labels, else among
  its namespace's labels, else among its namespace's annotations, and – where none holds it. Kubecost and OpenCost read
  a team's label the same way: a pod's own wins, and its namespace's fills in where the pod has none.
- **From the presence rows that the panel asks for already** **[call]**: a row of a whole record, which named the
  image, holds the record's own fields and counts of its lists, and the owner fields lie in its list of workloads. So
  the panels ask for the same type's rows with `each=workloads`, one for each workload and image, which carry the
  image's name and, for a reader of the withheld fields, the workload's owner fields, in the same answer: on kind they
  came so for the dashboard role (section 11). The dropdowns narrow them, as every other list.
- **Which tables:** Immediate and each workload out of cycle on the start page, a vulnerability's results and the
  images it can't be ruled out for, and where an image runs. The list of what is out of cycle asks for the presence rows
  too, for its table of each workload: one more request on the start page. The package's page names no owner
  (section 3.3).
- **What a reader without the right sees:** a role without `get` on `evidencerows/withheld` for the presence type gets
  the rows without the owner fields, and Owner reads –, as for a workload without the key.

### 3.7 What is in our images

The images that run, counted by their SBOM's state and by the Linux distribution that their files name; how many
different packages they hold, in all and of each type; a search for a package by a part of its name; a table of the
images to choose from; the packages of the chosen image, by name, version and type; and the images without an SBOM, each
with a workload that runs it, since nothing on the page speaks for those.

```text
Image [ ▾]    Package contains [log4j]    Package type [All ▾]    Namespace [All ▾]
┌ Images that run, by their SBOM ───────────────────┬ Images by Linux distribution ─────────────┐
│ 969 current    11 partial    0 stale   20 missing │ debian ▇▇▇▇▇▇▇▇▇  alpine ▇▇▇▇  none ▇     │
├ Different packages ───────────────────────────────┼ Packages by type ─────────────────────────┤
│          37                                       │ java-archive 31    deb 4    npm 2         │
├ Find a package ───────────────────────────────────┴───────────────────────────────────────────┤
│ Package                    Type              Images    Versions                               │
│ log4j-api                  java-archive          41           4                               │
│ log4j-core                 java-archive          38           4                               │
├ Images ───────────────────────────────────────────────────────────────────────────────────────┤
├ What is in the chosen image ──────────────────────────────────────────────────────────────────┤
├ Images without an SBOM ───────────────────────────────────────────────────────────────────────┤
└───────────────────────────────────────────────────────────────────────────────────────────────┘
```

- **Find a package** lists the packages whose name holds what the box says, with how many running images hold each and
  in how many versions ([fleet view](fleet-view.md), section 3.7), and a click on one opens where it is. It names no
  version **[call]**, since that page lists them all. With an empty box it shows the most common packages. Where it
  finds nothing, and behind the box's (i), it says that a product's package can have another name (section 3.3).
- **It lists the 1,000 packages in the most images** **[call]**, and says so in its title. How many there are stands
  above it, in all and of each type, so that nobody takes the first 1,000 for all.
- **Different packages** and **Packages by type** come from one request, which the box narrows as well, and Package type
  doesn't, since one chooses from it **[call]**. A package is a name and a type: `openssl` of `deb` and of `apk` are
  two.
- **The summary of the search is the page's first panel** **[call]**: how many of the same images have an SBOM, a part
  of one or none, so the search needs no second request for it (section 4.3). The panel asks the hub for that summary,
  by `resource.cluster!=` and `limit=1`. Counting a row for each image, as it did before, gets a 410 above some 6,500
  images, where the search still answers. The table of the images needs a namespace by then, as every long list does
  (section 4.2). The dropdown Image is empty there too, and a namespace chosen doesn't narrow it: the way in is the
  table Images with a namespace typed.
- **An image can hold more packages than one answer** **[call]**: from about 2,500, depending on how much the scanner
  says of each. Its table then shows the red mark, and says to choose a **Package type** or to type a part of a name,
  which narrow the list on the hub. The types are a fixed list, as the scanner names them; another can be typed.

## 4. How a dashboard asks the hub

### 4.1 Infinity, and nothing of vexplain's own

The hub's API is a Kubernetes API, so Grafana reaches it as kubectl does: at the kube-apiserver of the hub's cluster,
under `/apis/fleet.vexplain.bedag.ch/v1alpha1/`, which passes the request on to the hub API server. Grafana's Infinity
data source, maintained by Grafana Labs, reads JSON from such an address. Its backend parser takes the list's `items`
as rows and a path into each item as a column, such as `resource.namespace`. **[call]** No plugin of vexplain's own
and no service in between: both would be one more thing to ship and run, and a service in between would be a second
door beside the hub. Kueue documents the same way for its visibility API.

```json
{"type": "json", "source": "url", "parser": "backend",
 "url": "/apis/fleet.vexplain.bedag.ch/v1alpha1/results",
 "url_options": {"params": [{"key": "labelSelector",
   "value": "fleet.vexplain.bedag.ch/needs-action=Immediate${clusterLabel}${namespaceLabel}"}]},
 "root_selector": "items",
 "columns": [{"selector": "resource.namespace", "text": "Namespace", "type": "string"}]}
```

- **Rows come as the hub gives them, and Grafana shapes them** **[call]**: grouping, counting and joining are Grafana's
  transformations, so that whoever reads the JSON sees one way of doing it. An expression of Infinity's, in JSONata,
  makes in the request only what no transformation can **[call]**: a dropdown's requirement, since no transformation
  reaches a request; the key of a workload and its image, since Grafana's join takes one field and the key is five,
  cluster, namespace, kind, name and digest; the owner, since no transformation reads a list of keys and values; which
  images are listed, those that run or the one chosen, since no transformation knows whether a dropdown is on All; and
  the entries of a dropdown that are no names, since a dropdown has no transformations (section 3.3). On kind, the key
  and the owner added a few hundredths of a second to a list.
- **An empty list is an empty answer:** an expression that finds nothing is an error to Infinity, so one over `items`
  starts from an empty list, `$exists($.items) ? $append([], …)`, and the red mark stays with the requests that failed
  and the answers that aren't a list.
- **One request feeds several panels** **[call]**: a panel that shows the same answer in another form, such as the
  number above a table, reads that table's answer through Grafana's `-- Dashboard --` data source. A dashboard sends 2
  to 7 lists to the hub, and one for each dropdown of namespaces, images or packages (section 3). Counting reads the
  table's final answer: with two queries in a panel, Grafana names each field after its query, as `Outcome A`, and a
  count that looked for `Outcome` found nothing and read 0.
- **An image's name and a workload's owner come from its presence rows** **[call]**: a result names the image by its
  digest, so a panel that shows results asks for the presence rows of each workload too, and joins the name and the
  owner in by the key of the workload and its image (section 3.6). One more request, narrowed as the page is, of one row
  for each workload and image.

### 4.2 One request for each list

**Infinity can't page a Kubernetes list.** Its cursor paging reads the next token with a GJSON path, and on a list's
last page, where Kubernetes leaves `metadata.continue` out, the path finds nothing and the whole query fails ("error
while extracting the cursor value", Infinity 4.1.9 on kind). So each list is one request without a limit, and the hub
answers it whole or refuses it **[call]**, never with a part. [The bound on a list](list-bound.md) gives what this
needs: an answer holds at most the bound, 4 MiB by default (`--max-list-bytes`), about 2,900 results, and a list without
a limit that needs more gets 410, results and rows alike. **Two lists are a part on purpose,** the 1,000 in the
most images: the packages that a search finds, whose number stands beside them (section 3.7), and the names that a
dropdown offers (section 3.3).

| Asks for | How | Above the bound |
|---|---|---|
| Rows | without a limit: the whole answer | 410; also above 10,000 rows |
| Results | without a limit, always by a label that picks few | 410 |
| A summary | `limit=1`: a page of one row carries the summary of the whole choice | – |
| Packages by a part of their name | `limit=1000`: the hub puts those in the most images first | – |

| Panel | Results it selects | On a fleet of the samples' size |
|---|---|---|
| What needs action now | `fleet.vexplain.bedag.ch/needs-action=Immediate`, and `=OutOfCycle` | `OutOfCycle` holds the most, and comes nearest the bound |
| Where a vulnerability is | `finding.vexplain.bedag.ch/vulnerabilityID=<ID>` | the most widespread vulnerability, well under it |
| Images that can't be judged | `fleet.vexplain.bedag.ch/finding=none` with `fleet.vexplain.bedag.ch/playbook=<the playbook>`, one result for each image and workload | under it |

Each of them takes the dropdowns' requirements besides.

- **A panel that the bound refuses shows the error** (Infinity shows the status alone), and its description says that
  410 means an answer larger than the hub gives at once, so that the page should be narrowed. It names 410 alone,
  since the rows answer 410 too. The list of `OutOfCycle` is the one that can reach the bound first, then a widespread
  vulnerability's results; a cluster or a namespace narrows both below it. The presence rows of each workload are the
  Namespace dropdown's list: a fleet whose list passes the bound shows its pages on All without image names and owners,
  with the red mark, as its dropdown has no namespaces (section 3).
- **No panel lists results without a label selector**, and none follows `continue`.
- A search of the vulnerabilities collector's records for one package can pass the bound: on the mock fleet, the rows
  of openssl's vulnerabilities passed 4 MiB. The package's dashboard therefore lists the images that hold it, and a
  vulnerability's dashboard what the records say of it, but no dashboard asks for every vulnerability of a package.

### 4.3 What each answer can't speak for

kubectl prints above a search for how many subjects it can't speak for. Grafana shows no such line, so **[call]** every
search of rows has a second request beside it, with the same selector and `limit=1`: every page carries the summary of
the whole choice, and the panel shows its four numbers, current, partial, stale and missing. One request whose rows
carried the summary would lose it where it matters most, when nothing is found.

- The search for a package by a part of its name has its summary in its page's first panel (section 3.7).
- A search that finds nothing says, in the table, "as far as the records counted above can tell", or on the two pages of
  packages "as far as its SBOM can tell".
- The images that can't be judged stand beside every list of findings: their own result isn't a pass, so any
  vulnerability can hide in them.
- A number from Prometheus that is missing reads "not known", never 0 (section 6).

### 4.4 When the hub is busy

The hub API server answers 429 with `Retry-After: 1` when more than 8 lists wait for the rows for over a second, by
default, or at all while the rows are being made ([fleet view guide](../fleet-view.md#how-it-stays-right)). It does so
too when a read finds its 16 reads in flight full for longer than the bound's wait, 5 seconds by default
(`--inflight-wait`, [the bound on a list](list-bound.md), section 4.6), or when a search for a package or a count finds
no place for as long ([fleet view](fleet-view.md), section 6.2). kubectl retries by itself. **Grafana doesn't:**
Infinity sends each request once and takes any status of 400 or more as an error, and Grafana's data source client adds
no retry. The panel then shows `unsuccessful HTTP response code`, `status code : 429 Too Many Requests`, without the
hub's message. So **[call]**:

- **Each dashboard asks little** (sections 3 and 4.1), so that the people who look at once stay below the limits for
  as long as they can.
- **Each panel that asks the hub says in its description** what 429 means: the hub was busy, and a refresh asks again.
  403 means that the person's groups may not read it, and 410 that the answer would be more than the hub gives at
  once.
- **The start page refreshes every 5 minutes,** which asks again.
- **A failed request looks like an empty answer** **[call]**: Grafana shows a panel whose request failed as one without
  rows, with a red mark in its corner alone, and Infinity's frame of an empty list has no fields, so no count can tell
  the two apart. On kind, a page whose requests were all refused showed green zeros beside the marks. So a panel
  without rows claims no more than that nothing is listed, and says what the mark means, and a count of none stays
  plain, as a count of 0 does (section 7). Where a table of the two pages of packages says what an empty one means, it
  names the mark first. The owner kept this over rows made from the hub's refusal (section 9).

## 5. Each person's own token

### 5.1 The way through

```mermaid
sequenceDiagram
  participant B as The person's browser
  participant G as Grafana
  participant I as Identity provider
  participant K as kube-apiserver of the hub's cluster
  participant H as hub API server
  B->>G: opens a dashboard
  G-->>B: not signed in: to the identity provider
  B->>I: signs in
  I-->>G: tokens for Grafana's client: name, groups, audience
  B->>G: the dashboard's queries
  G->>K: each request, with the person's access token
  K->>K: checks issuer, signature, audience; prefixes name and groups with grafana:
  K->>H: passes the request on, as grafana:alice in grafana:soc
  H->>K: may grafana:alice get this type's rows?
  H-->>B: only what the person's groups may read
```

The owner decided on 2026-12-21 that dashboards always read with the signed-in person's token. It replaces the token
for everybody that [the fleet view](fleet-view.md), section 5.3, offered as the first of two ways. What follows is the
second way of that section, made concrete and tried on kind. It is the common way to show the Kubernetes API to people:
the person signs in to the tool with OIDC, the tool sends their token with each request, and the kube-apiserver checks
it with its own authenticator (section 5.7). The token for everybody comes back only as the admins' fallback, where the
hub's kube-apiserver can't take Grafana's tokens (sections 5.8 and 5.9).

### 5.2 The identity provider

Any OIDC provider fits whose access token the kube-apiserver can check **[call]**: Infinity passes on the access
token as `Authorization: Bearer`, and the ID token only as `X-Id-Token`, which the kube-apiserver doesn't read. Keycloak
is the samples' example. What the provider gives, and how the samples' Keycloak gives it:

| The provider gives | Why | The samples' Keycloak |
|---|---|---|
| An issuer with OIDC discovery | the kube-apiserver fetches the issuer's keys from there | the realm `grafana` |
| A client of Grafana's own **[call]**, with a refresh token | Grafana signs people in and renews their token by itself (`use_refresh_token`), so the access token stays short, a few minutes | the client `grafana` |
| An access token that is a signed JWT | the kube-apiserver checks its signature, issuer and expiry | always |
| An audience in it that names Grafana's client **[call]** | the kube-apiserver takes only tokens meant for this client | an audience mapper, `grafana` |
| The person's name and groups as claims, groups by name, not by path | RBAC binds a group, with the prefix: `soc` becomes `grafana:soc` | `preferred_username`, and a group mapper without the full path |

- **Providers differ in the access token,** as their documents say (read on 2026-12-23): Keycloak's names the client as
  its audience only with an audience mapper, and Grafana's guide for Keycloak names none and keeps the groups out of
  it, so a client set up by that guide alone is refused by the kube-apiserver (tried in December 2026). Microsoft Entra
  ID gives a JWT for an API of the site's own registration, whose issuer depends on the token's version; Okta gives one
  from a custom authorization server, Auth0 one for an API's audience, and Dex one with the client as its audience.
  Google's access tokens are opaque, and no kube-apiserver can check them: a site with such a provider takes the
  fallback (section 5.9).
- **A provider is checked before Grafana:** a token for Grafana's client from the provider's own tooling, sent with
  `kubectl auth whoami`, shows the name and groups that the kube-apiserver makes of it. The samples' clients allow the
  password grant for this alone.

### 5.3 The kube-apiserver

The kube-apiserver of the hub's cluster checks the token with its own authenticator for JWTs, which an
`AuthenticationConfiguration` sets up (stable since Kubernetes 1.34): it trusts several issuers, each with its
audiences, the claims that give a name and groups, and a prefix for them, and it reads the file again when it changes.
It puts the prefix `grafana:` before every name and group of these tokens, as
[the fleet view's guide](../fleet-view.md#each-persons-own) says. What the file holds depends on how people reach the
cluster otherwise:

- **Grafana's entry alone** **[call]**, where the kube-apiserver trusts no provider for people yet, as where they
  reach the cluster through an access proxy that impersonates them (section 5.7): the file holds one entry, Grafana's,
  and nothing else changes for kubectl. Grafana's requests go to the kube-apiserver directly, not through the proxy,
  which takes its own credentials alone.
- **Where kubectl signs in with OIDC too,** two ways keep the two kinds of token apart, both tried on kind with
  Keycloak 26.8 and Kubernetes 1.36:

| | An issuer of Grafana's own | One issuer, told apart by `azp` |
|---|---|---|
| The identity provider | a realm of Grafana's own beside kubectl's | one realm, a client for each |
| The file | two `jwt` entries, one for each issuer | one entry, CEL by `azp` |
| Grafana's tokens | `grafana:alice`, groups `grafana:soc` | the same |
| kubectl's tokens | `https://…/realms/platform#alice`, groups `soc` | the same |
| A Grafana token sent as kubectl's | refused: the audience | gets `grafana:` names |
| A group `grafana:soc` at the provider | means nothing to kubectl's entry, which refuses it | dropped from kubectl's tokens |
| What can go wrong | nothing in the file | the expression; it must name kubectl's client alone |

- **[call]** An issuer of Grafana's own wherever kubectl signs in through the same issuer, as the guide prefers.
- **The guide's sketch of the second way doesn't compile.** The kube-apiserver types each claim as `any`, which a
  list's `filter` and `map` refuse: it logs the error and keeps the configuration that it had. With
  `dyn(claims.groups)` it works, and `!has(claims.groups) ? [] : …` keeps a token without groups from failing the
  expression. [The fleet view's guide](../fleet-view.md#each-persons-own) needs both, as the samples' file for this way
  has them; it stays on the draft's branch and is not in the repository.
- **The kube-apiserver reads the file again when it changes,** within a minute on kind, and keeps the old one when the
  new one is wrong. `kubectl auth whoami` with a token of each client shows what it made of them.
- **The kube-apiserver has to reach the identity provider** for its keys, at the address in `discoveryURL` where that
  differs from the issuer's, with the provider's certificate authority.

### 5.4 Grafana

- **The sign-in** is Grafana's own for the provider, its generic OAuth or one of its integrations for Keycloak, Okta,
  Entra ID and others: the data source passes on the token of whichever signed the person in.
- **The data source** is Infinity with `oauthPassThru`, the hub's kube-apiserver as its URL and its certificate
  authority, and **allowed hosts set to that kube-apiserver alone** **[call]**, so that no dashboard sends a person's
  token elsewhere. A path in allowed hosts is no boundary: Infinity compares the beginning of the string, and on kind
  a request for `/apis/fleet.vexplain.bedag.ch/v1alpha1/../../../api/v1/configmaps` passed it and reached the
  kube-apiserver, which refused it as `grafana:carol`, a platform admin with kubectl. The prefix and RBAC are the
  boundary.
- **Viewers can't change what a dashboard asks** **[call]**: the SOC are Viewers, and the dashboards are provisioned so
  that nobody changes them in Grafana. An editor chooses the requests that a viewer's token is sent with; the prefix
  limits them to the dashboard role, and the bound limits each answer.
- **Grafana's query cache stays off** for the hub's data source **[call]**. Where it exists (Enterprise and Cloud), its
  key is the data source, the query and the time range, and not the person, so one person's answer could reach another.
- **What runs without a person has no token:** Grafana's own alerting, reports and the image renderer can't read the
  hub. Snapshots and public dashboards store what one person saw for others to open, past RBAC: **[call]** keep them
  off for these dashboards.

### 5.5 Rights

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: vexplain-dashboards}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-hub-dashboard-reader}
subjects:
- {kind: Group, name: "grafana:soc", apiGroup: rbac.authorization.k8s.io}
```

- **`vexplain-hub-dashboard-reader`** lists the rows, reads the rows and the withheld fields of every built-in type but
  config-secrets, such as the owner fields of the presence type (section 3.6), and lists results:

  ```yaml
  rules:
  - {apiGroups: [fleet.vexplain.bedag.ch], resources: [evidencerows], verbs: [list]}
  - apiGroups: [fleet.vexplain.bedag.ch]
    resources: [evidencerows, evidencerows/withheld]
    resourceNames: [<every built-in type but config-secrets>]
    verbs: [get]
  - {apiGroups: [fleet.vexplain.bedag.ch], resources: [results], verbs: [list]}
  ```

- **`list` on results, without `get`,** as the owner decided: what needs action and a vulnerability's results, under
  the bound. No panel gets a result by name; since a list returns whole objects, leaving `get` out hides nothing, and
  keeps the role to what the panels use. Results say no more than the rows of the vulnerabilities collector, which the
  role reads already; what kept them out was the load, which the bound limits. The samples add the rule with a patch of
  their own, which stays on the draft's branch and is not in the repository.
- **Nothing on `fleetnamespaces`:** the dropdowns narrow by a label and a field, which need no right of their own.
- **Bound to the SOC's group, with the prefix,** and never to `system:authenticated`, which every prefixed token
  holds too.
- **A person outside the group gets 403** in every panel. Tried on kind: bob, in no group, gets 403 for the fleet's
  rows and results.
- **The rights follow the token:** a person who leaves the group loses them with their next token, within its minutes.

### 5.6 Where Grafana runs

Grafana needs a network path to the kube-apiserver of the hub's cluster, and that kube-apiserver one to the identity
provider. A managed Grafana works if both exist and its admins may install Infinity; nothing in vexplain depends on
where Grafana runs.

### 5.7 How other tools reach the Kubernetes API for people

| Tool | How a person's request reaches the Kubernetes API |
|---|---|
| Headlamp, which Kubernetes Dashboard's README recommends | It sends the person's ID token, or with a setting the access token; the kube-apiserver trusts the same provider |
| Kubernetes Dashboard, archived | Each request carries a bearer token, which an authenticating proxy in front of it adds, or the person pastes |
| Kueue's guide for Grafana | One ServiceAccount's token in Infinity, for everybody who opens the dashboard |
| Pinniped's impersonation proxy, kube-oidc-proxy | Where the kube-apiserver can't trust the provider, as on some managed clusters: a proxy checks the person's token and impersonates them |
| Teleport | People sign in to Teleport, whose proxy impersonates them; the kube-apiserver trusts no provider for people |

vexplain's way is Headlamp's, with the access token, since Infinity passes on that one: nothing in between, and the
kube-apiserver's own check. **[call]** No proxy that impersonates: it would hold the right to be anybody, and be one
more thing to run, which a kube-apiserver that takes the provider's tokens makes needless. Where it can't, the admins'
fallback stands in (section 5.9).

### 5.8 Where the kube-apiserver can't take Grafana's tokens

Each person's own token needs a kube-apiserver of the hub's cluster that trusts Grafana's issuer, and an access token
that it can check. That fails:

- **where the platform doesn't add the entry,** by its rule, or since the file of a shared control plane isn't the
  site's to change;
- **on a managed cluster** whose kube-apiserver takes no `AuthenticationConfiguration` of the site's;
- **behind an access proxy** that people reach the cluster through and that takes its own credentials alone, as some
  of section 5.7 do: Grafana's tokens reach the kube-apiserver only past it, with Grafana's entry alone (section 5.3).
  Where that entry is refused, the fallback serves; where the direct way in is refused, neither works, since the proxy
  refuses a ServiceAccount's token too;
- **with a provider whose access token is opaque,** as Google's (section 5.2).

There the admins keep the dashboards with the fallback of section 5.9, until each person's way is possible.

### 5.9 The fallback: one ServiceAccount's token, for admins alone

As the owner asked on 2026-12-23: the same dashboards, read with one ServiceAccount's token, and kept to admins
**[call]**. It needs nothing of the kube-apiserver's authentication and nothing new of vexplain's, and it was tried
on kind beside the samples (section 11).

- **The account holds the dashboard role and nothing more:** a ServiceAccount of the hub's cluster, in a namespace where
  only the platform's admins may request its tokens, bound to `vexplain-hub-dashboard-reader` alone:

  ```yaml
  apiVersion: v1
  kind: ServiceAccount
  metadata: {name: vexplain-dashboards, namespace: vexplain-hub}
  ---
  apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: vexplain-dashboards-fallback}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-hub-dashboard-reader}
  subjects:
  - {kind: ServiceAccount, name: vexplain-dashboards, namespace: vexplain-hub}
  ```

- **It never passes the bound:** it is no member of `system:masters`, the one group that passes a full budget of the hub
  API server ([the bound's plan](../plans/2026-12-22-list-bound.md)), and an answer above the bound gets 410 for it as
  for each person.
  Every admin's request comes from this one account, so they share its flow in the kube-apiserver's priority and
  fairness (`service-accounts`, at `workload-low`), and the audit log names the account, not the admin.
- **A token that ends, and is renewed** **[call]**: one from the TokenRequest API, for 30 days,
  `kubectl -n vexplain-hub create token vexplain-dashboards --duration=720h`. The kube-apiserver may give less
  (`--service-account-max-token-expiration`), and the request's status says when it ends. Whoever keeps the data source,
  an admin or the platform's automation, puts a new token into it before then, and the old one runs out by itself.
  Deleting the account and making it anew revokes all its tokens at once, since a token is bound to the account's UID;
  the binding names the account, and holds for the new one. On kind, a renewed token took effect in Grafana within 6
  seconds, and the token of a deleted account was refused within seconds.
- **Not a Secret's token that never ends:** Kubernetes advises clients outside the cluster against it, whoever reads
  Secrets in its namespace holds the role, and nothing ends it. Where nothing can renew a token, it is the last resort,
  in a namespace that only the platform reads, rotated by deleting the Secret, as
  [the fleet view's guide](../fleet-view.md#one-token-for-everybody) says.
- **Admins alone, by an organization of Grafana's** **[call]**: in Grafana OSS every member of an organization may
  query every data source of it, with any request, since data source permissions are Grafana Enterprise's and Cloud's.
  A folder hides the dashboards, not the data source: on kind, bob, a Viewer in no group, whose own token gets 403, read
  every presence row with its owner fields through a token's data source of his organization, by Grafana's API
  (`/api/ds/query`), and his page offered that data source in every dashboard's `Hub` dropdown. So the token's data
  source lies in an organization of its own, whose members are the admins alone, with a Prometheus data source and the
  same dashboards, whose `hub` variable then chooses it. Nobody outside can open them or reach the data source: on
  kind, alice got 403 there, and the SOC's organization doesn't know the data source.
- **Membership by the admins' group** **[call]**: Grafana syncs a person's organizations at each sign-in, so a
  member added by hand is dropped at the next one (on kind, carol was). The sign-in's org mapping puts the admins'
  group of the identity provider into the organization, such as `platform-admins:<its id>:Viewer`, and the provider
  decides who is an admin.
- **With data source permissions,** in Grafana Enterprise and Cloud, one organization does: the token's data source
  with `Query` for the admins' team alone, and the dashboards' copies in a folder that only that team views.
- **What a member can still do with it:** send any request that the role allows, from a dashboard of their own, from
  Explore as an Editor, or by Grafana's API as a Viewer: every row of the built-in types but config-secrets, withheld
  fields included, such as the owners' contact data, and every result, under the bound. Never more than the account
  holds, the role and what the cluster binds to its groups, such as `system:authenticated`: on kind, the rows of
  config-secrets and a path out of the API group got 403. Infinity sends the token only to its address and its allowed
  hosts, for which it doesn't ask while it has an address: both name the hub's kube-apiserver alone.
- **What it costs:** everybody in the admins' organization sees the same, the audit log names the account, Grafana
  keeps a token, and somebody renews it.

## 6. Health and counts from Prometheus

The panels from Prometheus read the series of [metrics and alerts](metrics.md) as they are, through whichever data
source the site's Grafana has for them. They hold no image, workload, namespace or vulnerability, so they show the same
to everybody who may open the dashboard, and the same whatever the dropdowns say: a page that narrows says "whole
fleet" in their titles.

- **A missing series reads "not known"** **[call]**: no query adds `or vector(0)`, every panel sets its text for no
  data, and a time series leaves a gap where the series was missing. Where 0 is the truth, the query says so only once
  Prometheus knows the thing at all: `count(ALERTS{…}) or (0 * count(vexplain_ready))`. The oldest proposal's age does
  the same, and the list of what isn't Ready has a row that says so where Prometheus knows of nothing.
- **A cluster without a count is named,** where a table lists clusters: the clusters come from the Spokes'
  `vexplain_ready`, and a cluster whose count is missing shows "not known".
- **What the list of needs action leaves out comes from `vexplain_ready`** **[call]**: the Playbooks with 0, the Spokes
  with 0, the Playbooks without `vexplain_results`, and each pair of a Ready playbook and a Ready Spoke whose
  `vexplain_results_needing_action` is missing, each with why, in words that PromQL adds with `label_replace`. The
  Playbooks could also be listed through the API with the person's token; that would take one more right on a CRD, and
  the series exists for this.
- **The dropdowns for clusters and playbooks read `vexplain_ready` too.** Without Prometheus, the Cluster dropdown has
  All alone, which narrows nothing, and the Playbook dropdown has no value, which the hub refuses: the counts of the
  images that can't be judged show their red marks, where they read "none listed" without them (tried on kind).
- **Ages, not times:** `time() - vexplain_up_to_date_timestamp_seconds`, in three tables by the limit after which to
  look, 15 minutes, an hour and five days ([metrics](../metrics.md#when-each-part-was-last-up-to-date)).
- **Counts over 14 days,** where the alerts compare with a day before: the needs-action list's `Immediate` now and a
  day ago, per cluster.

## 7. The look

The dashboards follow one method for charts **[call]**:

- **The status palette alone carries meaning,** always as a word or a number on its colour: good `#0aac23`, warning
  `#fbb315`, serious `#f18a59`, critical `#dc3c3d`, the same in dark and light. Outcomes: fail critical, error serious,
  warn warning, pass good, skip grey. Urgency: `Immediate` critical, `OutOfCycle` serious. A record's state: `Partial`
  warning, `Stale` serious, `Missing` critical.
- **Text keeps the ink of the theme:** a status word is set on a cell of its colour, and a number on a tile of its
  colour, for which Grafana chooses the ink that contrasts. Coloured text read at 1.8:1 in the light theme. Why is
  plain text.
- **Only what needs a look is coloured:** `Current`, the normal state, and a count of 0 stay plain.
- **No colour by cluster:** a site's clusters are data, not a fixed set, so a colour assigned by order would move when a
  cluster comes or goes. A table names them, and the trends show totals or the two steps.
- **One axis,** thin lines without points, no fill, and a gap wherever the data is missing.
- **Dark and light** come with Grafana's themes; both were looked at on kind.

## 8. How vexplain ships them

- **Plain JSON, one file per dashboard, in `config/grafana/`** **[call]**, released beside `install.yaml` and
  `monitoring.yaml`. A site provisions them its own way: a provisioning folder, a ConfigMap for Grafana's sidecar, the
  Grafana operator, or an import. Each has the tag `vexplain`, which the links between them follow.
- **Kept by hand** **[call]**, and held to the design by the tests of `hack/dashboards_test.go`: the dashboards share
  panels, columns, dropdowns and the text of their descriptions, which the tests keep alike, as they check that the
  dropdowns narrow every list of their page. The JSON is what a site provisions and what a reviewer reads.
- **Two data source variables,** `hub` for an Infinity data source and `prometheus`, so that the dashboards take the
  site's data sources by choice and not by a fixed `uid`. A site with one data source of each needs to choose nothing,
  and the admins' organization of the fallback takes the same files.
- **The owner's key is the constant `owner`,** `team` as shipped; a site sets its own key in the files before it
  provisions them (section 3.6), which the guide shows.
- **The data source for the hub is the site's to make,** as section 5.4 says; the samples hold one, on the
  draft's branch and not in the repository.

## 9. Approaches

| Approach | For it | Against it |
|---|---|---|
| **Infinity against the hub's API, each person's token** (this design) | No code of vexplain's in Grafana; the same rights and answers as kubectl; the audit log names the person | Infinity can neither retry nor page a Kubernetes list; the hub's cluster has to trust the identity provider |
| A ServiceAccount's token in the data source, for everybody | Nothing to set up on the kube-apiserver | The owner chose each person's own; everybody sees the same; a token to keep and renew; in Grafana OSS every member of its organization can send it. It stays as the admins' fallback (section 5.9) |
| The fallback's data source beside the SOC's, behind a folder's permissions | One organization | In Grafana OSS every member of the organization can query it, and the dashboards' Hub dropdown offers it (tried on kind) |
| A Secret's token for the fallback | Nothing to renew | It never ends, whoever reads the Secret holds the role, and Kubernetes advises clients outside the cluster against it |
| A proxy that checks each person's token and impersonates them, such as Pinniped or kube-oidc-proxy | Each person's own token where the kube-apiserver can't trust the provider | One more thing to run, which holds the right to be anybody; needless where the kube-apiserver takes the provider's tokens |
| The owner from the namespace alone | One place to look | A workload whose own label names another owner shows its namespace's; Kubecost and OpenCost read the workload's first |
| The owner in a request of its own | The rows of the records keep naming the images | One more request beside each list of results, where the presence rows of each workload carry both |
| The owner's key as a dropdown | A person can choose another key | A site has one such key, and people shouldn't need to know it |
| A data source plugin of vexplain's own | Retries, paging, summaries and image names done once, in code | A plugin to sign, ship and keep working with every Grafana; a managed Grafana may not take it |
| A service between Grafana and the hub, such as a small API | Any shape of answer | A second door beside the hub, which the owner ruled out for the database, and one more thing to run |
| Counts of findings in Prometheus | Fast, and history for free | The series hold no vulnerability, image or workload by design ([metrics](metrics.md)), and are left out while they can't be trusted |
| One dashboard with every question in collapsed rows | One file | Every open row runs its queries; one address for every question |
| One dashboard for each evidence type, generic | Any type, at once | Answers no question of the SOC's; the fleet view's overview does that already |
| A namespace by the filters of a table's columns | Nothing to build | Each table alone, while the other panels of the page still show the fleet; the owner chose a dropdown |
| A namespace's filter in Grafana alone, in each panel | No label on results | The hub still sends the fleet's list, so a namespace's page fails whenever the fleet's list is refused, though its part fits |
| The same panels behind a namespace's own address (`FleetNamespace`, the draft of the view for namespace users) | Rights by namespace | Parked with the teams' view across clusters; the SOC narrows by a label instead |
| The packages' names copied beside Grafana, such as once an hour | Nothing to build in the hub | Everybody reads with the rights of one token, as late as the last copy; one more thing to run |
| The search for a package in Grafana alone | Nothing to build in the hub | Grafana gets at most one answer, about 3,200 packages, which some 15 images hold |
| A text box for the part, and a second dropdown with the names that hold it | Doesn't need Grafana's `${__searchFilter}` | That dropdown only filters the names that it has loaded, so a name beyond the first 1,000 looks as if it didn't exist (tried on 2026-12-28), and a list of all names passes the bound above 10,000 |
| Rows made from the hub's refusal (Infinity's `ignoreStatusCodeCheck`) | The hub's message in the panel, in place of a red mark | Every panel and every count would have to read and leave out such a row; the owner kept the empty states |

## 10. What changes in vexplain

- **`config/grafana/`:** the six dashboards, as JSON, with the Owner column and the constant `owner`, which
  `make build-installer` puts in `dist/grafana/`, beside `install.yaml` and `monitoring.yaml`.
- **The tests:** `hack/dashboards_test.go` holds the files to this design, and the e2e spec
  `test/e2e/dashboards_test.go` sends their requests to a hub.
- **`config/apiserver/hub/roles.yaml`:** `vexplain-hub-dashboard-reader` gains `list` on `results` with the bound on a
  list, and holds nothing on `fleetnamespaces`.
- **`docs/fleet-view.md`:** the guide's own-token section points to the dashboards, and its sketch of the second way
  gets `dyn()` and the guard for missing groups (section 5.3); the token for everybody stays there for scripts, and
  points to the dashboards' fallback for Grafana.
- **`docs/dashboards.md`,** a guide for the admin, written for any OIDC provider with Keycloak as its example: what the
  provider gives and how to check its tokens; the kube-apiserver's file, with Grafana's entry alone and in both ways
  beside kubectl's; Grafana's sign-in, data source and settings; the binding; the owner's key; and where the
  kube-apiserver can't take Grafana's tokens, the fallback: the account, its token and its renewal, and the admins'
  organization. Each step is checked with `kubectl auth whoami` or a request through Grafana.
- **The release:** the JSON files as assets.
- **Nothing in the hub's code** beyond what others bring: the bound on a list, and the namespace label on every result
  (0045). The role reads the owner fields already, and the fallback's account and binding are the site's.
- **The search for a package, approved on 2026-12-28:** `sbom.json` and `package.json` with their tests and their
  requests in the e2e spec, and the guide, once the hub has the selectors ([fleet view](fleet-view.md), section 9). The
  dashboard role stays as it is.

## 11. Testing

The samples stay on the draft's branch and are not in the repository. The repository's tests are
`hack/dashboards_test.go`, the e2e spec `test/e2e/dashboards_test.go` and the test of the guides' authentication files
in `hack/guide_test.go`. The design was tried on kind with the samples, which ran from one script:

```console
$ up.sh                          # an invented fleet
$ DUMPS=<dir> up.sh              # a fleet shaped like the dumps in <dir>
$ WAY=by-claim up.sh             # the second way of section 5.3
```

- **The cluster:** Kubernetes 1.36 on kind, the hub API server built from the draft's checkout as the install deploys
  it, with no manager: its certificate and the APIService's `caBundle` come from the script.
- **Keycloak** with two realms, `platform` for kubectl and `grafana` for Grafana, made from `realm.json`, and three
  invented people: alice in `soc`, bob in no group, carol in `soc` and `platform-admins`. Their clients allow the
  password grant, so that a script can check tokens without a browser; a site's don't.
- **Grafana** with Infinity, signing in at Keycloak, the data source of section 5.4, and the dashboards of
  `config/grafana`.
- **Prometheus** with the alerts that vexplain ships, the hub API server's own series, and, for what the manager would
  tell, recording rules that `mockfleet` writes from the fleet that it loads.
- **`mockfleet`** loads the fleet through the hub's API: heartbeats, records and results,
  whose outcomes and urgencies follow the sample playbook's rules, and whose presence records name owners as the owner
  attribution would copy them: a team, `team: team-<letter>`, on nine namespaces in ten, and on one workload in ten a
  team of its own. A run on a fleet that stands rewrites its presence records. Prometheus records its series from its
  own start, and
  keeps them on a volume; their past isn't filled in, since promtool's backfill of recording rules reserved over 100 GB
  of the node's disk for a week.

Measured there, with a mock fleet of three clusters, a few hundred images and some hundred thousand results, each
person through Grafana with a session of their own, sending each panel's requests as Grafana's page does, all at once,
against a hub without the bound's wait:

| Who opens a dashboard at the same second | Start page: panels that got 429 | A vulnerability's page: panels that got 429 |
|---|---|---|
| 1 person | none of 3; 0.2 to 0.5 s | none of 4; 0.2 s |
| 4 people | none of 12; at most 0.7 s | – |
| 8 people | 5 of 24 | 8 of 32 |
| 16 people | 27 of 48 | 27 of 64 |

- **What they met is the hub's own limit,** 16 reads in flight, which the hub's API server answered at once with 429,
  since it runs without priority and fairness. A panel with two queries sends two lists. The hub API server's memory
  stayed below 200 MB throughout.
- **What the bound changes:** its wait lets a read wait up to 5 seconds for room before 429, and measured 48 and 96
  pages at once all answered ([the bound on a list](list-bound.md)). The samples' cluster runs the hub of this design's
  base, without it. The rows' own limit stays, 8 lists that wait for the rows for longer than a second, so a panel of
  rows can still get 429 while the rows are behind.
- **A dashboard that refreshes itself** spreads out again after the first load: each browser's timer starts when the
  page is opened.
- **The final dashboards, tried there on 2026-12-22:** the Namespace dropdown lists the mock fleet's namespaces; one
  namespace, or one namespace and one cluster, narrows the start page's numbers and lists on the hub, while the panels
  from Prometheus stay as they were; the rows of a package's and the images' pages narrow with it, summaries included.
  A page's lists answer through Grafana in 0.1 to 0.4 s, for the whole fleet or a namespace. On a vulnerability's
  page, Urgency and Why side by side show one vulnerability `Immediate` where its workload is reached from outside or
  not known, and `OutOfCycle` where nothing outside reaches it. With Prometheus stopped, Cluster stays on All and the
  counts of the images that can't be judged show their red marks.
- **The Owner column, tried there on 2026-12-23:** the five tables show it, from the requests that they sent before
  but the one more of the start page. The presence rows of each workload came with their owner fields for the dashboard
  role, through Grafana with alice's token, in the same answer. A row shows its namespace's team, or the workload's own
  where it has one, and – in the namespaces without the key. The join by the key kept every result: the counts above
  the tables stayed as they were. The start page's lists answered in 0.3 to 0.9 s for one person, where they took 0.1
  to 0.4 s before: the key and the owner cost a few hundredths of a second, and the presence rows beside the list of
  what is out of cycle the rest. Four people at once got every answer, the slowest in 2.2 s.
- **The fallback, tried there on 2026-12-23,** by hand through Grafana's API, beside the samples: an organization
  `Admins` with the token's data source, Prometheus and the dashboards, and the org mapping that puts `platform-admins`
  into it. `kubectl auth whoami` with the token named the account, in the groups `system:serviceaccounts`,
  `system:serviceaccounts:vexplain-hub` and `system:authenticated` alone. Through the data source, carol read what the
  role allows, and got 403 for the rows of config-secrets and for a path out of the API group; alice, outside the
  organization, got 403 for the data source. carol, first added by hand, was dropped at her next sign-in, and the
  mapping kept her in. The same data source put into the SOC's organization let bob, in no group, read every presence
  row with its owners through Grafana's API, and his dashboards' Hub dropdown offered it; it was removed again. A
  renewed token took effect within 6 seconds, and the account made anew refused the old tokens within seconds. The
  samples' hub has no bound, so its budget was not tried.
- **The search for a package, tried on 2026-12-25** on a kind cluster of its own, with a throwaway build of the hub,
  10,000 invented images, Grafana 13.3.3 and Infinity 4.1.9: the dropdown asked again with what was typed and offered
  the names that hold it, and the three panels showed the hub's counts, a plain column reading each one
  (`valueCounts.packages\.version`). What the requests cost is in the [fleet view](fleet-view.md), section 6.3. On
  2026-12-28 the reviewer tried the dropdown's entries, an empty choice and a late answer in the same Grafana, against a
  stand-in for the hub.
- **The two pages of packages, tried on 2026-12-28** in Grafana 13.3.3 with Infinity 4.1.9 against a hub on kind with
  10,000 invented images: names with a comma, an equals sign, a backslash, a quote, a blank, a plus or a percent sign
  show their image, whether typed, clicked or handed on by a link (typing `com,` asks for `com`, which more than 1,000
  names hold there, so `com,ma` was typed whole or clicked), and "Package contains" finds each. An empty choice and
  "more names" show red marks, and no refused request showed a number or a 0. Two people who typed at once each got
  their names; typed slowly, some searches in between got 429, and the last ones were answered. Grafana sorts a
  dropdown's entries, leaves out the name of a single bar, and shows a refused search as one that never ends; the pages
  were changed for the first two, and for cut columns, the bars' limit and empty tables that stated a finding, and only
  what each change does was tried again.
- **Loading the mock fleet through the API** took 11 minutes, with four writers, which is the hub's limit of writes in
  flight.

## 12. Left open

- **A tile for what is left out,** which the owner left for now on 2026-12-22: a fifth number beside the four of the
  start page, counting the rows of "What the list can't speak for", in the warning colour above 0. A playbook that isn't
  Ready has its findings replaced by errors, which leave the list and its numbers ([needs action](needs-action.md),
  0041), so the four numbers don't show that they are short; today the table below them says so.
- **Where the dashboards point people to work a case:** a link from a finding to `vexplain-mcp` needs an address that a
  person's client opens, which the casework's guide has yet to give.
- **A result that names its package in words:** a finding holds the package's ID, which says nothing to a person, so the
  start page counts a vulnerability's results on a workload instead of naming their packages. The sample note
  `vulnerability-facts` could add the package's name and version as properties, for every reader alike.
- **A fleet whose presence rows pass the bound:** its Namespace dropdown has no values, and its pages on All show no
  image names and owners (section 4.2). A list of the namespaces alone, or a narrower presence list, would serve it.
- **More than one key for owners,** such as a team and a contact: the dashboards read one.

## 13. Sources

- Grafana Infinity, read at 4.1.9: `pkg/infinity/client.go` (one request, an error from 400 on, the allowed hosts as a
  prefix), `pkg/infinity/remote.go` (the cursor read with GJSON, and an error where it is missing),
  `pkg/models/query.go` (`pagination_param_cursor_extraction_path`, and a page size of its own, 1,000, sent as
  `limit`), `pkg/infinity/headers.go` (the access token, and the ID token as `X-Id-Token`),
  https://github.com/grafana/grafana-infinity-datasource; `GetRootData` of its `jsonframer` 1.3.0,
  https://github.com/grafana/infinity-libs
- Grafana's OAuth passthrough and refresh: `pkg/services/pluginsintegration/clientmiddleware/oauthtoken_middleware.go`
  and `pkg/services/oauthtoken/oauth_token.go`, https://github.com/grafana/grafana; generic OAuth,
  https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/generic-oauth/
- Grafana's query cache and its key: https://grafana.com/docs/grafana/latest/administration/data-source-management/
- The plugin SDK's HTTP client middlewares, none of which retries:
  https://github.com/grafana/grafana-plugin-sdk-go/tree/main/backend/httpclient
- Kueue's pending workloads in Grafana, with Infinity against the Kubernetes API:
  https://kueue.sigs.k8s.io/docs/tasks/manage/monitor_pending_workloads/pending_workloads_in_grafana/
- The dashboards of kubernetes-mixin, whose namespace variable goes into each query:
  https://github.com/kubernetes-monitoring/kubernetes-mixin
- Kubernetes' structured authentication configuration:
  https://kubernetes.io/docs/reference/access-authn-authz/authentication/#using-authentication-configuration
- Kubernetes' RBAC good practices, on what `list` returns:
  https://kubernetes.io/docs/concepts/security/rbac-good-practices/
- Grafana's data source permissions, Enterprise's and Cloud's, and what any member of an organization may query
  without them: https://grafana.com/docs/grafana/latest/administration/data-source-management/#data-source-permissions;
  the route of `/api/ds/query`, which asks for `datasources:query` alone, in `pkg/api/api.go` and
  `pkg/api/accesscontrol.go` at v13.4.1; organizations, which keep their data sources apart:
  https://grafana.com/docs/grafana/latest/administration/organization-management/
- Infinity's authentication, its bearer token and its allowed hosts:
  https://grafana.com/docs/plugins/yesoreyeram-infinity-datasource/latest/configure/, and `pkg/models/settings.go` at
  4.1.9
- ServiceAccount tokens: the TokenRequest API, bound tokens and their revocation by a new account, and the advice
  against long-lived tokens for clients outside the cluster,
  https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/ and
  https://kubernetes.io/docs/concepts/security/service-accounts/; `kubectl create token`,
  https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_token/
- Priority and fairness, whose `service-accounts` flow schema takes a ServiceAccount's requests to `workload-low`:
  https://kubernetes.io/docs/concepts/cluster-administration/flow-control/, and the defaults in
  `staging/src/k8s.io/apiserver/pkg/apis/flowcontrol/bootstrap/default.go`, https://github.com/kubernetes/kubernetes
- Headlamp with OIDC: https://headlamp.dev/docs/latest/installation/in-cluster/oidc/; Kubernetes Dashboard's access
  control: https://github.com/kubernetes/dashboard/blob/master/docs/user/access-control/README.md
- Pinniped's architecture, with its impersonation proxy: https://pinniped.dev/docs/background/architecture/;
  kube-oidc-proxy: https://github.com/jetstack/kube-oidc-proxy
- Teleport's Kubernetes access, which impersonates people:
  https://goteleport.com/docs/enroll-resources/kubernetes-access/controls/
- Access tokens as JWTs, by provider: Keycloak's audience, https://www.keycloak.org/docs/latest/server_admin/index.html#audience-support;
  Microsoft Entra ID, https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens; Okta's authorization
  servers, https://developer.okta.com/docs/concepts/auth-servers/; Auth0,
  https://auth0.com/docs/secure/tokens/access-tokens; Google's, opaque,
  https://cloud.google.com/docs/authentication/token-types; Dex, `server/tokens/issuer.go` at v2.46.1,
  https://github.com/dexidp/dex
- Team labels in Kubecost, where a pod's label wins over its namespace's:
  https://github.com/kubecost/docs/blob/v1.x/using-kubecost/navigating-the-kubecost-ui/cost-allocation/README.md; and
  in OpenCost, `applyLabels` in `pkg/costmodel/allocation_helpers.go` at v2.5.3, https://github.com/opencost/opencost
- The SOC view's first try-out on kind (December 2026), which found the access token, the audience and the prefix.
