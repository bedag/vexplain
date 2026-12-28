# 0038 vexplain ships six dashboards that ask the hub little, and say what they can't speak for

- **Status:** Accepted on 2026-12-23, from the owner's joint review of the drafts on kind on 2026-12-22. It builds on
  [0029](0029-evidence-as-rows.md), [0031](0031-labels-that-find-results.md),
  [0035](0035-counts-and-times-from-each-part.md), [0041](0041-one-label-for-what-needs-action.md),
  [0043](0043-an-answer-holds-one-page.md) and [0045](0045-results-carry-their-namespace.md). On 2026-12-23 the owner
  asked for a column that names whom to inform, and on 2026-12-25 for a page of what is in the images, and for the
  images' page to narrow to one image. On 2026-12-28 the owner approved the search for a package by a part of its name
  ([0048](0048-find-by-a-part-and-count.md)). All of them are in it.
- **Design:** [the SOC's dashboards](../design/dashboards.md), sections 3, 4, 6 and 8.

## Context

Grafana shows no warning above an answer. Its Infinity data source can't page a Kubernetes list, since it fails on the
last page, where `continue` is missing, and it sends each request once: a 429 of the hub is an error in the panel. A
dashboard that shows 0 images with a package, while 20 have no SBOM, looks clean and is wrong. The hub's API server
answers a list without a limit whole up to its bound and with 410 above it, lets a read wait for room among its 16
reads in flight, and lets 8 lists wait for the rows for longer than a second.

## Decision

- **Six dashboards, in plain JSON:** needs action now, the start page; where a vulnerability is; where a package is;
  which images run where; what is in the images; health. They link to each other, and take the site's data sources by
  two variables. They are kept by hand, and checked by tests.
- **Lookups from the hub, health and counts from Prometheus.** The hub's rows and results come as the hub gives them,
  and Grafana groups, counts and joins them; an expression in a request makes only what no transformation can: a
  dropdown's requirement and its entries that are no values, the key that joins a result to its workload's presence row,
  the owner, the count of the images in each state of their SBOM, 0 included, and the images that run, or the one that
  was chosen. One request feeds every panel that shows its answer, so a dashboard sends 2 to 7 lists to the hub, and one
  for each dropdown of namespaces, images or packages.
- **Each list is one request, without a limit:** the hub answers it whole or refuses it with 410, never with a part.
  Results are asked only by a label that picks few. Two lists are a part on purpose, the 1,000 in the most images, and
  the page says so: the packages that a search finds, with the number of all above them, and the names that a dropdown
  offers.
- **A page narrows on the hub,** to one cluster, one namespace or one image, by dropdowns, so that the bound counts what
  is left. An image is chosen by its name, since nobody knows a digest by heart, and a package by a part of its name.
  All narrows nothing, and the panels from Prometheus, which can't narrow, say "whole fleet" in their titles.
- **Every search shows its summary beside it,** from a second request of one row: current, partial, stale and missing.
- **A number that Prometheus doesn't have reads "not known".** No query turns a missing series into 0.
- **The start page names what its list can't speak for:** the playbooks that aren't Ready, the clusters out of reach,
  the clusters whose findings aren't judged again yet, and the images that can't be judged.
- **A finding says what decided its urgency,** by the rule that gave it, in words, and a click on an urgency says what
  its step means.
- **A finding names whom to inform:** each table that names workloads has an Owner column, from the presence rows that
  name the image, asked for each workload. It reads one key, which the site sets in the files, among the workload's
  labels, then its namespace's labels and annotations, as vexplain's owner attribution copies them.
- **A 429 is said, not hidden:** each panel's description says what it means, and the start page refreshes itself.

## Consequences

- An empty table or a 0 never stands alone: the summary or the "not known" is beside it.
- The SOC reads the gaps on the same page as the findings.
- Six dashboards to keep in step with the hub's API and the series' names.
- A site sets the owner's key in the files before it provisions them. The start page asks for the presence rows twice,
  once for each table of workloads that it shows.
- A list above the hub's bound is an error in its panel, never a part that looks whole; the list of what is out of cycle
  is the first that can reach it, and a cluster or a namespace narrows it below the bound. An image with a few thousand
  packages has more than one answer holds, and its page asks for a type of package or a part of a name.
- When the hub is busy, a panel shows an error until somebody refreshes. Grafana shows a failed request as a panel
  without rows, with a red mark in its corner alone, so a panel without rows says no more than that nothing is listed,
  and points at the mark.

**Considered:**

- One dashboard with collapsed rows: every open row runs its queries, and one address for every question.
- A dashboard for each evidence type, as the first try-out had: generic, and no answer to the SOC's questions.
- Grouping in the request, with an expression of Infinity's: it groups each page alone.
- Counts of findings from Prometheus: they hold no vulnerability by design, and are left out while they can't be
  trusted.
- A namespace by the filters of a table's columns, or by a filter in each panel: the page's other panels, or the hub's
  answer, would still be the fleet's.
- The same panels behind a namespace's own address: parked with the teams' view across clusters.
- The playbook in a text box: a name typed wrong shows none.
- The owner from the namespace alone: a workload whose own label names another owner would show its namespace's.
- The owner in a request of its own: one more request beside each list of results, where the presence rows of each
  workload carry both the image's name and the owner.

**Precedents:** Kueue's visibility API read by Infinity in Grafana; `kubectl`'s warning above a search, which the
summary stands in for; the dashboards of kubernetes-mixin, whose namespace variable goes into each query; Kubecost's and
OpenCost's team labels, where a pod's own label wins over its namespace's.
