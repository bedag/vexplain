# 0045 Every result carries its namespace as a label

- **Status:** Accepted on 2026-12-23, from the owner's joint review on kind of 2026-12-22, for the SOC's namespace
  dropdown. It adds a label to those of [0031](0031-labels-that-find-results.md).
- **Design:** [the SOC's dashboards](../design/dashboards.md), section 3, and
  [the view for namespace users](../design/namespace-view.md), section 7.

## Context

The SOC's dashboards narrow a page by namespace with a dropdown. Narrowed in Grafana alone, a panel still asks the hub
for the fleet's list, which the hub refuses above its bound, though the namespace's part would fit. The hub can narrow
a list of results before the bound counts only by a label: its store reads by labels from an index, and a field
selector filters what it has read.

## Decision

- **`fleet.vexplain.bedag.ch/namespace` is a label of every Result whose resource has a namespace,** derived from its
  fields as the other labels are, and refused when it disagrees with them.
- **A result about a cluster-scoped resource has none.**

## Consequences

- A namespace narrows a list of results on the hub before its bound counts, and its results come from the store's index.
- A label row for each result, about 470 bytes with its index: about 47 MB per 100,000 results.
- The label makes each stored result a little larger, so slightly fewer fit into one answer of the bound on a list
  ([0043](0043-an-answer-holds-one-page.md)).
- Before v1 an install starts fresh, so the label costs no rewrite of its own.
- Results about cluster-scoped resources show only where a page isn't narrowed to a namespace.
- Investigations, which pick results by labels, can pick a namespace's.

**Considered:**

- Narrowing in Grafana alone, by `resource.namespace` in each panel: the hub still sends the fleet's list, and refuses
  it above the bound.
- The resource's label, which holds a digest of the resource and no namespace.

**Precedents:** the labels of [0031](0031-labels-that-find-results.md) and of
[0041](0041-one-label-for-what-needs-action.md), which find results by what they are about; the dashboards of
kubernetes-mixin, which put the namespace into each query.
