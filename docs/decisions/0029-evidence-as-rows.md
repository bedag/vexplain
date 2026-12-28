# 0029 The fleet's evidence is one read-only kind of rows, whose columns come from the collectors' schemas

- **Status:** Accepted on 2026-12-17, from the owner's design session on the fleet view. It builds on
  [0011](0011-aggregated-api-servers.md) and [0019](0019-vexplain-writes-every-record.md).
  On 2026-12-28 the owner approved the choice by a part of a value, and lists that count who holds each value
  ([0048](0048-find-by-a-part-and-count.md)); both are in it.
- **Design:** [fleet view](../design/fleet-view.md), sections 3 to 5.

## Context

A record holds its data as one document, compressed where it is large. Nobody can ask the hub which images hold a
package, or which have no SBOM, without reading every record. The SOC asks such questions daily, and a collector that
somebody adds later brings a type that vexplain doesn't know.

## Decision

- **One kind, `EvidenceRow`,** in `fleet.vexplain.bedag.ch`, reads any evidence as a table. It has get and list, and
  nobody writes it.
- **The columns come from the JSON Schema that each type has anyway.** An author adds nothing, and may give a field a
  `title`, move it to `-o wide`, or mark it as the name of the record's subject.
- **People choose with Kubernetes' field selectors,** by exact values or by a part of one, and can ask for each
  different value with the number of subjects that hold it. There is no query language.
- **RBAC decides for each type:** the right to a type is `get` on the type's own row.
- **Fields that a type keeps from models are shown to people,** by a right of their own, `get` on
  `evidencerows/withheld`, which vexplain-mcp never holds. Such a field never names a subject, since names show in
  every row.
- **An answer says what it can't speak for:** how many subjects have no record, a stale one or only a part. What has no
  record is a search of its own, and never among the hits of another.
- **vexplain binds no role.** Dashboards read with one account for everybody, or with each person's own token; the site
  chooses by a binding.

## Consequences

- kubectl, Grafana and any script ask the same question and get the same answer.
- A type that comes later has its table, its rights and its gaps at once.
- A list returns rows of four shapes: the types, a type's records, the entries of a list, and different values.
- A role that lists without naming types reads nothing until it may also get one.
- The right to a type includes where its subjects run and what they are called, which other types' records say.
- Rights tell types apart, and never namespaces. A view for namespace users needs a design of its own.
- A type without a schema has rows without its data, and an event on its Collector says so.

**Considered:**

- A kind for each type: RBAC would tell them apart by itself, but a pile of kinds would come and go with collectors.
- Read access to the database: its schema would become a contract, with rights beside RBAC.
- Hits and gaps in one answer: whoever looks for a package wants to see where it is, and nothing else.

**Precedents:** metrics-server's `PodMetrics`, OLM's `PackageManifest` and Kubernetes' `ComponentStatus` have get and
list alone; Clusterpedia's `CollectionResource` lists what one can ask for; OpenShift's `Project` lists what the caller
may see; PostgreSQL grants columns, and Elasticsearch fields.
