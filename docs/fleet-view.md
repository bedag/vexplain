# The fleet view

This guide is for the SOC and for the admin who gives people the right to read the fleet's evidence. The design, with
the reasons, is in [the fleet view](design/fleet-view.md).

The hub serves its evidence as rows, the kind `EvidenceRow` of `fleet.vexplain.bedag.ch`, with the short name `er`.
Nobody writes a row: the hub makes them from the records that it holds, and serves them with get and list alone.

## What the overview says

Without a type, the list is an overview: a row for each evidence type that you may read.

```console
$ kubectl get evidencerows
NAME                                  EACH         SUBJECTS   CURRENT   PARTIAL   STALE   MISSING
ch.bedag.vexplain.presence.v1alpha1   workloads    1000       1000      0         0       0
ch.bedag.vexplain.sbom.v1alpha1       packages     1000       969       11        0       20
```

`EACH` names the lists of the type's entries that you can ask for as rows (see below), and is `-` for a type without a
schema.

Each subject, such as an image, counts once, by its worst record:

| Column | Counts the subjects |
|---|---|
| `CURRENT` | whose records the engine relies on: the collector's heartbeat is fresh, and each record is within its maximum age |
| `PARTIAL` | whose worst record is current but covers less than all of its subject, or whose data can't be read as the schema says |
| `STALE` | with a record that settles nothing: its collector or its cluster is out of reach, or it is past its maximum age |
| `MISSING` | without a record of the type, though a streamed record, such as an image's presence, names them |

One cluster's record is enough for a subject. A type that is only asked for on request shows `-` under `MISSING`: its
records exist where a rule wanted one. What no record names can't be missing; whether every cluster's collectors
deliver shows in `kubectl get spokes`.

`kubectl get evidencerow <type> -o yaml` gives one type's row, with its counts under `summary`.

## Choosing records, and finding the gaps

With `type`, the list is a row for each record, and one for each subject that has none. Select with
`--field-selector`: `type`, `each`, `state`, `subject.name`, `resource.cluster`, `resource.namespace`,
`resource.kind` and `resource.name`. `state` also takes `!=`. The table shows a row's subject and its first resource,
with `+N` for all the others. `-o yaml` shows the first 10 resources and `resourceCount`.

The `STATE` of a row is that of its record: `Current`, `Partial`, `Stale` or `Missing`, as the overview counts them
above.

## Choosing the entries of a record's list

A record's lists, such as the packages of an SBOM or the workloads that run an image, are rows too. Select a list with
`each`, which needs a `type`. A row is then one entry of the list, with the record's name and the entry's number, and
the other selectors apply to the record the entry lies in:

```console
$ kubectl get evidencerows --field-selector type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,resource.namespace=team-a
```

`-o yaml` shows the entry in `data`, with the single values around it, and `counts` says how long the record's other
lists are:

```yaml
each: packages
counts: {platforms: 1}
data:
  packages: {name: log4j-core, version: 2.14.1, type: java-archive}
```

A list inside another one has a dotted name, such as `workloads.pods`. The columns of the table are the entry's fields,
by their titles where the schema gives one. `kubectl get evidencerow <type>` lists the type's lists and fields, which
are what `each` and the columns take; one without a table, because its schema has none or can't be read, has no lists
and no `data`.

To find what nobody looked at, ask for the gaps of a type, such as the images that have no SBOM:

```console
$ kubectl get evidencerows --field-selector type=ch.bedag.vexplain.sbom.v1alpha1,state=Missing
```

To see what the hub knows about one namespace, select it without a type:

```console
$ kubectl get evidencerows --field-selector resource.namespace=team-a
```

## Searching by value

`data.<path>` finds the entries that hold a value, where `<path>` is a field of the list, as `kubectl get evidencerow
<type>` names it. It takes `=` and `!=`, and needs `each`:

```console
$ kubectl get evidencerows --field-selector \
    type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,data.packages.name=log4j-core,data.packages.version=2.14.1
Warning: this search can't speak for all 1000 Images: 20 have no such record (state=Missing lists them), 11 are covered only in part (state=Partial)
```

A search can only find what a record holds. The warning above the answer, on its first page, says for how many subjects
it can't speak: those with no record of the type, which `state=Missing` lists, those whose records are only partly
there (`Partial`), and those whose records are stale. A record whose data can't be read as the type's table says counts
as `Partial` too, and no search finds it: that its data is unknown does not mean that it holds no such value. The
summary under the answer has the same counts.

A comma, an equals sign and a backslash in a value take a backslash before them, as the selector's syntax asks. A
package URL has an equals sign of its own:

```console
$ kubectl get evidencerows --field-selector \
    'type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,data.packages.purl=pkg:deb/debian/openssl@3.0.13?arch\=amd64'
```

Without the backslash, the hub answers that the selector doesn't parse, and says so. A key of a map, such as a label's,
follows the path after a dot; where a key could also be read as a field's name, the field is taken.

## Pages

`kubectl` reads 500 rows at a time, which it prints as one table. A page can be short, or empty, and still go on: only
the end of the token tells the end of the answer. Without a limit, an answer is whole, up to 10,000 rows; more is an
error that says how to narrow it. The warnings come on the first page alone.

## How it stays right

The rows live in a SQLite file of their own on the hub API server's volume, `--rows-sqlite-path`, at most
`--rows-max-bytes` (2 GiB) large. The file needs no backup: the hub makes it again from its evidence whenever it is
missing, broken, or made by another version of vexplain. The hub also makes the rows of one type again when the
fields of its lists change, and lists of that type fail meanwhile.

A list holds everything that was written before it. While the rows are behind, it waits up to 3 seconds, and then fails
with a request to try again in a second, which kubectl follows by itself. At most half of the reads that the hub API
server lets in at once may wait; another list that would have to fails at once. When the file can't be opened, or is
full, every list says so, and evidence and results go on as before. Prometheus learns how far the rows are behind from
`vexplain_rows_missing_records` and `vexplain_up_to_date_timestamp_seconds{part="rows"}` ([metrics](metrics.md)).

## Who may read which type

The right to a type is `get` on its row, with the type's name as the resource name. `list` lets one ask, and shows the
types that one may get:

```yaml
rules:
- apiGroups: [fleet.vexplain.bedag.ch]
  resources: [evidencerows]
  verbs: [list]
- apiGroups: [fleet.vexplain.bedag.ch]
  resources: [evidencerows]
  verbs: [get]
  resourceNames: [ch.bedag.vexplain.presence.v1alpha1, ch.bedag.vexplain.sbom.v1alpha1]
```

A type's schema can mark fields `x-vexplain-withheld`, the labels of a workload for one. Rows, columns and the lists of
fields leave them out, and a list inside one, with its count, unless the caller may also `get`
`evidencerows/withheld`, again named by the type:

```yaml
- apiGroups: [fleet.vexplain.bedag.ch]
  resources: [evidencerows/withheld]
  verbs: [get]
  resourceNames: [ch.bedag.vexplain.presence.v1alpha1]
```

`get` and `list` without names read every type. The hub asks the cluster about each type for whoever lists, by their
name and their groups, so the same works for a ServiceAccount and for a group of an identity provider.
`kubectl auth can-i get evidencerows/<type>` answers who may read a type.

- A type that you may not read is forbidden, whether it exists or not.
- With `list` and no type to read, the overview is empty, and kubectl warns of the missing right.
- The ClusterRole `vexplain-hub-soc-reader` gets and lists every type, withheld fields included. vexplain binds it to
  nobody: bind it to your SOC.
