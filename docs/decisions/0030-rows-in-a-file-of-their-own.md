# 0030 The rows live in a file of their own, which follows the evidence and can be thrown away

- **Status:** Accepted on 2026-12-17, from the owner's design session on the fleet view; how long a list may wait
  before it needs a place decided by the owner on 2026-12-28. It builds on [0011](0011-aggregated-api-servers.md) and
  [0029](0029-evidence-as-rows.md).
- **Design:** [fleet view](../design/fleet-view.md), section 6.

## Context

The records hold far too much to read them again for each question, and the owner wants no cache that grows in memory
with the fleet. The hub's store keeps objects as bytes with labels, knows no evidence type, and takes one write at a
time. Schemas reach the hub apart from the records, and change later.

## Decision

- **The hub's API server keeps the rows in a SQLite file of its own,** beside its store, and fills it by following its
  own evidence. The file stays SQLite when the store moves to PostgreSQL.
- **Nothing expires by time.** Each record's rows know the version that they were made from, and the hub compares it at
  its start and follows every change after it. What ages is the evidence, and whether a record is stale is worked out
  when somebody asks.
- **A list holds everything that was written before it was asked.** It waits for that at most 3 seconds, and then fails,
  so that the client tries again.
- **A list may wait 1 second before it needs a place,** and an admin can set another time with `--rows-wait`. There are
  places for half of the reads that the server lets in at once, so that the others stay free for the engine, and a list
  that finds none is refused. While the rows are being made, a list that has to wait needs its place at once.
- **An answer reads one snapshot** of that one file.
- **The file can go at any time.** A broken one, one past its size, one that can't be opened, or one of another version
  never touches evidence or results.

## Consequences

- Results are written as fast while the rows are filled as without them. In the hub's store, one write in a hundred
  took 0.2 to 0.5 seconds.
- A bigger fleet takes more disk, and hardly more memory: 70 MB of rows for 1,000 invented images, and 680 MB for
  10,000.
- After a start without the file, or with changed fields of a type, lists fail until the rows and their indexes are
  there: 22 seconds plus about 1.5 seconds of indexes for 1,000 images of the scanner's shape, and about four to six
  minutes for 10,000. The file holds no `x-vexplain-detail` document, so it stays below the size of the evidence.
- For up to 1 second, waiting lists can hold every read that the server lets in. Other reads, the engine's among them,
  then wait for room too, and get 429 only after 5 seconds ([0043](0043-an-answer-holds-one-page.md)).
- The hub has one more file, with the evidence's sensitivity, and a size that an admin may have to raise.
- With several servers on PostgreSQL, each keeps its own copy.

**Considered:**

- Tables in the hub's store: one copy for all servers, but results wait while rows are filled, and the rows' SQL has to
  run on two databases. If a copy for each server ever hurts, the rows can move there, and no reader notices.
- Writing a record and its rows together: a schema can come after the record, so the filling has to exist all the same.
- A place for each list that has to wait, however briefly: while records are written, lists that come at the same moment
  are refused, though their rows are there within milliseconds.

**Precedents:** kube-apiserver's watch cache follows etcd without a time limit, waits 3 seconds when it is behind, and
asks the client to try again; Rancher keeps the clusters' resources in SQLite for its dashboard.
