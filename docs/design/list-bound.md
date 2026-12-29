# vexplain: the bound on a list

- **Status:** approved by the owner on 2026-12-22, with the changes of that day's joint review on kind, which are in
  it. It comes from a draft of 2026-12-21, made and measured on kind, and reviewed and revised once.
- **Part of:** the [architecture](architecture.md); it changes how the API servers of the [data plane](data-plane.md),
  section 8, answer a list, and the status with which the rows of the [fleet view](fleet-view.md) refuse an answer.
- **Covers:** how vexplain's API servers answer a list, a page or a list without a limit, and how many at once, so that
  no client takes a server past its memory; what each kind of client sends and gets; and what an admin can set.
- **Decisions:** [0043](../decisions/0043-an-answer-holds-one-page.md).

## 1. In one paragraph

Every answer of vexplain's API servers holds at most the bound, 4 MiB of objects by default, about 2,900 results. A
page ends at its limit or at the bound, whichever comes first, and carries `continue` when more is left, as Kubernetes
allows any page to. A list without a limit is answered whole when it fits in one page; otherwise the server refuses it
with `410 Expired` and a message that says to ask in pages, after one read of its store and before it decodes anything.
The status is borrowed: no status says that an answer would be too large, and after a 410 client-go's informers list
again in pages, where after any other status they repeat the same list. The fleet view's rows end at the same bound and
answer 410 too. A read that finds the server's reads in flight full waits for room, 5 seconds by default, rather than
getting 429 at once. The bound and the wait are settings, and the bound's help says what memory it takes. Today the
servers build a list without a limit whole in their memory: on kind, one such list of a large fleet's results took the
hub's server past its memory in 15 seconds, pages with a large limit did the same when a few came at once, and of 48
reads at once 32 got 429. kubectl pages already and sees no change, and vexplain's own clients now page every list, five
of which had no limit. Grafana's Infinity neither pages a Kubernetes list nor retries, so a dashboard's panel asks once,
and its list has to fit in one answer: the results of the most widespread vulnerability of the invented fleet stay
well under the bound, and a label, such as a namespace's, narrows a list before the bound counts. So the role for
dashboards lists results.

## 2. Goals and non-goals

**Goals**

- No list takes an API server past its memory, whatever its client asks for and however large the fleet grows, at a
  bound measured for the server's memory.
- An answer that can't be whole is an error with its reason, never a part that a client could take for the whole: the
  safety rule "hitting a limit means no verdict" holds for lists too.
- Every client that pages today works as before, and a client that asks once, as a dashboard does, gets its list whole
  when it is a dashboard's size.
- Grafana may list results with each person's own token.
- Safe defaults that an admin can change: the bound and the wait are settings, and the bound's help says what memory it
  takes.

**Non-goals**

- Making a list without a limit cheap, as the kube-apiserver's watch cache does for Kubernetes' own kinds (section 8).
- Fairness between people or clients. The kube-apiserver's priority and fairness stays as it is.
- The memory of a client, such as Grafana's: it is bounded by what the client asks for (section 5.1).
- Reads of large objects. A get, or a page of one object, is bounded by the request limit already (68 MiB on the hub),
  but nothing weighs such reads: a few of the largest at once can still pass the hub's memory, as today (section 6).

## 3. What a list does today

### 3.1 The servers

- **No watch cache.** A list reads the server's store, page by page. A page of the store ends at the list's limit or at
  32 MiB of objects.
- **A list without a limit is built whole.** The server reads all of its pages, decodes every object and encodes the
  answer. Since Kubernetes 1.34 the encoding is streamed, item by item, so the decoded objects are what costs: on kind,
  six to nine times their stored bytes.
- **Reads in flight are counted, not weighed, and the one too many is refused at once.** The hub's server takes 16 reads
  at once in 1,280 MiB, a spoke's 8 in 768 MiB, and answers the next one 429. The kube-apiserver applies priority and
  fairness before it passes a request on, and charges a list of an aggregated kind its minimum, since it can't count
  that kind's objects. Nothing weighs a list's size before it reaches the server.

### 3.2 Measured on kind

The hub's server alone, at the install's limits, on Kubernetes 1.36, with invented results of a large fleet's shape:
1.45 KB each. The server restarted before each run, and its container's memory was sampled every 0.1
seconds. The anonymous memory is the part that the kernel can't reclaim.

| A request, today | Answer | Time | The server's anonymous memory at its peak |
|---|---|---|---|
| All results, no limit | none: the server was OOM-killed, the client got 503 | 15 s | 1,200 MiB, at the limit |
| 16 pages at once, of 4 MiB each (`limit=2890`) | 200 | 0.6 s | 566 MiB |
| 16 pages at once, of 8 MiB each | 200 | 1.1 s | 914 MiB |
| 16 pages at once, of 16 MiB each | 7 of 16; the server was OOM-killed | 2.3 s | 1,054 MiB, at the limit |
| 4 pages at once, of 32 MiB each, the largest page | 200 | 1.6 s | 927 MiB |
| 48 pages at once, of 4 MiB each | 16 of them; 32 got 429 at once | 0.7 s | 535 MiB |
| A label's 14 MB of results, no limit | 200 | 0.5 s | 258 MiB |
| The same, 8 at once | 200 | 1.2 s | 896 MiB |
| 400 records of evidence of 256 KiB, no limit | 200 | 1.9 s | 726 MiB |
| The same, 4 at once | none: the server was OOM-killed | 1.3 s | 1,209 MiB, at the limit |
| `kubectl get results`, pages of 500 | every result | minutes | 179 MiB |

### 3.3 Each kind

| Kind | Server | How large it grows | A list without a limit today |
|---|---|---|---|
| `Result` | hub | one for each finding on each workload, 1 to 2 KB each: hundreds of MB for a large fleet | past the memory |
| `HubEvidence` | hub | one for each record; an SBOM's is up to 64 MiB, most are far smaller | past the memory at a few at once |
| `LedgerEntry` | hub, its kept store | one for each step of the agent; one entry's output up to 4 MiB | one case's entries can pass 4 MiB |
| `CollectorHeartbeat` | hub | one for each collector and cluster, with its declaration: about 7 KB for each built-in type, up to 2 MiB | a large fleet's pass a few MiB |
| `EvidenceRow` | hub | made when asked for | bounded already: 10,000 rows and 4 MiB, above them a 400 |
| `SpokeEvidence`, `ResourceReport`, `ClusterResourceReport` | each spoke | one cluster's records and reports | as large as the cluster |

### 3.4 Who lists

- **kubectl** pages by itself, 500 objects at a time (`--chunk-size`; 0 asks for everything).
- **client-go's informers** stream their state since Kubernetes 1.35 (watch-list), which reads the server's store page
  by page. Where the stream is off, an informer lists in pages of 500 at first. When its watch ends, as when the server
  restarts, it lists again at the version that it knows: in pages, if its first list took more than one, and else
  without a limit. Where a stream fails, the informer falls back to such a list without a limit, and its pager does
  when a continue token expires in the middle of a list. On kind, with client-go 0.37 and a restart of the hub's
  server:
  - an informer whose first list took more than one page listed again in pages from the newest version, and sent no
    list without a limit;
  - one whose first list was one page sent lists without a limit, which the aggregator answered with 503 until the
    server was back (section 4.4 says what followed);
  - one that streamed sent its stream again, and lists without a limit while the server was down, all answered 503.
- **kube-controller-manager's garbage collector and quota controller** run such informers on every kind that can be
  deleted, which is every stored kind of vexplain. On kind, with 1.36, they streamed, and while the hub's server
  restarted they fell back to lists without a limit, every few seconds, until it was back. On spokes of 1.34 they list.
- **kube-controller-manager's namespace controller** deletes a namespace's objects by collection, then lists what is
  left of each kind without a limit: nothing, by then. Of vexplain's kinds, only a spoke's reports are namespaced.
- **vexplain's manager and vexplain-mcp** page by 500, and turn the stream off. Three lists of the ledger and two of
  the heartbeats had no limit (section 5.2).
- **The API servers themselves:** a delete of a collection pages by itself, 10,000 objects at a time, following
  `continue`.
- **Grafana's Infinity** sends each request once, and shows any status of 400 or more as an error, with the status alone.
  Its cursor pagination reads `continue` from each page, and fails the whole query on the last page, where Kubernetes
  leaves `continue` out. So a panel can't page a Kubernetes list: it asks once.
- **Tools that read every kind of a cluster:** Argo CD and Velero page by 500 unless an admin sets 0. k9s lists without
  a limit and ignores `continue`.
- **Scripts** with curl or a client library that doesn't page.

## 4. The bound

### 4.1 An answer holds at most the bound, 4 MiB of objects by default

- **Bytes, not objects.** What a server holds is the objects' size, and the kinds differ a thousandfold: 500 results
  take 0.7 MiB, 500 records of evidence can take gigabytes.
- **The stored bytes, whatever the client sees.** The server holds an answer's objects whole while it encodes them,
  whether the client asked for them whole, as a table, or for their metadata alone, as the garbage collector does.
- **A page and a whole list alike.** `limit=100000` holds no more than a list without a limit may.
- **An object larger than the bound comes alone in its page,** so that every list makes progress: a report on a spoke
  can hold 8 MiB, a ledger entry's output 4 MiB, a record of evidence 64 MiB. A list in pages shows them all, kubectl's
  included, one to a page; a get reads one, as before; a list without a limit of several is refused with the message
  to page, and one that holds a single such object is whole.
- **The rows end at the same bound.** The fleet view's rows, `EvidenceRow`, count the bytes of their text, and keep
  their bound of 10,000 rows besides. One setting bounds both, so every answer of the hub ends at the same size.
- **4 MiB, measured:** 16 answers at once of 4 MiB of results took the hub's server to 566 MiB of anonymous memory, under
  half of its 1,280 MiB; 8 MiB took it to 914 MiB, and 16 MiB past its limit (section 3.2). By the same factor, a
  spoke's 8 reads take about 270 MiB of its 768 MiB; that wasn't measured.
- **A dashboard's lists fit.** 4 MiB holds about 2,900 results. In the invented fleet, which has a real fleet's shape,
  the results of the most widespread vulnerability stay well under the bound, and what needs action fitted in one
  answer in the try-outs of its design. Section 5.1 goes through each panel's list.

### 4.2 A page ends at the bound

A page ends at its limit or at the bound, whichever comes first, and carries `continue` while more is left. The API's
contract allows it: a page may hold fewer objects than its limit, none even, and a client looks for `continue` alone to
know whether more is left. kubectl, client-go's pager and vexplain's clients follow it.

### 4.3 A list without a limit is whole when it fits in one page, else 410

```console
$ kubectl get results --chunk-size=0
Error from server (Expired): the list of results.fleet.vexplain.bedag.ch is more than one answer holds, 4 MiB: ask for pages with limit, as kubectl does by itself, or choose fewer with a label selector
```

- **After one read, before anything is decoded.** The server reads one page of its store, up to the bound. When the
  store says that more is left, the server refuses the list. On kind, the refusal of a list of every result took 0.04
  seconds.
- **A label selector narrows before the bound counts.** The store counts the bytes of the objects that a label
  selector takes, and of no others. So a cluster's results, by the cluster's label, or a namespace's, by the namespace's
  label that the dashboards' design puts on every result (0045), come whole while the fleet's list is refused. A field
  selector filters after the read, so a list without a limit that only a field selector narrows can be refused although
  its answer would be small. Only the reports have field selectors beyond the name, and one of the name is a get.
- **The rows answer 410 too,** where they answered 400, above 10,000 rows or the bound: one status for one condition,
  so that a dashboard's help names one. The rows' message says how to choose less, such as by `resource.namespace`. No
  informer lists rows, so for client-go the status changes nothing.
- **Never a part.** The answer is whole or an error. A first page with `continue` would read as the whole list to every
  client that sent no limit and so reads no `continue`: Kubescape's storage did this, and k9s showed 500 of 1,120
  objects as all of them. Kubescape went back to answering whole, and names a loud bound as a possible next step.

### 4.4 410, a borrowed status

- **No status says that an answer would be too large.** HTTP's 413 says that a request's content is, and 400 and 422
  that a request is wrong. The kube-apiserver needs none: it never refuses a list for its size, since its watch cache
  holds every object and priority and fairness queue the heavy lists. The hub can't hold every object (section 8).
- **In Kubernetes, 410 says that a list's place has expired:** a version that the server keeps no more, or a continue
  token past its time, after which a client drops its cache and lists again. The hub's 410 says neither. It borrows the
  status for what client-go does after it, and its message says what happened.
- **What client-go does after it.** After a 410 the reflector, the core of every informer, marks its version unavailable
  and lists from the newest version, in pages of 500 once its backoff has passed. After a 400 or a 422 it marks nothing:
  it repeats the same list without a limit at its version after each backoff, for ever, and keeps its old cache.
- **On kind,** the informer whose first list was one page, once the server was back, sent its list without a limit at
  the version that it knew (410), at once one without a limit from the newest version (410), and after its backoff pages
  of 500 from the newest version, and held every object again.
- **A person** reads "Expired" beside the message, which says what to do; Grafana shows the status alone (section 5.1).
- **Other servers** answer a list that is too large in three ways:

  | Server | Its answer |
  |---|---|
  | The kube-apiserver | whole, from its watch cache, once priority and fairness let the list in |
  | metrics-server | whole: it ignores `limit` |
  | Kubescape's storage, on SQLite as vexplain's servers are | whole. It gave a list without a limit a first page of 500, k9s showed 500 of 1,120 objects as all of them, and it went back; it names a loud bound as a possible next step |
  | Rancher's steve | a page of 100,000 objects, with `continue` |
  | Kueue's visibility API | 1,000 pending workloads, unless asked for more |
  | Prometheus | an error, 422, past `--query.max-samples`, a setting |
  | Elasticsearch | an error, 400, past `index.max_result_window`, a setting of 10,000 by default, that points to its scroll API |

  Most answer whole, and those that cut give a part, with `continue` or without, which a client that sent no limit
  takes for the whole. The two that refuse loudly do what vexplain's safety rule asks, and their bounds are settings.

### 4.5 A setting, 4 MiB by default

- **`--max-list-bytes`,** a flag of both API servers, sets the bound, of every kind's answers and of the rows'. Its
  default, 4 MiB, is what was measured at the installs' memory and reads in flight (section 4.1), so the installs set
  nothing.
- **Its help says what it takes:**

  ```console
  --max-list-bytes int   The most bytes of stored objects, or of rows, that one answer to a list holds, a page or a
                         whole list; an object that is larger comes alone. A list without a limit that needs more
                         gets 410. While the server answers, each read in flight holds about 6 to 9 times as much:
                         16 reads of 4 MiB, about 400 to 600 MiB. (default 4194304)
  ```

- **Above 0.** A bound of 0 would be none, and a list without a limit took the hub's server past its memory (section
  3.2). A site that wants longer whole answers sets a larger bound.
- **Measured again** by whoever raises the bound or the reads in flight, or lowers the memory (section 7).
- **Why a setting:** a dashboard's lists grow with the fleet, and an admin who gives the hub more memory can buy longer
  ones with it. It is a safe default that an admin can change, as Prometheus' `--query.max-samples` and Elasticsearch's
  `index.max_result_window` are. A client that pages gains nothing from a larger bound.

### 4.6 A read waits for room, 5 seconds by default

- **A read of objects beyond the reads in flight waits for room, up to `--inflight-wait`, 5 seconds by default,** then
  gets 429 with Retry-After, as a large write does. The generic server answered it 429 at once.
- **Why:** Grafana sends each request once, and a burst of dashboards is many reads at once. kubectl and client-go retry
  a 429 by themselves, and lose nothing by the wait.
- **What counts:** gets and lists of the servers' kinds, as many as `--max-requests-inflight` says, 16 on the hub.
  Watches, writes and the servers' own paths, such as their health checks, don't count, so a burst never fails a probe.
- **Lists of rows that count or search wait as long for a place of their own,** before they take one of the reads
  ([fleet view](fleet-view.md), section 6.2).
- **One wait for reads and large writes.** A write above 1 MiB that finds `--max-mutating-bytes-inflight` full waits as
  long, where it waited 5 seconds before. 0 answers 429 at once, as the generic server does:

  ```console
  --inflight-wait duration   How long a read beyond --max-requests-inflight, or a write above 1 MiB beyond
                             --max-mutating-bytes-inflight, waits for room before it gets 429 with Retry-After;
                             0 answers 429 at once. A list that counts or searches by a part waits as long for its
                             place. (default 5s)
  ```

- **Measured:** 48 pages of 4 MiB at once all got 200, the slowest after 1.4 seconds, and the server peaked at 713 MiB of
  anonymous memory; 96 at once all got 200, the slowest after 2.4 seconds, at 760 MiB. The runtime's soft limit,
  1,000 MiB, holds the heap of a longer burst.
- **The rows keep their own limit.** At most half of the reads may wait for the rows for longer than `--rows-wait`, 1
  second by default, and one more such list gets 429 ([fleet view](fleet-view.md), section 6.2).

## 5. What each client sends, and gets

| Client | Sends | Gets |
|---|---|---|
| kubectl | pages of 500 | every page, as today |
| kubectl `--chunk-size=0`, a script, k9s | no limit | the list when it fits in one page, else 410 with the reason |
| client-go's informer, streaming | a watch with its state | its state, page by page, as today |
| client-go's informer, listing | pages of 500, later no limit at a known version when its first list was one page | 410 when that list doesn't fit in one page, then pages from the newest version |
| kube-controller-manager's garbage collector, quota and namespace controllers | as an informer; a delete of a namespace's collection, then a list without a limit of what is left | as an informer; the server pages a delete of a collection by itself, and nothing is left |
| vexplain's manager and vexplain-mcp | pages of 500 | every page; a page of bulky evidence ends at the bound |
| vexplain's ledger and heartbeats | pages of 500 (section 5.2) | as the manager |
| A Grafana panel | one request: a label selector, no limit | the list when it fits in one answer, else 410, shown as its status alone; it waits for room |
| Argo CD, Velero | pages of 500 | every page |

### 5.1 Grafana

A dashboard lists results with the token of the person who opened it, so whoever opens one sends the lists of its panels.

- **A panel asks once,** with a label selector, such as `fleet.vexplain.bedag.ch/needs-action=Immediate` or one field of
  a finding, and no limit. Infinity can't page a Kubernetes list, nor retry.
- **Its list must fit in one answer:** the bound, 4 MiB by default, about 2,900 results. The panels of the dashboards'
  draft that list results, on the invented fleet:

  | Panel | Selector | Its list |
  |---|---|---|
  | What needs action now, `Immediate` | `fleet.vexplain.bedag.ch/needs-action=Immediate` | well under the bound: whole |
  | What needs action now, `OutOfCycle` | `fleet.vexplain.bedag.ch/needs-action=OutOfCycle` | more than the bound holds, by the seeder's invented urgency: refused; near the bound in the dashboards' samples |
  | Where a vulnerability is | `finding.vexplain.bedag.ch/vulnerabilityID=<id>` | well under the bound, for the most widespread vulnerability: whole |
  | Images a vulnerability can't be ruled out for | `fleet.vexplain.bedag.ch/finding=none` | none: every result of the invented fleet names a finding |

- **Above the bound, the panel shows `410 Gone`,** with no message: Infinity shows the status alone. Each panel's
  description says what 410 means, for results and rows alike: the answer would be more than the hub gives at once, so
  choose less. Beside the start page's lists, the counts by step come from Prometheus and stay.
- **A label chooses less before the bound counts.** A dashboard's variables, such as a cluster or a namespace, narrow
  its lists on the hub, by the cluster's label and the namespace's (section 4.3), so a namespace's page gets its part
  whole where the fleet's list is refused. A filter in Grafana alone would still ask for the fleet's list, and get the
  410. On a larger fleet, the most widespread vulnerabilities can pass the bound across the fleet: a
  cluster or a namespace then lists its part, or an admin raises the bound and measures again.
- **A burst of panels waits** for room in the hub's server, up to 5 seconds by default, rather than failing (section
  4.6).
- **Grafana takes the answer whole too,** and is no place for long lists: earlier try-outs had Infinity stop after 3,000
  rows without a notice, and Grafana's memory run out on one panel's answer of packed SBOMs. The counts come from
  Prometheus.
- **The role for dashboards, `dashboard-reader`, lists results, and neither gets nor watches them,** as the fleet view
  foresaw for the day the API servers bound a list. A panel gets no result by name, and watches nothing. A list returns
  whole objects, so leaving out `get` hides nothing: it keeps the role to what panels use. Whoever a site binds the role
  to reads every result of the fleet. vexplain-mcp, which lets a person look across the fleet's results when Kubernetes
  says that they may, asks under a prefix of its own, so a binding for Grafana's group doesn't reach it.

### 5.2 vexplain's own clients

- **The ledger's lists page.** Three lists of ledger entries had no limit: the numbers of a run's entries, a run's
  entries, and the entries of an Assessment's case. An entry's output can take 4 MiB alone, so one case could fill a page.
  They now read in pages with `fleetclient.List`, as the results are read with `fleetclient.ListResults`.
- **The heartbeats' lists page too.** Two lists of `CollectorHeartbeat`s had no limit: the Spoke controller's, of one
  cluster, and the sweep's, of every cluster, which deletes the heartbeats of clusters that are gone. A heartbeat
  carries its collector's declaration with the JSON Schemas of its types, about 7 KB for each built-in type and up to
  2 MiB in all, so some 300 heartbeats, as 70 clusters with four collectors each hold, pass 4 MiB, and the sweep would
  fail at every run. Both read in pages with `fleetclient.List`.
- **So no list of vexplain's own goes without a limit.** In tests, `apitest.Paged` refuses every list of the hub's kinds
  without a limit, lists of metadata included, and the ledger, the evidence, the heartbeat writer, the workers of the
  Spokes and the hub's controllers run on such clients. On the spokes, the collectors, the copier and the report writer
  page already.
- **The informers of the manager and of vexplain-mcp** read in pages and stream nothing, as they do today. The 410 now
  brings an informer to pages by itself, so this guard could go; that is left to the builder (section 11).

## 6. Near the bound

- **A selection that grows past the bound turns from whole to refused at once,** such as the results that need action
  on a bad day. A client that pages sees no difference. One that doesn't, a dashboard's panel among them, gets the 410
  from then on, until it chooses fewer or the bound is raised.
- **One object above the bound** comes as a page of its own. A list without a limit is whole when that object is all it
  holds, and refused when it holds more.
- **Reads of the largest objects** are bounded by the request limit alone. A few gets of records of 64 MiB at once can
  still pass the hub's memory, as four lists of 100 MiB of evidence did on kind (section 3.2): the bound weighs lists,
  and nothing weighs a read of one object.
- **An informer that lists again** sends one list in vain, two with client-go's own retry, before it pages after its
  backoff. On kind, each refusal took 0.04 seconds.
- **A burst of reads** waits, each at most the wait, 5 seconds by default, and then gets 429.
- **Nobody is told but the client.** No metric counts refused lists: the metrics design drops the generic series of the
  hub's server, and keeping `apiserver_request_total` for lists answered 410 or 429 would be one rule of its
  ServiceMonitor. The kube-apiserver's audit log says who sent which list.

## 7. How it is measured and set

- **Set** with `--max-list-bytes` and `--inflight-wait` (sections 4.5 and 4.6). Their defaults are what was measured at
  the installs' memory and reads in flight, so the installs set neither.
- **On kind,** the hub's server alone at the install's limits, filled by `hack/seed` with results shaped like a real
  fleet's, every name invented, from a dump that stays outside the repository.
- **16 answers at once,** as many as the hub's server reads, each at the bound, by `limit`. The anonymous peak has to stay
  under half the memory limit, which leaves the other half to writes, the rows and the runtime. Then three times as many,
  and six, to see the waiting reads hold.
- **A restart before each run,** and the container's memory sampled every 0.1 seconds in the node: `memory.peak`, and
  the anonymous memory of `memory.stat`.
- **Again** whenever an install changes its memory limit, its reads in flight or its bound, or a kind's objects change
  their size by much.

## 8. Approaches

| Approach | For it | Against it | |
|---|---|---|---|
| A bound on each answer, a setting, 410 above it | the memory is known, and an admin can change it; client-go's informers recover by themselves; nothing reads a part as the whole | a client that never pages can't list a large kind any more; the status is borrowed | **chosen** |
| Larger whole answers, 16 MiB, counted as four reads | a panel's list could be four times longer | four of them fill the hub's reads, which the rows' waiting and the engine need; Grafana takes such answers badly | dropped |
| Stream a list without a limit, page by page into the answer | every client keeps working | the generic registry builds its answer whole, so it means a handler of our own; Grafana and scripts still take hundreds of MB | dropped |
| A watch cache, as the kube-apiserver's | lists from memory, shared between clients | every object in memory, which the hub can't hold for a large fleet; decided against in the data plane's design | dropped |
| A first page with `continue` for a list without a limit | no client sees an error | a client that sent no limit reads no `continue` and shows a part as the whole: Kubescape's storage, with k9s | dropped |
| 400, 413 or 422 above the bound | they read better: a wrong request, or one too large | 413 is about a request's content; after any of them, client-go's informers repeat the same list for ever and keep a stale cache | dropped |
| The rows' 400 beside the 410 of the stored kinds | built | two statuses for one condition, and a dashboard's help names both | dropped |
| 429 above the bound | tells a client to wait | waiting doesn't help, and clients repeat for ever | dropped |
| 429 at once beyond the reads in flight, as today | the generic server's own | Grafana doesn't retry, so a burst of dashboards fails | dropped |
| Priority and fairness in vexplain's server | Kubernetes' own tool for many requests, with queues | it bounds how many requests run, not how large one is, and divides 16 seats among the cluster's priority levels | dropped |
| A constant bound, as the rows' was | nothing to set | a dashboard's lists grow with the fleet, and an admin who gives the hub more memory can't buy longer ones | dropped |

## 9. What changes in vexplain

1. **The storage** (`internal/apiserver/storage`): a page of the store ends at the bound, 4 MiB by default, rather than
   at 32 MiB, for a list and for the state that a watch streams; a list without a limit is that one page, and 410 when
   the store has more.
2. **The rows** (`internal/apiserver/fleet/rows`): an answer ends at the same bound, where it ended at 4 MiB of their
   own, and a list without a limit above it, or above 10,000 rows, gets 410 rather than 400.
3. **The server** (`internal/apiserver/server`): the flags `--max-list-bytes`, which reaches the storage and the rows,
   and `--inflight-wait`, which both budgets wait for; a read of objects beyond `--max-requests-inflight` waits for
   room, and the generic server bounds the writes alone. The help of `--max-requests-inflight` and
   `--max-mutating-bytes-inflight` names the wait.
4. **The ledger's three lists and the heartbeats' two** read in pages through `fleetclient.List`; `apitest.Paged`
   refuses every unpaged list of the hub's kinds in tests.
5. **`dashboard-reader`** lists results, and neither gets nor watches them.
6. **Documents:** the data plane's section 8.1; the fleet view's section 3.6 and roles; and in `docs/fleet-view.md`, the
   rows' 410 and the setting, and what the role reads.
7. **`hack/seed`**, which fills a hub with results from a dump on disk, every name invented.

**The upgrade** needs no order. Every client of a spoke's server pages already, the hub's copier and report writer and
the collectors, so hub and spokes go in either order. While a hub's install rolls out, an old manager or vexplain-mcp
beside a new server still sends its lists of the ledger and the heartbeats without a limit: one that passes 4 MiB fails
until the new one runs, and is tried again. kubectl, client-go and Grafana need nothing new, and a site that sets
nothing gets the defaults. A script that lists a large kind without a limit gets the 410 and has to page.

## 10. Testing

- **The storage:** a list without a limit that one page doesn't hold is refused after one read of the store; one that
  fits comes whole; a page ends at the bound before its limit, and the next page follows.
- **The rows:** a list without a limit above their bound, in rows or in bytes, gets 410 with the message that says how
  to choose less.
- **The flags:** `--max-list-bytes` reaches the storage and the rows, and `--inflight-wait` both budgets; a bound of 0
  or less, and a wait below 0, are refused.
- **The server:** an informer of client-go whose first list took one page, and whose watch can't go on, lists again
  without a limit, gets 410, lists again without a limit at once, gets 410, and after its backoff lists in pages and
  holds every object. It runs as the garbage collector's informers do, on metadata alone.
- **The read budget:** reads beyond it wait and run in turn; one that finds no room within the wait gets 429 with
  Retry-After; watches, writes and the server's own paths don't wait.
- **The paging client:** `fleetclient.List` reads one more object than a page holds in two pages, of a typed list and
  of a list of metadata. The tests of the ledger, the heartbeat writer, the workers and the hub's controllers run on
  clients that refuse every unpaged list of the hub's kinds; with the heartbeats' old lists, four of the writer's fail.
- **On kind:** the measurements of section 3.2 again, with the bound: a list of every result is refused in 0.04 seconds,
  16 at once take the server to 226 MiB, 16 pages of `limit=100000` end at 4 MiB with `continue` and take it to 577 MiB,
  48 and 96 pages at once all get 200, and kubectl reads every result in pages as before. Three informers of client-go,
  one of each kind in section 3.4, through a restart of the hub's server.

## 11. Left to the builder

- **Whether the guard of the manager's informers can go:** the stream turned off, and the pages that the informers ask
  for whatever client-go asks. With the bound, a list without a limit can no longer harm the server.
- **The memory of reads and large writes together** was measured one at a time, here and in the installs. Added up, 16
  answers of 4 MiB beside one write of 66 MiB would pass the hub's limit.

## 12. Sources

- Kubernetes' API: [retrieving large results in chunks](https://kubernetes.io/docs/reference/using-api/api-concepts/#retrieving-large-results-sets-in-chunks),
  where a continue token that expires answers 410, and
  [`ListOptions.Limit`](https://github.com/kubernetes/apimachinery/blob/master/pkg/apis/meta/v1/types.go): a page
  may hold fewer objects than its limit, and only `continue` says that more is left;
  [KEP-365, paginated lists](https://github.com/kubernetes/enhancements/tree/master/keps/sig-api-machinery/365-paginated-lists):
  a client must look for `continue`, and paging is opt-in;
  [efficient detection of changes](https://kubernetes.io/docs/reference/using-api/api-concepts/#efficient-detection-of-changes):
  a client that gets 410 for a version the server keeps no more drops its cache and lists again.
- HTTP: [RFC 9110, 413 Content Too Large](https://www.rfc-editor.org/rfc/rfc9110#name-413-content-too-large), about a
  request's content larger than the server takes.
- The cost of lists: [KEP-3157, watch-list](https://github.com/kubernetes/enhancements/tree/master/keps/sig-api-machinery/3157-watch-list),
  which puts a list's temporary memory at about five times its answer, and streams an informer's state instead;
  [KEP-5116](https://github.com/kubernetes/enhancements/tree/master/keps/sig-api-machinery/5116-streaming-response-encoding),
  streamed encoding of a list's answer, on since 1.34;
  [KEP-2340](https://github.com/kubernetes/enhancements/tree/master/keps/sig-api-machinery/2340-Consistent-reads-from-cache)
  and [KEP-4988](https://github.com/kubernetes/enhancements/tree/master/keps/sig-api-machinery/4988-snapshottable-api-server-cache),
  lists from the watch cache.
- Priority and fairness: [the list work estimator](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/util/flowcontrol/request/list_work_estimator.go)
  charges a list of an aggregated kind its minimum; [the generic server's bound on requests in flight](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/apiserver/pkg/server/filters/maxinflight.go)
  answers 429 at once.
- client-go: [the reflector](https://github.com/kubernetes/client-go/blob/master/tools/cache/reflector.go), which lists
  again without a limit at a known version when its first list was one page, from the newest version after a 410, and
  at the same version after any other error;
  [the pager](https://github.com/kubernetes/client-go/blob/master/tools/pager/pager.go), which follows `continue` whatever
  limit it sent. [kubectl get](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/): `--chunk-size`,
  500 by default.
- [The garbage collector](https://github.com/kubernetes/kubernetes/blob/master/pkg/controller/garbagecollector/garbagecollector.go)
  watches every kind that can be listed, watched and deleted, aggregated ones included;
  [the namespace controller](https://github.com/kubernetes/kubernetes/blob/master/pkg/controller/namespace/deletion/namespaced_resources_deleter.go)
  deletes a namespace's objects by collection, then lists what is left without a limit.
- Grafana's Infinity: [its pagination](https://github.com/grafana/grafana-infinity-datasource/blob/main/pkg/models/query.go),
  [its client](https://github.com/grafana/grafana-infinity-datasource/blob/main/pkg/infinity/client.go), which sends a
  request once and takes any status of 400 or more as an error, and
  [its maximum of pages](https://github.com/grafana/grafana-infinity-datasource/blob/main/docs/sources/configure.md).
- Other servers: [Kubescape's storage](https://github.com/kubescape/storage/blob/main/docs/features/getlist-unset-limit-returns-everything.md)
  gave a default page to a list without a limit, saw k9s show it as the whole, and answers whole again;
  [Rancher's steve](https://github.com/rancher/steve) stops a list at 100,000 objects and returns `continue`;
  [Kueue's visibility API](https://github.com/kubernetes-sigs/kueue/blob/main/apis/visibility/v1beta2/types.go)
  answers 1,000 pending workloads unless asked for more;
  [metrics-server](https://github.com/kubernetes-sigs/metrics-server/blob/master/pkg/api/pod.go) ignores the limit.
- An error rather than a part: [Prometheus](https://prometheus.io/docs/prometheus/latest/command-line/prometheus/) refuses
  a query that would load more than `--query.max-samples`, with
  [422, its status for a query that can't be executed](https://prometheus.io/docs/prometheus/latest/querying/api/#format-overview),
  and [Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/index-modules.html) one past
  `index.max_result_window`, 10,000, pointing to its scroll API.
  [GitHub's REST API](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api) pages every
  answer, and lowers a page size above 100 without a word.
- Clients that read every kind: [Argo CD's cluster cache](https://github.com/argoproj/gitops-engine/blob/master/pkg/cache/cluster.go)
  and [Velero](https://github.com/vmware-tanzu/velero/blob/main/pkg/cmd/server/config/config.go) page by 500.
