# 0043 An answer to a list holds one page, 4 MiB by default, and a list without a limit that needs more is refused

- **Status:** Accepted on 2026-12-22, from the owner's joint review of the draft on kind. It refines how the API servers
  of [0011](0011-aggregated-api-servers.md) answer a list, and the status with which the fleet view's rows refuse one.
- **Design:** [the bound on a list](../design/list-bound.md).

## Context

vexplain's API servers keep no watch cache, and build the answer to a list without a limit whole in their memory. On
kind, one such list of a large fleet's results took the hub's server past its memory in 15 seconds, and 16 pages of
16 MiB at once did the same. kubectl and vexplain's own clients page, but scripts, k9s and client-go's informers in some
cases send lists without a limit, and Grafana's panels can't do otherwise: Infinity neither pages a Kubernetes list nor
retries. Since dashboards use each person's own token, whoever opens a dashboard sends its lists. The kube-apiserver
passes a list of an aggregated kind on without weighing it, and vexplain's servers answered a read beyond the 16 in
flight 429 at once. No HTTP status says that an answer would be too large.

## Decision

- **An answer holds at most the bound of stored objects,** a page and a whole list alike, beside a first object that is
  larger alone. A page that ends at the bound before its limit carries `continue`. The fleet view's rows end at the same
  bound, counted in the bytes of their text.
- **The bound is a setting, `--max-list-bytes`, 4 MiB by default,** measured with as many answers at once as the hub
  reads: 16 answers of 4 MiB took its server to under half of its memory. Its help says that each read in flight holds
  about 6 to 9 times the bound. 4 MiB holds about 2,900 results, enough for what a dashboard's panel asks.
- **A list without a limit is answered whole when it fits in one page.** Otherwise the server refuses it with `410
  Expired` and a message that says to ask in pages, after one read of its store and before it decodes anything. The
  rows answer 410 too, where they answered 400.
- **The status is borrowed.** In Kubernetes, 410 says that a list's place has expired. The hub uses it because
  client-go's reflector lists again from the newest version, in pages, after a 410, and repeats the same list after a
  400 or a 422.
- **A read beyond the reads in flight waits for room,** up to `--inflight-wait`, 5 seconds by default, then gets 429,
  rather than 429 at once: Grafana sends each request once. A write above 1 MiB waits as long for room in its budget.
- **vexplain's own lists page,** the ledger's and the heartbeats' included, and the role for dashboards lists results,
  without getting or watching them.

## Consequences

- No list takes a server past its memory at a bound measured for it, whatever a client sends and however large the
  fleet grows.
- A client that pages sees nothing new. kubectl reads every result in pages as before, in the same time.
- client-go's informers, the garbage collector's and the quota controller's among them, list again in pages after the
  410, one or two lists in vain each time, at 0.04 seconds each; on kind, a real informer did so after a restart of the
  hub's server, and one whose first list took several pages never sent a list without a limit.
- A dashboard's panel gets its list whole when it holds up to about 2,900 results, and waits rather than fails in a
  burst: 48 and 96 pages at once all got 200 on kind. A label, such as a cluster's or a namespace's, narrows a list
  before the bound counts.
- A client that never pages, such as a script, k9s or a dashboard's panel, can no longer list more than the bound of a
  kind at once. It gets the 410, never a part that it would take for the whole. A person reads "Expired" beside the
  message; Grafana shows the status alone.
- A list without a limit that only a field selector narrows can be refused although its answer would be small.
- Hub and spokes upgrade in either order, since every client of a spoke pages already.
- A few reads of the largest objects at once, gets or pages of one, can still pass a server's memory: the bound weighs
  the objects of a list, not one object.
- Whoever raises the bound or the reads in flight, or lowers a server's memory, measures again.

**Considered:**

- A first page with `continue` for a list without a limit: every client that sent no limit takes it for the whole
  list. Kubescape's storage did this, saw k9s show 500 of 1,120 objects as all, and went back.
- 400, 413 or 422 above the bound, which read better: 413 is about a request's content, and after any of them
  client-go's informers repeat the same list for ever and keep a stale cache.
- 429 above the bound: waiting doesn't help, and clients repeat for ever.
- A constant bound: a dashboard's lists grow with the fleet, and an admin who gives the hub more memory couldn't buy
  longer ones.
- Streaming a whole list into the answer, or a watch cache: the server would hold, but the generic registry builds an
  answer whole, and the clients would still take hundreds of MB.
- Larger whole answers counted as several reads: four of them fill the hub's reads, which the rows and the engine
  need, and Grafana takes such answers badly.
- 429 at once beyond the reads in flight, as the generic server answers: Grafana doesn't retry, so a burst of
  dashboards fails.

**Precedents:** the Kubernetes API lets a page hold fewer objects than its limit, and a client look for `continue` alone;
Prometheus refuses a query past `--query.max-samples` and Elasticsearch one past `index.max_result_window`, both
settings, rather than answer a part; vexplain's rows already ended an answer at 4 MiB. The kube-apiserver's 410 is no
precedent: it says that a list's place has expired, and the hub borrows it.
