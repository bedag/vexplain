# vexplain: the collector API

- **Status:** approved by the owner on 2026-12-04, from the owner's design session. The amendments of 2026-12-10,
  from the owner's data-plane design session, were approved by the owner that day: the heartbeat and the declaration move into
  the Collector's status (sections 5, 7, 11 and 17), and the kinds' names (section 15). Those of 2026-12-11, from
  the owner's remote-spokes design session, were approved by the owner that day: a Collector's role (sections
  4 and 5). That of 2026-12-17, from the owner's session on the [fleet view](fleet-view.md), was approved by the
  owner that day: that a type's schema also gives its table (section 11). Those of 2026-12-30 are from the
  [versions of the APIs](api-versions.md): the API's version, in sections 5, 14 and 18, and the items of a
  stream that vexplain doesn't know, in section 7.
- **Part of:** the [architecture](architecture.md); it builds on the [data plane](data-plane.md). Statements marked
  **[call]** were the designer's proposals. The owner approved them with the design, so they stand, and they are the
  first candidates to revisit.
- **Covers:** the contract between collectors and vexplain: the package, streams, operations, schedules, feeds, the
  record, kinds and the catalog, and what a rule author can rely on. Collectors offer no tools to the agent: the
  triage plane serves its tools itself.
- **Decisions:** [0019](../decisions/0019-vexplain-writes-every-record.md),
  [0020](../decisions/0020-records-keep-cloudevents-names.md),
  [0021](../decisions/0021-no-is-an-answer.md), [0022](../decisions/0022-collector-status-and-hub-heartbeats.md),
  [0023](../decisions/0023-names-say-whose-server.md).

## 1. In one paragraph

Collectors bring evidence from any source: the Kubernetes API, a registry, a feed, a Git repository. Each collector is
a package that vexplain deploys and calls over gRPC. It delivers **records** in two ways: a **stream**, which works like
a Kubernetes watch over the collector's records, and **operations**, which vexplain asks for one subject at a time.
vexplain alone writes what collectors deliver into the API servers. It checks each record against what the collector
declared, names it, and stamps it with the collector's name. On the hub, everything the collectors declare is gathered
into one **catalog**, which the engine, the Playbook controller and vexplain's own asking read. Collectors judge
nothing: rules combine their evidence.

## 2. Goals, non-goals, anti-goals

**Goals**

- A collector can bring evidence from any source, in any language that speaks gRPC, without a change to vexplain.
- A rule author can trust a record: who delivered it, that it has its declared shape, that it is current, how much of
  its subject it covers, and that "nothing found" was looked for (section 10).
- Collectors build on each other only through evidence. Rules do the combining.
- Names follow standards that Kubernetes and security people know: Kubernetes, CloudEvents, gRPC and HTTP.

**Non-goals**

- Tools for the agent. Collectors belong to the data plane alone; the triage plane serves the agent's tools.
- Judgement in collectors. A collector delivers facts; rules settle findings.
- Compatibility with the collector API before V1.

**Anti-goals** (failure even if it works)

- A collector that writes evidence itself, or that delivers under another collector's name.
- "Nothing found" that nobody looked for: a missing record read as "no".
- A partial look that reads as complete.
- A secret value in evidence.

## 3. Approaches

**How collectors deliver.**

| Approach | Trade-off | |
|---|---|---|
| Evolve today's gRPC contract: vexplain calls the collectors and is the only writer of evidence | Keeps the SDK, its conformance kit and the built-in collectors. Provenance, names, checks and limits live in one place. An operation is a natural RPC | **chosen** |
| Collectors write Evidence straight into the API servers, as Kyverno and the Trivy Operator write their reports | Any Kubernetes client could be a collector. Trust, names and limits would move into the API server, every collector would need write credentials, and operations would need a request kind | dropped |
| Collectors push CloudEvents to an HTTP endpoint, as into a Knative sink | A standard envelope. Operations need an answer to a question, and a push loses the snapshot and the deletions that tell vexplain what is gone | dropped |

**The shape of a record.**

| Option | Trade-off | |
|---|---|---|
| A record of its own: CloudEvents' attribute names, Kubernetes references, the stream as a Kubernetes watch | Typed subject and resources. Behaves like the Kubernetes objects it becomes | **chosen** |
| CloudEvents as the envelope | A CloudEvent reports something that happened, once; a record is current state, replaced and deleted. Its `subject` is a string, and an extension attribute holds one value, so `resources` could only travel as a JSON string | dropped |
| An in-toto Statement | The closest fit for images, but every subject must be an artifact with a digest, so a Role or a ConfigMap has no place; statements are signed once and never replaced | dropped |
| OCSF, OSCAL observations, Envoy's xDS resources | OCSF is shaped for events and fits vexplain's output to a SOC; OSCAL is heavy and built on UUIDs; xDS has the right mechanics but belongs to service meshes | dropped |

## 4. Parts and where they run

```mermaid
flowchart LR
  subgraph spoke[Each cluster]
    SC[Stream collector<br/>such as workloads] -->|Watch| SR[vexplain:<br/>collector runtime]
    SR -->|writes Evidence| SA[(Spoke API server)]
  end
  subgraph hub[The hub]
    HR[vexplain:<br/>collector runtime] -->|Invoke| OC[Operation collector<br/>such as the scanner]
    HR -->|writes Evidence| HA[(Hub API server)]
    CAT[Catalog] --> HR
    CAT --> ENG[Engine and Playbook controller]
    HA --> ENG
  end
  SA -->|the hub copies| HA
  SR -.->|Collector status| CAT
```

- **A collector takes a role:** `Spoke`, on every cluster where a Collector resource names it, or `Hub`, on the hub.
  A collector declares the roles it can take, as today, and a Collector names the one it runs as on its cluster,
  `spec.role`, `Spoke` by default and immutable. The manager that runs that role deploys it and alone writes its
  status; the hub's manager and the spoke's run the same deployer
  ([decision 0012](../decisions/0012-hub-and-spoke.md)).
- **The collector runtime** is the part of vexplain's manager that deploys collectors, calls them, and writes their
  records. On a cluster it writes into that cluster's spoke API server, and the hub copies those records into the hub
  API server, as it copies every spoke's evidence (architecture, section 4). On the hub it writes into the hub API
  server directly.
- **A hub collector's records about Kubernetes objects name their cluster** in `subject` and `resources`, as the
  hub's references do; records about a kind for the whole fleet, such as an image, name none.
- **Collectors never talk to each other, to the engine, or to the API servers** for writing. A collector may read
  what its permissions allow, such as Pods (section 5).

## 5. The package and the Collector resource

Kept from today:

- **The package is an OCI image,** `spec.package`, by tag or digest; changing it upgrades the collector, changing it
  back rolls it back. `spec.package` becomes required, since `spec.mcp` goes.
- **vexplain deploys the package:** a Deployment shaped by its CollectorRuntimeConfig, a Service, and a serving
  certificate from vexplain's collector certificate authority. vexplain calls the collector over mutual TLS.
- **Permissions:** whoever installs a collector binds them to its account. The collector declares none, and vexplain
  grants and checks none ([0058](../decisions/0058-whoever-installs-a-collector-binds-its-permissions.md)). Reads of
  workloads stay get, list and watch.
- **Settings** are the collector's own, checked against the schema it declares and by `ValidateSettings`.
- **Schedules** run by `Fire`, with the admin's cron overrides in `spec.triggers` (section 8).
- **`spec.produces`** lets an admin shorten a type's maximum age, never lengthen it: the collector declares the age,
  since it knows how long its evidence stands. Where it declares none, any age is allowed.

New:

- **`spec.role`** says which role the Collector runs as on its cluster, and so which manager deploys it (section 4).
  A package that doesn't declare that role makes the Collector `WrongRole`.
- **The status shows refusals:** per type, how many records vexplain refused, the last reason and when **[call]**.
- **The status holds the declaration and the heartbeat:** what the collector declares, its types' schemas included,
  and the state of each of its streams (sections 7 and 11).
  A refused record is missing evidence, never a pass, and the status says why.
- **A collector speaks the API versions it declares.** `GetInfo` lists its versions, as today. This contract is
  `vexplain.collector.v1beta1`: a collector whose `GetInfo` doesn't list `v1beta1`, or that serves the API under
  another version's name alone, gets the condition `UnsupportedAPIVersion`, rather than records that fail one by one.
- **An enum may get more values.** vexplain refuses a collector that declares a role, a scope, a `when` or an
  `onChange` that it doesn't know. What it does with an event that it doesn't know is in section 7.

## 6. The record

A record is the current state of one fact: one type, about one subject, from one collector. A newer record of the same
type, subject and source replaces it (data plane, section 2.1). The fields keep the names of the standards that own
them:

| Field | Follows | |
|---|---|---|
| `type` | CloudEvents `type`: reverse-DNS, with a version | `ch.bedag.vexplain.presence.v1` |
| `source` | CloudEvents `source` | the Collector's name, set by vexplain; a collector can't set it |
| `subject` | CloudEvents `subject` for the meaning, Gateway API's references for the shape | of one of its type's subject kinds: `group`, `kind`, `namespace`, `name`; on the hub also `cluster` |
| `resources` | OCSF findings and OpenReports results, both `resources` | the Kubernetes objects the fact concerns, in the same shape |
| `time` | CloudEvents `time`, RFC 3339 | when the collector observed the fact |
| `coveragePercent` | Kubernetes API conventions: the unit in the name | how much of the subject the collector looked at (below) |
| `data` | CloudEvents `data` | JSON, as the type's schema describes |
| `dataContentEncoding` | HTTP's `Content-Encoding`, with CloudEvents' `data` prefix | `gzip`, or absent |

- **The name** of the stored record derives from type, subject and source, and on the hub the cluster it came from,
  as the data plane says. Nobody chooses it.
- **A time in the future is refused** as `Malformed` where the collector declares a maximum age of the type: one more
  than 5 minutes ahead, by the clock of the manager that takes the record from the collector. Such a record is judged by
  its time and that age, so one that is dated ahead would count for longer than it should, and a pass could stand on it.
  Without a maximum age, a record is taken whatever its time, since vexplain doesn't judge it by that.
- **Coverage** is the share of its subject that the collector could look at, as the type defines it: for the scanner,
  the share of an image's executable files that packages account for; for the secrets collector, the share of a
  ConfigMap's keys it could read. It matters wherever "nothing found" depends on how much was looked at. A type that
  lists findings must state it, since a findings source without coverage counts as 0 (data plane, section 4.2). A
  type whose facts have no partial form, such as a lookup's answer, leaves it out. It maps to CycloneDX's
  `compositions`: 100 is complete, below 100 incomplete, absent unknown.
- **Data is compressed above a size threshold,** per record, as HTTP compresses a response above a minimum length
  and says so in `Content-Encoding`. The SDK gzips `data` above 64 KiB **[call]**, and vexplain gzips any larger data
  that arrives plain, so the API servers are protected from a collector that doesn't use the SDK. Only `data` is
  compressed: the rest of the record stays plain, so vexplain, kubectl and the engine read it without decompressing.
  The stored Evidence keeps compressed data in `binaryData`, as a ConfigMap keeps its binary values **[call]**. Rules
  always read the decoded JSON.
- **A record is whole or refused.** A record larger than its API server accepts (32 MiB on a spoke, 50 MiB on the hub,
  after compression) is refused, never cut; its subject reads as missing evidence. gRPC's message limit follows the
  API servers' limits **[call]**.
- **No secret values.** A record never carries the value of a secret or of an environment variable (the safety rules).
  A collector that looks at such values reports what it found about them, such as a key's name and the detector that
  matched, never the value or a hash of it.

## 7. Streams

A stream is the collector's `Watch`. It works like a Kubernetes watch over the collector's records, the way
`kubectl get --watch` works over a resource.

```mermaid
sequenceDiagram
  participant R as vexplain (collector runtime)
  participant C as Collector
  R->>C: Watch(settings, context)
  C-->>R: ADDED, for every current record
  C-->>R: BOOKMARK: the initial events end
  Note over R: deletes this collector's records that the initial events left out
  C-->>R: ADDED / MODIFIED / DELETED, as things change
  C-->>R: BOOKMARK, every 30 seconds
```

- **Events are Kubernetes watch events:** `ADDED` and `MODIFIED` carry a record; `DELETED` carries its type and
  subject. Kafka and client-go call such a deletion marker a tombstone.
- **A stream starts with the current state:** an `ADDED` event for every current record, then a `BOOKMARK` that marks
  the end of the initial events, as Kubernetes' watch-list marks it with `k8s.io/initial-events-end`. vexplain then
  deletes the collector's records that the initial events left out, as an informer's relist does.
- **Every new stream starts over.** There is no resume: when a stream breaks, vexplain opens a new one, and its
  initial events set the state right.
- **An item that vexplain doesn't know ends the stream,** or the change in it would be lost and the old record would
  stand. More types of events may follow, and more kinds of items beside an event and a feed change. A collector sends a
  later one only when vexplain's request asks for it, as a Kubernetes client asks for bookmarks.
- **Bookmarks are the heartbeat:** a live stream sends one at least every 30 seconds **[call]**.
- **A collector is healthy while it can read what it reports from,** such as the Kubernetes API, and after a failure
  once it has caught up. While it isn't, its health check fails, and vexplain opens no stream from it and asks it for
  nothing, so it is out of reach. The SDK has such a check for collectors that watch Kubernetes objects.
- **A collector out of reach:** when a collector's stream is down, or sends no bookmark, for longer than the
  Collector's grace (5 minutes unless it sets one **[call]**), its records count as stale until a new stream has sent
  its initial events. Stale records count as missing for rules, so a stream that stopped can't keep a pass alive. This
  is the same rule as a cluster out of reach (data plane, sections 6.6 and 6.7) **[call]**.
- **The hub learns it from the Collector's status** ([decision 0022](../decisions/0022-collector-status-and-hub-heartbeats.md)).
  For each role of a Collector, the stream worker of its cluster renews once a minute, as a kubelet renewed its Node's
  status before Lease, and the deployer writes the renewal into that role's entry of `status.streams`:

  ```yaml
  # kubectl get collector workloads -o yaml
  status:
    version: 0.3.1
    capabilities:                     # what the collector declares (section 11)
      produces:
      - type: ch.bedag.vexplain.presence.v1
        subjects: [{group: vexplain.bedag.ch, kind: Image}]
        resources: [{group: apps, kind: Deployment}]
        schema: '{"$schema": "https://json-schema.org/draft/2020-12/schema", …}'
    streams:                          # one entry per role that the collector takes
    - role: Spoke                     # Spoke | Hub
      state: Live                     # None: the collector doesn't watch; Starting | Live | Down
      since: "2026-12-09T08:00:03Z"   # when it took the state
      renewTime: "2026-12-10T09:31:40Z"
  ```

  ```console
  $ kubectl get collectors
  NAME            VERSION   READY   REASON   STREAM   RENEWED   AGE
  network-reach   0.3.1     True    Healthy  Live     12s       40d
  workloads       0.3.1     True    Healthy  Live     19m       40d
  ```

  `STREAM` and `RENEWED` show the first entry of `streams`; `LAST SUCCESS` moves to `-o wide` **[call]**.

  - **Only the Collector's cluster writes its status, and only its deployer:** the stream workers report each role's
    state and renewal, as the runtimes report what they refused, and the deployer writes them at its next check, which
    each renewal and each change of a stream's state asks for at once, besides the resync every 30 seconds by default,
    even when that check ends in an error that may pass. A role that no worker reports yet, as
    after the manager restarted, keeps its last renewal. Status writes don't move the Collector's generation, and
    start no reconcile.
  - **The hub reads each cluster's Collectors and never writes them,** through that cluster's Kubernetes API, as it
    reads its evidence. From each it writes a **`CollectorHeartbeat`** into the hub API server (`fleet`), which only
    the hub holds: one per cluster and Collector, with the declaration, the streams and the spoke's `renewTime`. The
    engine's catalog and vexplain-mcp read the heartbeats there, and nothing else reads a cluster's Collectors.
  - **A role's stream is available** while its `renewTime` is younger than the Collector's grace, on the hub's clock;
    while it isn't, the hub counts that collector's records from that cluster as stale. This catches a stream that
    stopped, a collector that died, and a cluster's vexplain that died while its API server kept serving the old
    records. Phase 6 summarises each cluster's heartbeats on its Spoke (data plane, section 6.7).

    ```yaml
    # kubectl get collectorheartbeat cluster-b.workloads -o yaml   (on the hub; written by the hub alone)
    apiVersion: fleet.vexplain.bedag.ch/v1alpha1
    kind: CollectorHeartbeat
    metadata:
      name: cluster-b.workloads       # <cluster>.<collector>
    cluster: cluster-b
    collector: workloads
    version: 0.3.1
    graceSeconds: 300
    declaration:                      # the Collector's status.capabilities, schemas included
      produces:
      - type: ch.bedag.vexplain.presence.v1
        schema: '{…}'
    streams:
    - {role: Spoke, state: Live, since: "2026-12-09T08:00:03Z", renewTime: "2026-12-10T09:12:00Z"}
    ```

    ```console
    $ kubectl get collectorheartbeats
    NAME                  CLUSTER     COLLECTOR   VERSION   STREAM   AVAILABLE   RENEWED
    cluster-b.workloads   cluster-b   workloads   0.3.1     Live     False       19m
    ```

    `AVAILABLE` is computed when it is read, from `renewTime` and the grace. The hub writes a heartbeat again when the
    Collector's status changes, its renewals included; it deletes it with the Collector, and keeps it as it was while
    the cluster is out of reach, so that it turns unavailable once the grace passes. It changes a heartbeat's version,
    declaration and feeds only together with a renewal newer than the newest it holds, so that a new version's
    declaration never stands beside the old version's renewal.
  - **A dead manager leaves its Collectors' status as it was,** `Ready` and `Live` included: their `RENEWED` column
    ages, and the hub turns them unavailable once it passes the grace.
- **The SDK's sink takes `Put` and `Delete`;** it sends `ADDED` for a record the stream hasn't carried yet and
  `MODIFIED` after that, and the bookmarks on its own **[call]**.
- **Each stream gets its context,** as today: the cluster's name, the operator's namespace, the scope and the owner
  attribution of the OperatorConfig, and the collector's settings. A change in them starts a new stream.

## 8. Operations

An operation is what vexplain asks a collector to do for one subject, such as scanning an image or looking up whether
a vulnerability is known to be exploited.

```mermaid
sequenceDiagram
  participant E as Engine
  participant R as vexplain on the hub
  participant K as Catalog
  participant C as Collector
  E->>R: no record of the type for this key
  R->>K: which operation answers the type for this kind?
  K-->>R: the collector's operation
  R->>C: Invoke(operation, subject, inputs)
  alt an answer, "no" included
    C-->>R: records
    R->>R: checks and writes them
  else couldn't answer
    C-->>R: gRPC status, such as UNAVAILABLE
    Note over R: nothing stored; the finding stays open; asked again later
  end
```

- **An operation declares** its name, the subject kind it answers for, the types it produces, the types it reads as
  inputs, when it runs, and how long an answer may take **[call]**:

  ```yaml
  operations:
  - name: scan
    subject: vexplain.bedag.ch/Image
    produces: [ch.bedag.vexplain.sbom.v1]
    consumes:
    - {type: ch.bedag.vexplain.presence.v1, onChange: Ignore}
    when: EverySubject
    timeoutSeconds: 600
  ```

- **When it runs** **[call]**:
  - `EverySubject`: for every subject of the kind in the fleet's evidence, as soon as the first record about it
    arrives, such as every image the fleet runs;
  - `OnRequest`: only when asked: by the engine, for a rule's key that has no record yet (data plane, section 6.2),
    and later by the triage plane, which asks vexplain on the hub, never the collector.

  Either way, an operation runs only once the subject has a current record of every type it consumes, so vulnerability
  matching waits for the image's SBOM.
- **vexplain asks again** when an answer reaches its maximum age, when an input changes that the operation wants to
  be asked again for, and when a feed of the collector changes (section 9).
- **An answer stays current while it is asked again,** and never past its maximum age, as HTTP's
  `stale-while-revalidate` serves a cached answer while it fetches a new one. vexplain asks again once two thirds of an
  answer's maximum age have passed **[call]**, as cert-manager renews a certificate before it expires, so passes don't
  drop to error in the gap. An unchanged answer writes nothing, so no rule runs again and no report changes.
- **Inputs are records.** vexplain passes the subject's current records of the types the operation consumes, so the
  scanner learns from the image's presence which pods run it and where to pull it from. Inputs replace today's
  operation parameters **[call]**. Each consumed type says whether a change in it asks the operation again:
  `onChange: Ask`, the default, or `Ignore`. The scanner ignores changes of presence, since an image's content never
  changes under its digest, so a rollout or a new replica rescans nothing **[call]**. vexplain stamps each answer
  with a digest of the inputs it was asked with, so that after a restart it asks again exactly the answers whose
  inputs changed **[call]**.
- **"No" is an answer.** An operation that could look returns a record, also when it found nothing, such as
  `exploited: false`. A missing record never means "no" (decision 0021).
- **A failure is a gRPC status:** `UNAVAILABLE`, `DEADLINE_EXCEEDED`, `RESOURCE_EXHAUSTED`, `PERMISSION_DENIED`,
  `FAILED_PRECONDITION` and the others, with a message, as Google's API error model uses them. Nothing is stored; the
  rules that needed the record don't settle, and the finding names the status's message. vexplain asks again with
  exponential backoff, from 1 minute to 1 hour **[call]**. `RESOURCE_EXHAUSTED` also tells vexplain to ask less.
- **An answer is whole:** its records count only once its stream ends without an error, and they replace the
  collector's records of the operation's types about that subject **[call]**.
- **Answers go when nothing needs them** **[call]**. An `EverySubject` answer is deleted 24 hours after the last stream
  record about its subject went, so a rollback within a day rescans nothing. An `OnRequest` answer is deleted when it
  reaches its maximum age, and the engine asks again if a run still needs it. So the hub's store holds the images
  that run, not every image that ever ran.
- **Concurrency:** vexplain asks a collector at most a set number of times at once, 4 unless its Collector sets
  another **[call]**.
- **An operation's timeout**, 600 seconds when it declares none, is at most two thirds of the maximum age of what it
  returns, or its answer could be out of date when it arrives.
- **Operations run on the hub in V1** **[call]**. A cluster's own facts come from streams.

## 9. Schedules and feeds

- **Schedules** stay as they are: a collector declares cron schedules, an admin may override them, and vexplain calls
  `Fire`. The work, such as refreshing a vulnerability database, reports through records and feeds.
- **A feed** is data that a collector keeps of its own and updates, such as a vulnerability database or a list of
  known-exploited vulnerabilities. `GetInfo` lists each feed with its version, as it lists today's sources.
- **A feed change asks again only what it can touch.** The collector reports a new version on its stream, beside the
  watch events, and may name the subjects that the change affects, as today's `SourceChanged` does: the
  vulnerabilities collector knows which packages a database update touched, and names the images whose SBOMs hold
  them. vexplain asks those again,
  and every answer of the collector's operations when the change names none. A collector with feeds therefore has a
  stream, even one that carries no records **[call]**.
- **Each answer records the feed versions it was computed with** **[call]**, so after a restart, or a stream that
  missed a change, vexplain asks again exactly the answers computed with an older version. This is how the engine
  learns that a source of a collector's own changed (data plane, section 6.1).
- **An upgrade** asks nothing again by itself. A collector whose answers should be redone after a fix says so through
  a feed of its own, such as the version of its analysis.
- Today's `Source` becomes `Feed`, since `source` names the collector in a record.

## 10. What a rule author can rely on

| | |
|---|---|
| **Who said it** | `source` is the Collector that vexplain dialed over mutual TLS. No collector can set it, or speak for another. |
| **Only what was declared** | A record of a type that its collector didn't declare, or about a kind that the type doesn't name, is refused. |
| **The declared shape** | `data` must validate against the type's schema, or the record is refused **[call]**. Rules are type-checked against the same schema, so a misspelt field keeps a rule from compiling. |
| **Current** | A record past its maximum age, or from a stream out of reach longer than its grace, counts as missing. So does one of a type with a maximum age that is dated more than 5 minutes ahead of the hub's clock, until that clock is within 5 minutes of its time. A renewal of a stream that is dated ahead counts from when the hub hears of it. An answer being asked again stays current until replaced, never past its maximum age. |
| **How much was looked at** | `coveragePercent`. A findings source that doesn't state it counts as 0. |
| **"No" was looked for** | A negative answer is a record. A missing record is never "no". |
| **Whole or nothing** | A record over a limit is refused, never cut. An operation's answer counts only when it is complete. |
| **No secret values** | Records carry no secret or environment-variable values. |
| **Refusals show** | The Collector's status counts refused records by reason, and their subjects read as missing evidence. |

Missing evidence never moves an outcome towards pass (data plane, section 6.4), so each of these failures ends as an
open finding or an error, never as a false pass.

## 11. Kinds and the catalog

- **Kinds:** a collector may introduce a subject kind that isn't a Kubernetes object, with its group and kind, what
  its key is, and its scope: `Fleet`, the default, or `Cluster` (data plane, section 2.2). Kubernetes kinds are
  subjects as they are. A Spoke-role collector introduces every such kind that its records are about, also one that
  another collector introduces, declared alike: the hub copies a record once it holds the heartbeat of the record's own
  collector ([remote spokes](remote-spokes.md), section 6), so that heartbeat has to say whether the subject belongs to
  the cluster.
- **Types:** for each type it produces, a collector declares its subject kinds, one or more when its facts take one
  shape about each, such as exposure about every kind of workload, the resource kinds, the schema in JSON
  Schema 2020-12, as today's schemas are, and the maximum age (0: current until replaced).
- **The catalog** is the union of the declarations of every Collector whose streams are available, read on the hub from
  the `CollectorHeartbeat`s (section 7): the hub's own cluster now, the remote spokes in phase 6. A declaration is the
  Collector's `status.capabilities` with its types' schemas, its grace and its version. vexplain-mcp keeps a catalog of
  its own from the same heartbeats, for the fields that a type's schema withholds from the model and for what is
  stale. A type or kind that no available Collector declares is answered by the last declaration of the unavailable
  ones that do: their heartbeats stay until their Collector or its Spoke is deleted, so an unavailable collector still
  produces its types, whose records count as stale (data plane, section 6.7), never as produced by nobody **[call]**.
  An available Collector's declaration always wins over theirs, and only available Collectors' operations are asked
  and their feeds read. The catalog's generation moves with every change of a declaration that can change a plan,
  never with a renewal, nor with a collector that goes unavailable or comes back with the declaration it had.
- **The schemas are bounded:** a type's schema holds at most 64 KiB and a Collector's schemas together at most 512 KiB,
  far below etcd's limit for an object; a collector that declares more is `PackageInvalid` **[call]**. The built-in
  collectors' schemas hold 31 KiB together.
- **One producer per type:** a type is produced by the Collectors of one name, on whichever clusters they run, each
  cluster's records apart (`source` and `cluster`; the data plane says how rules see several records, section 4.2). A
  type that Collectors of two names declare is in conflict, alike or not: each reports `TypeConflict`, and no rule
  that reads it compiles until the conflict ends **[call]**. One name's Collectors may declare it differently while a
  new version rolls out across clusters: the type then has the union of their subjects and resources and the smallest
  maximum age, and the schema that holds all that the others do, as the rules read them: with their refs inlined, and
  whatever their `$id` and texts. That is the newest one, since a version only adds to a type ([the versions of the
  APIs](api-versions.md), section 6). Without such a schema it reads untyped. A record that lacks a field a rule reads
  makes that rule error for it, never pass, unless the rule asks with `has()` or an optional field, and so says itself
  what a missing field means. A change that breaks a type's readers takes a new type version, as Kubernetes serves a
  new API version beside the old. An introduced kind declared differently is in conflict as before.
- **Who reads it:**
  - the Playbook controller type-checks rules against the schemas, and a playbook is Ready once its findings type has
    a producer, available or not (data plane, section 6.4);
  - the engine learns each type's subject kinds and maximum age;
  - the collector runtime learns which operation answers a type for a subject, and when to ask it;
  - the [fleet view](fleet-view.md) shows each type's records as tables, whose columns are the schema's fields. An
    author may name them in the schema, and a type without a schema gets an event on its Collector.
- **A use case from outside the repository** joins by its Collector alone: once installed, its kinds and types join
  the catalog, rules are checked against its schemas, and its playbook turns Ready. Nothing in vexplain changes.

## 12. Combining evidence

- **Rules combine evidence;** a collector delivers facts. A new collector is for work that needs I/O or heavy compute,
  such as pulling an image to build its SBOM (data plane, section 2.3).
- **A collector builds on another through inputs:** an operation names the types it consumes, and vexplain passes it
  those records. So vulnerability matching is an operation on an image that reads the image's SBOM. No collector
  reads another collector's records through the API servers **[call]**.
- **Rules reach evidence about other kinds by key** (decision 0014). A rule keyed by a finding's vulnerability ID asks
  the operation that answers that type, through the engine.

## 13. The first collectors

| Collector | Delivers | Runs | Notes |
|---|---|---|---|
| workloads | `presence`: where an image runs, its resources the workloads | stream, on each cluster | as today, on the new record |
| scanner | `sbom` of an image, over every platform it runs on | operation `EverySubject` on images, on the hub | reads `presence` as input; coverage is the lowest of those platforms |
| vulnerabilities | the findings of an image | operation `EverySubject` on images, on the hub | reads `sbom` as input and carries its coverage; its database is a feed; `describe` goes |
| network-reach | `exposure` of workloads | stream, on each cluster | as today, on the new record |
| secrets in configuration | `config-secrets` of a ConfigMap | stream, on each cluster | new, below |
| triage | `triage`: what counts of each case about a subject | operation `EverySubject` per subject kind of the playbooks with a `triage` section, on the hub | reads Assessments, which are its feed; designed in the [triage plane](triage-plane.md#10-how-decisions-come-back), section 10 |

- **An image built for several platforms is one subject per digest.** The scanner scans every platform that the fleet
  runs the image on, as presence records them, into one SBOM that holds the union of their packages, each naming the
  platforms it was found on, as Harbor adds an image index's platforms up into one summary. A vulnerable package on
  any platform that runs counts for the whole image: where platforms differ, the cost is a false alarm on another
  platform's workloads, never a false pass. A playbook that wants precision can read each package's platforms. The
  SBOM's coverage is the lowest of the platforms that run, and a platform that couldn't be scanned counts as 0.
- **The advisories collector goes.** It fetched advisory pages for the agent; that becomes a tool server of the
  triage plane.
- **Secrets in configuration** watches ConfigMaps and the pods that read them, through `env`, `envFrom` and volumes.
  Its subject is the ConfigMap: the built-in `view` role reads ConfigMaps but not Secrets, which is why a credential
  there is exposed. Its resources are the ConfigMap and the workloads that read it. For each suspicious key it reports
  the key's name, the detectors that matched and how the workloads read it, never the value or a hash of it; its
  coverage is the share of the ConfigMap's keys it could read. Its detectors follow gitleaks' rules. Its playbook fails
  a value that matches a known credential format, and warns on a suspicious key name alone. It reads every ConfigMap
  and Pod in the cluster.
- **Collectors outside this repository** use the same SDK, such as one that answers, by host, which of a reverse
  proxy's rules route to a service, or an RBAC review's collector.

## 14. The SDK and the conformance kit

- **The Go SDK,** `github.com/bedag/vexplain/sdk`, serves the contract: the author writes the handlers, the SDK keeps
  the stream's order, the bookmarks, compression and the checks of the record's shape.
- **The conformance kit** drives a collector over gRPC and checks it against this contract, as CSI's `csi-sanity`
  does for storage drivers, as today. It also ships as a command, so that a collector in any language can run it
  against its own build **[call]**.
- **`v1beta1` is beta:** from version 1 on no field goes or changes its meaning within it, and an enum may get more
  values ([the versions of the APIs, section 4](api-versions.md#4-what-vexplain-promises)). The SDK has version numbers
  of its own, and the promise doesn't cover its Go code.

## 15. With kubectl

- **Evidence stays readable to whoever may read it.** It is cluster-scoped, so a ClusterRole grants it, such as to
  admins and the SOC. Resource owners read the reports in their own namespaces instead.
- **Each server's evidence has a kind of its own:** `SpokeEvidence` (`spokeevidences`, short `sev`) on every
  cluster, `HubEvidence` (`hubevidences`, `hev`) on the hub ([decision 0023](../decisions/0023-names-say-whose-server.md)).
  A bare `kubectl get evidence` finds nothing, so nobody reads one server's evidence thinking it is the other's.
- **`kubectl get` shows columns,** as a CRD's `additionalPrinterColumns` do: type, subject, source, coverage and age,
  and on the hub the cluster **[call]**. Collectors' heartbeats aren't evidence, so they don't crowd the listing.
- **A small record shows its data as JSON;** a compressed one shows `dataContentEncoding: gzip` and `binaryData`.

## 16. Testing

- The SDK and the collector runtime have unit tests; the conformance kit runs against every built-in collector.
- The end-to-end suite on kind runs the real collectors: workloads, the scanner and vulnerability matching on a test
  image, and the secrets collector on a ConfigMap whose credential the test builds at run time, so that no
  credential-like text sits in the repository.
- Remote spokes run end to end on two kind clusters, each with its own kubeconfig
  ([data plane, section 9](data-plane.md#9-testing)).

## 17. What changes elsewhere

- **The data plane:** section 2.1's record gains `dataContentEncoding` and `binaryData`; section 2.3 points here;
  section 6.1's source changes are feeds (section 9), and a collector out of reach queues its subjects; section 6.2's
  asking is section 8; section 6.5 removes answers that nothing needs; the new section 6.7 makes a collector's records
  stale while its heartbeat is (section 7).
- **The Evidence of `cluster` and `fleet`:** the two fields above, and printer columns.
- **The Collector resource:** `spec.mcp` goes and `spec.package` becomes required; the status gains kinds, each type's
  subject and resource kinds, each operation's `when`, `consumes` and timeout, feeds, and refusals.
- **The engine:** the catalog replaces the stand-in, and an unavailable collector makes its records from that cluster
  stale.
- **The Collector's status** carries each Collector's declaration and heartbeat (amended 2026-12-10: the reserved
  evidence type `ch.bedag.vexplain.collector.v1alpha1` that first carried them goes).
- **The architecture:** collectors offer no tools to the agent.
- **`docs/collectors.md`** is rewritten for this contract.

## 18. Build order

Phase 3 builds this design, each step with its tests:

1. The contract: `v1beta1`, the SDK and the conformance kit.
2. The record's changes in the API servers: the encoding, `binaryData`, printer columns.
3. The collector runtime on a cluster: streams into the spoke API server, and the hub's copy of its own cluster.
4. The catalog on the hub, in place of the stand-in.
5. Operations on the hub: triggers, answers, inputs, backoff, feeds.
6. The collectors: workloads, the scanner, vulnerability matching and network reach on the new contract; advisories
   removed; the secrets collector.
7. The end-to-end suite on kind with real collectors.

Phase 6 adds the remote spokes' catalogs and copies.

## 19. Left to the builder

- The compression threshold, gRPC's message limits, the bookmark interval, the default grace and concurrency, and the
  backoff, within the values proposed above.
- The names of the SDK's functions and the proto's messages, keeping the field names of section 6.
- The exact printer columns.
