# How to write a collector

A collector brings evidence into vexplain: facts about a fleet's resources, from any source, such as the Kubernetes
API, a registry, a feed or a Git repository. This guide is for whoever writes one. It says what a collector
implements, what it delivers, how vexplain runs it and how to check it, on the collector API
`vexplain.collector.v1beta1`. The [collector API's design](design/collector-api.md) gives the reasons, and this guide
links to its sections.

Start from the [template collector](../templates/collector): a small collector that streams one record, with what
every collector has, settings and a type with their schemas, the conformance test, a Dockerfile and a Makefile.
Operations, schedules, feeds and permissions are yours to add, as below. Its README walks through the first hour.

## What a collector is

**A collector is a gRPC server, shipped as an OCI image.** Anyone may write one, in any language that speaks gRPC, and
vexplain's own collectors use the same API and the same Go SDK.

- **A `Collector` resource installs it, and installed means enabled.** vexplain deploys the image in its own
  namespace, gives it a serving certificate from vexplain's own authority, and calls it over mutual TLS.
- **It delivers records in two ways:** a **stream**, which works like a Kubernetes watch over the collector's records,
  and **operations**, which vexplain asks on the hub for one subject at a time, such as the scan of an image. It may
  also run work on **schedules**, and keep **feeds** of its own, such as a vulnerability database.
- **vexplain writes every record, and the collector none.** vexplain checks each record against what the collector
  declared, names it, and stamps it with the collector's name
  ([decision 0019](decisions/0019-vexplain-writes-every-record.md)). So a collector needs no write access, can't
  deliver under another collector's name, and a rule author can rely on what
  [the design's section 10](design/collector-api.md#10-what-a-rule-author-can-rely-on) lists.
- **A collector judges nothing.** It delivers facts, and rules combine them. A new collector is for work that needs
  I/O or heavy compute, such as pulling an image to build its SBOM.

```mermaid
flowchart LR
  subgraph spoke[Each cluster]
    SC[stream collector<br/>such as workloads] -->|Watch| SR[vexplain: streams]
    SR -->|records| SA[(spoke API server)]
    SR -->|renewals| CS[Collector's status]
  end
  subgraph hub[The hub]
    CP[vexplain: copier] -->|each cluster's records| HA[(hub API server)]
    HB[vexplain: heartbeats] -->|CollectorHeartbeats| HA
    HA -->|heartbeats| CAT[catalog]
    CAT --> ENG[engine]
    CAT --> OPS[vexplain: operations]
    ENG -->|a key without a record| OPS
    OPS -->|Invoke| OC[operation collector<br/>such as the scanner]
    OPS -->|answers| HA
  end
  SA --> CP
  CS --> HB
```

In each cluster, vexplain writes the records of the collectors' streams into the cluster's spoke API server. On the
hub, it copies every cluster's records into the hub API server, through the cluster's `Spoke`, writes there the streams
of the collectors that take the hub role, and asks the collectors' operations, whose answers go there too. What the
collectors declare shows in each Collector's status, with the renewals of its streams, and reaches the hub's
**catalog** through the heartbeats that the hub keeps of them; the engine, the Playbook controller and the operations
read the catalog.

## The collector API

| Service | Call | Does |
|---|---|---|
| Identity | `GetInfo` | The collector's name, its version, the versions of the API that it speaks, and its feeds with their versions. |
| Identity | `GetCapabilities` | What the collector does: its roles, the kinds that it introduces, the types that it produces with their schemas, whether it watches, its operations, its schedules and the schema of its settings. |
| Identity | `ValidateSettings` | What is wrong with settings beyond what their schema finds. Nothing means that they are valid. |
| Evidence | `Watch` | The collector's stream: its current records, then each change, its bookmarks and its feeds' changes. |
| Evidence | `Invoke` | One operation for one subject: the records of its answer, or a failure as the call's gRPC status. |
| Evidence | `Fire` | One of the collector's schedules, now. It answers within 10 seconds. |
| Health | `grpc.health.v1` | `SERVING` while the collector can read its source ([the health check](#the-health-check)). |

The services and their messages are defined in
[`sdk/proto/vexplain/collector/v1beta1/collector.proto`](../sdk/proto/vexplain/collector/v1beta1/collector.proto): a
collector in another language generates its gRPC code from it.

**The API is beta** ([what vexplain promises](design/api-versions.md#4-what-vexplain-promises)): from version 1 on, no
field goes or changes its meaning within `v1beta1`. An enum may get more values. vexplain refuses a collector that
declares a role, a scope, a `when` or an `onChange` that it doesn't know, and ends a stream at an item that it doesn't
know ([streams](#streams)).

Every `Watch`, `Invoke` and `Fire` carries the collector's settings and vexplain's **context** of the cluster, so that
a collector keeps no configuration of its own: the cluster's name, the operator's namespace, the label of vexplain's
own pods, which counts only in that namespace, and the OperatorConfig's `spec.scope` and `spec.ownerAttribution`, as
JSON. A change in either opens a new stream. A collector that doesn't speak `v1beta1` of the API gets the reason
`UnsupportedAPIVersion`, rather than records that fail one by one: build it with an SDK of that version.

## The Collector resource

A `Collector` (`config.vexplain.bedag.ch/v1beta1`, cluster-scoped) installs one collector, as a Crossplane `Provider`
installs a provider ([the design's section 5](design/collector-api.md#5-the-package-and-the-collector-resource)).

```yaml
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Collector
metadata:
  name: hello
spec:
  package: artifacts.example/collectors/hello:0.1.0
  settings:
    greeting: Hello
```

| Field | Is |
|---|---|
| `spec.package` | Required: the image, by tag or digest. Changing it upgrades the collector, and changing it back rolls it back. |
| `spec.settings` | The collector's own settings, an object of any shape, which vexplain checks against the schema that the collector declares and with its `ValidateSettings`. |
| `spec.runtimeConfigRef` | The `CollectorRuntimeConfig` that shapes the collector's Deployment, `default` when it names none. |
| `spec.triggers` | For a schedule that the collector declares, by its name, a cron expression in UTC that runs in place of the declared one. |
| `spec.produces` | For a type that an operation of the collector returns, by its name, a `maxAgeSeconds` in place of the declared maximum age, from 60 to 2592000. It may only shorten a declared one, else the Collector is `ProducesInvalid`; where the collector declares none, any is allowed. |
| `spec.graceSeconds` | How long the collector's records stay current once its heartbeat is no longer renewed: from 120 to 3600 seconds, 300 when it sets none. |
| `spec.maxConcurrentOperations` | How many operations vexplain asks the collector at once: from 1 to 64, 4 when it sets none. |

| Status | Shows |
|---|---|
| `packageDigest`, `version` | The digest that runs, and the version that `GetInfo` answered. |
| `capabilities` | What `GetCapabilities` answered, bounded: each produced type with its JSON Schema (`schema`, 65536 bytes at most, 524288 in all, else `PackageInvalid`), without the schemas of the settings and the operations. |
| `streams` | The state of the stream of each role (`None`, `Starting`, `Live`, `Down`), since when, and when its worker last renewed it. |
| `feeds` | The collector's feeds, each with its version and when it was built. |
| `refusals` | For each type, how many records vexplain refused since the manager started, with the last reason, message and time: 32 types at most. |
| `schedules` | Each schedule with the cron expression that runs, and how its last fire went. |
| `conditions` | `Ready`, with `Reconciling` and `Stalled` for kstatus, and `Conflicted`. |

`kubectl get collectors` shows the version, `Ready`, its reason, the state of the first stream and when it was renewed, and
the age; `-o wide` adds the last success and the package.

- **`Ready`** is True with `Healthy` while the collector answers its health check, and Unknown with `Progressing`
  while its Deployment rolls out, or `NoData` while a check fails within the grace after a start. False says why the
  collector can't be used: `CollectorFailing`, `PackageInvalid`, `UnsupportedAPIVersion`, `WrongRole`,
  `SettingsInvalid`, `TriggersInvalid`, `ProducesInvalid` or `RuntimeConfigInvalid`, with a message. vexplain streams
  from and asks only a collector that is Ready.
- **`Conflicted`** is True with `TypeConflict` while a type that the collector declares is declared by a Collector of
  another name too, or a kind that it introduces is introduced with another key or scope, and its message says which
  ([the catalog](#the-catalog)). It is False with `NoConflict` otherwise. A Collector in conflict stays Ready. Only the
  hub's manager sets the condition, on the Collectors of the role `Hub` that it deploys, since the catalog is the
  hub's; a Collector of the role `Spoke` carries none.
- **A refusal is missing evidence,** never a pass, and the status says why ([the record](#the-record)).
- **Deleting a `Collector` removes the collector,** what vexplain made for it, and every record that it delivered:
  its streams' and its operations' answers.
- **vexplain runs one Deployment for each `Collector`,** in the namespace of the manager that deploys it, with a
  Service and a service account named `vexplain-collector-<name>`, a TLS Secret `vexplain-collector-<name>-tls` and the
  label `vexplain.bedag.ch/collector: <name>`. So a Collector's name is a DNS label of at most 44 characters.
- **Roles and modes.** A collector takes the role `Spoke`, to run in each cluster next to its workloads, `Hub`, or
  both. A Collector's `spec.role`, `Spoke` by default and immutable, says which manager deploys it: the spoke's
  manager, in the mode `Spoke`, or the hub's, in the mode `Hub`. Only that manager writes its status and its finalizer,
  and a Collector whose package doesn't declare the role that it names is `WrongRole`. A spoke role's stream writes
  into its cluster's spoke API server, and a hub role's into the hub API server. Operations run on the hub, so a
  collector with operations takes the role `Hub`.

### Permissions

- **vexplain grants a collector nothing.** One that reads the Kubernetes API needs a role, and whoever installs the
  collector binds it to its service account, `vexplain-collector-<name>`, in the namespace of its manager:
  `vexplain-system` for the role `Spoke`, and `vexplain-hub` for `Hub`. For the built-in collectors, the install
  does it.
- **Ship your collector as one file,** so that an admin can read what it may do before they apply it. This one is
  for the role `Spoke`, the default:

  ```yaml
  apiVersion: config.vexplain.bedag.ch/v1beta1
  kind: Collector
  metadata:
    name: hello
  spec:
    package: artifacts.example/collectors/hello:0.1.0
  ---
  apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRole
  metadata:
    name: vexplain-collector-hello
  rules:
  - apiGroups: [""]
    resources: [pods]
    verbs: [list, watch]
  ---
  apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata:
    name: vexplain-collector-hello
  roleRef:
    apiGroup: rbac.authorization.k8s.io
    kind: ClusterRole
    name: vexplain-collector-hello
  subjects:
  - kind: ServiceAccount
    name: vexplain-collector-hello
    namespace: vexplain-system
  ```

  For the role `Hub`, or where an install names its namespaces differently, the binding's `namespace` is another
  one. What the collector needs in its own namespace alone goes into a Role and a RoleBinding there. A collector
  that reads nothing of the Kubernetes API needs only the `Collector`.
- **Give it what it uses and no more.** Reads of workloads stay get, list and watch. A kind that it watches needs
  `list` and `watch`.
- **A collector can start before its role is bound.** So answer `GetInfo` and `GetCapabilities` before you read
  anything, and let a read that is refused fail that piece of work, never the collector. **A refused read must never
  look like nothing found:** in a `Watch`, send `initial_events_end` only once every list has succeeded, and end the
  stream with `UNAVAILABLE` otherwise.
- **Update with the whole file,** not with a new `package` alone, since the new version may need more.
  `kubectl delete -f` with the file removes the collector and its permissions. Deleting the `Collector` alone leaves
  the role and the binding. If a runtime config gives the collector another service account, bind the role to that
  one.

### The health check

**A collector's health check has to fail while it can't read its source,** because its role is gone, its token is
refused or the network is cut, for example, and after that until it has read everything again. Otherwise vexplain
takes its old records for current ones, and a pass that rests on them stands. vexplain can't tell whether your
collector does this.

- **A collector that watches Kubernetes objects** needs one line, before it makes its first client from `cfg`:

  ```go
  opts.CheckSource = kubeaccess.Check(cfg)
  ```

  `kubeaccess` is a package of [the SDK](#the-go-sdk). At each health check it reads one object of each kind that
  the collector's informers list and watch, and only its metadata. After a failure it also waits until they have
  read again. So watch only kinds that the cluster serves, and stop the informer of one that it no longer serves. One
  that goes on asking keeps the check failing.
- **For another source,** such as a repository, give `CheckSource` a function of your own. The simplest returns the
  error of the last read, and nil if that worked. Keep reading while it fails, on a timer or in the check itself:
  vexplain asks the collector for nothing then, so the last error would stay for good. It has 5 seconds. The error ends
  up in the Collector's status, so it must hold no password and no token.
- **A collector that reads only to answer a call can do without,** since that call then fails. Its earlier answers count
  until their maximum age, if they have one. The scanner is such a collector. It has a check all the same, which fails
  only when the API server refuses it the Jobs that it scans with: without the check, a missing role in its own
  namespace would show only in the error of each image, and the collector would stay Ready.
- **In another language,** answer `grpc.health.v1.Health/Check` with the status `UNAVAILABLE` and a message that
  says why.
- **vexplain asks every 30 seconds.** While the check fails, the Collector is `CollectorFailing` with that message,
  or `NoData` in the first two minutes after it was created or its manager started. vexplain opens no stream from it
  and asks it for nothing. Its last records count until its grace is over ([the heartbeat](#the-heartbeat)). From
  then on they are out of date, and the findings that rest on them are held open.
- **A collector that starts to read only when vexplain opens its stream passes the first check after each start of its
  pod,** also without its role, and fails the next one.

## The record

A record is the current state of one fact: one type, about one subject, from one collector. A newer record of the same
type, subject and source replaces it. Its fields keep the names of the standards that own them
([decision 0020](decisions/0020-records-keep-cloudevents-names.md),
[the design's section 6](design/collector-api.md#6-the-record)).

| Field | Is |
|---|---|
| `type` | The type, reverse-DNS and versioned, one that the collector declares, such as `ch.bedag.vexplain.presence.v1`. |
| `subject` | What the record is about, of one of the type's subject kinds: `group`, `kind`, `namespace` and `name`. |
| `resources` | The Kubernetes objects that the fact concerns, of the type's resource kinds, in the same shape: at most 4096. They are how a subject's results reach reports: an image's reach the workloads that run it. |
| `time` | When the collector observed the fact. Required, and where the type declares a maximum age, at most 5 minutes ahead of the clock of the vexplain that takes the record. |
| `coveragePercent` | How much of the subject the collector looked at, from 0 to 100, as the type defines it. |
| `data` | JSON, as the type's schema describes. |
| `dataContentEncoding` | `gzip` for compressed data, else absent. |
| `source` | The Collector that delivered the record. vexplain sets it, and refuses a record that sets it. |

On the hub, a reference also names its `cluster`. A collector that takes the hub role names the cluster of a
Kubernetes object in `subject` and `resources`, and a cluster's collector names none: the hub adds it to its copy.

- **Coverage** is the share of its subject that the collector could look at: for the scanner, the share of an image's
  executable files that its packages account for, on the platform where it is lowest; for config-secrets, the share
  of a ConfigMap's keys that it could read. Say in the type's schema what it counts. A type that lists findings states
  it, since a findings source without coverage counts as 0
  ([data plane, section 4.2](design/data-plane.md#42-findings)); a type whose facts have no partial form leaves it
  out. 100 is complete, below 100 incomplete, absent unknown.
- **"No" is a record** ([decision 0021](decisions/0021-no-is-an-answer.md)). A collector that looked and found nothing
  delivers a record that says so, such as an empty list of vulnerabilities: a missing record never means "no".
- **No secret values.** A record never carries the value of a secret or of an environment variable, nor a hash of it.
  A collector that looks at such values reports what it found about them, such as a key's name and the detector that
  matched.
- **A record is whole or refused,** never cut. vexplain refuses a record for one of these reasons, which the
  Collector's status counts:

  | Reason | The record |
  |---|---|
  | `UndeclaredType` | is of a type that the collector doesn't produce |
  | `UndeclaredSubjectKind` | is about a kind that isn't one of its type's subject kinds |
  | `UndeclaredResourceKind` | names a resource of a kind that isn't one of its type's resource kinds |
  | `SchemaViolation` | holds data that breaks its type's schema |
  | `Malformed` | has a subject without a kind or a name, no time, a time more than 5 minutes in the future where its type declares a maximum age, a coverage outside 0 to 100, more than 4096 resources, data that isn't a JSON object or doesn't decode, or, from a cluster's collector, a cluster |
  | `TooLarge` | is past one of the [limits](#limits) |
  | `SourceSet` | sets its source |

  In a stream, a refused record deletes the subject's earlier record of its type, so that the subject reads as
  missing evidence. An answer with a refused record is refused whole, as a failure.

### How vexplain stores a record

- **Its name** is the source, a dash, and the first 40 hex digits of the SHA-256 of the JSON of the type, the subject,
  the source and, on the hub, the cluster. Nobody chooses it, and the API servers refuse a record whose name or labels
  disagree with its fields.
- **Its labels** are `cluster.vexplain.bedag.ch/source` on a spoke. On the hub they are
  `fleet.vexplain.bedag.ch/source`, `fleet.vexplain.bedag.ch/cluster`, absent for what the hub produces, and
  `fleet.vexplain.bedag.ch/subject` and `fleet.vexplain.bedag.ch/type`: the first 40 hex digits of the SHA-256 of the
  subject's JSON, and of the type.
- **Its annotations:** every record carries `vexplain.bedag.ch/digest`, the SHA-256 of its type, subject, resources,
  coverage and data, never its time, so that a streamed record that comes again unchanged writes nothing, and an
  answer renewed unchanged runs no rule. Each record of an answer also carries `vexplain.bedag.ch/inputs`,
  `vexplain.bedag.ch/feeds` and `vexplain.bedag.ch/answer`: the digest of the inputs that it was asked with, the
  versions of the feeds that it was computed with, and the type and digest of each record of the answer, so that an
  answer of which a record went is asked again. When a feed says when it was built, the answer also carries
  `vexplain.bedag.ch/feeds-built`, when the oldest of them was built, which tells how old the answers in use are.
- **Data above 64 KiB is gzipped** into `binaryData`, with `dataContentEncoding: gzip`, also when a collector sent it
  plain. Rules always read the decoded JSON.

kubectl reads the records, by their source for instance:

```sh
kubectl get spokeevidences -l cluster.vexplain.bedag.ch/source=hello
```

The columns are the type, the subject, the source, the coverage and the age of the record's `time`. On the hub,
`hubevidences` adds the cluster. A small record shows its data as JSON, and a compressed one `binaryData`.

## Streams

A stream is the collector's `Watch`, for the role that its Collector's `spec.role` names, while its Collector is
Ready ([the design's section 7](design/collector-api.md#7-streams)).

```mermaid
sequenceDiagram
  participant V as vexplain
  participant C as collector
  V->>C: Watch(role, settings, context)
  C-->>V: ADDED, for each current record
  C-->>V: BOOKMARK with initial_events_end
  Note over V: deletes the collector's records that the initial events left out
  C-->>V: ADDED, MODIFIED and DELETED, as things change
  C-->>V: a feed change, when a feed of the collector's changed
  C-->>V: BOOKMARK, at least every 30 seconds
```

- **The events are Kubernetes watch events:** `ADDED` and `MODIFIED` carry a record, `DELETED` the type and subject
  of one that is gone, and `BOOKMARK` none.
- **A stream starts with the current state:** an `ADDED` for each current record, then a `BOOKMARK` with
  `initial_events_end`, as Kubernetes' watch-list marks the end of its initial events. vexplain writes each record as
  it comes. Once the initial events end, it deletes the collector's records that they left out, but its operations'
  answers, and the stream is live.
- **Every new stream starts over.** There is no resume: when a stream breaks, vexplain opens a new one after a second,
  twice as long after each break that follows and a minute at most, and its initial events set the state right. A
  change of the collector's version, capabilities or settings, or of the context, opens a new stream too.
- **A record that comes again unchanged writes nothing,** whatever its time, so a reconnect writes only what changed,
  and runs no rule for the rest. A streamed record's time is therefore when it last changed. A maximum age on a type
  that only a stream delivers makes its records missing once they have stayed unchanged that long: give a streamed
  type none, unless its records change within it. `spec.produces` refuses one for such a type, as `ProducesInvalid`.
- **A refused record** deletes the subject's earlier record of its type, and the stream goes on.
- **An item that vexplain doesn't know ends the stream,** or the change in it would be lost and the old record would
  stand. More types of events may follow, and more kinds of items beside an event and a feed change. A collector sends a
  later one only when vexplain's request asks for it, as a Kubernetes client asks for bookmarks.
- **Bookmarks say that the stream is alive:** a live stream sends one at least every 30 seconds.

### The heartbeat

- **A collector's heartbeat is in its Collector's status,** on its cluster: what the collector declares, under
  `capabilities` with the types' schemas, and under `streams` an entry for the role that `spec.role` names,
  with the stream's state, `None` for a collector that doesn't watch, `Starting`, `Live` or `Down`, since when, and its
  `renewTime`. `kubectl get collectors` shows the first entry's state and when it was renewed.
- **vexplain renews each entry every minute** while the stream is live and has sent a bookmark within the last minute,
  and while the collector doesn't watch. Otherwise the entry keeps its `renewTime`, and once that is older than the
  Collector's grace, the collector is unavailable, and the hub counts its records from that cluster as stale, as a
  record past its maximum age, until the entry is renewed. So a stream that stopped, a collector that died, or a
  cluster's vexplain that died while its API server kept serving can't keep a pass alive
  ([data plane, section 6.7](design/data-plane.md#67-a-collector-out-of-reach)).
- **The hub keeps a `CollectorHeartbeat` of each Collector of every cluster,** in the hub API server, named
  `<cluster>.<collector>` and labelled with its cluster and its role, `fleet.vexplain.bedag.ch/role`: the declaration,
  with the maximum ages after `spec.produces`, the grace, the feeds and the streams. The hub's manager writes those of
  its own Collectors of the role `Hub`, and each Ready `Spoke`'s set of workers those of its cluster's Collectors of the
  role `Spoke`. It writes one again at each change of the Collector's status, or within 10 minutes when the hub has lost
  it, and deletes it with the Collector, or with the `Spoke`. The hub's
  catalog reads the declarations there, so a collector without a stream, such as the scanner, has one too, renewed while
  it is Ready. `kubectl get collectorheartbeats` on the hub shows each one's streams, whether they are available, and
  when they were renewed.
- **The hub copies no record of a cluster before it holds the heartbeat of the record's collector** with its
  declaration, available or not. A record that no Collector stands behind, such as one written by hand, is never
  copied, and the hub counts the cluster's evidence as out of date until the record is deleted
  ([metrics](metrics.md#vexplainoutofdate)).

## Operations

An operation is what vexplain asks a collector to do for one subject, such as scanning an image
([the design's section 8](design/collector-api.md#8-operations)).

```mermaid
sequenceDiagram
  participant V as vexplain on the hub
  participant C as collector
  Note over V: a subject needs an answer:<br/>a new image, or a rule's key without a record
  V->>C: Invoke(operation, subject, inputs, settings, context)
  alt an answer, "no" included
    C-->>V: records
    V->>V: checks them, and writes them whole
  else a failure
    C-->>V: a gRPC status, such as UNAVAILABLE
    Note over V: stores nothing, and asks again later
  end
```

A collector that finds the licenses of the packages in each image that runs declares its operation so:

```go
collector.Operation{
	Name:     "licenses",
	Subject:  evidence.KindImage,
	Produces: []string{"com.example.licenses.v1alpha1"},
	Consumes: []collector.Consumed{{Type: evidence.TypePresence, OnChange: collector.OnChangeIgnore}},
	When:     collector.WhenEverySubject,
	Timeout:  time.Hour,
}
```

- **An operation declares** its name, the subject kind that it answers for, which is a subject kind of each type that
  it produces, the types that it produces, the types that it consumes as inputs, when vexplain asks it, and how long a
  call may take: 600 seconds when it declares no timeout, else from 1 second to an hour. That time is at most two
  thirds of the maximum age of each type that the operation produces, or its answer could be out of date when it
  arrives.
- **When it runs:**
  - `EverySubject`: for every subject of its kind that a stream record is about, such as every image that a cluster
    runs, as long as its answer isn't held whole: a record of it that went has it asked again;
  - `OnRequest`: only when asked, by the engine for a rule's key that has no fresh record
    ([data plane, section 6.2](design/data-plane.md#62-a-run)). The types that it produces need a maximum age, since
    its answers go when they reach it.
- **Inputs are records.** An ask waits until the subject has a fresh record of each type that the operation consumes,
  and vexplain sends them whole, each with its source and cluster: so the scanner learns from presence where an image
  runs and where to pull it from. `onChange: Ask`, the default, asks the operation again when an input changes, and
  `Ignore` doesn't.
- **The answer** is records about the subject, of the operation's types, one of each at most and one at least. It
  counts once the call ends without an error, and vexplain writes it whole or not at all, in place of the collector's
  earlier records of those types about the subject. Give each record the time that it was made, which the SDK
  requires: vexplain stores an answer that is stale on arrival, with a record older than two thirds of its maximum
  age, but counts the ask as failed, and asks again after its backoff.
- **A failure is the call's gRPC status,** with a message, as Google's API error model uses them: `UNAVAILABLE`,
  `DEADLINE_EXCEEDED`, `PERMISSION_DENIED`, `NOT_FOUND`, `FAILED_PRECONDITION` and the others. vexplain stores
  nothing, an earlier answer stays until its maximum age, and the findings that needed the record stay open, naming
  the status's message. It asks again after a minute, twice as long after each failure that follows and an hour at
  most. `RESOURCE_EXHAUSTED` also halves how many asks the collector gets at once, to one at least, and each answer
  raises that by one again.
- **Concurrency:** vexplain asks a collector at most `spec.maxConcurrentOperations` times at once, 4 when it sets none.
  A call's deadline is its operation's timeout, from when vexplain asks: a call that waits for a slot of the
  collector's own spends its timeout waiting.

### Keeping answers current

- **vexplain asks again before an answer ages out,** at two thirds of its maximum age, while something needs it: a
  stream record about its subject for an `EverySubject` answer, a run that reads it for an `OnRequest` one. The answer
  stays current while it is asked again, and never past its maximum age. A renewal of an unchanged answer runs no rule.
- **It asks again when something that the answer rests on changes:** an input that the operation consumes with `Ask`,
  or a feed of the collector ([schedules and feeds](#schedules-and-feeds)). After a restart, or a stream that was out
  of reach or missed a change, it compares the answers' stamps, `vexplain.bedag.ch/inputs` and
  `vexplain.bedag.ch/feeds`, and asks again exactly those whose inputs or feeds changed.
- **Give a type a maximum age if its answers rest on data that changes,** such as a vulnerability database. Without one,
  an answer that can't be renewed counts until a new one replaces it, and a pass that rests on it stays for as long.
- **An upgrade asks nothing again by itself.** A collector whose answers should be redone after a fix says so through a
  feed of its own, such as the version of its analysis.
- **Answers go when nothing needs them.** An `EverySubject` answer goes 24 hours after the last stream record about its
  subject went, so that a rollback within a day asks nothing again. An `OnRequest` answer goes when it reaches its
  maximum age, and the engine asks again if a run still needs it.
- **An answer counts while it is whole.** Each of its records names the others in `vexplain.bedag.ch/answer`, so an
  answer of which a record went, or which a write that broke off left mixed with an earlier one, is asked again: an
  `EverySubject` one while a stream record is about its subject, an `OnRequest` one at once. An answer that leaves out a
  type deletes the earlier record of it before it writes its own. To have an `EverySubject` operation, or an `OnRequest`
  one of two or more types, asked again about a subject, delete one of the collector's records of the operation's
  types about it on the hub.

## Schedules and feeds

- **Schedules** run work that isn't about one subject, such as refreshing a vulnerability database. A collector
  declares each with a name and a five-field cron expression in UTC, and an admin may replace the expression in
  `spec.triggers`. vexplain calls `Fire` at those times while the Collector is Ready, without catching up on times that
  passed, and once for each new value of the Collector's annotation `vexplain.bedag.ch/run-now`. `Fire` answers within
  10 seconds: start longer work in the background, which reports through the collector's records and feeds.
- **A feed** is data that a collector keeps of its own and updates, such as a vulnerability database. `GetInfo` lists
  each feed with its version and when it was built, and the Collector's status shows them.
- **A feed change asks again only what it can touch.** The collector says on its stream, after the initial events,
  that a feed has a new version, and may name the subjects that the change touches. vexplain asks again the answers of
  the collector's operations about those subjects, and every answer of them when the change names none. So a
  collector with feeds has a stream, even one that carries no records, as the vulnerabilities collector's does.
- **Each answer records the versions of the feeds** that it was computed with, so that after a restart vexplain asks
  again exactly the answers computed with an older version.

## Kinds, types and the catalog

What the collectors declare reaches the hub as their heartbeats, and becomes the catalog
([the design's section 11](design/collector-api.md#11-kinds-and-the-catalog)).

### Kinds

- **Kubernetes kinds are subjects as they are,** such as `ConfigMap` or `rbac.authorization.k8s.io/Role`.
- **A collector may introduce a kind** for a thing that isn't a Kubernetes object: its group and kind, its key, which
  says in words what names a subject of it, and its scope. `Fleet` is for subjects that are the same in every cluster,
  such as an image by its digest, and `Cluster` for one cluster's own. vexplain doesn't interpret the key: it groups
  evidence by it. On the hub, a subject that is a Kubernetes object, or of a kind of scope `Cluster`, names its
  cluster, and one of a kind of scope `Fleet` names none.
- **Two collectors may introduce the same kind, declared alike:** the same key and the same scope. Declared
  differently, the kind is in conflict: each Collector reports `Conflicted` with `TypeConflict`, and no playbook whose
  subject is the kind is Ready until the conflict ends. The built-in `vexplain.bedag.ch/Image` is the workloads
  collector's: its key is `digest of the image that runs`, and its scope `Fleet`. A collector that only reads images,
  as the scanner does, introduces nothing, with one exception, the next point.
- **A collector of the role `Spoke` introduces every kind that its records are about** and that isn't a Kubernetes
  object, also one that another collector introduces, declared alike. The hub copies a cluster's records once it holds
  their collector's heartbeat with its declaration, and doesn't wait for another collector's. Until it knows from some
  heartbeat of the cluster that a kind is `Fleet`-wide, it takes a subject of that kind for the cluster's own, and asks
  the operations about a subject that doesn't exist, whose answers stay for a day.

### Types

- **A type is named in reverse-DNS** by whoever defines it, with a version, such as `com.example.hello.v1alpha1`:
  `evidence.TypePattern` is the pattern, and `evidence.ValidType` checks a name against it.
- **The number at the end of the name counts the type's schemas.** It changes when a rule that reads the type would
  break. A new optional field or a text doesn't change it. A type of your own may start at `v1`.
- **Each type declares** its subject kinds, one or more when its facts take one shape about each, such as exposure
  about every kind of workload; its resource kinds; the JSON Schema 2020-12 of its data, without which it is read
  untyped; and its maximum age, 0 for current until replaced, else from a minute to 30 days in whole seconds. A type
  that rules read by key has one subject kind, since a key is a name that two kinds could each hold.
- **Say in the schema what each field means,** and what the coverage counts: rule authors look it up there. A schema
  stands alone, and refers to nothing outside itself.
- **The schema types the rules.** The Playbook controller type-checks a rule against it, so a misspelt field keeps the
  rule from compiling. A schema that doesn't convert to a CEL type is read untyped, without a word: one that doesn't
  read as an OpenAPI schema, such as with a numeric `exclusiveMinimum` or `exclusiveMaximum`, which OpenAPI holds as a
  boolean; one whose `$ref`s go round in a cycle, as a recursive schema's do; one with a `$ref` outside itself, or to a
  name that its `$defs` lacks; and one whose `$ref`s inline past 65536 values. Keep a type typed with `minimum` and
  `maximum`, and local `$defs` without cycles.
- **A `$ref` beside another keyword that its definition sets too,** such as `properties`, keeps the object's own
  keyword for the rules and drops the definition's: a rule that reads a field that only the definition names doesn't
  compile, while records are still checked against both. Put an object's properties in one place.
- **A field whose `enum` lists texts alone needs no `type`:** the rules read it as text. An `enum` that mixes texts with
  other values is not read, so give it a `type` or keep it texts.
- **A type without a schema, or with one that can't be read as a table,** has rows without its data: the hub can't
  select by `each`, `by`, `data.<path>` or `contains.<path>`, and can't tell which fields a model may not see. vexplain
  says so with a `Warning NoSchema` event on the Collector, whose note names each such type and the reason. It writes
  the event when the declaration changes, and one event names all the types, since Kubernetes merges events that differ
  by their note alone; a note past 1,024 bytes ends with how many types it leaves out. A schema that names the
  properties of an object, as a table does, makes the event go away at the next change of the declaration.

### Fields that an agent must not see

The triage plane shows an agent the records of a case, and some of what a record holds is no business of a model: the
labels and annotations that name a workload's owner, for one. A type marks such fields in its schema with
`x-vexplain-withheld: true`, a keyword of its own that JSON Schema ignores. `vexplain-mcp` leaves a marked field out of
everything that it shows the model, whatever the playbook asks for. The ledger keeps the marked fields, for people. The
rows of the fleet view leave them out too, unless the caller may `get` `evidencerows/withheld` by the type's name, which
`vexplain-hub-soc-reader` may for every type, and `vexplain-hub-dashboard-reader` for every built-in type but
config-secrets: a field that you mark in a built-in type stays visible to dashboards.

The built-in presence schema is the example. Its workloads list the labels that the owner attribution allows, and
marks the three fields that hold them:

```json
"$defs": {
  "workload": {
    "type": "object",
    "properties": {
      "labels": {
        "description": "The workload's labels that the owner attribution allows, and no others.",
        "x-vexplain-withheld": true,
        "type": "array",
        "items": { "$ref": "#/$defs/keyValue" }
      }
    }
  }
}
```

Its `workloads` property refers to `#/$defs/workload`, so the walk below finds `/workloads/*/labels`, and the same for
`namespaceLabels` and `namespaceAnnotations`. A model reads the rest of the record, such as the workloads' kinds, names
and pods, and sees no `labels` in them.

- **The mark is a field's own keyword, with the value `true`.** Any other value withholds the whole type, below.
- **The marks are found by a walk over the schema that the collector declares,** from its root. It follows `properties`,
  `patternProperties`, `additionalProperties`, `unevaluatedProperties`, `items`, `prefixItems`, `additionalItems`,
  `unevaluatedItems`, `contains`, `allOf`, `anyOf`, `oneOf`, `not`, `if`, `then`, `else` and `dependentSchemas`, and a
  `$ref` of the form `#/$defs/<name>` to a definition of the root's `$defs`, the one way that a schema refers to
  another place. A `$ref` beside other keywords applies both. A pointer such as `/workloads/*/labels` has `*` for
  every element of an array and every member of an object.
- **A type whose marks the walk can't place is withheld whole:** a model sees none of its data. That is the safe side,
  since a mark that nobody can place could be on anything. It happens when the schema doesn't read as JSON, or names a
  key twice in one object, with a mark or without, and when the schema marks a field and:
  - its root doesn't declare `"$schema": "https://json-schema.org/draft/2020-12/schema"`, exactly, the dialect whose
    references the walk resolves, or it holds `$schema`, or an `id` whose value is text, below the root, which an older
    dialect takes for a new base of the references under it;
  - holds a mark that the walk doesn't reach, such as one in a `$defs` entry that nothing refers to, in `default` or
    another annotation, or in a keyword that the walk doesn't follow, such as `dependencies`;
  - holds a `$ref` that isn't `#/$defs/<name>`, such as one to another file or to a deeper pointer, or one to a name that
    `$defs` lacks, or a `$ref` that goes round in a cycle;
  - holds `$dynamicRef`, `$recursiveRef`, or an `$id` below the root;
  - gives the keyword a value other than `true`;
  - marks the root itself, which would be the whole data;
  - marks more than 1024 fields, which references that fan out can reach.

  A schema without any mark withholds nothing, unless it isn't valid JSON or repeats a key in an object.
- **A record whose data repeats a key in an object is withheld whole,** whatever its type marks: a reader keeps one of
  the two values, so the other could pass unwithheld.
- **The marks of every declaration count,** fresh or stale, so a field stays withheld while any producer of the type
  marks it, and for a type that the SDK defines, such as presence, the SDK's own schema marks it too: a collector that
  declares the type without a schema doesn't lift the mark.
- **Mark every field that holds an owner's value, in your own types too.** A field that you forget to mark is shown to
  the model.

A mark binds what rules write as well, since their texts go to models:

- **A rule can't write a marked field** into its message, its properties, or an input's `key` or `keys`, and a
  playbook's `findings.key` can't name one. A playbook with such a rule doesn't compile: its `Ready` condition says
  `RuleInvalid`, with the rule, the expression and the field.
- **A rule may decide on one,** in its `condition`, its `outcomeExpression` and its `urgencyExpression`, and so may a
  playbook's match conditions, keys of evidence and validations. Where such an expression fails, the message says which
  one, and not why, since CEL's error can quote what it read. For a validation it also names a field that isn't there,
  and never what was read.
- **`map` with a condition takes a field out of entries that hold a marked one:**
  `presence.workloads.map(w, w.kind == 'Deployment', w.name)`. `filter` hands on whole entries, the marked field with
  them, so a text built on it is refused.
- **A new mark on a type that has shipped breaks the rules that write the field,** and their playbooks turn not Ready.
  Taking a mark away breaks nothing.

A bulky field that only rules and matchers read can be marked as a detail, with `x-vexplain-detail: true`. The
built-in SBOM schema marks each platform's Syft document so, which the vulnerabilities collector's matcher reads. The
hub keeps a detail, rules read it and `kubectl` shows it, but the triage plane reads the record without it: the agent
and the ledger get the SBOM's packages, and not its documents.

- **Mark a field as a detail** when it is large, when an agent needs it to judge no case, and when other fields of the
  record say what an agent needs of it, as the SBOM's packages do. A record that a case includes must fit the 4 MiB
  of a ledger entry without its details.
- **A detail is about size, never about secrecy.** The walk above finds the details too, but a detail mark that it
  can't place marks nothing, and the record stays whole. Mark an owner's value withheld, never as a detail.
- **A change inside a detail alone** changes nothing that a case reads, so it doesn't make an Assessment `Superseded`.

### How a schema becomes a table

The hub's API server shows each type as rows, `kubectl get evidencerows`, and it reads the type's schema to make the
columns. A schema needs nothing for that: every single value of a list of objects becomes a column, named by its path,
such as `packages.name`. An author who wants a better table adds three keywords to a field:

| On a field | Does |
|---|---|
| `title` | names the column, such as `CVE` for `vulnerabilityID` |
| `x-vexplain-wide: true` | shows the column with `-o wide` alone, and leaves the field out of the counts of other values, in JSON too |
| `x-vexplain-subject-name: true` | says that the field holds what people call the record's subject |

```json
"vulnerabilityID": { "title": "CVE", "type": "string" },
"epssDate":        { "title": "EPSS date", "x-vexplain-wide": true, "type": "string" }
```

- **A list of objects can be asked for with `each`,** and a list inside another one too. Its row has the values around
  it, so the row of a CVSS score has its vulnerability's values.
- **A single value shows by default,** and a list of plain values or a map with `-o wide`. A field that the reading
  can't follow, such as a `oneOf`, is one column that holds its JSON, shown by default.
- **Keep a table to nine columns by default.** kubectl prints the fields of the list and of every list that it lies in,
  the record's first, so count the whole chain and mark the rest wide.
- **Keep a title short,** 20 characters at most, as `Fixed in` is. A selector still takes the path:
  `data.vulnerabilities.fixTarget=1.2.3`.
- **Give each title once in a table.** Two columns with one title show their paths instead, and so does a title that
  the fixed columns have: `Name`, `Subject`, `Resources`, `State`, `Coverage` and `Age`. Capitals don't tell titles
  apart. Call a package's name `Package`, not `Name`.
- **A subject's name is a field that you mark, once in the record itself.** An image's key is its digest, so presence
  marks `references`, the image as its pods write it, and every row about the image starts with that text.
- **A change of titles, `x-vexplain-wide` or `x-vexplain-subject-name` makes no row again.** A change of a field's
  path or form does, as it does for every schema, and so does `x-vexplain-detail`, which takes a field out of the table.
- **The marks for models, `x-vexplain-withheld` and `x-vexplain-detail`,** are those above. A row leaves out a detail,
  and a withheld field unless the caller may read `evidencerows/withheld`.

The built-in types have titles in their schemas, and the built-in test refuses a title that is long, clashes or leaves
more than nine columns.

### The catalog

- **On the hub, vexplain gathers the declarations of every Collector** from the heartbeats in the hub API
  server, its `CollectorHeartbeat`s, which are every cluster's. The engine learns each type's subject kinds and
  maximum age from it, the Playbook controller type-checks the rules against its schemas, and the operations learn
  which operation answers a type for a kind, and when to ask it. A playbook needs a producer of its findings type to be
  Ready.
- **An unavailable collector keeps its types:** while its heartbeat is stale, the catalog answers a type or kind that
  no available collector declares from its last declaration. The playbooks that read them stay Ready, and its records
  count as stale, so their findings are held open. Its operations aren't asked, and its feeds don't count, until it is
  back. Deleting the Collector deletes its heartbeat, and only then does nothing produce its types.
- **A type has one producer:** the Collectors of one name, on whichever clusters they run, each cluster's records
  apart. A type that Collectors of two names declare is in conflict, alike or not: each reports `Conflicted` with
  `TypeConflict`, and no rule that reads the type compiles, nor any playbook whose findings type it is, until one of
  them goes.
- **One name's Collectors may declare a type differently** while a new version rolls out across clusters. The type has
  the union of their subject kinds and the shortest maximum age, and the schema that holds all that the others do types
  the rules: the newest one, as long as a version only adds to a type. The schemas are compared as the rules read them,
  with each `$ref` replaced by its definition, whatever the definition's name. `$schema`, `$id`, `$comment`, `title` and
  `description` don't count. While no schema holds the others, or one Collector declares none, the type reads untyped,
  and a rule that writes one of its values into a property may not compile. A record that lacks a field that a rule
  reads makes that rule error for it, never pass, unless the rule asks with `has()` or an optional field, and so says
  itself what a missing field means.

### Writing rules over a type

A Rule states what it concludes as CEL: `outcomeExpression` gives `Pass`, `Fail`, `Skip`, `Warn` or `''`, and
`propertiesExpression` gives a map of strings to strings.

- **`outcome` and `properties` are refused:** a Rule that sets one doesn't compile, and its playbooks aren't Ready until
  it moves. `outcome: Fail` becomes `outcomeExpression: "'Fail'"`, and a property `key` with its `valueExpression`
  becomes an entry of the map that `propertiesExpression` gives.
- **What a rule says has readers, an analyst and a model:** its message, its properties, and its `description`, which
  `find_cases` hands on for each rule that settled or rated a finding. Say there what the rule is for and what its
  steps mean. None of it is proof to an agent, and a field that its type
  [withholds](#fields-that-an-agent-must-not-see) can't be in it.
- **A map literal's values must share one type** in Kubernetes' CEL. Over an input whose type has no schema, a value
  read from evidence is dynamic, so it needs `string(...)` beside the literal strings. Inputs with a schema are typed.
- **A property key is 1 to 63 letters, digits, `-`, `_` or `.`,** starting and ending with a letter or digit. A key
  outside that, a value that isn't a string, or more than 32 entries fails the rule.
- **vexplain may add properties of its own.** It never uses a name with a dot, so give yours one, such as `vex.status`.
- **A warn that the engine holds open for missing or stale evidence** carries the property `missingEvidence`, with the
  type whose record is missing or stale. The key is the engine's: a rule's value for it is dropped or
  overwritten.
- **A subject that the engine couldn't judge, or only in part,** has a result of its own, without a finding, whose
  property `reason` says why in a word, as a Kubernetes condition does beside its message: `CoverageBelowMinimum`,
  `CoverageUnknown`, `SourceStale` or `LabelsUnknown` on a warn, and `FindingsStale`, `FindingsMissing`,
  `FindingsMalformed` or `PlaybookNotReady` on an error. More reasons may follow. A report or a dashboard can
  group by it. A site's rule may still write a property `reason` of its own, and a dashboard over all results then mixes
  both.
- **The row without a vulnerability is about the check itself:** `pass` means that enough of the image was checked. What
  was found is in the other rows.

### Giving an urgency

How soon somebody has to act on a finding is one of `Immediate`, `OutOfCycle`, `Scheduled` and `Defer`. A rule gives
it with `urgencyExpression`, either in the rule that settles the finding or in a note beside it, and the first rule of
the playbook that gives one decides. A rule that passes or skips a finding gives none, though a note may still rate it. A
finding of `Immediate` or `OutOfCycle` that doesn't pass or skip carries the label
`fleet.vexplain.bedag.ch/needs-action`.

- **A use case whose urgency rests on evidence ends with a rule that needs none,** where it can. A rule whose evidence
  is missing gives nothing, and the finding then has the urgency of the next rule, with the property
  `urgencyMissingEvidence` naming the type that was lacking. The sample's `urgency` assumes the worst this way.
- **A rule of the site's own in front** lowers what the site knows better. Where the reverse proxy publishes none of a
  workload's addresses, `urgency-not-published` reads the proxy's answers and gives `OutOfCycle` for an exploited
  vulnerability and `Scheduled` for any other. For one vulnerability on one workload, `urgency-shop-cve-2026-0001`
  names the vulnerability and the workload (`meta.exposure.subject`) in its condition and gives `OutOfCycle`. Both are
  in `docs/design/needs-action.md`, section 6. A rule has no end date: it counts until an admin takes it out.
- **A rule that opens a finding with `Warn` for one workload** lets a Verdict decide for the other workloads of the
  image too, since a Verdict holds for the image. For one workload alone, lower its step or skip the finding.
- **`urgency`, `urgencyRule` and `urgencyMissingEvidence` are the engine's.** A rule's value for them is dropped.

## Limits

| Limit | Is |
|---|---|
| Compression | The SDK gzips data above 64 KiB (`collector.CompressAbove`), and vexplain gzips plain data above it too. |
| A gRPC message | 50 MiB, both ways (`collector.MaxMessageSize`). |
| A record, after compression | 32 MiB on a spoke and 50 MiB on the hub (`collector.RecordLimit`). |
| Decoded data | 64 MiB (`collector.MaxDataBytes`): what one run of the engine can hold. |
| Resources of a record | 4096. |
| A live stream's bookmarks | At least every 30 seconds (`collector.BookmarkInterval`). vexplain renews a heartbeat every 60 seconds. |
| A Collector's grace | 300 seconds, or `spec.graceSeconds` from 120 to 3600. |
| Operations at once | 4, or `spec.maxConcurrentOperations` from 1 to 64. |
| An operation's timeout | 600 seconds when it declares none, else from 1 second to an hour (`collector.MaxTimeout`). At most two thirds of the maximum age of what it produces. |
| A type's maximum age | 0, current until replaced, or from a minute to 30 days. |
| A failed ask | Asked again after a minute, doubling to an hour. |
| A broken stream | Opened again after a second, doubling to a minute. |
| An answer | Asked again at two thirds of its maximum age. An `EverySubject` answer goes 24 hours after its subject's last stream record went. |
| `Fire` | Answers within 10 seconds. |

A record past a limit is refused, never cut, and its subject reads as missing evidence: no verdict, never a guess.

## The Go SDK

The Go SDK, `github.com/bedag/vexplain/sdk`, is a module of its own, so that a collector doesn't import the operator's
dependencies. It has version numbers of its own, and the promise of the API that it serves doesn't cover its Go code.

| Package | Holds |
|---|---|
| `sdk/collector` | `Serve`, which serves the API, and the declarations, the record and the interfaces below. |
| `sdk/evidence` | The built-in types: their names, their data as Go types, and their schemas (`evidence.Schema`), with `TypePattern`, `KindImage` and `WorkloadKinds`. |
| `sdk/conformance`, `sdk/cmd/vexplain-conformance` | The conformance kit and its command (below). |
| `sdk/scope`, `sdk/attribution`, `sdk/workloads` | What the built-in collectors share: which pods vexplain's scope analyses, the allowlists of owner attribution, and what a pod runs and who owns it. |
| `sdk/kubeaccess` | The [health check](#the-health-check) of a collector that watches Kubernetes objects. |
| `sdk/podtemplate`, `sdk/jobs` | The standard template of the pods that a collector creates itself, and a throwaway Job that prints one line, as the scanner's scans do. |

**You write what the collector does.** Every collector implements `collector.Collector`: `Info`, its name and version,
and `Capabilities`, what it declares. One that streams implements `Watcher`, one with operations `Invoker`, one with
schedules `Firer`, one with feeds `Feeder`, and one that checks its settings beyond their schema `SettingsValidator`.

```go
func (h *hello) Watch(ctx context.Context, req collector.WatchRequest, sink collector.Sink) error {
	// The current records first, each with Put, and then Synced, once.
	if err := sink.Put(collector.Record{Type: recordType, Subject: subject, Time: time.Now(), Data: data}); err != nil {
		return err
	}
	if err := sink.Synced(); err != nil {
		return err
	}
	// Then each change, with Put and Delete, until vexplain ends the stream. The SDK sends the bookmarks.
	<-ctx.Done()
	return ctx.Err()
}
```

`Invoke` returns the records of its answer, or an error made with `status.Error`, such as
`status.Error(codes.Unavailable, "the registry doesn't answer")`: any other error reaches vexplain as `UNKNOWN`.
`FeedChanged` on the sink says that a feed changed, after `Synced`.

**`collector.Serve(ctx, c, collector.OptionsFromEnv())` runs two servers:** the collector API and the gRPC health
service over mutual TLS on port 9443, and `/healthz`, `/readyz` and `/metrics` in plain HTTP on port 8081. vexplain's
deployer sets the environment that `OptionsFromEnv` reads, whose defaults are what it sets:

| Variable | Is | Default |
|---|---|---|
| `VEXPLAIN_LISTEN` | where the collector API is served | `:9443` |
| `VEXPLAIN_HEALTH_LISTEN` | where `/healthz`, `/readyz` and `/metrics` are served | `:8081` |
| `VEXPLAIN_TLS_DIR` | where `tls.crt`, `tls.key` and `ca.crt` are | `/run/vexplain/tls` |

The deployer also sets `VEXPLAIN_COLLECTOR_NAME` and `POD_NAMESPACE`, for the collector's own use. `/readyz` answers
503 until the TLS files load, and `Serve` loads them again when they change. When its context ends, `Serve` ends the
calls that run with `UNAVAILABLE`, so that a call cut short never looks complete.

**`Serve` holds the collector to the contract,** so that vexplain never gets what breaks it:

- it refuses to start a collector whose capabilities contradict themselves, as `CheckCapabilities` lists, or that
  doesn't implement what they declare;
- it checks the settings against their schema, and then with `ValidateSettings`, before every `Watch`, `Invoke` and
  `Fire`, and passes `{}` for no settings;
- it sends `ADDED`, `MODIFIED` and the bookmarks itself, and gzips data above 64 KiB;
- it checks each record as vexplain does, with `collector.Checker`. A stream that sends a record that the checker
  refuses, calls `Synced` twice or `FeedChanged` before `Synced` ends with `INTERNAL`. A record above the role's limit
  makes `Put` send `DELETED` for the record that the stream carries of its type and subject, so that the subject reads
  as missing, and return `ErrTooLarge`; the stream goes on;
- it checks an answer as a whole, and sends none of it when `Invoke` returns an error.

## The conformance kit

**The conformance kit drives a collector over gRPC, as vexplain does, and checks it against the contract,** as CSI's
`csi-sanity` does for storage drivers. Every built-in collector passes it, and so should yours, before vexplain runs
it. It asks under `v1beta1` alone.

```go
func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Target{
		Dial:            dialTheCollector,
		Settings:        json.RawMessage(`{"greeting": "Hello"}`),
		InvalidSettings: json.RawMessage(`{"greeting": ""}`),
		Context:         collector.Context{Cluster: "cluster-a"},
	})
}
```

`Run` reports each check as a subtest, named by its group and what it checks, such as
`Watch/spoke/reaches initial_events_end in time`. `RunWith` takes any `Reporter`, the part of `testing.T` that the kit
uses. The template's test serves its collector in the test's process, and dials it.

| `Target` | Is |
|---|---|
| `Dial` | Connects to the collector, wherever it runs. |
| `Settings` | Valid settings, sent with every call. |
| `InvalidSettings` | Settings that the collector must refuse. |
| `Context` | What vexplain tells the collector about its cluster. |
| `Invocations` | The operations to call, each with a subject and inputs: the kit calls operations only through them. |
| `Client` | A Kubernetes client of a cluster for tests, which turns on the presence check. |
| `BookmarkWithin` | How long the kit waits for a bookmark after the initial events: 45 seconds when it is 0. |

**It checks** that `GetInfo` has a name, a version and `v1beta1`, and every feed a name and a version; that
`collector.CapabilitiesOf` accepts the capabilities and the settings schema compiles; that the settings are accepted and
the invalid ones refused; that each `Watch`, for each role, starts with `ADDED` events, and changes of the records that
they carried, until `initial_events_end`, which comes within a minute, that every record passes the checker and, where
its type declares a maximum age, is dated at most 5 minutes ahead of the kit's clock, that a bookmark follows in time,
with no item before it that vexplain doesn't know, and that a second `Watch` starts over; that each invocation answers
with records that pass the same checks, about its subject and of the operation's types, or with a status other than OK;
and that `Fire` answers for each schedule within 10 seconds and refuses an undeclared one.

**The presence check.** A collector that produces presence must apply the scope and leave out vexplain's own pods,
and give the node and the platform of each pod that it lists, with the pod's workload among the record's resources.
The kit checks it against a cluster for tests, through `Target.Client`, such as envtest's or a local kind cluster's:
it creates nodes, namespaces and pods there, and deletes them when it is done. Never give it a cluster that anyone
uses. A collector that produces presence and gets no client fails the check.

**`vexplain-conformance` runs the kit against a collector at an address,** so that a collector in any language can be
checked:

```sh
go run github.com/bedag/vexplain/sdk/cmd/vexplain-conformance@<version> -address collector.example:9443 \
  -tls-dir ./tls -settings settings.json -invalid-settings invalid.json -invocations invocations.json
```

In this repository, `go run ./sdk/cmd/vexplain-conformance` runs it. `-tls-dir` holds `tls.crt`, `tls.key` and
`ca.crt`: the command presents the certificate to the collector and trusts the authority, and `-insecure` calls the
collector without TLS instead. `-settings` and `-invalid-settings` are files of JSON, and `-invocations` a file of a
JSON list of `{"operation", "subject", "inputs"}`, written as the API's `ObjectReference` and `Record` are in
protobuf's JSON mapping. It prints each check as `PASS` or `FAIL`, and exits with 1 when a check failed and 2 when it
can't run. It has no Kubernetes client, so against a collector that produces presence, its presence check fails: run
that check from Go, with a test cluster's client.

## Packaging

- **A package is an OCI image** of one collector. It runs as non-root, such as on distroless static, and vexplain runs
  it with a read-only root filesystem and no capabilities, so it writes nothing outside the volumes that its runtime
  config mounts.
- **Its version is what `GetInfo` reports,** which the Collector's status shows. A new version opens a new stream, and
  asks no operation again by itself.
- **A `CollectorRuntimeConfig` shapes the collector's Deployment,** such as its resources, its nodes or a proxy: its
  `deploymentTemplate` is merged onto vexplain's hardened defaults, on the container `collector`, and vexplain sets
  the contract's fields last: the image, the certificates, the ports and the environment above. A collector gets no
  proxy but its runtime config's. Write access to a `Collector` or a `CollectorRuntimeConfig` amounts to creating pods
  in vexplain's namespace, so it is only for people who are trusted with that namespace.
- **A collector may keep a small file of its own** on a volume that its runtime config mounts, for what the cluster no
  longer shows. It makes all its records from the cluster and that file, and sends them all when a stream opens, as
  any collector does. The records never wait for the file. The collector also starts with an empty volume, and fills it
  again from the cluster: what is lost is only what the cluster no longer shows. Beside the pod's labels, which the
  scope selects by, the file holds nothing that a record may not hold, so never the value of a Secret or of an
  environment variable.

## The built-in collectors

vexplain ships six collectors, in `collectors/`, each with a `Dockerfile` of its own
([the design's section 13](design/collector-api.md#13-the-first-collectors)).

| Collector | Role | Delivers | By |
|---|---|---|---|
| `workloads` | Spoke | `ch.bedag.vexplain.presence.v1` about each image that runs: its workloads | a stream |
| `network-reach` | Spoke | `ch.bedag.vexplain.exposure.v1` about each workload: how far it can be reached | a stream |
| `config-secrets` | Spoke | `ch.bedag.vexplain.config-secrets.v1` about each ConfigMap: the keys that look like credentials | a stream |
| `scanner` | Hub | `ch.bedag.vexplain.sbom.v1` and `ch.bedag.vexplain.scanner.image-contents.v1` about each image | the operation `scan`, `EverySubject` |
| `vulnerabilities` | Hub | `ch.bedag.vexplain.vulnerable-packages.v1` about each image | the operation `match`, `EverySubject` |
| `triage` | Hub | `ch.bedag.vexplain.triage.v1alpha1` about each subject of a playbook with a triage section: its triage cases | an operation `cases-<kind>` per subject kind, `EverySubject` |

`sdk/evidence` holds the data and the schemas of presence, sbom, vulnerable-packages and exposure; the types of
config-secrets, of the scanner's image contents and of triage are the collectors' own. The default install deploys all
six, a hub's install leaves out the three that read the cluster itself, and a spoke's install has only those three. The
install binds their permissions, with a file for each that reads the Kubernetes API in `config/rbac/spoke-collectors`
and `config/rbac/hub-collectors`. The scanner's permission on teams' pull secrets has a file of its own there, and its
binding is in `config/rbac/scanner-pull-secrets`, which `config/components/own-cluster` brings in. The vulnerabilities
collector reads nothing of the Kubernetes API. None of their stream types has a maximum age.

### workloads

- It introduces `vexplain.bedag.ch/Image`, keyed by the digest of the image that runs, with the scope `Fleet`, and
  delivers one presence record about each digest that runs in the scope: the repositories that it was pulled from, its
  `references` (the image as its pods write it, name and tag without the digest, sorted), and each workload that runs
  it, with its pods, their nodes and the platforms that the nodes' labels give, as `os/arch` without a variant, and the
  labels that the owner attribution allows.
- The resources of a record are the workloads, of the kinds that `evidence.WorkloadKinds` lists. A pod whose
  controller is of another kind is named itself.
- A record names 4096 resources at most, the SDK's limit. The record of an image that more workloads run names the
  first 4096 by kind, namespace and name, and the collector logs the cut; its data still lists every workload. The
  workloads past the cut get no results of the image in their reports.
- It keeps the last pod of each CronJob in a file on the claim `vexplain-collector-workloads-state`, so that the image
  of a CronJob stays between two runs. A finished pod that is older than the one it keeps doesn't count. A lost file
  fills again from the pods in the cluster and from every later run, so it needs no backup.
- **When its node dies,** the volume stays with the node until the node is back or its Node object is deleted. Until
  then the collector doesn't start elsewhere, and past the Collector's grace nothing that rests on presence passes in
  this cluster. A drain with volumes that are local to a node does the same until the node takes pods again.
  - If the node won't come back, delete its Node object.
  - To run the collector meanwhile without its file, take the reference to its runtime config out:

    ```sh
    kubectl patch collectors.config.vexplain.bedag.ch workloads --type=merge -p '{"spec":{"runtimeConfigRef":null}}'
    ```

    It then uses the runtime config `default`, and CronJobs without a pod have no findings until their next run. A tool
    that keeps the install as Git says puts the reference back, so there take it out in Git.
  - Once the node is back, apply the install again. For a node that won't come back, with a volume that isn't local to
    it, apply it once the Node object is deleted.
  - Where volumes are local to a node and the node won't come back, deleting the Node object frees nothing, and the
    install alone brings back the same claim. With the Node object deleted and the reference taken out, delete the claim,
    then apply the install again. The file fills again by itself.

    ```sh
    kubectl delete pvc -n vexplain-system vexplain-collector-workloads-state
    ```
- It takes no settings: what it reports follows the context's scope and owner attribution.

#### CronJobs

A CronJob keeps the findings of its image from its first run until it is deleted, also while none of its pods exist.
They are those of the image that ran last. What `config-secrets` finds stays on the ConfigMap, and is on the CronJob
only while a pod exists.

- **After a fix,** the findings go with the next run. To see it sooner, start one: `kubectl create job
  --from=cronjob/<name> <name>-now`. This really runs the job, such as a backup, a cleanup or a mailing, with all its
  effects. Or wait for the next run, which uses the new image.
- **A suspended CronJob keeps its findings.** They go with one run of a newer image, or when it is deleted.
- **A CronJob that never ran has no findings,** since nothing says which image its tag stands for. The gauge
  `vexplain_cronjobs_without_image` counts them, and the collector's log names them.

### network-reach

- It delivers exposure about each workload, of any of `evidence.WorkloadKinds`, with the workload as its one resource:
  whether something outside the cluster reaches it, through which entry points, how far its ingress policies let the
  rest of the cluster reach it and what set that, whether an exposed workload reaches it one hop away, and what the
  collector couldn't evaluate.
- It judges a CronJob by its pod template too, so its reach is known while no pod exists. A Service or a policy that
  selects a pod by a label that the Job controller adds, such as `job-name`, matches only while a pod exists. So does a
  Service without a selector whose EndpointSlices name the pod. A CronJob that is reached only that way counts as not
  reached between its runs, and its urgency can be lower then. A policy that selects by such a label alone never narrows
  the reach, since the template counts too. What an admission webhook adds to a pod, such as a label or a port, isn't in
  the template, so it too counts only while a pod exists. A way in that the template no longer opens counts until the
  pods of earlier runs are gone, finished ones too.
- An exposed CronJob counts as a way to other workloads between its runs too, for their `indirect`.
- It reads Kubernetes NetworkPolicies and Cilium's two policy kinds. Where another policy engine allows more, a
  workload's reach may be wider than reported: `unseen` names SIG Network's admin and cluster network policies and
  Calico's policies when the cluster serves them, and Antrea's are neither read nor named.
- Its settings say what counts as reachable from outside, by ingress class, Gateway, load balancer annotation, node
  port, host port and host network, and which peers the admin trusts. A setting that is left out counts everything of
  its kind as external, which errs towards urgency.

### config-secrets

- It delivers a record about each ConfigMap in the scope, which lists each key whose value matches a known credential
  format, by the IDs of the rules of gitleaks' default configuration that matched, or whose name alone looks like a
  credential's, with the workloads that read the key, each with its namespace, and how, through `env`, `envFrom` or a
  volume. Its resources are the ConfigMap and those workloads. Its coverage is the share of the ConfigMap's keys that it
  read: it doesn't read `binaryData`.
- It replaces each value by the IDs of the rules that matched as soon as it reads the value, and keeps no value.
- It decodes values as gitleaks' command does, to a depth of 5, and scans each key with its value, as `key=value`.
- A clean pass means that nothing was found, not that no credential is there: gitleaks' default rules miss some
  credentials, such as an encoded key whose base64 text holds no digit and none of `+/-_`.
- It takes no settings.
- Its use case, three Rules and a Playbook, lives beside it in `collectors/config-secrets/use-case`, outside the
  installs. An admin applies it on the hub:

  ```sh
  kubectl apply -k collectors/config-secrets/use-case
  ```

  The playbook judges each ConfigMap, and reports on it and on the workloads that read it: it fails a value of a known
  credential format, warns on a key's name alone, and passes a ConfigMap whose every key it read and found clean.

### scanner

- Its operation `scan` runs for every image that a presence record is about, with the image's presence as its input,
  whose changes it ignores, since an image's content never changes under its digest. It scans the image in a
  throwaway Job, over every platform that presence's pods run it on, and answers with an SBOM, the union of the
  platforms' packages, each with the platforms that it was found on, and the image contents that the scanner's own
  rules read.
- It pulls with the logins of a pod that runs the image on the hub's own cluster, and with those of `adminPullSecrets`.
  Without a pod that it may read, it tries up to four of the image's repositories, those of the hub's own cluster first
  ([private registries](remote-spokes.md#private-registries)).
- **A scan Job runs at most `scanTimeoutSeconds`:** 1800 by default, and 3300 at most, within the hour that vexplain
  gives a scan, `collector.MaxTimeout`. At most `maxConcurrentScans` Jobs run at once, 4 by default; keep the scanner
  Collector's `maxConcurrentOperations` at or below it, since a scan beyond them waits for a slot within its hour.
- **The SBOM names its platforms as presence's pods run them,** such as `linux/arm` for a manifest of `linux/arm/v7`,
  each with the digest of the manifest that it scanned, its coverage, and the reason of a failure when the platform
  couldn't be scanned. Each package names its platforms the same way. So a playbook can compare the SBOM's platforms
  with presence's.
- **The SBOM has no maximum age, and lists the platforms that it scanned:** those that ran the image at the scan. A
  platform that starts to run the image later isn't scanned until the SBOM goes, which it does 24 hours after the image
  stopped running everywhere, or when someone deletes its SBOM on the hub: the scan's answer is then no longer whole,
  and the image is scanned again over the platforms that run it. Deleting the scanner's records about the image, its
  SBOM and its image contents, does the same:

  ```sh
  kubectl delete hubevidences \
    -l fleet.vexplain.bedag.ch/source=scanner,fleet.vexplain.bedag.ch/subject=<label>
  ```

  where `<label>` is the `fleet.vexplain.bedag.ch/subject` label of the image's SBOM.
- **A playbook can guard against a platform that the SBOM didn't scan** by comparing the SBOM's platforms with those
  of presence's pods, with a rule such as this one, ahead of the rules that would pass:

  ```yaml
  apiVersion: config.vexplain.bedag.ch/v1beta1
  kind: Rule
  metadata:
    name: platform-not-scanned
  spec:
    description: The image runs on a platform that its SBOM didn't scan.
    inputs:
    - {name: sbom, type: ch.bedag.vexplain.sbom.v1}
    - {name: presence, type: ch.bedag.vexplain.presence.v1}
    condition: >-
      presence.workloads.exists(w, has(w.pods) && w.pods.exists(p, has(p.platform) &&
      !sbom.platforms.exists(s, s.platform == p.platform)))
    outcomeExpression: "'Warn'"
    messageExpression: "'the image runs on a platform that its SBOM did not scan'"
  ```

  A rule holds the findings open, and an image without findings still reads as checked: a playbook of its own, with
  the image as its one finding, reports those too.
- Its failures are statuses: `UNAVAILABLE` for a pull that failed, `PERMISSION_DENIED` when the registry took none of
  the logins, `NOT_FOUND`, `DEADLINE_EXCEEDED` for a Job past its time, and `FAILED_PRECONDITION` for an image that it
  can't scan as asked, such as one that no presence names a registry's repository for, or one too large for its
  workspace.
- Its settings say how the scan Jobs run: `maxConcurrentScans`, `scanTimeoutSeconds`, `workspaceMebibytes`,
  `registryMirrors`, `adminPullSecrets` and `scanPod`, the pods' template.

### vulnerabilities

- Its operation `match` runs for every image, with the image's SBOM as its input, and asks again when the SBOM
  changes. It matches each platform's packages against its vulnerability database, and answers with one record: the
  union of the platforms' vulnerable packages, with the SBOM's coverage.
- A vulnerability that Grype lists as known to be exploited carries `knownExploitedSince`, the earliest day that an
  entry names, such as `2026-10-27`, and none where no entry names a valid day. The sample's `vulnerability-facts` shows
  it as the property `known-exploited-since`. Until the collector runs a version that writes it, results have no day.
- Its database is its feed, `vulnerability-db`. Its schedule `database` updates it every six hours, and its stream
  carries no record and says when the database in use was replaced: vexplain then matches every image again. Without
  a database, `match` fails with `UNAVAILABLE`.
- **Its answers count for five days,** and an admin can shorten that with `spec.produces`. In normal running they never
  get that old, since a new database comes every day. An image whose match keeps failing, or whose SBOM is gone and
  can't be made again, becomes an `error` then. Its known findings stay, and those that a rule or a Verdict had passed
  are open again. The same happens to every image when the scanner is away for that long, since `match` needs an SBOM
  whose collector is alive.
- **An old database doesn't end an answer.** When no new one comes, as in a cluster without internet, each image is
  matched again on the old one before the five days are over, and its pass stays. Only the alert
  [VexplainVulnerabilitiesOld](metrics.md#vexplainvulnerabilitiesold) tells you.
- Its settings: `maxConcurrent`, how many images it matches at once, 2 by default; `databaseUpdates`, `Online` or
  `Offline`; and `seedDatabase`, a database to start from in a cluster without internet.

### triage

- It reads the hub's Playbooks and Assessments, with list and watch, and nothing else. For each subject kind of
  the playbooks with a `triage` section, its operation `cases-<kind>` answers about every subject of that kind with one
  record: the triage cases about the subject, of every playbook, and an empty list when there is none. The answers are
  current until replaced.
- Its feed, `assessments`, names the subject of each Assessment that changes, and vexplain asks that subject again. A
  new stream asks every subject again.
- While no playbook has a `triage` section, it declares no type. It stops when the subject kinds of those playbooks
  change, and its Deployment starts it again to declare the new ones.
- It has no settings. [How a decision reaches the reports](triage.md#how-a-decision-reaches-the-reports) says what a
  case holds, and how a playbook's triage rule reads it.

## Before you ship

- [ ] Each type is reverse-DNS and versioned, declares its subject kinds, and has a schema that stays typed and says
  what each field and the coverage mean.
- [ ] Each record has the time that it was observed, "no" is a record, and no record holds a secret value or a hash
  of one.
- [ ] A field that holds an owner's value is marked `x-vexplain-withheld`, so that an agent doesn't see it.
- [ ] A failure is a gRPC status with a message that says why.
- [ ] The settings have a schema that stands alone, and no setting is a secret.
- [ ] The role in its file gives what the collector uses, and no more.
- [ ] Its health check fails while it can't read its source.
- [ ] The conformance test passes, with invalid settings and an invocation of each operation.
- [ ] The image runs as non-root with a read-only root filesystem, and `GetInfo` reports its version.

## Where to go next

- The [template collector](../templates/collector) and its README.
- The [collector API's design](design/collector-api.md), and the [data plane](design/data-plane.md), for what rules
  read: sections [2, evidence](design/data-plane.md#2-evidence) and [3, rules](design/data-plane.md#3-rules).
- [Running the triage plane](triage.md), for what an agent reads of your records.
- The decision records [0019](decisions/0019-vexplain-writes-every-record.md),
  [0020](decisions/0020-records-keep-cloudevents-names.md) and [0021](decisions/0021-no-is-an-answer.md).
- The [glossary](../GLOSSARY.md).
