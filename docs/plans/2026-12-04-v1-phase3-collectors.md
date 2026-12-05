# V1 phase 3: collectors on the new contract — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Collectors deliver evidence on the contract `vexplain.collector.v1alpha2`: vexplain streams and asks them, checks and writes every record into the API servers, gathers the catalog from their heartbeats on the hub in place of the engine's stand-in, keeps operations' answers current, and the built-in collectors (workloads, the scanner, vulnerabilities, network-reach and the new secrets-in-configuration collector) run on it end to end on kind.

**Architecture:** The proto `v1alpha2` and the Go SDK (`sdk/collector`, `sdk/conformance`, `sdk/evidence`) define and serve the contract; the v1alpha1 SDK moves aside under `sdk/v1alpha1` so that every commit builds, and goes once the last collector has moved. In the manager, the deployer hands each Ready collector's declaration to the collector runtimes: in every mode the stream runtime (`internal/collector/streams`) writes the checked records (`internal/collector/records`) and each collector's heartbeat into its cluster's spoke API server, or into the hub API server for a hub collector. On the hub, the copier (`internal/controller/hub/copier`) copies its own cluster's evidence, the catalog (`internal/catalog`, no Kubernetes client) is gathered from the heartbeats and replaces the engine's stand-in, and the operations runtime (`internal/controller/hub/operations`) asks the collectors' operations: for every subject, for a rule's missing key, before an answer's maximum age, and when an input or a feed changes.

**Tech Stack:** Go 1.26.8; protobuf and gRPC with buf (`make proto`); controller-runtime v0.24.1; client-go workqueues and `k8s.io/utils/clock`; `k8s.io/apiserver` (registry, `rest.TableConvertor`, CEL `common` and `openapi` schemas) and kube-openapi's `spec.Schema`; santhosh-tekuri/jsonschema v6; gitleaks v8 in the secrets collector's module only; testify, Ginkgo/Gomega, envtest; kind with a local registry.

**Spec:** docs/design/collector-api.md (section 18 is the scope, section 19 left to the builder), docs/design/data-plane.md (sections 2, 3, 6.1 to 6.7, 9 and 10), docs/decisions/0019 to 0021, GLOSSARY.md. Builds on phases 1, 2, 4 and 5 as merged in `5915809`: the plans of phases 4 and 5 (docs/plans/2026-11-28-v1-phase4-engine.md, docs/plans/2026-11-28-v1-phase5-reports.md) are the contracts of the engine and the report builder.

## The owner's decisions on this plan

The owner reviewed the plan on 2026-12-04, chose subagent-driven execution, and decided three points that change the approved design; Task 1 writes them into it.

1. **A type declares one or more subject kinds (`subjects`).** network-reach's `exposure` is about Deployments, StatefulSets, DaemonSets and every other workload alike, which one subject kind couldn't reach. Each record's subject is of one of its type's kinds, and the engine binds a type's record to a resource of any of them; a type read by key has one subject kind, since a key is a name that two kinds could each hold (Tasks 1, 2, 7, 11, 17). It fits the triage plane's draft: a playbook's triage evidence, `{type, key?}`, targets the case's subject, of any of a type's kinds, or a key, which a type of one subject kind resolves to one subject; and its verdict collector's records, about whatever its playbooks judge, are one type of several kinds.
2. **A platform that starts running an image after its scan isn't scanned until the image's SBOM goes.** The scanner consumes presence with `onChange: Ignore`, as the design says, and a new platform is rare and deliberate. The SBOM has no maximum age, lists the platforms that it scanned, and is scanned again once deleted; docs/collectors.md says so, and that a playbook can guard by comparing the SBOM's platforms with presence (Tasks 15, 21).
3. **A type has one producer: the Collectors of one name, on whichever clusters they run.** With two, a missing key or subject would have two operations that could answer it, a rule author couldn't tell a type's producer, and the alike check across collectors would be brittle. A type that Collectors of two names declare is in conflict, alike or not: both report `TypeConflict`, and no rule that reads it compiles until one goes. The engine keeps judging several records of one type about a subject, since one collector on several clusters delivers one each. One producer's clusters may declare a type differently while a new version rolls out: the type then reads untyped, with the union of their subjects and resources and the smallest maximum age, until they agree again; a change that breaks a type's readers takes a new type version, as Kubernetes lets components of two versions run side by side during an upgrade and serves a new API version beside the old (Tasks 1, 11, 21).

## Scope and seams

- Phase 3 builds the collector API's section 18, steps 1 to 7, with the data plane's sections 6.1 (feeds, collectors out of reach), 6.2 step 3 (asking for a key), 6.5 (answers that nothing needs) and 6.7.
- **Remote spokes stay phase 6's.** The copier copies the hub's own cluster, under the name its OperatorConfig gives it. The catalog takes every heartbeat that the hub API server holds, whatever its cluster, so phase 6 adds copies and no code in the catalog. Operations run on the hub, and the scanner reads pods and their pull secrets only in its own cluster.
- **The triage plane (phase 7):** its `vexplain-mcp`, as the draft of its design has it, reads evidence with `query_evidence` and asks for more with `request_evidence`, never calling a collector. Phase 3 leaves room for both: the operations runtime's `Ask` takes a whole subject, so that `request_evidence` can ask about a case's subject of any kind, or about a key, as the engine does (Task 12), and `Why` says why an answer is missing; the hub's Evidence carries the labels `fleet.vexplain.bedag.ch/subject` and `fleet.vexplain.bedag.ch/type`, so that `query_evidence` lists a type's records about a subject by labels that the SQL store indexes (Task 6). How `vexplain-mcp` reaches the hub's runtime is phase 7's design. `internal/agent/profile`'s default profile still names `describe` and `fetch`; no binary runs it, and the triage plane's design replaces its tools.
- **Collectors outside the repository** (a reverse proxy's lookup, an RBAC review): nothing of theirs is planned. The SDK, the conformance command and docs/collectors.md serve them.
- **Rules and playbooks.** No install ships a playbook. The secrets collector's Rules and Playbook ship as YAML beside the collector, for an admin to apply; the e2e suite brings its own for the container CVEs.
- Hand-written evidence keeps working where it stands in for a collector: the e2e suite writes it into the API server of its cluster, with a stand-in heartbeat that declares its types (Tasks 10, 11).
- Nothing calls a model. Metrics beyond the SDK's request counter are phase 8's.

## Packages and their contracts

| Package | Responsibility | Contract |
|---|---|---|
| `sdk/api/collector/v1alpha2` | the generated contract | proto `vexplain.collector.v1alpha2` |
| `sdk/collector` | serves the contract | `Serve`; `Record`, `Ref`, `Input`; `Capabilities`, `CapabilitiesOf`, `Checker`; `Sink`, `Watcher`, `Invoker`, `Firer`, `Feeder` |
| `sdk/conformance`, `sdk/cmd/vexplain-conformance` | checks a collector over gRPC | `Run`, `RunWith`, the command |
| `sdk/evidence` | names and data of the built-in types | `TypePattern`, `TypeCollector`, `Presence`, `SBOM`, `VulnerablePackages`, `Exposure`, `Schema` |
| `internal/collector/records` | records as vexplain stores them | `ClusterEvidence`, `FleetEvidence`, `Data`, `Declaration`, `Heartbeat` |
| `internal/collector/streams` | streams and heartbeats, in every mode | `Runtime`, a `config.CollectorRuntime`; `Store`, `SpokeStore` |
| `internal/controller/config` | the deployer | hands `Declared` to each `CollectorRuntime`; the status of the declaration, refusals and conflicts |
| `internal/controller/hub/copier` | the hub's copy of its own cluster | `Copier` |
| `internal/catalog` | the catalog; no Kubernetes client | a `playbook.Catalog` with `Put`, `Delete`, `Tick`, `Generation`, `Conflict`, `Operations`, `Feeds` |
| `internal/controller/hub/operations` | operations on the hub | `Runtime`: `Observe`, `Ask`, `Why`, `Feed`; a `config.CollectorRuntime` |
| `internal/controller/hub` | the hub controller | owns the catalog; `NewStore`, the hub API server's `streams.Store` |

```mermaid
flowchart LR
  subgraph every[every mode]
    D[deployer] -->|Declared| S[streams]
    S -->|Watch| C1[stream collector]
    S -->|records, heartbeat| SA[(spoke API server)]
  end
  subgraph hub[the hub]
    CP[copier] -->|copies| HA[(hub API server)]
    HA --> H[hub controller]
    H -->|heartbeats| K[catalog]
    K --> E[engine]
    K --> O[operations]
    E -->|Ask| O
    O -->|Invoke| C2[operation collector]
    O -->|answers| HA
  end
  SA --> CP
  D -->|Declared| O
```

## Global Constraints

- Gate before every commit: `make manifests generate && make proto-check && make lint && make test && make test-postgres`; `make proto` first when a proto changed.
- Focused runs: `go test ./<pkg>/ -run … -v` once `make setup-envtest kustomize` has run; a collector's own module: `cd collectors/<name> && go test ./...`.
- Branch `feat/v1-phase3-collectors`, cut from `docs/collector-api`, which holds the design, the decisions and this plan; never `main`; the implementer pushes nothing.
- Commits: Conventional Commits, staged by path, no AI attribution and no `Co-authored-by`.
- Tests that need a cluster run on kind with `bin/kind-e2e.kubeconfig` (`make test-e2e`), never on another cluster. No test calls a model.
- The repository is public: fixtures use neutral names (`cluster-a`, `team-a`, `local`, `artifacts.example`), and Go comments state their reason and cite no decision number (`make lint`).
- No credential-like text in the repository: a test that needs a credential builds it at run time from random characters (`crypto/rand`).
- A secret's or an environment variable's value is never logged, stored, put into evidence, a status, an event or an error, nor a hash of it.
- Evidence is written with Create and Update, never server-side apply.
- Values left to the builder (collector API, section 19), as chosen here:
  - data is gzipped above 64 KiB (`collector.CompressAbove`); vexplain gzips plain data above it too;
  - a gRPC message holds up to 50 MiB, both ways (`collector.MaxMessageSize`);
  - a record holds up to 32 MiB for a spoke and 50 MiB for the hub, after compression (`collector.RecordLimit`);
  - data decodes to at most 64 MiB (`collector.MaxDataBytes`), what one engine run can hold in the manager;
  - a live stream sends a bookmark at least every 30 seconds (`collector.BookmarkInterval`), and vexplain renews a heartbeat every 60 seconds;
  - a Collector's grace is 300 seconds unless `spec.graceSeconds` sets one, from 120 to 3600;
  - vexplain asks a collector at most 4 times at once unless `spec.maxConcurrentOperations` sets it, from 1 to 64;
  - a failed ask is retried after 1 minute, doubling to 1 hour; a broken stream is opened again after 1 second, doubling to 1 minute;
  - an answer is asked again at two thirds of its maximum age; an `EverySubject` answer goes 24 hours after its subject's last stream record went;
  - an operation that declares no timeout gets 600 seconds; one declares from 1 second to 1 hour.
- Stored evidence: the name `<source>-<the first 40 hex digits of the SHA-256 of the JSON {"type", "subject", "source", "cluster"}>`, the cluster left out where absent; the labels `cluster.vexplain.bedag.ch/source`, and on the hub `fleet.vexplain.bedag.ch/source`, `fleet.vexplain.bedag.ch/cluster` (absent for what the hub produces), `fleet.vexplain.bedag.ch/subject` (the subject's `LabelValue`, as a Result's) and `fleet.vexplain.bedag.ch/type` (the first 40 hex digits of the SHA-256 of the type); the annotation `vexplain.bedag.ch/digest` on every record, and `vexplain.bedag.ch/inputs` and `vexplain.bedag.ch/feeds` on an answer.
- The reserved type `ch.bedag.vexplain.collector.v1alpha1` (`evidence.TypeCollector`) is vexplain's: no collector declares it. Its records' subject is `{group: config.vexplain.bedag.ch, kind: Collector, name: <the Collector>}`, and their source is the same Collector.
- A record whose source has no fresh heartbeat from its cluster counts as stale, as a stale record does (data plane, sections 4.2, 6.3, 6.4 and 6.7).
- A type has one producer: the Collectors of one name, on whichever clusters they run (the owner's decision 3).
- Boundaries: `internal/catalog` joins the depguard rule `the-engine-holds-no-kubernetes-client`, and `internal/collector/**` joins `every-mode-imports-no-hub-code`. The copier and the operations runtime are hub code.
- Roles: `manager-role` gains `cluster.vexplain.bedag.ch` `evidences` `get;list;watch;create;update;delete` (the stream runtime); `manager-hub` gains `fleet.vexplain.bedag.ch` `evidences` `create;update;delete` and `cluster.vexplain.bedag.ch` `evidences` `get;list;watch` (the copier, the operations, the hub's streams).

## Review Focus

The inputs most likely to bite that the tasks' own tests don't reach. Each has its test in the task named.

1. **A collector out of reach whose records stay:** its stream stopped, it died, or its cluster's vexplain died while the API server kept serving. Its records must stop settling findings once its grace has passed, and a record whose source has no heartbeat at all never settles one. Task 9, `TestAStreamThatStopsSendingBookmarksStopsTheHeartbeat`; Task 11, `TestRecordsOfACollectorWithoutAFreshHeartbeatDontSettle`; Task 20, the spec "a collector out of reach holds its findings open".
2. **Compressed data from a collector:** a gzip bomb, or a record past its store's limit after compression. Refused and counted, never cut, never decoded past 64 MiB, and the subject's earlier record of that type goes. Task 2, `TestRecordOfStopsDecodingAtTheCap`; Task 9, `TestARecordTooLargeForTheSpokeIsRefusedAndItsOldRecordGoes`.
3. **A reconnect, which sends every record again:** nothing that didn't change is written, on the spoke or on the hub, so that no run and no report follows. Task 9, `TestAReconnectWritesNothingThatDidntChange`; Task 10, `TestAnUnchangedRecordIsNotCopiedAgain`.
4. **An answer that fails, times out or breaks off midway:** nothing is stored, an earlier answer stays within its maximum age, and the finding names the status's message. Task 12, `TestAnAnswerCutShortStoresNothing` and `TestAFailureNamesItsStatusInTheFindings`.
5. **A restart of the hub:** exactly the answers whose inputs or feeds changed while it was down are asked again, never every answer. Task 13, `TestARestartAsksAgainOnlyTheAnswersWhoseInputsOrFeedsChanged`.

---

### Task 1: The v1alpha2 contract beside v1alpha1

The v1alpha1 SDK moves aside, so that the new SDK takes the canonical paths while every collector still builds on the old one until its own task moves it.

**Files:**
- Modify: `docs/design/collector-api.md` (sections 6 and 11), `docs/design/data-plane.md` (sections 2.3, 3 and 6.2), `docs/decisions/0002-evidence-subject-and-resources.md`, for the owner's decisions 1 and 3
- Move: `sdk/collector`, `sdk/conformance`, `sdk/evidence` and `sdk/subject` to `sdk/v1alpha1/collector`, `sdk/v1alpha1/conformance`, `sdk/v1alpha1/evidence` and `sdk/v1alpha1/subject`, and every import of them: `collectors/*`, `templates/collector`, `internal/collectorclient`, `internal/controller/config`, `internal/apiserver/openapi/openapi_test.go`, `sdk/api/collector/v1alpha1/collector_test.go`
- Create: `sdk/proto/vexplain/collector/v1alpha2/collector.proto`, `sdk/api/collector/v1alpha2/collector_test.go`
- Generated: `sdk/api/collector/v1alpha2/collector.pb.go`, `sdk/api/collector/v1alpha2/collector_grpc.pb.go`
- Test: `sdk/api/collector/v1alpha2/collector_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces: package `vexplain.collector.v1alpha2`, Go package `collectorv1alpha2` at `github.com/bedag/vexplain/sdk/api/collector/v1alpha2`. Field numbers start at 1 in the order given; enum values carry their enum's prefix, and the first of each is `…_UNSPECIFIED = 0`.

```proto
service Identity { GetInfo; GetCapabilities; ValidateSettings }             // unary, as in v1alpha1
service Evidence {
  rpc Watch(WatchRequest) returns (stream WatchResponse);
  rpc Invoke(InvokeRequest) returns (stream InvokeResponse);
  rpc Fire(FireRequest) returns (FireResponse);
}
enum Role { ROLE_SPOKE = 1; ROLE_HUB = 2; }
enum KindScope { KIND_SCOPE_FLEET = 1; KIND_SCOPE_CLUSTER = 2; }
enum When { WHEN_EVERY_SUBJECT = 1; WHEN_ON_REQUEST = 2; }
enum OnChange { ON_CHANGE_ASK = 1; ON_CHANGE_IGNORE = 2; }                 // unset reads as ASK
enum EventType { EVENT_TYPE_ADDED = 1; EVENT_TYPE_MODIFIED = 2; EVENT_TYPE_DELETED = 3; EVENT_TYPE_BOOKMARK = 4; }
message GroupKind { string group; string kind; }
message ObjectReference { string cluster; string group; string kind; string namespace; string name; }
message Record { string type; ObjectReference subject; repeated ObjectReference resources;
  google.protobuf.Timestamp time; optional int32 coverage_percent; bytes data; string data_content_encoding;
  string source; string cluster; }                       // source and cluster: vexplain sets them on inputs alone
message Feed { string name; string version; google.protobuf.Timestamp built_time; }
message GetInfoResponse { string name; string version; repeated string api_versions; repeated Feed feeds; }
message IntroducedKind { GroupKind kind; string key; KindScope scope; }
message EvidenceType { string type; repeated GroupKind subjects; repeated GroupKind resources; bytes schema; int64 max_age_seconds; }
message ConsumedType { string type; OnChange on_change; }
message Operation { string name; string description; GroupKind subject; repeated string produces;
  repeated ConsumedType consumes; When when; int64 timeout_seconds; }
message PolicyRule { … as v1alpha1 }   message Schedule { … as v1alpha1 }
message GetCapabilitiesResponse { repeated Role roles; repeated IntroducedKind kinds; repeated EvidenceType produces;
  bool watches; repeated Operation operations; bytes settings_schema; repeated PolicyRule permissions; repeated Schedule schedules; }
message Context { … as v1alpha1 }   ValidateSettingsRequest, ValidateSettingsResponse: as v1alpha1
message WatchRequest { Role role; bytes settings; Context context; }
message WatchResponse { oneof item { WatchEvent event = 1; FeedChange feed_change = 2; } }
message WatchEvent { EventType type; Record record; bool initial_events_end; }   // DELETED: record has type and subject alone
message FeedChange { Feed feed; repeated ObjectReference subjects; }            // no subjects: every subject
message InvokeRequest { string operation; ObjectReference subject; repeated Record inputs; bytes settings; Context context; }
message InvokeResponse { Record record = 1; }   // a failure is the call's gRPC status
message FireRequest { … as v1alpha1 }   message FireResponse {}
```

The proto's comments say what the design says of each part: the record keeps CloudEvents' attribute names, a stream works like a Kubernetes watch, an answer counts only once its stream ends without an error, `v1alpha2` makes no compatibility promise.

- [ ] **Step 1: Write the owner's decisions 1 and 3 into the design**

Decision 3: `collector-api.md`'s section 11 bullet "Several producers of one type" becomes "One producer per type": a type is produced by the Collectors of one name, on whichever clusters they run, each cluster's records apart; a type that Collectors of two names declare is in conflict, alike or not: each reports `TypeConflict`, and no rule that reads it compiles until the conflict ends. One name's Collectors may declare it differently while a new version rolls out across clusters: the type then reads untyped, with the union of their subjects and resources and the smallest maximum age, until they agree again, and a record that lacks a field a rule reads makes that rule error for it, never pass; a change that breaks a type's readers takes a new type version, as Kubernetes serves a new API version beside the old. `data-plane.md`'s section 3 bullet "When several collectors deliver one input" and section 4.2's "Several producers of the findings type" speak of several records, such as one collector's from several clusters; what they say of judging them stays.

Decision 1:

`collector-api.md`: section 6's `subject` row says "of one of its type's subject kinds"; section 11's bullet on types begins "for each type it produces, a collector declares its subject kinds, one or more when its facts take one shape about each, such as exposure about every kind of workload, …", and its bullet on the engine says "each type's subject kinds". `data-plane.md`: 2.3's YAML says `subjects: [vexplain.bedag.ch/Image]`; section 3's "Which record an input gets follows from its type's subject kind" and 6.2's step 3 say "subject kinds": a type binds the subject's record when the playbook's subject kind is among them, else the resource's when a report kind is, else the namespace's when `Namespace` is, else by its key, and a type read by key has one subject kind, since a key is a name that two kinds could each hold. Decision 0002, rewritten in place as records are until V1: "for each type it produces, its subject kinds, one or more when its records take one shape about each, and the Kubernetes kinds its records name".

- [ ] **Step 2: Move the v1alpha1 SDK aside**

`git mv` the four packages, rewrite their imports (`sed` over the Go files named above), `gofmt`, then the gate: everything passes unchanged. Commit:

```bash
git add -A sdk collectors templates internal docs/design
git commit -m "chore: move the v1alpha1 SDK aside for v1alpha2"
```

- [ ] **Step 3: Write the failing test**

`sdk/api/collector/v1alpha2/collector_test.go`, beside v1alpha1's test of the same shape:
- `TestServices`: `vexplain.collector.v1alpha2.Identity` has `GetInfo`, `GetCapabilities`, `ValidateSettings`, none streaming; `vexplain.collector.v1alpha2.Evidence` has `Watch` and `Invoke` streaming from the server, `Fire` unary.
- `TestTheRecordKeepsItsWireNames`: `Record`'s fields by number are `type` 1, `subject` 2, `resources` 3, `time` 4, `coverage_percent` 5 (with presence), `data` 6, `data_content_encoding` 7, `source` 8, `cluster` 9.
- `TestTheStreamSpeaksKubernetesWatch`: `EventType`'s values 1 to 4 are named `EVENT_TYPE_ADDED`, `_MODIFIED`, `_DELETED`, `_BOOKMARK`; `WatchResponse`'s oneof holds `event` and `feed_change`.

- [ ] **Step 4: Run it and see it fail**

Run: `cd sdk && go test ./api/collector/v1alpha2/ -v`
Expected: FAIL: the package doesn't exist.

- [ ] **Step 5: Write the proto and generate**

Run: `make proto`

- [ ] **Step 6: Run it and see it pass**

Run: `cd sdk && go test ./api/... -v && cd .. && make proto-check`
Expected: PASS, and `proto-check` finds sdk/api as generated.

- [ ] **Step 7: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add sdk/proto/vexplain/collector/v1alpha2 sdk/api/collector/v1alpha2
git commit -m "feat: add the collector API v1alpha2"
```

---

### Task 2: The SDK's declarations and records

**Files:**
- Create: `sdk/collector/identity.go`, `sdk/collector/records.go`, `sdk/collector/check.go`, `sdk/collector/server.go`, `sdk/evidence/evidence.go`, and their tests
- Copy unchanged from `sdk/v1alpha1/collector`: `settings.go`, `tls.go`, `health.go` and their tests
- Test: `sdk/collector/records_test.go`, `sdk/collector/check_test.go`, `sdk/collector/identity_test.go`, `sdk/collector/server_test.go`, `sdk/evidence/evidence_test.go`

**Interfaces:**
- Consumes: Task 1's `collectorv1alpha2`.
- Produces:

```go
package evidence // sdk/evidence: the names of evidence, and later the data of the built-in types
const TypePattern = `^[a-z0-9-]+(\.[a-z0-9-]+)+\.v[0-9]+((alpha|beta)[0-9]+)?$` // as v1alpha1's
func ValidType(s string) bool
const TypeCollector = "ch.bedag.vexplain.collector.v1alpha1" // vexplain's own: each Collector's declaration and heartbeat
```

```go
package collector // sdk/collector
const APIVersion = "v1alpha2"
const (
	CompressAbove  = 64 << 10 // Record.Proto gzips data above it
	MaxMessageSize = 50 << 20 // a gRPC message, both ways
	MaxDataBytes   = 64 << 20 // the most that data decodes to
)
func RecordLimit(r Role) int // a record's bytes after compression: 32 MiB for RoleSpoke, 50 MiB for RoleHub

type Ref struct{ Cluster, Group, Kind, Namespace, Name string }
func (r Ref) GroupKind() schema.GroupKind
type Record struct {
	Type            string
	Subject         Ref
	Resources       []Ref
	Time            time.Time
	CoveragePercent *int32 // nil: the type has no partial form
	Data            json.RawMessage
}
type Input struct { // an input of an operation, as vexplain holds it
	Record
	Source, Cluster string // Cluster: "" for what the hub produces
}
func (r Record) Proto() (*collectorv1alpha2.Record, error) // gzips Data above CompressAbove
func RecordOf(p *collectorv1alpha2.Record) (Record, error)  // decodes; refuses past MaxDataBytes and unknown encodings
func InputOf(p *collectorv1alpha2.Record) (Input, error)

type KindScope int   // KindScopeFleet, KindScopeCluster, the enum's numbers
type When int        // WhenEverySubject, WhenOnRequest
type OnChange int    // OnChangeAsk, OnChangeIgnore
type Kind struct {
	schema.GroupKind
	Key   string // what names a subject of the kind, such as "digest of the image that runs"
	Scope KindScope
}
type EvidenceType struct {
	Type      string
	Subjects  []schema.GroupKind
	Resources []schema.GroupKind
	Schema    []byte        // JSON Schema 2020-12; nil: read untyped
	MaxAge    time.Duration // 0: current until replaced
}
type Consumed struct {
	Type     string
	OnChange OnChange
}
type Operation struct {
	Name, Description string
	Subject           schema.GroupKind
	Produces          []string
	Consumes          []Consumed
	When              When
	Timeout           time.Duration // 0: 600 seconds
}
type Capabilities struct {
	Roles          []Role
	Kinds          []Kind
	Produces       []EvidenceType
	Watches        bool
	Operations     []Operation
	Schedules      []Schedule
	SettingsSchema []byte
	Permissions    []Permission
}
type Feed struct {
	Name, Version string
	BuiltTime     time.Time
}
type Feeder interface{ Feeds() []Feed } // replaces Sourcer; called at every GetInfo
// Role, Info, Schedule, Permission, Collector, SettingsValidator, Options and Serve: as v1alpha1's.
func CheckCapabilities(c Capabilities) error
func CapabilitiesOf(resp *collectorv1alpha2.GetCapabilitiesResponse) (Capabilities, error) // converts and checks
func (c Capabilities) Proto() *collectorv1alpha2.GetCapabilitiesResponse

// Refusal is why a record is refused; Reason is one of the Reason… constants.
type Refusal struct{ Reason, Message string }
func (r *Refusal) Error() string
const (
	ReasonUndeclaredType          = "UndeclaredType"
	ReasonUndeclaredSubjectKind   = "UndeclaredSubjectKind"
	ReasonUndeclaredResourceKind  = "UndeclaredResourceKind"
	ReasonSchemaViolation         = "SchemaViolation"
	ReasonMalformed               = "Malformed"
	ReasonTooLarge                = "TooLarge"
	ReasonSourceSet               = "SourceSet"
)
type Checker struct{ /* … */ }
func NewChecker(produces []EvidenceType) (*Checker, error) // compiles each schema once
func (c *Checker) Check(r Record) error                    // nil or a *Refusal
```

`CheckCapabilities` refuses, each with an error that names the part: a role other than `RoleSpoke` and `RoleHub`; operations without `RoleHub`, since operations run on the hub; a kind declared twice, or without a key, or without a scope; a type declared twice, off `TypePattern`, without subjects, equal to `evidence.TypeCollector`, with a schema that doesn't compile, or a maximum age that isn't 0 or from 1 minute to 30 days in whole seconds; an operation without a name, of a name declared twice, producing a type that the collector doesn't produce, of a subject kind that isn't a subject kind of each type it produces, `OnRequest` and producing a type of maximum age 0 (its answers would never go), with a timeout above 1 hour, or with an unset `When`; a schedule without a name or a cron expression.

`Checker.Check`, in this order, the first refusal wins: a type that the collector doesn't produce (`UndeclaredType`); a subject without a kind or a name, a zero time, a coverage outside 0 to 100, more than 4096 resources, or data that isn't a JSON object (`Malformed`); a subject kind that isn't among the type's subjects (`UndeclaredSubjectKind`); a resource kind that isn't among its resources (`UndeclaredResourceKind`); data that fails the schema (`SchemaViolation`, naming the JSON pointers of the first three violations and never a value). A message never repeats a value from the record.

`RecordOf` refuses an encoding other than `""` and `"gzip"`, and gzipped data that decodes past `MaxDataBytes`, as `Malformed` and `TooLarge`, reading at most `MaxDataBytes + 1` bytes; it refuses a set `source` as `SourceSet` (`InputOf` takes it). `Serve` registers the Identity service and the health service; the Evidence service answers `Unimplemented` until Tasks 3 and 4.

- [ ] **Step 1: Write the failing tests**

- `TestProtoGzipsDataAboveTheThreshold`: data of exactly 64 KiB stays plain, `data_content_encoding` empty; 64 KiB and one byte is gzipped with `"gzip"`; `RecordOf` gives back the same data both times.
- `TestRecordOfStopsDecodingAtTheCap` (Review Focus 2): the gzip of 65 MiB of `{"a":"` and spaces is refused with `ReasonTooLarge`, and a reader that counts shows that at most `MaxDataBytes + 1` decoded bytes were read.
- `TestRecordOfRefusesAnUnknownEncodingAndASource`: `"br"` is `Malformed`; a set `source` is `SourceSet`; `InputOf` keeps both `source` and `cluster`.
- `TestRecordLimitFollowsTheRole`: `RoleSpoke` 32 MiB, `RoleHub` 50 MiB.
- `TestCheckCapabilitiesRefuses`: a table of one change each to a valid declaration, for each refusal listed above, with the error's words.
- `TestCapabilitiesRoundTripTheWire`: a declaration with a kind, two types, an `EverySubject` and an `OnRequest` operation and a schedule survives `Proto` and `CapabilitiesOf`.
- `TestCheckRefuses`: a table over the `Checker` for each reason above, with the reason, and a message that holds none of the record's strings.
- `TestGetInfoSpeaksV1alpha2AndListsTheFeeds`: through `Serve` on bufconn, `api_versions` is `[v1alpha2]` and the `Feeder`'s feeds come with their built times.
- `TestServeRefusesCapabilitiesThatContradictThemselves`.
- `sdk/evidence`: `TestValidType`, as v1alpha1's.

- [ ] **Step 2: Run them and see them fail**

Run: `cd sdk && go test ./collector/ ./evidence/ -v`
Expected: FAIL: the build finds no `collector.Record`.

- [ ] **Step 3: Write the declarations, the records, the checker and the server's identity**

- [ ] **Step 4: Run them and see them pass**

Run: `cd sdk && go test -race ./collector/ ./evidence/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add sdk/collector sdk/evidence
git commit -m "feat: declare and check records in the v1alpha2 SDK"
```

---

### Task 3: Streams in the SDK

**Files:**
- Create: `sdk/collector/watch.go`, `sdk/collector/watch_test.go`
- Modify: `sdk/collector/server.go` (`Options.BookmarkInterval`)
- Test: `sdk/collector/watch_test.go`

**Interfaces:**
- Consumes: Task 2's `Record`, `Checker`, `RecordLimit`.
- Produces:

```go
const BookmarkInterval = 30 * time.Second // Options.BookmarkInterval, when 0
type WatchRequest struct {
	Role     Role
	Settings json.RawMessage // passed their checks; {} without any
	Context  Context
}
// Sink is where a Watch sends its stream. It is safe for concurrent use, and refuses every call once the Watch returned.
type Sink interface {
	Put(r Record) error                               // ADDED the first time the stream carries r's type and subject, MODIFIED after
	Delete(evidenceType string, subject Ref) error    // DELETED for a record that the stream carries; nothing otherwise
	Synced() error                                    // the initial events end: a BOOKMARK with initial_events_end, once
	FeedChanged(feed Feed, subjects ...Ref) error     // after Synced; no subjects: every subject
}
type Watcher interface {
	Watch(ctx context.Context, req WatchRequest, sink Sink) error
}
var ErrTooLarge = errors.New("the record is larger than vexplain takes") // Put's error; the stream goes on
```

How the sink works: `Put` checks the record with the `Checker` and refuses it with the `*Refusal`, which ends the stream with `Internal`, as a broken contract did in v1alpha1; a record above `RecordLimit(req.Role)` once encoded returns `ErrTooLarge` and the stream goes on, since one record mustn't stop the others. From `Synced` on, a goroutine of the stream sends a `BOOKMARK` every `BookmarkInterval` under the sink's lock. A second `Synced`, or `FeedChanged` before `Synced`, breaks the contract.

- [ ] **Step 1: Write the failing tests**

Over bufconn, with a `Watcher` that a test scripts:
- `TestTheSinkSendsAddedThenModified`: `Put(a)`, `Put(b)`, `Synced()`, `Put(a')`: the client reads `ADDED a`, `ADDED b`, `BOOKMARK` with `initial_events_end`, `MODIFIED a'`.
- `TestDeleteSendsDeletedForACarriedRecordAlone`: `Delete` of a record never put sends nothing; `Delete(a)` sends `DELETED` whose record holds `type` and `subject` alone; a later `Put(a)` is `ADDED` again.
- `TestBookmarksFollowSynced`: with `BookmarkInterval` 50 ms, no bookmark before `Synced`; after it, a bookmark without `initial_events_end` at least every 100 ms.
- `TestARecordAboveTheRolesLimitIsRefusedByPutAlone`: a spoke stream's `Put` of a record of 33 MiB of random base64 returns `ErrTooLarge`; the next `Put` reaches the client.
- `TestBreakingTheContractEndsTheStreamWithInternal`: a table: an undeclared type, a second `Synced`, `FeedChanged` before `Synced`.
- `TestEveryWatchStartsOver`: a second Watch gets `ADDED` for every record again.
- `TestAStoppingServerEndsTheStreamWithUnavailable`, as v1alpha1's.

- [ ] **Step 2: Run them and see them fail**

Run: `cd sdk && go test ./collector/ -run 'Sink|Delete|Bookmark|Role|Contract|Watch|Stopping' -v`
Expected: FAIL: the build finds no `collector.Sink`.

- [ ] **Step 3: Write the stream**

- [ ] **Step 4: Run them and see them pass**

Run: `cd sdk && go test -race ./collector/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add sdk/collector
git commit -m "feat: stream records like a Kubernetes watch in the SDK"
```

---

### Task 4: Operations and schedules in the SDK

**Files:**
- Create: `sdk/collector/invoke.go`, `sdk/collector/fire.go`, `sdk/collector/invoke_test.go`, `sdk/collector/fire_test.go`
- Test: `sdk/collector/invoke_test.go`, `sdk/collector/fire_test.go`

**Interfaces:**
- Consumes: Task 2's `Input`, `Record`, `Checker`.
- Produces:

```go
type InvokeRequest struct {
	Operation string
	Subject   Ref
	Inputs    []Input // the subject's current records of the types that the operation consumes
	Settings  json.RawMessage
	Context   Context
}
// Invoker answers with the subject's records, "no" included, or fails with a gRPC status, such as
// status.Error(codes.Unavailable, …). Any other error reaches vexplain as Unknown.
type Invoker interface {
	Invoke(ctx context.Context, req InvokeRequest) ([]Record, error)
}
// FireRequest and Firer: as v1alpha1's.
```

The server refuses, with `InvalidArgument` before the collector runs: an unknown operation (`Unimplemented`), settings that fail their checks, a subject that isn't of the operation's subject kind, an input whose type the operation doesn't consume or whose subject isn't the request's. It refuses the answer with `Internal`, and sends none of it: no record, a record about another subject, of a type that the operation doesn't produce, two records of one type, or a record that the `Checker` refuses. A record above `RecordLimit(RoleHub)` once encoded fails the call with `FAILED_PRECONDITION`, "a record of <type> is larger than vexplain takes", as the hub would refuse it. It sends an answer's records only once `Invoke` returned, so that a call that fails sends nothing.

- [ ] **Step 1: Write the failing tests**

- `TestInvokeGetsItsInputsAndAnswers`: an operation on `vexplain.bedag.ch/Image` that consumes presence gets the input with its `Source` and `Cluster`, and its two records reach the client.
- `TestAnAnswerMustBeWholeAndAboutItsSubject`: a table for each refusal of the answer above; the client gets `Internal` and no record, or `FAILED_PRECONDITION` for a record of 51 MiB of random base64.
- `TestAFailureIsTheStatusThatInvokeReturns`: `status.Error(codes.Unavailable, "the registry doesn't answer")` reaches the client with its code and message, and no record; a plain error reaches it as `Unknown`.
- `TestInvokeRefusesWhatTheOperationDoesntTake`: a table for each refusal before the collector runs.
- `TestFireRunsADeclaredSchedule` and `TestFireRefusesAnUndeclaredSchedule`, as v1alpha1's.
- `TestAStoppingServerAnswersUnavailable`, as v1alpha1's.

- [ ] **Step 2: Run them and see them fail**

Run: `cd sdk && go test ./collector/ -run 'Invoke|Answer|Failure|Fire|Stopping' -v`
Expected: FAIL: the build finds no `collector.Invoker`.

- [ ] **Step 3: Write Invoke and Fire**

- [ ] **Step 4: Run them and see them pass**

Run: `cd sdk && go test -race ./collector/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add sdk/collector
git commit -m "feat: answer operations with records or a gRPC status in the SDK"
```

---

### Task 5: The conformance kit, its command and the template

**Files:**
- Create: `sdk/conformance/conformance.go`, `sdk/conformance/ceilings.go` (v1alpha1's, on the new `collector.Permission`), `sdk/conformance/export_test.go`, `sdk/conformance/conformance_test.go`, `sdk/conformance/ceilings_test.go`, `sdk/cmd/vexplain-conformance/main.go`, `sdk/cmd/vexplain-conformance/main_test.go`
- Modify: `templates/collector/collector.go`, `templates/collector/collector_test.go`, `templates/collector/main.go`, `templates/collector/README.md`
- Test: `sdk/conformance/conformance_test.go`, `sdk/cmd/vexplain-conformance/main_test.go`, `templates/collector/collector_test.go`

**Interfaces:**
- Consumes: Tasks 2 to 4.
- Produces:

```go
package conformance
type Target struct {
	Dial            func(ctx context.Context) (*grpc.ClientConn, error)
	Settings        json.RawMessage
	InvalidSettings json.RawMessage
	Context         collector.Context
	Invocations     []Invocation
	Client          client.Client // turns on the presence check (Task 14)
	BookmarkWithin  time.Duration // how long the suite waits for a bookmark after the initial events; 0: 45 seconds
}
type Invocation struct {
	Operation string
	Subject   collector.Ref
	Inputs    []collector.Input
}
func Run(t *testing.T, target Target)
func RunWith(r Reporter, target Target) // Reporter as v1alpha1's
```

The command `vexplain-conformance` runs `RunWith` against a collector at `-address`, with `-tls-dir` holding `tls.crt`, `tls.key` and `ca.crt` as a collector's own directory does, or `-insecure`, and `-settings`, `-invalid-settings` and `-invocations` as files of JSON, the last a list of `{"operation", "subject", "inputs"}` in the proto's JSON names. It prints each check as `PASS` or `FAIL` with its name and message, and exits 1 when one failed.

The suite's checks, v1alpha1's on the new contract: `GetInfo` has a name, a version and `v1alpha2`, and named and versioned feeds; `CapabilitiesOf` accepts the declaration; the settings; for a collector that watches, each role's Watch sends only `ADDED` (and `MODIFIED` and `DELETED` of what it carried) before a `BOOKMARK` with `initial_events_end` within a minute, every record passes the `Checker`, a bookmark follows within `BookmarkWithin`, and a second Watch starts over; each invocation answers with records that pass the `Checker`, are about its subject and of types the operation produces, or with a status other than `OK`; the schedules' `Fire` within 10 seconds, and `InvalidArgument` for an undeclared one. The presence check comes back with presence in Task 14.

- [ ] **Step 1: Write the failing tests**

- `conformance_test.go`: a conforming collector passes every check; a table of collectors that each break one rule fails exactly the check named: no `v1alpha2` in `GetInfo`; no `initial_events_end` within the time; a record of an undeclared type; data that fails the schema; no bookmark within `BookmarkWithin` (served with the SDK's bookmarks stopped); an answer about another subject; a `Fire` that takes 11 seconds.
- `main_test.go`, `TestTheCommandPassesAConformingCollectorAndFailsABrokenOne`: `run([]string{"-address", addr, "-insecure"}, &out)` against an in-process collector returns 0 and prints `PASS GetInfo/…`; against one without `v1alpha2` it returns 1 and prints the `FAIL` line.
- The template's `TestConformance` passes with the ported collector, which streams one record of its own type `com.example.hello.v1alpha1` about a `Namespace` and has no operation.

- [ ] **Step 2: Run them and see them fail**

Run: `cd sdk && go test ./conformance/ ./cmd/... -v && cd ../templates/collector && go test ./... -v`
Expected: FAIL: the build finds no `conformance.Target` of the new SDK.

- [ ] **Step 3: Write the suite, the command and the template**

- [ ] **Step 4: Run them and see them pass**

Run: `cd sdk && go test -race ./conformance/ ./cmd/... -v && cd ../templates/collector && go test ./... -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add sdk/conformance sdk/cmd templates/collector
git commit -m "feat: check collectors against v1alpha2, also from a command"
```

---

### Task 6: The record in the API servers

**Files:**
- Modify: `api/cluster/v1alpha1/evidence_types.go`, `api/fleet/v1alpha1/evidence_types.go`, their `types_test.go`; `internal/apiserver/registry/registry.go`, `internal/apiserver/registry/registry_test.go`; `internal/apiserver/cluster/kinds.go`, `internal/apiserver/fleet/kinds.go`, their `kinds_test.go`; `internal/apiserver/openapi/openapi_test.go`; `internal/controller/hub/bodies.go`, `internal/controller/hub/bodies_test.go`; every fixture that writes an Evidence of either group: `internal/apiserver/server/server_test.go`, `internal/apiserver/storage/storage_test.go`, `internal/controller/hub/hub_test.go`, `test/e2e/apiservers_test.go`, `test/e2e/engine_test.go`, `test/e2e/reports_test.go`
- Create: `internal/apiserver/registry/table.go`, `internal/collector/records/data.go`, `internal/collector/records/data_test.go`
- Generated: `api/cluster/v1alpha1/zz_generated.deepcopy.go`, `api/fleet/v1alpha1/zz_generated.deepcopy.go`, `internal/apiserver/openapi/zz_generated.openapi.go`
- Test: the `types_test.go` and `kinds_test.go` of both groups, `registry_test.go`, `openapi_test.go`, `bodies_test.go`, `data_test.go`, `test/e2e/apiservers_test.go`

**Interfaces:**
- Consumes: phase 2's `registry.Kind`, `registry.Validate`; `collector.MaxDataBytes`.
- Produces, in both `api/cluster/v1alpha1` and `api/fleet/v1alpha1`:

```go
// DataContentEncoding says how binaryData holds a record's data, as HTTP's Content-Encoding says it. Open enum.
type DataContentEncoding string
const DataContentEncodingGzip DataContentEncoding = "gzip"
// Evidence gains, after data:
//   DataContentEncoding *DataContentEncoding `json:"dataContentEncoding,omitempty"` // +optional; +k8s:validation:enum
//   BinaryData []byte `json:"binaryData,omitempty"`                              // +optional; data, gzipped
// data becomes +optional: a record holds data or binaryData, never both.
// source gains +k8s:validation:pattern="^[a-z0-9]([-a-z0-9]*[a-z0-9])?$": a Collector's name, a DNS label.
const LabelSource = "cluster.vexplain.bedag.ch/source" // fleet: "fleet.vexplain.bedag.ch/source"; LabelCluster as it is
// cluster group:
func EvidenceName(evidenceType string, subject ObjectRef, source string) string
// fleet group; cluster nil for what the hub produces:
func EvidenceName(evidenceType string, subject ObjectRef, source string, cluster *string) string
const LabelType = "fleet.vexplain.bedag.ch/type" // fleet group; LabelSubject as a Result's
func TypeLabelValue(evidenceType string) string   // the first 40 hex digits of the SHA-256 of the type
// DerivedLabels: the source; on the hub also the cluster where it is set, the subject's LabelValue and the type's.
func (e Evidence) DerivedLabels() map[string]string
func (e *Evidence) Identify() // sets the name and the derived labels from the fields
```

The hub's labels of subject and type let a reader that isn't the engine, such as the triage plane's `query_evidence`, list a type's records about a subject, or about a key, through the SQL store's label index, without reading every record.

```go
package registry
// Column is a column of a kind's table, after its name.
type Column struct {
	Definition metav1.TableColumnDefinition
	Cell       func(obj runtime.Object, now time.Time) any // nil: <none>
}
// Kind gains Columns []Column; nil keeps the default table.
```

```go
package records // internal/collector/records
// Data returns the JSON of a stored record's data: data as it is, or binaryData gunzipped, at most collector.MaxDataBytes.
// encoding is the record's dataContentEncoding, "" when absent.
func Data(data runtime.RawExtension, binaryData []byte, encoding string) ([]byte, error)
```

The name hashes the JSON of `struct{Type string "type"; Subject ObjectRef "subject"; Source string "source"; Cluster *string "cluster,omitempty"}`, as `ResultName` hashes a result's. The servers' invariants, in both groups: exactly one of `data` and `binaryData` (both: Forbidden at `binaryData`; neither: Required at `data`); `binaryData` exactly with `dataContentEncoding: gzip` (Required, or Forbidden, at `dataContentEncoding`); the name is `EvidenceName` of the fields (Invalid at `metadata.name`, "must be <the name>, as the record's type, subject, source and cluster give it"); each derived label is present with its value (Required or Invalid, as for a Result), other labels free. The hub's invariant on clusters loosens for what the hub produces: a record without a cluster may name any cluster in its subject and resources, as a hub collector's records about Kubernetes objects do (collector API, section 4); a record with a cluster still names no other. The servers never decode `binaryData`; the stand-in for the OpenAPI validation leaves it out, as it leaves out `data`, and the bound test exempts it, with the reason that the request limit bounds it.

The tables of `evidences`: Name, Type, Subject, Source, Coverage, Age, with Cluster after Source on the hub. Subject is written `Kind.group/namespace/name`, without the group or the namespace where the subject has none, as a report's rows write it; Coverage is `<n>%`, nil without one; Age is `duration.HumanDuration(now − time)`. Reports keep the default table.

The hub's `bodies.Record` decodes through `records.Data`; `Envelope` reads neither field.

- [ ] **Step 1: Write the failing tests**

- `types_test.go`, `TestEvidenceNameIsAStableDigestOfItsIdentity`: presence (`ch.bedag.vexplain.presence.v1alpha1`) about `{group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11"}` from `workloads` is `workloads-fe72dfbdee4b4a63c548c1f8ba58bad2ba917ce1` in the cluster group and, from cluster `local`, `workloads-dcb1d4897f0dc1063f70dffdfab3ea157206eb15` in the fleet group; from `cluster-b`, `workloads-7781d24c42a83974ccf5de2dad6593fc271c92fb`; each passes `validation.IsDNS1123Subdomain` with a source of 63 characters. `TestTheHubsLabelsNameSourceClusterSubjectAndType`: that record of `local` is labelled `fleet.vexplain.bedag.ch/source: workloads`, `/cluster: local`, `/subject: 5284d4bcb9029d3664c1c7977a51496609b8725a` and `/type: bb318cc7bf9dd0c3c21a98d3cddf86f806750c6d`; the hub's own record of it has no cluster label.
- `kinds_test.go` of both groups: `TestEvidenceHoldsDataOrBinaryData`, a table of the five cases above through `registry.Validate`; `TestEvidenceIsNamedAndLabelledByItsFields` (a wrong name, a missing label, a label of another value, and an extra label that passes); `TestASourceIsADNSLabel` (`E2E` and `a_b` fail). The hub's: `TestWhatTheHubProducesMayNameAnyCluster` (a record without a cluster about a Deployment of `cluster-a` passes; one of `cluster-b` about it still fails).
- `registry_test.go`, `TestTheEvidenceTableShowsItsColumns`: an Evidence about the image with coverage 100 and a time 5 minutes old gives the cells `Image.vexplain.bedag.ch/sha256:aa11`, `workloads`, `100%`, `5m`, and on the hub `local`; one without coverage gives nil; a list gives a row per item; a report's table keeps the default columns.
- `openapi_test.go`: `evidenceRequired` loses `data`; the bound test passes with `binaryData` exempt.
- `data_test.go`, `TestDataReadsBothForms`: plain data comes back as it is; the gzip of `{"a":1}` in `binaryData` gives `{"a":1}`; an encoding other than gzip, and gzip past the cap, are errors.
- `bodies_test.go`, `TestRecordDecodesGzippedData`: a record whose `binaryData` is the gzip of `{"a":1}` reads as `map[a:1]`; `Envelope` leaves `Data` nil.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./api/... ./internal/apiserver/... ./internal/collector/... ./internal/controller/hub/ -run 'Evidence|Data|Source|Table|Bound|Required' -v`
Expected: FAIL: the build finds no `EvidenceName`.

- [ ] **Step 3: Write the types, the invariants, the table and the decoding; move every fixture onto `Identify`**

`make manifests generate`.

- [ ] **Step 4: Run them, and the suite on kind**

Run: `go test ./api/... ./internal/apiserver/... ./internal/collector/... ./internal/controller/hub/ -v && make test-e2e`
Expected: PASS, every spec of phases 1, 2, 4 and 5, and two new ones in `apiservers_test.go`: `It("shows each record's type, subject, source, coverage and age, and on the hub its cluster")`, which reads `kubectl get evidences.fleet.vexplain.bedag.ch <name>` and finds the header `NAME TYPE SUBJECT SOURCE CLUSTER COVERAGE AGE` and the record's cells; and `It("refuses a record whose fields don't give its name")`.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add api internal/apiserver internal/collector internal/controller/hub test/e2e
git commit -m "feat: name, label and compress records in the API servers, with columns for kubectl"
```

---

### Task 7: The Collector on v1alpha2, without MCP

**Files:**
- Modify: `api/config/v1alpha1/collector_types.go`, `api/config/v1alpha1/common_types.go` (reasons and condition types); `internal/controller/config/collector_controller.go`, `collector_answers.go`, `collector_schedules.go`, `export_test.go`, `collector_fixtures_test.go`, `collector_controller_test.go`, `collector_api_test.go`, `collector_schedules_test.go`, `kstatus_test.go`, `typepattern_api_test.go`; `internal/collectorclient/pool.go`, `fire.go`, `context.go` and their tests; `internal/setup/setup.go`, `internal/setup/setup_test.go`; `config/samples/config_v1alpha1_collector.yaml`, `config/samples/config_v1alpha1_collector_scanner.yaml`, `config/samples/kustomization.yaml`
- Create: `internal/collector/records/declared.go`
- Delete: `internal/collectorclient/mcp.go`, `internal/collectorclient/mcp_test.go`, `internal/collectorclient/mcptest/`, `internal/controller/config/collector_mcp_test.go`, `config/samples/config_v1alpha1_collector_mcp.yaml`
- Generated: `api/config/v1alpha1/zz_generated.deepcopy.go`, `config/crd/bases/config.vexplain.bedag.ch_collectors.yaml`, `config/rbac/role.yaml`
- Test: `collector_controller_test.go`, `collector_api_test.go`, `kstatus_test.go`, `internal/collectorclient/pool_test.go`

**Interfaces:**
- Consumes: Task 2's `collector.Capabilities`, `CapabilitiesOf`, `Feed`; Task 1's proto.
- Produces, in `api/config/v1alpha1`:

```go
// CollectorSpec: mcp goes, with CollectorMCP, MCPHeaders, MCPHeadersLabel and its CEL rules.
//   Package string `json:"package,omitempty"`                     // +required, 1–512
//   GraceSeconds *int32 `json:"graceSeconds,omitempty"`           // +optional, 120–3600; absent: 300
//   MaxConcurrentOperations *int32 `json:"maxConcurrentOperations,omitempty"` // +optional, 1–64; absent: 4
type KindScope string      // +enum Fleet;Cluster
type OnChange string       // +enum Ask;Ignore
type OperationWhen string  // +enum EverySubject;OnRequest
type IntroducedKind struct { Group string; Kind string; Key string /* 1–256 */; Scope KindScope }
type ConsumedType struct { Type string; OnChange OnChange }
// ProducedType: scope goes; gains Subjects []GroupKind (1–8, atomic) and Resources []GroupKind (≤32, atomic).
// CollectorOperation: role and parameters go; gains Subject GroupKind, Consumes []ConsumedType (replacing []string),
//   When OperationWhen, TimeoutSeconds int64 (1–3600).
// CollectorCapabilities: consumes goes; gains Kinds []IntroducedKind (≤16, map by group and kind).
// CollectorSource becomes CollectorFeed, and status.sources status.feeds.
type RefusedType struct {
	Type        string      // the type of the refused records
	Count       int64       // since the manager started; ≥0
	LastReason  string      // a collector.Reason…, 1–63
	LastMessage string      // 1–1024
	LastTime    metav1.Time
}
// CollectorStatus gains Refusals []RefusedType (map by type, ≤32).
const (
	ReasonUnsupportedAPIVersion = "UnsupportedAPIVersion" // replaces IncompatibleAPI; ToolsMissing goes
	ConditionConflicted         = "Conflicted"            // a condition besides Ready, as Gateway API's listeners have
	ReasonTypeConflict          = "TypeConflict"
	ReasonNoConflict            = "NoConflict"
)
```

```go
package records
// Declared is what the deployer last read from a collector that it found Ready.
type Declared struct {
	Version      string
	Feeds        []collector.Feed
	Capabilities collector.Capabilities // checked, with each type's schema
}
```

```go
package config
// CollectorRuntime runs a collector's work besides its Deployment. The deployer tells it of each Collector after each
// reconcile, shows what it refused, and lets a deleted Collector go only once it forgot it.
type CollectorRuntime interface {
	Sync(c *configv1alpha1.Collector, d *records.Declared) // d is nil while the collector isn't Ready
	Forget(ctx context.Context, collector string) error   // deletes what it wrote for the collector
	Refused(collector string) []configv1alpha1.RefusedType
}
// CollectorReconciler: MCP goes; gains
//   Runtimes  []CollectorRuntime
//   Conflicts func(collector string) string // what of its declaration conflicts in the catalog; nil: no Conflicted condition
```

```go
package collectorclient // on collectorv1alpha2; messages up to collector.MaxMessageSize both ways
func (p *Pool) Watch(ctx context.Context, collector string, req *collectorv1alpha2.WatchRequest) (
	grpc.ServerStreamingClient[collectorv1alpha2.WatchResponse], error)
func (p *Pool) Invoke(ctx context.Context, collector string, req *collectorv1alpha2.InvokeRequest) (
	grpc.ServerStreamingClient[collectorv1alpha2.InvokeResponse], error)
// Info, Capabilities, ValidateSettings, Health and Fire as they are; ClusterContext returns a *collectorv1alpha2.Context.
```

How the deployer changes: `apiVersion` is `collector.APIVersion`; `GetInfo` without `v1alpha2` is `UnsupportedAPIVersion`, "The collector speaks v1alpha1, and this operator speaks v1alpha2."; `collector.CapabilitiesOf` turns the answer into the declaration, and an error is `PackageInvalid`; the status shows its bounded form and the feeds; `spec.produces` may override any produced type's maximum age, a stream's included. After each reconcile each runtime gets `Sync(obj, d)`, with `d` while Ready is True with `Healthy` and nil otherwise. `status.refusals` is the runtimes' `Refused`, merged by type: counts added, the latest reason, message and time, sorted by type, written only on a change. With `Conflicts` set, `Conflicted` is True with `TypeConflict` and its message, or False with `NoConflict`. The finalizer `vexplain.bedag.ch/evidence` stays until every runtime's `Forget` succeeded, and an error is retried. The manager's cache options and `setup.Options` lose what served the MCP servers' Secrets and `HTTPClient`.

- [ ] **Step 1: Write the failing tests**

- `collector_api_test.go`: `It("requires a package")`, `It("bounds graceSeconds from 120 to 3600 and maxConcurrentOperations from 1 to 64")`.
- `collector_controller_test.go`, with collectors that the new SDK serves through the pool's test dialer, and a recording `CollectorRuntime`:
  - `TestACollectorOfV1alpha1IsUnsupportedAPIVersion`: a gRPC server whose `GetInfo` answers `api_versions: [v1alpha1]`: Ready False, `UnsupportedAPIVersion`, Stalled, the message naming both versions.
  - `TestTheStatusShowsTheDeclaration`: a kind with its key and scope; two types with subjects, resources and maximum ages; an `EverySubject` operation with a consumed type `Ignore` and timeout 600; a schedule; feeds with their built times to the second.
  - `TestRuntimesGetTheDeclarationOfAReadyCollector`: `Sync` with the capabilities and each type's schema; settings that fail make Ready False and `Sync` nil.
  - `TestADeletedCollectorWaitsForItsRuntimes`: a `Forget` that fails keeps the finalizer and fails the reconcile; once it succeeds, the Collector goes.
  - `TestRefusalsShowInTheStatus`: two runtimes refuse one type: the counts add up, the latest reason, message and time stand, and an unchanged tally writes nothing.
  - `TestAConflictShowsAsConflicted`: `Conflicted` True with `TypeConflict` and the message; False with `NoConflict` once it clears; no `Conflicted` without `Conflicts`.
  - Every other test of the deployer, the scheduler and the permissions keeps passing on v1alpha2.
- `kstatus_test.go`: `UnsupportedAPIVersion` reads as Failed.
- `pool_test.go`, `TestWatchAndInvokeReachTheCollectorOverMutualTLS`: a stream and an answer of an SDK collector through the pool, as `main_test.go` serves one.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/config/ ./internal/collectorclient/ -v`
Expected: FAIL: the build finds no `config.CollectorRuntime`.

- [ ] **Step 3: Write the types, the deployer and the pool on v1alpha2, and take MCP out**

`make manifests generate`.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests generate && go test ./internal/controller/config/ ./internal/collectorclient/ ./internal/setup/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add -A api/config config/crd config/rbac config/samples internal/collector internal/collectorclient internal/controller/config internal/setup
git commit -m "feat: deploy collectors of the collector API v1alpha2, and drop MCP collectors"
```

---

### Task 8: Records as vexplain stores them

**Files:**
- Create: `internal/collector/records/records.go`, `internal/collector/records/declaration.go`, `internal/collector/records/schema/ch.bedag.vexplain.collector.v1alpha1.json`, `internal/collector/records/records_test.go`, `internal/collector/records/declaration_test.go`
- Test: the two test files

**Interfaces:**
- Consumes: Task 6's `EvidenceName`, `Identify`, `Data`; Task 7's `Declared`; `evidence.TypeCollector`.
- Produces:

```go
package records
const (
	AnnotationDigest = "vexplain.bedag.ch/digest" // the SHA-256 of a record's fields but its time, in hex
	AnnotationInputs = "vexplain.bedag.ch/inputs" // on an answer: the digest of the inputs it was asked with
	AnnotationFeeds  = "vexplain.bedag.ch/feeds"  // on an answer: name=version of each feed it was computed with, sorted, comma-separated
)
// ClusterEvidence returns r from source as a spoke stores it: identified, its data in data up to collector.CompressAbove
// and gzipped in binaryData above, and the digest annotation.
func ClusterEvidence(r collector.Record, source string) (*clusterv1alpha1.Evidence, error)
// FleetEvidence returns it as the hub stores it; cluster "" for what the hub produces.
func FleetEvidence(r collector.Record, source, cluster string) (*fleetv1alpha1.Evidence, error)

// Declaration is the data of evidence.TypeCollector: a Collector's declaration, and the state of its stream.
type Declaration struct {
	Version      string              `json:"version"`
	GraceSeconds int32               `json:"graceSeconds"`
	Kinds        []DeclaredKind      `json:"kinds"`
	Types        []DeclaredType      `json:"types"`      // with the schema, and the maximum age after spec.produces
	Operations   []DeclaredOperation `json:"operations"` // with subject, produces, consumes, when, timeout
	Feeds        []DeclaredFeed      `json:"feeds"`
	Stream       Stream              `json:"stream"`
}
type Stream struct {
	State     string    `json:"state"`     // None: the collector doesn't watch; Starting, Live, Down
	Since     time.Time `json:"since"`     // when it took the state
	RenewTime time.Time `json:"renewTime"` // when vexplain last renewed the record
}
func DeclarationOf(c *configv1alpha1.Collector, d *Declared, s Stream) Declaration
func DeclarationFrom(data []byte) (Declaration, error)
// Heartbeat returns the record of evidence.TypeCollector about the Collector, with time and RenewTime now.
func Heartbeat(collector string, d Declaration, now time.Time) (collector.Record, error)
func Schema() []byte // the JSON Schema 2020-12 of Declaration
```

The digest covers type, subject, resources, coverage and the decoded data, never the time, so that a record observed again unchanged writes nothing; `RenewTime` changes a heartbeat's data at every renewal, so that it is written each minute. `ClusterEvidence` refuses a subject or resource that names a cluster, as `Malformed`: a spoke's records are about its own cluster, which the hub's copy adds. `DeclarationOf` gives each type the maximum age of `spec.produces` where it sets one, and the grace of `spec.graceSeconds`, else 300.

- [ ] **Step 1: Write the failing tests**

- `TestClusterEvidenceIsIdentifiedAndDigested`: presence about the image from `workloads` is named `workloads-fe72dfbdee4b4a63c548c1f8ba58bad2ba917ce1`, labelled `cluster.vexplain.bedag.ch/source: workloads`, with a digest of 64 hex digits, and `registry.Validate` of the cluster group's Evidence finds nothing; a resource that names a cluster is `Malformed`.
- `TestFleetEvidenceNamesItsCluster`: from `local`, `workloads-dcb1d4897f0dc1063f70dffdfab3ea157206eb15` with both labels; from the hub, no cluster label.
- `TestDataAboveTheThresholdIsGzipped`: 64 KiB and a byte of data goes into `binaryData` with `gzip`, and `Data` gives it back.
- `TestTheDigestCoversEverythingButTime`: another time keeps it; another coverage, resource or byte of data changes it.
- `TestAHeartbeatIsAboutItsCollectorAndValidates`: the heartbeat of `workloads` is about `{group: config.vexplain.bedag.ch, kind: Collector, name: workloads}`, named `workloads-c4b05162fde0a343f391d3b687369090c3a94af1` in the cluster group, and its data passes `Schema()`; `DeclarationFrom` reads it back equal; a `spec.produces` override and `graceSeconds: 600` show in it.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/collector/records/ -v`
Expected: FAIL: the build finds no `records.ClusterEvidence`.

- [ ] **Step 3: Write the records and the declaration**

- [ ] **Step 4: Run them and see them pass**

Run: `go test ./internal/collector/records/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/collector/records
git commit -m "feat: store records named, digested and compressed, and declare each collector in a record"
```

---

### Task 9: Streams and heartbeats

**Files:**
- Create: `internal/collector/streams/runtime.go`, `internal/collector/streams/stream.go`, `internal/collector/streams/heartbeat.go`, `internal/collector/streams/store.go`, `internal/collector/streams/runtime_test.go`, `internal/collector/streams/store_test.go`, `internal/controller/hub/store.go`, `internal/controller/hub/store_test.go`
- Modify: `internal/setup/setup.go` (the scheme gains the cluster group; the runtime added and handed to the deployer), `internal/setup/setup_test.go`, `internal/setup/install_test.go`, `.golangci.yml` (`every-mode-imports-no-hub-code` gains `**/internal/collector/**`)
- Generated: `config/rbac/role.yaml`, `config/rbac/hub/role.yaml`
- Test: `runtime_test.go`, `store_test.go` of both packages, `setup_test.go`, `install_test.go`

**Interfaces:**
- Consumes: Task 7's `Pool.Watch`, `CollectorRuntime`, `Declared`, `ClusterContext`; Task 8's records and heartbeat; Task 2's `RecordOf`, `Checker`.
- Produces:

```go
package streams
// Store is where a role's records go: a spoke API server for RoleSpoke, the hub API server for RoleHub.
type Store interface {
	Name(source, evidenceType string, subject collector.Ref) string
	Held(ctx context.Context, source string) (map[string]string, error) // the digest of each record of source, by name, metadata-only
	// Put writes r from source when its digest isn't held, with Create or Update, and returns its name and digest. A
	// record above Limit once stored is a *collector.Refusal of ReasonTooLarge. annotations join the digest's: an
	// answer's stamps (Task 12); nil for a stream's record.
	Put(ctx context.Context, source string, r collector.Record, held string, annotations map[string]string) (
		name, digest string, err error)
	Delete(ctx context.Context, name string) error // NotFound is no error
	Limit() int
}
func SpokeStore(c client.Client, reader client.Reader) Store
type Watcher interface { // *collectorclient.Pool
	Watch(ctx context.Context, collector string, req *collectorv1alpha2.WatchRequest) (
		grpc.ServerStreamingClient[collectorv1alpha2.WatchResponse], error)
}
type Options struct {
	Pool    Watcher
	Stores  map[configv1alpha1.CollectorRole]Store // a role without a store runs nothing
	Context func(context.Context) (*collectorv1alpha2.Context, error)
	Feeds   func(collector string, feed collector.Feed, subjects []collector.Ref) // nil: none; the hub's operations
	Clock   clock.WithTicker                                                     // nil: the real clock
}
type Runtime struct{ /* … */ }
func New(opts Options) *Runtime
func (r *Runtime) Start(ctx context.Context) error // until ctx ends
func (r *Runtime) NeedLeaderElection() bool        // true: two would write every record twice
// and config.CollectorRuntime's Sync, Forget and Refused
```

```go
package hub
func NewStore(c client.Client, reader client.Reader) streams.Store // the hub API server; records without a cluster
```

How it works, per Collector synced with a declaration and per role that it takes and that has a store:
1. **The stream,** when the collector watches: `Watch` with the role, its settings (`{}` without any) and `Context`. `ADDED` and `MODIFIED` go through `RecordOf` and the `Checker` and are put; a refused record is counted under its type with its reason, message and time, and the store's record of its type and subject is deleted, so that its subject reads as missing. `DELETED` deletes. A `BOOKMARK` with `initial_events_end` deletes the source's held records that this stream left out, the heartbeat aside, and makes the stream Live; each bookmark is remembered. A `FeedChange` updates the collector's feeds and calls `Feeds`. A stream that ends or fails is Down and opens again after 1 second, doubling to 1 minute, back to 1 second once a stream was Live.
2. **The heartbeat:** at a declaration or a stream state that changes, and every 60 seconds, the runtime writes `records.Heartbeat` of `records.DeclarationOf` into the role's store, while the collector is Ready and either doesn't watch or has a Live stream whose last bookmark is at most 60 seconds old. Otherwise it renews nothing, and the record goes stale on the hub after the grace.
3. `Sync` with nil stops the collector's streams. A changed declaration, settings or context, which the runtime reads again every 60 seconds, starts new streams. `Forget` stops them and deletes every record of the source in each store, the heartbeat included. `Refused` gives the counts since the manager started.

`SpokeStore` writes `cluster.vexplain.bedag.ch` Evidence with `records.ClusterEvidence` through `c`, and lists metadata through `reader` by `LabelSource`; its `Limit` is `collector.RecordLimit(RoleSpoke)`. `NewStore` writes `fleet.vexplain.bedag.ch` Evidence without a cluster, limit `RecordLimit(RoleHub)`. A create that answers AlreadyExists updates, and an update that answers NotFound creates. Markers: the spoke store's `cluster.vexplain.bedag.ch` `evidences` `get;list;watch;create;update;delete`; the hub store's `fleet.vexplain.bedag.ch` `evidences` `create;update;delete`. `setup.Register` adds the runtime with the spoke store, and the hub store when the mode runs the hub, and hands it to the deployer in `Runtimes`.

- [ ] **Step 1: Write the failing tests**

`runtime_test.go`, with the spoke API server of `servertest.Start` over a memory store, a fake `Watcher` that scripts each stream, and a `clocktesting.FakeClock`; Collectors Ready with a declaration of one type about `ConfigMap`:
- `TestAStreamWritesItsRecordsAndDeletesWhatItsInitialEventsLeftOut`: the store holds `a` and `b` of the source from an earlier stream; a stream sends `ADDED a'`, `ADDED c` and the initial events' end: the store holds `a'` and `c`, and the heartbeat.
- `TestAReconnectWritesNothingThatDidntChange` (Review Focus 3): a second stream that sends the same records keeps every resource version.
- `TestADeletedEventDeletes`.
- `TestARefusedRecordIsCountedAndItsOldRecordGoes`: an update of `a` that fails the schema: `Refused` gives `{type, count: 1, lastReason: SchemaViolation}`, and the store no longer holds `a`.
- `TestARecordTooLargeForTheSpokeIsRefusedAndItsOldRecordGoes` (Review Focus 2): an update of `a` whose data is 40 MiB of random base64, so that it stays above 32 MiB gzipped: refused `TooLarge`, and `a` goes.
- `TestPlainDataAboveTheThresholdIsStoredGzipped`: a stream that sends 100 KiB of plain data, as a collector without the SDK may: the stored record holds it in `binaryData`.
- `TestTheHeartbeatIsRenewedWhileTheStreamIsLive`: each 60 seconds of the fake clock, with a bookmark in each, moves the heartbeat's `time`, with `stream.state: Live`.
- `TestAStreamThatStopsSendingBookmarksStopsTheHeartbeat` (Review Focus 1): no bookmark for 61 seconds: the next renewal writes nothing; the stream breaks: `stream.state: Down`.
- `TestANonWatchingCollectorHasItsHeartbeatAlone`: `stream.state: None`, renewed while Ready.
- `TestACollectorThatIsntReadyHasNoStreamAndNoRenewal`.
- `TestAChangedDeclarationSettingsOrContextStartsANewStream`.
- `TestABrokenStreamOpensAgainWithBackoff`: 1, 2, 4 … seconds, at most 60, and 1 again after a Live stream.
- `TestForgetDeletesEveryRecordOfTheCollector`.
- `TestAFeedChangeReachesTheCallbackAndTheHeartbeat`.
- `TestAHubCollectorWritesIntoTheHubStore`: with `hub.NewStore` over the hub API server, a hub collector's heartbeat lands there without a cluster.
- `TestASDKCollectorStreamsThroughThePool`: an SDK collector served as `internal/collectorclient/main_test.go` serves one, through a real pool: its records land.

`store_test.go` of both packages: `TestPutWritesOnlyANewDigest`, `TestPutTurnsAlreadyExistsAndNotFoundAround`, `TestHeldListsTheSourceAloneByItsLabel`.

`setup_test.go`: `TestTheSchemeKnowsBothGroups`. `install_test.go`: `manager-role` holds `[create delete get list update watch]` on `cluster.vexplain.bedag.ch` `evidences`; `manager-hub` `[create delete get list update watch]` on `fleet.vexplain.bedag.ch` `evidences`; phase 2's test of who may read evidence passes with these two.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/collector/streams/ ./internal/controller/hub/ ./internal/setup/ -run 'Stream|Reconnect|Deleted|Refused|TooLarge|Plain|Heartbeat|Watching|Ready|Changed|Broken|Forget|Feed|Hub|SDK|Put|Held|Scheme|Install|Manager' -v`
Expected: FAIL: the build finds no `streams.New`.

- [ ] **Step 3: Write the runtime, the two stores and the wiring**

`make manifests`.

- [ ] **Step 4: Run them, the rule, and the suite on kind**

Run: `make manifests && go test -race ./internal/collector/... ./internal/controller/hub/ && go test ./internal/setup/ -v && make lint && make test-e2e`
Expected: PASS, every e2e spec as after Task 6. Then add `import _ "github.com/bedag/vexplain/internal/controller/hub"` to `runtime.go`, run `make lint`, see depguard name it, and remove it.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/collector/streams internal/controller/hub internal/setup config/rbac .golangci.yml
git commit -m "feat: stream collectors' records into the API servers, with a heartbeat per collector"
```

---

### Task 10: The hub's copy of its own cluster

**Files:**
- Create: `internal/controller/hub/copier/copier.go`, `internal/controller/hub/copier/doc.go`, `internal/controller/hub/copier/copier_test.go`, `test/e2e/standin_test.go`
- Modify: `internal/setup/setup.go`, `test/e2e/e2e_suite_test.go`, `test/e2e/reports_test.go` (its records of `local` go into the spoke API server)
- Generated: `config/rbac/hub/role.yaml`
- Test: `copier_test.go`, `test/e2e/reports_test.go`

**Interfaces:**
- Consumes: Task 6's identities; Task 8's `records.DeclarationFrom`, `AnnotationDigest`; `clusters.Local` and `clusters.NewClient`.
- Produces:

```go
package copier // internal/controller/hub/copier
const AnnotationCopyOf = "vexplain.bedag.ch/copy-of" // the name of the spoke's record that a copy copies
type Options struct {
	Spoke     client.WithWatch                         // the hub's own cluster, whose spoke API server serves its evidence
	Hub       client.Client                            // writes the hub API server
	HubReader client.Reader                            // lists it, metadata-only
	Cluster   func(ctx context.Context) (string, error) // the hub's own cluster's name, as clusters.Local gives it
	APIPoll   time.Duration                            // how often it probes before it starts; 0: 10 seconds
}
type Copier struct{ /* … */ }
func New(opts Options) *Copier
func (c *Copier) Start(ctx context.Context) error // waits for both API servers, as the engine does
func (c *Copier) NeedLeaderElection() bool        // true
```

How it copies, with a metadata-only informer of its own over `Spoke` and a workqueue of names with 2 workers:
1. It reads the cluster's `evidence.TypeCollector` records first: the kinds that each declares, with their scopes.
2. A copy holds the record's type, source, time, coverage and data, `binaryData` and encoding as they are; the cluster as `cluster`; each resource with the cluster; the subject with the cluster unless a heartbeat of the cluster introduces its kind with scope `Fleet`. It is identified, and carries the record's digest and `AnnotationCopyOf`.
3. It writes a copy only when the copy's digest differs, and deletes the copy of a record that went. At its start, and every 10 minutes, it deletes the copies of its cluster, by `LabelCluster`, whose `AnnotationCopyOf` names no record of the spoke. A heartbeat whose declaration changes a kind's scope copies the records about that kind again, and deletes their copies under the old names.
4. It copies only its own cluster; records of other clusters, and those the hub produces, are never its.

Markers: `cluster.vexplain.bedag.ch` `evidences` `get;list;watch`; `fleet.vexplain.bedag.ch` `evidences` `get;list;watch;create;update;delete`. `setup` adds it in the modes that run the hub, with `clusters.NewClient`'s client as `Spoke` and `clusters.Local`'s name.

The e2e suite's stand-in, `test/e2e/standin_test.go`: `standIn(source, cluster string, d records.Declaration)` writes the heartbeat of a collector that the suite plays: into the spoke API server for `local`, where the copier brings it over, and into the hub API server with its cluster for any other; one goroutine, started in `BeforeSuite` and stopped in `AfterSuite`, renews every stand-in each 30 seconds. Phase 5's specs, whose records are about `local`, write them into the spoke API server with a stand-in `e2e` that introduces `vexplain.bedag.ch/Image` with scope `Fleet`, and find them on the hub as copies.

- [ ] **Step 1: Write the failing tests**

`copier_test.go`, with a spoke and a hub API server of `servertest.Start` and the cluster `local`:
- `TestTheHubCopiesItsOwnClustersRecords`: a heartbeat of `workloads` introducing `vexplain.bedag.ch/Image` as `Fleet`, and its presence about `sha256:aa11` naming `apps/Deployment team-a/shop`: the hub holds `workloads-dcb1d4897f0dc1063f70dffdfab3ea157206eb15`, with cluster `local`, a subject without a cluster, the resource with `cluster: local`, both labels, the digest, and `AnnotationCopyOf` naming the spoke's record.
- `TestASubjectOfAKubernetesKindNamesItsCluster`: a record of `config-secrets` about the ConfigMap `team-a/app-config` is copied as `config-secrets-ceebb900e6243f3027138167f9df14fc30904d15`, its subject with `cluster: local`.
- `TestACopyFollowsItsRecordAndGoesWithIt`.
- `TestAnUnchangedRecordIsNotCopiedAgain` (Review Focus 3): an update of the spoke's record that changes only its time keeps the copy's resource version.
- `TestCopiesOfRecordsThatWentWhileTheCopierWasDownGo`.
- `TestAGzippedRecordIsCopiedAsItIs`.
- `TestOtherClustersAndTheHubsOwnRecordsAreLeftAlone`.
- `TestAKindThatBecomesFleetWideIsCopiedAgain`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/hub/copier/ -v`
Expected: FAIL: the build finds no `copier.New`.

- [ ] **Step 3: Write the copier, its wiring and the suite's stand-in**

`make manifests`.

- [ ] **Step 4: Run them, and the suite on kind**

Run: `make manifests && go test -race ./internal/controller/hub/copier/ -v && make test-e2e`
Expected: PASS, every e2e spec, phase 5's reports built from copies.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/controller/hub/copier internal/setup config/rbac test/e2e
git commit -m "feat: copy the hub's own cluster's evidence into the hub API server"
```

---

### Task 11: The catalog in place of the stand-in

**Files:**
- Create: `internal/catalog/catalog.go`, `internal/catalog/schema.go`, `internal/catalog/doc.go`, `internal/catalog/catalog_test.go`, `internal/catalog/schema_test.go`
- Modify: `internal/playbook/types.go`, `internal/playbook/compile.go`, `internal/playbook/judge.go`, `internal/playbook/findings.go`, `internal/playbook/playbooktest/playbooktest.go` and the package's tests; `internal/engine/engine.go`, `internal/engine/index.go`, `internal/engine/run.go`, `internal/engine/index_test.go`, `internal/engine/run_test.go`, `internal/engine/export_test.go`, `internal/engine/fakes_test.go`; `internal/controller/hub/hub.go`, `internal/controller/hub/hub_test.go`, `internal/controller/hub/export_test.go`; `internal/setup/setup.go`; `.golangci.yml`; `test/e2e/engine_test.go`, `test/e2e/reports_test.go`
- Delete: `internal/engine/catalog.go`, the stand-in
- Test: `catalog_test.go`, `schema_test.go`, the playbook, engine and hub tests named below

**Interfaces:**
- Consumes: Task 8's `Declaration`, `DeclarationFrom`, `Data`; phase 4's `playbook.Catalog`, `Engine`, `Hub`.
- Produces:

```go
package playbook
type Type struct {
	Subjects []schema.GroupKind // the kinds its records are about; was Subject
	Schema   common.Schema      // nil: read untyped
	Conflict string             // set: collectors declare it differently, and no rule that reads it compiles
}
// Catalog gains Fresh; the rest stays.
type Catalog interface {
	Synced() bool
	Type(evidenceType string) (Type, bool)
	Introduced(gk schema.GroupKind) bool
	MaxAge(evidenceType, source string) time.Duration
	Fresh(source, cluster string, now time.Time) bool // a fresh heartbeat of source from cluster; "": the hub's own
}
```

```go
package catalog // internal/catalog; no Kubernetes client
type Collector struct{ Source, Cluster string }
type Heartbeat struct {
	Name string
	Collector
	Time        time.Time
	Declaration records.Declaration
}
type Changes struct {
	Types []string           // whose entry appeared, went or changed
	Kinds []schema.GroupKind // whose Introduced answer changed
}
type Operation struct {
	Collector string
	records.DeclaredOperation
}
func New() *Catalog
func (c *Catalog) Put(h Heartbeat, now time.Time) Changes
func (c *Catalog) Delete(name string, now time.Time) Changes
func (c *Catalog) Tick(now time.Time) (Changes, []Collector) // and the collectors whose freshness flipped
func (c *Catalog) MarkSynced()
func (c *Catalog) Generation() uint64                // moves with the union of declarations, never with a renewal
func (c *Catalog) Conflict(source string) string     // what of source's declaration conflicts; "": nothing
func (c *Catalog) Operations() []Operation           // of the fresh declarations
func (c *Catalog) Feeds(source string) []collector.Feed
// and playbook.Catalog's methods
```

```go
package engine
// Options.Catalog is required. Change loses Types and Kinds, the stand-in's; CatalogGeneration goes.
func (e *Engine) SourceChanged(source, cluster string) []Key // every subject of a plan's kind with a record of source from cluster
```

How the catalog answers:
- A heartbeat is fresh while `now − time` is at most its declaration's `graceSeconds`. Only fresh declarations count: a collector whose heartbeat is stale, or gone, leaves the catalog, and its records count as stale.
- `Type` is the declaration of its one producer, the Collectors of one name. When their fresh declarations from each cluster are alike, their subjects and resources equal as sets and their schemas equal as JSON, it is that declaration. When they differ, as while a new version rolls out, it has the union of their subjects and resources, and no schema, so that rules read it untyped until they agree again. A type that Collectors of two names declare is in conflict, alike or not: `Conflict` says "produced by <a> and <b>, and a type has one producer". An introduced kind declared with two keys or scopes is in conflict too, and isn't `Introduced`; Collectors of several names may introduce one kind alike, since a kind carries no answers. `Conflict(source)` names each conflict that source's declaration takes part in.
- `MaxAge(t, source)` is the smallest maximum age that source's fresh declarations give `t`, 0 counting as none.
- `Schema` is the type's JSON Schema made a CEL type: local `$ref`s into `$defs` are inlined, `$schema`, `$id` and `$defs` dropped, and the rest read as kube-openapi's `spec.Schema` and wrapped in `k8s.io/apiserver/pkg/cel/openapi`'s `Schema`. A remote `$ref`, a cycle of refs, or a schema that doesn't read gives nil: read untyped.

How the rest changes:
- `compile.go`: an input binds the subject's record when the playbook's subject kind is among its type's subjects, else the resource's when a report kind is, else the namespace's when `Namespace` is, else by its key. An input read by `key` or `keys` must be of a type with one subject kind, or the rule is `RuleInvalid`: a key is a name, which two kinds could each hold. The findings type's subjects must hold the playbook's subject kind, as its one subject kind had to be. A rule that reads a type in conflict is `RuleInvalid`, naming the conflict; a findings type in conflict makes the playbook `Invalid`.
- `judge.go`: a record is fresh only when `Catalog.Fresh(source, cluster)` too, besides its maximum age. A findings source stale by its collector reads "the findings source <type> is stale: its collector <source> of cluster <cluster> is out of reach", or "… on the hub …", in place of the maximum age's message.
- `hub.go`: the Hub owns the catalog; `Options.Catalog` goes. An `evidence.TypeCollector` record that the index takes is read whole, through `records.Data` and `DeclarationFrom`, into `Put`, and its deletion into `Delete`; the catalog is `MarkSynced` before the engine. Every 10 seconds the Hub calls `Tick`: each collector whose freshness flipped queues `SourceChanged`. The `Changes` of `Put`, `Delete` and `Tick` send the playbooks that read a type, or name a kind, to the Playbook controller, as the stand-in's did. `CatalogGeneration` is the catalog's.
- `setup.go`: the deployer's `Conflicts` is the catalog's `Conflict` in the modes that run the hub.
- `.golangci.yml`: `internal/catalog/**` joins `the-engine-holds-no-kubernetes-client`.
- The e2e specs of phases 4 and 5 declare, with Task 10's `standIn`, the types that their records stand in for: `e2e` from `cluster-a` and from `local`, each type with its subjects and no schema.

- [ ] **Step 1: Write the failing tests**

`catalog_test.go`, with heartbeats built by `records.DeclarationOf`:
- `TestTheCatalogIsTheUnionOfFreshDeclarations`: `workloads` from `local` (presence about `vexplain.bedag.ch/Image`, which it introduces as `Fleet`) and `scanner` from the hub (`ch.bedag.vexplain.sbom.v1alpha1` with a maximum age of 0): both types with their subjects and a typed schema, `Introduced(Image)`, the two maximum ages.
- `TestAStaleHeartbeatTakesItsDeclarationOut`: `Tick` past `workloads`' grace: presence is gone, `Changes` names it and `Image`, the flip names `{workloads, local}`, and `Fresh` is false; a renewal brings all back.
- `TestTheGenerationMovesWithADeclarationNeverWithARenewal`.
- `TestATypeHasOneProducer`: `grants-a` and `grants-b` declare `example.grants.v1alpha1` alike: `Type` holds a `Conflict` naming both, and `Conflict` of each names it; `grants-a` from `cluster-a` and `cluster-b` alike: no conflict, and the typed schema; `vexplain.bedag.ch/Image` introduced alike by two names: no conflict; of two scopes: a conflict.
- `TestAProducersVersionSkewReadsUntyped`: `grants-a` of `cluster-b` declares one more field in its schema, one more subject kind and a shorter maximum age than of `cluster-a`: no conflict; `Type` has both clusters' subjects and no schema, `MaxAge` is the shorter; once `cluster-a` declares it alike, the typed schema is back, and the generation moved each time.
- `TestMaxAgeIsEachSourcesOwn`, `TestOperationsAndFeedsComeFromFreshDeclarations`, `TestTheCatalogIsntSyncedBeforeMarkSynced`.

`schema_test.go`:
- `TestASchemaWithDefsTypesARule`: `Schema` of `records.Schema()`, whose types and operations sit in `$defs`, compiles `d.types.exists(t, t.type == 'x')`, and refuses `d.typez` with `undefined field 'typez'`.
- `TestASchemaThatDoesntReadIsUntyped`: a remote `$ref`, and a cycle, give nil.

In `internal/playbook`:
- `TestATypeOfSeveralSubjectKindsBindsEachResourcesRecord`: exposure about `apps/Deployment` and `apps/StatefulSet`; a playbook on the image reporting on both: the Deployment `shop` binds its exposure, the StatefulSet `db` its own.
- `TestAConflictingTypeKeepsItsRulesFromCompiling`: `RuleInvalid`, naming the conflict; a findings type in conflict: `Invalid`.
- `TestATypeReadByKeyHasOneSubjectKind`: a `key` input of a type about `example.com/Host` compiles; of a type about `example.com/Host` and `example.com/Address`, it is `RuleInvalid`, naming both kinds.
- `TestARecordOfACollectorOutOfReachDoesntSettle`: with `Fresh` false for the grants' source, `read-only` doesn't settle and the role is warn; a findings source of that collector gives the subject's own result error with the out-of-reach message.

In `internal/engine`: the stand-in's tests go; `TestSourceChangedQueuesTheSubjectsOfItsRecords`; the other tests pass `playbooktest`'s catalog.

In `internal/controller/hub`, with heartbeats written into the hub API server:
- `TestTheCatalogFollowsTheHeartbeatsInTheHub`: a playbook turns Ready once a heartbeat declares its findings type, and `FindingsNotProduced` once the heartbeat is past its grace.
- `TestACollectorGoingStaleQueuesItsSubjects`: at the flip, `RunsStarted` grows by the subjects of its records.
- `TestRecordsOfACollectorWithoutAFreshHeartbeatDontSettle` (Review Focus 1): grants of `viewer` from `e2e` of `cluster-a`, with no heartbeat of `e2e` from `cluster-a`: warn, never pass; with one: pass by `read-only`.
- phase 4's `TestRecordsInTheHubBecomeResults` and its siblings, with a heartbeat that declares the grants.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/catalog/ ./internal/playbook/... ./internal/engine/ ./internal/controller/hub/ -v`
Expected: FAIL: the build finds no `catalog.New`.

- [ ] **Step 3: Write the catalog, and move the engine, the playbooks and the Hub onto it**

- [ ] **Step 4: Run them, the rule, and the suite on kind**

Run: `go test -race ./internal/catalog/ ./internal/playbook/... ./internal/engine/ ./internal/controller/hub/... && make lint && make test-e2e`
Expected: PASS, every e2e spec on stand-ins that declare their types. Then add `import _ "sigs.k8s.io/controller-runtime/pkg/client"` to `catalog.go`, run `make lint`, see depguard name it, and remove it.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add -A internal/catalog internal/playbook internal/engine internal/controller/hub internal/setup .golangci.yml test/e2e
git commit -m "feat: gather the catalog from the collectors' heartbeats in place of the stand-in"
```

---

### Task 12: Asking operations on the hub

**Files:**
- Create: `internal/controller/hub/operations/runtime.go`, `internal/controller/hub/operations/ask.go`, `internal/controller/hub/operations/answer.go`, `internal/controller/hub/operations/doc.go`, `internal/controller/hub/operations/export_test.go`, `internal/controller/hub/operations/runtime_test.go`
- Modify: `internal/playbook/types.go` (`Record.Annotations`, `Input.Missing`), `internal/playbook/judge.go`, `internal/playbook/findings.go`; `internal/engine/engine.go`, `internal/engine/run.go` and their tests; `internal/controller/hub/hub.go`, `internal/controller/hub/bodies.go`, `internal/controller/hub/hub_test.go`; `internal/setup/setup.go`
- Test: `runtime_test.go`, and the playbook, engine and hub tests named below

**Interfaces:**
- Consumes: Task 11's `Catalog` (`Operations`, `Feeds`, `Fresh`, `MaxAge`); Task 9's `streams.Store` and `hub.NewStore`; Task 7's `Pool.Invoke`; Task 2's `InputOf`, `RecordOf`, `NewChecker`.
- Produces:

```go
package playbook
// Record gains Annotations map[string]string: the stored record's digest and, on an answer, its stamps.
// Input gains Missing func(evidenceType string, about Ref) string: why a type has no fresh record about a subject;
// the judgement appends it to the message of a missing findings source, and of a rule held open by a missing input.
```

```go
package engine
// Options gains:
//   Ask func(evidenceType string, subject playbook.Ref) // a keyed lookup found no fresh record; the key's group, kind and name
//   Why func(evidenceType string, about playbook.Ref) string         // Input.Missing's answer; nil: ""
func (e *Engine) Readers(evidenceType string, about playbook.Ref) []Key // the runs whose last reads include it
```

```go
package operations // internal/controller/hub/operations
type Invoker interface { // *collectorclient.Pool
	Invoke(ctx context.Context, collector string, req *collectorv1alpha2.InvokeRequest) (
		grpc.ServerStreamingClient[collectorv1alpha2.InvokeResponse], error)
}
type Options struct {
	Pool       Invoker
	Catalog    *catalog.Catalog
	Bodies     engine.Bodies // reads inputs whole
	Store      streams.Store // the hub store, which keeps the answers
	Collectors client.Reader // each Collector's settings and maxConcurrentOperations, from the manager's cache
	Context    func(context.Context) (*collectorv1alpha2.Context, error)
	Readers    func(evidenceType string, about playbook.Ref) []engine.Key
	Queue      func(keys []engine.Key) // the Hub's run queue
	Clock      clock.WithTicker       // nil: the real clock
}
type Runtime struct{ /* … */ }
func New(opts Options) *Runtime
func (r *Runtime) Start(ctx context.Context) error
func (r *Runtime) NeedLeaderElection() bool                             // true
func (r *Runtime) Observe(name string, rec *playbook.Record)            // each change of the Hub's index; nil once it went
// Ask asks the operation that answers evidenceType for subject's kind about subject: a key's group, kind and name from
// the engine, or, in phase 7, a case's subject of any kind, with its cluster and namespace, from the triage plane.
func (r *Runtime) Ask(evidenceType string, subject playbook.Ref)
func (r *Runtime) Why(evidenceType string, about playbook.Ref) string
// and config.CollectorRuntime's Sync, Forget and Refused
```

How it asks:
1. **When:** an `EverySubject` operation of kind K is asked for each subject of K about which a stream record exists, a record of a type that no operation of its source produces, once each type that it consumes has a fresh record about the subject; and again whenever its answer goes while the subject still has a stream record, as after a hub lost its store (data plane, section 8.2) or someone deleted the answer to have it asked again. An `OnRequest` operation is asked by `Ask`: the operation of the type's one producer whose subject kind is the subject's, about the subject as given. One ask per collector, operation and subject runs at a time.
2. **Inputs:** each fresh record about the subject of each type that the operation consumes, of any source and cluster, read whole through `Bodies` and sent with its source and cluster.
3. **The call:** `Invoke` with a deadline of the operation's timeout; at most the collector's `maxConcurrentOperations`, 4 when absent, at once. The answer counts once its stream ended without an error.
4. **An answer:** each record passes `RecordOf`, the collector's `Checker`, is about the subject and of a type the operation produces; one that doesn't refuses the whole answer, counted under its type, and nothing is stored. Otherwise each record is put into the hub store with the stamps `AnnotationInputs`, the SHA-256 of the sorted names and digests of the inputs whose type it consumes with `Ask`, and `AnnotationFeeds`, the collector's feeds from the catalog; then the collector's other records of the operation's types about the subject are deleted.
5. **A failure:** a status other than OK, a stream that broke, or a refused answer stores nothing; an earlier answer stays, within its maximum age. It is asked again after 1 minute, doubling to 1 hour, per collector, operation and subject. `RESOURCE_EXHAUSTED` halves the collector's limit, to 1 at least, and each answer raises it by one, up to its own.
6. **Why:** "" when no operation answers the type for the subject's kind; "<operation> of <collector> failed: <code>: <message>" after a failure; "<operation> of <collector> waits for <type>", followed by that type's own why when it has one; "<operation> of <collector> hasn't answered yet" while it is asked. A change of a why queues `Readers` of the type and subject.

The Hub's index worker calls `Observe` with each record's name and its new envelope, annotations included (`bodies.Envelope` fills them), or nil once it went; the runtime keeps the envelopes that it needs; the engine's keyed lookup that finds every record missing or stale calls `Ask`, outside its lock; `Why` is `Input.Missing`. `setup` adds the runtime in the modes that run the hub, and passes it to the deployer's `Runtimes`.

- [ ] **Step 1: Write the failing tests**

`runtime_test.go`, with a fake `Invoker` that scripts each answer, the hub store over a hub API server of `servertest.Start`, a fake clock, and a catalog that holds `scanner` (`scan` on `vexplain.bedag.ch/Image`, `EverySubject`, consuming presence with `Ignore`, producing `ch.bedag.vexplain.sbom.v1alpha1`) and `vulnerabilities` (`match`, consuming the SBOM with `Ask`, producing `ch.bedag.vexplain.vulnerable-packages.v1alpha1`):
- `TestAnEverySubjectOperationRunsOnceItsInputsAreThere`: presence of `sha256:aa11` from `workloads` of `local`: `scan` is asked with that input, its source and its cluster; its SBOM is stored from `scanner` without a cluster, with both stamps; then `match` is asked with the SBOM.
- `TestAnAnswerReplacesTheCollectorsRecordsOfItsTypes`.
- `TestAnAnswerThatGoesIsAskedAgain`: the SBOM deleted from the hub while the presence stays: `scan` is asked again.
- `TestAnAnswerCutShortStoresNothing` (Review Focus 4): a stream that sends a record and then fails with `UNAVAILABLE` stores nothing, and the earlier answer stays.
- `TestARefusedRecordRefusesTheWholeAnswer`: `Refused` counts it, and nothing is stored.
- `TestAFailedAskIsRetriedFromAMinuteToAnHour`.
- `TestAnAnswerThatTakesTooLongIsDeadlineExceeded`: a timeout of 1 second, and an `Invoker` that blocks.
- `TestAtMostTheCollectorsConcurrencyRunsAtOnce` with `maxConcurrentOperations: 2`, and `TestResourceExhaustedAsksLess`.
- `TestOneAskPerSubjectAtATime`.
- `TestAFailureNamesItsStatusInTheFindings` (Review Focus 4): through the Hub, with a playbook on the image whose findings type is the vulnerable packages: `scan` fails with `NOT_FOUND`, "manifest unknown", and the subject's own result is error, its message ending `match of vulnerabilities waits for ch.bedag.vexplain.sbom.v1alpha1: scan of scanner failed: NotFound: manifest unknown`.

`TestAskTakesASubjectOfAKubernetesKind`: an `OnRequest` operation on `rbac.authorization.k8s.io/Role`, asked about `{cluster: local, namespace: team-a, name: admin}`, is invoked with that subject, and its answer is stored without a record cluster, its subject naming `local`.

In `internal/engine`: `TestARunAsksForAKeyWithoutAFreshRecord`, `TestReadersAreTheRunsThatReadARecord`. In `internal/playbook`: `TestMissingEvidenceSaysWhyItIsMissing`. In `internal/controller/hub`: `TestTheEngineAsksTheOperationThatAnswersAKey`: an `OnRequest` operation producing `example.known-exploited.v1alpha1` about `example.com/Vulnerability`, and a guard keyed by `finding.vulnerabilityID`: the run asks, the answer `{exploited: false}` lands, and the guard runs and doesn't hold the finding: "no" is an answer.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/hub/operations/ ./internal/engine/ ./internal/playbook/ -v`
Expected: FAIL: the build finds no `operations.New`.

- [ ] **Step 3: Write the runtime, the engine's asking, the messages and the wiring**

`make manifests`.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests && go test -race ./internal/controller/hub/... ./internal/engine/ ./internal/playbook/... -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/controller/hub internal/engine internal/playbook internal/setup config/rbac
git commit -m "feat: ask collectors' operations on the hub, for every subject and for a missing key"
```

---

### Task 13: Keeping answers current

**Files:**
- Create: `internal/controller/hub/operations/upkeep.go`, `internal/controller/hub/operations/upkeep_test.go`
- Modify: `internal/controller/hub/operations/runtime.go`; `internal/engine/engine.go`; `internal/controller/hub/hub.go`, `internal/controller/hub/hub_test.go`; `internal/setup/setup.go` (the streams' `Feeds` calls `Feed`)
- Test: `upkeep_test.go`, `hub_test.go`

**Interfaces:**
- Consumes: Task 12's `Runtime`; Task 9's `Options.Feeds`; Task 11's `Catalog.Feeds`, `MaxAge`, `Fresh`.
- Produces:

```go
// Feed asks again what a feed's change can touch: the answers of collector's operations about subjects, or every
// answer of them when subjects is empty.
func (r *Runtime) Feed(collector string, feed collector.Feed, subjects []collector.Ref)
```

```go
package engine
func (e *Engine) Envelope(name string) (playbook.Record, bool) // the envelope that the index holds
```

How it keeps answers:
1. **Before the maximum age:** an answer of a type with a maximum age is asked again once two thirds of it have passed: an `EverySubject` answer while its subject has a stream record, an `OnRequest` answer while `Readers` gives a run. It stays current meanwhile. An answer whose data didn't change is written with its new time alone; the Hub's index compares the new envelope with `Engine.Envelope`, and puts a change that only moves a fresh record's time later, its annotations and resource version aside, without queuing its keys, so that no rule runs again at a renewal; the run that the earlier expiry queued runs once and writes nothing.
2. **An input:** a change of a record that the operation consumes with `Ask`, about the subject, asks again: a new digest, a new record, one that went. A type consumed with `Ignore` asks nothing.
3. **A feed:** `Feed` asks again the subjects named, or every answer of the collector. A feed's new version also reaches the stamps of the answers that follow.
4. **After a restart,** once the Hub has loaded its records: an answer whose `AnnotationInputs` differs from the digest of its current inputs, or whose `AnnotationFeeds` from the collector's current feeds, is asked again; no other is.
5. **Answers that nothing needs:** an `EverySubject` answer goes 24 hours after the last stream record about its subject went, unless one came back meanwhile; an `OnRequest` answer goes at its maximum age once `Readers` gives no run.

- [ ] **Step 1: Write the failing tests**

`upkeep_test.go`, with Task 12's fakes:
- `TestAnAnswerIsAskedAgainAtTwoThirdsOfItsMaxAge`: of a type of 90 minutes, asked again at 60; at 89 the engine still reads the first as fresh; the new answer's time is the ask's.
- `TestARenewalOfAnUnchangedAnswerRunsNoRule`: through the Hub, the renewal moves the answer's time, and the Hub's `RunsStarted` stays until the earlier expiry.
- `TestAnInputThatAsksAgainAsksAgainAndAnIgnoredOneDoesnt`: a new SBOM asks `match` again; a changed presence asks `scan` nothing.
- `TestAFeedChangeAsksAgainTheSubjectsItNames` and `TestAFeedChangeWithoutSubjectsAsksAgainEveryAnswer`.
- `TestARestartAsksAgainOnlyTheAnswersWhoseInputsOrFeedsChanged` (Review Focus 5): three stored answers, one whose SBOM changed and one whose feed moved while the runtime was down: a new runtime asks those two, not the third.
- `TestEverySubjectAnswersGoADayAfterTheirSubjectsLastStreamRecord`: at 23h59 they stay; at 24h they go; a presence back after 2 hours keeps them, and asks nothing.
- `TestAnOnRequestAnswerIsRenewedWhileARunReadsItAndGoesAfter`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/hub/operations/ -run 'Again|Input|Feed|Restart|Go|Renewed' -v`
Expected: FAIL: the build finds no `Runtime.Feed`.

- [ ] **Step 3: Write the upkeep and wire the feeds**

- [ ] **Step 4: Run them and see them pass**

Run: `go test -race ./internal/controller/hub/operations/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/controller/hub internal/engine internal/setup
git commit -m "feat: keep answers current, ask again on inputs and feeds, and remove what nothing needs"
```

---

### Task 14: The workloads collector, with presence

**Files:**
- Create: `sdk/evidence/presence.go`, `sdk/evidence/schemas/ch.bedag.vexplain.presence.v1alpha1.json`, `sdk/evidence/schema.go`, `sdk/evidence/presence_test.go`, `sdk/conformance/presence.go`, `sdk/conformance/presence_test.go`
- Modify: `collectors/workloads/cmd/main.go`, `collectors/workloads/cmd/main_test.go`, `collectors/workloads/internal/presence/watcher.go`, `build.go` and their tests and fixtures, `collectors/workloads/go.mod`
- Test: `sdk/evidence/presence_test.go`, `sdk/conformance/presence_test.go`, the collector's tests

**Interfaces:**
- Consumes: Tasks 2 to 5.
- Produces:

```go
package evidence
const TypePresence = "ch.bedag.vexplain.presence.v1alpha1" // about an Image; its resources are the workloads that run it
var KindImage = schema.GroupKind{Group: "vexplain.bedag.ch", Kind: "Image"} // keyed by the digest of what runs; Fleet
// WorkloadKinds are the kinds of workload that the built-in collectors name; a pod whose controller is of another kind
// is named itself.
var WorkloadKinds = []schema.GroupKind{{Group: "apps", Kind: "Deployment"}, {Group: "apps", Kind: "StatefulSet"},
	{Group: "apps", Kind: "DaemonSet"}, {Group: "batch", Kind: "CronJob"}, {Group: "batch", Kind: "Job"}, {Kind: "Pod"}}
// Presence, PresenceWorkload, PresencePod, PresenceContainer: v1alpha1's, but PresenceWorkload.Subject goes, since the
// record's resources name the workloads.
func Schema(evidenceType string) ([]byte, bool) // the JSON Schema of a built-in type; false for another
```

The collector declares the role `Spoke`, the kind `KindImage` with scope `Fleet`, presence about `KindImage` with `WorkloadKinds` as its resources and maximum age 0, and the permissions it has today. Per image digest that its cluster runs it keeps one presence record, whose resources are the workloads, each of `WorkloadKinds` or else the pod itself, and whose data still lists every workload with its pods, their nodes and their platforms, as today. It puts it, deletes it when the image no longer runs, and calls `Synced` once its cache's first state is sent.

The conformance kit's presence check comes back on the new presence: it applies the scope, leaves out vexplain's own pods, and gives each listed pod its node and its platform, now with the record's resources as the workloads.

- [ ] **Step 1: Write the failing tests**

- `presence_test.go` in `sdk/evidence`: `TestTheBuiltInTypesHaveSchemas`: presence data built with the Go types passes `Schema`'s schema; an empty workloads list is `[]`.
- The collector, beside its ported tests: `TestPresenceIsAboutTheImageAndNamesItsWorkloads`: a Deployment and a bare pod running one digest give a record about `{vexplain.bedag.ch, Image, sha256:…}` whose resources are the Deployment and the Pod. `TestAPodOfAnotherControllerIsNamedItself`: a pod owned by `example.com/Rollout` is a resource of kind `Pod`, and its workload stays in the data. `TestTheCollectorConforms`: the kit, the presence check included, over envtest.
- `sdk/conformance/presence_test.go`: v1alpha1's cases on the new presence.

- [ ] **Step 2: Run them and see them fail**

Run: `cd sdk && go test ./evidence/ ./conformance/ -v; cd ../collectors/workloads && go test ./... -v`
Expected: FAIL: the build finds no `evidence.TypePresence` of the new SDK.

- [ ] **Step 3: Write the types, the check and the collector on v1alpha2**

- [ ] **Step 4: Run them and see them pass**

Run: `cd sdk && go test ./evidence/ ./conformance/ -v && cd ../collectors/workloads && go test -race ./... -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add sdk/evidence sdk/conformance collectors/workloads
git commit -m "feat: deliver the presence of each image on the v1alpha2 contract"
```

---

### Task 15: The scanner, one SBOM per image

**Files:**
- Create: `sdk/evidence/sbom.go`, `sdk/evidence/schemas/ch.bedag.vexplain.sbom.v1alpha1.json`, `sdk/evidence/sbom_test.go`
- Modify: `collectors/scanner/cmd/main.go` and its tests; `collectors/scanner/internal/scan/operation.go`, `platforms.go`, `check.go`, `credentials.go` and their tests; `collectors/scanner/internal/result/result.go`, `codec.go`, `platform.go`, `schema/ch.bedag.vexplain.scanner.image-contents.v1alpha1.json` and their tests; `collectors/scanner/go.mod`
- Test: `sbom_test.go`, the scanner's tests

**Interfaces:**
- Consumes: Task 14's presence; Tasks 2 to 5.
- Produces:

```go
package evidence
const TypeSBOM = "ch.bedag.vexplain.sbom.v1alpha1" // about an Image: the union of what its running platforms hold
type SBOM struct {
	Packages  []SBOMPackage  `json:"packages"`  // the union by ID; [] when none
	Platforms []SBOMPlatform `json:"platforms"` // each platform that ran it at the scan, scanned or not
}
// SBOMPackage: v1alpha1's, and Platforms []string `json:"platforms"`: those it was found on, sorted.
type SBOMPlatform struct {
	Platform          string             `json:"platform"`
	Digest            string             `json:"digest,omitempty"` // the platform manifest's; absent when not scanned
	CoveragePercent   int32              `json:"coveragePercent"`  // 0 for a platform that couldn't be scanned
	Failure           string             `json:"failure,omitempty"`
	Distro            *Distro            `json:"distro,omitempty"`
	Producer          *Producer          `json:"producer,omitempty"`
	CatalogerFailures []CatalogerFailure `json:"catalogerFailures,omitempty"`
	Document          *SBOMDocument      `json:"document,omitempty"`
}
// Distro, Producer, CatalogerFailure, SBOMDocument and the formats: v1alpha1's.
```

```go
package result // collectors/scanner/internal/result
// EvidenceType stays ch.bedag.vexplain.scanner.image-contents.v1alpha1, now about an Image:
type ImageContents struct {
	Platforms []Manifest `json:"platforms"` // a Manifest per platform scanned
}
```

The scanner declares the role `Hub`, the SBOM and the image contents about `KindImage` with maximum age 0, and the operation `scan`: subject `KindImage`, producing both, consuming presence with `Ignore`, `EverySubject`, timeout 600 seconds. Its permissions lose `nodes`, since presence gives each pod's platform. A scan takes its repositories from the presence inputs, its pods from the presence inputs of its own cluster (`Context.Cluster`) for their pull secrets, and its platforms from the pods of every presence input; it scans them in one Job, as today. The SBOM is current until replaced, so a platform that starts running the image after its scan isn't scanned until the SBOM goes: deleting it on the hub has it scanned again (Task 12), and docs/collectors.md says so. Its answer: the SBOM, whose packages are the union by ID with the platforms each was found on, and whose record's coverage is the lowest of the platforms, a platform without a manifest counting 0 with `failure: NoMatchingPlatform`; and the image contents, with the same coverage. A scan that fails is a status: `PullFailed` `UNAVAILABLE`, `Unauthorized` `PERMISSION_DENIED`, `NotFound` `NOT_FOUND`, `TimedOut` `DEADLINE_EXCEEDED`, `NoMatchingPlatform` for every platform, `TooLarge` and no pod or platform `FAILED_PRECONDITION`, `CatalogFailed` and `Internal` `INTERNAL`, each with today's message.

- [ ] **Step 1: Write the failing tests**

- `sbom_test.go`: an SBOM of two platforms passes `Schema`'s schema.
- The scanner, beside its ported tests: `TestAScanTakesItsRepositoriesPodsAndPlatformsFromItsInputs`: presence from `local`, with a pod on `linux/amd64`, and from `cluster-b`, with one on `linux/arm64`: the Job pulls with the pull secrets of the pod of `local` alone, for both platforms. `TestTheSBOMIsTheUnionOfItsPlatforms`: amd64 and arm64 share a package's ID and hold one package each of their own: three packages, the shared one naming both platforms; coverages 95 and 80 give the record 80. `TestAPlatformThatCouldntBeScannedCountsAsZero`: a pod on `linux/s390x`, which the image lacks: that platform has coverage 0 and `NoMatchingPlatform`, and the record 0. `TestAFailedScanIsAStatus`: a table of the reasons above. `TestTheScannerConforms`, with an invocation over a fake Job runner.

- [ ] **Step 2: Run them and see them fail**

Run: `cd collectors/scanner && go test ./... -v`
Expected: FAIL: the build finds no `evidence.TypeSBOM` of the new SDK.

- [ ] **Step 3: Write the SBOM and the scanner on v1alpha2**

- [ ] **Step 4: Run them and see them pass**

Run: `cd sdk && go test ./evidence/ -v && cd ../collectors/scanner && go test -race ./... -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add sdk/evidence collectors/scanner
git commit -m "feat: scan each image once, over every platform the fleet runs it on"
```

---

### Task 16: Vulnerability matching per image, its database a feed

**Files:**
- Create: `sdk/evidence/vulnerable_packages.go`, `sdk/evidence/schemas/ch.bedag.vexplain.vulnerable-packages.v1alpha1.json`, `sdk/evidence/vulnerable_packages_test.go`
- Modify: `collectors/vulnerabilities/cmd/main.go` and its test; `collectors/vulnerabilities/internal/match/operation.go`, `document.go`, `targets.go`, `database.go` and their tests; `collectors/vulnerabilities/go.mod`
- Delete: `collectors/vulnerabilities/internal/describe/`
- Test: the new test, the collector's tests

**Interfaces:**
- Consumes: Task 15's SBOM; Tasks 2 to 5.
- Produces:

```go
package evidence
const TypeVulnerablePackages = "ch.bedag.vexplain.vulnerable-packages.v1alpha1" // about an Image
type VulnerablePackages struct {
	Vulnerabilities []Match `json:"vulnerabilities"` // [] when none, never null: "no" is an answer
}
// Match and CVSS: v1alpha1's.
```

The collector declares the role `Hub`, the vulnerable packages about `KindImage` with maximum age 0, a stream that carries no record, the operation `match`: subject `KindImage`, producing the vulnerable packages, consuming the SBOM with `Ask`, `EverySubject`, timeout 300 seconds; the schedule `database`; and the feed `vulnerability-db`, the version of the database in use, through `Feeder`. `describe` goes, with `TypeDescription`. `match` matches the document of each scanned platform, or its packages without one, and answers the union by vulnerability and package ID, with the SBOM's coverage; before it has a database it fails with `UNAVAILABLE`, "no vulnerability database yet". Its Watch calls `Synced` at once, and `FeedChanged` without subjects each time the database in use is replaced.

- [ ] **Step 1: Write the failing tests**

- `vulnerable_packages_test.go`: the data passes `Schema`'s schema, and an empty list is `[]`.
- The collector, beside its ported match tests: `TestMatchFindsTheVulnerabilitiesOfEveryPlatform` (a package vulnerable only on arm64 is found); `TestTheAnswerCarriesTheSBOMsCoverage`; `TestNoVulnerabilityIsAnEmptyList`; `TestNoDatabaseYetIsUnavailable`; `TestANewDatabaseIsAFeedChangeWithoutSubjects`: after an update its stream sends a `FeedChange` of `vulnerability-db` at the new version, and `GetInfo` lists it; `TestTheCollectorConforms`.

- [ ] **Step 2: Run them and see them fail**

Run: `cd collectors/vulnerabilities && go test ./... -v`
Expected: FAIL: the build finds no `evidence.TypeVulnerablePackages`.

- [ ] **Step 3: Write the type and the collector on v1alpha2; remove describe**

- [ ] **Step 4: Run them and see them pass**

Run: `cd sdk && go test ./evidence/ -v && cd ../collectors/vulnerabilities && go test -race ./... -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add -A sdk/evidence collectors/vulnerabilities
git commit -m "feat: match each image's SBOM, with the vulnerability database as a feed"
```

---

### Task 17: Network reach on the new record

**Files:**
- Create: `sdk/evidence/exposure.go`, `sdk/evidence/schemas/ch.bedag.vexplain.exposure.v1alpha1.json`, `sdk/evidence/exposure_test.go`
- Modify: `collectors/network-reach/cmd/main.go` and its test; `collectors/network-reach/internal/exposure/watcher.go`, `build.go`, `external.go`, `reach.go` and their tests and fixtures; `collectors/network-reach/go.mod`
- Test: the new test, the collector's tests

**Interfaces:**
- Consumes: Task 14's `WorkloadKinds`; Tasks 2 to 5.
- Produces:

```go
package evidence
const TypeExposure = "ch.bedag.vexplain.exposure.v1alpha1" // about a workload
// Exposure and its parts: v1alpha1's, but EntryPoint.Subjects and EntryPointSubjects go, since subjects are no longer
// strings: a rule builds its keys from an entry point's addresses.
```

The collector declares the role `Spoke`, and exposure with `WorkloadKinds` as its subjects and as its resources, maximum age 0. Each record is about the workload, a pod whose controller is of another kind being its own, and names it as its one resource. Everything else stays as today.

- [ ] **Step 1: Write the failing tests**

- `exposure_test.go`: the data passes `Schema`'s schema, and the empty lists are `[]`.
- The collector, beside its ported tests: `TestExposureIsAboutTheWorkload`: a Deployment and a StatefulSet give one record each, about it and naming it; `TestAPodOfAnotherControllerIsItsOwnSubject`; `TestTheCollectorConforms`.

- [ ] **Step 2: Run them and see them fail**

Run: `cd collectors/network-reach && go test ./... -v`
Expected: FAIL: the build finds no `evidence.TypeExposure` of the new SDK.

- [ ] **Step 3: Write the type and the collector on v1alpha2**

- [ ] **Step 4: Run them and see them pass**

Run: `cd sdk && go test ./evidence/ -v && cd ../collectors/network-reach && go test -race ./... -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add sdk/evidence collectors/network-reach
git commit -m "feat: deliver each workload's exposure on the v1alpha2 contract"
```

---

### Task 18: Secrets in configuration

**Files:**
- Create: `collectors/config-secrets/go.mod`, `go.sum`, `Dockerfile`, `cmd/main.go`, `cmd/main_test.go`, `internal/secrets/watcher.go`, `internal/secrets/detect.go`, `internal/secrets/names.go`, `internal/secrets/types.go`, `internal/secrets/schema/ch.bedag.vexplain.config-secrets.v1alpha1.json`, and their tests; `collectors/config-secrets/use-case/rules.yaml`, `use-case/playbook.yaml`, `use-case/kustomization.yaml`; `config/collectors/config-secrets.yaml`; `internal/playbook/configsecrets_test.go`
- Modify: `config/collectors/kustomization.yaml`, `config/rbac/collector.yaml` (the ceiling grants ConfigMaps' `get;list;watch` cluster-wide, if it doesn't yet), `go.work`, `Dockerfile` (the module's manifests), `Makefile` (`CONFIG_SECRETS_IMG`, its build in `docker-build`, its image in `set-images`)
- Test: the collector's tests, `internal/playbook/configsecrets_test.go`

**Interfaces:**
- Consumes: Task 14's `WorkloadKinds`, `sdk/workloads.ResolveOwner`, `sdk/scope`; Tasks 2 to 5; phase 4's `playbook.Compile` and `Judge`.
- Produces:

```go
package secrets // collectors/config-secrets/internal/secrets
const Type = "ch.bedag.vexplain.config-secrets.v1alpha1" // about a ConfigMap
type ConfigSecrets struct {
	Keys []SuspiciousKey `json:"keys"` // the suspicious keys alone; [] when none
}
type SuspiciousKey struct {
	Key            string   `json:"key"`
	Detectors      []string `json:"detectors"`      // the IDs of gitleaks' rules that matched the value, sorted; [] when none
	SuspiciousName bool     `json:"suspiciousName"` // the key's name alone looks like a credential's
	ReadBy         []Reader `json:"readBy"`
}
type Reader struct {
	Group string   `json:"group"` // "" for the core group
	Kind  string   `json:"kind"`
	Name  string   `json:"name"` // in the ConfigMap's namespace
	Via   []string `json:"via"`  // env, envFrom, volume; sorted
}
func Detect(value string) []string // gitleaks' default rules; never returns or keeps the value
func SuspiciousName(key string) bool
```

The collector declares the role `Spoke`, the type about `{"" ConfigMap}` with `ConfigMap` and `WorkloadKinds` as its resources and maximum age 0, a settings schema that takes no setting, and the permissions: `configmaps` and `pods` `get;list;watch`, `replicasets` and `jobs` `get`, cluster-wide. It watches every ConfigMap and Pod within the OperatorConfig's scope. Per ConfigMap it puts one record: its resources the ConfigMap and the workloads whose pods read it through `env`, `envFrom` or a volume (a projected one included), each resolved with `ResolveOwner`, a pod whose controller isn't of `WorkloadKinds` named itself; its coverage the share of its keys that it could read, those of `binaryData` counting as unread, 100 for an empty ConfigMap. A key is suspicious when `Detect` finds a rule in its value or `SuspiciousName` holds: a word of its name, split at `_`, `-`, `.` and between lower and upper case, lowercased, or two neighbours joined, is one of `password`, `passwd`, `pwd`, `secret`, `token`, `apikey`, `credential`, `credentials`, `privatekey`, `accesskey`, `auth`. `Detect` runs gitleaks v8's default configuration, through its `detect` package as the version pinned in `go.mod` offers it, and keeps each finding's rule ID alone. No value, part of one or hash of one leaves `Detect`: not into the record, a log, an error or a metric.

The use case, `use-case/`: the Rules `config-secret-known-format` (Fail, `secrets.keys.exists(k, size(k.detectors) > 0)`, message `'a value matches a known credential format: ' + secrets.keys.filter(k, size(k.detectors) > 0).map(k, k.key + ' (' + k.detectors.join(', ') + ')').join(', ')`), `config-secret-suspicious-name` (Warn, `secrets.keys.exists(k, k.suspiciousName)`, message `'a key is named like a credential: ' + secrets.keys.filter(k, k.suspiciousName).map(k, k.key).join(', ')`) and `config-secret-clean` (Pass, `meta.secrets.coveragePercent == 100 && size(secrets.keys) == 0`, message `'no value or key name looks like a credential'`), each with the input `secrets` of the type; and the Playbook `config-secrets`, subject `{kind: ConfigMap}`, report `ConfigMap` and the workload kinds but `Pod`, rules in that order. The Collector `config-secrets` joins `config/collectors`, so that the default and spoke installs run it.

- [ ] **Step 1: Write the failing tests**

The collector's, each credential built at run time:
- `TestAKnownCredentialFormatIsReportedByItsDetectorNeverItsValue`: a value of `AKIA` and 16 random characters of `A–Z2–7` from `crypto/rand` lists its key with the detector `aws-access-token`; the record's JSON holds neither the value nor its SHA-256 in hex.
- `TestASuspiciousNameAloneIsReported`: `DB_PASSWORD: not-set` has `suspiciousName: true` and no detector.
- `TestSuspiciousName`: a table: `DB_PASSWORD`, `api-token`, `apiKey`, `client.secret`, `privateKey` hold; `log_level`, `cache_key`, `author` don't.
- `TestReadersAreTheWorkloadsThatReadTheConfigMap`: a Deployment through `envFrom`, a StatefulSet through a projected volume, a CronJob through `env`: each in `readBy` with its `via`, and among the resources with the ConfigMap.
- `TestCoverageIsTheShareOfKeysItCouldRead`: three keys in `data` and one in `binaryData` give 75.
- `TestTheWatchFollowsConfigMapsAndPods`: over envtest, a changed value, a new reader and a deleted ConfigMap each reach the sink.
- `TestNothingItLogsHoldsAValue`: the collector's slog output over a ConfigMap with a credential holds no part of it.
- `TestTheCollectorConforms`.

`internal/playbook/configsecrets_test.go` reads `use-case/` and the type's schema from the collector's directory, compiles them with a catalog that declares the type with its schema, and judges a ConfigMap: a key with a detector fails by `config-secret-known-format`; a suspicious name alone warns by `config-secret-suspicious-name`; no key at coverage 100 passes by `config-secret-clean`; no key at coverage 75 is warn, settled by no rule.

- [ ] **Step 2: Run them and see them fail**

Run: `cd collectors/config-secrets && go test ./...; cd ../.. && go test ./internal/playbook/ -run ConfigSecrets -v`
Expected: FAIL: the module and the use case don't exist.

- [ ] **Step 3: Write the collector, its use case and its install**

Pin gitleaks v8's current release in `go.mod`, and run `go mod tidy` in the module.

- [ ] **Step 4: Run them and see them pass**

Run: `cd collectors/config-secrets && go test -race ./... -v && cd ../.. && go test ./internal/playbook/ -v && make docker-build CONFIG_SECRETS_IMG=config-secrets:dev VERSION=dev`
Expected: PASS, and the image builds.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add collectors/config-secrets config/collectors config/rbac internal/playbook go.work go.work.sum Dockerfile Makefile
git commit -m "feat: add a collector of secrets in configuration, with its rules and playbook"
```

---

### Task 19: Advisories and the v1alpha1 contract go

**Files:**
- Delete: `collectors/advisories/`, `config/collectors/advisories.yaml`, `sdk/v1alpha1/`, `sdk/proto/vexplain/collector/v1alpha1/`, `sdk/proto/io/cloudevents/`, `sdk/api/collector/v1alpha1/`
- Modify: `go.work`, `go.work.sum`, `Dockerfile`, `Makefile` (`ADVISORIES_IMG` and its build), `config/collectors/kustomization.yaml`, `config/collectors/runtimeconfigs.yaml` (the advisories' runtime config), `config/spoke/kustomization.yaml` (its patch for advisories), `sdk/buf.gen.yaml` (its comment on the CloudEvents proto), `sdk/go.mod`, `sdk/go.sum`, `internal/setup/install_test.go`
- Test: `internal/setup/install_test.go`

**Interfaces:**
- Consumes: Tasks 14 to 18, after which nothing imports `sdk/v1alpha1`.
- Produces: no type; one contract, `v1alpha2`.

- [ ] **Step 1: Write the failing test**

`install_test.go`, `TestTheInstallsShipTheBuiltInCollectors`: the default install's Collectors are `config-secrets`, `network-reach`, `scanner`, `vulnerabilities` and `workloads`; the spoke install's `config-secrets`, `network-reach` and `workloads`; no runtime config is named `advisories`.

- [ ] **Step 2: Run it and see it fail**

Run: `go test ./internal/setup/ -run TestTheInstallsShipTheBuiltInCollectors -v`
Expected: FAIL: the default install still ships `advisories`.

- [ ] **Step 3: Delete what goes, and tidy**

`go mod tidy` in `sdk`; `make proto`; `grep -rn 'sdk/v1alpha1\|cloudevents\|advisories' --include='*.go' --include='*.yaml' --include=Makefile --include=Dockerfile . | grep -v _parked` finds nothing but the AgentProfile's default named under Scope and seams.

- [ ] **Step 4: Run it and see it pass**

Run: `go test ./internal/setup/ -v && make proto-check`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add -A collectors config sdk go.work go.work.sum Dockerfile Makefile internal/setup
git commit -m "chore: remove the advisories collector and the collector API v1alpha1"
```

---

### Task 20: End-to-end on kind with real collectors

**Files:**
- Create: `test/e2e/kind-config.yaml`, `test/e2e/images/linked/Dockerfile`, `test/e2e/offline/kustomization.yaml`, `test/e2e/offline/registry-login.yaml`, `test/e2e/collectors_test.go`
- Modify: `Makefile` (`setup-test-e2e` starts the local registry and gives the cluster `test/e2e/kind-config.yaml`; `cleanup-test-e2e` removes the registry; `test-e2e`'s timeout 90 minutes), `test/e2e/config/kustomization.yaml` (the built-in collectors, the offline component, an OperatorConfig with a scope), `test/e2e/e2e_suite_test.go` (the collectors' images)
- Test: `test/e2e/collectors_test.go`

**Interfaces:**
- Consumes: every task before; the harness of `3c3e7f1^` (the commit before phase 1 removed the old data plane), whose local registry, kind config, offline overlay and planted image `linked` this task restores: `git show '3c3e7f1^:test/e2e/kind-config.yaml'`, `'3c3e7f1^:test/e2e/images/linked/Dockerfile'`, `'3c3e7f1^:test/e2e/offline/kustomization.yaml'`, `'3c3e7f1^:test/e2e/offline/registry-login.yaml'`, and the targets `setup-test-e2e` and `e2e-cluster` of `'3c3e7f1^:Makefile'`, without its second cluster.
- Produces: phase 3's specs.

The install of the suite: `test/e2e/config` gains `config/collectors`, the component `test/e2e/offline` (the vulnerabilities collector's `databaseUpdates: Offline` and `seedDatabase: /opt/grype-db`; the scanner's mirror of `localhost:5001` at `http://vexplain-e2e-registry:5000`, and its login), and an OperatorConfig named as `config/samples` names one, with `scope.includeNamespaces: {matchLabels: {e2e.vexplain.bedag.ch/collect: "true"}}`, so that the collectors read only the suite's namespaces. `BeforeSuite` builds the collectors' images with `make docker-build VULNERABILITIES_DB=true` and loads them into kind, but the scanner's, which it pushes to the local registry, as its scan Jobs pull their own image by digest; it builds `linked` and pushes it there. The Collectors name the images as `set-images` writes them.

- [ ] **Step 1: Write the failing specs**

`collectors_test.go` (`//go:build e2e`), `Describe("Phase 3: collectors", Ordered, …)`, its namespace `team-c` labelled `e2e.vexplain.bedag.ch/collect: "true"`; `AfterEach` adds the last 200 log lines of the manager and of each collector to the report when a spec failed; each assertion an `Eventually` of 10 minutes:
- `It("deploys the built-in collectors, and each declares itself in the catalog")`: every Collector is Ready; the hub holds a record of `ch.bedag.vexplain.collector.v1alpha1` from `workloads`, `network-reach` and `config-secrets` of `local`, and from `scanner` and `vulnerabilities` without a cluster.
- `It("scans an image that runs, matches its packages, and fails its Deployment on a vulnerable package")`: the Rule `e2e-collected-affected` (Fail, `true`, `'the image holds ' + finding.packageID`) and the Playbook `e2e-collected-cves` (subject `vexplain.bedag.ch/Image`, report `apps/Deployment`, findings `ch.bedag.vexplain.vulnerable-packages.v1alpha1`, `vulnerabilities`, `[vulnerabilityID, packageID]`); the Deployment `team-c/linked` running `localhost:5001/linked@<digest>`: the hub holds its presence, copied from `local`, its SBOM and its vulnerable packages; the Deployment has a fail Result by `e2e-collected-affected` whose finding's `packageID` names `libxml2`, and its Report holds that row.
- `It("stores an SBOM above 64 KiB gzipped, and kubectl shows its encoding")`: the image's SBOM has `dataContentEncoding: gzip`, `binaryData` and no `data`.
- `It("fails a ConfigMap that holds a credential, warns on a key named like one, and passes a clean one")`: the use case applied from `collectors/config-secrets/use-case`; ConfigMaps `leaky` (`AWS_KEY`: `AKIA` and 16 random characters, built at run time), `suspicious` (`db_password: not-set`) and `clean` (`log_level: info`), and a Deployment `reader` reading `leaky` through `envFrom`: `leaky` and `reader` fail by `config-secret-known-format`, `suspicious` warns by `config-secret-suspicious-name`, `clean` passes by `config-secret-clean`; `kubectl get` of every Evidence, Result and Report as JSON holds no part of the credential.
- `It("holds a collector's findings open while it is out of reach, and settles them again once it is back")` (Review Focus 1): `config-secrets` with `graceSeconds: 120` and then a setting it doesn't take: once Ready is False with `SettingsInvalid`, within 4 minutes `leaky`'s results are warn, "held open: config-secret-known-format couldn't run: no fresh record of ch.bedag.vexplain.config-secrets.v1alpha1"; the setting removed, they fail again.

`AfterSuite` also finds no restart of a collector's pod.

- [ ] **Step 2: Run them and see them fail**

Run: `make test-e2e`
Expected: FAIL on the first new spec while the install has no collectors.

- [ ] **Step 3: Write the harness, the install and the specs**

- [ ] **Step 4: Run them and see them pass**

Run: `make test-e2e`
Expected: PASS: every spec of phases 1, 2, 4 and 5, and phase 3's five, and `AfterSuite` finds no restart. `make cleanup-test-e2e` has removed the cluster and the registry.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add test/e2e Makefile
git commit -m "test: run the built-in collectors end to end on kind"
```

---

### Task 21: The docs describe the collectors

**Files:**
- Modify: `docs/collectors.md` (rewritten), `README.md`, `AGENTS.md`, `templates/collector/README.md`
- Test: the link check of phase 1's Task 8

**Interfaces:**
- Consumes: the names of Tasks 1 to 20.
- Produces: nothing that code uses.

- [ ] **Step 1: Run the link check**

```bash
for f in README.md AGENTS.md docs/collectors.md; do grep -oE '\]\([^)#]+' "$f" | cut -c3- | grep -v '://' | while read -r p; do test -e "$(dirname "$f")/$p" || echo "missing in $f: $p"; done; done
```

Expected: no output, before and after.

- [ ] **Step 2: Rewrite the docs**

- `docs/collectors.md`, for an author of a collector, in a human reader's words: what a collector is and why vexplain writes its records; the Collector resource (`package`, `settings`, `triggers`, `produces`, `graceSeconds`, `maxConcurrentOperations`, the status with its refusals and `Conflicted`); the record; streams, bookmarks and the heartbeat; operations, their inputs and answers, "no" as a record, failures as gRPC statuses; schedules and feeds; kinds, types and the catalog, with one producer per type and its `TypeConflict`; the limits of Global Constraints; the SDK, starting from `templates/collector`; the conformance kit and `vexplain-conformance`; the built-in collectors and their types, and the secrets use case with how to apply it; the design for the reasons. On the scanner it says that an SBOM has no maximum age and lists the platforms that it scanned, that a platform which starts running the image later isn't scanned until the SBOM goes, that deleting the image's SBOM on the hub has it scanned again, and that a playbook can guard by comparing the SBOM's platforms with presence's. It replaces the document of before V1.
- `README.md`: the status gains phase 3 in a paragraph: collectors deliver evidence on `vexplain.collector.v1alpha2`; vexplain writes their records into the spoke API server, the hub copies its own cluster's and asks the operations; the catalog comes from the collectors' heartbeats; the built-in collectors; how to read evidence (`kubectl get evidences.cluster.vexplain.bedag.ch`, the columns); the bullet on `docs/collectors.md` drops it from the documents phase 3 rewrites.
- `AGENTS.md`, Code conventions: the layout names `internal/collector/records` and `internal/collector/streams` among what every mode runs, `internal/controller/hub/copier` and `internal/controller/hub/operations` among the hub's, and `internal/catalog` beside the engine's packages without a Kubernetes client; the depguard bullets as Global Constraints sets them; the roles' new grants; the commands table gains `go run ./sdk/cmd/vexplain-conformance`.

- [ ] **Step 3: Run the link check again, then gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add docs/collectors.md README.md AGENTS.md templates/collector/README.md
git commit -m "docs: describe collectors on the v1alpha2 contract"
```

---

## Self-review

**Coverage of the design:**
1. Section 18's step 1, the contract: Task 1 (the proto), Tasks 2 to 4 (the SDK: records and their encoding, checks, streams, operations, schedules, feeds), Task 5 (the conformance kit, its command, the template), Task 19 (v1alpha1 goes).
2. Step 2, the record in the API servers: Task 6 (`dataContentEncoding`, `binaryData`, columns, names and labels).
3. Step 3, the runtime on a cluster and the hub's copy of its own: Tasks 8 and 9 (records, streams, heartbeats, refusals, a collector's deletion), Task 10 (the copier).
4. Step 4, the catalog: Task 11 (union of fresh declarations, one producer per type, schemas made CEL types, conflicts, maximum ages, generation, a collector out of reach), with Task 7's `Conflicted`.
5. Step 5, operations on the hub: Task 12 (triggers, inputs, answers, failures, backoff, concurrency, the engine's asking, why a finding stays open) and Task 13 (renewal at two thirds, `onChange`, feeds, restarts, removal).
6. Step 6, the collectors: Tasks 14 to 18, and advisories' removal in Task 19.
7. Step 7, the end-to-end suite: Task 20, with the earlier phases' specs kept green on stand-ins since Tasks 6, 10 and 11.
8. Sections 5 and 15: Task 7 (the package required, `spec.mcp` gone, `UnsupportedAPIVersion`, refusals, the grace and concurrency fields), Task 6 (kubectl). Section 10's guarantees: who said it (Tasks 8, 9), only what was declared and its shape (Tasks 2, 9, 12), current (Tasks 9, 11, 13), coverage (Tasks 14 to 18), "no" (Tasks 4, 12, 16), whole or nothing (Tasks 2, 4, 9, 12), no secret values (Task 18), refusals (Tasks 7, 9, 12). Section 17: the data plane's sections in Tasks 1, 11 to 13; `docs/collectors.md` in Task 21.

**Decisions this plan makes,** beyond the design and the owner's three decisions: room for the triage plane's `vexplain-mcp`, through `Ask` on a whole subject and the hub's labels of subject and type; a producer's version skew across clusters read untyped rather than in conflict; the v1alpha1 SDK moved aside so every commit builds; the reserved type's subject, and its data, the declaration with the effective maximum ages and grace; the heartbeat also renewed for a Ready collector without a stream; a record without a fresh heartbeat of its source and cluster is stale; the catalog keeps fresh declarations only, as the design says, so a collector past its grace takes its types out until it is back; `Conflicted`, Gateway API's name, as a condition besides Ready; names hashed from type, subject, source and cluster, and labels, both checked by the servers; a digest annotation that leaves out time, so that a re-observed fact writes nothing; stamps as annotations; the hub's copy owning its cluster's records in the hub, so that the e2e suite's records of `local` enter through the spoke; a refused record deletes its subject's earlier record of the type; an answer with one refused record is refused whole; the decoded cap of 64 MiB; `OnRequest` types need a maximum age; inputs carry their source and cluster; operations need the hub role; the scanner's failures as gRPC codes; workloads of other controllers named by their pods; the secrets collector's word list and coverage; its use case beside it, out of the installs; the vulnerabilities collector's feed changes name no subject.

**Names used across tasks:**
- Task 1: `collectorv1alpha2` and its messages, `EventType_EVENT_TYPE_…`, `When`, `OnChange`, `KindScope`.
- Task 2: `collector.APIVersion`, `CompressAbove`, `MaxMessageSize`, `MaxDataBytes`, `RecordLimit`, `Ref`, `Record`, `Input`, `Record.Proto`, `RecordOf`, `InputOf`, `Kind`, `EvidenceType`, `Consumed`, `Operation`, `Capabilities`, `Feed`, `Feeder`, `CheckCapabilities`, `CapabilitiesOf`, `Capabilities.Proto`, `Refusal`, `Reason…`, `Checker`, `NewChecker`; `evidence.TypePattern`, `ValidType`, `TypeCollector`.
- Tasks 3 and 4: `WatchRequest`, `Sink` (`Put`, `Delete`, `Synced`, `FeedChanged`), `Watcher`, `BookmarkInterval`, `ErrTooLarge`, `InvokeRequest`, `Invoker`.
- Task 5: `conformance.Target` (with `BookmarkWithin`), `Invocation`, `Run`, `RunWith`; `vexplain-conformance`.
- Task 6: `DataContentEncoding`, `DataContentEncodingGzip`, `EvidenceName`, `LabelSource`, `LabelType`, `TypeLabelValue`, `Evidence.DerivedLabels`, `Evidence.Identify`, `registry.Column`, `records.Data`.
- Task 7: `KindScope`, `OnChange`, `OperationWhen`, `IntroducedKind`, `ConsumedType`, `RefusedType`, `CollectorFeed`, `ReasonUnsupportedAPIVersion`, `ConditionConflicted`, `ReasonTypeConflict`, `ReasonNoConflict`; `records.Declared`; `config.CollectorRuntime`, `CollectorReconciler.Runtimes`, `.Conflicts`; `Pool.Watch`, `Pool.Invoke`.
- Task 8: `records.AnnotationDigest`, `AnnotationInputs`, `AnnotationFeeds`, `ClusterEvidence`, `FleetEvidence`, `Declaration`, `Stream`, `DeclarationOf`, `DeclarationFrom`, `Heartbeat`, `Schema`.
- Task 9: `streams.Store` (`Name`, `Held`, `Put`, `Delete`, `Limit`), `SpokeStore`, `Watcher`, `Options`, `Runtime`, `New`; `hub.NewStore`.
- Task 10: `copier.Options`, `Copier`, `New`, `AnnotationCopyOf`; the e2e suite's `standIn`.
- Task 11: `playbook.Type.Subjects`, `.Conflict`, `Catalog.Fresh`; `catalog.New`, `Heartbeat`, `Collector`, `Changes`, `Operation`, `Put`, `Delete`, `Tick`, `MarkSynced`, `Generation`, `Conflict`, `Operations`, `Feeds`; `Engine.SourceChanged`.
- Tasks 12 and 13: `playbook.Record.Annotations`, `Input.Missing`; `engine.Options.Ask`, `.Why`, `Engine.Readers`; `operations.Invoker`, `Options`, `Runtime` (`Observe`, `Ask`, `Why`, `Feed`), `New`.
- Tasks 14 to 18: `evidence.TypePresence`, `KindImage`, `WorkloadKinds`, `Presence`, `Schema`, `TypeSBOM`, `SBOM`, `SBOMPlatform`, `TypeVulnerablePackages`, `VulnerablePackages`, `TypeExposure`; `result.ImageContents`; `secrets.Type`, `ConfigSecrets`, `SuspiciousKey`, `Reader`, `Detect`, `SuspiciousName`.

**Skipped:**
- Remote spokes' copies and catalogs (phase 6); conflicts of a remote spoke's Collector shown on that cluster.
- Naming the images that a vulnerability database update touches: every image is matched again after an update.
- Field selectors on Evidence: labels serve every lookup that this phase makes.
- A record keyed by a resource that points at another, such as a Role's bindings (data plane, section 3).
- Metrics of the runtimes (phase 8).
