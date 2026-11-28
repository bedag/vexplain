# V1 phase 2: the aggregated API servers and their storage — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Serve the `cluster` and `fleet` groups from vexplain's own aggregated API servers, one binary in two modes, with their objects in SQL, their serving certificates from vexplain's own authority, and an install for each, so that an SBOM larger than etcd allows is stored, read and watched with kubectl.

**Architecture:** A spike on kind first proves that a 5 MiB object passes the aggregation layer, and finds the limit to raise. Then each part comes behind a contract that an earlier task writes: the storage contract (`store.Store`, amended) with its in-memory and SQL stores, which pass one suite; an adapter from it to `k8s.io/apiserver`'s `storage.Interface`, on which the generic registry runs without a watch cache; registry strategies per kind that validate each object against the OpenAPI and the invariants that the types' docs state; the binary `cmd/apiserver`, `--mode=spoke` or `--mode=hub`. The manager issues each server's certificate from vexplain's authority and sets its APIService's `caBundle`. The end-to-end suite installs both servers on kind.

**Tech Stack:** Go 1.26.8; `k8s.io/apiserver` v0.36.0 (generic API server, generic registry, delegated authentication and authorization); the schema validation of `k8s.io/apiextensions-apiserver` v0.36.0 over `k8s.io/kube-openapi`; `database/sql` with `modernc.org/sqlite` (pure Go) and `github.com/jackc/pgx/v5/stdlib`; controller-runtime v0.24.1 and controller-tools v0.21.0; kustomize v5.8.1; testify, Ginkgo/Gomega; kind; docker.

**Spec:** docs/design/data-plane.md (sections 8, 9 and 10, phase 2), docs/design/architecture.md (sections 4–6 and 10), docs/decisions/0011, 0012 and 0013; the owner's scope for phase 2, and phase 1's notes carried forward.

## Global Constraints

- Gate before every commit: `make manifests generate && make proto-check && make lint && make test`, and from Task 4 on `&& make test-postgres` too.
- Focused runs: once `make setup-envtest kustomize` has run, `go test ./<pkg>/ -run … -v` works.
- Branch `feat/v1-phase2-apiservers`; never `main`, never pushed by the implementer.
- Commits: Conventional Commits, staged by path, no AI attribution and no `Co-authored-by`.
- Tests that need a cluster run on kind with `bin/kind-e2e.kubeconfig` (`make test-e2e`); `make test-postgres` needs docker and nothing else; never another cluster.
- `cluster.vexplain.bedag.ch` and `fleet.vexplain.bedag.ch` are never CRDs; the spoke API server serves the first, the hub API server the second.
- Hub and spoke stay separate: `internal/apiserver/cluster` and `internal/apiserver/fleet` never import each other; the spoke's versioned API is the only contract between them.
- Evidence `data` stays raw JSON (`runtime.RawExtension`), uncompressed.
- The request limit (Task 1's finding): `MaxRequestBodyBytes` and `JSONPatchMaxCopyBytes` of 12 MiB, 12582912 B.
- The servers' store options: `History` 1000, `HistoryBytes` 64 MiB, `Buffer` 16. Tests use `History` 100, `Buffer` 100.
- Names: Deployments, Services, ServiceAccounts and volume claims `vexplain-spoke-apiserver` and `vexplain-hub-apiserver` in `vexplain-system`; APIServices `v1alpha1.cluster.vexplain.bedag.ch` and `v1alpha1.fleet.vexplain.bedag.ch`; each server's Secret `<its Service>-tls`; image `APISERVER_IMG`, default `apiserver:latest`, the root Dockerfile's target `apiserver`.
- No `insecureSkipTLSVerify` anywhere, tests included.
- RBAC from `+kubebuilder:rbac` markers; bindings, and roles that carry an aggregation label, as YAML.
- Fixtures use neutral names: `cluster-a`, `team-a`, `team-b`, `shop`, `example.com`; evidence types such as `example.sbom.v1alpha1`.
- Go comments state their reason and cite no decision number (`make lint`).

## Review Focus

The inputs most likely to bite that the scope's own tests don't reach. Each has its test in the task named.

1. **A client that holds a resource version or a continue token from before the store was wiped or the server restarted:** its watch and its next page are refused with 410 Gone, so that it lists again; it is never served from a version that the new store reuses. Task 2, storetest subtest `versions grow across stores`; Task 5, `TestAnExpiredVersionIsGone`.
2. **A periodic bookmark while events still wait in the watch's buffer:** a bookmark never carries a version past an event that the watch hasn't sent, or an informer that reconnects after it skips that event. Task 5, `TestABookmarkNeverPassesAnUnsentEvent`.
3. **An update that changes nothing,** as a repeated apply or a controller that writes the same report again: no new version and no event. Task 5, `TestAnUpdateThatChangesNothingWritesNothing`.
4. **A ResourceReport whose scope names another namespace than its own:** refused, since a report in `team-a` about a resource of `team-b` would show `team-b`'s findings to `team-a`'s viewers. Task 6, `TestAReportStaysInTheNamespaceOfItsResource`.
5. **An APIService that lost its `caBundle`,** as one deleted and applied again: the manager sets it back within a minute, since until then the group is unavailable and namespace deletion waits in the whole cluster. Task 8, `TestEnsureAPIServersSetsARemovedBundleBack`.

---

### Task 1: Prove that a 5 MiB object passes the aggregation layer

What the spike proves: kube-apiserver's aggregation layer proxies a request to a server on `k8s.io/apiserver` and sets no limit of its own (kube-aggregator has none in its proxy); the generic server refuses a body above `server.Config.MaxRequestBodyBytes`, 3 MiB by default; with that limit raised, a 5 MiB Evidence is created, read and watched through kubectl and client-go.

What it doesn't test, and states from the source: client-go decodes a watch event of at most 16 MiB (`maxBytes` in `k8s.io/apimachinery/pkg/runtime/serializer/streaming`), so every informer can watch only an object well below it. The finding that later tasks set: `MaxRequestBodyBytes` and `JSONPatchMaxCopyBytes` of 12 MiB. That is more than twice the largest evidence of an image that `docs/measurements` records (4.9 MB before compression), and leaves 4 MiB below the watch's ceiling for what the server adds: metadata, managed fields, the event's envelope, escaped characters.

If the raised limit fails too, or the aggregator refuses at any size, stop and report the error to the owner: that would make storing an SBOM through the aggregation layer a design question.

The spike's server is a fixture of the suite, not vexplain's server. It serves phase 1's cluster Evidence type under a group of its own, `aggregation.vexplain.bedag.ch`, from a map, so that nothing of it meets the spoke API server, and it stays as the suite's check of the platform.

**Files:**
- Create: `test/aggregation/apiserver/main.go`, `test/aggregation/install.yaml`, `test/e2e/aggregation_test.go`
- Modify: `Dockerfile`, `test/internal/localcluster/localcluster.go`, `test/e2e/e2e_suite_test.go`, `go.mod`, `go.sum`
- Test: `test/e2e/aggregation_test.go`

**Interfaces:**
- Consumes: phase 1's `clusterv1alpha1.Evidence` and `EvidenceList`, `openapi.GetOpenAPIDefinitions`, the e2e harness.
- Produces:
  - the finding above, which Task 7 sets as `server.MaxRequestBytes`;
  - the Dockerfile's shape: a stage `builder` that downloads the modules and copies the source, and builds nothing; per binary a build stage (`manager-build`, `aggregation-apiserver-build`, each with its own `ARG TARGETOS` and `ARG TARGETARCH`) and a final stage on `gcr.io/distroless/static:nonroot` (`manager`, `aggregation-apiserver`). BuildKit builds only the stages that a target needs. Task 7 adds `apiserver` the same way;
  - `func ConnectTo(paths string, scheme *runtime.Scheme, tune ...func(*rest.Config)) (client.WithWatch, error)`, and `Connect` with the same result: `client.NewWithWatch` in place of `client.New`. The suite's `k8s` is a `client.WithWatch`.

- [ ] **Step 1: Write the failing specs**

`test/e2e/aggregation_test.go` (`//go:build e2e`), `Describe("The aggregation layer", Ordered, …)`:
- `BeforeAll`:
  - `docker build --target aggregation-apiserver -t example.com/vexplain-aggregation-apiserver:e2e .`, and `utils.LoadImageToKindClusterWithName`;
  - `kubectl apply -f test/aggregation/install.yaml`;
  - `cert.GenerateSelfSignedCertKey("aggregation-apiserver.vexplain-aggregation-test.svc", nil, nil)` (`k8s.io/client-go/util/cert`) gives the Secret `aggregation-apiserver-tls` of type `kubernetes.io/tls` in `vexplain-aggregation-test`, and a merge patch sets the certificate's PEM as `spec.caBundle` of the APIService `v1alpha1.aggregation.vexplain.bedag.ch`;
  - `kubectl wait --for=condition=Available apiservice/v1alpha1.aggregation.vexplain.bedag.ch --timeout=180s`;
  - `DeferCleanup` deletes the APIService first, so that discovery never names a server that is gone, and then `kubectl delete --ignore-not-found -f test/aggregation/install.yaml`.
- `bigEvidence(name string) (manifest string, data any)`: an Evidence of `aggregation.vexplain.bedag.ch/v1alpha1` with `type: example.sbom.v1alpha1`, `source: e2e`, a `time`, the subject `{group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11"}`, and `data: {packages: […]}` of entries `{name: pkg-%06d, version: 1.0.%d}` until the JSON of `data` passes `5 << 20` bytes.
- `It("refuses a 5 MiB object at the API server's default request limit of 3 MiB")`: `kubectl create -f -` of `bigEvidence("big")` fails, and its output holds `Request entity too large: limit is 3145728`.
- `It("passes a 5 MiB object to an API server whose limit is 12 MiB: create, get and watch")`:
  - a JSON patch appends `--max-request-bytes=12582912` to the container's args; `kubectl rollout status deployment/aggregation-apiserver -n vexplain-aggregation-test --timeout=180s`; the APIService is Available again;
  - a watch through `k8s` of the group's `EvidenceList` as unstructured, with the field selector `metadata.name=big`, starts before the create;
  - `kubectl create -f -` succeeds;
  - `kubectl get evidences.aggregation.vexplain.bedag.ch big -o json` decodes to an object whose `data` is `reflect.DeepEqual` to what was sent;
  - within 2 minutes the watch gives `ADDED` of `big`, with the same `data`.

  Both comparisons are `Expect(equal).To(BeTrue(), "…%d bytes…")`: a failing `Equal` would print megabytes.

- [ ] **Step 2: Run them and see them fail**

Run: `make test-e2e`
Expected: FAIL: the Dockerfile has no target `aggregation-apiserver`.

- [ ] **Step 3: Write the fixture server, its install and the Dockerfile's stages**

`test/aggregation/apiserver/main.go`, `package main`. Its comment says that it is the end-to-end suite's check that the aggregation layer passes large objects, and serves the spoke's Evidence type under a group of its own, from memory. Its wiring, with these exact calls:
- The scheme: `metav1.AddToGroupVersion(scheme, schema.GroupVersion{Version: "v1"})` and the unversioned `Status`, `APIVersions`, `APIGroupList`, `APIGroup`, `APIResourceList`, as the sample-apiserver does; `clusterv1alpha1.Evidence` and `EvidenceList` under `aggregation.vexplain.bedag.ch/v1alpha1` and under its internal version, `runtime.APIVersionInternal`: the same Go types serve both, so the scheme converts by copying and needs no conversion; `metav1.AddToGroupVersion` for the group version.
- The options: `genericoptions.NewRecommendedOptions("", nil)` with `Etcd`, `CoreAPI` and `Admission` nil, `Features.EnablePriorityAndFairness` false and `SecureServing.BindPort` 8443, their flags on pflag's command line, and `--max-request-bytes` (int64, default `3 << 20`, the generic server's own).
- The config: `genericapiserver.NewRecommendedConfig(codecs)`; `EffectiveVersion = compatibility.DefaultBuildEffectiveVersion()` (`k8s.io/apiserver/pkg/util/compatibility`); `OpenAPIConfig` and `OpenAPIV3Config` from `genericapiserver.DefaultOpenAPIConfig` and `DefaultOpenAPIV3Config` over `openapi.GetOpenAPIDefinitions` and `openapinamer.NewDefinitionNamer(scheme)` (`k8s.io/apiserver/pkg/endpoints/openapi`), set before `options.ApplyTo(config)`; then `config.MaxRequestBodyBytes` from the flag.
- The server: `config.Complete().New("aggregation-apiserver", genericapiserver.NewEmptyDelegate())`, `InstallAPIGroup` of `genericapiserver.NewDefaultAPIGroupInfo(group, scheme, metav1.ParameterCodec, codecs)` with the storage `evidences` in `v1alpha1`, and `PrepareRun().RunWithContext(genericapiserver.SetupSignalContext())`.
- `evidences`, a `rest.Storage` over a map that does what the test needs and nothing more: `New`, `Destroy`, `NamespaceScoped` (false), `GetSingularName` (`evidence`), `NewList`, `Create` (runs `createValidation` when there is one, gives a resource version that rises with each create, AlreadyExists for a name taken), `Get` (NotFound), `List`, `Watch` (a `watch.Broadcaster` and `WatchWithPrefix`: the Added events of what exists for resource version `""` or `"0"`, then each create), and the `TableConvertor` of `rest.NewDefaultTableConvertor`.

`test/aggregation/install.yaml`, plain YAML that kubectl applies as it is:
- the Namespace `vexplain-aggregation-test` and the ServiceAccount `aggregation-apiserver`;
- the ClusterRoleBinding `vexplain-aggregation-test-auth-delegator` to `system:auth-delegator`, and the RoleBinding `vexplain-aggregation-test-auth-reader` in `kube-system` to the Role `extension-apiserver-authentication-reader`;
- the Deployment `aggregation-apiserver`: one replica, the image above, args `--tls-cert-file=/tls/tls.crt --tls-private-key-file=/tls/tls.key`, the Secret `aggregation-apiserver-tls` mounted read-only at `/tls`, readiness on HTTPS `/readyz` at 8443, and the manager's restricted security context;
- the Service `aggregation-apiserver`, 443 to 8443;
- the APIService `v1alpha1.aggregation.vexplain.bedag.ch`: `groupPriorityMinimum: 1000`, `versionPriority: 15`, the Service, and no `caBundle` or `insecureSkipTLSVerify`.

The `Dockerfile` takes the shape under Interfaces. The stage `aggregation-apiserver`'s comment says that it is the end-to-end suite's server.

`localcluster` and the suite: the types of Interfaces. `go mod tidy` makes `k8s.io/apiserver` and `github.com/spf13/pflag` direct requirements.

- [ ] **Step 4: Run them and see them pass**

Run: `make test-e2e`
Expected: PASS: the two specs of the aggregation layer, and phase 1's. Should the second fail, stop and report, as above.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test
git add test/aggregation test/e2e test/internal/localcluster Dockerfile go.mod go.sum
git commit -m "test: prove that a 5 MiB object passes the aggregation layer" \
  -m "The generic API server refuses a body above 3 MiB by default; the aggregator sets no limit. The servers take 12 MiB, below the 16 MiB that client-go decodes of a watch event."
```

---

### Task 2: Amend the storage contract

The contract changes before any SQL store exists. What a store keeps for its watches moves into `Feed`, which the memory store uses now and the SQL store in Task 4.

**Files:**
- Create: `internal/apiserver/store/feed.go`, `internal/apiserver/store/feed_test.go`
- Modify: `internal/apiserver/store/store.go`, `internal/apiserver/store/memory.go`, `internal/apiserver/store/memory_test.go`, `internal/apiserver/store/storetest/storetest.go`
- Test: `internal/apiserver/store/storetest/storetest.go`, `internal/apiserver/store/feed_test.go`

**Interfaces:**
- Consumes: phase 1's contract.
- Produces, in `internal/apiserver/store` (unchanged types are not repeated):

```go
// Options size what a store keeps for its watches.
type Options struct {
	History      int   // how many of the last changes a watch can start from; at least 1
	HistoryBytes int64 // the most bytes of Data that those changes hold; 0: no bound. The newest change always stays
	Buffer       int   // how many events a watch holds beyond those it replays at its start; at least 1
}

type Event struct {
	Type     watch.EventType // watch.Added, watch.Modified or watch.Deleted
	Object   Object          // Deleted: the object as it was, with the version of its deletion
	Previous *Object         // Modified and Deleted: the object before the change, at the version of its last write; nil for Added
}

type Store interface {
	// … Get, List, Create, Update, Delete, Watch as before …
	// CurrentVersion returns the store's version: every write at or below it has committed, and is already in the
	// channel of every watch that was open when it was written.
	CurrentVersion(ctx context.Context) (uint64, error)
}

// NextVersion returns the version of the write after previous, at now: previous+1, or now in microseconds since the
// epoch when that is larger. A time before the epoch counts as 0.
func NextVersion(previous uint64, now time.Time) uint64

// ContinueToken and ParseContinueToken are memory.go's continueAfter and parseContinue, exported for the SQL store.
func ContinueToken(version uint64, last Key) string
func ParseContinueToken(token string) (version uint64, last Key, ok bool)

// Feed keeps a store's last changes and sends them to its watches. A store gives each write its version with
// NextVersion, commits it and publishes it, all under its own write lock, so that changes reach the feed in order.
type Feed struct{ /* … */ }
func NewFeed(opts Options, start uint64) *Feed // start: the store's version before its first write
func (f *Feed) Version() uint64                  // the version of the last change published, or start
func (f *Feed) Publish(version uint64, before, after *Object) // nil where there is none; the feed keeps them as they are
func (f *Feed) Watch(ctx context.Context, resource schema.GroupResource, opts WatchOptions) (<-chan Event, error)

func NewMemory(opts Options) *Memory // replaces NewMemory(history int); panics when History or Buffer is below 1
```

```go
package storetest
// Run runs the conformance suite. newStore returns a new, empty store with opts, independent of every store that it
// returned before: a write to one never shows in another. It registers its own cleanup. opts.HistoryBytes is 0.
func Run(t *testing.T, opts store.Options, newStore func(t *testing.T) store.Store)
```

The rules that the Store's doc gains, and the suite pins:
- Events carry `Previous` on Modified and Deleted.
- `CurrentVersion` is as above: a bookmark at it, sent after what a watch's channel already holds, passes no event.
- Versions only grow, across stores too. A store starts at `NextVersion` of the highest version that its data ever handed out, or of 0. A watch from a version below its start, and a continue token at one, are `ErrExpired`, as those above its current version are: they belong to an earlier store, or to the same data before a restart.
- The history is the last `History` changes, fewer when their Data passes `HistoryBytes`, keeping the newest.
- A watch's channel holds what it replays and `Buffer` more; one that falls further behind is closed.

- [ ] **Step 1: Write the failing suite and tests**

The suite takes `opts` and derives its counts from them. It changes these subtests and adds two:

| subtest | asserts |
|---|---|
| `watch from now` | the Added event has no `Previous` |
| `watch from a version` | the Modified events carry `Previous: &created`, then `&first`; the Deleted event carries `second` at the deletion's version as `Object`, and `&second` |
| `watch filters` | team-b's Modified carries `&theirs`, its Deleted `&changed` |
| `selection` | the relabel out gives Deleted with `created` at `out`'s version and `Previous: &created`; back in gives Added with no `Previous`; then Modified with `&in`, and Deleted with `&changed` |
| `copies` | scribbling an event's `Previous` changes nothing that Get returns |
| `current version` (new) | on the empty store, `CurrentVersion` is above 0 and equals a list's version; after a create and an update, it is at least the update's version, and a watch from now opened before them gives both at once: a receive with `default`, which never waits |
| `versions grow across stores` (new, Review Focus 1) | `s` creates two objects, the second at `v`, and lists with `Limit: 1` for a continue token; a millisecond later `newStore` gives `later`: its list's version and its first create's version are above `v`; on `later`, a watch from `v` and `s`'s continue token are `ErrExpired` |
| `expired` | after `History+50` writes, a watch from the first write's version is `ErrExpired`, and one from the `(History+49)`th's sends the last |
| `slow watcher` | a watch from now that nobody reads while `Buffer + History/2` creates finish within 30 seconds; read afterwards, it gives a prefix of the creates in order, without a gap, and is closed; a watch from the last version it gave sends the rest in order, without a gap, as an informer watches again |
| `list then watch under writes` | each handoff acts as an informer: when its watch is closed it watches again from the last version it saw, and when that is `ErrExpired` it lists again (`handoff`); every 20th handoff reads nothing until the writers have finished, so that it falls behind and is closed. It ends once its state holds `last`, from a list or an event. Per list: the list shows every write up to its version (`requireListed`), and the events after it are each write once, in order, up to the last event before the next list. The final state is the store's |

`feed_test.go`:
- `TestNextVersion`, a table of `(previous, now) → version`: `(5, 100µs) → 100`; `(100, 100µs) → 101`; `(200, 100µs) → 201`; `(7, time.Unix(-1, 0)) → 8`.
- `TestTheHistoryKeepsWithinItsBytes`: a feed with `Options{History: 100, HistoryBytes: 300, Buffer: 10}` and start `s` publishes creates of 100 bytes at `s+1` to `s+4`: a watch from `s` is `ErrExpired`, and one from `s+1` sends the creates at `s+2`, `s+3`, `s+4`. Then a create of 500 bytes at `s+5`: a watch from `s+4` sends it, and one from `s+3` is `ErrExpired`.

`memory_test.go`: `storetest.Run(t, opts, func(t *testing.T) store.Store { return store.NewMemory(opts) })` with `opts := store.Options{History: 100, Buffer: 100}`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/apiserver/store/...`
Expected: FAIL: the build finds no `store.Options`, `store.NextVersion`, `Event.Previous` or `CurrentVersion`.

- [ ] **Step 3: Amend the contract and the memory store**

- `store.go`: the types and the doc of Interfaces; `NextVersion`; `ContinueToken` and `ParseContinueToken`, moved from `memory.go` with the token's format unchanged.
- `feed.go`: one mutex guards the history, its bytes, the version, `oldest` and the watchers.
  - The history is a slice: `Publish` appends, then drops from the front while it holds more than `History` changes, or more than `HistoryBytes` (when that is set) and more than one change. `oldest` starts at `start` and becomes the version of each change dropped.
  - `Publish` sets the version and sends each watcher what it sees, by Memory's rules of selection, now with `Previous`. A send never blocks; a full channel closes its watcher, under phase 1's shortcut comment.
  - `Watch` returns `ErrExpired` for a version other than 0 below `oldest` or above the version. It counts the changes after that version, makes the channel `count + Buffer`, and registers and replays under the lock. `context.AfterFunc` closes the watch when its context ends.
  - The type's comment carries `shortcut: the history and each watch's buffer hold whole objects, so a server's memory grows with HistoryBytes and with Buffer times its largest objects; bound the buffer in bytes too when a live run shows it`.
- `memory.go`: a mutex over the map and a `*Feed`. A write takes `NextVersion(feed.Version(), time.Now())`, changes the map and publishes, under the mutex. `List` reads `feed.Version()` under it. A token below the start or above the current version is `ErrExpired`. `CurrentVersion` returns `feed.Version()`. The start is `NextVersion(0, time.Now())`.

- [ ] **Step 4: Run them and see them pass**

Run: `go test -race -count=3 ./internal/apiserver/store/...`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test
git add internal/apiserver/store
git commit -m "feat: amend the storage contract for the API servers"
```

---

### Task 3: Write the invariants and the type pattern into the API

The types' docs state what the OpenAPI can't, and Task 6's strategies enforce it. The pattern of an evidence type, which the doc already names, moves into the OpenAPI.

**Files:**
- Modify: `api/cluster/v1alpha1/evidence_types.go`, `api/cluster/v1alpha1/report_types.go`, `api/fleet/v1alpha1/evidence_types.go`, `api/fleet/v1alpha1/result_types.go`, `internal/apiserver/openapi/openapi_test.go`
- Generated: `internal/apiserver/openapi/zz_generated.openapi.go`
- Test: `internal/apiserver/openapi/openapi_test.go`

**Interfaces:**
- Consumes: phase 1's types, `evidence.TypePattern` (`github.com/bedag/vexplain/sdk/evidence`).
- Produces, the contract that Task 6 enforces:
  - every root kind: its name is a DNS subdomain;
  - `type` of both Evidence types: `+k8s:validation:pattern="^[a-z0-9-]+(\\.[a-z0-9-]+)+\\.v[0-9]+((alpha|beta)[0-9]+)?$"`;
  - fleet `Evidence.cluster`: a subject or resource that sets a cluster sets this one too, to the same: a record holds what one cluster delivered;
  - fleet `Result.resource`: its cluster is set (the doc says so already);
  - `ResourceReport.scope`: in the report's own namespace;
  - `ClusterResourceReport.scope`: a cluster-scoped resource, so it sets no namespace.

- [ ] **Step 1: Write the failing tests**

In `openapi_test.go`:
- `TestTheTypeOfEvidenceFollowsTheSDKsPattern`: the `type` property of `clusterPkg+"Evidence"` and of `fleetPkg+"Evidence"` has `Pattern == evidence.TypePattern`.
- `TestEveryStringAndListOfTheGroupsHasABound`: for every definition of the two packages, each property of type `string` has `MaxLength` or an `Enum`, and each of type `array` has `MaxItems`. Skipped: `apiVersion` and `kind` of a definition that has `metadata`, and `items` of a definition whose name ends in `List`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/apiserver/openapi/ -v`
Expected: FAIL: `TestTheTypeOfEvidenceFollowsTheSDKsPattern`, the pattern is empty. `TestEveryStringAndListOfTheGroupsHasABound` passes already, and pins it.

- [ ] **Step 3: Write the docs and the markers**

The comments of Interfaces, each in the field's or the kind's doc; the marker on both `Type` fields; `make generate`.

- [ ] **Step 4: Run them and see them pass**

Run: `make generate && go test ./api/... ./internal/apiserver/openapi/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test
git add api/cluster api/fleet internal/apiserver/openapi
git commit -m "feat: state the invariants of the cluster and fleet kinds"
```

---

### Task 4: The SQL store

**Files:**
- Create: `internal/apiserver/sqlstore/sqlstore.go`, `internal/apiserver/sqlstore/sqlstore_test.go`
- Modify: `Makefile`, `go.mod`, `go.sum`
- Test: `internal/apiserver/sqlstore/sqlstore_test.go`

How it works:
- **Portable SQL.** Every query is the same on both databases, with placeholders `$1` and on, which modernc's driver binds by their number. The schema is the one difference, in two types: the key columns are `TEXT` on SQLite, whose default collation is already binary, and `TEXT COLLATE "C"` on PostgreSQL, so that keys sort as bytes there too; `data` is `BLOB` or `BYTEA`.

  ```sql
  CREATE TABLE IF NOT EXISTS objects (resource %[1]s NOT NULL, namespace %[1]s NOT NULL, name %[1]s NOT NULL,
    version BIGINT NOT NULL, labels TEXT NOT NULL, data %[2]s NOT NULL, PRIMARY KEY (resource, namespace, name));
  CREATE TABLE IF NOT EXISTS clock (version BIGINT NOT NULL);
  ```

  `resource` is `GroupResource.String()`, `labels` the labels as JSON.
- **Writes.** One mutex in the process. Each write is one transaction:
  - it reads the old row;
  - it compares and swaps in one statement: `INSERT … ON CONFLICT (resource, namespace, name) DO NOTHING`, or `UPDATE …`/`DELETE …` `WHERE resource = … AND namespace = … AND name = … AND version = …` with the version expected, or the old row's when the caller expects none; no row affected is `ErrAlreadyExists`, `ErrConflict` or `ErrNotFound`, by what the read found;
  - it writes `UPDATE clock SET version = …` and commits.

  The version is `NextVersion(feed.Version(), time.Now())`, and the change is published to the `Feed` after the commit.
- **Opening.** It creates the tables and the clock's row (0) when they are missing. Its start is `NextVersion` of the clock, which it writes back at once, so that a store opened again behind a clock that stepped back still starts above everything handed out.
- **Reads** take no lock. `Get` reads one row. `List` reads `feed.Version()` first, then
  `SELECT namespace, name, version, labels, data FROM objects WHERE resource = $1 AND ($2 = '' OR namespace = $2) AND (namespace > $3 OR (namespace = $3 AND name > $4)) ORDER BY namespace, name LIMIT $5`
  with `$5` the limit, or `math.MaxInt64`. It filters labels in Go, and so may return short pages: a full page continues from the last row read. A token below the start or above the current version is `ErrExpired`.
- **SQLite** opens `file:<path>?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(10000)&_pragma=temp_store(MEMORY)&_txlock=immediate`. NORMAL may lose the last writes on a power loss, never the file, and nothing in the store needs more: it is filled again from its sources. `temp_store` keeps SQLite's temporary files off the read-only root.
- The type's comment carries `shortcut: watchers are fed in the process, so one server process writes a database; feed them from the database when PostgreSQL serves several replicas`.

**Interfaces:**
- Consumes: Task 2's `store.Store`, `Options`, `Feed`, `NextVersion`, `ContinueToken`, `ParseContinueToken`, `storetest.Run`.
- Produces:

```go
package sqlstore // internal/apiserver/sqlstore
type Store struct{ /* … */ }
var _ store.Store = (*Store)(nil)
func OpenSQLite(ctx context.Context, path string, opts store.Options) (*Store, error)
func OpenPostgres(ctx context.Context, dsn string, opts store.Options) (*Store, error)
func (s *Store) Close() error
```

  Makefile: `test-postgres`, and the race run of the store suites in `test`.

- [ ] **Step 1: Write the failing tests**

`sqlstore_test.go`, with `opts := store.Options{History: 100, Buffer: 100}`:
- `TestSQLitePassesTheConformanceSuite`: `storetest.Run` over `OpenSQLite` of a new file in `t.TempDir()` for each store.
- `TestPostgresPassesTheConformanceSuite`: skips with "make test-postgres sets VEXPLAIN_TEST_POSTGRES_DSN" when that is empty. Each store gets a schema of its own, `store_` and random hex, made on one admin connection, opened as the DSN with `&search_path=<schema>`, and dropped with `CASCADE` at cleanup.
- `TestSQLiteKeepsItsObjectsAndRaisesItsVersionAcrossAReopen`: create `a`, update it, create `b`, delete `b`; close; open the same file. `a` is as updated; a list's version is above the deletion's; the next create's version is above it; a watch from the deletion's version is `ErrExpired`, since the history left with the process.
- `TestKeysSortAsBytes`, run on SQLite and, with the DSN, on PostgreSQL: reports named `ab`, `a.b`, `a`, `a-c` in `team-a` list as `a`, `a-c`, `a.b`, `ab`. The default collation of the PostgreSQL image would sort them otherwise.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/apiserver/sqlstore/ -v`
Expected: FAIL: the build finds no `sqlstore.OpenSQLite`.

- [ ] **Step 3: Write the store and the targets**

- `sqlstore.go` as above; `go get modernc.org/sqlite github.com/jackc/pgx/v5`, imported as `_ "modernc.org/sqlite"` (driver `sqlite`) and `_ "github.com/jackc/pgx/v5/stdlib"` (driver `pgx`); `go mod tidy`.
- `Makefile`:
  - `test`, after its `go test`: `go test -race -count=3 ./internal/apiserver/store/... ./internal/apiserver/sqlstore/`, with the comment that the stores' concurrency shows only under the race detector, and seldom in one run;
  - `POSTGRES_IMAGE ?= postgres:18-alpine`, and `test-postgres` (`## Run the SQL store's suite against a throwaway PostgreSQL in docker`). It runs `$(CONTAINER_TOOL) run -d --rm --name vexplain-test-postgres-<pid> -e POSTGRES_PASSWORD=test -p 127.0.0.1::5432 $(POSTGRES_IMAGE) -c fsync=off -c synchronous_commit=off`, sets a `trap` that removes the container on exit, failure included, reads the port with `$(CONTAINER_TOOL) port`, and waits for `pg_isready -h 127.0.0.1 -U postgres` inside the container: over TCP, which the image's first, temporary server doesn't serve. Then `VEXPLAIN_TEST_POSTGRES_DSN="postgres://postgres:test@127.0.0.1:<port>/postgres?sslmode=disable" go test -race -count=3 -run 'TestPostgres|TestKeysSortAsBytes' ./internal/apiserver/sqlstore/`. Its comment says what it starts, and that a test container needs no durability.

- [ ] **Step 4: Run them and see them pass**

Run: `go test -race -count=3 ./internal/apiserver/sqlstore/ && make test-postgres`
Expected: PASS on both; `docker ps -a` lists no `vexplain-test-postgres-` container afterwards.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/apiserver/sqlstore Makefile go.mod go.sum
git commit -m "feat: add the SQL store of the API servers"
```

---

### Task 5: The adapter to the generic registry's storage

`Storage` implements `k8s.io/apiserver`'s `storage.Interface` at v0.36.0, every method, over a `store.Store`. The generic registry runs on it without a watch cache: the decorator returns the adapter itself.

How it works, where the tests leave a choice:
- **Keys.** The registry's keys are `<prefix>/<name>` and `<prefix>/<namespace>/<name>`. A recursive key is `<prefix>` or `<prefix>/<namespace>`. Names hold no slash, so the parts tell them apart. A key outside the prefix is an error.
- **Encoding.** `Create` refuses an object with a resource version (`storage.ErrResourceVersionSetOnCreate`). Before encoding, `APIObjectVersioner.PrepareObjectForStorage` clears it. The labels go to the store beside the bytes. Decoding runs `codec.Decode(data, nil, into)` and sets the version with `UpdateObject`. A `ttl` other than 0 is an error: no strategy here sets one.
- **Errors.** `ErrNotFound` → `storage.NewKeyNotFoundError`; `ErrAlreadyExists` → `storage.NewKeyExistsError`; `ErrExpired` → `apierrors.NewResourceExpired`; data that doesn't decode → `storage.NewCorruptObjError`. A requested version above `CurrentVersion` → `storage.NewTooLargeResourceVersionError(rv, current, 1)`; `ResourceVersionMatch: Exact` at any other version than the current → `NewResourceExpired`; a resource version beside a continue token → `apierrors.NewBadRequest`.
- **Lists.** A recursive list asks the store with the namespace, the label selector, the limit and the continue token. It keeps what `Predicate.Matches` takes, and sets the store's version and token with `UpdateList`. A non-recursive list reads `CurrentVersion` first, then the one object.
- **GuaranteedUpdate** is a compare-and-swap loop, and treats `cachedExistingObject` as no more than a hint:
  - it reads the object, or a new empty one at version 0 when it is missing and `ignoreNotFound`;
  - it checks the preconditions and calls `tryUpdate`;
  - when the new encoding equals the stored bytes, it writes nothing and returns the stored object;
  - otherwise it creates the object (when it was missing) or updates it with the version it read; `ErrConflict`, `ErrNotFound` or `ErrAlreadyExists` start the loop again.
- **Delete** loops in the same way: it reads, checks the preconditions, calls `validateDeletion`, and deletes with the version it read.
- **Watch.**
  - When it starts: initial events are sent for `SendInitialEvents` true, and for an unset `SendInitialEvents` at resource version `""` or `"0"`, as the etcd store does. Those come from a whole list, and the watch then starts from the list's version. Otherwise it starts at `CurrentVersion` (resource version 0) or at the version asked.
  - The store watches with the namespace and the label selector. The events go through the whole predicate: Added and Deleted by their `Object`; Modified by `Previous` and `Object` together, which makes a Modified, an Added, a Deleted (the previous object at the change's version), or nothing. A predicate that is `Empty()` decodes no `Previous`.
  - After the initial events, with `AllowWatchBookmarks`, comes a BOOKMARK of `newFunc()` at the list's version, marked with `storage.AnnotateInitialEventsEndBookmark`.
  - **Periodic bookmarks.** With `AllowWatchBookmarks`, every `bookmarkInterval` (a package variable, one minute; tests set it):

    ```
    v := CurrentVersion()
    forward the events already in the store's channel: len(ch) of them, each a receive that can't wait
    send a BOOKMARK at max(v, the version of the last event sent)
    ```

    By `CurrentVersion`'s contract, every event up to `v` was in the channel when it returned.
  - The watch is a `watch.NewProxyWatcher`. Its context ends the store's watch; `Stop`, or the end of the store's channel, ends the proxy.
- `GetCurrentResourceVersion` returns `CurrentVersion`. `Versioner` is `storage.APIObjectVersioner{}`. `ReadinessCheck`, `RequestWatchProgress` and `EnableResourceSizeEstimation` return nil, `CompactRevision` 0, and `Stats` an error: nothing calls it while `CountMetricPollPeriod` is 0.

**Files:**
- Create: `internal/apiserver/storage/storage.go`, `internal/apiserver/storage/storage_test.go`, `internal/apiserver/storage/export_test.go`
- Test: `internal/apiserver/storage/storage_test.go`

**Interfaces:**
- Consumes: Task 2's `store.Store` and `CurrentVersion`.
- Produces:

```go
package storage // internal/apiserver/storage; it imports k8s.io/apiserver/pkg/storage as apistorage
type Storage struct{ /* … */ }
var _ apistorage.Interface = (*Storage)(nil)
// New returns the storage of one resource in s, under the registry's prefix, encoded with codec.
func New(s store.Store, resource schema.GroupResource, prefix string, codec runtime.Codec, newFunc, newListFunc func() runtime.Object) *Storage

// RESTOptionsGetter gives each resource's generic registry a Storage over Store, through RESTOptions whose Decorator
// returns New(Store, config.GroupResource, prefix, config.Codec, newFunc, newListFunc), whose StorageConfig is
// &storagebackend.ConfigForResource{Config: storagebackend.Config{Codec: Codec}, GroupResource: resource}, and whose
// ResourcePrefix is "<group>/<resource>". It adds no watch cache, and CountMetricPollPeriod stays 0.
type RESTOptionsGetter struct {
	Store store.Store
	Codec runtime.Codec
}
func (g RESTOptionsGetter) GetRESTOptions(resource schema.GroupResource, example runtime.Object) (generic.RESTOptions, error)
```

  `export_test.go`: `func SetBookmarkInterval(t *testing.T, d time.Duration)`, which restores the interval at cleanup.

- [ ] **Step 1: Write the failing tests**

`storage_test.go`, over `store.NewMemory(store.Options{History: 100, Buffer: 100})`. The test's scheme holds the cluster group at `v1alpha1` and at the internal version, and the codec is `serializer.NewCodecFactory(scheme).LegacyCodec(clusterv1alpha1.SchemeGroupVersion)`. Each resource has its Storage: `resourcereports` under `/cluster.vexplain.bedag.ch/resourcereports`, `evidences` under `/cluster.vexplain.bedag.ch/evidences`.
- `TestCreateAndGet`: `Create` sets a version on `out`, and `Get` returns the same. A second `Create` is `storage.IsExist`; one with a resource version is `ErrResourceVersionSetOnCreate`; `Get` of a missing key is `storage.IsNotFound`, and with `IgnoreNotFound` a zero object and nil.
- `TestGetListSelectsAndPages`: five reports in `team-a` and `team-b`, `app: shop` or `app: cart`. Lists by namespace, label selector and `metadata.name`; `Limit: 2` gives pages of 2, 2 and 1 with one version, the last without `Continue`; a non-recursive key gives its one object; a list's version is at least the last write's.
- `TestGuaranteedUpdateRetriesOnConflict`: `tryUpdate`'s first call updates the object through the store behind its back. Its second call sees that change, and the stored object holds both.
- `TestAnUpdateThatChangesNothingWritesNothing` (Review Focus 3): `tryUpdate` returns its input. The version stays, and a watch opened before gets nothing within 200 ms.
- `TestGuaranteedUpdateCreatesWhenTheRegistryAllows`: a missing key with `ignoreNotFound` hands `tryUpdate` an empty object at version 0, and its result is created; without it, `storage.IsNotFound`.
- `TestPreconditionsGuardUpdateAndDelete`: another UID or resource version is `storage.IsInvalidObj`, and changes nothing. An error of `validateDeletion` stops the delete. `Delete` returns the object at the deletion's version.
- `TestWatchSendsTheStateFirstForVersionZeroOrNone`: at `""` and at `"0"`: an Added for each existing object, then a later create; no bookmark.
- `TestWatchWithSendInitialEventsEndsTheStateWithABookmark`: `SendInitialEvents` true and `AllowWatchBookmarks`: the Added events, then a BOOKMARK whose annotations hold `k8s.io/initial-events-end: "true"` at the list's version, then later events. `SendInitialEvents` false at `""`: only later events.
- `TestWatchFromAVersionSendsWhatCameAfter`.
- `TestWatchFollowsAFieldSelectorAcrossChanges`: a predicate over Evidence whose `GetAttrs` adds `source`, with the field selector `source=workloads`. A create with `workloads` gives Added; an update to `scanner` gives Deleted of the earlier object at the update's version; back to `workloads`, Added; a delete, Deleted.
- `TestAnExpiredVersionIsGone` (Review Focus 1): after 150 writes, a watch from the first write's version, and a list with the continue token of an earlier store, are `apierrors.IsResourceExpired`.
- `TestABookmarkNeverPassesAnUnsentEvent` (Review Focus 2): with an interval of 1 ms and `AllowWatchBookmarks`, while another goroutine creates 500 reports. Every BOOKMARK's version is at least that of the event before it, and no event after a bookmark has a version at or below the bookmark's.
- `TestStopAndTheContextEndTheWatch`: each closes the result channel within 5 seconds.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/apiserver/storage/ -v`
Expected: FAIL: the build finds no `storage.New`.

- [ ] **Step 3: Write the adapter**

`storage.go` as above.

- [ ] **Step 4: Run them and see them pass**

Run: `go test -race ./internal/apiserver/storage/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/apiserver/storage
git commit -m "feat: adapt the store to the generic registry's storage"
```

---

### Task 6: The registry strategies of both groups

One generic strategy in `internal/apiserver/registry` serves every kind. Each group's package declares its kinds and their invariants. The two group packages never import each other, and a depguard rule checks it.

**Files:**
- Create: `internal/apiserver/registry/registry.go`, `internal/apiserver/registry/registry_test.go`, `internal/apiserver/cluster/kinds.go`, `internal/apiserver/cluster/kinds_test.go`, `internal/apiserver/fleet/kinds.go`, `internal/apiserver/fleet/kinds_test.go`
- Modify: `.golangci.yml`, `go.mod`, `go.sum`
- Test: `internal/apiserver/registry/registry_test.go`, `internal/apiserver/cluster/kinds_test.go`, `internal/apiserver/fleet/kinds_test.go`

**Interfaces:**
- Consumes: Task 3's contract and `openapi.GetOpenAPIDefinitions`; Task 5's `RESTOptionsGetter` (as a `generic.RESTOptionsGetter`).
- Produces:

```go
package registry // internal/apiserver/registry
// Kind is what the registry needs of a kind that an API server serves.
type Kind struct {
	Resource   schema.GroupResource // {cluster.vexplain.bedag.ch, evidences}
	Singular   string               // evidence
	Namespaced bool
	New        func() runtime.Object
	NewList    func() runtime.Object
	Definition string                               // its key in GetOpenAPIDefinitions
	Invariants func(obj runtime.Object) field.ErrorList // what the OpenAPI can't say; nil when there is nothing
}
// Validate returns what is wrong with obj: against k's OpenAPI definition, its name as a DNS subdomain, and k's invariants.
func Validate(k Kind, obj runtime.Object) field.ErrorList
// NewStore returns k's generic registry over options, with a strategy that validates by Validate on create and update.
func NewStore(k Kind, typer runtime.ObjectTyper, options generic.RESTOptionsGetter) (*genericregistry.Store, error)
// AddInternalKinds registers each kind's types as gv's internal version too: the same Go types, which the scheme converts by copying.
func AddInternalKinds(scheme *runtime.Scheme, gv schema.GroupVersion, kinds []Kind)
// APIGroupInfo returns gv's group with each kind's registry at gv.Version.
func APIGroupInfo(gv schema.GroupVersion, kinds []Kind, scheme *runtime.Scheme, codecs serializer.CodecFactory, options generic.RESTOptionsGetter) (*genericapiserver.APIGroupInfo, error)
```

```go
package cluster // internal/apiserver/cluster: the spoke's kinds
func Kinds() []registry.Kind           // evidences (cluster-scoped), resourcereports (namespaced), clusterresourcereports (cluster-scoped)
func Install(scheme *runtime.Scheme) error // clusterv1alpha1.AddToScheme, AddInternalKinds, SetVersionPriority
package fleet // internal/apiserver/fleet: the hub's kinds
func Kinds() []registry.Kind           // evidences and results, both cluster-scoped
func Install(scheme *runtime.Scheme) error
```

  What later tasks and phase 4 rely on: the resources above and their scopes; names that are DNS subdomains; field selectors on `metadata.name`, and `metadata.namespace` for reports; label selectors; the refusals below, each a 422 Invalid.

How the strategy works:
- **One strategy type per Kind.** `ObjectTyper` is the scheme; `NameGenerator` `names.SimpleNameGenerator`; `NamespaceScoped` from the Kind. `PrepareForCreate`, `PrepareForUpdate` and `Canonicalize` do nothing; the warnings are nil. `Validate` and `ValidateUpdate` are `Validate`. `AllowCreateOnUpdate` is false, `AllowUnconditionalUpdate` true. `TableConvertor` is `rest.NewDefaultTableConvertor`. The attributes are the defaults of the Kind's scope, through `generic.StoreOptions{RESTOptions: options}`.
- **Validation against the OpenAPI.** A definition's schema is expanded once:
  - each `Ref` is replaced by the referenced definition, from `GetOpenAPIDefinitions` with a reference callback that returns the name as the reference;
  - `metadata` becomes `{type: object}`, since the registry validates metadata itself.

  `validation.NewSchemaValidatorFromOpenAPI` and `validation.ValidateCustomResource(nil, u, validator)` (`k8s.io/apiextensions-apiserver/pkg/apiserver/validation`) then validate `runtime.DefaultUnstructuredConverter.ToUnstructured(obj)`. They map the schema's failures to field errors: Required, TooLong, TooMany, NotSupported, TypeInvalid, and Invalid for the rest, such as a pattern or a maximum.
- **The name** goes through `apimachineryvalidation.NameIsDNSSubdomain`, as for a CRD; the registry's own check of metadata takes only path segments.
- **The invariants:**
  - `ResourceReport`: `scope.namespace` set and equal to the report's namespace, else `field.Invalid(scope.namespace, …, "must be the report's own namespace")`;
  - `ClusterResourceReport`: `scope.namespace` absent, else `field.Forbidden(scope.namespace, "a ClusterResourceReport is about a cluster-scoped resource")`;
  - fleet `Evidence`: `subject.cluster` and each `resources[i].cluster` that is set equals `cluster`, else `field.Invalid(…, "must be the record's cluster")`;
  - `Result`: `resource.cluster` set, else `field.Required(resource.cluster, "a result reaches a resource in one cluster")`.

- [ ] **Step 1: Write the failing tests**

`registry_test.go`, `TestValidateRefusesWhatTheOpenAPIRefuses`: a table over a valid cluster Evidence, each row changing one thing, with the error's `Type` and `Field`:

| change | type | field |
|---|---|---|
| none | — | — |
| `source` of 64 characters | TooLong | `source` |
| no `type` | Required | `type` |
| `type: Not.A.Type` | Invalid | `type` |
| `coveragePercent: 101` | Invalid | `coveragePercent` |
| 4097 `resources` | TooMany | `resources` |
| a zero `time` | Required | `time` |
| no `data` | Required | `data` |
| `data: "text"` | TypeInvalid | `data` |
| `subject.kind` empty | Required | `subject.kind` |
| name `Shop_1` | Invalid | `metadata.name` |

`registry_test.go` also has `TestAReportResultSpeaksOpenReportsResults`: a ResourceReport whose result is `affected` is NotSupported, at a field that ends in `result`; the test pins no form of an item's index, which kube-openapi chooses.

`cluster/kinds_test.go`:
- `TestAReportStaysInTheNamespaceOfItsResource` (Review Focus 4): a ResourceReport in `team-a` whose scope names `team-b`, or no namespace, is Invalid at `scope.namespace`; one in `team-a` about `team-a/shop` passes.
- `TestAClusterResourceReportIsAboutAClusterScopedResource`: a scope with a namespace is Forbidden.
- `TestTheDesignsExamplesPass`: phase 1's `evidenceExample` and `reportExample` (copied into the test), decoded, have no errors.

`fleet/kinds_test.go`:
- `TestAnEvidenceHoldsOneClustersRecord`: `cluster: cluster-a` with a subject or a resource of `cluster-b`, or of `cluster-a` with no `cluster` set, is Invalid at `subject.cluster` or `resources[0].cluster`; an image subject without a cluster, and resources of `cluster-a`, pass.
- `TestAResultReachesAResourceInACluster`: a `resource` without `cluster` is Required at `resource.cluster`; phase 1's `TestResultKeepsItsShape` example passes.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/apiserver/registry/ ./internal/apiserver/cluster/ ./internal/apiserver/fleet/ -v`
Expected: FAIL: the build finds no `registry.Validate`.

- [ ] **Step 3: Write the strategy, the kinds and the lint rules**

- The three packages as above; `go mod tidy` makes `k8s.io/apiextensions-apiserver` a direct requirement, if it isn't one.
- `.golangci.yml`:
  - `depguard` gains two rules under a comment: hub and spoke stay separate; the fleet and cluster packages never import each other; the spoke's versioned API is the only contract between them; the hub and spoke controller packages join these rules when they exist.
    - `spoke-imports-no-hub-code`: files `**/internal/apiserver/cluster/**`; deny `github.com/bedag/vexplain/internal/apiserver/fleet` and `github.com/bedag/vexplain/api/fleet`.
    - `hub-imports-no-spoke-code`: files `**/internal/apiserver/fleet/**`; deny `github.com/bedag/vexplain/internal/apiserver/cluster`.
  - The exclusion of `kubeapilinter` for `^api/(cluster|fleet)/` narrows from `"(maxlength|requiredfields): "` to `"maxlength: |requiredfields: field (Evidence\\.(Time|Data)|Result\\.Time) "`. Its comment says: kube-api-linter reads no openapi-gen markers, so it can't see their bounds; the servers validate every object against the OpenAPI, and `TestEveryStringAndListOfTheGroupsHasABound` pins that each string and list there has a bound; the servers refuse the zero `time` and `data` that `TestValidateRefusesWhatTheOpenAPIRefuses` names.

- [ ] **Step 4: Run them and see them pass, and check the depguard rules**

Run: `go test ./internal/apiserver/... -v && make lint`
Expected: PASS.

Then add `import _ "github.com/bedag/vexplain/internal/apiserver/fleet"` to `internal/apiserver/cluster/kinds.go`, run `make lint`, and see depguard name it. Do the same the other way, then remove both.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/apiserver/registry internal/apiserver/cluster internal/apiserver/fleet .golangci.yml go.mod go.sum
git commit -m "feat: validate the cluster and fleet kinds in registry strategies"
```

---

### Task 7: The API server binary

**Files:**
- Create: `internal/apiserver/server/server.go`, `internal/apiserver/server/server_test.go`, `cmd/apiserver/main.go`
- Generated: `config/apiserver/base/role.yaml`
- Modify: `Dockerfile`, `Makefile`, `go.mod`, `go.sum`
- Test: `internal/apiserver/server/server_test.go`

**Interfaces:**
- Consumes: Task 4's `sqlstore.OpenSQLite` and `OpenPostgres`, Task 5's `RESTOptionsGetter`, Task 6's `registry.APIGroupInfo` and both groups' `Kinds` and `Install`, Task 1's finding.
- Produces:

```go
package server // internal/apiserver/server
type Mode string
const (
	ModeSpoke Mode = "spoke" // serves cluster.vexplain.bedag.ch
	ModeHub   Mode = "hub"   // serves fleet.vexplain.bedag.ch
)
// MaxRequestBytes is the most that a request may carry, and a JSON patch copy. Task 1 found the generic server's 3 MiB
// too small for an SBOM; client-go decodes a watch event of at most 16 MiB, and the server adds to every object.
const MaxRequestBytes = 12 << 20
// StoreOptions size what a server keeps for watches. The comment says why: a thousand changes, of at most 64 MiB, cover
// a watch that bookmarks keep current and that reconnects; sixteen events bound what a stuck client holds before it is
// closed and watches again.
var StoreOptions = store.Options{History: 1000, HistoryBytes: 64 << 20, Buffer: 16}
var (
	Scheme = runtime.NewScheme() // both groups, and what every generic server needs
	Codecs = serializer.NewCodecFactory(Scheme)
)
type Options struct {
	Mode        Mode
	SQLitePath  string
	PostgresDSN string // for tests; no manifest sets it yet
	Recommended *genericoptions.RecommendedOptions
}
func NewOptions() *Options
func (o *Options) AddFlags(fs *pflag.FlagSet) // --mode, --sqlite-path, --postgres-dsn, and Recommended's
func (o *Options) Validate() []error
func (o *Options) Config() (*genericapiserver.RecommendedConfig, error)
func New(mode Mode, config *genericapiserver.RecommendedConfig, s store.Store) (*genericapiserver.GenericAPIServer, error)
func (o *Options) Run(ctx context.Context) error // opens the store with StoreOptions, serves until ctx ends, closes it
```

  The Makefile gains `APISERVER_IMG ?= apiserver:latest` and `APISERVER_PACKAGES = ./internal/apiserver/...`, whose markers make the role `apiserver` in `config/apiserver/base`.

How the server is wired:
- The scheme: `cluster.Install`, `fleet.Install`, and `metav1.AddToGroupVersion(Scheme, schema.GroupVersion{Version: "v1"})` with the unversioned `Status`, `APIVersions`, `APIGroupList`, `APIGroup`, `APIResourceList`.
- `NewOptions`: `genericoptions.NewRecommendedOptions("", nil)`, with:
  - `Etcd` nil: the store is the server's own;
  - `Features.EnablePriorityAndFairness` false: kube-apiserver applies priority and fairness before it proxies a request, and the server needs no RBAC on flowcontrol;
  - `Admission.RecommendedPluginOrder = []string{lifecycle.PluginName}` (`k8s.io/apiserver/pkg/admission/plugin/namespace/lifecycle`): NamespaceLifecycle alone, so that no report is created in a namespace that is gone or going, and that a namespace made again under an old name starts empty;
  - `SecureServing.BindPort` 8443.
- `Validate`: the mode is `spoke` or `hub`; exactly one of `--sqlite-path` and `--postgres-dsn`; and `Recommended.Validate()`.
- `Config`:
  - `genericapiserver.NewRecommendedConfig(Codecs)` with `EffectiveVersion = compatibility.DefaultBuildEffectiveVersion()`;
  - `OpenAPIConfig` and `OpenAPIV3Config` from `DefaultOpenAPIConfig` and `DefaultOpenAPIV3Config` over `openapi.GetOpenAPIDefinitions` and `openapinamer.NewDefinitionNamer(Scheme)`, titled `vexplain`, set before `Recommended.ApplyTo(config)`;
  - then `MaxRequestBodyBytes` and `JSONPatchMaxCopyBytes` set to `MaxRequestBytes`.
- `New`: `config.Complete().New("vexplain-apiserver", genericapiserver.NewEmptyDelegate())`, then `InstallAPIGroup` of `registry.APIGroupInfo` for the mode's group version and kinds, over `storage.RESTOptionsGetter{Store: s, Codec: Codecs.LegacyCodec(gv)}`.
- The markers, in `server.go`, for what delegated authentication and NamespaceLifecycle read:
  - `+kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch`
  - `+kubebuilder:rbac:groups="",resources=configmaps,resourceNames=extension-apiserver-authentication,verbs=get;list;watch`

  Kustomize moves every namespaced object of an install into `vexplain-system`, a RoleBinding in `kube-system` included, so a ClusterRole reads that one ConfigMap by name in place of the Role `extension-apiserver-authentication-reader`.
- `cmd/apiserver/main.go`: `server.NewOptions()`, `AddFlags(pflag.CommandLine)`, klog's flags added to pflag's command line, `pflag.Parse()`, `Validate`, and `Run(genericapiserver.SetupSignalContext())`. It exits 1 on an error, which klog logs.

- [ ] **Step 1: Write the failing tests**

`server_test.go`. `start(t, mode) client.WithWatch`:
- opens `sqlstore.OpenSQLite` in `t.TempDir()` with `store.Options{History: 100, Buffer: 100}`;
- builds `NewOptions()` with `Authentication`, `Authorization`, `CoreAPI` and `Admission` nil, a listener from `genericoptions.CreateListener("tcp", "127.0.0.1:0", net.ListenConfig{})` as `SecureServing.Listener` and its port as `BindPort`, and `SecureServing.MaybeDefaultWithSelfSignedCerts("localhost", nil, []net.IP{netutils.ParseIPSloppy("127.0.0.1")})` with `ServerCert.CertDirectory` in `t.TempDir()`;
- runs `New(mode, config, s).PrepareRun().RunWithContext(t.Context())` in a goroutine, and waits for `/readyz`;
- returns `client.NewWithWatch(config.LoopbackClientConfig, client.Options{Scheme: server.Scheme})`.

The tests:
- `TestTheSpokeServesTheClusterGroup`: discovery of `cluster.vexplain.bedag.ch/v1alpha1` lists `evidences` and `clusterresourcereports` as cluster-scoped and `resourcereports` as namespaced, each with `create`, `get`, `list`, `watch`, `update`, `patch`, `delete` and `deletecollection`; `fleet.vexplain.bedag.ch` isn't served.
- `TestTheHubServesTheFleetGroup`: `evidences` and `results`, cluster-scoped; `cluster.vexplain.bedag.ch` isn't served.
- `TestA5MiBEvidenceRoundTrips`, on both servers: a watch with the field selector `metadata.name=big` starts; an Evidence whose `data` passes `5 << 20` bytes is created; `Get` returns the same `data` bytes; the watch gives `ADDED` with them.
- `TestAnObjectAboveTheRequestLimitIsRefusedWhole`: a create whose body passes 12 MiB is `apierrors.IsRequestEntityTooLargeError`, with `limit is 12582912`, and a list then shows nothing.
- `TestListsAndWatchesSelectByLabelAndName`: reports in `team-a` and `team-b` with `app` labels: a list and a watch with `app=shop` in `team-a` see only those.
- `TestTheServerRefusesWhatItsStrategyRefuses`: a ResourceReport whose scope names another namespace is `apierrors.IsInvalid` and names `scope.namespace`.
- `TestTheServerServesItsOpenAPI`: `/openapi/v2` and `/openapi/v3/apis/cluster.vexplain.bedag.ch/v1alpha1` hold `com.github.bedag.vexplain.api.cluster.v1alpha1.Evidence`, whose `source` has `maxLength` 63.
- `TestEachBinaryLinksOnlyItsOwnCode`: `go list -deps ./cmd/apiserver` holds no `internal/controller`, `internal/setup` or `internal/collector` package of the module, and `go list -deps ./cmd` no `internal/apiserver` package.
- `TestOptionsRefuseAModeOrStoreThatIsNotOne`: `--mode=both`, and both or neither of the store flags, each give an error.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/apiserver/server/ -v`
Expected: FAIL: the build finds no `server.NewOptions`.

- [ ] **Step 3: Write the server, the binary and its build**

- `server.go` and `cmd/apiserver/main.go` as above.
- `Dockerfile`: the stages `apiserver-build` (`go build -a -o apiserver ./cmd/apiserver`) and `apiserver`, as Task 1's shape has it.
- `Makefile`:
  - `APISERVER_IMG`, with the comment that the API servers are one image in two modes;
  - `APISERVER_PACKAGES`, which `MANAGER_PACKAGES` leaves out like the other two;
  - `manifests` gains `"$(CONTROLLER_GEN)" rbac:roleName=apiserver paths="$(APISERVER_PACKAGES)" output:rbac:artifacts:config=config/apiserver/base`;
  - `build` also builds `bin/apiserver` from `./cmd/apiserver`, and its help says both binaries;
  - `docker-build` and `docker-push` build and push `--target apiserver` as `${APISERVER_IMG}`.
- `go mod tidy`.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests && go test ./internal/apiserver/server/ -v`
Expected: PASS. `config/apiserver/base/role.yaml` holds the ClusterRole `apiserver` with the two rules, and `git diff config/rbac/role.yaml` shows nothing.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/apiserver/server cmd/apiserver config/apiserver/base/role.yaml Dockerfile Makefile go.mod go.sum
git commit -m "feat: add the API server binary, in spoke and hub mode"
```

---

### Task 8: TLS and registration by the manager

The manager, which runs vexplain's certificate authority in every cluster, issues each API server's serving certificate into a Secret, and sets the APIService's `caBundle` to the authority's certificate. It looks again every minute: a certificate is renewed once it has 30 days left, and an APIService applied again without its bundle gets it back.

**Files:**
- Create: `internal/setup/apiservers.go`, `internal/setup/apiservers_test.go`
- Modify: `internal/collector/certs/authority.go`, `internal/collector/certs/authority_test.go`, `internal/setup/setup.go`, `internal/setup/install_test.go`
- Generated: `config/rbac/role.yaml`
- Test: `internal/collector/certs/authority_test.go`, `internal/setup/apiservers_test.go`, `internal/setup/install_test.go`

**Interfaces:**
- Consumes: the `Authority`, its `ensureLeaf` and `ensureCA`; the install's names from Global Constraints.
- Produces:

```go
// internal/collector/certs
// EnsureAPIServer writes the Secret <service>-tls of the API server behind the Service service, or renews what it holds,
// as EnsureServer does for a collector: a certificate for a server only, for service.<namespace>.svc and
// .svc.cluster.local. The API servers' Services never start with vexplain-collector-, so no collector's certificate
// names one, and theirs can't call a collector.
func (a *Authority) EnsureAPIServer(ctx context.Context, service string) (renewed bool, err error)
// CABundle returns the authority's certificate in PEM, which the aggregator trusts for the API servers.
func (a *Authority) CABundle(ctx context.Context) ([]byte, error)
```

```go
// internal/setup
type APIServer struct{ Service, APIService string }
var (
	SpokeAPIServer = APIServer{Service: "vexplain-spoke-apiserver", APIService: "v1alpha1.cluster.vexplain.bedag.ch"}
	HubAPIServer   = APIServer{Service: "vexplain-hub-apiserver", APIService: "v1alpha1.fleet.vexplain.bedag.ch"}
)
// EnsureAPIServers issues each server's certificate, and sets its APIService's spec.caBundle to the authority's
// certificate where it differs. reader reads the APIServices; c patches them. An APIService that isn't installed is skipped.
func EnsureAPIServers(ctx context.Context, c client.Client, reader client.Reader, authority *certs.Authority, servers []APIServer) error
```

How it runs:
- `Register` adds a `manager.RunnableFunc`, which runs on the leader. It calls `EnsureAPIServers` at once and then every minute (`wait.UntilWithContext`), logs an error and tries again at the next tick.
- Its servers: `SpokeAPIServer` in every mode, since every cluster runs a spoke and the hub install includes the default one; and `HubAPIServer` where `opts.Mode.Runs(configv1alpha1.CollectorRoleHub)`.
- It reads an APIService as `unstructured.Unstructured` (`apiregistration.k8s.io/v1`, `APIService`) through the API reader, since no cache holds them. It patches with `client.RawPatch(types.MergePatchType, …)`: no dependency on kube-aggregator for one field.
- `+kubebuilder:rbac:groups=apiregistration.k8s.io,resources=apiservices,verbs=get;patch,resourceNames=v1alpha1.cluster.vexplain.bedag.ch;v1alpha1.fleet.vexplain.bedag.ch`. The Secrets are in the operator's namespace, where the manager's Role already creates and updates them.
- The package comment of `certs` says that the authority also issues the API servers' certificates, and that the aggregator trusts it for them.

- [ ] **Step 1: Write the failing tests**

`authority_test.go`, `TestEnsureAPIServerIssuesAServingCertificateForTheService`, in the style of the collector's tests:
- the Secret `vexplain-spoke-apiserver-tls` holds a certificate for exactly `vexplain-spoke-apiserver.vexplain-system.svc` and `.svc.cluster.local`, for `ExtKeyUsageServerAuth` alone, signed by the authority, with its key and `ca.crt`;
- a second call renews nothing;
- `CABundle` is the `ca.crt` of the Secret.

`apiservers_test.go`, over controller-runtime's fake client holding the two APIServices without `caBundle`. Its scheme knows `apiregistration.k8s.io/v1` `APIService` and `APIServiceList` as `unstructured.Unstructured`, and its RESTMapper maps the kind as cluster-scoped, since no Go type of it is imported:
- `TestEnsureAPIServersSetsTheBundleOfEachAPIService`: both Secrets exist, and both `spec.caBundle` decode to `CABundle`'s PEM.
- `TestEnsureAPIServersSetsARemovedBundleBack` (Review Focus 5): after a run, one APIService's `caBundle` is cleared; the next run sets it again. A run where nothing changed patches nothing: the APIServices' resource versions stay.
- `TestEnsureAPIServersSkipsAnAPIServiceThatIsNotInstalled`: without the hub's APIService, the run gives no error, and still writes the spoke's.

`install_test.go`, `TestTheManagersRoleReachesOnlyItsTwoAPIServices`: of `manager-role`'s rules, the only one on `apiservices` is `apiGroups [apiregistration.k8s.io]`, verbs `[get patch]`, `resourceNames` the two names.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/collector/certs/ ./internal/setup/ -run 'APIServer|TwoAPIServices' -v`
Expected: FAIL: the build finds no `EnsureAPIServer`.

- [ ] **Step 3: Write the issue, the registration and the runnable**

As above; then `make manifests`.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests && go test ./internal/collector/certs/ ./internal/setup/ -v`
Expected: PASS. `config/rbac/role.yaml` gains the one rule on `apiservices`.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/collector/certs internal/setup config/rbac/role.yaml
git commit -m "feat: issue the API servers' certificates and register them with the aggregator"
```

---

### Task 9: The installs

**Files:**
- Create:
  - `config/apiserver/base/kustomization.yaml`, `deployment.yaml`, `service.yaml`, `service_account.yaml`, `pvc.yaml`, `role_binding.yaml`
  - `config/apiserver/spoke/kustomization.yaml`, `apiservice.yaml`, `roles.yaml`
  - `config/apiserver/hub/kustomization.yaml`, `apiservice.yaml`, `roles.yaml`
- Modify: `config/default/kustomization.yaml`, `config/spoke/kustomization.yaml`, `Makefile`, `internal/setup/install_test.go`
- Test: `internal/setup/install_test.go`

**Interfaces:**
- Consumes: Task 7's image and generated role; Task 8's `SpokeAPIServer` and `HubAPIServer`.
- Produces: the installs below, and the ClusterRoles `vexplain-spoke-report-viewer` (aggregated into `view`), `vexplain-spoke-soc-reader` and `vexplain-hub-soc-reader`, which phase 5 and the SOC rely on.

How the install is built:
- **`base`**, names before the prefixes (kustomize renames the references to them):
  - the Deployment `apiserver`: `replicas: 1`, `strategy: Recreate`, since SQLite takes one writer and its volume one pod, and `serviceAccountName: apiserver`;
  - its container: image `apiserver:latest`; args `--secure-port=8443`, `--tls-cert-file=/etc/vexplain/tls/tls.crt`, `--tls-private-key-file=/etc/vexplain/tls/tls.key`, `--sqlite-path=/var/lib/vexplain/store.db`; liveness and readiness on HTTPS `/livez` and `/readyz` at 8443; the manager's restricted security context, with `readOnlyRootFilesystem`; the pod's `fsGroup: 65532`, so that any provisioner's volume is writable;
  - its resources: request and limit of memory 512Mi, `GOMEMLIMIT` 400MiB, CPU request 100m and no CPU limit, with the comment that no measurement exists yet and the live run measures it;
  - its volumes: the claim `apiserver` at `/var/lib/vexplain`, and a Secret volume at `/etc/vexplain/tls`, read-only, whose name each overlay sets;
  - the Service `apiserver`, 443 to 8443; the ServiceAccount `apiserver`; the claim `apiserver`, `ReadWriteOnce`;
  - `role_binding.yaml`: the ClusterRoleBinding `apiserver` to the ClusterRole `apiserver`, and the ClusterRoleBinding `apiserver-auth-delegator` to `system:auth-delegator`;
  - the labels `app.kubernetes.io/name: vexplain` and `app.kubernetes.io/managed-by: kustomize`, never `control-plane: controller-manager`, which the network policies select;
  - `base/kustomization.yaml` lists these and the generated `role.yaml`; `make deploy`'s `set-images` sets `APISERVER_IMG` in it, as it does the manager's image in `config/manager`.
- **`spoke`** and **`hub`**, each:
  - `namePrefix: spoke-` or `hub-`;
  - `labels` with `includeSelectors: true`: `app.kubernetes.io/component: spoke-apiserver` or `hub-apiserver`;
  - patches: the arg `--mode=spoke` or `--mode=hub`; the Secret volume's `secretName` `vexplain-spoke-apiserver-tls` or `vexplain-hub-apiserver-tls`, the name that the manager writes, which no prefix reaches; the claim's size, 1Gi for the spoke and 10Gi for the hub, which holds the fleet's SBOMs;
  - `apiservice.yaml`: `v1alpha1.cluster.vexplain.bedag.ch` or `v1alpha1.fleet.vexplain.bedag.ch`, `groupPriorityMinimum: 1000`, `versionPriority: 15`, the Service `apiserver` in `system`, and no `caBundle` or `insecureSkipTLSVerify`. Kustomize gives an APIService no prefix, and renames its Service;
  - `roles.yaml`: the spoke's `report-viewer`, with the label `rbac.authorization.k8s.io/aggregate-to-view: "true"`, gets, lists and watches `resourcereports` alone, for the resource owners. `soc-reader` gets, lists and watches the group's every resource: `evidences`, `resourcereports` and `clusterresourcereports` on the spoke, `evidences` and `results` on the hub. Admins hold it anyway, and an admin binds it to the SOC, since the SOC's group is the platform's own. The comment says why both are YAML: a marker gives no label.
- `config/default` lists `../apiserver/spoke` and `../apiserver/hub`, so the default and the hub installs run both servers: every cluster runs a spoke, the hub's own included. `config/spoke` lists `../apiserver/spoke`.
- `Makefile`:
  - `set-images` also runs `cd config/apiserver/base && "$(KUSTOMIZE)" edit set image apiserver=${APISERVER_IMG}`;
  - `undeploy` first runs `-"$(KUBECTL)" delete apiservices.apiregistration.k8s.io v1alpha1.cluster.vexplain.bedag.ch v1alpha1.fleet.vexplain.bedag.ch --ignore-not-found`. Its comment says that the APIServices go first, because while one names a server that is gone, discovery fails, and the deletion of every namespace waits, the install's own included.

- [ ] **Step 1: Write the failing tests**

In `install_test.go`:
- `TestEachInstallRunsItsAPIServers`: `default` and `hub` hold the Deployments `vexplain-spoke-apiserver` with `--mode=spoke` and `vexplain-hub-apiserver` with `--mode=hub`, and the two APIServices; `spoke` holds the spoke's alone.
- `TestTheAPIServersRunOneReplicaThatRecreates`: each server has `replicas: 1`, `strategy.type: Recreate`, a claim mounted where `--sqlite-path` points, `runAsNonRoot`, the seccomp profile `RuntimeDefault`, no privilege escalation, every capability dropped, and a read-only root.
- `TestTheManagerSignsWhatTheAPIServersServe`: for `SpokeAPIServer` and `HubAPIServer`, the APIService of that name names the Service `Service` in `vexplain-system`, and the Deployment of that name mounts the Secret `Service + "-tls"`.
- `TestTheAPIServicesTrustOnlyTheManagersAuthority`: no APIService of any install sets `insecureSkipTLSVerify` or `caBundle`.
- `TestResourceOwnersReadOnlyTheirReports`: of the ClusterRoles labelled `aggregate-to-view`, `aggregate-to-edit` or `aggregate-to-admin` in any install, the only one that reaches the two groups is `vexplain-spoke-report-viewer`. It grants `get`, `list` and `watch` on `resourcereports` of `cluster.vexplain.bedag.ch`, and nothing else.
- `TestEvidenceAndResultsAreForAdminsAndTheSOC`: no ClusterRole of an install but `vexplain-spoke-soc-reader` and `vexplain-hub-soc-reader` grants a verb on `evidences`, `results` or `clusterresourcereports` of the two groups.
- `TestTheAPIServersRoleReadsOnlyWhatItsDelegationNeeds`: `config/apiserver/base/role.yaml` holds the two rules of Task 7, the ConfigMap by name.
- `TestEachInstallRunsItsMode`: the kinds that a spoke holds gain `APIService` and `PersistentVolumeClaim`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/setup/ -v`
Expected: FAIL: `default: no Deployment/vexplain-spoke-apiserver`.

- [ ] **Step 3: Write the install**

As above.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests kustomize && go test ./internal/setup/ -v && bin/kustomize build config/hub >/dev/null`
Expected: PASS. Phase 1's install tests pass unchanged, `TestEveryBindingOfAnInstallNamesItsOwnServiceAccount` among them.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add config/apiserver config/default/kustomization.yaml config/spoke/kustomization.yaml Makefile internal/setup/install_test.go
git commit -m "feat: install the spoke and hub API servers"
```

---

### Task 10: End-to-end

**Files:**
- Create: `test/e2e/apiservers_test.go`
- Modify: `test/e2e/e2e_suite_test.go`, `test/e2e/e2e_test.go`, `test/e2e/scenarios_test.go`, `test/e2e/config/kustomization.yaml`
- Test: `test/e2e/apiservers_test.go`

**Interfaces:**
- Consumes: Tasks 7 to 9; the harness of Task 1.
- Produces: phase 2's scenario turned on; three specs that later phases keep.

- [ ] **Step 1: Write the failing specs**

`apiservers_test.go` (`//go:build e2e`), `Describe("Phase 2: the API servers", Ordered, …)`; its `AfterEach` adds the logs of both servers to the report when a spec failed:
- `It("an SBOM larger than etcd allows is stored and served")`, the design's words, for each server:
  - a typed watch through `k8s`, with the field selector `metadata.name=sbom`, starts;
  - `kubectl create -f -` of an Evidence `sbom` whose `data` passes `5 << 20` bytes: on the spoke `type: example.sbom.v1alpha1`, `source: e2e`; on the hub the same with `cluster: cluster-a`, an image subject without a cluster, and `resources: [{cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}]`;
  - `kubectl get … -o json` returns that `data`;
  - the watch gives `ADDED` with it.
- `It("keeps its objects across a restart")`: for each server, `kubectl rollout restart deployment/<name> -n vexplain-system`, `kubectl rollout status … --timeout=180s`, its APIService Available again; then `sbom` reads back with the same `data`.
- `It("lets a namespace's users read the ResourceReports of their namespace alone")`:
  - the namespaces `team-a` and `team-b`; a ServiceAccount `owner` in `team-a`, with a RoleBinding to `view` there;
  - as admin, a hand-written ResourceReport `deployment-shop` in each namespace, about `apps/v1` Deployment `shop` there;
  - as `system:serviceaccount:team-a:owner` (`kubectl --as`): `get resourcereports -n team-a` lists `deployment-shop` (Eventually: the aggregation of `view` takes a moment); `-n team-b` is Forbidden; `get evidences.cluster.vexplain.bedag.ch` is Forbidden;
  - `DeferCleanup` deletes both namespaces.
- `It("deletes a namespace with its reports while the servers run")`: the namespace `e2e-deletion` with a ResourceReport; `kubectl delete namespace e2e-deletion`; within 2 minutes it is NotFound.

`e2e_suite_test.go`:
- `BeforeSuite` also builds `docker build --target apiserver -t example.com/vexplain-apiserver:e2e .` and loads it;
- after the install it runs `kubectl wait --for=condition=Available apiservice/v1alpha1.cluster.vexplain.bedag.ch apiservice/v1alpha1.fleet.vexplain.bedag.ch --timeout=180s`;
- the scheme gains `clusterv1alpha1.AddToScheme` and `fleetv1alpha1.AddToScheme`.

`test/e2e/config/kustomization.yaml` lists `../../../config/apiserver/spoke` and `../../../config/apiserver/hub`, and maps the image `apiserver` to `example.com/vexplain-apiserver:e2e`. Its comment says that the suite installs both servers, as the default install does.

`scenarios_test.go`: the phase 2 entry goes, and the comment names phases 4 and 5 alone. Phase 5 keeps "a namespace's users read only their own namespace's reports", which it runs on reports that the hub writes.

`e2e_test.go`: `It("has not restarted the manager")` also checks the pods of both servers, by `app.kubernetes.io/component`.

- [ ] **Step 2: Run them and see them fail**

Run: `make test-e2e`
Expected: FAIL: `example.com/vexplain-apiserver:e2e` isn't built yet, or the APIServices never become Available.

- [ ] **Step 3: Write the harness's changes**

As above.

- [ ] **Step 4: Run them and see them pass**

Run: `make test-e2e`
Expected: PASS: phase 1's specs, the aggregation layer's 2, phase 2's 4; 9 skipped scenarios. `make cleanup-test-e2e` has removed the cluster.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add test/e2e
git commit -m "test: store and serve an SBOM larger than etcd allows, on kind"
```

---

### Task 11: AGENTS.md and the README describe the API servers

**Files:**
- Modify: `AGENTS.md`, `README.md`
- Test: the link check of phase 1's Task 8

**Interfaces:**
- Consumes: the names of Tasks 1 to 10.
- Produces: nothing that code uses.

- [ ] **Step 1: Run the link check**

```bash
grep -oE '\]\([^)#]+' README.md | cut -c3- | grep -v '://' | while read -r p; do test -e "$p" || echo "missing: $p"; done
```

Expected: no output, before and after.

- [ ] **Step 2: Rewrite the two files**

`AGENTS.md`:
- Commands: `make test-postgres`, "The SQL store's suite against a throwaway PostgreSQL in docker"; the gate reads `make manifests generate && make proto-check && make lint && make test && make test-postgres`.
- Binaries and images: the API servers, `cmd/apiserver`, one binary in two modes (`--mode=spoke`, `--mode=hub`), the root Dockerfile's target `apiserver`, built as `APISERVER_IMG`.
- Roles: the markers of `internal/apiserver/...` make the API servers' role `apiserver`, in `config/apiserver/base`, and no other role takes them; the roles that carry an aggregation label are YAML.
- API groups: `cluster` and `fleet` are served by the spoke and hub API servers; strategies validate them against the OpenAPI in `internal/apiserver/openapi`.
- Hub and spoke: a depguard rule checks that `internal/apiserver/cluster` and `internal/apiserver/fleet` never import each other.
- Storage: as it is, and stores take `store.Options`.

`README.md`, for a human reader:
- Status: phase 2 added the aggregated API servers. The spoke API server serves `cluster.vexplain.bedag.ch` in every cluster, and the hub API server `fleet.vexplain.bedag.ch`, both in SQLite on a volume claim, with certificates from vexplain's own authority. Nothing writes evidence or reports yet but a person, with kubectl.
- Development: `make test-postgres`; `make deploy IMG=<image> APISERVER_IMG=<image>`. The default and hub installs run both servers, and the spoke install runs the spoke's; claims of 1 GiB and 10 GiB. `make undeploy` removes the APIServices first.

- [ ] **Step 3: Run the link check again, then gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add AGENTS.md README.md
git commit -m "docs: describe the API servers after phase 2"
```

---

## Self-review

**Coverage of the owner's scope:**
1. The spike, kept as a test: Task 1. Its finding, 12 MiB below client-go's 16 MiB per watch event, is set in Task 7; the stop-and-report rule is in Task 1. Data stays raw JSON.
2. The storage contract, before any SQL store: Task 2. It brings `Previous` on Modified and Deleted, `CurrentVersion`, `Run`'s independent stores, history and buffer as `Run` options, the concurrent subtest's re-watch, and versions that grow across a wipe by `NextVersion`, pinned by `versions grow across stores`.
3. The SQL store on SQLite and PostgreSQL, portable SQL, compare-and-swap in one statement, `COLLATE "C"`, `make test-postgres`, and the race run in `make test`: Task 4. The gate gains `make test-postgres` there, and AGENTS.md in Task 11.
4. The adapter, every method, without a watch cache: Task 5. It covers the initial events and their bookmark, periodic bookmarks from `CurrentVersion`, the compare-and-swap loop, field and label selectors with transitions, and preconditions on Delete.
5. The servers: Task 7 brings the binary, the modes, the request limit, delegated authentication and authorization, OpenAPI v2 and v3, and the store flags. Task 6 brings the strategies with the OpenAPI's bounds and required fields, and the invariants, written into the docs in Task 3. Task 6 also brings the depguard rule and the narrowed exclusion; Task 3 the test that the bounds reach the OpenAPI.
6. TLS from vexplain's authority, the Secret, `caBundle`, no `insecureSkipTLSVerify`, and the manager's role gaining exactly get and patch on the two APIServices: Task 8.
7. The installs: Task 9. They hold one replica and Recreate, the claim, Service, APIService, ServiceAccount, the auth-delegator binding, the reader of the authentication ConfigMap, the view aggregation and the SOC's reader; the default install runs both servers, the spoke install the spoke's. Task 7 brings the target `apiserver` and `APISERVER_IMG`; the APIServices go first on uninstall.
8. End-to-end on kind: Task 10. It brings the scenario on both servers, the namespace user's reports, a restart, and the deletion of a namespace.
9. Docs: Task 11.

**Decisions this plan makes:**
- The spike's server is a fixture under `test/aggregation`, serving the spoke's Evidence type under a group of its own.
- The limit is 12 MiB for request bodies and JSON patch copies.
- `HistoryBytes` and the buffer counted beyond the replay, with production `History` 1000, `HistoryBytes` 64 MiB and `Buffer` 16.
- Tokens and watches below a store's start are expired, and the start is persisted.
- The SQL store keeps one write lock in the process and feeds watchers there.
- A ClusterRole reads the authentication ConfigMap by name, in place of the Role in `kube-system`, which kustomize's namespace would move.
- NamespaceLifecycle is the servers' one admission plugin; priority and fairness are off.
- The type pattern moves into the OpenAPI; names are DNS subdomains; the scope invariants of both reports and the result's cluster.
- The ClusterRoles' names, the claims' sizes, the servers' resources.

**Names used across tasks:**
- Task 1: `test/aggregation`, `aggregation.vexplain.bedag.ch`, `client.WithWatch`.
- Tasks 2, 4, 5: `store.Options{History, HistoryBytes, Buffer}`, `Event.Previous`, `CurrentVersion`, `NextVersion`, `ContinueToken`, `ParseContinueToken`, `Feed` with `NewFeed`, `Version`, `Publish` and `Watch`, `NewMemory(opts)`, `storetest.Run(t, opts, newStore)`.
- Tasks 4, 7: `sqlstore.OpenSQLite`, `OpenPostgres`, `Close`.
- Tasks 5, 7: `storage.New`, `storage.RESTOptionsGetter`.
- Tasks 6, 7: `registry.Kind`, `Validate`, `NewStore`, `AddInternalKinds`, `APIGroupInfo`; `cluster.Kinds` and `Install`, `fleet.Kinds` and `Install`.
- Task 7: `server.Mode`, `ModeSpoke`, `ModeHub`, `MaxRequestBytes`, `StoreOptions`, `Scheme`, `Codecs`, `Options`, `NewOptions`, `Config`, `New`, `Run`.
- Tasks 8, 9: `certs.EnsureAPIServer` and `CABundle`; `setup.APIServer`, `SpokeAPIServer`, `HubAPIServer`, `EnsureAPIServers`.
- Tasks 9, 10: `vexplain-spoke-apiserver`, `vexplain-hub-apiserver`, `vexplain-spoke-report-viewer`, `vexplain-spoke-soc-reader`, `vexplain-hub-soc-reader`.
- Tasks 7, 9, 10: `example.com/vexplain-apiserver:e2e`, `APISERVER_IMG`.

**Skipped:**
- A NetworkPolicy for the servers: none selects them, and the aggregator reaches them from the control plane.
- Field selectors beyond `metadata.name` and `metadata.namespace`, until a phase uses them.
- `make test-postgres` in CI.
- Phase 6 extends the hub's role on a spoke (Evidence and reports) and `TestTheHubsAccessOnASpokeOnlyReads`, since only phase 6 uses that credential.
- A check that a report's summary counts its results.
