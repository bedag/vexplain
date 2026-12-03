# V1 phase 5: reports — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Keep one report per resource, on the resource's cluster, equal to the hub's results: a report builder in the hub role reads the fleet Results through the hub API server and writes each resource's ResourceReport or ClusterResourceReport through the spoke API server of the hub's own cluster, so that the reports' scenarios of the data plane's design pass on kind.

**Architecture:** One package, `internal/controller/hub/reports`. Its pure part names a report, writes a subject as a string and builds a report's content from a resource's results. Its controller part compares one cluster at a time: it lists every result, builds the reports of the cluster's resources, lists the cluster's reports that carry its label, writes those that differ or are missing, and deletes, on the second look, those without results. A leader-elected runnable starts a comparison from a watch of the results, once they have settled, and from a metadata list of each cluster's reports every minute. Clusters reach the builder through `reports.Clusters`, whose only implementation here is the hub's own cluster; phase 6 implements it for remote spokes.

**Tech Stack:** Go 1.26.8; controller-runtime v0.24.1 (uncached clients, `client/interceptor`, the fake client); client-go v0.37.0 (a shared informer with a transform, typed workqueues); k8s.io/apimachinery v0.37.0 (`meta.RESTMapper`, `api/equality`, `util/validation`); the in-process API servers of `internal/apiserver/server/servertest`; testify, Ginkgo/Gomega; kind.

**Spec:** docs/design/data-plane.md sections 6.2 step 6, 6.3, 6.5, 7.1, 7.2, 9 and 11, docs/design/architecture.md sections 4, 5 and 7, docs/decisions/0009, 0010 and 0012, as the commit before this plan amends them (the report builder beside the engine; a report's name, row, label and limits; the error row of a resource that discovery can't place; how the builder compares; the interim credential); the scope below; phase 4's plan (docs/plans/2026-11-28-v1-phase4-engine.md), whose Interfaces blocks are the contract; phase 4 is built, at c4073c7 of its branch.

## Scope and seams

- **Phase 5 here is the reports:** 6.2 step 6, 6.5, 7.1 and 7.2. The fleet view (7.3) gets its short design in the owner's design session, and a plan of its own; metrics are phase 8.
- **Phase 4's contract is the fleet Result** (its Tasks 1, 9 and 10): each names its playbook, subject, finding, resource (with its cluster), outcome, rule, message, properties and time, and has one ownerReference, to its Playbook, so the garbage collector deletes it with the playbook; a run writes its results together at its end. The builder reads results alone, with no hook in the engine: `internal/rules` stays untouched, and the builder imports `internal/playbook` only for `Ref`, `RefOf` and their methods. Only the three rulings of phase 4's close, below, reach into `internal/controller/hub`, `internal/engine` and `internal/playbook`, in Task 4, by the few lines that each names.
- **The hub's own cluster only.** The builder writes the reports of the resources whose cluster is the name the OperatorConfig gives the hub's cluster (`settings.Effective.ClusterName`, default `local`), through that cluster's spoke API server. The results of other clusters wait, untouched. `reports.Clusters` is the seam that phase 6 implements for remote spokes, without touching the builder.
- **Credential.** The builder writes the local spoke's reports with the manager's own credential: `manager-role` gains get, list, create, update and delete on `resourcereports` and `clusterresourcereports`, and nothing else of the cluster group. One role.yaml makes the manager's role of every install, so a spoke-only manager holds them too, unused: an interim, which the amended design states, until phase 6 moves the writes onto the hub's credential on each spoke and drops them from `manager-role`.
- **apiVersion and scope from discovery:** the RESTMapper of the cluster's client gives the preferred version of a resource's kind and whether it is namespaced, and the builder checks each resource against it, so a ClusterResourceReport never names a namespaced kind. A resource that discovery can't place (its kind isn't served, a definite NoKindMatch; its namespace disagrees with its kind; or another resource shares its report's name) gets no new report, and its existing report becomes one error row that says why, keeping its scope, so 6.3's "never a stale pass" and "never silent" both hold; a discovery that fails writes and deletes nothing. The spoke's strategy stays free of discovery.
- **Carry-forwards:** `ReportResult.properties` gets OpenAPI bounds and the bounds test loses its exception (Task 1); a report's name derives from its resource's group, kind and name (Task 2); scope kinds are checked against discovery (Task 3); the manager's role gains exactly the report writes, and phase 2's install test that refuses other roles on `clusterresourcereports` is amended for exactly that (Task 4); phase 2's skipped scenario "a namespace's users read only their own namespace's reports" runs on reports that the hub writes, and the reports' scenarios turn on (Task 5).
- **Phase 4 as built (c4073c7):** `registerEngine`, `managerGrants` and the install tests are as Task 4 names them. The manager has 1Gi in a hub install and 512Mi in a spoke's, with one run worker; the e2e passes 21 specs and skips the 5 scenarios that Task 5 turns on, so it ends at 29 passed and none skipped; the README and AGENTS.md hold the sentences that Task 6 edits.
- **Phase 4's three carry-forwards, which Task 4 closes in the hub package** (each with its test there):
  - `match.namespaces` covers the hub's own cluster: the hub's places answer `NamespaceLabels` for the cluster that `settings.Effective.ClusterName` names, from the manager's cache, whose Namespace informer has synced before any run starts, as the Spokes' has; every other cluster still answers false until phase 6. A Namespace that appears, goes or changes its labels queues the playbooks that match namespaces, as a changed Spoke queues those that match clusters.
  - The hub's `listed` set, which says whose stored results a first plan has queued, is keyed by the Playbook's UID, so that a delete and a create merged into one reconcile still sweep the stored results.
  - `TestReplaceAdoptsAResultThatItsListMissed` gains the row in which the adoption's update finds the result gone.
- The README states Kubernetes 1.34 or later for the hub (Task 6): from 1.34 the garbage collector never deletes a result that the engine has just given to a re-created playbook.
- Nothing in phase 5 calls a model.

## The package

| File | Holds |
|---|---|
| `build.go` | pure: `Name`, `Subject`, `Build`, the label and the limits |
| `clusters.go` | `Clusters`, `Local`, `NewClient` |
| `builder.go` | `Options`, `Builder`, `New` |
| `compare.go` | one comparison of a cluster, and the drift check |
| `run.go` | the runnable: the probe, the results' informer, the debounce, the worker; the RBAC markers |

```mermaid
flowchart LR
  E[engine] -->|Replace| R[(fleet Results)]
  GC[garbage collector] -->|deletes with the playbook| R
  R -->|watch: name, cluster| B[report builder]
  R -->|list, pages of 500| B
  B -->|list, compare, write, delete| S[(spoke API server of the hub's cluster)]
  B -->|metadata list every minute| S
```

## Global Constraints

- Gate before every commit: `make manifests generate && make proto-check && make lint && make test && make test-postgres`.
- Focused runs: once `make setup-envtest kustomize` has run, `go test ./<pkg>/ -run … -v` works.
- Branch `feat/v1-phase5-reports`, cut from phase 4's head after its final review; never `main`, never pushed by the implementer.
- Commits: Conventional Commits, staged by path, no AI attribution and no `Co-authored-by`.
- Tests run in the process, on envtest, or on kind with `bin/kind-e2e.kubeconfig` (`make test-e2e`); never another cluster. No test calls a model.
- Tests write Evidence with Create and Update, never server-side apply: it keeps no managed fields.
- Results and reports go only through the API servers, read through uncached clients. Between its lists, the builder's informer keeps of each Result only its name, its resource version and its resource's cluster; each list and relist holds every Result whole until the transform trims it, as a comparison's list does, and a `shortcut:` line beside the informer says so. No Result and no report enters the manager's cache whole.
- Pages: results and metadata-only lists in pages of 500; whole reports in pages of 50, since a report can take 8 MiB and a page of them would press on the spoke's server.
- Hub code never imports spoke code: the builder reaches the spoke only through `api/cluster/v1alpha1` and the spoke's API server. Its path falls under the depguard rule `hub-imports-no-spoke-code` (`**/internal/controller/hub/**`).
- Clients of the API servers use a scheme of the v1alpha1 types alone: the builder's client has `clusterv1alpha1` and `fleetv1alpha1`, and `setup.AddToScheme` stays as phase 4 leaves it (the fleet group, not the cluster group).
- The design, as amended: a report's name is `<kind>-<name>-<the first 10 hex digits of the SHA-256 of "<group>/<kind>/<name>">`, the kind and name lowercased with a dash for every character but `a-z` and `0-9`, cut to fit 253 characters; a row is `source: vexplain`, `policy` the playbook, `rule`, `result`, `message`, `timestamp` the result's time, and `properties` the rule's properties, then the finding's fields over them, then `subject` over both; `subject` is `Kind.group/namespace/name` without the group or the namespace where the subject has none; every report the hub writes carries `app.kubernetes.io/managed-by: vexplain`, and the hub never deletes or rewrites one without it unless it needs its name; a report holds at most 10000 rows and 8388608 bytes (8 MiB) of their JSON, past either the most cautious first in the order fail, warn, error, pass, skip, and its summary counts every result; a resource whose kind the cluster doesn't serve, or whose namespace disagrees with its kind, gets no new report, and its existing report becomes one error row, `the kind <kind> isn't served by the cluster's API` for the first, keeping its scope.
- `ReportResult.properties`: at most 521 entries (a Result's 512 properties, 8 finding fields and `subject`), values of at most 1024 characters, keys of at most 63.
- Defaults: a comparison waits for the cluster's results to stay unchanged for 5 seconds (`Quiet`), and comes at least once a minute while they change (`MaxWait`); the drift check runs every minute (`Drift`); the probe for the hub API server every 10 seconds (`APIPoll`); one worker; `workqueue.DefaultTypedControllerRateLimiter[string]()`.
- The builder logs clusters, keys, counts and errors, never a row's message or properties.
- Fixtures use neutral names: `cluster-a`, `cluster-b`, `local`, `team-a`, `team-b`, `shop`, `example.com`; evidence types `example.<name>.v1alpha1`; images such as `sha256:aa11`.
- Go comments state their reason and cite no decision number (`make lint`).

## Review Focus

The inputs most likely to bite that the tasks' own tests don't reach. Each has its test in the task named.

1. **A results list that fails, or that reads past a run's writes:** a paged list is no snapshot on these servers, so a resource whose results a run rewrites while the list runs can look as if it had none, and a server that answers an error has said nothing. Neither deletes a report: an error writes and deletes nothing, and a report goes only when two successful comparisons in a row find no result for it (a failed comparison between them counts for nothing). Task 3, `TestNothingIsWrittenWhenTheResultsCantBeRead` and `TestAReportIsDeletedOnlyOnTheSecondLook`.
2. **A resource whose namespace is gone, or ending, on the spoke:** the namespace lifecycle refuses the create. It must not end the comparison, which would leave every later report unwritten, nor send the cluster into a retry loop. The report is skipped, the rest are written, and the cluster is compared again once per `Drift` while the namespace is missing. Task 3, `TestAGoneNamespaceSkipsOnlyItsReport`.
3. **A resource with more results than a report takes,** as a workload of several large images: the spoke would refuse the report, and the builder retry for ever. The report keeps the most cautious rows within its limits, and the spoke takes it under the install's limits; a report that the spoke still refuses for good stops neither the other reports nor the comparison's retries. Task 2, `TestAReportPastItsLimitsKeepsTheMostCautiousRows`; Task 3, `TestTheSpokeTakesTheLargestReportTheBuilderWrites` and `TestOneRefusedReportDoesNotStopTheOthers`; Task 5, "stores the largest report that the hub writes".
4. **A report that the hub didn't write,** such as phase 2's hand-written `deployment-shop`: never deleted or rewritten; one whose name the hub needs is adopted, not stuck on AlreadyExists. Task 3, `TestAReportWithoutTheLabelIsLeftAlone` and `TestAReportOfAWantedNameIsAdopted`.
5. **An API server that isn't there yet, or goes away,** as on a fresh install or while a spoke's store is replaced: the manager doesn't exit, nothing is deleted, and the reports come back. Task 4, `TestTheBuilderWaitsForTheHubAPIServer`; Task 3, `TestAClusterThatCantBeReadKeepsItsReports`; Task 5, "with the hub stopped…" and "a spoke whose store is wiped…".

---

### Task 1: The report's contract in the API

**Files:**
- Modify: `api/cluster/v1alpha1/report_types.go`, `api/cluster/v1alpha1/types_test.go`, `internal/apiserver/cluster/kinds.go`, `internal/apiserver/cluster/kinds_test.go`, `internal/apiserver/openapi/openapi_test.go`
- Generated: `internal/apiserver/openapi/zz_generated.openapi.go`
- Test: the three test files above

**Interfaces:**
- Consumes: phase 1's report types; phase 4's `TestEveryStringListAndMapOfTheGroupsHasABound`.
- Produces, in `api/cluster/v1alpha1`:

```go
// ReportResult.Properties gains +k8s:validation:maxProperties=521 and +k8s:validation:additionalProperties:maxLength=1024.
// Its doc: properties are the result's facts: the properties of the rule that judged it, the fields and values of its
// finding, and subject, the result's subject. At most 521; values of at most 1024 characters, keys of at most 63.
// ResourceReport's and ClusterResourceReport's docs gain: the hub names a report it writes after its resource's group,
// kind and name, and labels it app.kubernetes.io/managed-by: vexplain.
```

  In `internal/apiserver/cluster/kinds.go`, one unexported helper, `rowKeys(results []v1alpha1.ReportResult) field.ErrorList`, with the constant `maxKeyLength = 63` beside it, refuses a key of a row's properties above 63 characters: `field.TooLong(field.NewPath("results").Index(i).Child("properties"), key, maxKeyLength)`, with the reason that openapi-gen writes no `propertyNames`, as the hub's Result has it. Both report kinds' `Invariants` call it beside their namespace check.

- [ ] **Step 1: Write the failing tests**

`openapi_test.go`: `TestEveryStringListAndMapOfTheGroupsHasABound` loses its exception for the cluster group's `ReportResult.properties`, with its comment.

`kinds_test.go`, `TestAReportRowTakesWhatTheBuilderWritesAndNoMore`, for a ResourceReport and a ClusterResourceReport alike, asserting by error type and path prefix as phase 4's `TestAResultTakesWhatTheEngineWritesAndNoMore` does:
- a row with 521 properties of 1024 characters passes;
- a 522nd property is TooMany at `results[0].properties`;
- a value of 1025 characters is TooLong there;
- a key of 64 characters is TooLong there.

Both `reportExample` constants (`types_test.go`, `kinds_test.go`) become the amended design's example: name `deployment-shop-821af51496`, `labels: {app.kubernetes.io/managed-by: vexplain}`, subject `Image.vexplain.bedag.ch/sha256:aa11`. `TestResourceReportKeepsTheDesignsExample` and `TestTheDesignsExamplesPass` run on it.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./api/cluster/... ./internal/apiserver/cluster/ ./internal/apiserver/openapi/ -v`
Expected: FAIL: `ReportResult.properties needs maxProperties`, and the 522nd property and the long key pass.

- [ ] **Step 3: Write the markers, the docs and the invariant**

`make manifests generate`.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests generate && go test ./api/cluster/... ./internal/apiserver/... -v`
Expected: PASS, phase 2's strategy and server tests included.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add api/cluster internal/apiserver/cluster internal/apiserver/openapi
git commit -m "feat: bound a report's rows, as the report builder writes them"
```

---

### Task 2: A report built from results

The pure part of the package: no client, no server.

**Files:**
- Create: `internal/controller/hub/reports/doc.go`, `internal/controller/hub/reports/build.go`, `internal/controller/hub/reports/build_test.go`
- Test: `internal/controller/hub/reports/build_test.go`

**Interfaces:**
- Consumes: `fleetv1alpha1.Result` and `ObjectRef`; `clusterv1alpha1.ReportResult`, `ReportScope`, `ReportSummary`, `Result`; Task 1's bounds.
- Produces:

```go
package reports // internal/controller/hub/reports

const (
	// ManagedByLabel and ManagedBy mark each report that the builder writes: it compares, rewrites and deletes only those.
	ManagedByLabel = "app.kubernetes.io/managed-by"
	ManagedBy      = "vexplain"
	// Source is every row's source: the tool that made the result, in OpenReports' words.
	Source = "vexplain"
	// MaxResults is the most rows a report holds, the API's bound; MaxResultBytes the most bytes of JSON its rows take,
	// what the spoke's memory allows for one write.
	MaxResults     = 10000
	MaxResultBytes = 8 << 20
)

// Name returns the name of the report about the resource of group, kind and name.
func Name(group, kind, name string) string

// Subject writes a result's subject as a report's row names it: Kind.group/namespace/name, without the group or the
// namespace where it has none, and without its cluster, which is the report's.
func Subject(r fleetv1alpha1.ObjectRef) string

// Content is what a report says about its resource, in a ResourceReport or a ClusterResourceReport alike.
type Content struct {
	Scope   clusterv1alpha1.ReportScope
	Summary clusterv1alpha1.ReportSummary
	Results []clusterv1alpha1.ReportResult
}

// Build returns the content of the report about resource, whose kind its cluster serves at apiVersion, from the
// resource's results.
func Build(resource fleetv1alpha1.ObjectRef, apiVersion string, results []fleetv1alpha1.Result) Content
```

How they work:
- **Name:** the readable part is the kind and the name lowercased, joined by a dash, with a dash for every character but `a-z` and `0-9`, cut to 242 characters and trimmed of dashes at both ends; the name is the readable part, a dash, and the first 10 hex digits of the SHA-256 of `<group>/<kind>/<name>` (the group empty for the core group). So it is a DNS subdomain of at most 253 characters.
- **Subject:** `schema.GroupKind{Group, Kind}.String()`, then `/<namespace>` when set, then `/<name>`.
- **A row** per result: `Source`; `Policy` the playbook; `Rule` and `Message` as the result has them, absent when absent; `Result` the outcome's word (`clusterv1alpha1.Result(outcome)`, the same five words); `Timestamp` `{Seconds: Time.Unix()}`; `Properties` a new map: the result's properties, then its finding's fields over them, then `subject` over both, since a rule's property must not make a row lie about which finding or subject it is.
- **Order:** rows by policy, then subject, then the JSON of the finding, the subject's own result (no finding) first.
- **Summary:** every result counted by its outcome.
- **Limits:** when there are more than `MaxResults` rows, or their JSON (each row's `json.Marshal` length plus one) passes `MaxResultBytes`, the rows are taken in the order fail, warn, error, pass, skip, each outcome in row order, and the taking stops at the first row that would break either limit (no smaller row after it is taken); the kept rows go back to row order.
- **Scope:** `{APIVersion: apiVersion, Kind: resource.Kind, Namespace: resource.Namespace, Name: resource.Name}`.

`doc.go`: the package keeps each cluster's reports equal to the hub's results; it reads the results through the hub API server, and reaches each cluster's reports through that cluster's spoke API server, behind `Clusters`.

- [ ] **Step 1: Write the failing tests**

`build_test.go`:
- `TestNameIsStableAndKeepsGroupsApart`:

```go
{"apps", "Deployment", "shop"}:                                         "deployment-shop-821af51496",
{"", "Pod", "web"}:                                                     "pod-web-ec7c292640",
{"example.com", "Deployment", "shop"}:                                  "deployment-shop-bc21bf4482",
{"rbac.authorization.k8s.io", "ClusterRole", "system:aggregate-to-view"}: "clusterrole-system-aggregate-to-view-6cdb689083",
{"rbac.authorization.k8s.io", "Role", "viewer"}:                        "role-viewer-89c90ab50b",
{"rbac.authorization.k8s.io", "ClusterRole", "admin"}:                  "clusterrole-admin-c67de78663",
```

  and a Deployment named with 253 `a`s gives 253 characters, starting `deployment-aaa`; every name passes `validation.IsDNS1123Subdomain`, and a second call gives the same.
- `TestSubjectIsKindGroupNamespaceAndName`: `{group: vexplain.bedag.ch, kind: Image, name: sha256:aa11}` gives `Image.vexplain.bedag.ch/sha256:aa11`; `{cluster: cluster-a, group: rbac.authorization.k8s.io, kind: Role, namespace: team-a, name: viewer}` gives `Role.rbac.authorization.k8s.io/team-a/viewer`; `{kind: Pod, namespace: team-a, name: web}` gives `Pod/team-a/web`.
- `TestARowIsItsResult`: a result of `cves` about the image, finding `{vulnerabilityID: CVE-2026-1111, packageID: "pkg:deb/debian/openssl@3.0.13"}`, pass by `mitigated-by-config`, message `the vulnerable feature is turned off`, properties `{vex.status: not_affected, urgency: high}`, time 2026-11-28T12:00:00Z, gives the row `{source: vexplain, policy: cves, rule: mitigated-by-config, result: pass, message: …, timestamp: {seconds: 1795867200}, properties: {subject: Image.vexplain.bedag.ch/sha256:aa11, vulnerabilityID: …, packageID: …, vex.status: not_affected, urgency: high}}`; a result without rule and message leaves both absent; each of the five outcomes gives the result of its word.
- `TestARulesPropertyGivesWayToTheFindingAndTheSubject`: properties `{packageID: x, subject: y, urgency: high}` beside the finding: `packageID` is the finding's, `subject` the subject's, `urgency` stays.
- `TestRowsAreSortedAndTheSummaryCountsThem`: results of `cves` and `role-review` about two images, given in reverse: rows by policy, subject and finding, each subject's own result before its findings; the summary counts each outcome, absent ones as 0; the scope of a Deployment in `team-a` and of a ClusterRole, which has no namespace.
- `TestAReportPastItsLimitsKeepsTheMostCautiousRows` (Review Focus 3): 10000 passes, then one fail, give 10000 rows with the fail among them and the summary `pass: 10000, fail: 1`; 12 passes and 4 fails, each with 512 properties of 1024 characters, give fewer than 16 rows, all 4 fails among them, whose JSON takes at most `MaxResultBytes`, and the summary `pass: 12, fail: 4`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/hub/reports/ -v`
Expected: FAIL: the build finds no `reports.Name`.

- [ ] **Step 3: Write `doc.go` and `build.go`**

- [ ] **Step 4: Run them and see them pass**

Run: `go test ./internal/controller/hub/reports/ -v && make lint`
Expected: PASS; lint clean.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/controller/hub/reports
git commit -m "feat: build a resource's report from its results"
```

---

### Task 3: One comparison of a cluster

**Files:**
- Create: `internal/controller/hub/reports/clusters.go`, `internal/controller/hub/reports/builder.go`, `internal/controller/hub/reports/compare.go`, `internal/controller/hub/reports/servers_test.go`, `internal/controller/hub/reports/clusters_test.go`, `internal/controller/hub/reports/compare_test.go`
- Test: `clusters_test.go`, `compare_test.go`

**Interfaces:**
- Consumes: Task 2's `Name`, `Build`, `Content`, the label and the limits; `playbook.Ref`, `playbook.RefOf`; `settings.Load`; `servertest.Start`, `server.ModeHub`, `server.ModeSpoke`, `store.NewMemory`.
- Produces:

```go
// Clusters gives the builder the clusters whose reports it writes.
type Clusters interface {
	// Clients returns a client of each cluster's API by the cluster's name: the cluster's spoke API server serves its
	// reports, and the client's RESTMapper answers from the cluster's discovery. A cluster left out keeps its reports
	// untouched, and its results wait.
	Clients(ctx context.Context) (map[string]client.Client, error)
}

// Local is the hub's own cluster, under the name its OperatorConfig gives it.
type Local struct {
	Settings client.Reader // reads the OperatorConfig
	Client   client.Client // the cluster's API
}
func (l Local) Clients(ctx context.Context) (map[string]client.Client, error) // {settings.Load(…).ClusterName: l.Client}

// NewClient returns an uncached client of the API at config, with mapper as its RESTMapper, whose scheme holds the
// kinds that the builder reads and writes: fleet Results and the cluster group's reports, at v1alpha1 alone.
func NewClient(config *rest.Config, mapper meta.RESTMapper) (client.WithWatch, error)

type Options struct {
	Results  client.WithWatch // the hub's results: listed whole, and watched
	Clusters Clusters
	Quiet    time.Duration // how long a cluster's results stay unchanged before a comparison; 0: 5 seconds
	MaxWait  time.Duration // the longest a change waits for its comparison; 0: one minute
	Drift    time.Duration // how often each cluster's reports are listed by their metadata; 0: one minute
	APIPoll  time.Duration // how often Start probes for the hub API server before it starts; 0: 10 seconds
}

// Builder keeps the reports of each cluster equal to what the hub's results say.
type Builder struct{ /* … */ }
func New(opts Options) *Builder // with its rate-limited queue of cluster names

// compare.go, unexported, as the tests in the package call them:
func (b *Builder) compare(ctx context.Context, cluster string) error
func (b *Builder) drifted(ctx context.Context) []string // the clusters to compare again, sorted
```

  `Builder` holds `mu sync.Mutex`; `queue`, the rate-limited queue of cluster names; and, under `mu`, `seen`, each cluster's reports by key (namespace, name; namespace empty for a ClusterResourceReport) with the resource version that its last successful comparison left, and `orphans`, the reports of each cluster that its last successful comparison found without results. Task 4 adds what its runnable needs.

How `compare` works, as one function that calls a helper per step (plan, list and update, create, delete), so that each stays readable and under the linter's complexity bound:
1. `Clients`; its error is returned. A cluster that isn't there: its state is dropped, and nil.
2. Every Result is listed through `Results`, in pages of 500; those whose resource is in the cluster are grouped by `playbook.RefOf(resource)`. An error is returned before anything is written. The list carries `shortcut: a comparison lists every result of the hub and holds those of its cluster at once; list one cluster's, or build one resource at a time, when the live run or phase 6's clusters show it`.
3. **Plan.** Each resource gets the key `{Namespace: ref.Namespace, Name: Name(ref.Group, ref.Kind, ref.Name)}`. Discovery is asked once per kind in a comparison: the cluster client's `RESTMapper().RESTMapping(ref.GroupKind())`, kept by `GroupKind` for the rest of the comparison, since the dynamic RESTMapper asks the server again on every miss and keeps no miss. An error that `errors.As` an `*apiutil.ErrResourceDiscoveryFailed` (`sigs.k8s.io/controller-runtime/pkg/client/apiutil`) is a failed discovery, though it may unwrap to a NoMatch, as for an aggregated API that is restarting; only after that check does `meta.IsNoMatchError` say that the kind isn't served. Any error but that NoMatch is returned before anything is written. A resource that discovery can't place is **unplaced**, with the reason its error row gives (`<kind>` is `ref.GroupKind().String()`):
   - a NoKindMatch: `the kind <kind> isn't served by the cluster's API`;
   - a namespaced kind without a namespace: `the kind <kind> is namespaced, and the resource names no namespace`; a cluster-scoped kind with one: `the kind <kind> is cluster-scoped, and the resource names a namespace`;
   - two resources of one key, which takes a collision of 40 bits of SHA-256 (no test can build one): both, `two resources share the name of this report`, never merged.

   Else the wanted report is a ResourceReport in the key's namespace, or a ClusterResourceReport without one, named by the key, labelled `ManagedByLabel: ManagedBy`, holding `Build(resource, mapping's group and version, results)`. An unplaced resource gets no new report: its existing labelled report becomes one error row, so that it neither keeps a stale pass nor falls silent. That row is `{source: vexplain, policy: <the first playbook, in name order, of the resource's results>, result: error, message: <the reason>}`, without rule, properties or timestamp, so that it stays the same from one comparison to the next; the report keeps its scope, which discovery can't give again, and its summary is `error: 1` and 0 for the rest.
4. **Compare.** The cluster's ResourceReports of every namespace, then its ClusterResourceReports, carrying the label, are listed whole in pages of 50 (an error is returned). A wanted one is updated when its scope, summary or results differ, at the listed version, keeping its other labels and its annotations; an unplaced one is updated the same way to its error row and its own scope; any other is an orphan: one that the last successful comparison found too is to be deleted, else it is remembered.
5. Each wanted report that wasn't listed is created, in key order. AlreadyExists: it is read and updated as in step 4, so it gains the label (adopted). NotFound whose details name the kind `namespaces`, or a cause `NamespaceTerminating` (`apierrors.HasStatusCause`): skipped and counted, since the namespace lifecycle refuses the create, and the report comes when the namespace does.
6. **A refused report:** in steps 4 and 5, an update or create that answers `Invalid`, `RequestEntityTooLarge` or `Conflict` is counted and logged with the report's key, and the comparison goes on with the next report, so that one report the spoke refuses for good never leaves the cluster's other reports stale; the comparison then deletes nothing and returns the joined errors at its end, so that the cluster is tried again with backoff. Any other error ends the comparison at once and is returned.
7. **Deletes** come last, in key order, and only when every write of the comparison succeeded; NotFound is no error.
8. **State.** A comparison that returns an error drops the cluster's `seen` and leaves its `orphans` as they were, so that two looks are always two successful comparisons. A successful one sets `seen` to each report that the cluster keeps, at the version that the write returned or the list gave, and `orphans` to the new orphans. With a new orphan, the cluster is queued again after `Quiet`, so that the second look comes soon; with a skipped report, after `Drift`, so that the report comes within a minute of its namespace. One log line names the cluster and counts the updates, creations, deletions, refused, skipped and unplaced reports, with the first unplaced resource.

How `drifted` works: `Clients` (an error is logged, and nothing is queued); for each cluster, its labelled ResourceReports and ClusterResourceReports are listed as `metav1.PartialObjectMetadataList`, in pages of 500. A cluster is queued when its list fails, when it has no `seen`, or when the listed keys and versions differ from its `seen`. The state of a cluster that is no longer there is dropped.

`servers_test.go`: `servers(t)` starts a hub and a spoke API server with `servertest.Start` over `store.NewMemory(store.Options{History: 100, Buffer: 100})`, the spoke with `MaxRequestBytes` 32 MiB as its install has, and returns a `NewClient` of each over `mapper()`: a `meta.DefaultRESTMapper` that knows fleet `Result` (cluster-scoped), the two report kinds, `apps/v1` Deployment and StatefulSet and `example.com/v1` Deployment (namespaced), and `rbac.authorization.k8s.io/v1` Role (namespaced) and ClusterRole (cluster-scoped). `fixed` is a `Clusters` of a fixed map. `newBuilder(t, …)` shuts its queue down at the test's end. Fixtures: `shop` `{cluster-a, apps, Deployment, team-a, shop}`, `viewer` `{cluster-a, rbac.authorization.k8s.io, Role, team-a, viewer}`, `admin` `{cluster-a, rbac.authorization.k8s.io, ClusterRole, admin}`, `shopB` (`shop` in `cluster-b`), the image `sha256:aa11`; results of `cves` on `shop` (its own result, pass; `CVE-2026-1111`, fail by `affected`), of `role-review` on `viewer` (pass by `read-only`) and on `admin` (warn), and of `cves` on `shopB` (fail).

- [ ] **Step 1: Write the failing tests**

`clusters_test.go`, `TestLocalIsTheOperatorConfigsCluster`, over the fake client: no OperatorConfig gives `{local: c}`; `clusterName: cluster-a` gives `{cluster-a: c}`; a failing read is the error.

`compare_test.go`, over `servers(t)` with the cluster `cluster-a`:
- `TestResultsBecomeReportsInTheirCluster`: the spoke holds exactly the ResourceReports `team-a/deployment-shop-821af51496` (scope `{apps/v1, Deployment, team-a, shop}`, summary `pass: 1, fail: 1`, the own result's row first) and `team-a/role-viewer-89c90ab50b` (scope `rbac.authorization.k8s.io/v1`), and the ClusterResourceReport `clusterrole-admin-c67de78663` (scope without a namespace), each labelled; nothing of `shopB`.
- `TestAnUnchangedReportIsNotWrittenAgain`: a second comparison keeps every resource version.
- `TestAReportIsRebuiltWholeFromEveryPlaybookAndSubject`: a result of `cves` about `sha256:bb22` on `shop`, and `CVE-2026-1111` changed to pass: one report holds the rows of both images, and its summary counts them.
- `TestAReportIsDeletedOnlyOnTheSecondLook` (Review Focus 1): `viewer`'s result deleted: its report stays after one comparison and goes after the second; `admin`'s result deleted, one comparison, the result back, two more comparisons: its report stays.
- `TestNothingIsWrittenWhenTheResultsCantBeRead` (Review Focus 1): once `viewer`'s report has had its first look, a comparison whose `Results` list fails (an `interceptor`) returns the error, and every report keeps its resource version; the next comparison that reads deletes it.
- `TestAComparisonReadsEveryPageOfResults` (Review Focus 1): 501 results over three resources, named so that the one result of the third resource sorts last and sits alone on the second page: after two comparisons, all three resources have their reports and none is deleted.
- `TestNothingIsWrittenWhenDiscoveryFails`: a mapper that fails for `apps` with an error that isn't NoMatch, and one that returns `&apiutil.ErrResourceDiscoveryFailed{{Group: "apps", Version: "v1"}: &meta.NoResourceMatchError{…}}`, which unwraps to a NoMatch: each gives the error, and every report as it was.
- `TestDiscoveryIsAskedOncePerKind`: a mapper that counts its calls, two Widgets of `example.com` and two Deployments: one call for each kind in a comparison.
- `TestAResourceThatDiscoveryCantPlaceShowsAnError`: results of `cves` on `{cluster-a, example.com, Widget, team-a, w1}` (unknown to the mapper) and on `{cluster-a, apps, Deployment, shop-x}` (no namespace), without a report: none is created for either, and the other reports are written. With a labelled report already at the Widget's key, scope `{example.com/v1, Widget, team-a, w1}` and one pass row: one comparison leaves it one row, `{source: vexplain, policy: cves, result: error, message: "the kind Widget.example.com isn't served by the cluster's API"}`, its scope as it was, its summary `error: 1` and 0 for the rest; a second comparison keeps its resource version; once the mapper knows `example.com/v1` Widget, the next comparison writes its full report. A labelled ClusterResourceReport at `shop-x`'s key says `the kind Deployment.apps is namespaced, and the resource names no namespace` the same way.
- `TestTwoResourcesOfOneKindAndNameInTwoGroupsGetTwoReports`: `apps` and `example.com` Deployments named `shop` in `team-a`: `deployment-shop-821af51496` with `apps/v1` and `deployment-shop-bc21bf4482` with `example.com/v1`.
- `TestAReportWithoutTheLabelIsLeftAlone` (Review Focus 4): an unlabelled `team-a/deployment-shop` keeps its resource version over two comparisons.
- `TestAReportOfAWantedNameIsAdopted` (Review Focus 4): an unlabelled `team-a/deployment-shop-821af51496` with no rows: after one comparison it carries the label and `shop`'s rows; a second writes nothing.
- `TestAnEditedReportIsOverwritten`: a managed report's rows changed, a label `team: a` and an annotation added: the comparison restores the rows and keeps the label and the annotation.
- `TestAGoneNamespaceSkipsOnlyItsReport` (Review Focus 2): a spoke client whose create in `team-gone` answers `apierrors.NewNotFound(schema.GroupResource{Resource: "namespaces"}, "team-gone")`, and in `team-ending` a Forbidden with the cause `NamespaceTerminating`: the comparison returns nil, every other report is created, the next `drifted` doesn't queue the cluster, and the queue holds it again once `Drift` (10ms here) has passed.
- `TestOneRefusedReportDoesNotStopTheOthers` (Review Focus 3): with `viewer`'s result deleted and its report past its first look, a spoke client whose create of `shop`'s report answers Invalid: the other reports are written, nothing is deleted (`viewer`'s report stays), and the comparison returns the error; the next comparison, without the refusal, writes `shop`'s report and deletes `viewer`'s.
- `TestAClusterThatCantBeReadKeepsItsReports` (Review Focus 5): a spoke client whose list of ResourceReports fails: the error, and nothing created, updated or deleted.
- `TestAClusterThatIsntThereKeepsItsReports`: `fixed{}`: nil, and the spoke as it was.
- `TestTheSpokeTakesTheLargestReportTheBuilderWrites` (Review Focus 3): the spoke creates the reports that `Build` makes of 10001 small results, of 7000 results with messages of 1024 characters (cut by `MaxResultBytes`), and of one result with 512 properties and 8 finding fields of 1024 characters (a row of 521 properties).
- `TestADriftCheckQueuesAClusterWhoseReportsChanged`: before any comparison: `[cluster-a]`; after one: none; a managed report deleted on the spoke: `[cluster-a]`, and the next comparison writes it again; a managed report given another label: `[cluster-a]`; `Clients` failing: none.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/hub/reports/ -v`
Expected: FAIL: the build finds no `reports.Local`.

- [ ] **Step 3: Write `clusters.go`, `builder.go` and `compare.go`**

- [ ] **Step 4: Run them and see them pass, and check the rule**

Run: `go test -race ./internal/controller/hub/reports/ -v && make lint`
Expected: PASS. Then add `import _ "github.com/bedag/vexplain/internal/apiserver/cluster"` to `compare.go`, run `make lint`, see depguard name it, and remove it.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/controller/hub/reports
git commit -m "feat: compare a cluster's reports with the hub's results"
```

---

### Task 4: The report builder in the hub controller

**Files:**
- Create: `internal/controller/hub/reports/run.go`, `internal/controller/hub/reports/run_test.go`
- Modify: `internal/controller/hub/reports/builder.go`, `internal/setup/setup.go`, `internal/setup/install_test.go`, `Makefile`; and, for phase 4's three carry-forwards, `internal/controller/hub/hub.go`, `internal/controller/hub/spokes.go`, `internal/controller/hub/hub_test.go`, `internal/controller/hub/spokes_test.go`, `internal/controller/hub/results_test.go`, `internal/engine/engine.go`, `internal/engine/engine_test.go`, `internal/playbook/compile.go`, `internal/playbook/compile_test.go`
- Generated: `config/rbac/role.yaml`
- Test: `run_test.go`, `internal/setup/install_test.go`, the hub, engine and playbook tests above

**Interfaces:**
- Consumes: Task 3's `Builder` (`mu`, `queue`, `seen`, `orphans`), `compare`, `drifted`, `NewClient`, `Local`; phase 4's `setup.Register` with `registerEngine`, and the install tests' `managerGrants`, `grantsOnTheGroups` and `rolesIn` (c4073c7); for the carry-forwards, the hub's `New`, `SetPlan`, `DeletePlan` and `listed`, its places (`spokes`, `newSpokes`), `results.write`, the engine's `ClusterChanged` and `plansBy`, and the plan's `MatchesClusters` and `Owner`.
- Produces:

```go
func (b *Builder) Start(ctx context.Context) error // runs until ctx ends; never returns an error for a missing server
func (b *Builder) NeedLeaderElection() bool        // true

// span is a cluster's changes not yet compared: the first and the last.
type span struct{ first, last time.Time }

// due says how long a comparison of a cluster still waits: 0 once its results have stayed unchanged for quiet since
// last, or once maxWait has passed since first, the oldest change not yet compared.
func due(now, first, last time.Time, quiet, maxWait time.Duration) time.Duration
```

  `builder.go`: `Builder` gains, under `mu`, `changes map[string]span`, and the results' informer (`cache.SharedIndexInformer`), which the tests read.

  Phase 4's carry-forwards, in their packages:

```go
// internal/playbook: match.namespaces is set, so that the labels of a namespace can change which resources it covers.
func (p *Plan) MatchesNamespaces() bool

// internal/engine: the key of every subject of every plan that matches namespaces, whichever namespace changed, as
// ClusterChanged does for clusters.
func (e *Engine) NamespaceChanged() []Key
```

  In `internal/controller/hub`:
  - `spokes.NamespaceLabels(cluster, namespace)` loads `settings.Load` through its reader, the manager's cache, and answers when `cluster` is `Effective.ClusterName`: it reads the Namespace as `metav1.PartialObjectMetadata` and returns its labels; it answers false for any other cluster, for a Namespace the cache lacks, and for a read that fails, so that the resource waits. The doc comment's "always false" goes.
  - `Hub.watch`, in the default case where the places are `spokes` (`watchSpokes`), also adds a handler of a metadata-only Namespace informer, and its `HasSynced` joins what `Start` waits for before any run starts. The handler queues `h.engine.NamespaceChanged()` for a Namespace that appears or goes and for an update whose labels differ (`maps.Equal`), and for nothing else. A marker beside the handler, `// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch`, gives the manager's role the list and watch; it has `get` today, from `internal/settings/clusterid.go`.
  - `listed` is a `sync.Map` from the playbook's name to the UID of the Playbook (`p.Owner().UID`) whose results were last queued: `SetPlan` queues the playbook's results in the hub when `listed.Swap(name, uid)` found none or another UID, so that a Playbook deleted and created again within one reconcile, whose `DeletePlan` never came, is swept too; `DeletePlan` still deletes the entry.

  `Makefile`: `make test`'s race line (`go test -race -count=3 …`) lists `./internal/controller/hub/` since phase 4's fix round, which doesn't cover the subpackage: it gains `./internal/controller/hub/reports/`, and the comment above the target ("the suites of the stores, of the engine, of the playbooks and of the hub controller") gains "and of the report builder".

  Markers in `run.go`: `cluster.vexplain.bedag.ch` `resourcereports;clusterresourcereports` `get;list;create;update;delete`; `fleet.vexplain.bedag.ch` `results` `get;list;watch`; `config.vexplain.bedag.ch` `operatorconfigs` `get;list;watch`.

How `Start` works:
1. It lists one Result through `Results` every `APIPoll` until that succeeds, logging once while it waits; it returns nil when `ctx` ends first. So a fresh install, where the manager issues the hub API server's certificate, neither stops the manager nor fills its log, as the engine's start.
2. A `cache.NewSharedIndexInformer` over a `cache.ListWatch` whose `ListWithContextFunc` and `WatchFuncWithContext` list and watch `fleetv1alpha1.ResultList` through `Results` (`client.ListOptions{Raw: &options}`), resync 0, with a transform that keeps a Result's name, resource version and `resource.cluster` alone. Its comment carries `shortcut: each list and relist holds every Result whole until the transform trims it, as a comparison's list does; list smaller pages, or watch metadata alone, when the live run shows it`. Each add, update and delete (a tombstone's object too) records a change of that result's cluster in `changes`, the first and the last, and queues the cluster with `AddAfter(cluster, Quiet)`.
3. The drift check runs at once and then every `Drift` (`wait.UntilWithContext`), queuing what `drifted` returns with `Add`: at the start, every cluster, which has no `seen` yet.
4. One worker: a cluster with a `changes` entry waits `due(…)` more, by `AddAfter`, unless it is 0; at 0, the worker drops the cluster's `changes` entry under `mu` before it calls `compare`, so that a change during the comparison starts a new burst. An error: `AddRateLimited` and a log line; else `Forget`. The queue shuts down when `ctx` ends.

`setup.Register`, in its hub branch beside `registerEngine(mgr)`: `registerReports(mgr)`, which builds `c, err := reports.NewClient(mgr.GetConfig(), mgr.GetRESTMapper())` and adds `reports.New(reports.Options{Results: c, Clusters: reports.Local{Settings: mgr.GetClient(), Client: c}})` to the manager; `Register`'s comment names the report builder. The envtest suites run it as well: it waits for a hub API server that envtest doesn't serve, and writes nothing.

`install_test.go`, as phase 4 left it at c4073c7:
- `managerGrants` gains `groupSpoke + "/resourcereports"` and `groupSpoke + "/clusterresourcereports"`, each `[create delete get list update]`; its comment names the report builder.
- `TestTheManagerReadsEvidenceAndWritesResultsOfTheFleetGroupAlone` becomes `TestTheManagersRoleHoldsWhatTheEngineAndTheReportBuilderUse`: `ClusterRole/manager-role`'s grants on the two groups are exactly `managerGrants`; the config group's verbs as before; every other role of `role.yaml`, the namespaced `Role/manager-role` included, grants nothing on either group.
- `TestEvidenceAndResultsAreForAdminsAndTheSOC` stays as it is but for its comment, which says that the manager's report builder writes the reports: the manager's role is pinned to `managerGrants` in each install, and no other role grants a verb on `clusterresourcereports`.

- [ ] **Step 1: Write the failing tests**

`run_test.go`:
- `TestAComparisonWaitsForTheResultsToSettle`, a table over `due` with quiet 5s and maxWait 60s: first and last 1s ago: 4s; last 6s ago: 0; first 59s ago and last now: 1s; first 61s ago and last now: 0.
- `TestTheBuilderFollowsTheResults`: a builder over `servers(t)` with `APIPoll` 10ms, `Quiet` 50ms, `MaxWait` 1s and `Drift` 100ms, started in a goroutine: the fixtures' results become their reports within 10 seconds; `CVE-2026-1111` changed to pass shows in `shop`'s report; `viewer`'s result deleted: its report goes; a report deleted on the spoke comes back; when the context ends, `Start` returns nil.
- `TestTheBuilderWaitsForTheHubAPIServer` (Review Focus 5): a `Results` client whose first three lists fail: `Start` returns no error, and results written afterwards become reports.
- `TestABurstOfChangesWritesEachReportOnce`: `Quiet` 200ms, `MaxWait` 5s, `Drift` one hour; once `shop`'s report exists, 20 changes of its results 20ms apart, then a wait of 2 seconds: a watch of the spoke's ResourceReports sees one MODIFIED of that report, not twenty.
- `TestTheInformerKeepsNoResultBody`: once the fixtures are listed, each object of the informer's store has a name, a resource version and `resource.cluster`, and no playbook, subject, outcome, message or properties.

`install_test.go`: as above.

Phase 4's carry-forwards, one test each:
- `playbook`, `TestAPlanSaysWhetherItMatchesNamespaces`: a playbook with `match.namespaces` set says true, one with only `match.clusters` or no `match` says false.
- `engine`, `TestNamespaceChangedKeysThePlansThatMatchNamespaces`: with a plan that matches namespaces and one that doesn't, both over subjects with records, only the first plan's subjects are returned; with no such plan, none.
- `hub`, `TestPlacesKnowTheHubsOwnNamespaces`, over a fake reader holding the Namespace `team-a` labelled `env: prod` and an OperatorConfig with `clusterName: cluster-a`: `NamespaceLabels("cluster-a", "team-a")` is `{env: prod}`, true; `("cluster-b", "team-a")` and `("cluster-a", "gone")` are false; with no OperatorConfig, `("local", "team-a")` answers; a failing OperatorConfig read is false.
- `hub`, `TestAChangedNamespaceQueuesThePlaybooksThatMatchNamespaces`, as `TestAChangedSpokeQueuesThePlaybooksThatMatchClusters` is built: a new Namespace, a changed label and a deleted Namespace queue the subjects of the playbook that matches namespaces; a changed annotation or status queues none; a playbook without `match.namespaces` is queued by none.
- `hub`, `TestTheRunsWaitForTheNamespacesAndFollowTheirChanges`, as `TestTheRunsWaitForTheSpokesAndFollowTheirChanges` is built, with `match.namespaces` selecting `team-a` and the `withSpokes` stand-in learning the Namespace informer too: no run starts before the Namespace informer has synced; a resource in `team-a` gets its results; a resource in `team-b` gets none until `team-b` is labelled to match, whose change queues the run.
- `hub`, `TestAPlaybookCreatedAgainHasItsStoredResultsQueuedAgain` gains two steps: a first plan of a Playbook whose UID differs from the one held, with no `DeletePlan` between, queues the stored results (the delete and the create merged into one reconcile); a later plan of that UID queues none.
- `hub`, `TestReplaceAdoptsAResultThatItsListMissed` gains a row, "its update finding the result gone fails the run": the result of the wanted name is stored with its subject label missing, the update that adopts it meets it deleted (`deletedFirst`), `Replace` returns an error that satisfies `apierrors.IsNotFound`, and the server holds no result of the playbook; a second `Replace`, without the interceptor, creates the wanted result, as the retry of the run does. The table's `holds` becomes a slice so that a row can say none.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/hub/... ./internal/engine/ ./internal/playbook/ ./internal/setup/ -v`
Expected: FAIL: the build finds no `Builder.Start`, `Plan.MatchesNamespaces` or `Engine.NamespaceChanged`; once it does, `managerGrants` misses the report kinds, and the carry-forwards' tests fail on what phase 4 left (a Namespace's labels unknown, `listed` by name, the adoption row).

- [ ] **Step 3: Write `run.go`, the wiring, the Makefile's race line and phase 4's carry-forwards**

`make manifests`.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests && go test -race ./internal/controller/hub/... ./internal/engine/ ./internal/playbook/ && go test ./internal/setup/ -v && go test ./internal/controller/config/ -run TestControllers -v`
Expected: PASS; `config/rbac/role.yaml` gains one rule on the cluster group's two report kinds, its rule on `namespaces` gains `list` and `watch`, and nothing else changes in it.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/controller/hub/hub.go internal/controller/hub/spokes.go internal/controller/hub/*_test.go internal/engine internal/playbook config/rbac/role.yaml
git commit -m "feat: cover the hub's own namespaces in match, and sweep a re-created playbook by its UID"
git add internal/controller/hub/reports internal/setup Makefile
git commit -m "feat: keep the reports of the hub's own cluster equal to its results"
```

---

### Task 5: End-to-end on kind

**Files:**
- Create: `test/e2e/reports_test.go`
- Modify: `test/e2e/e2e_suite_test.go` (the install's render and apply move into `applyTheInstall()`, which `BeforeSuite` calls)
- Delete: `test/e2e/scenarios_test.go`
- Test: `test/e2e/reports_test.go`

**Interfaces:**
- Consumes: Task 4's install; Task 2's `reports.Name`, `reports.MaxResults`, `reports.MaxResultBytes`; phase 2's harness (`owners`, `kubectl`, `requireNoRestarts`, `waitForTheAPIService`, `spokeServer`, `hubServer`, `managerPods`, `k8s`); from phase 4's `engine_test.go`, `groupKind`, `entries` and `resultsOf`, which take no cluster.
- Produces: the five reports' scenarios turned on, and three specs that later phases keep.
- Names: `engine_test.go` and `apiservers_test.go` (package `e2e`, build tag `e2e`) already declare `roleReview`, `containerCVEs`, `platformDefault`, `readOnly`, `readsSecrets`, `broken`, `mitigatedByConfig`, `affected`, `shop`, `shopCanary`, `grantsType`, `presenceType`, `findingsType`, `workloadConfigType`, `noRuleSettled`, `oneFinding`, `cve`, `e2eRules`, `grantsInput`, `image`, `verdict`, `ruleSpec`, `e2eRule`, `mitigation`, `onRole`, `entries`, `readsSecretsFirst`, `setRoleReviewRules`, `groupKind`, `role`, `deployment`, `inTeamA`, `record`, `resultsOf`, `verdicts`, `owners`, `resourceReport` and `dataOf`. `reports_test.go` reuses `ruleSpec`, `groupKind`, `entries` and `resultsOf`, and gives every other package-level name of its own a `reports` prefix; its fixtures need their own record builder, since `record` hard-codes the cluster `cluster-a` and `e2eRule` reads phase 4's `e2eRules`. The linter reads the e2e-tagged files since phase 4, so `reports_test.go` passes `make lint` in Step 5.

The fixtures, written by the suite through `k8s`, every Evidence with `source: e2e` and `cluster: local` (the default name of the hub's own cluster, since the suite installs no OperatorConfig), every ref of a Kubernetes object with `cluster: local`. They report on StatefulSets and a ClusterRole, which phase 4's playbooks don't report on, and use their own evidence types, so that neither phase's specs see the other's results, in whatever order Ginkgo runs them:
- Rules: `e2e-reports-read-only` (input `role` of `example.reports-grants.v1alpha1`; `role.rules.all(r, r.verbs.all(v, v in ['get', 'list', 'watch']))`, Pass, `'only get, list and watch'`); `e2e-reports-affected` (`true`, Fail, `'the image holds ' + finding.packageID`).
- Playbooks: `e2e-reports-images` (subject `vexplain.bedag.ch/Image`, report `apps/StatefulSet`, findings `example.reports-packages.v1alpha1`, `vulnerabilities`, `[vulnerabilityID, packageID]`; rule `e2e-reports-affected`); `e2e-reports-clusterroles` (subject and report `rbac.authorization.k8s.io/ClusterRole`; rule `e2e-reports-read-only`).
- Evidence: presence (`example.reports-presence.v1alpha1`) of the image `sha256:ee55`, naming the StatefulSets `team-a/scanned` and `team-b/scanned`, with its findings at `coveragePercent: 100`, `{vulnerabilities: [{vulnerabilityID: CVE-2026-1111, packageID: "pkg:deb/debian/openssl@3.0.13"}]}`; presence of `sha256:cc33` naming `team-a/legacy`, without findings; presence of `sha256:dd44` naming `team-a/partial`, with findings at `coveragePercent: 50`, `{vulnerabilities: []}`; grants of the ClusterRole `e2e-reader`, `{rules: [{verbs: [get, list], resources: [pods]}]}`.

- [ ] **Step 1: Write the failing specs**

`reports_test.go` (`//go:build e2e`), `Describe("Phase 5: reports", Ordered, …)`. `BeforeAll` waits until `team-a` and `team-b` are absent or Active (phase 2's cleanup deletes them without waiting), applies `owners`, writes the fixtures, and waits for both playbooks with `kubectl wait --for=condition=Ready playbook/<name> --timeout=120s`; `DeferCleanup` deletes the evidence, the playbooks and the rules, never the namespaces. `AfterEach` adds the manager's last 200 log lines to the report when a spec failed. Reports are named with `reports.Name`; each assertion is an `Eventually` of 2 minutes.
- `It("writes one report per resource on the resource's cluster, a ClusterResourceReport for a cluster-scoped one, each listing every result with a summary that counts them")`: `team-a/statefulset-scanned-…` has scope `{apps/v1, StatefulSet, team-a, scanned}`, the label, summary `pass: 1, fail: 1`, the own result's row (`1 finding; the findings source covers 100% of the subject`, properties `findings: "1"`, `coveragePercent: "100"`, `subject: Image.vexplain.bedag.ch/sha256:ee55`) and the finding's row (fail by `e2e-reports-affected`, `the image holds pkg:deb/debian/openssl@3.0.13`, with `vulnerabilityID` and `packageID`); `team-b` has its own; `clusterrole-e2e-reader-…` is a ClusterResourceReport with one row, pass by `e2e-reports-read-only`.
- `It("the workloads of an image that can't be scanned show error, never pass")`: `team-a/statefulset-legacy-…` holds one row, error, `no record of example.reports-packages.v1alpha1 is about the subject: the findings source is missing`, and its summary counts no pass.
- `It("an image scanned only in part, with no findings, reads as partly checked")`: `team-a/statefulset-partial-…` holds one row, warn, `the findings source covers 50% of the subject, below the playbook's minimum of 100%`, and no pass.
- `It("a namespace's users read only their own namespace's reports")`: as `system:serviceaccount:team-a:owner`, `kubectl get resourcereports -n team-a` lists `team-a`'s report, and `-n team-b` answers Forbidden.
- `It("with the hub stopped, owners still read their reports")`: `requireNoRestarts(managerPods, hubServer.pods)`, the resource versions of the five reports noted; `vexplain-controller-manager` and `vexplain-hub-apiserver` scaled to 0 (a `DeferCleanup` scales them back) until their pods are gone; the owner still reads `team-a`'s reports; both scaled back to 1, rolled out, the hub's APIService available; the findings of `sha256:dd44` changed to `coveragePercent: 60`, until `partial`'s report says 60%, and the other four reports kept their resource versions: the restarted hub rewrote nothing.
- `It("a spoke whose store is wiped gets its reports back")`: `requireNoRestarts(spokeServer.pods)`; `vexplain-spoke-apiserver` scaled to 0 until its pod is gone, its claim (`vexplain-spoke-apiserver`, as the render names it) deleted until it is gone, `applyTheInstall()` (a `DeferCleanup` too), the rollout and the spoke's APIService waited for; the five reports come back with the summaries they had, within the drift check's minute.
- `It("deletes the report of a resource that no record names any more")`: the presence of `sha256:cc33` deleted: `legacy`'s report goes.
- `It("stores the largest report that the hub writes, and an update of it")`: a hand-written, unlabelled ResourceReport `team-a/e2e-largest` of `reports.MaxResults` rows whose JSON takes between `reports.MaxResultBytes` less 10000 bytes and `reports.MaxResultBytes` is created and then updated, reads back with every row, and is deleted at the spec's end (the builder leaves it alone, unlabelled); the suite's end finds no restart of the spoke's server, out of memory or otherwise.

`scenarios_test.go` goes: with phase 4's scenarios on and these, none of section 9 is skipped.

- [ ] **Step 2: Run them and see them fail**

Run: `make test-e2e`
Expected: FAIL on the first spec without Task 4 in the image; with it, the specs drive out what the earlier tasks missed.

- [ ] **Step 3: Write the specs and `applyTheInstall()`**

- [ ] **Step 4: Run them and see them pass**

Run: `make test-e2e`
Expected: PASS: every spec of phase 1, the aggregation layer, phases 2 and 4, and phase 5's 8, so 29 passed (phase 4 ended at 21 passed and 5 skipped), no skipped spec, and `AfterSuite` finds no restart of the manager or of either API server. `make cleanup-test-e2e` has removed the cluster.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add test/e2e
git commit -m "test: write, read, restore and delete the hub's reports on kind"
```

---

### Task 6: AGENTS.md and the README describe the reports

**Files:**
- Modify: `AGENTS.md`, `README.md`
- Test: the link check of phase 1's Task 8

**Interfaces:**
- Consumes: the names of Tasks 1 to 5.
- Produces: nothing that code uses.

- [ ] **Step 1: Run the link check**

```bash
grep -oE '\]\([^)#]+' README.md | cut -c3- | grep -v '://' | while read -r p; do test -e "$p" || echo "missing: $p"; done
```

Expected: no output, before and after.

- [ ] **Step 2: Rewrite the two files**

`AGENTS.md`, Code conventions, as a bullet after `**The engine:**` (the second bullet, after Layout):
- **The reports:** `internal/controller/hub/reports` keeps each cluster's reports equal to the hub's results. It reads the results through the hub API server, and each cluster's reports through that cluster's spoke API server, behind `reports.Clusters`, which phase 6 implements for remote spokes; it compares, rewrites and deletes only reports labelled `app.kubernetes.io/managed-by: vexplain`. It falls under the depguard rule `hub-imports-no-spoke-code` by its path.

`README.md`, for a human reader, in the Status paragraph, whose last sentence at c4073c7 reads "The engine writes results; evidence is still written by hand until collectors move to the new contract, and nothing writes reports yet.": the clause "and nothing writes reports yet" goes, and phase 5's sentences follow. Phase 5 added the reports. The hub keeps one report per resource in the resource's namespace, readable by the namespace's viewers with `kubectl get resourcereports -n <namespace>`, and a ClusterResourceReport per cluster-scoped resource for admins and the SOC; each lists every result with a summary. It writes the reports of its own cluster; remote spokes' come with phase 6. The hub needs Kubernetes 1.34 or later: from 1.34 the garbage collector never deletes a result that the engine has just given to a re-created playbook.

- [ ] **Step 3: Run the link check again, check the Kubernetes minimum, then gate and commit**

```bash
grep -c 'Kubernetes 1.34 or later' README.md   # 1
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add AGENTS.md README.md
git commit -m "docs: describe the reports after phase 5"
```

---

## Self-review

**Coverage of the scope:**
1. 6.2 step 6 (rebuild each touched resource's report from all of its results, of every playbook and subject; write it when it changed): Task 2 builds, Task 3 compares and writes only a difference, Task 4 starts a comparison when results change.
2. 6.3 (never a stale pass, never silent): Task 3's error paths, two looks before a delete, the error row of a resource that discovery can't place, and skipped namespaces; the engine's own error results reach the reports as any result.
3. 6.5 (a resource no record names loses its report): Task 3's orphans, Task 5's spec.
4. 7.1: one report per resource in its namespace on its cluster (Tasks 3, 5); OpenReports' shape (Tasks 1, 2); ClusterResourceReport for cluster-scoped kinds by discovery (Task 3); every result, passes included, and the summary (Task 2); owners through `view` (Task 5, on phase 2's role).
5. 7.2: built whole, never merged (Task 3 builds from the results alone); compared as desired and actual state, writing what differs or is missing, deleting what the hub no longer reports on (Task 3); a wiped spoke (Tasks 3, 4, 5); reports left after the hub lost its store (Task 3's orphans).
6. Section 9's scenarios for phase 5: Task 5.
7. Carry-forwards: bounds (Task 1), the name (Task 2), discovery (Task 3), the role and its install test (Task 4), the scenarios (Task 5); from phase 4's close: the hub's own Namespace labels, `listed` by UID and the adoption's NotFound row (Task 4), the Kubernetes minimum (Task 6).
8. Boundaries: depguard on the package's path (Task 3); the manager's scheme unchanged (Task 4).

**Decisions this plan makes,** beyond the amended design, each with its reason where its task states it: one package under `internal/controller/hub`; a comparison per cluster that lists every result once, rather than a list per resource, since the SQL store filters labels in Go; the Results informer with a slim transform; the debounce of 5 seconds and one minute; the drift check by metadata every minute; two looks before a delete; the ownership label and adoption; the name, the subject string and the row's properties; the limits and the cut; the error row of an unplaced resource; one discovery per kind, a discovery failure never read as NoMatch; one refused report never stopping the others; skipped namespaces; the `Clusters` interface and `Local`; the builder's own client; the probe; one worker; e2e fixtures on StatefulSets and a ClusterRole under `local`.

**Names used across tasks:**
- Task 1: the bounds of `ReportResult.properties`; the cluster group's `rowKeys` and `maxKeyLength`.
- Task 2: `ManagedByLabel`, `ManagedBy`, `Source`, `MaxResults`, `MaxResultBytes`, `Name`, `Subject`, `Content`, `Build`.
- Task 3: `Clusters` with `Clients`, `Local`, `NewClient`, `Options` (`Results`, `Clusters`, `Quiet`, `MaxWait`, `Drift`, `APIPoll`), `Builder` (`mu`, `queue`, `seen`, `orphans`), `New`, `compare`, `drifted`; test helpers `servers`, `mapper`, `fixed`, `newBuilder`.
- Task 4: `Start`, `NeedLeaderElection`, `span`, `due`, `Builder`'s `changes` and informer; `managerGrants`, `TestTheManagersRoleHoldsWhatTheEngineAndTheReportBuilderUse`; `Plan.MatchesNamespaces`, `Engine.NamespaceChanged`, the hub's Namespace handler and `listed` by UID.
- Task 5: `applyTheInstall`.

**Skipped:**
- The fleet view (its design session), metrics (phase 8), remote spokes and section 6.6 (phase 6).
- A watch of each spoke's reports: a metadata list every minute does the comparison's work; a watch is phase 6's choice if remote links ask for it.
- Printer columns or resource labels that let owners find a report without its name, and OpenReports' `configuration.limits`: the summary shows a cut report.
- A label index in the SQL store; the manager's memory with the builder at a real fleet's scale, which the live run measures (`shortcut:` comments on the comparison's list and on the informer). Phase 4 set the manager's memory without the builder (1Gi in a hub install, with one run worker, and the builder runs only there): the live run reads that figure again with the builder's lists.
- A guard against a rename of `clusterName`, which makes the local reports orphans until results exist under the new name: on the owner's list.
