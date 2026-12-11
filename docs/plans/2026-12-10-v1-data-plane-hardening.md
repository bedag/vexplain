# V1 data-plane hardening — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Before the V1 release, every kind of the API servers has a name of its own, collectors' heartbeats leave the
evidence for the Collector's status and the hub's `CollectorHeartbeat`s, the samples turn Ready, and CI publishes the
images.

**Architecture:** Each cluster's manager writes what a collector declares, and the state of its streams, into the
Collector's status. The hub reads its cluster's Collectors and writes one `CollectorHeartbeat` per cluster and
Collector into the hub API server, which only it holds. The engine's catalog, the operations runtime, the copier and
vexplain-mcp read those heartbeats in place of the reserved evidence type, which goes. The cluster and fleet kinds are
renamed `SpokeEvidence`, `HubEvidence`, `ResourceReport` and `ClusterResourceReport`.

**Tech Stack:** Go 1.26; kubebuilder markers and controller-gen; `k8s.io/apiserver` (generic registry,
`rest.ShortNamesProvider`, `rest.TableConvertor`); controller-runtime v0.24; envtest, Ginkgo/Gomega, testify; kind;
GitHub Actions and ghcr.io.

**Spec:** docs/design/architecture.md (sections 2, 5, 6, 8 and 11), docs/design/data-plane.md (sections 2.1, 6.7,
7.1, 8.1, 8.3 and 9), docs/design/collector-api.md (sections 5, 7, 11, 15 and 17), docs/decisions/0010, 0012, 0022 and
0023, all as amended on 2026-12-10.

## Global Constraints

- Kinds and resources (0023): `cluster` `SpokeEvidence`/`spokeevidences`/`spokeevidence`/short `sev`,
  `ResourceReport`/`resourcereports`/`resourcereport`/`rr`, `ClusterResourceReport`/`clusterresourcereports`/
  `clusterresourcereport`/`crr`; `fleet` `HubEvidence`/`hubevidences`/`hubevidence`/`hev`,
  `CollectorHeartbeat`/`collectorheartbeats`/`collectorheartbeat`, no short name. `Result` and `LedgerEntry` keep
  theirs. No resource is named `evidences`, `reports` or `clusterreports` any more.
- Unchanged: the groups, evidence type IDs, record fields, labels, rule inputs, the ledger's entry kind `Evidence`.
- Schemas in the Collector's status: at most 65536 bytes per type and 524288 bytes per Collector, else the Collector is
  `Ready=False` with reason `PackageInvalid`.
- Renewal: once a minute per role; available while `renewTime` + the Collector's `graceSeconds` (default 300) is after
  the hub's now.
- A `CollectorHeartbeat` is named `<cluster>.<collector>`, `<cluster>` being the name the hub's OperatorConfig gives
  its own cluster; the hub labels the ones it writes `app.kubernetes.io/managed-by: vexplain` and rewrites or deletes
  only those.
- The finding's error for a stale findings source reads `the findings source <name> is stale: collector <source> on
  cluster <cluster> unavailable since <RFC 3339 time>`, and `on the hub` in place of `on cluster <cluster>` for a hub
  collector's records.
- The hub never writes a cluster's Collectors. Remote clusters stay phase 6's: no code reads a remote cluster's
  Collectors, and `hub-reader` gains no right in this plan.
- Images: `ghcr.io/bedag/vexplain/<name>` for `manager`, `apiserver`, `mcp`, `agent`, `advisories`, `workloads`,
  `scanner`, `vulnerabilities`, `network-reach`, `config-secrets`; amd64 only; not signed; a push to `main` tags `main`
  and `sha-<7 hex>`, a tag `v*` tags its version.
- AGENTS.md's rules hold: tests on kind with their own kubeconfig, no decision numbers in Go comments, no AI
  attribution, `make manifests generate && make proto-check && make lint && make test && make test-postgres` before
  every commit.

## Review Focus

1. **A manager that restarts.** Its workers haven't renewed yet, so the Collector's last renewal must stay in the
   status until they do, or every collector of the cluster would turn unavailable for a minute at each restart. Test
   in Task 3 (`TestDeployerKeepsAnUnreportedRolesEntry`).
2. **A renewal must not wake the Collector's controller,** or every Collector would be checked again at each status
   write. The deployer writes the streams itself, and its own status writes start no reconcile. Test in Task 3
   (`TestDeployerWritesTheRuntimesStreams`: the generation doesn't move).
3. **A Collector deleted while the hub is down.** When the hub starts, a managed heartbeat whose Collector is gone must
   go, and an unlabelled one (a test's stand-in) must stay. Test in Task 4.
4. **A type that no heartbeat declares yet** must still show nothing to the model, and vexplain-mcp must report "not
   synced" until it has listed the heartbeats. Test in Task 6.
5. **A transient error of the deployer's check** must not pause renewals, or a blip would turn a live collector
   unavailable. Test in Task 3 (`TestTransientErrorStillWritesStreams`).

---

### Task 1: Rename the kinds of the API servers

**Files:**
- Modify: `api/cluster/v1alpha1/evidence_types.go`, `api/cluster/v1alpha1/report_types.go`,
  `api/fleet/v1alpha1/evidence_types.go`, their `types_test.go`; regenerate `zz_generated.*` and
  `internal/apiserver/openapi/zz_generated.openapi.go`
- Modify: `internal/apiserver/registry/registry.go` (`Kind.ShortNames`), `internal/apiserver/cluster/kinds.go`,
  `internal/apiserver/fleet/kinds.go`, `internal/apiserver/server/server.go` (the server-side-apply refusal names the
  resource), `internal/apiserver/store/storetest/storetest.go`
- Modify: every user of the old types and resources (32 Go files: `internal/controller/hub/...`,
  `internal/collector/...`, `internal/agent/evidence`, `cmd/mcp/main.go`, `test/...`), their `+kubebuilder:rbac`
  markers, and the YAML roles `config/apiserver/spoke/roles.yaml`, `config/apiserver/hub/roles.yaml`,
  `config/mcp/role.yaml`
- Modify: AGENTS.md, README.md, GLOSSARY.md, docs/collectors.md, docs/triage.md (kinds, resources and kubectl lines)
- Test: `internal/apiserver/server/discovery_test.go` (new), `test/e2e/e2e_test.go`

**Interfaces:**
- Produces: `clusterv1alpha1.SpokeEvidence(List)`, `clusterv1alpha1.ResourceReport(List)`,
  `clusterv1alpha1.ClusterResourceReport(List)`, `fleetv1alpha1.HubEvidence(List)`; helpers keep their names
  (`EvidenceName`, `ReportName`); `registry.Kind.ShortNames []string`.

- [ ] **Step 1: Write the failing discovery test.** `TestDiscoveryNamesEachKindOnce` starts the spoke and the hub
  server (`servertest.Start`), reads `ServerResourcesForGroupVersion`, and asserts: cluster serves exactly
  `{spokeevidences: singular spokeevidence, short [sev], kind SpokeEvidence}`, `{resourcereports, [rr],
  ResourceReport}`, `{clusterresourcereports, [crr], ClusterResourceReport}`; fleet serves `{hubevidences, [hev],
  HubEvidence}`, `results`, `ledgerentries`; no resource of either is `evidences`, `reports` or `clusterreports`.
- [ ] **Step 2: Run it.** `go test ./internal/apiserver/server/ -run TestDiscoveryNamesEachKindOnce` fails on the names.
- [ ] **Step 3: Rename.** Rename the Go types with gopls; set `Resource`, `Singular` and `ShortNames` in each `Kind`;
  in `APIGroupInfo`, wrap each store in a type that embeds `*genericregistry.Store` and implements
  `rest.ShortNamesProvider` when `ShortNames` is set. Update the markers, the YAML roles and the docs, then
  `make manifests generate`.
- [ ] **Step 4: Add to the e2e suite.** In `test/e2e/e2e_test.go`, `It("serves no resource named evidence or
  report")`: `kubectl get evidence`, `kubectl get evidences` and `kubectl get reports.cluster.vexplain.bedag.ch` fail
  with `the server doesn't have a resource type`, and `kubectl get sev` succeeds.
- [ ] **Step 5: Verify.** `make manifests generate && make lint && make test && make test-postgres` pass;
  `grep -rn 'clusterreports\|resources=evidences\|resources=reports' config internal cmd` finds nothing.
- [ ] **Step 6: Commit.** `refactor: name each kind of the API servers after whose server holds it`

### Task 2: The Collector's status holds the schemas and the streams

**Files:**
- Modify: `api/config/v1alpha1/collector_types.go`, `api/config/v1alpha1/triage_types_test.go` or a new
  `collector_types_test.go`; regenerate CRDs
- Modify: `internal/controller/config/collector_controller.go` (write the schemas; the caps), its tests
- Modify: docs/collectors.md (what `kubectl get collectors` shows)

**Interfaces:**
- Produces: `ProducedType.Schema *string` (`json:"schema,omitempty"`, MaxLength 65536, the JSON text of the type's
  schema); `CollectorStatus.Streams []CollectorStream` (`listType=map`, key `role`, MaxItems 2);
  `CollectorStream{Role CollectorRole; State CollectorStreamState; Since metav1.Time; RenewTime metav1.Time}`;
  `CollectorStreamState` enum `None | Starting | Live | Down`.
- Printer columns: Version, Ready, Reason, `Stream` (`.status.streams[0].state`), `Renewed` (type date,
  `.status.streams[0].renewTime`), `Last Success` with `priority=1`, Package (priority 1), Age.

- [ ] **Step 1: Write failing envtest tests** in the Collector controller's suite:
  `It("writes each produced type's schema into the status")` (a fake collector declaring a type with a 2 KiB schema:
  `status.capabilities.produces[0].schema` equals it); `It("refuses schemas above 512 KiB in all as PackageInvalid")`
  (nine types of 60 KiB: Ready False, reason `PackageInvalid`, message names the size); and an API test that a schema
  of 65537 bytes is refused by the CRD.
- [ ] **Step 2: Run them.** `make test` fails on the missing fields.
- [ ] **Step 3: Implement** the types and markers above; the deployer fills `Schema` from the declaration it already
  holds, and checks the sum before writing.
- [ ] **Step 4: Verify.** `make manifests generate && make lint && make test` pass.
- [ ] **Step 5: Commit.** `feat: show each collector's schemas and streams in its status`

### Task 3: The stream workers renew, and the deployer writes the streams

The deployer stays the only writer of a Collector's status: each stream worker keeps its role's state and renewal in
memory, and the deployer writes them at every reconcile, as it writes the refusals that the runtimes report.

**Files:**
- Modify: `internal/collector/streams/heartbeat.go`, `runtime.go`, `store.go` (the store writes records only), their
  tests
- Modify: `internal/controller/config/collector_controller.go` (the `CollectorRuntime` interface, `record`, the paths
  that record nothing else), its tests; `internal/controller/hub/operations` (its runtime implements the new method,
  returning nil)

**Interfaces:**
- Consumes: `CollectorStream`, `CollectorStreamState` (Task 2).
- Produces: `config.CollectorRuntime.Streams(collector string) []configv1alpha1.CollectorStream`: one entry per role
  whose worker has renewed at least once, `{Role, State, Since, RenewTime}`, sorted by role. A worker renews as
  `beat` gives `at` today: at each tick while its state is `None`, or `Live` with a bookmark at most `bookmarkAge` old;
  otherwise its `RenewTime` stays. The worker writes nothing to a store for its heartbeat; `Store` and
  `dropStreamed` lose the heartbeat.
- The deployer sets `status.streams` from the runtimes at every reconcile. A role that no runtime reports keeps its
  entry while the Collector's `status.capabilities.roles` lists it (a restarted manager keeps the last renewal until
  its worker renews), and an entry of a role no longer listed goes. A reconcile that records nothing else (a
  transient error within the grace, a grant left to review) still writes `streams` when they changed.

- [ ] **Step 1: Write failing tests** with a fake clock and envtest:
  - `TestWorkerRenewsOnceATick`: after a tick, the worker's Spoke entry has `RenewTime` the clock's now and `State`
    `Live`; a worker whose stream is `Down` keeps its last `RenewTime`.
  - `TestWorkerReportsNothingBeforeItsFirstRenewal`.
  - `TestDeployerWritesTheRuntimesStreams` (envtest): a reconcile writes the runtime's entries into
    `status.streams`; the Collector's generation doesn't move.
  - `TestDeployerKeepsAnUnreportedRolesEntry`: an existing Spoke entry stays while no runtime reports Spoke and the
    capabilities list it; it goes once the capabilities no longer list Spoke.
  - `TestTransientErrorStillWritesStreams`: a reconcile that ends in a transient check error within the grace writes
    a renewed entry.
  - `TestStoreHoldsNoHeartbeat`: the spoke store holds the collector's records and nothing of type
    `ch.bedag.vexplain.collector.v1alpha1`.
- [ ] **Step 2: Run them.** `go test ./internal/collector/streams/ ./internal/controller/config/` fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Verify.** `make lint && make test` pass.
- [ ] **Step 5: Commit.** `feat: renew each collector's streams in its status`

### Task 4: The hub writes CollectorHeartbeats

**Files:**
- Create: `api/fleet/v1alpha1/collectorheartbeat_types.go`; regenerate deepcopy and OpenAPI
- Modify: `internal/apiserver/fleet/kinds.go` (the kind, its columns), `config/apiserver/hub/roles.yaml`
- Create: `internal/controller/hub/heartbeats/heartbeats.go`, `heartbeats_test.go`
- Modify: `cmd/main.go` (start the writer in the hub block), `internal/controller/hub/...` RBAC markers

**Interfaces:**
- Produces: `fleetv1alpha1.CollectorHeartbeat{TypeMeta; ObjectMeta; Cluster string; Collector string; Version string;
  GraceSeconds int32; Declaration configv1alpha1.CollectorCapabilities; Feeds []configv1alpha1.CollectorFeed; Streams
  []configv1alpha1.CollectorStream}` and its List; `fleetv1alpha1.HeartbeatName(cluster, collector string) string`
  returning `<cluster>.<collector>`. The declaration's `produces` carry each type's maximum age after the
  Collector's `spec.produces`, as the old record's did; `heartbeats.Writer` (a controller-runtime `Runnable`) with
  `New(opts heartbeats.Options)`, `Options{Collectors client.Reader /* the hub's cluster */; Hub client.Client /* the
  hub API server */; Settings client.Reader /* the OperatorConfig, for the cluster's name */}`.
- Columns: Cluster, Collector, Version, Stream (first entry's state), Available (computed per Global Constraints:
  `True` / `False`, `Unknown` without streams), Renewed (age of the first entry's `renewTime`).

- [ ] **Step 1: Write failing tests.**
  - `TestHeartbeatColumns` (registry): a heartbeat renewed 19 m ago with grace 300 shows `Available False`; one
    renewed 30 s ago `True`.
  - `TestWriterMirrorsEachCollector`: two Collectors on the hub's cluster `cluster-a` give `cluster-a.workloads` and
    `cluster-a.scanner`, labelled managed-by vexplain, equal to their status; a renewal rewrites `streams`.
  - `TestWriterDeletesWithTheCollector`, and `TestWriterCleansUpAtStart`: a managed heartbeat without its Collector is
    deleted at start; an unlabelled one stays.
- [ ] **Step 2: Run them.** They fail to build.
- [ ] **Step 3: Implement** the kind (cluster-scoped, `KeepsNoManagedFields`, no `CreateOnly`), the writer (watch the
  Collectors, write with Create or Update, delete managed orphans) and the roles: `manager-hub` get, list, watch,
  create, update and delete on `collectorheartbeats`.
- [ ] **Step 4: Verify.** `make manifests generate && make lint && make test && make test-postgres` pass.
- [ ] **Step 5: Commit.** `feat: keep a heartbeat of each cluster's collectors on the hub`

### Task 5: The hub reads the heartbeats

**Files:**
- Modify: `internal/catalog/catalog.go` (fed from heartbeats), `internal/controller/hub/hub.go`,
  `internal/controller/hub/operations/runtime.go`, `internal/controller/hub/copier/copier.go`,
  `internal/playbook/findings.go` (the stale reason), `internal/playbook/playbooktest/playbooktest.go`, their tests,
  which write `CollectorHeartbeat`s where they wrote heartbeat records (`hub_test.go`, `copier_test.go`,
  `operations/runtime_test.go`)
- Modify: `test/e2e/collectors_test.go`, `engine_test.go`, `reports_test.go` (stand-ins become unlabelled
  `CollectorHeartbeat`s; `builtInCollectors` reads `kubectl get collectorheartbeats`)
- Modify: GLOSSARY.md, docs/collectors.md (where the declaration and the heartbeat show)

**Interfaces:**
- Consumes: `fleetv1alpha1.CollectorHeartbeat` (Task 4).
- Produces: `catalog.HeartbeatsOf(h *fleetv1alpha1.CollectorHeartbeat) []catalog.Heartbeat`: one per stream entry,
  `Collector{Source: h.Collector, Cluster: h.Cluster}` for role Spoke and `Cluster: ""` for role Hub, `Time` the
  entry's `renewTime`, `Declaration` from the heartbeat (each schema's text as the type's schema; an operation's
  timeout 600 s where it declares none, as `records.DeclarationOf` does); `catalog.Catalog.Put`/`Delete` keep their
  signatures, keyed by `<heartbeat name>/<role>`. The operations runtime hears each Hub-role entry's renewal, as it
  heard the hub's own heartbeat records.

- [ ] **Step 1: Write failing tests.**
  - `TestHeartbeatsOfSplitsRoles` (catalog): a heartbeat with Spoke and Hub entries gives two `Heartbeat`s with the
    clusters above.
  - `TestStaleReasonNamesCollectorClusterAndSince` (playbook): an unavailable `workloads` of `cluster-b` whose expiry
    is 09:12 gives exactly the Global Constraints' message.
  - `TestCopierTakesFleetKindsFromHeartbeats` (copier): an introduced kind of scope Fleet in the cluster's heartbeat
    makes a copied subject cluster-less; nothing reads a record of the old type.
  - `TestHubWorkersHoldNoHeartbeat` (hub): a record of any type is held as evidence; no type is skipped.
- [ ] **Step 2: Run them.** `make test` fails.
- [ ] **Step 3: Implement**: the hub controller watches `CollectorHeartbeat`s into the catalog and the operations
  runtime; the copier's `setHeartbeat` takes the heartbeats of its cluster; the special cases of the old type go.
- [ ] **Step 4: Verify.** `make proto-check && make lint && make test && make test-postgres` pass;
  `grep -rn 'TypeCollector' internal/controller internal/catalog internal/playbook` finds nothing. vexplain-mcp's
  reader still reads the old records until Task 6, which deletes the reserved type.
- [ ] **Step 5: Commit.** `feat: gather the catalog from the hub's collector heartbeats`

### Task 6: vexplain-mcp reads the heartbeats; the reserved type goes

**Files:**
- Modify: `internal/agent/evidence/hub.go` (an informer over `CollectorHeartbeat`s in place of `heartbeatsOnly`),
  `internal/agent/evidence/hub_test.go`, `cmd/mcp/main.go` and `config/mcp/role.yaml` (get, list and watch on
  `collectorheartbeats`)
- Modify: docs/design/triage-plane.md only if a sentence still names the old record (none known after the revision)
- Delete: `evidence.TypeCollector` in `sdk/evidence/evidence.go`, its schema
  `internal/collector/records/schema/ch.bedag.vexplain.collector.v1alpha1.json`, `records.Heartbeat`,
  `records.DeclarationFrom`, the reserved-type check in `sdk/collector/check.go` and the conformance kit's, and every
  test's use of them; GLOSSARY.md and docs/collectors.md lose the reserved type
- Rename: `internal/collector/streams/heartbeat.go` to `worker.go`, since it holds the stream worker and no heartbeat

**Interfaces:**
- Consumes: `catalog.HeartbeatsOf` (Task 5).

- [ ] **Step 1: Write failing tests** in `hub_test.go`:
  - `TestTypeKnownFromHeartbeat`: after a heartbeat declares `example.v1alpha1` with a field marked
    `x-vexplain-withheld`, `Type` returns it in `Withheld`.
  - `TestUnknownTypeShowsNothing`: a type no heartbeat declares returns `ok == false`.
  - `TestNotSyncedUntilListed`: `Type` returns `ErrNotSynced` until the informer has listed.
  - `TestStaleWhenUnavailable`: a record whose heartbeat entry renewed 6 min ago with grace 300 reads as stale.
- [ ] **Step 2: Run them.** `go test ./internal/agent/evidence/` fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Verify.** `make manifests generate && make proto-check && make lint && make test && make test-postgres`
  pass; `grep -rn 'TypeCollector\|vexplain.collector.v1alpha1' --include=*.go .` finds nothing (the gRPC contract's
  package `vexplain.collector.v1alpha2` is another name).
- [ ] **Step 5: Commit.** `feat: let vexplain-mcp read the collectors' heartbeats, and drop the reserved type`

### Task 7: Samples that turn Ready, and an e2e test that waits for it

**Files:**
- Modify: `config/samples/config_v1alpha1_rule.yaml`, `config/samples/config_v1alpha1_playbook.yaml`,
  `config/samples/kustomization.yaml` (comments only, if a sample's purpose changes)
- Modify: `test/e2e/collectors_test.go` (the samples' check moves after the built-in collectors are Ready),
  `test/e2e/e2e_test.go` (the old `It("accepts the design's rules and playbooks")` goes)

**Rules** (cluster-scoped, no namespace; all read only `finding` of
`ch.bedag.vexplain.vulnerable-packages.v1alpha1`):

| Rule | Condition | Outcome | Message / properties |
|---|---|---|---|
| `known-exploited` | `finding.knownExploited` | Warn | `finding.vulnerabilityID + ' is known to be exploited'` |
| `fix-available` | `finding.fixState == 'fixed'` | Fail | "a fix exists: update <package> [to <fixTarget>]"; `vex.status` affected, `vex.action` |
| `vulnerability-facts` | `true` | none (a note) | properties `severity`, `epss-permille`, `fix-state`, `known-exploited`, each `unknown` when absent |
| `low-severity-no-fix` | Low or Negligible, `fixState` in `not-fixed`, `wont-fix`, not known exploited | Skip | "<severity>, no fix (<fixState>): accepted by policy"; `policy` |
| `exposed-to-internet` | as today | none (a note) | as today |

The playbook `container-cves` lists `known-exploited` (priority 20), `fix-available`, `low-severity-no-fix`,
`vulnerability-facts`, `exposed-to-internet`. `package-removed`, `mitigated-by-config`, the `role-review` playbook and
the `read-only` rule go.

- [ ] **Step 1: Write the failing e2e step.** `It("turns every sample rule and playbook Ready")`, after the built-in
  collectors are Ready: apply the two sample files, then `kubectl wait --for=condition=Ready --timeout=120s` on
  `rules --all` and `playbooks --all` of the files; on a timeout, fail with each object that isn't Ready and its
  condition's message.
- [ ] **Step 2: Run it** on kind: `make test-e2e KIND_CLUSTER=vexplain-hardening E2E_KUBECONFIG=bin/kind-hardening.kubeconfig`
  fails on `container-cves` (rules it names are missing).
- [ ] **Step 3: Rewrite the samples** as the table says, with a one-line comment per rule.
- [ ] **Step 4: Verify.** The step passes; `make lint && make test` pass.
- [ ] **Step 5: Commit.** `fix: ship sample rules and playbooks that turn Ready`

### Task 8: CI publishes the images

**Files:**
- Create: `.github/workflows/images.yml`
- Modify: README.md (where the images are; how to install a release), docs (a short "Placement" paragraph where the
  install is described: the install patch, the CollectorRuntimeConfig, the scanner's `scanPod`, with
  `example.com/pool: services` as the label)

**Workflow** (actions pinned by commit SHA, as the other workflows are; `permissions: {}` at the top, the job
`contents: write` for the release and `packages: write`):
- on `push` to `main` and tags `v*`; concurrency per ref;
- log in to ghcr with `GITHUB_TOKEN`; `make docker-build docker-push` with every `*_IMG` set to
  `ghcr.io/bedag/vexplain/<name>:<tag>` and `VERSION` from `git describe`; on `main` push the tags `main` and
  `sha-<7 hex>`, on `v*` the version; `VULNERABILITIES_DB=false`;
- on `v*` only: `make build-installer` with the same images, and attach `dist/install.yaml` to the GitHub release.

- [ ] **Step 1: Check the workflow** with `actionlint .github/workflows/images.yml` (run it from a container or
  `go run github.com/rhysd/actionlint/cmd/actionlint@<version>`; nothing pushes from a laptop).
- [ ] **Step 2: Verify locally** that `make docker-build` accepts the ghcr names:
  `make docker-build IMG=ghcr.io/bedag/vexplain/manager:test …` builds all ten images (no push).
- [ ] **Step 3: Commit.** `ci: publish the images to ghcr`
- [ ] **Step 4: After the merge** (the owner or an org admin): make the ten packages public once in the org's package
  settings, so that pulls need no credentials.

### Task 9: The whole branch on kind

- [ ] **Step 1:** `make manifests generate && make proto-check && make lint && make test && make test-postgres`.
- [ ] **Step 2:** `make test-e2e KIND_CLUSTER=vexplain-hardening E2E_KUBECONFIG=bin/kind-hardening.kubeconfig`; then
  `make cleanup-test-e2e` with the same two.
- [ ] **Step 3:** On that cluster before cleanup: `kubectl get collectors` shows Stream and Renewed,
  `kubectl get collectorheartbeats` shows Available True for each built-in collector, `kubectl get evidence` fails.
- [ ] **Step 4:** Update `.superpowers/todo.md`: close the samples, placement and CI-images items.

## Left to the builder

- How the writer and the readers share the computation of "available" (one function in `api/fleet/v1alpha1` is the
  obvious home, since the table convertor needs it too).
- The upgrade of a running install from 46bb154: the stores are rebuilt, so wiping the data plane's stores is enough;
  the release notes say so.
