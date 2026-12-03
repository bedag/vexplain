# V1 phase 1: contracts and a clean slate — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Leave the repository holding only what V1's design keeps, and lay the contracts that phases 2 to 8 build on: the Rule and Playbook CRDs, the Go types of the `cluster` and `fleet` groups, the storage interface with its conformance suite, the end-to-end harness on kind, and a comment check that refuses decision numbers.

**Architecture:** Two deletion tasks remove the agent workers and then the old data plane, which leaves the manager with the controllers of the config kinds; the Spoke controller keeps its connection check and token renewal and nothing of the copier. The contracts are new packages with tests of their own: Rule and Playbook in `api/config/v1alpha1`, checked by CEL; `api/cluster` and `api/fleet`, plain Go types with deepcopy and generated OpenAPI definitions, never CRDs; `internal/apiserver/store`, an interface with an in-memory store and the suite that phase 2's SQL stores must pass. One kind cluster runs the manager, and the end-to-end suite lists the design's scenarios, each skipped until its phase.

**Tech Stack:** Go 1.26.8; kubebuilder layout with controller-runtime v0.24.1 and controller-tools v0.21.0; k8s.io/* v0.36.0; `openapi-gen` of `k8s.io/kube-openapi`; Ginkgo/Gomega, testify, envtest; kind; golangci-lint v2.12.2 with kube-api-linter; POSIX awk.

**Spec:** docs/design/data-plane.md (section 10, phase 1), docs/design/architecture.md, docs/decisions/

## Global Constraints

- Gate before every commit: `make manifests generate && make proto-check && make lint && make test`.
- Focused runs: once `make setup-envtest kustomize` has run, the suites find `bin/k8s` and `bin/kustomize` on their own, so `go test ./<pkg>/ -run … -v` works.
- Branch `feat/v1-phase1-contracts`, cut from the branch that holds the approved designs and this plan; never `main`, never pushed by the implementer.
- Commits: Conventional Commits, staged by path, no AI attribution and no `Co-authored-by`.
- No backwards compatibility: removed kinds, fields and finalizers need no migration. The triage plane is gone until phase 7.
- In kept packages, edit only what the deletions break.
- API groups under `vexplain.bedag.ch`: `config` (CRDs, `api/config/v1alpha1`), `cluster.vexplain.bedag.ch` (`api/cluster/v1alpha1`) and `fleet.vexplain.bedag.ch` (`api/fleet/v1alpha1`), the last two served by the aggregated API servers from phase 2 and never CRDs.
- API rules (AGENTS.md): the generated schema is the contract and kube-api-linter passes; optional fields by default, and optional scalars are pointers; open enums instead of booleans; no floats; `metav1.Condition` with `observedGeneration`; a reconciled kind has `status.observedGeneration` and `Ready`, `Reconciling`, `Stalled`; strict CEL validation from the start.
- A Rule's `outcome` is `Pass`, `Fail`, `Skip` or `Warn`. Results speak OpenReports' `pass`, `fail`, `warn`, `error`, `skip`.
- Reports keep the JSON names of OpenReports' `reports-api` v0.2.1: `scope`, `summary{pass,fail,warn,error,skip}`, `results[]{source,policy,rule,result,message,properties,timestamp}`.
- Hub code never imports spoke code; the `cluster` group's versioned API is the only contract between them.
- RBAC only through `+kubebuilder:rbac` markers; bindings are YAML in `config/rbac`.
- Tests: `make test` on envtest; anything that needs a cluster on kind with its own kubeconfig, `bin/kind-e2e.kubeconfig`; never another cluster.
- Fixtures use neutral names: `cluster-a`, `team-a`, `shop`, `artifacts.example`, `example.com`.
- Go comments state their reason in their own words and cite no decision number; from Task 3 on, `make lint` enforces it.

## Review Focus

The inputs most likely to bite that the scope's own tests don't reach. Each has its test in the task named.

1. **A label change under a watch with a selector:** an informer expects the object to leave the selection as `Deleted`, carrying its last matching state at the change's version, and to enter it as `Added`. Task 6, storetest subtest `selection`.
2. **A watcher that stops reading:** writes never wait for it; the store may close it, and the caller watches again. Task 6, storetest subtest `slow watcher`.
3. **A rule input named `finding`, `meta` or `variables`:** it would shadow what the rule's CEL sees, so the API server refuses it. Task 4.
4. **An OpenAPI definition whose dependency has none:** phase 2's API server can't build its OpenAPI and fails at start. Task 5, `TestEveryDependencyHasADefinition`.
5. **CVE IDs, dates and file modes in Go comments:** `CVE-2026-0001`, `2026-11-27` and `0644` are no decision numbers, and the check passes them. Task 3.

---

### Task 1: Remove the agent workers

**Files:**
- Delete: `cmd/agent/`, `cmd/agent-replay/`, `cmd/llm-smoke/`, `internal/agent/worker/` (with `worker/setup/`), `internal/agent/runner/`, `internal/agent/validator/`, `internal/agent/core/`, `internal/agent/casefile/`, `internal/agent/verdict/`, `config/agent/`, `config/rbac/agent/`, `docs/agent.md`
- Modify: `internal/agent/models/modelconfig_controller.go`, `internal/testenv/testenv.go`, `internal/controller/config/suite_test.go`, `internal/controller/config/modelconfig_controller_test.go`, `internal/setup/setup.go`, `internal/setup/wiring_test.go`, `internal/setup/register_test.go`, `internal/setup/install_test.go`, `hack/monitoring_test.go`, `Makefile`, `Dockerfile`, `.dockerignore`, `config/default/kustomization.yaml`, `config/spoke/kustomization.yaml`, `config/network-policy/allow-metrics-traffic.yaml`, `config/network-policy/collectors.yaml`, `config/prometheus/monitor.yaml`, `config/prometheus/kustomization.yaml`, `config/rbac/manager_secrets_rolebinding.yaml`, `go.mod`, `go.sum`
- Test: `internal/setup/install_test.go`, `internal/controller/config/modelconfig_controller_test.go`

How the kept controllers stay green: the ModelConfig controller stays as code and runs in **no binary** until phase 7 places the agent again, so no process reads an LLM key or probes a model meanwhile. Its specs keep running in the config suite, on a manager of their own built from `models.CacheOptions`. The manager's cache and role stay free of LLM keys, which `TestTheManagersCacheHoldsNoLLMKey` and `TestTheManagersRoleWatchesNoSecret` keep pinning, unchanged. `cmd/llm-smoke` goes, since it checks a model for the agent loop; `internal/llm` stays for the probe. `internal/agent/cases` and `internal/agent/ledger` go in Task 2, with the hub that imports them. `test/e2e` still names the agent's image until Task 2 deletes it, and the gate never builds it.

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `func CacheOptions(operatorNamespace string) cache.Options` in `internal/agent/models`: Secrets of `operatorNamespace` that carry `vexplain.bedag.ch/llm-api-key=true`, and no other Secret.
  - `func (r *ModelConfigReconciler) SetupWithManager(mgr ctrl.Manager) error` in `internal/agent/models`.
  - `func (e *Environment) StartManager(cacheOptions cache.Options, register func(ctrl.Manager) error) ctrl.Manager` in `internal/testenv`, which replaces `StartWorkers`.
  - Makefile: `UNWIRED_PACKAGES = ./internal/agent/models` replaces `AGENT_PACKAGES`; `AGENT_IMG` is gone; `make build` builds `bin/manager` alone.

- [ ] **Step 1: Write the failing tests**

In `internal/setup/install_test.go`:

```go
// The agent workers are gone until the triage plane returns: no install runs them or grants them a role.
func TestTheInstallRunsNoAgentWorkers(t *testing.T) {
	for _, dir := range []string{"default", "hub", "spoke"} {
		for key := range render(t, dir) {
			_, name, _ := strings.Cut(key, "/")
			require.False(t, strings.HasPrefix(name, "vexplain-agent"), "%s: %s", dir, key)
		}
	}
}
```

In `internal/controller/config/modelconfig_controller_test.go`, point every spec at `modelConfigs`, the suite's manager of the controller, where it reads `workers`, and rename `Describe("the workers' cache of Secrets")` to `Describe("the cache of models.CacheOptions")`. Its spec "holds only the Secrets of the operator namespace that carry the label" keeps its assertions on `modelConfigs.GetCache()`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/setup/ -run TestTheInstallRunsNoAgentWorkers -v`
Expected: FAIL, `default: Deployment/vexplain-agent`.

Run: `go vet ./internal/controller/config/`
Expected: FAIL, `undefined: modelConfigs`.

- [ ] **Step 3: Delete the workers and rewire the ModelConfig controller**

- `git rm -r -q` the paths under Delete.
- `internal/agent/models`: add `CacheOptions`, moved from the workers' setup, and `SetupWithManager`, which builds `NewController` on `mgr.GetCache()` with `controller.Options{Logger: mgr.GetLogger()}` defaulted from `mgr.GetControllerOptions()` and adds it to `mgr`. The package comment says that no binary runs the controller until the triage plane returns, and that its markers make no role.
- `internal/testenv/testenv.go`: `StartManager` replaces `StartWorkers` and calls `e.start(cacheOptions, client.Options{}, register)`; the import of the workers' setup goes.
- `internal/controller/config/suite_test.go`: `modelConfigs = env.StartManager(models.CacheOptions(operatorNamespace), …)`, whose register builds `models.ModelConfigReconciler{Client, Scheme, OperatorNamespace: operatorNamespace, Recorder: mgr.GetEventRecorder("vexplain"), HTTPClient: llmServer.Client(), Now: clock.now}` and calls `SetupWithManager`.
- `internal/setup/setup.go`: delete `ensureAgentCertificate` and the runnable that calls it, and the sentences about the agent workers in the comments of `CacheOptions` and `Register`.
- `internal/setup/wiring_test.go`: delete `Describe("A manager")`, the spec of the agent workers' client certificate.
- `internal/setup/register_test.go`: delete `TestTheManagerNoLongerJudges`; cut `TestEachBinaryLinksOnlyItsOwnCode` down to `TestTheManagerLinksNoModelCode`, which asserts that `go list -deps ./cmd` holds neither `internal/agent/models` nor `internal/llm`.
- `internal/setup/install_test.go`: delete `TestTheAgentsRoleJudgesTheCasesAndReadsTheSecretsOfItsNamespace`, and the two `vexplain-agent` assertions of `TestEachInstallRunsItsMode`.
- `hack/monitoring_test.go`: the ServiceMonitors are `vexplain-controller-manager` and `vexplain-collectors`, and only the manager's reads the token.
- `Makefile`:
  - `UNWIRED_PACKAGES` with the comment "The ModelConfig controller runs in no binary until the triage plane returns, so its RBAC markers make no role";
  - `MANAGER_PACKAGES` leaves out `$(UNWIRED_PACKAGES)` and `$(HUB_ACCESS_PACKAGES)`;
  - `manifests` loses its `agent-role` line;
  - `build`, `docker-build`, `docker-push`, `set-images`, their help texts, `MEASURE_6_IMAGES` and the `kind load` of `setup-measure-6` lose the agent.
- `Dockerfile`: the builder builds `cmd/main.go` alone, and only the stage `manager` follows; its first comment says so.
- `.dockerignore`: the prompt's comment says that the manager embeds it, as the AgentProfile's default guidance.
- `config/`: `default` loses `../agent`; `network-policy` loses `allow-agent-metrics-traffic` and the agent's peer of `allow-manager-to-collectors`; `prometheus/monitor.yaml` loses the ServiceMonitor `agent`; the comments in `default`, `spoke`, `network-policy`, `prometheus` and `rbac/manager_secrets_rolebinding.yaml` stop naming the agent workers.
- `go mod tidy`.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests generate && go test ./internal/setup/ ./hack/ -v && go test ./internal/controller/config/ -run TestControllers -ginkgo.focus='ModelConfig|AgentProfile|kstatus' -v`
Expected: PASS, and `git status --short config/rbac/role.yaml` shows no change: the manager's role gains nothing on Secrets.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test
git add -u Makefile Dockerfile .dockerignore go.mod go.sum cmd internal config hack docs
git commit -m "chore: remove the agent workers until the triage plane returns"
```

---

### Task 2: Remove the old data plane

**Files:**
- Delete:
  - `api/inventory/`, `api/triage/`
  - `internal/agent/cases/`, `internal/agent/ledger/`
  - `internal/controller/hub/`, `internal/controller/inventory/`, `internal/controller/triage/`
  - `internal/evidence/`, `internal/inventory/`, `internal/exposure/`, `internal/rules/` (with `engine/`), `internal/spoke/`, `internal/urgency/`
  - `internal/testenv/imagecontents/`, `internal/setup/chain/`, `internal/setup/modes/`, `internal/setup/suite_test.go`, `internal/setup/wiring_test.go`, `internal/setup/streams_test.go`
  - `internal/remote/copier.go`, `internal/remote/copier_test.go`, `internal/remote/metrics.go`, `internal/remote/namespaces.go`, `internal/remote/running.go`, `internal/remote/running_test.go`
  - `hack/inventory-load/`, `hack/measure-2a/`, `hack/measure-6/`, `hack/internal/docker/`
  - everything under `test/e2e/`, `kind-config.yaml` included
  - `config/rules/`, `config/playbooks/`, `config/crd/bases/inventory.vexplain.bedag.ch_*.yaml`, `config/crd/bases/triage.vexplain.bedag.ch_*.yaml`, `config/rbac/inventory_*_viewer_role.yaml`, `config/rbac/triage_*.yaml`, `config/samples/inventory_v1alpha1_imageinventory.yaml`, `config/samples/triage_v1alpha1_investigation.yaml`
- Modify:
  - `internal/setup/setup.go`, `internal/setup/mode.go`, `internal/setup/register_test.go`, `internal/setup/install_test.go`, `cmd/main.go`
  - `internal/testenv/testenv.go`, `internal/testenv/spoke.go`
  - `internal/controller/config/collector_controller.go`, `collector_deploy.go`, `collector_rbac.go`, `spoke_controller.go`, `collector_controller_test.go`, `collector_fixtures_test.go`, `spoke_controller_test.go`, `typepattern_api_test.go`
  - `internal/remote/connect.go`, `internal/remote/export_test.go`, `internal/remote/hubaccess/rbac.go`
  - `api/config/v1alpha1/spoke_types.go`
  - `internal/conditions/crds_test.go`, `internal/conditions/readable_test.go`
  - `config/crd/kustomization.yaml`, `config/rbac/kustomization.yaml`, `config/samples/kustomization.yaml`, `config/default/kustomization.yaml`, `config/default/defaults/kustomization.yaml`, `config/spoke/kustomization.yaml`
  - `PROJECT`, `.golangci.yml`, `Makefile`, `go.mod`, `go.sum`
  - generated: `api/config/v1alpha1/zz_generated.deepcopy.go`, `config/crd/bases/config.vexplain.bedag.ch_spokes.yaml`, `config/rbac/role.yaml`, `config/rbac/hub-access/role.yaml`
- Test: `internal/setup/setup_test.go`, `internal/setup/install_test.go`, `internal/controller/config/spoke_controller_test.go`

What this task decides:
- **The Spoke loses the status of the copy:** `status.collectors`, `status.lastSyncTime`, `SpokeCollector`, the condition `Synced`, the reasons `Syncing` and `Synced`, and the column `Last sync`. Ready follows Connected. It loses its finalizer too: nothing is left to delete, and the hub's own Secret goes with its owner.
- **The hub's role on a spoke** keeps reading Namespaces and OperatorConfigs, which the check reads, and loses what only the copier read: Collectors and the inventory group.
- **The Collector's finalizer stays,** under its old value, and now deletes the collector's TLS Secret and closes its connection.
- **`vexplain_collector_ready`,** built in `internal/spoke`, goes with it until phase 8 designs the metrics.
- **The e2e Makefile keeps one kind cluster** with its own kubeconfig, and loses the second cluster and the local registry, which only the removed specs used.
- **Deleted too, since nothing calls them any more** (the plan's ruling: with no backwards compatibility, dead configuration only misleads): `internal/tasks`, the metrics of removed code in `internal/metrics`, `settings.ClusterLabels`, and OperatorConfig's `urgency`, `evidence`, `presence`, `agent` and `clusterLabels`, with their samples, CRD schema and specs. In V1 a cluster's labels live on its Spoke object on the hub. If one of them turns out to have a caller after all, keep it and say so in the task's report.

How the kept suites stay green: the config suite still starts the manager through `testenv.Start` and `setup.Register`, so the OperatorConfig, AgentProfile, Collector and Spoke specs run against the reduced wiring, and only the specs of removed behaviour go (Step 3). `internal/remote`'s suite keeps its two API servers, with `GrantHub`'s smaller role, for `connect_test.go` and `token_test.go`. `internal/setup` keeps its plain tests and loses its Ginkgo suite, whose specs covered the removed chain.

**Interfaces:**
- Consumes: Task 1's `StartManager`.
- Produces:
  - `const CollectorLabel = "vexplain.bedag.ch/collector"` in `internal/controller/config/collector_deploy.go`, moved from `internal/evidence`.
  - `setup.AddToScheme`: client-go's kinds and `config.vexplain.bedag.ch`, nothing else. `setup.ClientOptions` is gone.
  - `setup.Options{OperatorNamespace, CollectorResync, CollectorDialer, CollectorClock, ScheduleClock, HTTPClient, Mode, SpokeTokenLifetime}`. `Register` wires the OperatorConfig controller, with the hub role the AgentProfile and Spoke controllers, and the Collector controller with its scheduler.
  - `SpokeReconciler{Client, Scheme, APIReader, OperatorNamespace, Renewer *remote.Renewer, Now func() time.Time}`.
  - `internal/remote` keeps what phase 6 reuses: `Config`, `AdminConfig`, `Tokens`, `Withhold`, `Quiet`, `CAHash`, `TokenSecretName`, `Renewer`, `TokenRequester`, `ErrTokenExpired`, `ErrNotRenewable`, `ServerKey`, `CAKey`, `TokenKey`, `CAHashKey`, `SpokeLabel`.
  - `testenv.Start(opts setup.Options, options ...Option) *Environment`, unchanged.
  - Makefile: `KIND_CLUSTER`, `E2E_KUBECONFIG`, and `setup-test-e2e`, `test-e2e`, `cleanup-test-e2e` on that one cluster.

- [ ] **Step 1: Write the failing tests**

In `internal/setup/setup_test.go`:

```go
func TestTheSchemeKnowsNoGroupOfTheOldPlanes(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, setup.AddToScheme(scheme))
	require.True(t, scheme.IsGroupRegistered("config.vexplain.bedag.ch"))
	require.False(t, scheme.IsGroupRegistered("inventory.vexplain.bedag.ch"))
	require.False(t, scheme.IsGroupRegistered("triage.vexplain.bedag.ch"))
}
```

In `internal/setup/install_test.go`:

```go
// The installs ship the config group's CRDs alone, and no Rule or Playbook: phase 4 brings the engine that runs them.
func TestTheInstallShipsOnlyTheConfigGroup(t *testing.T) {
	for _, dir := range []string{"default", "hub", "spoke"} {
		for key, object := range render(t, dir) {
			kind, _, _ := strings.Cut(key, "/")
			require.NotContains(t, []string{"Rule", "Playbook"}, kind, "%s: %s", dir, key)
			if kind == "CustomResourceDefinition" {
				require.Equal(t, "config.vexplain.bedag.ch",
					as[apiextensionsv1.CustomResourceDefinition](t, object).Spec.Group, "%s: %s", dir, key)
			}
		}
	}
}
```

In `internal/controller/config/spoke_controller_test.go`: `expectReady` requires Ready True with reason `Connected` and `meta.FindStatusCondition(got.Status.Conditions, "Synced")` to be nil; the first spec expects `got.Finalizers` to be empty.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/setup/ -run 'TestTheSchemeKnowsNoGroupOfTheOldPlanes|TestTheInstallShipsOnlyTheConfigGroup' -v`
Expected: FAIL: the inventory group is registered, and `default` ships the inventory CRDs and the default Rules.

Run: `go test ./internal/controller/config/ -run TestControllers -ginkgo.focus='Spoke controller' -v`
Expected: FAIL: the Spoke holds `Synced` and the finalizer `vexplain.bedag.ch/spoke`.

- [ ] **Step 3: Delete the old data plane, and cut the kept code down to what remains**

- `git rm -r -q` the paths under Delete.
- `internal/setup/setup.go`:
  - `AddToScheme` drops the inventory and triage groups, and `ClientOptions` goes;
  - `Options` keeps the fields listed under Interfaces;
  - `Register` keeps the OperatorConfig, AgentProfile, Spoke and Collector controllers, the authority, the pool, the MCP pool and the cluster context, and loses the stores, the gauge, the streams, the executor, the hub, the renderers and every `metrics.SetSource`;
  - `grantedSelector` reads `configcontroller.CollectorLabel`; the helpers that lose their callers go.
- `internal/setup/mode.go`: the comments of the modes say what each role runs now: the hub role the AgentProfile and Spoke controllers, each role the collectors that it takes.
- `cmd/main.go`: drop `Client: setup.ClientOptions()` and the comment about bulky evidence.
- `internal/testenv`: `start` loses its `client.Options` parameter; `GrantHub`'s ClusterRole reads `namespaces` and `config.vexplain.bedag.ch/operatorconfigs` only.
- `internal/controller/config`:
  - the Collector controller loses `Evidence` and `Facts`, and `finalize` its first two steps;
  - `CollectorLabel` moves into `collector_deploy.go`, and `collector_rbac.go` reads it there;
  - the Spoke controller loses the copier, its runs, `finalize`, the finalizer, `follow`, `start`, `stop`, `stopAll`, `fingerprint`, `syncedOf`, `laterOf`, the news channel, the `Evidence`, `Inventory` and `Counts` fields, and the markers on `playbooks` and the `update` on `spokes`. `record` writes Connected, Ready from Connected with its grace, `observedGeneration`, `clusterID` and `tokenExpirationTime`.
- `internal/controller/config` tests:
  - delete the specs "keeps no time of a current copy when an admin accepts another cluster, until that cluster's copy is current", "logs nothing of what the spoke answers the cache of its records, though the spoke echoes the token", and "deletes the evidence of a deleted Collector and its entries in the facts, and lets it go";
  - in its place: "deletes the TLS Secret of a deleted Collector, and lets it go", which keeps that spec's last assertion;
  - `typepattern_api_test.go` loses its two inventory entries.
- `api/config/v1alpha1/spoke_types.go`: the status loses what the decision above names; the doc of `conditions` says that Ready follows Connected.
- `internal/remote`: the package comment loses the copier; `export_test.go` keeps `NormalServer` alone; `hubaccess/rbac.go` reads `operatorconfigs` and `namespaces`.
- `internal/conditions`: `crds_test.go` holds `held` without the triage kinds, and `leftOut` with `collectorruntimeconfigs` alone. `readable_test.go` loses `dataKinds`, `categoryData`, the constants of removed CRDs, `TestTheColumnsOfTheSheetsTheImagesAndTheReportsReadTheirSummaries` and `TestNoColumnOfAnImageShowsItsDigest`; the category test asserts `vexplain` on every CRD, and `all` on none.
- `internal/setup` tests: delete `TestTheManagerAsksTheSources` and `TestTheInstallGrantsNoWriteOfTheInventoryGroupButTheOperators`. `TestTheHubsAccessOnASpokeOnlyReads` expects `/namespaces` and `config.vexplain.bedag.ch/operatorconfigs`.
- `config/`:
  - the kustomizations lose the entries of removed files;
  - `defaults` keeps `../../collectors` alone;
  - `spoke` loses the patches that delete Rules and Playbooks;
  - the comments in `default`, `defaults` and `samples` stop naming default rules, the default playbook and the removed samples.
- `PROJECT`: drop the inventory and triage resources.
- `.golangci.yml`: the kinds of the `optionalfields|requiredfields` exclusion are `AgentProfile|OperatorConfig|Collector|CollectorRuntimeConfig|Playbook|Rule|ModelConfig|Spoke`; the exclusion of `Conditions field in Finding` goes.
- `Makefile`:
  - drop `KIND_SPOKE_CLUSTER`, `E2E_SPOKE_KUBECONFIG`, `E2E_REGISTRY`, `E2E_REGISTRY_PORT`, `E2E_REGISTRY_IMAGE`, `E2E_KIND_CONFIG`, `E2E_REGISTRY_CLUSTERS`, the macros `e2e-registry-cleanup` and `measure-6-deploy`, every `MEASURE_6_*` variable and the targets `setup-measure-6`, `measure-6` and `cleanup-measure-6`;
  - `setup-test-e2e` creates the kind cluster `$(KIND_CLUSTER)` with `--kubeconfig $(E2E_KUBECONFIG)`, with the proxy variables unset as today, or exports its kubeconfig when it exists; `test-e2e` passes `KIND` and `KIND_CLUSTER` alone;
  - `cleanup-test-e2e` deletes that cluster and its kubeconfig; the e2e comments say so;
  - `undeploy` no longer deletes the Spokes first.
- Delete every test helper that no test uses any more; `make lint` names each.
- `go mod tidy`.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests generate && go test ./internal/setup/ ./internal/conditions/ ./internal/remote/... -v && go test ./internal/controller/config/ -v`
Expected: PASS. `grep -rE '(inventory|triage)\.vexplain\.bedag\.ch' config` prints nothing.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test
git add -u Makefile PROJECT .golangci.yml go.mod go.sum api cmd internal hack test config
git commit -m "chore: remove the old data plane"
```

---

### Task 3: Refuse decision numbers in Go comments

**Files:**
- Modify: `hack/check-comments.sh`, `hack/check_comments_test.go`, `Makefile` (the comment and help text of `check-comments`), and each Go file whose comment cites a decision number: about 60, in `internal/controller/config`, `internal/agent/{models,profile,prompt}`, `internal/{conditions,setup,remote,tasks,metrics,collectorclient}`, `collectors/*`, `sdk/*`, `api/config`, `cmd`, `hack`
- Test: `hack/check_comments_test.go`

**Interfaces:**
- Consumes: the tree after Task 2.
- Produces: `make lint` fails on a Go comment that holds, in any case,
  - `decision`, `decisions`, `record` or `records`, whitespace, and a number `0NNN` that no word character follows;
  - a parenthesised `(0NNN)`, or a list `(0NNN, 0NNN)` or `(0NNN and 0NNN)`;
  - `docs/decisions`.

  Every later task's comments must pass it.

- [ ] **Step 1: Write the failing tests**

Add `TestCheckCommentsFlagsADecisionNumber` to `hack/check_comments_test.go`, a table run like `TestCheckCommentsFlagsACitation`: exit 1, the line `cited(sourceFile, line, cite)`, and exactly one `comment cites`.

| name | body | line | cite |
|---|---|---|---|
| a decision in parentheses | `// The workers run apart (decision 0057).\n` | 3 | `decision 0057` |
| a capitalised decision | `// Decision 0036 says so.\n` | 3 | `Decision 0036` |
| decisions with a list | `// It follows decisions 0060 and 0061.\n` | 3 | `decisions 0060` |
| decisions with a range | `// It follows decisions 0060 to 0062.\n` | 3 | `decisions 0060` |
| a record | `// See record 0042.\n` | 3 | `record 0042` |
| a number in parentheses | `// Known exploitation holds a finding open (0035).\n` | 3 | `(0035)` |
| a list in parentheses | `// Both apply (0042, 0038).\n` | 3 | `(0042, 0038)` |
| a decision wrapped over two lines | `// This follows the decision\n// 0057.\n` | 3 | `decision 0057` |
| a decision in a block comment | `/* per decision 0012 */\n` | 3 | `decision 0012` |
| a decision after code | `var limit = 5 // per decision 0007\n` | 3 | `decision 0007` |
| a link to the records | `// See docs/decisions/0004-rules-combine-evidence.md.\n` | 3 | `docs/decisions` |

In `TestCheckCommentsPassesTextThatIsNoCitation`, delete the row "decision records, which are part of the repository", and add:

| name | body |
|---|---|
| file modes | `// Directories get mode 0755, and files 0644.\n` |
| a CVE ID and a date | `// CVE-2026-0001 was published on 2026-11-27.\n` |
| numbers in parentheses that are no decision | `// The limit (100), the port (8443) and the ID (00571).\n` |
| a decision and a record without a number | `// This follows the decision of the owner, and the record of the run.\n` |
| a four-digit number after another word | `// See section 0042 of the RFC.\n` |

`TestCheckCommentsTellsWhatToDoInstead` expects `the commit message or the pull request` where it expects `docs/decisions`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./hack/ -run 'TestCheckCommentsFlagsADecisionNumber|TestCheckCommentsTellsWhatToDoInstead' -v`
Expected: FAIL, exit code 0 where 1 is expected.

- [ ] **Step 3: Extend the check**

In the awk program of `hack/check-comments.sh`, `check` also matches these on the lower-cased text, with the word checks that the name check makes. They hold no interval expressions, which the awk of macOS and older mawk lack:

```
(decisions?|records?)[ \t\r\n]+0[0-9][0-9][0-9]
\(0[0-9][0-9][0-9]([ \t\r\n]*(,|and)[ \t\r\n]*0[0-9][0-9][0-9])*\)
docs\/decisions
```

The final message reads: `check-comments: a comment must state its reason itself. It cites no decision by its number: the records are rewritten until V1, and the link to one belongs in the commit message or the pull request.`

The script's header says what it flags and why: a record is rewritten in place until V1, so a number in code goes stale, and the link belongs in the commit or the pull request. The Makefile's comment and help text of `check-comments` say the same in a line each. The test file's package comment stops saying that numbers of records may be cited.

- [ ] **Step 4: Run the tests and see them pass, apart from the repository's own**

Run: `go test ./hack/ -run 'TestCheckComments' -v`
Expected: PASS, but for `TestCheckCommentsPassesOnTheRepository`, which lists every comment that still cites a decision.

- [ ] **Step 5: Rewrite each comment that the check names**

- Run `hack/check-comments.sh`. For each comment that it names, delete the citation where the sentence already states the reason, and else write the record's reason into the comment as a clause.
- Two citations have no form that the check can tell from other numbers. Rewrite them too: `collectors/scanner/internal/scan/operation_test.go` ("keeps 0022's") and `collectors/scanner/internal/analyze/names.go` ("the linker cache of 0026").
- Change no code. `git diff -U0 -- '*.go' | grep -E '^[-+][^-+]' | grep -vE '^[-+][[:space:]]*(//|/\*|\*)'` prints only lines whose change is a comment after code.

Run: `go test ./hack/ -v && make check-comments`
Expected: PASS, and the script prints nothing.

- [ ] **Step 6: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test
git add -u -- '*.go' hack/check-comments.sh Makefile
git commit -m "chore: refuse decision numbers in Go comments"
```

---

### Task 4: The Rule and the Playbook of V1

**Files:**
- Modify: `api/config/v1alpha1/rule_types.go`, `api/config/v1alpha1/playbook_types.go`, `api/config/v1alpha1/common_types.go`, `internal/conditions/conditions_test.go`, `internal/controller/config/api_helpers_test.go`, `internal/controller/config/typepattern_api_test.go`, `config/samples/config_v1alpha1_rule.yaml`, `config/samples/config_v1alpha1_playbook.yaml`, `config/samples/kustomization.yaml`
- Generated: `api/config/v1alpha1/zz_generated.deepcopy.go`, `config/crd/bases/config.vexplain.bedag.ch_rules.yaml`, `config/crd/bases/config.vexplain.bedag.ch_playbooks.yaml`
- Test: `internal/controller/config/rule_api_test.go` and `internal/controller/config/playbook_api_test.go`, both rewritten

The old shapes go whole: the Rule's VEX-typed outcome, `match`, `holdAgainst`, `reason`; the Playbook's `subjects`, `evidence`, `pipeline`, `agent`, old `findings`, and its status summary. In `common_types.go`, `MatchCondition`, `ConditionEvaluated`, `ReasonEvaluationErrors`, `ReasonNoEvaluationErrors` and the Playbook's reasons go too; phase 4 brings the controllers and their reasons. `rules` is required with at least one entry: a playbook without rules judges nothing.

**Interfaces:**
- Consumes: nothing.
- Produces, in `api/config/v1alpha1`. A field comment gives its bounds, which become markers; patterns are as written.

```go
type RuleOutcome string // +kubebuilder:validation:Enum=Pass;Fail;Skip;Warn; typed constants RuleOutcomePass … RuleOutcomeWarn

type RuleSpec struct { // CEL: !has(self.outcome) || has(self.messageExpression) — "a rule with an outcome needs a messageExpression"
	Description       *string        `json:"description,omitempty"`       // optional, 1–1024
	Inputs            []RuleInput    `json:"inputs,omitempty"`            // optional, listType=map key name, ≤8
	Variables         []RuleVariable `json:"variables,omitempty"`         // optional, listType=map key name, ≤16
	Condition         string         `json:"condition,omitempty"`         // required, 1–4096
	Outcome           *RuleOutcome   `json:"outcome,omitempty"`           // optional; absent: a note
	MessageExpression *string        `json:"messageExpression,omitempty"` // optional, 1–4096
	Properties        []RuleProperty `json:"properties,omitempty"`        // optional, listType=map key key, ≤16
}
type RuleInput struct { // CEL: !(has(self.key) && has(self.keys)) — "an input takes key or keys, not both"
	Name string  `json:"name,omitempty"` // required, ^[a-z][a-zA-Z0-9]{0,62}$; CEL: !(self in ['finding', 'meta', 'variables']) — "an input can't take the names finding, meta or variables"
	Type string  `json:"type,omitempty"` // required, ≤253, sdk/evidence.TypePattern
	Key  *string `json:"key,omitempty"`  // optional, 1–4096
	Keys *string `json:"keys,omitempty"` // optional, 1–4096
}
type RuleVariable struct {
	Name       string `json:"name,omitempty"`       // required, ^[a-z][a-zA-Z0-9]{0,62}$
	Expression string `json:"expression,omitempty"` // required, 1–4096
}
type RuleProperty struct {
	Key             string `json:"key,omitempty"`             // required, ≤63, ^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$
	ValueExpression string `json:"valueExpression,omitempty"` // required, 1–4096
}

type PlaybookSpec struct {
	Subject  GroupKind         `json:"subject,omitzero"`   // required
	Report   []GroupKind       `json:"report,omitempty"`   // required, listType=atomic, 1–16
	Findings *PlaybookFindings `json:"findings,omitempty"` // optional
	Rules    []PlaybookRule    `json:"rules,omitempty"`    // required, listType=atomic, 1–32; CEL: self.all(x, self.exists_one(y, y.rule == x.rule)) — "a playbook names each rule once"
	Match    *PlaybookMatch    `json:"match,omitempty"`    // optional
}
type GroupKind struct {
	Group *string `json:"group,omitempty"` // optional (absent: the core group), 1–253, DNS subdomain
	Kind  string  `json:"kind,omitempty"`  // required, 1–63, ^[A-Z][A-Za-z0-9]*$
}
type PlaybookFindings struct {
	Type        string   `json:"type,omitempty"`        // required, ≤253, sdk/evidence.TypePattern
	Each        string   `json:"each,omitempty"`        // required, 1–63, ^[A-Za-z_][A-Za-z0-9_]*$
	Key         []string `json:"key,omitempty"`         // required, listType=set, 1–8 items, each as each
	MinCoveragePercent *int32 `json:"minCoveragePercent,omitempty"` // optional, 0–100 (AGENTS.md: units in field names)
}
type PlaybookRule struct {
	Rule     string `json:"rule,omitempty"`     // required, ≤63, DNS-1123 label
	Priority *int32 `json:"priority,omitempty"` // optional, +kubebuilder:default=0
}
type PlaybookMatch struct {
	Clusters   *metav1.LabelSelector `json:"clusters,omitempty"`
	Namespaces *metav1.LabelSelector `json:"namespaces,omitempty"`
}
```

`RuleStatus` and `PlaybookStatus` hold `conditions` (listType=map key type, ≤8) and `observedGeneration` (`*int64`, ≥0). Both kinds are cluster-scoped, in the category `vexplain`, with the status subresource. Each keeps its name rule: a DNS-1123 label of at most 63 characters, with today's message. Columns: the Rule's `Outcome` (`.spec.outcome`), the Playbook's `Subject` (`.spec.subject.kind`), each with `Ready` and `Age`.

- [ ] **Step 1: Write the failing tests and the samples**

- `config/samples/config_v1alpha1_rule.yaml` holds the design's rules `package-removed`, `exposed-to-internet` and `read-only` (data-plane section 3) as three YAML documents.
- `config/samples/config_v1alpha1_playbook.yaml` holds `container-cves` and `role-review` (section 4).
- `config/samples/kustomization.yaml` lists both, and loses the comment that kept them out.

`rule_api_test.go`, `Describe("Rule API")`:
- `It("accepts the design's rules, as config/samples holds them")`: decodes each document strictly, creates it, and reads back `Equal(want.Spec)`.
- `It("accepts an input that names its records by keys")`: the inputs `exposure` and `answers` with `keys: exposure.external.entryPoints.map(e, e.host)`, and `condition: answers.exists(a, a.internet)`.
- `It("refuses an outcome outside Pass, Fail, Skip and Warn")`: `Affected` gives `refusedWith("spec.outcome", "Unsupported value")`.
- `It("refuses an outcome without a messageExpression")`: `refusedWith("a rule with an outcome needs a messageExpression")`.
- `It("refuses an input with both key and keys")`: `refusedWith("an input takes key or keys, not both")`.
- `DescribeTable("refuses an input named after what the CEL already sees", …)` with `finding`, `meta` and `variables`: `refusedWith("an input can't take the names finding, meta or variables")` (Review Focus 3).

`playbook_api_test.go`, `Describe("Playbook API")`:
- `It("accepts the design's playbooks, as config/samples holds them")`: reads back each spec with `Priority` 0 where the sample gives none.
- `It("refuses a playbook that names a rule twice")`: `refusedWith("a playbook names each rule once")`.
- `It("refuses a minCoveragePercent above 100")`: 101 gives `refusedWith("spec.findings.minCoveragePercent", "less than or equal to 100")`.
- `It("refuses a playbook without report")`: `refusedWith("spec.report: Required value")`.
- `It("defaults a rule's priority to 0")`.

`typepattern_api_test.go`: the Playbook's place is `{specField, findingsField, typeField}`, and the Rule's stays `{specField, "inputs", items, typeField}`.

- [ ] **Step 2: Run them and see them fail**

Run: `go vet ./internal/controller/config/`
Expected: FAIL, `undefined: configv1alpha1.RuleVariable`.

- [ ] **Step 3: Replace the types**

Write the types above in `rule_types.go` and `playbook_types.go`, and drop what `common_types.go` no longer needs. `conditions_test.go` uses `configv1alpha1.ConditionConnected` where it used `ConditionEvaluated`. Delete the helpers of `api_helpers_test.go` that no spec uses any more; `make lint` names them.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests generate && go test ./internal/controller/config/ -run 'TestControllers|TestTypesOfEvidenceInTheCRDsFollowTheSDKsPattern' -ginkgo.focus='Rule API|Playbook API' -v && go test ./internal/conditions/ -v`
Expected: PASS. Both CRDs stay in `held` of `internal/conditions/crds_test.go` and pass its checks.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test
git add api/config/v1alpha1 config/crd/bases config/samples internal/conditions/conditions_test.go internal/controller/config
git commit -m "feat: add the Rule and the Playbook of V1"
```

---

### Task 5: The Go types of the cluster and fleet groups

**Files:**
- Create: `api/cluster/v1alpha1/groupversion_info.go`, `api/cluster/v1alpha1/evidence_types.go`, `api/cluster/v1alpha1/report_types.go`, `api/fleet/v1alpha1/groupversion_info.go`, `api/fleet/v1alpha1/evidence_types.go`, `api/fleet/v1alpha1/result_types.go`, `internal/apiserver/openapi/doc.go`
- Generated: `api/cluster/v1alpha1/zz_generated.deepcopy.go`, `api/fleet/v1alpha1/zz_generated.deepcopy.go`, `internal/apiserver/openapi/zz_generated.openapi.go`
- Modify: `Makefile`, `.golangci.yml`, `go.mod`, `go.sum`
- Test: `api/cluster/v1alpha1/types_test.go`, `api/fleet/v1alpha1/types_test.go`, `internal/apiserver/openapi/openapi_test.go`

How the groups are built:
- Each package comment carries `+kubebuilder:object:generate=true`, for deepcopy; `+kubebuilder:skip`, so that `make manifests` makes no CRD of them; `+k8s:openapi-gen=true`; and `+groupName`. Each kind and each list carries `+kubebuilder:object:root=true`.
- `openapi-gen` of `k8s.io/kube-openapi` writes one file with the definitions of both groups and of `meta/v1`, `runtime` and `version`, which phase 2's servers need beside them. It needs no script, as `code-generator` would. Its version is the one that `go.mod` requires.
- The markers state the bounds that phase 2's strategies enforce; nothing enforces them before.
- A report's `scope` is a type of its own with the four fields of `corev1.ObjectReference` that a report sets, so that the OpenAPI needs no definitions of `core/v1`.
- `timestamp` keeps OpenReports' name, against kube-api-linter's `notimestamp`, through one exclusion.
- `fleet` `Result` is cluster-scoped, as `Evidence` is.
- Neither package imports the other: the hub reads a spoke through the `cluster` types, and the `fleet` types are the hub's own.

**Interfaces:**
- Consumes: nothing.
- Produces. Bounds as in Task 4; a type's comment says its scope.

```go
package v1alpha1 // api/cluster/v1alpha1: SchemeGroupVersion = {Group: "cluster.vexplain.bedag.ch", Version: "v1alpha1"}; SchemeBuilder; AddToScheme

type ObjectRef struct {
	Group     *string `json:"group,omitempty"`     // optional, 1–253
	Kind      string  `json:"kind,omitempty"`      // required, 1–63
	Namespace *string `json:"namespace,omitempty"` // optional, 1–63
	Name      string  `json:"name,omitempty"`      // required, 1–253
}
type Evidence struct { // root, cluster-scoped; EvidenceList
	metav1.TypeMeta; metav1.ObjectMeta `json:"metadata,omitzero"`
	Type      string               `json:"type,omitempty"`      // required, ≤253, sdk/evidence.TypePattern
	Source    string               `json:"source,omitempty"`    // required, 1–63: the Collector's name
	Time      metav1.Time          `json:"time,omitzero"`       // required
	CoveragePercent *int32         `json:"coveragePercent,omitempty"` // optional, 0–100 (AGENTS.md: units in field names)
	Subject   ObjectRef            `json:"subject,omitzero"`    // required
	Resources []ObjectRef          `json:"resources,omitempty"` // optional, listType=atomic, ≤4096
	Data      runtime.RawExtension `json:"data,omitzero"`       // required: the type's own data
}
type Result string // +kubebuilder:validation:Enum=pass;fail;warn;error;skip — ResultPass … ResultSkip
type ReportScope struct {
	APIVersion string  `json:"apiVersion,omitempty"` // required, 1–317
	Kind       string  `json:"kind,omitempty"`       // required, 1–63
	Namespace  *string `json:"namespace,omitempty"`  // optional, 1–63
	Name       string  `json:"name,omitempty"`       // required, 1–253
}
type ReportSummary struct { /* five fields pass, fail, warn, error, skip: each *int32, required, ≥0 */ }
type ReportResult struct {
	Source     string            `json:"source,omitempty"`     // required, 1–63
	Policy     string            `json:"policy,omitempty"`     // required, 1–63: the playbook
	Rule       *string           `json:"rule,omitempty"`       // optional, 1–63
	Result     Result            `json:"result,omitempty"`     // required
	Message    *string           `json:"message,omitempty"`    // optional, 1–1024
	Properties map[string]string `json:"properties,omitempty"` // optional
	Timestamp  metav1.Timestamp  `json:"timestamp,omitzero"`   // required
}
type ResourceReport struct { // root, namespaced; ResourceReportList. ClusterResourceReport (cluster-scoped) and its List have the same fields
	metav1.TypeMeta; metav1.ObjectMeta `json:"metadata,omitzero"`
	Scope   ReportScope    `json:"scope,omitzero"`     // required
	Summary ReportSummary  `json:"summary,omitzero"`   // required
	Results []ReportResult `json:"results,omitempty"`  // optional, listType=atomic, ≤10000
}
```

```go
package v1alpha1 // api/fleet/v1alpha1: SchemeGroupVersion = {Group: "fleet.vexplain.bedag.ch", Version: "v1alpha1"}; SchemeBuilder; AddToScheme

type ObjectRef struct { Cluster *string `json:"cluster,omitempty"` /* optional, 1–63; absent for a fleet-wide kind */; /* then Group, Kind, Namespace, Name as in cluster */ }
type Evidence struct { // root, cluster-scoped; EvidenceList: the fields of cluster's Evidence over fleet's ObjectRef, and
	Cluster *string `json:"cluster,omitempty"` // optional, 1–63: the cluster that it came from, absent for what the hub produces; part of its key
}
type Outcome string // +kubebuilder:validation:Enum=pass;fail;warn;error;skip — OutcomePass … OutcomeSkip
type Result struct { // root, cluster-scoped; ResultList
	metav1.TypeMeta; metav1.ObjectMeta `json:"metadata,omitzero"`
	Playbook   string            `json:"playbook,omitempty"`   // required, 1–63
	Subject    ObjectRef         `json:"subject,omitzero"`     // required
	Finding    map[string]string `json:"finding,omitempty"`    // optional: the findings key's fields and values; absent for the subject's own result
	Resource   ObjectRef         `json:"resource,omitzero"`    // required, its cluster set
	Outcome    Outcome           `json:"outcome,omitempty"`    // required
	Rule       *string           `json:"rule,omitempty"`       // optional, 1–63
	Message    *string           `json:"message,omitempty"`    // optional, 1–1024
	Properties map[string]string `json:"properties,omitempty"` // optional
	Time       metav1.Time       `json:"time,omitzero"`        // required
}
```

```go
// internal/apiserver/openapi
func GetOpenAPIDefinitions(ref common.ReferenceCallback) map[string]common.OpenAPIDefinition
```

- [ ] **Step 1: Write the failing tests**

In `api/cluster/v1alpha1/types_test.go`:
- `TestEvidenceKeepsTheDesignsExample`: the YAML of data-plane section 2.1, verbatim, goes through `yaml.UnmarshalStrict` into `Evidence`, then `json.Marshal`, and is `JSONEq` to the same YAML converted to JSON.
- `TestResourceReportKeepsTheDesignsExample`: the same for section 7.1.
- `TestAddToSchemeRegistersEveryKind`: `scheme.ObjectKinds` of each of the six objects gives `SchemeGroupVersion.WithKind(<its kind>)`.
- `TestDeepCopySharesNothing`: changing a copy's `Data.Raw`, `Resources[0].Name` and `Results[0].Properties["urgency"]` leaves the original as it was.

In `api/fleet/v1alpha1/types_test.go`:
- the same scheme and deepcopy tests;
- `TestResultKeepsItsShape`: the result of section 7.1 as the hub holds it. `playbook: container-cves`, `subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11"}`, `finding: {vulnerabilityID: CVE-2026-1111, packageID: "pkg:deb/debian/openssl@3.0.13"}`, `resource: {cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}`, `outcome: pass`, `rule: mitigated-by-config`, a message, the section's properties, `time: "2026-11-27T10:00:00Z"`. It round-trips `JSONEq`.

In `internal/apiserver/openapi/openapi_test.go`:
- `TestEveryKindHasADefinition`: `GetOpenAPIDefinitions` holds `github.com/bedag/vexplain/api/cluster/v1alpha1.{Evidence,EvidenceList,ResourceReport,ResourceReportList,ClusterResourceReport,ClusterResourceReportList}` and `github.com/bedag/vexplain/api/fleet/v1alpha1.{Evidence,EvidenceList,Result,ResultList}`.
- `TestEveryDependencyHasADefinition`: every name in each definition's `Dependencies` is a key of the map (Review Focus 4).

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./api/cluster/... ./api/fleet/... ./internal/apiserver/openapi/ -v`
Expected: FAIL: the build finds no types and no `GetOpenAPIDefinitions`.

- [ ] **Step 3: Write the types, and generate**

- Write the packages as above, and `internal/apiserver/openapi/doc.go` with the package comment alone: `make generate` writes its definitions with openapi-gen, and the API servers serve them.
- In the `Makefile`:
  - `OPENAPI_GEN ?= $(LOCALBIN)/openapi-gen` and `OPENAPI_GEN_VERSION ?= $(call gomodver,k8s.io/kube-openapi)`, with the comment that the generator matches the library that its code calls;
  - an `openapi-gen` target built with `go-install-tool` from `k8s.io/kube-openapi/cmd/openapi-gen`;
  - `generate` depends on it, its help text names the OpenAPI definitions, and after controller-gen it runs:

```make
"$(OPENAPI_GEN)" --output-dir internal/apiserver/openapi --output-pkg $(ROOT_MODULE)/internal/apiserver/openapi \
	--output-file zz_generated.openapi.go --go-header-file hack/boilerplate.go.txt --report-filename /dev/null \
	k8s.io/apimachinery/pkg/apis/meta/v1 k8s.io/apimachinery/pkg/runtime k8s.io/apimachinery/pkg/version \
	$(ROOT_MODULE)/api/cluster/v1alpha1 $(ROOT_MODULE)/api/fleet/v1alpha1
```

- `.golangci.yml`: an exclusion of `kubeapilinter` with `text: '"notimestamp": field ReportResult\.Timestamp'`, and the comment that a report keeps OpenReports' names, so that a move to OpenReports changes only the group.
- `go mod tidy`, which makes `k8s.io/kube-openapi` a direct requirement.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests generate && go test ./api/... ./internal/apiserver/openapi/ -v`
Expected: PASS, and `ls config/crd/bases | grep -E 'cluster|fleet'` prints nothing.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test
git add api/cluster api/fleet internal/apiserver/openapi Makefile .golangci.yml go.mod go.sum
git commit -m "feat: add the Go types of the cluster and fleet groups"
```

---

### Task 6: The storage contract

**Files:**
- Create: `internal/apiserver/store/store.go`, `internal/apiserver/store/memory.go`, `internal/apiserver/store/storetest/storetest.go`
- Test: `internal/apiserver/store/memory_test.go`

**Interfaces:**
- Consumes: nothing.
- Produces, the contract that phase 2's adapter to `k8s.io/apiserver`'s `storage.Interface`, and its SQLite and PostgreSQL stores, build on:

```go
package store // internal/apiserver/store

var ErrNotFound, ErrAlreadyExists, ErrConflict, ErrExpired error // sentinels; errors.Is finds them in what a store returns

type Key struct {
	Resource  schema.GroupResource
	Namespace string // empty for a cluster-scoped object
	Name      string
}
// Object is what a store holds of one object: Data is its encoded form, which a store never reads, and Labels its
// labels, which a selector reads. A store keeps copies, and what it returns is the caller's.
type Object struct {
	Key
	Labels          map[string]string
	Data            []byte
	ResourceVersion uint64 // the version of its last write; the store sets it
}
type ListOptions struct {
	Namespace string          // empty: every namespace
	Selector  labels.Selector // nil: everything
	Limit     int64           // 0: no limit
	Continue  string          // a token from the page before
}
type ListResult struct {
	Objects         []Object // sorted by namespace, then name
	ResourceVersion uint64   // the store's version at the first page
	Continue        string   // empty once nothing is left
}
type WatchOptions struct {
	Namespace       string
	Selector        labels.Selector
	ResourceVersion uint64 // 0: from now; else every change after it
}
type Event struct {
	Type   watch.EventType // watch.Added, watch.Modified or watch.Deleted
	Object Object          // Deleted: the object as it was, with the version of its deletion
}

type Store interface {
	Get(ctx context.Context, key Key) (Object, error)
	List(ctx context.Context, resource schema.GroupResource, opts ListOptions) (ListResult, error)
	Create(ctx context.Context, obj Object) (Object, error) // ErrAlreadyExists
	Update(ctx context.Context, obj Object) (Object, error) // obj.ResourceVersion 0: unconditional; else ErrConflict unless it is the stored one
	Delete(ctx context.Context, key Key, resourceVersion uint64) (Object, error) // the same precondition
	Watch(ctx context.Context, resource schema.GroupResource, opts WatchOptions) (<-chan Event, error)
}

func NewMemory(history int) *Memory // keeps the last history changes for watches; history ≥ 1

package storetest // internal/apiserver/store/storetest
// Run runs the conformance suite. newStore returns an empty store that keeps the history of at most 100 changes,
// and registers its own cleanup.
func Run(t *testing.T, newStore func(t *testing.T) store.Store)
```

Rules that the doc comments state and the suite pins:
- Every write, of any resource, raises the store's version; a SQL sequence may skip numbers, so the suite asks for no step size.
- A continue token carries the version of the first page, and pages after it show objects as they are when they are read. A watch from the list's version therefore sees every change since the first page.
- A continue token that the store didn't give, or can't read, is `ErrExpired`, so that the caller lists anew.
- `Watch` sends the changes in the order of their versions, until `ctx` ends, and then closes its channel. A watch from a version older than the store keeps is `ErrExpired`.
- With a selector, a change that moves an object out of the selection arrives as `Deleted`, with its last matching state at the change's version; one that moves it in arrives as `Added`.
- Writes never wait for a watcher: one that falls more than its buffer behind is closed.

- [ ] **Step 1: Write the failing suite and its first user**

`storetest.Run` runs these subtests, each on a fresh store. The resources are `cluster.vexplain.bedag.ch/evidences`, cluster-scoped, and `cluster.vexplain.bedag.ch/resourcereports`, in `team-a` and `team-b`, with labels `app: shop` or `app: cart`.

| subtest | asserts |
|---|---|
| `create and get` | Create gives a version > 0; Get returns the same Labels, Data and version |
| `create twice` | the second Create is `ErrAlreadyExists` |
| `missing` | Get, Update and Delete of a missing key are `ErrNotFound` |
| `versions rise across resources` | create in each resource, update one, delete the other: the versions rise strictly, and a List then gives the last |
| `update preconditions` | the stored version replaces; another version is `ErrConflict` and changes nothing; 0 replaces |
| `delete preconditions` | another version is `ErrConflict` and keeps the object; the stored one deletes and returns it with a new version; Get is then `ErrNotFound` |
| `copies` | changing the caller's Data or Labels after Create, or a returned object's, changes nothing that Get returns |
| `list filters and orders` | Namespace and Selector filter; objects come sorted by namespace, then name |
| `list pages` | 5 objects, Limit 2: pages of 2, 2 and 1, the last without Continue, each with the first page's version; Limit 5: one page, no Continue |
| `foreign continue token` | `Continue: "not-a-token"` is `ErrExpired` |
| `large object` | Data of `3 << 20` bytes, more than etcd's 1.5 MiB, comes back byte for byte |
| `watch from now` | an object created before `Watch` with version 0 never arrives; one created after arrives as Added |
| `watch from a version` | create, then update twice: a watch from the create's version sends both updates as Modified, in order; a delete then arrives as Deleted, with the deletion's version |
| `watch filters` | a watch of `team-a` sees nothing of `team-b` |
| `selection` | under `app=shop`: create shop gives Added; relabel to cart gives Deleted, with `app: shop` and the relabel's version; relabel back gives Added (Review Focus 1) |
| `expired` | after 150 writes, a watch from the first write's version is `ErrExpired`; one from the 149th's sends the 150th |
| `context ends` | cancelling the watch's context closes its channel within 5 seconds |
| `slow watcher` | a watch that is never read; 2000 creates finish within 30 seconds; the channel then gives events in rising versions until it is closed or has given all 2000 (Review Focus 2) |

`memory_test.go`:

```go
func TestMemoryPassesTheConformanceSuite(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store { return store.NewMemory(100) })
}
```

- [ ] **Step 2: Run it and see it fail**

Run: `go test ./internal/apiserver/store/... -v`
Expected: FAIL: the build finds no `store.Store` and no `store.NewMemory`.

- [ ] **Step 3: Write the contract and the in-memory store**

- `store.go` holds the types, the errors and the interface above.
- `memory.go`: one mutex guards a map of objects by `Key`, the version counter, a ring of the last `history` changes, each with the object before and after, and the watchers.
- A watch from a version replays the ring's later changes and joins the live ones under the lock, so that no change falls between them.
- Each watcher has a channel of `history + 1024` events, and a send never blocks. A watcher whose channel is full is closed, with the comment `shortcut: a slow watcher is closed and watches again, upgrade to a queue per watcher if clients complain`.
- The continue token is the first page's version and the last key, base64-encoded.

- [ ] **Step 4: Run it and see it pass**

Run: `go test -race ./internal/apiserver/store/... -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test
git add internal/apiserver/store
git commit -m "feat: add the storage contract of the API servers"
```

---

### Task 7: The end-to-end harness

**Files:**
- Move: `hack/internal/localcluster/` to `test/internal/localcluster/`, with its tests
- Create: `test/e2e/e2e_suite_test.go`, `test/e2e/e2e_test.go`, `test/e2e/scenarios_test.go`, `test/e2e/config/kustomization.yaml`
- Modify: `test/utils/utils.go`, `Makefile`, `.github/workflows/test-e2e.yml`
- Test: `test/e2e/e2e_test.go`

How the harness works:
- `localcluster` moves under `test/`, because Go lets only `hack/...` import `hack/internal`, and becomes the suite's guard: `Connect` refuses anything but a local kind cluster through its own kubeconfig.
- The harness builds and loads only the manager's image.
- It installs the CRDs and the manager without the built-in collectors, whose images phase 3 brings into the harness.
- The scenarios are turned on by phase: storing an SBOM in phase 2; the rules' scenarios in phase 4; the reports' in phase 5.

**Interfaces:**
- Consumes: Task 2's e2e Makefile targets; Task 4's samples and the messages `a rule with an outcome needs a messageExpression` and `a playbook names each rule once`.
- Produces:
  - `make test-e2e`, which runs the suite on the kind cluster `$(KIND_CLUSTER)` through `bin/kind-e2e.kubeconfig`;
  - `test/e2e/config`, the install of the suite;
  - the scenario list, from which a phase removes its scenarios as it writes their specs.

- [ ] **Step 1: Write the failing specs**

`test/e2e/e2e_test.go` (`//go:build e2e`), `Describe("Phase 1", Ordered, …)`:
- `It("runs the manager, Ready, with its controllers at work")`: `Eventually`, the Deployment `vexplain-system/vexplain-controller-manager` has `AvailableReplicas == 1`, and the AgentProfile `default`, which the manager creates at its start, has a `Ready` condition for its generation.
- `It("accepts the design's rules and playbooks")`: `kubectl apply -f config/samples/config_v1alpha1_rule.yaml` and the playbook sample succeed, and `DeferCleanup` deletes them.
- `It("refuses a Rule with an outcome and no messageExpression, with the CEL message")`: `kubectl apply -f -` of a Rule `e2e-outcome-without-message` with `condition: "true"` and `outcome: Fail` fails, and its output holds `a rule with an outcome needs a messageExpression`.
- `It("refuses a Playbook that names a rule twice, with the CEL message")`: a Playbook `e2e-rule-twice` whose subject and report are `{group: rbac.authorization.k8s.io, kind: Role}` and whose rules are `read-only` twice fails with `a playbook names each rule once`.
- `It("has not restarted the manager")`: last in the container; every pod with `control-plane=controller-manager` has `RestartCount == 0`.

`AfterEach` prints the manager's last 200 log lines when a spec failed.

`test/e2e/scenarios_test.go` (`//go:build e2e`): a list of the ten scenarios of data-plane section 9, worded as there, each with its phase, and one `It` per scenario that calls `Skip(fmt.Sprintf("phase %d turns this scenario on", s.phase))`. Phase 2: the SBOM larger than etcd allows. Phase 4: a rule that fails while it runs, the mitigation in one workload, the role review, the priority. Phase 5: the image that can't be scanned, the image scanned in part, the hub stopped, the wiped spoke, a namespace's users.

- [ ] **Step 2: Run them and see them fail**

Run: `make test-e2e`
Expected: FAIL: the suite doesn't build, `test/internal/localcluster` doesn't exist yet.

- [ ] **Step 3: Write the harness**

- `git mv hack/internal/localcluster test/internal/localcluster`. Its package comment names the end-to-end suite as its user, and its test imports the new path.
- `e2e_suite_test.go` (`//go:build e2e`): `TestE2E` with the default `Eventually` timeout of 2 minutes and polling every second. `BeforeSuite`:
  - `localcluster.Connect` with a scheme of client-go's kinds and the config group, and the suite fails on its error;
  - `docker build --target manager -t example.com/vexplain-manager:e2e .` and `utils.LoadImageToKindClusterWithName`;
  - `$KUSTOMIZE build test/e2e/config`, falling back to `bin/kustomize`, piped into `kubectl apply -f -`;
  - `kubectl wait --for=condition=Established crd --all --timeout=60s`.
- `test/e2e/config/kustomization.yaml`:
  - `namespace: vexplain-system`;
  - resources `../../../config/crd`, `../../../config/rbac` and `../../../config/manager`;
  - the component `../../../config/default/name-prefix`;
  - `images` setting `controller` to `example.com/vexplain-manager:e2e`;
  - a comment that the collectors join with phase 3.
- `test/utils/utils.go` keeps `Run`, `GetProjectDir`, `KindCluster`, `KindBinary` and `LoadImageToKindClusterWithName`; the cert-manager and Prometheus Operator helpers, `UncommentCode`, `GetNonEmptyLines` and the other image loaders go.
- `Makefile`: `test-e2e` also depends on `kustomize` and passes `KUSTOMIZE="$(KUSTOMIZE)"` to `go test`; its comment says what the suite builds and installs.
- `.github/workflows/test-e2e.yml`: drop the step "Free disk space" and the `env` of "Running Test e2e"; the suite builds only the manager's image and installs no cert-manager.

- [ ] **Step 4: Run them and see them pass**

Run: `make test-e2e`
Expected: PASS: the 5 specs of phase 1, 10 skipped scenarios. Then `make cleanup-test-e2e` has removed the cluster.

Run: `go test ./test/internal/localcluster/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test
git add -A test/e2e test/internal hack/internal
git add test/utils/utils.go Makefile .github/workflows/test-e2e.yml
git commit -m "test: add the end-to-end harness of V1"
```

---

### Task 8: AGENTS.md and the README describe the repository as it is

**Files:**
- Modify: `AGENTS.md`, `README.md`
- Test: the link check of Step 1

The other guides stay: `docs/collectors.md` and `docs/remote-spokes.md` describe parts that remain, the collector API and the hub's connection to a spoke, and phases 3 and 6 rewrite them.

**Interfaces:**
- Consumes: the names of Tasks 1 to 7.
- Produces: nothing that code uses.

- [ ] **Step 1: Write the failing check**

```bash
grep -oE '\]\([^)#]+' README.md | cut -c3- | grep -v '://' | while read -r p; do test -e "$p" || echo "missing: $p"; done
```

- [ ] **Step 2: Run it and see it fail**

Expected: `missing: docs/decisions/0057-agent-workers.md`, among others.

- [ ] **Step 3: Rewrite the two files**

`AGENTS.md`:
- The Commands section loses "These are available once the kubebuilder scaffold exists (phase 1, task 1):". `make manifests generate` reads "Regenerate CRDs, RBAC, deepcopy code and the OpenAPI definitions of `cluster` and `fleet` after changing API types or markers".
- Code conventions:
  - Binaries and images: the manager, and each built-in collector.
  - Roles, in place of "Two roles and two binaries": the markers of every package make `manager-role`. Those of `internal/remote/hubaccess` make the hub's `hub-reader` on a spoke, in `config/rbac/hub-access`. Those of `internal/agent/models` make no role, since no binary runs the ModelConfig controller until the triage plane returns.
  - API groups with their packages: `config` (CRDs, `api/config/v1alpha1`); `cluster` and `fleet` (`api/cluster/v1alpha1`, `api/fleet/v1alpha1`, never CRDs: `+kubebuilder:skip`, OpenAPI in `internal/apiserver/openapi`, served from phase 2); `triage` (CRDs, from phase 7).
  - Storage: the API servers keep their objects behind `internal/apiserver/store.Store`, and every store passes `storetest.Run`.

`README.md`, short, for a human reader:
- what vexplain is, in the words of the architecture's section 1;
- its status: V1 is built layer by layer. Phase 1 laid the contracts. The manager runs the controllers of Collector, CollectorRuntimeConfig, OperatorConfig, AgentProfile and Spoke. Rule and Playbook validate, and nothing runs them before phase 4. The triage plane returns in phase 7;
- links to the architecture, the data plane, the decision index, `docs/plans/`, `AGENTS.md` and `docs/collectors.md`;
- development: Go 1.26, docker, kind and kubectl, and `make test`, `make lint`, `make test-e2e`, `make deploy IMG=<image>`;
- the License section as it is.

- [ ] **Step 4: Run the check and see it pass**

Expected: no output.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test
git add AGENTS.md README.md
git commit -m "docs: describe the repository after phase 1"
```

---

## Self-review

**Coverage of phase 1** (data-plane section 10, and the owner's scope for it):
- The clean slate: Tasks 1 and 2. Every deletion of the scope is there. `internal/agent/{models,profile,prompt}` stay, `verdict` goes in Task 1, and `internal/remote` keeps `connect.go`, `token.go` and `hubaccess`. The label moves to the deployer, and each task says how the kept suites stay green.
- Rule and Playbook: Task 4, with the five examples, the six refusals and the samples.
- `cluster` and `fleet`: Task 5, with deepcopy, OpenAPI, `AddToScheme`, the round trips and the definitions test.
- The storage contract: Task 6, with `Run`'s exact signature, the four errors, the in-memory store and versions that rise across the store.
- The e2e harness: Task 7: kind with its own kubeconfig, CRDs and manager, the ten scenarios skipped by phase, and phase 1's scenario.
- The comment check: Task 3, with every form of citation the scope names, `0644` passing, the header, and the rewrite.
- Docs: Task 8.

**Names used across tasks:** `models.CacheOptions` and `(*ModelConfigReconciler).SetupWithManager` (Tasks 1, 8); `(*testenv.Environment).StartManager` (1, 2); `UNWIRED_PACKAGES` (1, 8); `configcontroller.CollectorLabel` (2); `RuleOutcome`, `RuleInput`, `RuleVariable`, `RuleProperty`, `GroupKind`, `PlaybookFindings`, `PlaybookRule`, `PlaybookMatch` (4); the CEL messages `a rule with an outcome needs a messageExpression` and `a playbook names each rule once` (4, 7); `ObjectRef`, `ReportScope`, `ReportSummary`, `ReportResult`, `Result`, `Outcome`, `GetOpenAPIDefinitions` (5); `store.Store`, `store.Object`, `store.Key`, `store.NewMemory`, `storetest.Run` (6, 8); `test/internal/localcluster`, `example.com/vexplain-manager:e2e` (7).
