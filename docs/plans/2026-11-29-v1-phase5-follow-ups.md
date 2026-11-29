# V1 phase 5 follow-ups: the owner's review decisions

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the twelve changes the owner decided in the review of phases 1, 2, 4 and 5, on pull request bedag/vexplain#9's branch, before it merges.

**Architecture:** The design and the decision records change first. Then the code follows, task by task:
- the triage plane's last controller leaves the data plane;
- hub and spoke code split into their own packages and roles;
- the report kinds take OpenReports' names;
- owners can find a report by its resource;
- Results become a checked contract;
- outcome words map explicitly;
- the hub reaches clusters through one provider, which also answers whether a kind exists;
- a refused report no longer blocks deletes;
- Evidence refuses server-side apply;
- the SQL store indexes labels.

The end-to-end suite and the docs close the round.

**Tech Stack:** Go, kubebuilder and controller-gen, controller-runtime, k8s.io/apiserver, SQLite (modernc) and PostgreSQL (pgx), Ginkgo e2e on kind.

**Spec:** `docs/design/architecture.md` and `docs/design/data-plane.md`, as Task 1 amends them. The owner's decisions are in `.superpowers/todo.md` (main checkout), under "Owner's answers on the review page", and on the review page.

## Global Constraints

- Gate before every commit: `make manifests generate && make proto-check && make lint && make test && make test-postgres`.
- Focused runs: once `make setup-envtest kustomize` has run, `go test ./<pkg>/ -run … -v` works.
- Branch `feat/v1-phase5-reports` (the branch of pull request bedag/vexplain#9). Never `main`; the implementer never pushes.
- Commits: Conventional Commits, staged by path, no AI attribution and no `Co-authored-by`.
- Tests run in the process, on envtest, or on kind with `bin/kind-e2e.kubeconfig` (`make test-e2e`); never another cluster. No test calls a model.
- Tests write Evidence with create and update, never server-side apply.
- Hub code never imports spoke code, and the spoke's versioned API is the only contract between them.
- The engine (`internal/rules`, `internal/playbook`, `internal/engine`) holds no Kubernetes client.
- Go comments state their reason in their own words: no decision numbers, and no plan, phase, task or review names (`make lint` checks the comments).
- Fixtures use neutral names: `cluster-a`, `cluster-b`, `local`, `team-a`, `team-b`, `shop`, `example.com`.
- No backwards compatibility before V1: no migration of stored objects. Wiping a store is the upgrade path, unless a task says otherwise.
- A false pass is the worst possible error. A report never keeps a stale pass and never falls silent.

## Review Focus

1. **The rename leaves no old name behind.** RBAC rules, the aggregated roles, the OpenAPI, the e2e and the docs all say `reports` and `clusterreports`, and an owner still reads their reports through `view`.
2. **After the split, every install runs what it ran.** The default install binds both roles; the hub and spoke installs bind only their own. No controller lost a permission it uses, and the install tests pin each role.
3. **The server refuses only bad Results.** It refuses a Result whose labels or name disagree with its fields, while the engine's own writes always pass, adoption and updates included. The builder lists a cluster's Results by the cluster label and still sees all of them.
4. **SQL selection equals the Go filter.** For every selector form that `storetest` pins, results through SQL equal those of `store.Match`, on SQLite and PostgreSQL, with pages and lists at a version.
5. **Deletes after a refusal stay safe.** A comparison with a refused report deletes an orphan only after two looks, never a report it wants, and still deletes nothing when a list or a non-refusal write failed.

---

### Task 1: The design and the decision records

**Files:**
- Modify: `docs/design/data-plane.md`, `docs/design/architecture.md`, `docs/decisions/0001-two-planes.md`, `docs/decisions/0009-runs-on-the-hub.md`, `docs/decisions/0010-one-report-per-resource.md`, `docs/decisions/0011-aggregated-api-servers.md`, `docs/decisions/0012-hub-and-spoke.md`

Write each change in the documents' own style. Records are rewritten in place until V1.

- [ ] **Step 1: The report kinds and the lookup.**
  - `ResourceReport` and `ClusterResourceReport` become `Report` and `ClusterReport` everywhere: data-plane §1, §4.1 and §7.1, architecture §7 and §8, decision 0010. They keep vexplain's own group `cluster.vexplain.bedag.ch`, so 0010's "a move to OpenReports changes the group, not the shape" now holds for the kinds as well.
  - §7.1 gains: owners find the report of a resource with field selectors on `scope.kind` and `scope.name`, as in `kubectl get reports.cluster.vexplain.bedag.ch -n team-a --field-selector scope.kind=Deployment,scope.name=shop`. Docs write the full resource name, since `reports` alone can mean another group's kind.
- [ ] **Step 2: Results as a checked contract.**
  - Data-plane §6.2 (or the paragraph where Results are named) says: the engine is the only writer of Results. A Result's name and its labels (playbook, subject, resource, and now cluster) derive from its fields, and the hub API server refuses a Result whose name or labels disagree with them. The report builder lists a cluster's Results by the cluster label.
  - Decision 0009 gains the same in one bullet.
- [ ] **Step 3: Outcome words.** Data-plane §5 says that each API group keeps its own outcome words (a rule's `Pass`, a Result's and a report's `pass`), that the mappings between them are explicit, and that an unknown value maps to error, never pass.
- [ ] **Step 4: The triage plane's way back.**
  - Data-plane §5 or §6 and architecture §3 say: the triage plane's outcomes come back into the data plane only as evidence that a collector produces, which a playbook's rules read, never as Results.
  - Decision 0001 gains it in one bullet.
- [ ] **Step 5: Kinds per destination cluster.** Data-plane §4.1 (report kinds) and §6.4 say:
  - a playbook is Ready when each of its report kinds, and a subject kind that is a Kubernetes kind, is served by at least one of the hub's clusters, not necessarily by the hub's own;
  - a cluster that doesn't serve a report kind gets one error row in that resource's report, as §7.1 already says.
- [ ] **Step 6: Refusals and orphans.** In data-plane §7.2's "Nothing on an error" bullet, a comparison in which the spoke refuses a report still deletes the reports whose resources no result names any more, after two looks, since its lists were complete. A comparison that can't read its lists, or whose other writes fail, still deletes nothing.
- [ ] **Step 7: The API servers.**
  - Data-plane §8 says Evidence refuses server-side apply with a clear error. Apply would track every field of a record that can be tens of MiB, so writers create or update it.
  - Data-plane §8 also says the SQL store indexes every label, so a label selector reads only the rows it selects.
  - Decision 0011 gains the apply refusal in one bullet.
- [ ] **Step 8: Hub and spoke.** Architecture §4 and §5, decision 0012 and data-plane §10 say:
  - the controllers only the hub runs (Rule, Playbook, Spoke, the engine and the report builder) live in a package tree of their own, with a role of their own (`manager-hub`);
  - what every mode runs (the OperatorConfig controller and the Collector deployer, since a hub runs collectors too) keeps the manager's role, so a spoke-only manager holds no hub rights;
  - in phase 6 they run as two Deployments, and the hub's own cluster becomes a cluster entry like any other (as Red Hat ACM's `local-cluster`), with labels of its own. Data-plane §10's phase 6 lists both.
- [ ] **Step 9: Check the links, then commit.**

```bash
for f in docs/design/*.md docs/decisions/*.md; do d=$(dirname "$f"); grep -oE '\]\([^)#]+' "$f" | cut -c3- | grep -v '://' | while read -r p; do test -e "$d/$p" || echo "$f: missing $p"; done; done   # no output
git add docs/design docs/decisions
git commit -m "docs: record the owner's review decisions in the design"
```

---

### Task 2: The AgentProfile controller leaves the data plane

**Files:**
- Move: `internal/controller/config/agentprofile_controller.go` and its tests to `internal/agent/profile` (or a sibling package there, `controller`)
- Modify: `internal/setup/setup.go`, `Makefile`, `test/e2e/e2e_test.go`, `config/rbac/role.yaml` (generated), `README.md`

**Interfaces:** The reconciler keeps its type and behaviour; no binary runs it until the triage plane returns, like the ModelConfig controller.

- [ ] **Step 1: Write the failing test.** In `internal/setup`'s tests: a manager set up in every mode runs no AgentProfile controller, and the generated manager role holds no rule on `agentprofiles` beyond reading CRDs. Assert it as the install tests assert the roles today.
- [ ] **Step 2: Change the code.**
  - Move the controller.
  - Add its package to `UNWIRED_PACKAGES`, so its markers make no role.
  - Drop its registration and the manager cache's ConfigMap settings that only its guidance needed (`setup.go` around lines 83-104).
  - Drop phase 1's e2e check that the default AgentProfile is reconciled (`test/e2e/e2e_test.go`, around line 96).
  - The README sentence "With the hub role, the default, it also runs those of `AgentProfile` and `Spoke`" loses AgentProfile.
- [ ] **Step 3: `make manifests`, run the tests, gate and commit.** `feat: leave the AgentProfile controller unwired until the triage plane returns`.

---

### Task 3: The hub's code and role apart

The Collector deployer runs in every mode, since a hub runs collectors too (`setup.go` registers it unconditionally, and the hub install ships Collectors). So the split separates what only the hub runs from what every mode runs. A spoke-only manager then holds no hub rights.

**Files:**
- Create: `internal/controller/hub/config` (the Rule, Playbook and Spoke controllers, their tests, an envtest suite of their own, and the helpers they alone use)
- Keep: `internal/controller/config` for what every mode runs: the OperatorConfig controller, the Collector controller, deployer and scheduler (`collector_*.go`), `status.go`, `messages.go`. Export what the moved controllers need from these helpers.
- Modify:
  - `internal/setup/setup.go`, `internal/setup/mode.go`, `internal/setup/install_test.go`;
  - `Makefile`;
  - `config/rbac/*` (generated) and a new `config/rbac/hub/` holding the generated hub role and its bindings;
  - `config/default/kustomization.yaml`, `test/e2e/config/kustomization.yaml`;
  - `.golangci.yml`, `AGENTS.md`

**Interfaces:**
- Package `internal/controller/hub/config` exports what `internal/setup` uses today: `RuleReconciler`, `PlaybookReconciler`, `SpokeReconciler`, `NewKinds`, `PlanSink`, and the reasons and labels other packages read.
- Two roles:
  - `manager-role` keeps the markers of every manager package outside `internal/controller/hub/...`;
  - `manager-hub` takes the markers of `internal/controller/hub/...`. Its namespaced rules, if any, make a namespaced Role of the same name.
- Bindings: `manager-hub` and its bindings are generated into `config/rbac/hub/`, which `config/default` includes, and so `config/hub`, which builds on it, and `test/e2e/config`, which installs both roles. `config/spoke` includes only `../rbac`.

- [ ] **Step 1: Write the failing tests.** In `install_test.go`:
  - the default, hub and e2e installs bind `manager-role` and `manager-hub`, and the spoke install binds `manager-role` alone;
  - `manager-role` grants nothing on the `fleet` group, on Rules, Playbooks or Spokes beyond reading, or on the reports' writes, while it keeps every rule the Collector deployer and the OperatorConfig controller use;
  - the grants that `TestTheManagersRoleHoldsWhatTheEngineAndTheReportBuilderUse` pins now sit in `manager-hub`.
  
  Find the exact rules in the generated roles before you write the assertions. Update the other install tests that pin `manager-role`.
- [ ] **Step 2: Move the code, split the generation and the bindings.** The hub tree already falls under `hub-imports-no-spoke-code`. Add a rule on `**/internal/controller/config/**` that denies `internal/controller/hub`, so the code every mode runs never reaches into the hub's.
- [ ] **Step 3: `make manifests`, run the tests, gate and commit.** `refactor: keep the hub's controllers and role apart from what every mode runs`.

---

### Task 4: The report kinds become Report and ClusterReport

**Files:**
- Modify:
  - `api/cluster/v1alpha1/report_types.go` and its generated files;
  - `internal/apiserver/cluster/kinds.go` and its tests, `internal/apiserver/openapi` (generated);
  - the API server tests that name the kinds;
  - `internal/controller/hub/reports/*`;
  - `config/apiserver/spoke/roles.yaml`, the generated manager role;
  - `test/e2e/apiservers_test.go`, `test/e2e/reports_test.go`;
  - `README.md`, `AGENTS.md`

**Interfaces:**
- Types `Report`, `ReportList`, `ClusterReport`, `ClusterReportList`.
- Resources `reports` and `clusterreports` in `cluster.vexplain.bedag.ch`.
- `ReportResult`, `ReportScope` and `ReportSummary` keep their names.
- The OpenAPI model names follow the types.

- [ ] **Step 1: Write the failing tests.** The apiserver kind tests and the openapi test expect the new kinds and resources. The install test expects the grants on `reports` and `clusterreports`.
- [ ] **Step 2: Rename.**
  - e2e and docs write `reports.cluster.vexplain.bedag.ch` in kubectl commands.
  - `grep -rn "ResourceReport\|resourcereports" --include=*.go --include=*.yaml --include=*.md . | grep -v -e _parked -e docs/plans -e docs/collectors.md -e docs/remote-spokes.md -e .superpowers` finds nothing afterwards. Plans and the pre-V1 guides are history.
- [ ] **Step 3: Gate and commit.** `feat!: name the report kinds Report and ClusterReport`.

---

### Task 5: Owners find their report by its resource

**Files:**
- Modify: `internal/apiserver/registry/registry.go` and its tests, `internal/apiserver/cluster/kinds.go`, the scheme setup of the cluster group (`internal/apiserver/cluster`), `internal/apiserver/server/server_test.go`

**Interfaces:**
- `registry.Kind` gains an optional `Fields func(runtime.Object) fields.Set`. The store's predicate takes its `GetAttrs` from it, and the kind's field label conversion accepts those fields besides `metadata.name` and `metadata.namespace`.
- Report and ClusterReport set `scope.kind` and `scope.name`.

- [ ] **Step 1: Write the failing tests.**
  - On the in-process spoke server: a list of reports with `--field-selector`-style options `scope.kind=Deployment,scope.name=shop` returns only that report, and so does a watch.
  - An unknown field selector is refused with a BadRequest.
  - `metadata.name` still works.
- [ ] **Step 2: Implement.**
- [ ] **Step 3: Gate and commit.** `feat: select reports by the kind and name of their resource`.

---

### Task 6: Result identity as a checked contract

**Files:**
- Modify:
  - `api/fleet/v1alpha1/result_types.go`, `api/fleet/v1alpha1/evidence_types.go` and their tests;
  - `internal/engine/run.go` and its tests;
  - `internal/apiserver/fleet/kinds.go` and its tests;
  - `internal/controller/hub/reports/compare.go` and its tests;
  - `internal/controller/hub/results.go` if it builds labels;
  - the generated OpenAPI

**Interfaces:**
- In `api/fleet/v1alpha1`:
  - `LabelCluster = "fleet.vexplain.bedag.ch/cluster"`;
  - `func ResultName(playbook string, subject ObjectRef, finding map[string]string, resource ObjectRef) string`, which is the engine's `resultName` moved, the same algorithm, so names stay;
  - `func (r Result) DerivedLabels() map[string]string`, which returns the four labels from its fields.
- The engine sets all four labels from `DerivedLabels`.
- The `cluster` fields of the fleet `ObjectRef` and of Evidence gain the DNS-label pattern that the OperatorConfig's `clusterName` and a Spoke's name already carry (`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`), so a cluster's name is always a label value.

- [ ] **Step 1: Write the failing tests.**
  - The fleet strategy refuses a Result:
    - whose playbook, subject, resource or cluster label is missing or differs from `DerivedLabels`;
    - whose name doesn't have the form `<playbook>-<40 lowercase hex digits>`, its playbook being the Result's own.
  
    The server can't recompute the name's hash: the engine hashes the finding as the rule gave it, before it fits the finding into the Result's bounds, so that two findings that read alike once they fit keep two names. Other labels are allowed. The engine's create, update and adopted update pass, and so do the Results that the tests of `internal/controller/hub`, `internal/controller/hub/reports` and `internal/apiserver/fleet` write, once they carry the derived labels.
  - The engine writes the cluster label.
  - The report builder lists a cluster's Results by `LabelCluster`, in pages of 500, and a Result of another cluster isn't read.
- [ ] **Step 2: Implement.** No migration: Results stored before this change lack the cluster label. The plan's upgrade path is a wiped hub store; say so in the commit message.
- [ ] **Step 3: Gate and commit.** `feat: refuse a Result whose name or labels disagree with its fields`.

---

### Task 7: Explicit outcome mappings

**Files:**
- Modify: `internal/playbook/judge.go` and its tests, `internal/controller/hub/reports/build.go` and its tests

**Interfaces:**
- `internal/playbook`: an unexported `outcome(configv1alpha1.RuleOutcome) fleetv1alpha1.Outcome`.
- `internal/controller/hub/reports`: an unexported `result(fleetv1alpha1.Outcome) clusterv1alpha1.Result`.
- Each is an exhaustive switch, and an unknown value maps to error.

- [ ] **Step 1: Write the failing tests.**
  - Each declared value maps to its word.
  - An unknown value maps to `error`, which a cast would have passed through.
- [ ] **Step 2: Replace `strings.ToLower` and the cast.**
- [ ] **Step 3: Gate and commit.** `fix: map outcome words explicitly, an unknown one to error`.

---

### Task 8: One cluster provider, which also says whether a kind exists

**Files:**
- Create: `internal/controller/hub/clusters` (moved from `internal/controller/hub/reports/clusters.go`, with its tests)
- Modify: `internal/controller/hub/reports/*`, `internal/controller/hub/config/playbook_controller.go` (after Task 3), `internal/setup/setup.go`, `.golangci.yml`

**Interfaces:**
- `clusters.Clusters` with `Clients(ctx) (map[string]client.Client, error)` and `clusters.Local`, moved as they are.
- `func clusters.Kinds(c Clusters) playbook.Kinds`. `Kubernetes(gk)` answers:
  - true if any cluster's RESTMapper maps gk;
  - false if every cluster answers NoMatch;
  - an error if none maps it and one failed.
  
  With one cluster, that is the hub's mapper, as today.
- `internal/setup` builds one `Local` and hands it to the report builder and, through `Kinds`, to the Playbook controller.
- The reports package stops importing `internal/playbook` (a key type of its own replaces `playbook.Ref`) and `internal/settings`. A depguard rule on `**/internal/controller/hub/reports/**` denies `internal/playbook`, `internal/engine`, `internal/settings` and `internal/controller/hub/config`.

- [ ] **Step 1: Write the failing tests.**
  - `Kinds` over two fake clusters: a kind only one serves is true; one no cluster serves is false; none mapping with one discovery failing is an error.
  - The Playbook controller's readiness uses it: a report kind that the hub's cluster doesn't serve but another cluster does leaves the playbook Ready.
- [ ] **Step 2: Move, wire, add the depguard rule.**
- [ ] **Step 3: Gate and commit.** `refactor: reach the hub's clusters through one provider, which also says whether a kind exists`.

---

### Task 9: A refused report no longer stops deletes

**Files:**
- Modify: `internal/controller/hub/reports/compare.go` and `compare_test.go`

**Interfaces:**
- A comparison whose two report lists completed counts as a look for orphans even when the spoke refused a report:
  - it deletes the reports marked by the last look and still without results;
  - it marks the new orphans;
  - it still drops `seen` and returns the refusals.
- A comparison that fails before its lists completed, or whose create, update or delete fails with an error that is not a refusal, keeps today's rule: it deletes nothing and keeps only the marks still without results.

- [ ] **Step 1: Write the failing tests.**
  - With one report refused for good, an orphan goes after two comparisons.
  - A report the plan wants is never deleted.
  - A failed non-refusal write still deletes nothing.
- [ ] **Step 2: Implement.**
- [ ] **Step 3: Gate and commit.** `fix: delete orphan reports even while the spoke refuses another report`.

---

### Task 10: Evidence refuses server-side apply

**Files:**
- Modify: `internal/apiserver/server/server.go` and `server_test.go`

**Interfaces:**
- A filter wraps the API handler (`BuildHandlerChainFunc` around `DefaultBuildHandlerChain`, applied to the inner handler so the request info is set). For a `patch` of `evidences` in either group with content type `application/apply-patch+yaml` (or `+cbor`), it answers HTTP 415 with a Status whose message says that Evidence takes create or update, since apply would track every field of a record that can be tens of MiB.
- Reports and Results still accept apply.

- [ ] **Step 1: Write the failing tests.**
  - On the in-process servers: an apply of Evidence is refused with 415 and that message, in both modes.
  - A merge patch of Evidence passes.
  - An apply of a report passes.
- [ ] **Step 2: Implement.**
- [ ] **Step 3: Gate and commit.** `feat: refuse server-side apply of Evidence`.

---

### Task 11: The SQL store indexes labels

**Files:**
- Modify: `internal/apiserver/sqlstore/sqlstore.go` and its tests, `internal/apiserver/store/storetest/storetest.go`

**Interfaces:**
- The table `labels (resource, namespace, name, key, value)`:
  - primary key (resource, namespace, name, key);
  - an index on (resource, key, value);
  - created and filled from `objects.labels` on open when it is new;
  - written in the same transaction as each create, update and delete.
- `List` turns a selector's `=`, `==`, `in` and `exists` requirements into SQL conditions on that table. It still checks every row it reads with `store.Match`, which also applies `!=`, `notin` and `!` exactly as today.
- Pages, continue tokens and lists at a version behave as before. A page can now fill up, since rows that don't match aren't read.

- [ ] **Step 1: Write the failing tests.**
  - `storetest` gains cases that list with each selector form across several pages and at a version, and compare with `store.Match` over the same objects.
  - A sqlstore test shows that a selector reads only matching rows (count the rows scanned through a test hook, or the data bytes read).
  - Both run on SQLite in `make test` and on PostgreSQL in `make test-postgres`.
- [ ] **Step 2: Implement.**
- [ ] **Step 3: Gate and commit.** `perf: select by label in SQL instead of reading every row`.

---

### Task 12: End to end on kind, and the docs

**Files:**
- Modify: `test/e2e/reports_test.go`, `test/e2e/apiservers_test.go`, `README.md`, `AGENTS.md`

- [ ] **Step 1: Write the specs.**
  - An owner finds the report of `team-a/scanned` with `kubectl get reports.cluster.vexplain.bedag.ch -n team-a --field-selector scope.kind=StatefulSet,scope.name=scanned`.
  - `kubectl apply --server-side` of an Evidence is refused with the apply message.
  - The phase 5 fixture playbook `e2e-reports-clusterroles` gains `match: {clusters: {}}`. Its spec, which expects the ClusterReport of `e2e-reader` on the hub's own cluster `local`, then proves that a playbook that matches clusters covers that cluster.
- [ ] **Step 2: The docs.**
  - **README:** the report kinds and the lookup command; the manager's roles per install; no AgentProfile controller.
  - **AGENTS.md:**
    - layout: `internal/controller/hub/config` and `internal/controller/hub/clusters`, and no spoke package;
    - roles: `manager-role` and `manager-hub`, no spoke role, and `internal/agent/profile` unwired;
    - the depguard rules;
    - the reports bullet: kind names, and the clusters package.
  
  Link check as in Task 1.
- [ ] **Step 3: Run `make test-e2e`.** Every spec passes, none is skipped, and no restart of the manager or either API server. Then gate and commit: `test: find a report by its resource, refuse apply of Evidence, and match the hub's own cluster on kind`.
