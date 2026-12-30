# The versions of the APIs: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** whoever writes a rule, a playbook or a collector can tell from its version what stays, and an install upgrades
its hub first and each other cluster when it suits, with a way back.

**Architecture:** the kinds that work without the agent are served as `v1beta1` beside `v1alpha1`, over the same
objects: by a second version in their CRDs, and by the two API servers from the same storages. The collector API becomes
`v1beta1`, and a collector answers under `v1alpha2` too. The six evidence types of the data plane get names that count
schemas, and the hub reads the former names of a cluster that isn't upgraded yet. Three checks get stricter before the
promise starts.

**Tech stack:** Go, a kustomize patch over controller-gen's CRDs, `k8s.io/apiserver` v0.37, gRPC, CEL, testify, and the
e2e suite with Ginkgo on two kind clusters. No new dependency, kind, role, table or webhook.

**Spec:** [the versions of the APIs](../design/api-versions.md), agreed by the owner on 2026-12-30, with decisions
[0049](../decisions/0049-beta-is-what-works-without-the-agent.md) and
[0050](../decisions/0050-a-types-version-counts-its-schemas.md).

## The pull requests

| # | Branch | What it brings | What it costs at an upgrade |
|---|---|---|---|
| 1 | `docs/api-versions` | The design, both decisions and this plan | Nothing |
| 2 | `feat/beta-kinds` | The beta kinds in both versions. The samples, the guides, the install's own manifests and the dashboards say `v1beta1` | The CRDs are applied first, or the one-file install twice, as at a first install. An overlay whose patches name the install's own objects says `v1beta1` too. Import the dashboards |
| 3 | `feat/collector-api-v1beta1` | The collector API as `v1beta1`, and collectors that answer under both names | A collector of one's own is built with the new SDK and rolled out first |
| 4 | `feat/stricter-checks` | The date of a record and of a sign of life, the time of an operation, the maximum age that an admin sets, a type's fields while a cluster is behind, the labels of a Job | A `spec.produces` that is longer than the age that the collector declares makes the Collector not Ready. A label on a Job's pod template alone names no owner any more |
| 5 | `feat/evidence-types-v1` | The names of the six types, the hub's reading of the former ones, cases that wait while every image is scanned again, the corrected descriptions, the upgrade notes | Rules, playbooks, roles and conditions name the new types, and the new dashboards come with the hub. Every image is scanned again, and its findings are gone from the reports until then |
| 6 | `test/version-skew` | The e2e suite against a cluster of an earlier checkout, and an upgrade tried on kind | Nothing |

- **They come in this order,** each branched from the one before, which is its base until that one is merged. After each
  of them, `main` is fit to install.
- **The owner is asked to merge 2 to 6 once the trial of task 17 has passed** on the last of them. What the trial finds
  is corrected in the pull request that it belongs to. The first one can be merged before.
- **Nothing else is built meanwhile.** The pull request that corrects the architecture documents starts from the `main`
  after this one.

**The documents that change,** for whoever writes documentation at the same time:

- PR 1: `docs/design/` `api-versions.md` (new), `architecture.md`, `list-bound.md` and `fleet-view.md`; decisions 0043,
  0049, 0050 and their list; pointers in `README.md` and `AGENTS.md`.
- PR 2 to 5: `docs/` `upgrading.md` (new), `collectors.md`, `dashboards.md`, `fleet-view.md`, `remote-spokes.md` and
  `triage.md`; `docs/design/` `casework-after-trial.md`, `collector-api.md`, `dashboards.md`, `data-plane.md`,
  `fleet-view.md`, `needs-action.md`, `remote-spokes.md`, `soc-casework.md` and `triage-plane.md`; `README.md`,
  `AGENTS.md`, `GLOSSARY.md`, `templates/collector/README.md`, `hack/list-bound/README.md`. In most of them only names
  change.
- Plans, measurements and `_parked` stay as they are.

## Where the plan is more exact than the design

- **`v1beta1` has no Go package** **[call]**. Both versions have one schema, so the CRDs get their second version from a
  kustomize patch that copies the first, and the API servers register the Go types of `v1alpha1` under both. Tests that
  read `config/crd/bases`, as envtest does, see `v1alpha1` alone. The e2e suite applies `config/crd`, with both.
- **The install's own manifests say `v1beta1`** **[call]**, since people copy from them. `kubectl` can't create an
  object in a version whose CRD the same file brings, so a one-file install, `make deploy` too, reports `no matches for
  kind` at its first run, and the second one succeeds. The e2e suite and the upgrade notes apply the CRDs first.
- **The date of a record is checked beside `Checker.Check`,** in a function of its own **[call]**. The SDK's server ends
  the whole stream when its checker refuses a record, while vexplain refuses that record alone. The conformance kit
  checks the date too, so an author learns of it before an install does.
- **For the two thirds, the age counts that the collector declares** **[call]**. An admin may still set a shorter one in
  `spec.produces`: an answer that comes too late is then out of date, which passes nothing.
- **Of the schemas that a type's clusters declare, the one counts that holds all that the others do** **[call]**, their
  texts aside. Without one, or when a cluster declares none, the type reads untyped, as today.
- **A playbook whose findings have a former name says which name it is now** **[call]**.
- **In a heartbeat, only the types that a collector produces are read under their new names.** A collector of one's own
  that takes one of the six types as an input, or answers with one on the hub, names the new one, and goes together with
  the hub.
- **What a Spoke shows of its collectors goes on by the cluster's clock** **[call]**. With a clock that is ahead, a
  collector that is gone can read as available there while its evidence is already out of date.
- **The hub's manager is stopped before the new rules come** **[call]**, or it would judge them with the old program and
  write every result twice. The upgrade notes say so.
- **What was tried:** tasks 1 to 3, 5 to 13 and 16 were written once in a throwaway copy of `main` (a33a0d01) on
  2026-12-30. The tests named there pass, and the two scripts are the ones that ran. The spec of task 16 passes against
  `main`'s own cluster: it is what led to the hand-over of task 12. The images of its older cluster were built, and the
  suite didn't run against them. The commands of the notes (task 15) ran against test API servers. The descriptions
  (tasks 4 and 14), the edits by hand and the samples' namespace of task 3, and the upgrade of a hub with data (17)
  weren't tried.

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or pull
  requests. Descriptions are short, with the upgrade's cost of the table above.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit.
- CI runs the e2e suite on every pull request. On the builder's machine it runs at the end of PR 5 and in PR 6, on kind
  clusters of its own: `make test-e2e KIND_CLUSTER=api-versions E2E_KUBECONFIG="$PWD/bin/api-versions.kubeconfig"`, then
  `make cleanup-test-e2e` with the same variables. Never while another session's suite runs: they share the registry on
  `127.0.0.1:5001`.
- kind only, with a kubeconfig of its own; never another cluster, and no live access.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data: no name or figure of a real platform goes into a commit, a guide or a pull request.
- Syft stays at v1.55.0 in these pull requests, in the scanner's image and in the modules. A decision counts while the
  hash over its case's records stands, and an SBOM names the Syft that made it: with another one, every decision would
  have to be made again.
- Nothing may move an outcome towards a pass: a record, a type or a collector that the hub can't place holds findings
  open.
- What stays `v1alpha1`: AgentProfile, ModelConfig, MCPServer, LedgerEntry, CollectorHeartbeat, Investigation,
  Assessment, Verdict, the type `ch.bedag.vexplain.triage.v1alpha1`, what is stored, and what vexplain's own programs
  ask for.

## Review focus

What people will do that the design doesn't spell out, most likely first, and the test that holds it:

1. **A cluster stays behind for weeks.** Its evidence goes on being judged, no rule stops compiling, and nothing is lost
   on the day it follows: `TestAClusterBehindTheHub`, `TestACopyUnderTheFormerNameIsReplaced` and the three tests
   of a change of names (task 12), `TestATypeStaysTypedWhileAClusterIsBehind` (task 9), and the e2e spec of task 16.
2. **A rule, a playbook or a role in somebody's Git still names a former type.** The playbook isn't Ready and names the
   new type, and nothing passes: the case `a findings type by its former name` (task 12), and the existing tests of
   `unfedRules`.
3. **An object is written in one version and read, patched, applied or watched in the other:**
   `TestAKindOfBothVersionsIsOneObject` and `TestAReportIsAppliedInEitherVersion` (task 1).
4. **A collector of one's own isn't rebuilt.** Its Collector says what to do, and not that the collector is failing: the
   spec on `UnsupportedAPIVersion` (task 6).
5. **A clock is wrong,** the collector's or the whole cluster's: `TestARecordFromTheFutureIsRefusedAndItsOldRecordGoes`,
   `TestARecordFromTheFutureIsNotCurrent` and `TestARenewalDatedAheadCountsFromNow` (task 7).

## The files

| File | Responsible for | Tasks |
|---|---|---|
| `internal/apiserver/registry/registry.go` | Which kinds are beta, and their second version in the scheme and in the served group | 1 |
| `internal/apiserver/cluster/kinds.go`, `internal/apiserver/fleet/kinds.go` | Marking the beta kinds; `v1beta1` first in each group | 1 |
| `internal/apiserver/storage/storage.go` | An answer names the version that was asked for | 1 |
| `config/crd/kustomization.yaml`, `config/apiserver/{hub,spoke}/apiservice.yaml` | The second version in an install | 2 |
| `internal/setup/apiservers.go` | The authority in both APIServices | 2 |
| `sdk/proto/vexplain/collector/v1beta1/`, `sdk/api/collector/v1beta1/` | The collector API | 5 |
| `sdk/collector/former.go`, new | A collector's answers under the former name | 5 |
| `internal/controller/config/collector_controller.go`, `collector_answers.go` | What a Collector says of an old collector and of a longer age | 6, 8 |
| `sdk/evidence/evidence.go`, `sdk/collector/check.go` | How far ahead a record may be dated; the two thirds | 7, 8 |
| `internal/playbook/judge.go` | When a record is current, for every reader of the hub's records | 7 |
| `internal/catalog/catalog.go` | Until when a sign of life counts; which declared schema types a rule's inputs | 7, 9 |
| `collectors/workloads/internal/presence/build.go` | Whose labels a Job has | 10 |
| `internal/evidenceschema/former.go`, new | The former and the new names of the six types | 11, 12 |
| `internal/controller/hub/copier/copier.go`, `internal/controller/hub/heartbeats/heartbeats.go` | Reading a cluster under the new names | 12 |
| `internal/controller/hub/operations/ask.go`, `upkeep.go` | Which answers count | 13 |
| `internal/controller/hub/triage/investigation.go` | When a queued case is settled, and an Investigation complete | 13 |
| `test/e2e/remote_test.go`, `Makefile` | The suite against an earlier checkout | 16 |

---

## PR 2: `feat/beta-kinds`

### Task 1: the API servers serve both versions

**Files:** modify `internal/apiserver/registry/registry.go`, `internal/apiserver/cluster/kinds.go`,
`internal/apiserver/fleet/kinds.go`, `internal/apiserver/storage/storage.go` (`decode`); test
`internal/apiserver/server/versions_test.go` (new), `internal/apiserver/server/server_test.go`,
`internal/apiserver/registry/registry_test.go`.

**Interfaces:** produces

- `const BetaVersion = "v1beta1"` in `registry`;
- `Kind.Beta bool`: vexplain promises the kind, so `BetaVersion` serves it too;
- `func AddBetaKinds(scheme *runtime.Scheme, group string, kinds []Kind) schema.GroupVersion`: registers the Go types
  that the beta kinds have at the stored version at `BetaVersion` too, with `metav1.AddToGroupVersion` and
  `AddInternalKinds`, and returns that group version.

- [ ] **Step 1: write the tests,** the first and the last for both `modes` of `server_test.go`:
  - `TestAKindOfBothVersionsIsOneObject`: create an evidence with the typed client; open a watch in `v1beta1`;
    merge-patch `{"data":{"b":2}}` in `v1beta1`; get and list it in both versions with a dynamic client. Every answer
    names the version that was asked for, the list and the watch's two events included. The two objects are equal but
    for `apiVersion`, and hold `{"a":1,"b":2}`.
  - `TestAReportIsAppliedInEitherVersion`: a ResourceReport takes a server-side apply of another annotation in
    `v1alpha1`, then in `v1beta1`, then in `v1alpha1`, by one field manager. Each succeeds, and the report keeps its
    uid. The other kinds keep no managed fields.
  - `TestEachGroupPrefersItsBeta`: discovery gives each of the two groups two versions, `v1beta1` preferred.
- [ ] **Step 2: extend the tests that there are.** `TestTheSpokeServesTheClusterGroup` requires the same three resources
  in both versions. `TestTheHubServesTheFleetGroup` requires `hubevidences`, `results` and `evidencerows` in `v1beta1`,
  and neither `ledgerentries` nor `collectorheartbeats`. `TestTheServerServesItsOpenAPI` reads
  `/openapi/v3/apis/cluster.vexplain.bedag.ch/<version>` for both. `TestInstallRegistersTheExternalAndTheInternalKinds`
  expects the beta kinds at `v1beta1` too.
- [ ] **Step 3:** `go test ./internal/apiserver/server/ -run 'BothVersions|EitherVersion|PrefersItsBeta'`. Expected:
  FAIL, `the server could not find the requested resource`.
- [ ] **Step 4: write the code.**
  - `Beta: true` on spokeevidences, resourcereports and clusterresourcereports, and on hubevidences and results.
  - Each `Install` calls `beta := registry.AddBetaKinds(...)` and ends with
    `scheme.SetVersionPriority(beta, v1alpha1.SchemeGroupVersion)`. The fleet group adds `EvidenceRow` and its list to
    `beta` by hand, with the field labels' conversion for both versions, since rows aren't among its `Kinds`.
  - `APIGroupInfo` puts a clone of its storages, without the kinds that aren't beta, under
    `info.VersionedResourcesStorageMap[BetaVersion]` when that leaves a kind.
  - `decode` ends with `into.GetObjectKind().SetGroupVersionKind(schema.GroupVersionKind{})`: the stored bytes name
    `v1alpha1`, and the encoder fills an empty one with the version that was asked for.
- [ ] **Step 5:** `go test ./internal/apiserver/...`. Expected: PASS.
- [ ] **Step 6: commit** `feat: serve the beta kinds of the API servers as v1beta1 too`.

### Task 2: the install serves both versions

**Files:** modify `config/crd/kustomization.yaml`, `config/apiserver/hub/apiservice.yaml`,
`config/apiserver/spoke/apiservice.yaml`, `internal/setup/apiservers.go`, the RBAC markers there and in
`internal/controller/hub/doc.go`, `Makefile` (`undeploy`); generated `config/rbac/role.yaml` and
`config/rbac/hub/role.yaml`; test `internal/setup/apiservers_test.go`, `internal/setup/install_test.go`; texts
`docs/remote-spokes.md` ("Uninstalling"), `README.md`, `AGENTS.md`, `hack/list-bound/README.md`; e2e
`test/e2e/apiservers_test.go`, `test/e2e/remote_test.go`.

**Interfaces:** `setup.APIServer` becomes `struct{ Service, Group string }`, with
`func (s APIServer) APIServices() []string`, which gives `v1alpha1.<group>` and `v1beta1.<group>`.

- [ ] **Step 1: write the test** `TestTheKindsThatVexplainPromisesHaveTwoVersions` in `install_test.go`. Of each CRD in
  the rendered default install, the versions are `v1alpha1`, `v1beta1` for Rule, Playbook, Collector,
  CollectorRuntimeConfig, OperatorConfig and Spoke, and `v1alpha1` alone for AgentProfile, ModelConfig, MCPServer,
  Investigation, Assessment and Verdict. Every version is served, `v1alpha1` alone is stored, and but for `name` and
  `storage` the two are equal.
- [ ] **Step 2: adapt the tests** of the APIServices: two for each group, with the same Service, `groupPriorityMinimum`
  1000 and `versionPriority` 15; the bundle in both, and nothing written while both hold it; each manager's role names
  its own two.
- [ ] **Step 3:** `go test ./internal/setup/`. Expected: FAIL.
- [ ] **Step 4: write the manifests.** The patch in `config/crd/kustomization.yaml`:

  ```yaml
  # These kinds are served as v1beta1 too, with the same schema.
  - target:
      kind: CustomResourceDefinition
      name: (rules|playbooks|collectors|collectorruntimeconfigs|operatorconfigs|spokes)\.config\.vexplain\.bedag\.ch
    patch: |-
      - {op: copy, from: /spec/versions/0, path: /spec/versions/1}
      - {op: replace, path: /spec/versions/1/name, value: v1beta1}
      - {op: replace, path: /spec/versions/1/storage, value: false}
  ```

- [ ] **Step 5: write the code.** `ensureAPIServer` sets the bundle of each of `APIServices()` and joins the errors, so
  that one missing APIService doesn't keep the other from its bundle.
- [ ] **Step 6: change every place that names an APIService:** `undeploy` deletes four; "Uninstalling" in
  `docs/remote-spokes.md`, twice; what the roles hold in `README.md` and `AGENTS.md`; the list-bound trial, which has to
  patch and await both; the e2e suite, which awaits both. In `AGENTS.md`, "API groups" also says that a beta kind's
  second version is made in `config/crd/kustomization.yaml` and by `Kind.Beta`, with no Go package.
- [ ] **Step 7:** `make manifests generate && go test ./internal/setup/ && go vet -tags e2e ./test/e2e/`. Expected:
  PASS.
- [ ] **Step 8: commit** `feat: serve the beta kinds of the configuration as v1beta1 too`.

### Task 3: what people read says `v1beta1`

**Files:** the eight samples of the beta kinds in `config/samples`, every manifest of a beta kind in `config`,
`templates`, `test` and the documents, `config/grafana/*.json`; test `hack/dashboards_test.go`,
`internal/playbook/containercves_test.go`, `test/e2e/`.

- [ ] **Step 1: write the test** `TestEveryRequestNamesTheBetaVersion` in `hack/dashboards_test.go`: the path of each of
  `hubRequests` begins with `/apis/fleet.vexplain.bedag.ch/v1beta1/`. `go test ./hack/ -run NamesTheBetaVersion`.
  Expected: FAIL.
- [ ] **Step 2: run this script** from the repository's root, in bash:

  ```bash
  set -e
  for k in collector collector_scanner collectorruntimeconfig operatorconfig playbook playbook_instructions rule spoke; do
    git mv config/samples/config_v1alpha1_$k.yaml config/samples/config_v1beta1_$k.yaml
  done
  others=(':(exclude)docs/plans' ':(exclude)docs/measurements' ':(exclude)_parked' ':(exclude)api' ':(exclude)config/crd'
    ':(exclude)docs/design/api-versions.md' ':(exclude)docs/decisions')
  git grep -lE 'config_v1alpha1_(collector|collectorruntimeconfig|operatorconfig|playbook|rule|spoke)' \
    -- "${others[@]}" ':(exclude)internal/apiserver/openapi' |
    xargs perl -pi -e 's/config_v1alpha1_(collector_scanner|collectorruntimeconfig|collector|operatorconfig|playbook_instructions|playbook|rule|spoke)\.yaml/config_v1beta1_$1.yaml/g'
  git grep -lE '(config|cluster|fleet)\.vexplain\.bedag\.ch/v1alpha1' -- '*.yaml' '*.md' "${others[@]}" |
    xargs perl -0pi -e 's#((?:config|cluster|fleet)\.vexplain\.bedag\.ch)/v1alpha1(\s*\n(?:\s*\#[^\n]*\n)*\s*kind:\s*(?:Rule|Playbook|Collector|CollectorRuntimeConfig|OperatorConfig|Spoke|SpokeEvidence|ResourceReport|ClusterResourceReport|HubEvidence|Result|EvidenceRow)\b)#$1/v1beta1$2#g'
  git grep -lE 'fleet\.vexplain\.bedag\.ch/v1alpha1/' -- config/grafana docs hack "${others[@]}" |
    xargs perl -pi -e 's#fleet\.vexplain\.bedag\.ch/v1alpha1/#fleet.vexplain.bedag.ch/v1beta1/#g'
  ```

- [ ] **Step 3: change by hand what the script can't tell:** the prefix of the samples in
  `internal/playbook/containercves_test.go`; the prose above the sample in `docs/collectors.md` ("The Collector
  resource"); a comment in `docs/design/data-plane.md` section 2; the versions that `test/e2e/apiservers_test.go`,
  `e2e_test.go` and `dashboards_test.go` name for kubectl and the dashboards' requests.
- [ ] **Step 4: look through what is left:**
  `git grep -nE 'vexplain\.bedag\.ch/v1alpha1' -- config docs templates test`. Expected: only the kinds that stay
  `v1alpha1`, and the design that speaks of both.
- [ ] **Step 5:** `go test ./hack/ ./internal/playbook/ ./internal/setup/ ./internal/engine/ ./internal/agent/check/`.
  Expected: PASS. Then `bin/kustomize build` of `config/default`, `config/hub`, `config/spoke`, `config/samples`,
  `test/e2e/config`, `test/e2e/config/triage` and `test/e2e/config-b`. Expected: each renders. A patch that names an
  object of the install in another version fails with "no matches for Id".
- [ ] **Step 6: commit** `docs: write v1beta1 in the samples, the manifests, the guides and the dashboards`.
- [ ] **Step 7: correct a fault of the samples,** as a commit of its own. The playbook's instructions, the model's
  Secret and the Investigation name `vexplain-system`, while the default hub reads the first two in `vexplain-hub`
  alone. Change the three samples, the command in the Investigation's comment too. Two specs of
  `internal/controller/config` expect `vexplain-hub` first, and fail:
  `accepts the sample and its Secret, which go together` and
  `names, in its triage section, the ConfigMap of the instructions that the samples hold`. The first one then sets the
  suite's own namespace before its dry run, as the second one does.
- [ ] **Step 8: commit** `fix: put the agent's samples where the default hub reads them`.

### Task 4: what the kinds' descriptions promise

**Files:** modify the Go types below, and what is generated from them; `README.md` ("Status").

- [ ] **Step 1: change the descriptions.**

  | Field | Its description after the change |
  |---|---|
  | Playbook, `match.clusters` | clusters selects clusters by the labels of their Spokes. The hub's own cluster has a Spoke like any other. |
  | Playbook, `triage` | Today's, and: It is a preview, which may change with any release. |
  | OperatorConfig, `agent` | Today's, and the same sentence. |
  | Rule, `outcome` and `properties` | Today's, before `Deprecated:`, and: The promise of a beta version leaves it out, and it goes with the next one. |
  | `RuleOutcome` | Without "Open enum; more values may follow." |
  | ResourceReport and ClusterResourceReport, `timestamp` | timestamp is when the result last changed. |
  | EvidenceRow, `state` | Today's, and: More values may follow. |
  | `PropertyReason` in `api/fleet/v1alpha1/result_types.go`, and the list of reasons in `docs/collectors.md` | More reasons may follow. |

- [ ] **Step 2: say it to people.** `README.md`, "Status", gets: "The kinds that work without the agent are beta,
  `v1beta1`. The agent and its kinds are a preview, `v1alpha1`
  ([what vexplain promises](docs/design/api-versions.md#4-what-vexplain-promises))."
- [ ] **Step 3:** `make manifests generate && make lint`, then
  `go test ./api/... ./internal/setup/ ./internal/apiserver/...`. Expected: PASS, and `git status` shows the CRDs and
  the OpenAPI changed.
- [ ] **Step 4: commit** `docs: say what the beta kinds promise`.

---

## PR 3: `feat/collector-api-v1beta1`

### Task 5: the collector API is `v1beta1`, and a collector answers under both names

**Files:** move `sdk/proto/vexplain/collector/v1alpha2` and `sdk/api/collector/v1alpha2/collector_test.go` to `v1beta1`;
regenerate `sdk/api`; create `sdk/collector/former.go`, `sdk/collector/former_test.go`; modify
`sdk/collector/identity.go`, `server.go` (`startGRPC`), `health.go` (`apiServices`), and the import in 64 Go files;
texts `README.md`, `docs/collectors.md`, `docs/design/collector-api.md`, `sdk/conformance/conformance.go`,
`templates/collector/README.md`.

**Interfaces:** produces `collector.APIVersion = "v1beta1"` and, unexported, `formerAPIVersion = "v1alpha2"`,
`func (s *server) registerFormer(to grpc.ServiceRegistrar)` and `func formerName(service string) string`. Every import
alias `collectorv1alpha2` becomes `collectorv1beta1`.

- [ ] **Step 1: move and rename,** then `make proto`. In Go files, `collectorv1alpha2`, `collector/v1alpha2` and
  `vexplain.collector.v1alpha2` become their `v1beta1`. The plain `v1alpha2` changes too in `sdk/collector`,
  `sdk/conformance`, `sdk/cmd`, `internal/controller/config` and `internal/collectorclient`: `GetInfo` gives two
  versions now, and `pool_test.go` asks for one. The Gateway API's own `v1alpha2` in
  `collectors/network-reach/internal/exposure` stays, and so does the version of a record's type in
  `templates/collector/collector.go`.
- [ ] **Step 2: write the test** `TestACollectorAnswersUnderTheFormerNamesToo`: a collector that the SDK serves answers
  `GetInfo` under `/vexplain.collector.v1alpha2.Identity/GetInfo` and under the name of `v1beta1`, each time with both
  names in `api_versions`; and `vexplain_collector_requests_total` counts both calls.
- [ ] **Step 3:** `go test ./sdk/collector/ -run FormerNames`. Expected: FAIL with `Unimplemented`.
- [ ] **Step 4: write the code.** The messages are the same on the wire, so `registerFormer` copies the two
  `ServiceDesc`s, changes their `ServiceName` with `formerName`, and registers the same implementations. `GetInfo` gives
  `[]string{APIVersion, formerAPIVersion}`. The metric's list of services gets both names.
- [ ] **Step 5: change the texts.** The proto's header says, in place of "v1alpha2 makes no compatibility promise. …":
  "This version is beta: within it no field goes or changes its meaning, and an enum may get more values." Each of its
  five enums says "More values may follow.", and Role, KindScope and When also: "vexplain refuses a collector that
  declares one that it doesn't know." `docs/collectors.md` ("The collector API", "The conformance kit") and
  `docs/design/collector-api.md` (sections 5, 14 and 18) say the same.
- [ ] **Step 6:** `make proto-check && go test ./sdk/... ./internal/collectorclient/ ./internal/collector/...`, then the
  `cmd` tests of every collector and `templates/collector`. Expected: PASS.
- [ ] **Step 7: commit** `feat: make the collector API v1beta1, and answer under v1alpha2 too`.

### Task 6: a collector that knows only the former name

**Files:** modify `internal/controller/config/collector_controller.go` (`ask`); test `collector_controller_test.go`,
`collector_fixtures_test.go`; text `docs/collectors.md` (the reasons of a Collector).

- [ ] **Step 1: write the spec.** `fakeCollector` gets `unknown bool`, with which it registers no service.
  `It("is UnsupportedAPIVersion for a collector that serves the API under another version's name alone")`: Ready is
  False with `UnsupportedAPIVersion`, the message contains `doesn't speak v1beta1 of the collector API`, the Collector
  is Stalled, and `status.capabilities` is absent.
- [ ] **Step 2:** `go test ./internal/controller/config/ -run TestControllers -ginkgo.focus "another version's name"`.
  Expected: FAIL, the reason is that of an unreachable collector.
- [ ] **Step 3: write the code:** where `ask` got an error from `GetInfo`, and before it counts as unreachable, the code
  `codes.Unimplemented` refuses with `ReasonUnsupportedAPIVersion` and the message "The collector doesn't speak %s of
  the collector API, which this operator speaks. Build it with an SDK of that version." The import
  `google.golang.org/grpc/status` is shadowed there by a variable `status`: rename the variable.
- [ ] **Step 4:** the whole suite of the package. Expected: PASS.
- [ ] **Step 5: commit** `feat: say when a collector is too old for the operator`.

---

## PR 4: `feat/stricter-checks`

### Task 7: a record from the future

**Files:** modify `sdk/evidence/evidence.go`, `sdk/collector/check.go`, `sdk/conformance/conformance.go` (`refusal`),
`internal/collector/streams/stream.go` (`put`), `internal/controller/hub/operations/answer.go` (`check`) and `ask.go`
(`fresh`), `internal/playbook/judge.go` (`Current`, `fresh`) and `findings.go` (`staleness`),
`internal/controller/hub/hub.go` (`renews`), `internal/catalog/catalog.go` (`Put`); test beside each; texts
`docs/collectors.md` (`time`, and `Malformed` in the table of refusals), `docs/design/collector-api.md` sections 6 and
10 ("Current"), `docs/design/data-plane.md` section 3 (what counts as missing), `docs/remote-spokes.md`.

**Interfaces:** produces `evidence.MaxAhead = 5 * time.Minute` and `func CheckTime(r Record, now time.Time) error` in
`sdk/collector`, whose error is a `*Refusal` with `ReasonMalformed`.

- [ ] **Step 1: write the tests.**
  - `TestARecordFromTheFutureIsRefused` (`sdk/collector`): 5 minutes ahead passes, a second more is `Malformed`.
  - `TestARecordFromTheFutureIsRefusedAndItsOldRecordGoes` (`streams`): of two records that the store holds, one is sent
    again an hour ahead and the other 4 minutes ahead. The first is gone from the store and counted as refused, with
    `future` in its message, and the second is written.
  - `TestARefusedRecordRefusesTheWholeAnswer` (`operations`) gets the case `from the future`, and the conformance kit's
    table of breaks the case `a record from the future`.
  - `TestARecordFromTheFutureIsNotCurrent` (`internal/playbook`): with a maximum age, an hour ahead isn't current and 4
    minutes are; without a maximum age, an hour ahead is.
  - `TestAFindingsSourceDatedAhead` (`internal/playbook`): the findings' record is an hour ahead. The subject's own
    result is an error, "the findings source … is stale: its newest record is dated ahead, at <its time>", and the
    judgement comes again after 55 minutes.
  - `TestARenewalDatedAheadCountsFromNow` (`internal/catalog`): a heartbeat that is dated a day ahead is fresh for the
    grace from when `Put` gets it, not a second longer. The same renewal once more changes nothing, neither a second
    later nor when the clock has passed its date. The next renewal makes it fresh again.
  - `TestARenewalQueuesNoRun` (`internal/controller/hub`) gets the case `a later time of a record from the future`,
    which queues a run.
- [ ] **Step 2:** `go test` those packages. Expected: FAIL.
- [ ] **Step 3: write the code.** `put` and `check` refuse by `cmp.Or(checker.Check(r), collector.CheckTime(r, now))`,
  with the clock of their options. For a record of a type with a maximum age whose time lies after
  `now.Add(evidence.MaxAhead)`, `Current` returns `false` and the time from which it counts, which is the judgement's
  next expiry. `fresh` in `ask.go` and `renews` work the age out by themselves today: both call `playbook.Current`, as
  the other readers do, so that a record is out of date for all of them alike.
  `Put` counts a renewal that is dated ahead from when it first hears of it, and keeps the date that it gave: an
  informer tells every heartbeat again once it lists anew, and a collector that is gone must not come back by that. It
  compares with the kept date before it looks at the clock, which may have passed that date by then. The built-in types
  have no maximum age, so their evidence counts by this alone.
- [ ] **Step 4:** `TestAReconnectWritesNothingThatDidntChange` steps its clock by an hour, since it reconnects with
  records of an hour later.
- [ ] **Step 5: write the texts.** `docs/remote-spokes.md`, among what a cluster needs: "**Clocks in step,** as NTP
  keeps them. A cluster dates its evidence and its collectors' signs of life with its own clock, and the hub reads them
  by its own. With a clock that is behind, evidence reads as out of date. With one that is ahead, evidence that has a
  maximum age counts for longer than it should, by as much as the clock is wrong. For as long, the Spoke shows a
  collector that is gone as available, and `VexplainOutOfDate` waits."
- [ ] **Step 6: run them again.** Expected: PASS.
- [ ] **Step 7: commit** `feat: refuse evidence that is dated ahead`.

### Task 8: ages that hold

**Files:** modify `sdk/collector/check.go` (`checkOperations`), `internal/controller/config/collector_answers.go`
(`checkProduces`); test `sdk/collector/check_test.go`, `collector_controller_test.go`; texts `docs/collectors.md`
("Operations", "Limits" and `spec.produces`), `docs/design/collector-api.md` sections 5 and 8, the descriptions of
`maxAgeSeconds` in `api/config/v1alpha1/collector_types.go` and of `ReasonProducesInvalid` in `common_types.go`.

- [ ] **Step 1: write the tests.** `TestCheckCapabilitiesRefuses` gets two cases with `two thirds` in the error: a
  timeout of 10 minutes and a second with a maximum age of 15 minutes, and no timeout with one of 10 minutes.
  `TestAnOverrideOfAMaxAge` gets a type that the collector declares for 3600 seconds: 3601 in `spec.produces` is
  `ProducesInvalid` and names the type, 3600 is fine.
- [ ] **Step 2:** `go test ./sdk/collector/ -run CheckCapabilities` and
  `go test ./internal/controller/config/ -run TestAnOverride`. Expected: FAIL.
- [ ] **Step 3: write the code.** An operation is refused when its timeout, 600 seconds without one, is more than two
  thirds of the maximum age of a type that it produces. `checkProduces` collects the types whose age is longer than
  declared, as it does the unknown ones, and refuses them: "spec.produces sets the maxAge of %s longer than the
  collector declares. It may only shorten it, or evidence would count for longer than its collector stands for." A type
  without a declared age takes any.
- [ ] **Step 4:** `make manifests generate`, and both packages. Expected: PASS.
- [ ] **Step 5: commit** `feat: let nobody lengthen how long evidence counts`.

### Task 9: a type stays typed while a cluster is behind

**Files:** modify `internal/catalog/catalog.go` (`entryOf`; `same` and `sameJSON` go); test
`internal/catalog/catalog_test.go`; texts `docs/collectors.md` ("One name's Collectors may declare a type differently"),
`docs/design/collector-api.md` section 11, `docs/design/fleet-view.md` section 9 (item 5), `docs/design/data-plane.md`
section 3 (what types a rule), `docs/design/casework-after-trial.md` (the reason beside `updateTarget`).

**Interfaces:** produces, unexported, `func widest(decls []declared[records.DeclaredType]) string`, the schema that
holds all that each other one does, and `func holds(wide, narrow any) bool`.

- [ ] **Step 1: write the tests.**
  - `TestATypeStaysTypedWhileAClusterIsBehind`, with either of the two clusters behind: the newer schema has another
    `$id`, another description, a title and one more field. The type has the newer schema, the union of the subjects and
    the shorter age. When the cluster follows, `Put` returns no change and the generation stays.
  - `TestATypeOfDifferentSchemasReadsUntyped`: a field of each; another type of one field; a cluster without a schema.
    These two take the place of `TestAProducersVersionSkewReadsUntyped`, which asks for the opposite.
  - `TestARuleOutlivesAClusterBehind`: exposure's schema from one cluster, and from the other the same with another
    `$id`. A rule with
    `propertiesExpression: "{'reach': exposure.internalReach, 'policy': 'not-exposed'}"` compiles, and one that says
    `internalReech` doesn't.
  - `TestATypeWithholdsWhatAnyDeclarationMarks`: the type is now typed by the schema with the mark.
- [ ] **Step 2:** `go test ./internal/catalog/`. Expected: FAIL. The rule gives
  `expected type 'dyn' but found 'string'`, as it would on a hub that is upgraded before its clusters. So this comes
  before task 10, which changes a text in presence's schema.
- [ ] **Step 3: write the code.** `holds`: an object holds another when it has each of its members and holds their
  values, a list when it holds each of the other's values in any order, and anything else when both are equal. A string
  under `$id`, `$comment`, `title` or `description` doesn't count. `entryOf` types by `widest(decls)`, and leaves the
  type untyped when it gives none or one declaration has no schema.
- [ ] **Step 4:** `go test ./internal/catalog/ ./internal/playbook/ ./internal/controller/hub/...`. Expected: PASS.
- [ ] **Step 5: commit** `feat: keep a type's fields for the rules while a cluster is behind`.

### Task 10: a Job's labels are its own

**Files:** modify `collectors/workloads/internal/presence/build.go` (`labelledKinds`); test `build_test.go`; texts: the
descriptions of `labels` in presence's schema and in `sdk/evidence/presence.go`, and of `workloadLabels` in
`api/config/v1alpha1/operatorconfig_types.go`, which name "a Job" beside "a CronJob".

- [ ] **Step 1: write the test** `TestAJobsLabelsAreItsOwnObjects`: a Job with `app.kubernetes.io/part-of: shop` whose
  pod says `template` and has another allowed label. The record's workload has the Job's label alone.
- [ ] **Step 2:** `cd collectors/workloads && go test ./internal/presence/ -run AJobsLabels`. Expected: FAIL.
- [ ] **Step 3: write the code:** `jobKind.GroupKind(): jobKind` in `labelledKinds`. The collector watches Jobs already.
- [ ] **Step 4:** `make manifests generate`, and the module's tests. Expected: PASS.
- [ ] **Step 5: commit** `feat: take a Job's labels from the Job`.

---

## PR 5: `feat/evidence-types-v1`

### Task 11: the new names

**Files:** rename the six schema files; create `internal/evidenceschema/former.go`, `former_test.go`; modify
`internal/agent/cases/hash.go`; names in some 76 files; fixed hashes in the tests below.

**Interfaces:** produces in `internal/evidenceschema`

- `func CurrentType(name string) string`: the name of now for a former one, and any other as it is;
- `func FormerType(name string) string`: the way back.

- [ ] **Step 1: pin a decision's hash before anything is renamed,** in `internal/agent/cases/hash_test.go`:

  ```go
  // A decision counts while its hash stands, so the new name of a type must not change it. The value is that of the
  // release before the evidence types were renamed.
  func TestTheHashOutlivesATypesFormerName(t *testing.T) {
  	require.Equal(t, "sha256:4a668d812a4186757b1f23fa2b08f43d0fcc764770a4a912ac73b5f8006e1dd9",
  		hash(t, map[string]string{"packageID": "5f2b", "vulnerabilityID": "CVE-2026-0001"}, map[string][]evidence.Record{
  			"ch.bedag.vexplain.presence.v1alpha1": {{Source: "workloads", Cluster: ptr.To("cluster-a"),
  				Data: []byte(`{"running":true}`)}},
  			"ch.bedag.vexplain.vulnerable-packages.v1alpha1": {{Source: "vulnerabilities",
  				CoveragePercent: ptr.To[int32](97), Data: []byte(`{"packages":[]}`)}},
  		}))
  }
  ```

  `go test ./internal/agent/cases/ -run Outlives`. Expected: PASS, before the rename.
- [ ] **Step 2: write** `former.go` with the six pairs of the design's section 6 in one map, and `TestCurrentType`: each
  former name gives the new one, `FormerType` gives it back, and `ch.bedag.vexplain.triage.v1alpha1`,
  `com.example.sbom.v1alpha1` and the empty name stay as they are. The six are listed one by one: a rule by prefix would
  rename types that others make.
- [ ] **Step 3: run this script** from the repository's root, in bash:

  ```bash
  set -e
  types='config-secrets|exposure|presence|sbom|scanner\.image-contents|vulnerable-packages'
  for f in $(git ls-files 'sdk/evidence/schemas/*.json' 'collectors/*/internal/*/schema/*.json' |
    grep -E "ch\.bedag\.vexplain\.($types)\.v1alpha1\.json$"); do
    git mv "$f" "${f%.v1alpha1.json}.v1.json"
  done
  git grep -lE "ch\.bedag\.vexplain\.($types)\.v1alpha1" -- . ':(exclude)docs/plans' ':(exclude)docs/measurements' \
    ':(exclude)_parked' ':(exclude)docs/design/api-versions.md' ':(exclude)docs/decisions' \
    ':(exclude)internal/evidenceschema/former*.go' |
    xargs perl -pi -e "s/ch\.bedag\.vexplain\.($types)\.v1alpha1\b/ch.bedag.vexplain.\$1.v1/g"
  ```

- [ ] **Step 4:** `go test ./internal/agent/cases/ -run Outlives`. Expected: FAIL, another hash. Then `InputHash` writes
  `Type: evidenceschema.FormerType(evidenceType)`, and it passes. `AGENTS.md`: `cases` imports `internal/evidenceschema`
  too, which also holds the former names.
- [ ] **Step 5: put the new names of records into the tests.** A record's name is a hash that includes its type:

  | Where | Before | After |
  |---|---|---|
  | `api/cluster/v1alpha1/types_test.go`, `internal/collector/records/records_test.go` | `workloads-fe72dfbdee4b4a63c548c1f8ba58bad2ba917ce1` | `workloads-57baf0bec82374ae60a943052bc2af00e8cd45f6` |
  | `api/fleet/v1alpha1/types_test.go`, `records_test.go`, `internal/controller/hub/copier/copier_test.go` | `workloads-dcb1d4897f0dc1063f70dffdfab3ea157206eb15` | `workloads-949776ef07a81b6f37e152f792c65c1d8af935f0` |
  | `api/fleet/v1alpha1/types_test.go` | `workloads-7781d24c42a83974ccf5de2dad6593fc271c92fb` | `workloads-a638634f0568eb8a6a5c4deabaf84048f64cf3ab` |
  | the same, the label of a type | `bb318cc7bf9dd0c3c21a98d3cddf86f806750c6d` | `1d74daba97981d44efbd9cd09784d37876a36d14` |
  | `copier_test.go` | `config-secrets-ceebb900e6243f3027138167f9df14fc30904d15` | `config-secrets-f876abb2a32dc1134ca230813d2ca058aa48771f` |

- [ ] **Step 6:** `make manifests generate && make test`. Expected: PASS. A test of the copier that waits for a wrong
  name takes 30 seconds each, so a suite that seems to hang has a wrong name in it.
- [ ] **Step 7: commit** `feat: name the evidence types for their schemas`.

### Task 12: the hub understands the former names

**Files:** modify `internal/controller/hub/copier/copier.go` (`copyOf`, `reconcile`, `drop`),
`internal/controller/hub/heartbeats/heartbeats.go` (`heartbeatOf`), `internal/agent/mcpserver/shown.go`,
`internal/playbook/compile.go` (`findingsType`); test `former_test.go` in each of the first three packages and
`compile_test.go`.

**Interfaces:** consumes `evidenceschema.CurrentType` and `FormerType`.

While a cluster is upgraded it holds a fact under both names for a while, and the hub has one copy of it. A page shows
when a result was made as "First seen", so the copy must never go and come back meanwhile.

- [ ] **Step 1: write the tests.**
  - `TestAClusterBehindTheHub` (`copier`): a cluster's record under a former name becomes a copy under the new one, with
    the name that a record under the new name gives. When the cluster then delivers the same fact under the new name and
    deletes the former record, the copy keeps its uid.
  - `TestASweepWhileAClusterHoldsBothNames` (`copier`): the copier starts while the cluster holds both, so that its
    first sweep has both records write the copy. The record that the copy names is deleted: the copy never goes, and
    names the other one, with no later sweep.
  - `TestAChangeOfNamesThatTheHubMissed` (`copier`): the copier stops, the cluster replaces the former record by the new
    one, and the copier starts again, as after a broken watch. The new record's write waits until the former one was
    looked at. The copy keeps its uid.
  - `TestAChangeOfNamesToARecordThatTheHubRefuses` (`copier`): the same, but the new record doesn't decode. The copy
    goes, and doesn't stay as if the cluster still held what it says.
  - `TestACopyUnderTheFormerNameIsReplaced` (`copier`): a copy that the hub made under the former name, before its own
    upgrade, goes, and the one under the new name comes.
  - `TestTheHeartbeatOfAClusterBehindTheHub` (`heartbeats`): a Collector that declares a former name, with a maximum age
    set for it in `spec.produces`, gives a heartbeat with the new name and that age.
  - `TestAnEntryUnderATypesFormerNameIsShown` (`mcpserver`): a ledger entry about a record under a former name is shown,
    without the fields that the type withholds.
  - `compile_test.go` gets the case `a findings type by its former name`: `FindingsNotProduced`, "nothing produces the
    findings type ch.bedag.vexplain.vulnerable-packages.v1alpha1, which is now
    ch.bedag.vexplain.vulnerable-packages.v1".
- [ ] **Step 2:** run them. Expected: FAIL.
- [ ] **Step 3: write the code.** `copyOf` and `heartbeatOf` take the type by `CurrentType`, the heartbeat after the
  maximum ages of `spec.produces` were matched, since an older cluster's Collector names the former type there.
  `shown.go` asks for the type by `CurrentType`.
- [ ] **Step 4: hand a copy over.** `drop` reads a copy before it deletes it, and deletes it only while its annotation
  `AnnotationCopyOf` still names the record, with the `resourceVersion` that it read. When a record is gone, `reconcile`
  calls `func (c *Copier) handOver(ctx context.Context, name string) error` before `drop`. For each copy that `c.held`
  has of the record:
  - It works out the names that `clusterv1alpha1.EvidenceName` gives the copy's subject, without the cluster, and its
    source, with the copy's type and with `evidenceschema.FormerType` of it. Another of them than the gone record's that
    `c.store` holds is the record that has the fact now.
  - It writes that name into the copy's annotation, again with the `resourceVersion` that it read, moves the entry in
    `c.held` with its digest, and queues that record. This one then writes the copy anew if it differs, and has it
    deleted if the hub refuses it.

  The annotation says on the hub whose copy it is. A note in memory would be lost at a restart, and a copy that waits
  for a record that the hub refuses would stay for good.
- [ ] **Step 5:** the four packages, the copier's with `-race -count=3` for the names above, and
  `go test ./internal/controller/hub/...`. Expected: PASS.
- [ ] **Step 6: commit** `feat: read a cluster that still has the former type names`.

### Task 13: while everything is scanned again

After the hub's upgrade the answers under the former names lie beside the new ones until an admin deletes them, and an
image has no findings until it is scanned. Two things go wrong meanwhile.

**Files:** modify `internal/controller/hub/operations/ask.go` (`streamed`), `upkeep.go` (`Built`),
`internal/controller/hub/triage/investigation.go` (`plan`, `settled`); test `upkeep_test.go`, `people_test.go`.

- [ ] **Step 1: write the tests of the answers** (`operations`).
  - `TestAFormerAnswerKeepsNoAnswer`: an image has its answers, and one more under a type's former name. A day after the
    image's presence went, its answers go.
  - `TestTheOldestDatabaseInUseCounts` gets the case `under a former name`: an answer with an older database doesn't
    count once the image's own answer rests on the newer one. Otherwise `VexplainVulnerabilitiesOld` fires until the
    former answers are deleted.
- [ ] **Step 2:** `go test ./internal/controller/hub/operations/ -run 'FormerAnswer|OldestDatabase'`. Expected: FAIL.
- [ ] **Step 3: write the code.** `streamed` counts no record that `isAnswer`. `Built` leaves out an answer whose
  collector declares operations of which none produces its type. A collector that is away declares none, and its answers
  count on.
- [ ] **Step 4:** the package. Expected: PASS. **Commit** `fix: count no answer under a former name`.
- [ ] **Step 5: write the test of the waiting cases,** `TestAQueuedCaseWaitsWhileItsFindingsCantBeListed` (`triage`),
  for people's agents and for a model's runner: the finding's result is gone, and the subject's own is an error. The
  case stays queued, and its `Once` Investigation isn't complete. Once the findings are listed without it, the case of
  people's agents leaves the queue and the Investigation completes, whether the subject's own result is a pass or a warn
  for a low coverage. A model's runner still finds that out by itself. The playbook matches findings alone, as the
  sample does.
- [ ] **Step 6:** `go test ./internal/controller/hub/triage/ -run QueuedCase`. Expected: FAIL: the case is deleted, and
  the Investigation says that everything is judged.
- [ ] **Step 7: write the code.** For a case without any result, `settled` reads the subject's own result, in
  `cases.NewGroups` of its own, and leaves the case when that is an error: then nothing says that the finding is gone. A
  warn of the subject's own doesn't hold the case. `plan` sets `inProgress` for every Assessment of the Investigation
  that is queued or runs and isn't withdrawn, whether the selection holds its case or not.
- [ ] **Step 8:** the package. Expected: PASS. **Commit** `fix: keep a case while its findings can't be listed`.

### Task 14: what the types' descriptions say

**Files:** modify the schemas of presence, exposure, vulnerable-packages, sbom and config-secrets with the Go comments
beside them in `sdk/evidence`; the settings in `collectors/network-reach/internal/exposure/external.go` and
`collectors/vulnerabilities/internal/match/operation.go`.

- [ ] **Step 1: check each sentence against the code,** then write it:

  | Where | Its description after the change |
  |---|---|
  | presence, the type | Today's, and: They are the first 4096 by kind, namespace and name, while workloads lists all. |
  | presence, `pods` | Pods of the workload that run or ran the digest. Finished ones count too, and one that is gone may still be listed. They are at most 16, or one of each platform where the workload runs on more. |
  | presence, `digestKind` and a container's `kind` | Today's, and: More values may follow. |
  | exposure, `internalReach`, `unseen`, `external.unchecked` | Today's, and: More values may follow. |
  | exposure, an entry point's `protocol` | The port's protocol. More values may follow. |
  | vulnerable-packages, the type | Today's, and: The record's coverage is the SBOM's. |
  | vulnerable-packages, `packageID` | Today's, and: It changes with the package's version and its place in the image, so it names no package across images. |
  | vulnerable-packages, `cvss` | The CVSS vectors that the source gives; absent where it gives none. |
  | sbom, the type | Today's, and: What it measures is its producer's: for vexplain's scanner, the share of the image's program files (ELF) that its packages own, 100 without any. |
  | sbom, `format` | Today's, and: More values may follow. |
  | config-secrets, a reader's `via` | Today's, and: More values may follow. |
  | the settings `nodePorts`, `hostPorts`, `hostNetwork`, `databaseUpdates` | Today's, and: More values may follow. |

- [ ] **Step 2:** the tests of `sdk/evidence`, the four collectors' modules and `internal/evidenceschema`. Expected:
  PASS, since only texts changed.
- [ ] **Step 3: commit** `docs: say what the evidence types promise`.

### Task 15: the guides and the upgrade notes

**Files:** create `docs/upgrading.md`; modify `README.md` ("Installing" and the list of guides), `docs/collectors.md`,
`docs/remote-spokes.md`, `GLOSSARY.md`, `sdk/evidence/evidence.go` (`TypePattern`'s comment),
`config/crd/kustomization.yaml` (its comment says that it isn't applied alone, which the upgrade notes now do).

- [ ] **Step 1: the guide for authors.** "Types": the number at the end of a type's name counts its schemas. It changes
  when a rule that reads the type would break, a new optional field or a text doesn't change it, and a type of one's own
  may start at `v1`. "Writing rules over a type": "vexplain may add properties of its own. It never uses a name with a
  dot, so give yours one, such as `vex.status`." A collector that takes or delivers one of the six types names the new
  one, and goes together with the hub.
- [ ] **Step 2: the upgrade notes** are the page `docs/upgrading.md`, which the documentation later extends. The README
  names it among the guides, and in "Installing", before "Upgrading from a release before the renamed kinds":
  "**Upgrading from a release before `v1beta1`.** Read [upgrading](docs/upgrading.md) first: six evidence types have new
  names, and the hub goes before the other clusters." The page:

  > ## From a release before `v1beta1`
  >
  > Six evidence types have new names, and some checks got stricter. The hub goes first, and each other cluster follows
  > when it suits you.
  >
  > 1. **Before:**
  >    - Back up the ledger ([what to back up](triage.md#what-to-back-up)), and look at the free space of the hub's
  >      volume: until point 5 it holds every SBOM twice.
  >    - Build collectors of your own with the SDK of this release and roll them out. They answer the old and the new
  >      vexplain. One that takes or delivers a type of the table below goes together with the hub, and on another
  >      cluster after it.
  >    - The conformance kit shows what is refused now: evidence that is dated more than 5 minutes ahead, and an
  >      operation that may take longer than two thirds of the maximum age of what it returns.
  >    - A Collector whose `spec.produces` sets a longer maximum age than its collector declares won't be Ready: shorten
  >      it.
  >    - Where Jobs get their owner from a label, set it on the Job, and not on its pod template alone.
  >    - List what can't be judged already, by the command below. After the scans, the same list shows what the upgrade
  >      added.
  >    - If you use the agent, [switch it off](triage.md#switch-the-agent-off). Otherwise it takes cases whose findings
  >      are gone in point 2, and they end without a verdict. Every case keeps its place.
  > 2. **The hub:**
  >    - Write the new names into your manifests. The command below finds the former ones: in rules, in a playbook's
  >      findings, evidence, conditions and validations, in the conditions of Investigations, in a Collector's
  >      `spec.produces` and in roles. vexplain can't tell a former name inside a condition or a validation, which then
  >      decides wrongly.
  >    - If a GitOps tool applies your manifests, pause it, or it starts the hub's manager again.
  >    - Stop that manager, or it judges your new rules with the old program:
  >      `kubectl scale -n vexplain-hub deployment/vexplain-hub-controller-manager --replicas=0`.
  >    - Apply the release's CRDs alone, and wait until the cluster serves `v1beta1`. The commands are below.
  >    - Apply your manifests, and the rules and playbooks that you take from the release.
  >    - Apply the release as you installed it, with your overlay if you have one. The manager starts again with it.
  >      Where your overlay names `config.vexplain.bedag.ch/v1alpha1` for one of vexplain's own objects, it has to say
  >      `v1beta1`.
  >    - Import the release's dashboards. The earlier ones ask for the former names.
  >    - Your rules, playbooks, Investigations, Assessments, Verdicts and the ledger stay. Every image is scanned again,
  >      which takes hours where there are hundreds. Until then its findings are gone, and a report counts it under
  >      `NOT CHECKED`. What needs action is counted too low until then, and what is overdue for three days more. The
  >      findings come back as new results, so how long each has been there starts over.
  >    - An image that its registry no longer has can't be scanned again. Its workload runs on, and has no findings
  >      until it gets an image that can be pulled.
  >    - The list of what can't be judged first fills with `hasn't answered yet`. The scans are done once none of these
  >      is left. What failed says why. Then switch the agent on again.
  > 3. **Each other cluster:** apply the CRDs and then the release there, in the same way.
  > 4. **When it suits you:** write `v1beta1` in your own manifests of these kinds.
  > 5. **At the end:** delete what was scanned under the former names, which nothing reads any more. For an image that
  >    couldn't be scanned again, it is the last scan there is.

  Then the table of the six names, the commands, each with a line that says what it is for, and the way back. The one
  that finds the former names:

  ```sh
  grep -rnE 'ch\.bedag\.vexplain\.(config-secrets|exposure|presence|sbom|scanner\.image-contents|vulnerable-packages)\.v1alpha1' <folder>
  ```

  The CRDs alone. From a checkout it is `-k config/crd`, and whoever installs with `--server-side` adds it here too:

  ```sh
  kubectl apply -k 'https://github.com/bedag/vexplain//config/crd?ref=<version>'
  until kubectl get --raw /apis/config.vexplain.bedag.ch/v1beta1 >/dev/null 2>&1; do sleep 1; done
  ```

  `kubectl wait --for=condition=Established` doesn't do: a CRD that was there before is established already.

  What can't be judged, and why:

  ```sh
  kubectl get results.fleet.vexplain.bedag.ch -l fleet.vexplain.bedag.ch/finding=none
  ```

  The deletion of point 5:

  ```sh
  kubectl get hubevidences.fleet.vexplain.bedag.ch -o name \
    -l 'fleet.vexplain.bedag.ch/type in (aa10ba8c0f5a2772ad9f17f568b5abef5de1d910,7ea06d1a0212f0a79f9e628db2bf913da170f5c6,0f4ec9a8c8c6329d8eaeb779d10c6e7d5343258b)' |
    xargs -n 100 kubectl delete
  ```

  `kubectl delete -l` asks for all of them in one answer, which the hub refuses above 4 MiB.

  > **The way back** is the release of before with its dashboards, and your own manifests as they were: with the former
  > names, and in `v1alpha1` where you did point 4. The other clusters that you upgraded go first, since the earlier hub
  > doesn't know the new names, and then the hub as in point 2, without the wait: the earlier CRDs don't serve
  > `v1beta1`. As long as point 5 waits, nothing is scanned again. Then delete what was scanned under the new names, by
  > the command of point 5 with the labels `0107eab22f44f76c041ad99bcb153ca66145a05c`,
  > `6bc9f5ce4e890928678df559a2f225f420822c27` and `10999163db67a5a80dea59e188d27b1a0bbb7ac1`. Delete the two entries
  > too that the earlier release doesn't serve, on each cluster that has them, or Kubernetes counts them as broken and
  > holds up the deletion of any namespace:

  ```sh
  kubectl delete apiservices --ignore-not-found v1beta1.cluster.vexplain.bedag.ch v1beta1.fleet.vexplain.bedag.ch
  ```

  > An object that `kubectl apply --server-side`, or a tool that applies so, wrote as `v1beta1` can't be changed under
  > the earlier CRDs, vexplain's own objects too: "request to convert CR to an invalid group/version". Clear what they
  > remember of that version, and apply again with `--force-conflicts`, since nobody owns their fields any more:

  ```sh
  for kind in collectors collectorruntimeconfigs operatorconfigs playbooks rules spokes; do
    kubectl patch $kind.v1alpha1.config.vexplain.bedag.ch --type=merge -p '{"metadata":{"managedFields":[{}]}}' \
      $(kubectl get $kind.v1alpha1.config.vexplain.bedag.ch -o jsonpath='{.items[*].metadata.name}')
  done
  ```

  The version stands in each command, since `kubectl` goes on asking for `v1beta1` for a while. A kind without an object
  gives an error that doesn't matter.

  `docs/remote-spokes.md` gets a section "Upgrading" before "Upgrading from before phase 6": the hub goes first, a
  cluster may follow at any time while the hub serves both versions, and is judged like the others until then. It links
  to the page.
- [ ] **Step 3: test the labels of the command:** `TestTheUpgradeNotesNameTheFormerAnswers` in `hack/guide_test.go`,
  which reads the page: the three values of point 5 are `fleetv1alpha1.TypeLabelValue` of the former names of sbom,
  vulnerable-packages and scanner.image-contents, and the three of the way back that of the new ones.
- [ ] **Step 4:** every check of the global constraints, and the whole e2e suite. Expected: PASS.
- [ ] **Step 5: commit** `docs: tell how to upgrade to the beta`.

---

## PR 6: `test/version-skew`

### Task 16: the suite against a cluster of an earlier checkout

**Files:** modify `Makefile` (beside `E2E_LABELS`, and `test-e2e`), `test/e2e/remote_test.go` (`joinClusterB`),
`AGENTS.md` (the table of commands).

**Interfaces:** the variable `E2E_SPOKE_CHECKOUT`: a checkout of an earlier version, whose spoke's part the specs of
remote spokes install on the remote cluster. Empty is this checkout. In the suite, `func buildSpoke(checkout string)`
and `func installSpoke(checkout string)`, the second one taken out of `joinClusterB`.

- [ ] **Step 1: take `installSpoke` out.** It loads the five images of a spoke into cluster-b, applies
  `<checkout>/config/crd`, waits for the CRDs, applies `<checkout>/test/e2e/config-b` and waits for the APIService
  `v1alpha1.cluster.vexplain.bedag.ch`, which every version has. `buildSpoke` builds the five in a checkout, under the
  same names, by `make -C <checkout> -f <this checkout>/Makefile` with the variables of `loadedImages` and the targets
  `docker-build-manager`, `docker-build-apiserver`, `docker-build-workloads`, `docker-build-network-reach` and
  `docker-build-config-secrets`. The Makefile is this checkout's, since an older one has no target for each image.
  `joinClusterB` calls it first when the variable names a checkout. The hub's cluster holds its own images by then, and
  kind loads a name again when its image is another.
- [ ] **Step 2:** the suite with `E2E_LABELS=remote` and without the variable. Expected: PASS, as before.
- [ ] **Step 3: write the spec** `It("keeps a cluster's evidence when the cluster is upgraded after the hub")`, before
  the one that deletes the Spoke, skipped without the variable:
  - cluster-b's records have the former names, and the hub's copies of them the new ones. Note the copies' types and
    uids by name, and what the results of the playbook `e2e-remote-running` say by their uids. Leave out what the suite
    itself wrote as evidence;
  - `buildSpoke(".")` and `installSpoke(".")`, then delete the pods of `vexplain-system` on cluster-b, since the names
    of the images are the same;
  - wait until cluster-b holds no SpokeEvidence under a former name and has one of presence under the new one;
  - for 11 minutes, so past the copier's next sweep, the copies and the results are the same, uids included. The pod of
    cluster-b's API server is replaced meanwhile, so the hub's watch breaks: this is how a real upgrade looks to it.
- [ ] **Step 4: run it against a version older than the last one before this work,** since a cluster may be behind
  already:

  ```sh
  git worktree add --detach ../earlier f6a128b4
  make test-e2e KIND_CLUSTER=api-versions E2E_KUBECONFIG="$PWD/bin/api-versions.kubeconfig" E2E_LABELS=remote \
    E2E_SPOKE_CHECKOUT="$(cd ../earlier && pwd)"
  ```

  Expected: PASS, the new spec among them. CI has no earlier checkout and skips it.
- [ ] **Step 5: commit** `test: run the specs of remote clusters against an earlier version`.

### Task 17: an install with data is upgraded on kind

By hand, on two kind clusters of its own, with the suite's images and overlays (`test/e2e/config`, `config-b` and
`config/triage`), whose vulnerability database comes in an image and whose model is a script.

- [ ] **Step 1: the earlier versions.** The hub's cluster comes from a checkout of a33a0d01, the last version before
  this work, and cluster-b from that of task 16. Join cluster-b. There are the sample rules and the sample playbook, a
  Deployment with the planted image on each cluster, an Investigation that the scripted model works, and a Verdict on
  its Assessment that settles one finding of the hub's cluster. One more case waits for a person's agent, in an
  Investigation with the trigger `Once`, and one more Deployment on the hub's cluster runs an image of its own. Wait for
  the results and the reports. Then delete that image from the suite's registry.
- [ ] **Step 2: note** the uid and the spec of every object of the `config` and `triage` groups, the outcome of every
  result, and the names and uids of cluster-b's copies.
- [ ] **Step 3: upgrade the hub** by the notes of task 15, word by word, with the CRDs of the checkout and the overlay
  rendered into one file. The release goes in at the first run.
- [ ] **Step 4: compare.** The same objects with the same uids and specs. Both APIServices of the hub's groups are
  Available. Cluster-b's evidence stands under the new names, once each. The waiting case is still queued while the
  images are scanned, and its Investigation isn't complete. After the scans every outcome is the same, and the Verdict
  still counts. The Deployment whose image the registry lost has an error in place of its findings, whose message says
  that the scan failed, and nothing of it passes. The agent is on again: the waiting case can be taken, and is charged
  once. No pod restarted on its own.
- [ ] **Step 5: go back** by the notes, with the rules of before. The outcomes are the same and no scan Job started.
  Then upgrade again.
- [ ] **Step 6: the end.** Delete the former answers with the command of the notes: `kubectl get hubevidences` then
  shows each type once. Upgrade cluster-b: its copies on the hub keep their uids.
- [ ] **Step 7: correct the notes** where a step didn't go as they say, and say in the pull request what was seen.
- [ ] **Step 8: commit** `docs: correct the upgrade notes after a trial`, if anything changed. Then
  `make cleanup-test-e2e` with the same variables, and `git worktree remove` for both checkouts.
