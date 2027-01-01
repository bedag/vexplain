# One version of each API: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** the first release has one version of each kind, one name of each evidence type and one of the collector API,
and knows no former one.

**Architecture:** the former names go first, with the code that translates them. Then the Go types of the beta kinds
move to packages of their own, `api/<group>/v1beta1`. The generators write `v1beta1` from them, and the API servers, the
install and every program follow. No kind, field, check or setting changes.

**Tech stack:** Go, controller-gen, openapi-gen, buf, kustomize, testify with envtest, and the e2e suite with Ginkgo on
two kind clusters. No new dependency.

**Spec:** [the versions of the APIs](../design/api-versions.md) with decisions
[0049](../decisions/0049-beta-is-what-works-without-the-agent.md) and
[0050](../decisions/0050-a-types-version-counts-its-schemas.md), changed after the owner's decision of 2027-01-01: one
version of each kind, and no upgrade before version 1.

## The pull requests

| # | Branch | What it brings | Size in the trial |
|---|---|---|---|
| 1 | `docs/one-api-version` | The design, both decisions and this plan | Documents alone |
| 2 | `feat/one-type-name` | The former names of the evidence types and of the collector API go. The page on upgrading says how to install anew | 36 files, 123 lines more and 1411 fewer |
| 3 | `feat/one-api-version` | The beta kinds as `v1beta1` alone | 301 files by a script, 49 by hand |

- **They start from the `main` that has the CronJobs,** once the coordinator has said so. Nothing else is built
  meanwhile, since PR 3 changes the imports of most packages. Each is branched from the one before. The owner merges.
- **Every install is removed before it gets PR 2 or 3.** `main` works on a new install after each of them.
- **The owner is asked to merge 2 and 3 once the trial of task 6 has passed** on PR 3.
- **The names here are those of `main` at 48afe669.** The whole change was tried on 2027-01-01 on top of the CronJobs'
  build: the tests of every module and the linter pass. The tests on PostgreSQL, the e2e suite and the trial of task 6
  haven't run yet. Whoever builds it gets the trial's script and its two patches. They save the typing, and the reviews
  go by this plan all the same.
- **bedag/vexplain#96 was closed for this.** It repaired the hand-over between a type's two names, which goes here.

## What goes

| What | Task |
|---|---|
| The former names of the six evidence types, and their translation in the copier, the heartbeats, the ledger's view, the hash of a case and a playbook's message | 1 |
| The copier's hand-over from a record's former name to its new one | 1 |
| The collector API's former name, `v1alpha2`, which the SDK serves beside `v1beta1` | 2 |
| The steps of an upgrade and of the way back, and the guides' passages on earlier releases | 3 |
| `v1alpha1` of Rule, Playbook, Collector, CollectorRuntimeConfig, OperatorConfig, Spoke, SpokeEvidence, ResourceReport, ClusterResourceReport, HubEvidence, Result and EvidenceRow | 4 |

### What a later change of version needs again

From version 1 on an install is upgraded, as
[section 10 of the design](../design/api-versions.md#10-an-upgrade-from-version-1-on) says. Some of what goes here is
needed again then. **The owner decides on this table with the plan.** Recommended is that all of it goes: until then it
would be code that no install runs.

| What goes | When it's needed again | What it costs then |
|---|---|---|
| A kind in two versions, served over the same objects | Once a beta kind gets its `v1` | 45 lines in four files of the API servers, tried on 2027-01-01 with a `v1` beside `v1beta1` on the end state of this plan: three of `main`'s four tests on it pass, and of the servers' other tests only those fail that hold one version. The fourth wants the newer version first, and in the release that brings `v1` the older one has to stay first in `SetVersionPriority`, which also decides what is stored. Each API server needs one more APIService. For the CRDs it gets easier: the generator writes both versions from two packages, where `main` copies one with a patch. The trial gave both versions the same Go types, as `main` does. With a package for each version, as from this plan on, every kind of the API servers needs a conversion function, even where no field differs |
| The second name of the collector API in the SDK | Once the contract gets its next version | 44 lines and their test. They serve a newer collector under an older vexplain. The promise needs the other way round, and `main` doesn't have that either |
| The translation of the types' names, and the copier's hand-over | Not by the design: the next version of a type is a type of its own, which a collector gives beside the older one. The hub then holds such a record twice, until an admin deletes the older one, such as an SBOM | About 180 lines and 700 of tests, from the history. The fix of bedag/vexplain#96 (2dfc39af) belongs to them |
| The steps of an upgrade in `docs/upgrading.md` | With version 1 | Written anew, for the Helm chart |

**Every result gets a new time then.** A result names the Playbook's version in its owner, and one whose owner changed
counts as changed. So how long a case has been open starts over, unless `unchanged` in
`internal/controller/hub/results.go` leaves the version out of the comparison. The design allows results to be made
anew.

**Nothing of the hub's database goes.** When a server opens a file, it still adds the tables that are missing and fills
them (`fill` in `internal/apiserver/sqlstore/sqlstore.go`).

## What stays

- **The preview in `v1alpha1`:** AgentProfile, ModelConfig, MCPServer, Investigation, Assessment, Verdict, LedgerEntry
  and CollectorHeartbeat, and the evidence type `ch.bedag.vexplain.triage.v1alpha1`.
- **The stricter checks** of the design's section 7.
- **A type's fields while clusters declare different schemas of it** (`internal/catalog`), as while a collector's new
  version rolls out.
- **The copier's repairs that have nothing to do with names:** of a write or a delete whose reply was lost, and of a
  sweep that lists while a worker writes. Their tests are `listing_test.go` and `TestARecordChangesAfterAReplyWasLost`.
- **An answer isn't used any more once its collector gives its type no more** (`discontinued` in
  `internal/controller/hub/operations/upkeep.go`). It came with the new names, and it also holds where a site replaces a
  collector of its own by one that gives a type less. Its record stays until an admin deletes it.
- **`spec.outcome` and `spec.properties` of a Rule, refused.** People apply their old rules again after a new install.
  Without the two fields in the schema, the API server would drop them without a word, and another rule could pass a
  finding that the old one was meant to hold.
- **The reason `UnsupportedAPIVersion`,** for a collector that is built with another version of the contract.
- **The e2e suite's upgrade of a cluster after the hub** (c2b77ea6), without the types' names. With
  `E2E_SPOKE_CHECKOUT` it installs an earlier checkout on the remote cluster, upgrades it, and wants the same copies and
  results for 11 minutes. The first upgrade from one release candidate to the next needs it. It takes a checkout from PR
  3 on.
- **Two small things that read what an earlier build stored:** a kept result gets the labels that it lacks
  (`internal/controller/hub/results.go`), and one without a reason is shown by its message (`cannottell.go` in
  `internal/agent/mcpserver`). They are a few lines, and not part of this change.

## What shows that nothing was lost

| Claim | Shown by |
|---|---|
| No field, check or description of a CRD changed | `make generate manifests` changes six lines in `config/crd/bases`, `name: v1alpha1` to `name: v1beta1` |
| The same for the kinds of the API servers | The 88 definitions of `zz_generated.openapi.go` are the same but for the version in their names, as the trial compared them |
| No right changed, but for the one on an APIService that goes | `make manifests` takes one line out of `config/rbac/role.yaml`, `v1alpha1.cluster.vexplain.bedag.ch` |
| Each kind is there once, in its version | `TestEachKindHasOneVersion` for the CRDs; `discovery_test.go` and `TestEachGroupPrefersItsBeta` for the API servers; `TestEachKindIsStoredInItsVersion` for what they store |
| Nothing still asks for the old version | The search of task 4, every suite, and the e2e suite |
| An install can be removed and made again | The trial of task 6 |

## Where the plan is more exact than the design

- **The beta kinds get Go packages of their own** **[call]**. controller-gen takes one version for a package, and
  `config` and `fleet` have kinds of both. Until now a kustomize patch made the second version, which the tests over
  `config/crd/bases` never saw.
- **A type that beta and preview both use is in the beta's package,** and the preview imports it, as Gateway API's
  `v1alpha2` imports `v1` **[call]**. These are `Instructions`, `SecretKeyRef`, `ConfigMapKeyRef`,
  `ServiceAccountReference`, `MatchCondition` and the parts of a Collector's status in `config`, and `ObjectRef` and
  `DataContentEncoding` in `fleet`.
- **The move of the types is a commit of its own that doesn't build** **[call]**. A reviewer runs the script again and
  compares, and then reads what was changed by hand.
- **The linter gets one exception** for three required fields of the preview that hold such a type
  (`ExternalRunner.serviceAccountRef`, `ModelConfigSpec.apiKeySecretRef` and `LedgerRecord.subject`): kube-api-linter
  reads no markers of another package. Their schemas don't change.

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or pull
  requests. Descriptions are short, and say that an install has to be removed first.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit,
  but for the first of task 4, which doesn't build. `YEAR=2026` keeps the new year out of the generated files.
- kind only, with a kubeconfig of its own: `make test-e2e KIND_CLUSTER=one-version
  E2E_KUBECONFIG="$PWD/bin/one-version.kubeconfig"`, then `make cleanup-test-e2e` with the same variables. Never while
  another session's suite runs: they share the registry on `127.0.0.1:5001`.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data: no name or figure of a real platform goes into a commit, a guide or a pull request.
- No new feature, field or setting. What turns up beside the way is reported, not fixed.

## Review focus

What could go wrong without anybody seeing it, most likely first, and what holds it:

1. **A version that is written as text,** which the compiler can't see. The program then asks for a kind that isn't
   served. `collectors/triage/internal/server/server.go` reads the playbooks so, and its cases would be missing from
   every report: the search of task 4, and the e2e suite's specs on triage.
2. **A test that goes by a version, and looks at nothing once the version changed.**
   `TestEveryStringListAndMapOfTheGroupsHasABound` skips each definition whose name doesn't start with the old package.
   It goes by the group from now on (task 4).
3. **A volume of an older install under the new API server.** Each list is an error and never an empty answer:
   `TestAnObjectOfAnotherVersionFailsItsList` (task 4). `evidencerows` still answers from such a record.
4. **A rule or a playbook from an older install,** applied again. Its former type names are names that nothing produces.
   A playbook whose findings have one isn't Ready (`TestReadiness`). A rule that reads one passes nothing, and the
   playbook's `status.unfedRules` names it (`TestUnfedRulesAreListedAndThePlaybookStaysReady`,
   `TestMissingEvidenceNeverMovesAnOutcomeTowardsPass`). `TestTheOldFieldsAreRefused` holds the two former fields.
5. **An overlay that picks its target by version.** kustomize leaves the patch out without an error, and the cluster is
   named `local`. The page says to take the version out (task 3), and the trial uses an overlay (task 6).

---

## PR 2: `feat/one-type-name`

### Task 1: one name of each evidence type

**Files:** delete `internal/evidenceschema/former.go` and `former_test.go`, and `former_test.go` in
`internal/controller/hub/copier`, `internal/controller/hub/heartbeats` and `internal/agent/mcpserver`; modify
`internal/controller/hub/copier/copier.go` with `copier_test.go` and `lost_test.go`,
`internal/controller/hub/heartbeats/heartbeats.go`, `internal/controller/hub/operations/upkeep.go` with
`upkeep_test.go` and `runtime_test.go`, `internal/agent/cases/hash.go` with its test, `shown.go` and `evidence_tools.go`
in `internal/agent/mcpserver`, `internal/playbook/compile.go` with its test, `hack/guide_test.go`,
`test/e2e/remote_test.go` and `AGENTS.md`.

- [ ] **Step 1: change the tests.** What goes with the code: the four test files above,
  `TestTheHashOutlivesATypesFormerName`, `TestAHandOverWhoseReplyIsLost`,
  `TestAFormerRecordThatIsWrittenLateWithoutAReply` and the former name in `TestReadiness`. The helpers `says` and
  `settled` move to `lost_test.go`, and the spies of `copier_test.go` lose what only the hand-over used.
  `TestAFormerAnswerKeepsNoAnswer` becomes `TestAnAnswerOfADroppedTypeKeepsNoAnswer`, with the type
  `com.example.dropped.v1`. Two more read the names:
  - In `hack/guide_test.go`, the three tests on the page go with their helpers:
    `TestTheUpgradeNotesNameTheFormerAnswers`, `TestTheUpgradeNotesNameTheRenamedTypes` and
    `TestTheUpgradeNotesFindTheFormerNames`.
  - In `test/e2e/remote_test.go`, the spec "keeps a cluster's evidence when the cluster is upgraded after the hub"
    compares the types as they are, and waits for the collectors' new version alone.
- [ ] **Step 2: take out the code:**
  - `CurrentType` and `FormerType`. A record, a declaration, a case's hash and a ledger entry carry their type's name as
    it is.
  - In the copier, `replaced`, `handOver`, `otherRecord` and `hubMetadata`. The copy of a record that is gone goes at
    once, and `drop` deletes without reading first. `note`, `held`, `doubt` and the sweep stay as they are.
  - In `compile.go`, the words ", which is now …".
  - In `upkeep.go`, only the comments change: they give a collector's new version as the reason.
- [ ] **Step 3:** `git grep -nE '[cC]urrentType|FormerType|otherRecord|hubMetadata' -- '*.go'` finds nothing, and
  `go vet -tags=e2e ./test/e2e` passes.
- [ ] **Step 4:** in `AGENTS.md`, `internal/evidenceschema` holds what a schema marks and no names, and `cases` no
  longer imports it.
- [ ] **Step 5:** every check of the global constraints, then **commit** `feat!: know one name of each evidence type`.

### Task 2: one name of the collector API

**Files:** delete `sdk/collector/former.go` and `former_test.go`; modify `sdk/collector/identity.go`, `server.go` and
`health.go` with their tests, the comment on the versions in `sdk/proto/vexplain/collector/v1beta1/collector.proto`, and
`docs/collectors.md`.

- [ ] **Step 1: change the test** in `identity_test.go`: `GetInfo` lists `[]string{"v1beta1"}`.
  `(cd sdk && go test ./collector/)`. Expected: FAIL, since it lists `v1alpha2` too.
- [ ] **Step 2: write the code.** The server registers each service under its name alone, `GetInfo` lists
  `[]string{APIVersion}`, and the health service knows no former name. `make proto` writes the changed comment into
  `sdk/api`.
- [ ] **Step 3:** in `docs/collectors.md`, the paragraph "A collector answers under two names" goes. The next one says
  what a collector of another version gets.
- [ ] **Step 4:** every check. The spec "is UnsupportedAPIVersion for a collector that speaks only v1alpha1" passes as
  it is. **Commit** `feat!: answer under one name of the collector API`.

### Task 3: an install is made anew

**Files:** modify `docs/upgrading.md`, `README.md`, `docs/remote-spokes.md`, `docs/collectors.md`, `docs/triage.md`, the
first comment in `config/crd/kustomization.yaml`, and `AGENTS.md`.

- [ ] **Step 1: write the page anew,** as "Moving to a newer release", in about 60 lines. It keeps its file name, for
  its links:
  - Until version 1 vexplain isn't upgraded: remove it, and install the newer release on every cluster. Nobody should
    apply a release over an older one, and why.
  - Remove it by the guide of the release that runs, without a link, since a link leads to this release's. An APIService
    that stays behind, since the newer guide doesn't name it, keeps every namespace of the cluster from being deleted.
  - What comes back: evidence, results and reports by themselves, with the time that the scans take; what people made
    from their files; Assessments, Verdicts and the ledger not at all.
  - The steps: read the notes, pause a GitOps tool, back up and remove, change the files, install, apply the files,
    import the dashboards, look at what can't be judged.
  - In an overlay, take the version out of each `target` and `select`.
  - The command under "What can't be judged" stays as it is.
- [ ] **Step 2: correct the guides:**
  - `README.md`: both paragraphs "Upgrading from a release before …" and the table of the renamed kinds become one
    sentence that links the page.
  - `docs/remote-spokes.md`: "Upgrading" becomes "Moving to a newer release" and links the page, and "Upgrading from
    before phase 6" goes.
  - `docs/collectors.md`: the point on the six new names, the sentence that starts with "At an upgrade", and the
    passage "Upgrade. None of this fails" go. The point "Upgrade: a Rule that still sets `outcome`" says that both
    fields are refused. "The API is beta" says that its promise starts with version 1.
  - `docs/triage.md`: the paragraph "At an upgrade from a version without reasons" goes.
  - `config/crd/kustomization.yaml`: the e2e suite applies the folder alone, and no longer an upgrade.
  - `AGENTS.md`: its pointer to the versions of the APIs says "from when" in place of what an upgrade may ask for.
- [ ] **Step 3:** `grep -niE 'upgrad' README.md docs/*.md` finds the links to the page, and what the guides say of one
  part: a collector's package, a role that an upgrade puts back, and the dashboards after the hub. Every check, then
  **commit** `docs: install a newer release anew until version 1`.

---

## PR 3: `feat/one-api-version`

### Task 4: the beta kinds as `v1beta1` alone

**Interfaces, produced:**

- `api/config/v1beta1`, `api/cluster/v1beta1` and `api/fleet/v1beta1` hold the beta kinds, and `api/config/v1alpha1`,
  `api/fleet/v1alpha1` and `api/triage/v1alpha1` the preview's. `api/cluster/v1alpha1` goes.
- In `internal/apiserver/registry`: `Kind.Version string`, in place of `Kind.Beta` and `BetaVersion`;
  `AddInternalKinds(scheme, kinds)`; `APIGroupInfo(group string, kinds []Kind, scheme, codecs, options)`, which serves
  each kind in its own version. `AddBetaKinds` goes.
- In `internal/setup`: `type APIServer struct { Service string; APIServices []string }`. The spoke's is
  `v1beta1.cluster.vexplain.bedag.ch`, and the hub's are `v1alpha1.fleet.vexplain.bedag.ch` and
  `v1beta1.fleet.vexplain.bedag.ch`.

- [ ] **Step 1: write the first test,** `TestEachKindHasOneVersion` in `internal/setup/install_test.go`, in place of
  `TestTheKindsThatVexplainPromisesHaveTwoVersions`: each CRD of the default install has one version, served and
  stored, `v1beta1` for the six beta kinds and `v1alpha1` for the six others. `go test ./internal/setup/ -run
  TestEachKindHasOneVersion`. Expected: FAIL.
- [ ] **Step 2: move the types,** in a commit of its own that doesn't build,
  `refactor: move the beta kinds to packages of their own`. The script of the trial does it:
  - Each `*_types.go` of a beta kind, and all of `cluster`, goes to `v1beta1`. `ConfigMapKeyRef` and
    `ServiceAccountReference` go to `common_types.go` first.
  - Every importer names each type, constant and function in the package where it now is. Where a program's scheme holds
    `config` or `fleet`, it registers both versions. Four other schemes are left for step 3.
  - No comment and no text in quotes changes. The review runs the script again and compares.
- [ ] **Step 3: change by hand:**
  - **The API servers:** the registry as above, `kinds.go` of `fleet` and `cluster`, `discovery_test.go`, and
    `server.go`, where the codec writes each group's versions in the order of its preference, so that each kind is
    stored in its own.
  - **The install:** the kustomize patch in `config/crd/kustomization.yaml` goes, and so does `v1alpha1.cluster…` in
    `config/apiserver/spoke/apiservice.yaml`, in `internal/setup/apiservers.go` with the RBAC marker there, and in
    `make undeploy`. `make generate` gives openapi-gen the four packages that there now are. `PROJECT` names each
    kind's package and version.
  - **The four schemes** that now register a package that their file no longer uses: the one in
    `internal/fleetclient/fleetclient.go` needs both versions of `fleet`, or the client loses the heartbeats and the
    ledger. Those in `internal/remote/clients.go`, `hack/seed/main.go` and `internal/collectorclient/main_test.go` need
    `v1beta1` alone.
  - **Versions as text:** `collectors/triage/internal/server/server.go` with its tests, `internal/apitest/scale.go`,
    `internal/playbook/types.go` (a comment), `hack/seed/main.go`, `cmd/mcp/main_test.go`, `apiservers_test.go` and
    `remote_test.go` in `test/e2e`, and the fixtures of `internal/engine`, `internal/playbook`, `internal/setup`,
    `internal/collector`, `internal/controller/hub` and `internal/apiserver`.
  - **Helpers that take the kind as a variable:** `rawObject` in `internal/controller/config/api_helpers_test.go` and
    `hubMapper` in `internal/controller/hub/workers/suite_test.go` give each kind its own version.
  - **`TestEveryStringListAndMapOfTheGroupsHasABound`** goes by `ch.bedag.vexplain.cluster.` and
    `ch.bedag.vexplain.fleet.`, without a version.
  - **The linter's exception** in `.golangci.yml`, with its reason.
- [ ] **Step 4: write the tests on the version** in `internal/apiserver/server/versions_test.go`.
  `TestEachGroupPrefersItsBeta` stays, with `v1beta1` alone on a spoke. `TestAKindOfBothVersionsIsOneObject`,
  `TestAReportIsAppliedInEitherVersion` and `TestEitherVersionTakesTheSameFieldSelectors` go. New are:
  - `TestEachKindIsStoredInItsVersion`: the hub's server stores a HubEvidence as `fleet.vexplain.bedag.ch/v1beta1` and
    a CollectorHeartbeat as `…/v1alpha1`.
  - `TestAnObjectOfAnotherVersionFailsItsList`, on both servers: a record in the store says `v1alpha1`, and a list in
    `v1beta1` fails with `corrupt object`.
- [ ] **Step 5:** `make generate manifests YEAR=2026`. `git diff main -- config/crd/bases config/rbac/role.yaml` shows
  what the table above says, six lines changed and one gone. The tests of steps 1 and 4 pass.
- [ ] **Step 6: the search,** whose every line is looked at:
  - `git grep -nE '(config|cluster|fleet)\.vexplain\.bedag\.ch/v1alpha1' -- ':!docs/plans'` finds AgentProfile,
    ModelConfig, MCPServer, LedgerEntry and CollectorHeartbeat alone.
  - `git grep -n '"v1alpha1"' -- '*.go'` finds the preview's packages, the triage collector's Assessments, a collector
    of an older contract in the tests, and the two tests on the versions.
  - `git grep -n 'v1alpha1.cluster' -- ':!docs/plans'` finds the documents of task 5 alone.
- [ ] **Step 7:** every check, and `go vet -tags=e2e ./test/e2e`, then **commit**
  `feat!: serve each kind in one version`.

### Task 5: the documents that name a version

**Files:** modify `README.md`, `docs/remote-spokes.md`, `AGENTS.md`, `docs/design/namespace-view.md` and
`docs/design/casework-after-trial.md`.

- [ ] **Step 1:**
  - `README.md` and `AGENTS.md`: `manager-role` gets and patches the APIService `v1beta1.cluster.vexplain.bedag.ch`
    alone.
  - `docs/remote-spokes.md`, "Uninstalling": both commands delete the APIServices that there are.
  - `AGENTS.md`: the layout is `api/<group>/<version>`. Each kind has one version, and a Go package holds the kinds of
    one version of a group. A type that both use is in `v1beta1`. The lines on `config`, `cluster` and `fleet` name
    their packages.
  - The two designs: the packages of the label and of the property are `api/cluster/v1beta1` and `api/fleet/v1beta1`.
- [ ] **Step 2:** `git grep -n 'v1alpha1.cluster' -- ':!docs/plans'` finds nothing. **Commit**
  `docs: name each kind in its version`.

### Task 6: the trial on kind

On the last commit of PR 3, with two clusters, an overlay that names the hub's own cluster, the sample rules and
playbooks, and one image with findings. Nothing of it is committed but corrections.

- [ ] **Step 1:** the whole e2e suite. Expected: PASS.
- [ ] **Step 2: install,** the hub and a remote cluster, by the guides. Note the findings, the reports and the Spokes'
  names. `kubectl api-resources` shows each kind once. A Rule in `config.vexplain.bedag.ch/v1alpha1` is refused with
  `no matches for kind`.
- [ ] **Step 3: remove** both by "Uninstalling". Nothing hangs, and no CRD, APIService, namespace or volume of vexplain
  is left.
- [ ] **Step 4: install again** by the page "Moving to a newer release", with the files of step 2. The findings, the
  reports and the names are those of step 2.
- [ ] **Step 5:** report what was seen on the pull request, without names of real clusters. The coordinator asks the
  owner to merge 2 and 3.
