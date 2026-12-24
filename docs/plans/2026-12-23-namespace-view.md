# The view for namespace users: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** a team finds what needs action in its namespaces with kubectl, in their reports: each report carries the
most urgent step of its results as the label `cluster.vexplain.bedag.ch/urgency`, the spoke's API server shows a
report's resource, step and counts as columns, and each result on the hub carries its namespace as a label, by which
the SOC's dashboards narrow.

**Architecture:** four pull requests, stacked on the bound on a list, each useful and green alone. The first brings
the documents. The second derives `fleet.vexplain.bedag.ch/namespace` among a Result's labels, which the SOC's
dashboards need. The third has the report builder label each report with the most urgent step of its results, a
report that holds an error row in their place included. The fourth gives the spoke's tables of reports their columns.
Teams get no new right, and nothing on the hub.

**Tech stack:** Go, `k8s.io/apiserver` and client-go v0.37, controller-runtime, envtest, Ginkgo for e2e on kind. No new
dependency.

**Spec:**
- [the view for namespace users](../design/namespace-view.md), re-cut on 2026-12-22 to the owner's joint review on
  kind, and decisions [0044](../decisions/0044-teams-read-their-reports.md) and
  [0045](../decisions/0045-results-carry-their-namespace.md);
- what it changes: the [data plane](../design/data-plane.md), sections 6.2 and 7.1.

## The pull requests

| # | Branch | What it brings | What it costs at an upgrade |
|---|---|---|---|
| 1 | `docs/namespace-view-design` | The design, records 0044 and 0045, and this plan | Nothing |
| 2 | `feat/namespace-view-namespace-label` | Every Result whose resource has a namespace carries it as `fleet.vexplain.bedag.ch/namespace` | Each result is written once more when its subject next runs, keeping its time, unless the install starts fresh, as every install does before v1 |
| 3 | `feat/namespace-view-urgency` | Every report carries `cluster.vexplain.bedag.ch/urgency`, the most urgent step of its results that are neither pass nor skip; one that holds an error row in their place carries their step | Each report whose results have a step is written once more, to gain the label, at its cluster's first comparison |
| 4 | `feat/namespace-view-columns` | `kubectl get resourcereports` and `clusterresourcereports` show KIND, RESOURCE, URGENCY, FAILED, OPEN, NOT CHECKED and AGE after the name, and PASSED and SKIPPED with `-o wide` | A script that reads kubectl's table of reports by position finds other columns; `-o name`, `-o yaml` and `-o json` stay as they are |

- **The pull requests come in their order,** each branched from the one before, which is its base until that one is
  merged. PR 1 is branched from the bound's last branch, `feat/list-bound-seed`, or from `main` once the bound has
  merged. The owner merges.
- **PR 2 comes first of the code,** since the SOC's dashboards narrow by its label, and their build stacks on this
  plan's last branch.
- **PR 4 after PR 3,** since the URGENCY column reads the key that PR 3 adds.
- **The bound shares no code file with this plan.** Both add a line to `docs/decisions/README.md` and a row to
  `docs/design/architecture.md`, and both change `docs/design/data-plane.md` and `docs/fleet-view.md` in other places.
- **The draft's code is reused as it is,** from the branch `docs/teams-view`, which also holds the draft's samples and
  is never merged or pushed: its commits 7c9e539a (the namespace label), 552dc932 and 630b84b8 (the label of urgency)
  and 50c95089 (the columns). Task 4 changes what 552dc932 does with a report that holds an error row.
- **Tried on 2026-12-23,** on main (78a7e53b) with the bound's documents and role applied first: PR 1's documents
  apply, and the shared files take only the lines of task 1; the four picks apply without a conflict; with the new
  tests of tasks 3 and 4, task 4 made to the interfaces below, and task 5's e2e check, the tests of every package they
  touch pass, each new test fails where a step says it bites, and `go vet -tags e2e ./test/e2e/` passes. On 09afccbd,
  whose code main holds unchanged, `make manifests generate` changed nothing, and `make test` and `make lint` passed.
  The e2e suite and `make test-postgres` weren't run.
- **What stays out:** the draft's commit that parks `FleetNamespace` removes only files that the stack never had, and
  the samples on kind (`hack/dashboards/`) stay on the branch: the tests check what they showed, and the owner wants
  few scripts.

## Where the plan is more exact than the design

- **[call] A report that can't hold its rows keeps their step,** whether the spoke refused it or discovery can't place
  its resource: both hold their error row through one function, and a team that lists by urgency would otherwise miss
  the resource. The design's section 5.1 says so since 2026-12-23; the draft left such a report without a label.
  Should the owner turn it at this plan's review, task 4 goes, and the design, 0044 and the data plane say again that
  the error row counts alone.
- **[call] A report's name stays the first column,** as in every table of vexplain's servers. Turning it, such as to
  show the name only with `-o wide`, needs the registry's tables to place the name elsewhere for the reports, a change
  of task 5.
- **The statuses** of the design, of 0044 and 0045, and of the data plane's sections 6.2 and 7.1 say that the owner
  approved them, on the day of the approval of this plan.
- **Links ahead:** the design's links to the SOC's dashboards, in its header and section 7, and 0045's lead to the
  design that the dashboards' first pull request brings after this stack, and nowhere until then.
- **The README** gets the namespace label with PR 2, the label of urgency with PR 3 and the columns with PR 4.
- **The end-to-end suite** reads the table as a namespace's viewer through kubectl. Which reports carry the label is
  checked against the spoke's server in the report builder's tests, which run a hub and a spoke API server.

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or pull
  requests. Descriptions are short, with the upgrade's cost of the table above.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit.
- `make test-e2e` runs at the last task of PRs 2 and 4, on kind clusters of its own:
  `make test-e2e KIND_CLUSTER=namespace-view-e2e E2E_KUBECONFIG="$PWD/bin/namespace-view-e2e.kubeconfig"`, then
  `make cleanup-test-e2e` with the same variables. Never while another session's suite runs: they share the registry
  on `127.0.0.1:5001`. No real model calls: the suite has its scripted model.
- kind only, with a kubeconfig of its own; never another cluster.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data: fixtures use `cluster-a`, `team-a` and `artifacts.example`, and no figure of a real platform goes
  into a commit or a pull request.
- Exact names and values, copied from the spec:
  - `clusterv1alpha1.LabelUrgency`, `cluster.vexplain.bedag.ch/urgency`, on a `ResourceReport` and a
    `ClusterResourceReport` alike: `Immediate`, `OutOfCycle`, `Scheduled` or `Defer`, and no label without a step; a
    step that vexplain doesn't know counts as none;
  - what needs action: `cluster.vexplain.bedag.ch/urgency in (Immediate,OutOfCycle)`;
  - `fleetv1alpha1.LabelNamespace`, `fleet.vexplain.bedag.ch/namespace`, on a Result whose resource names a namespace
    that is a label value;
  - the columns after NAME, in this order, with these descriptions word for word; kubectl shows a column of priority 1
    only with `-o wide`, and prints the names in capitals:

    | Column | Type, priority | Cell | Description |
    |---|---|---|---|
    | Kind | string, 0 | `scope.kind` | The kind of the resource that the report is about. |
    | Resource | string, 0 | `scope.name` | The name of the resource that the report is about. |
    | Urgency | string, 0 | the label; nil without it | How soon the most urgent finding that failed, is open or couldn't be checked asks somebody to act. |
    | Failed | integer, 0 | `summary.fail` | The checks that failed. |
    | Open | integer, 0 | `summary.warn` | The checks that no rule settled yet, which the security team looks at. |
    | Not checked | integer, 0 | `summary.error` | The checks that couldn't run, such as without the evidence they need. |
    | Age | string, 0 | since `metadata.creationTimestamp` | How long ago the report was first written. |
    | Passed | integer, 1 | `summary.pass` | The checks that passed. |
    | Skipped | integer, 1 | `summary.skip` | The checks that didn't apply. |

## Review focus

1. **A `ClusterResourceReport` with a step:** labelled once, and the next comparison writes nothing, since the builder
   reads the label back from both kinds. Task 3, `TestAClusterResourceReportKeepsItsStepWithoutAWrite`.
2. **What a team lists and what the SOC lists:** on the spoke's server, `urgency in (Immediate,OutOfCycle)` selects
   exactly the reports, of both kinds, of the resources with a result that `fleetv1alpha1.NeedsAction` takes; a pass and
   a skip with `Immediate`, and a fail with `Scheduled`, don't put a report there. Task 3,
   `TestTheReportsThatNeedActionAreThoseOfTheResultsThatNeedAction`.
3. **A refused report whose results' step changes:** it keeps its error row, and its label follows the results. Task 4,
   the last part of `TestARefusedReportsErrorRowCarriesTheStepOfItsResults`.
4. **A resource of a kind that its cluster doesn't serve,** whose report from before holds an error row now: it carries
   the step of the results, a fail's and not a pass's. Task 4,
   `TestAnUnplacedResourcesErrorRowCarriesTheStepOfItsResults`.
5. **A namespace's viewer reading the table with kubectl,** through the aggregation layer: the columns in their order,
   and PASSED and SKIPPED only with `-o wide`. Task 5, the end-to-end spec.

## The files

| File | What changes |
|---|---|
| `docs/design/namespace-view.md`, `docs/decisions/0044-…`, `0045-…`, this plan; a line each for 0044 and 0045 in `docs/decisions/README.md`, a row in `docs/design/architecture.md`, sections 6.2 and 7.1 of `docs/design/data-plane.md`, a pointer in `docs/fleet-view.md` | PR 1 |
| `api/fleet/v1alpha1/result_types.go`, the generated OpenAPI, `README.md`; the tests of `api/fleet/v1alpha1`, `internal/apiserver/fleet` and `internal/engine`, and `test/e2e/engine_test.go` | PR 2 |
| `api/cluster/v1alpha1/report_types.go`, the generated OpenAPI, `internal/controller/hub/reports/{build,compare}.go`, `README.md`, and the report builder's tests | PR 3 |
| `internal/apiserver/cluster/kinds.go`, `README.md`; `internal/apiserver/cluster/kinds_test.go`, `internal/apiserver/registry/registry_test.go`, `test/e2e/reports_test.go` | PR 4 |

---

## PR 1: the documents

### Task 1: The design, records 0044 and 0045, and this plan, on the stack

**Files:**
- Create: `docs/design/namespace-view.md`, `docs/decisions/0044-teams-read-their-reports.md`,
  `docs/decisions/0045-results-carry-their-namespace.md`, `docs/plans/2026-12-23-namespace-view.md`
- Modify: `docs/decisions/README.md`, `docs/design/architecture.md`, `docs/design/data-plane.md`, `docs/fleet-view.md`

- [ ] **Step 1: Make the branch and bring the documents that hold the teams' view alone.**

  ```bash
  BASE=feat/list-bound-seed  # main, once the bound has merged
  git switch -c docs/namespace-view-design "$BASE"
  git diff a5edfff5 docs/teams-view -- docs/design/namespace-view.md docs/decisions/0044-teams-read-their-reports.md \
    docs/decisions/0045-results-carry-their-namespace.md docs/plans/2026-12-23-namespace-view.md \
    docs/design/data-plane.md docs/fleet-view.md | git apply -3
  ```

- [ ] **Step 2: Add the index's lines and the architecture's row by hand,** since `docs/teams-view` holds the SOC
  dashboards' lines beside them, which the dashboards bring. After the line of 0043 in `docs/decisions/README.md`:

  ```markdown
  | [0044](0044-teams-read-their-reports.md) | Teams read their reports, and a report carries its urgency |
  | [0045](0045-results-carry-their-namespace.md) | Every result carries its namespace as a label |
  ```

  After the row of the bound on a list in `docs/design/architecture.md`:

  ```markdown
  | [The view for namespace users](namespace-view.md) | How a team finds what needs action in its reports with kubectl, the label and the columns that say how urgent a report is, and the namespace label on results that the SOC's dashboards narrow by |
  ```

- [ ] **Step 3: Mark them approved.** 0044's and 0045's status reads `Accepted on <the day the owner approved this
  plan>`, as 0043's does, from the joint review on kind and the owner's reading. The design's status line says the
  same and keeps its two **[call]**s; the data plane's line about the changes of 2026-12-22 no longer says that they
  wait for the owner's reading.
- [ ] **Step 4: Check what it brings.** Run: `git diff --stat "$BASE"`. Expected: the eight files, and in the four
  shared ones only the lines of the teams' view: `git diff "$BASE" -- docs/decisions/README.md
  docs/design/architecture.md docs/design/data-plane.md docs/fleet-view.md`.
- [ ] **Step 5: Commit** (`docs: the view for namespace users (0044, 0045), and its plan`)**, and open PR 1** onto
  `$BASE`.

## PR 2: every result carries its namespace

### Task 2: `fleet.vexplain.bedag.ch/namespace` among a Result's labels

**Files:**
- Modify: `api/fleet/v1alpha1/result_types.go`, `internal/apiserver/openapi/zz_generated.openapi.go` (generated),
  `README.md`
- Test: `api/fleet/v1alpha1/types_test.go`, `internal/apiserver/fleet/kinds_test.go`, `internal/engine/run_test.go`,
  `test/e2e/engine_test.go`

**Interfaces:**
- Produces, in `fleetv1alpha1`: `LabelNamespace = "fleet.vexplain.bedag.ch/namespace"`, which `Result.DerivedLabels`
  sets to the resource's namespace when it is set, not empty and a label value (`validation.IsValidLabelValue`). The
  hub API server refuses a Result without it, or with it about a cluster-scoped resource, as it does for every derived
  label.

- [ ] **Step 1: Bring the draft's commit.** `git switch -c feat/namespace-view-namespace-label
  docs/namespace-view-design`, then `git cherry-pick -n 7c9e539a`. It brings the label and its tests:
  `TestAResultsNameAndLabelsDeriveFromItsFields` (the label of a namespaced resource; none for a cluster-scoped one,
  an empty namespace and `team a`), `TestAResultsLabelsAndNameFollowItsFields` (refused without it, and about a
  cluster-scoped resource with it), and the labels that the engine's tests and the e2e suite expect.
- [ ] **Step 2: See it hold, and bite.** Run: `make manifests generate && git status --short`. Expected: the pick's
  files alone. Run: `go test ./api/fleet/... ./internal/apiserver/fleet/... ./internal/engine/...`. Expected: PASS.
  Take the label out of `DerivedLabels` for a moment: the two tests above fail, and the engine's with them. Undo.
- [ ] **Step 3: The README.** Where it says how to read results, add those of one namespace,
  `-l fleet.vexplain.bedag.ch/namespace=<namespace>`, and that a result about a cluster-scoped resource has none.
- [ ] **Step 4: Run `make test`, then the end-to-end suite** as the global constraints say. Expected: PASS, with the
  namespace among the labels that "Phase 4: rules, playbooks and the engine" expects of a result.
- [ ] **Step 5: Commit** (`feat: every result carries its resource's namespace as a label`)**, and open PR 2.**

## PR 3: a report says how urgent it is

### Task 3: Each report carries its most urgent step as a label

**Files:**
- Modify: `api/cluster/v1alpha1/report_types.go`, `internal/apiserver/openapi/zz_generated.openapi.go` (generated),
  `internal/controller/hub/reports/build.go`, `compare.go`, `README.md`
- Test: `internal/controller/hub/reports/build_test.go`, `compare_test.go`, `servers_test.go`

**Interfaces:**
- Produces, in `clusterv1alpha1`: `LabelUrgency = "cluster.vexplain.bedag.ch/urgency"`.
- In `reports`: `Content.Urgency string`, the step that the label holds, empty without one. `build` takes it from the
  rows of every result before it cuts them; `list` and `get` read it back from the label of either kind; `newReport`
  sets the label from it, and removes one that it doesn't hold; `current` compares it with the rest of the content.
  `urgencyRank(step string) int` ranks the steps as the engine does, and an unknown step as none.

- [ ] **Step 1: Bring the draft's commits.** `git switch -c feat/namespace-view-urgency
  feat/namespace-view-namespace-label`, then `git cherry-pick -n 552dc932 630b84b8`. They bring the label,
  `kubectl explain`'s words for it, and their tests: the step over all results, the cut rows' too; a pass and a skip
  count for none, and so does a step that vexplain doesn't know; the result's own `urgency`, not a field of its
  finding; the label written with a report, written again when missing, stale or there without a step, and gone with
  the last result that gives a step.
- [ ] **Step 2: Write the tests of review focus 1 and 2,** in `compare_test.go`, which imports
  `k8s.io/apimachinery/pkg/labels` for the selector:

  ```go
  // A ClusterResourceReport with a step is written once: the builder reads its label back.
  func TestAClusterResourceReportKeepsItsStepWithoutAWrite(t *testing.T) {
      hub, spoke := servers(t)
      put(t, hub, urgent(adminWarned, immediate))
      var writes int
      b := newBuilder(t, hub, counting(spoke, &writes))
      require.NoError(t, b.compare(t.Context()))
      metadata, _ := reportAt(t, spoke, adminKey)
      require.Equal(t, map[string]string{ManagedByLabel: ManagedBy, clusterv1alpha1.LabelUrgency: immediate},
          metadata.Labels)
      writes = 0
      require.NoError(t, b.compare(t.Context()))
      require.Zero(t, writes)
  }

  // On the spoke's server, the reports that need action are those of the resources with a result that needs action.
  func TestTheReportsThatNeedActionAreThoseOfTheResultsThatNeedAction(t *testing.T) {
      results := []fleetv1alpha1.Result{
          urgent(shopFailed, immediate), urgent(adminWarned, outOfCycle),
          // None of these needs action: a pass and a skip with a step, and a fail that can wait.
          urgent(viewerPassed, immediate), urgent(on(viewer, result(roleReview, viewer, cve1, fail)), scheduled),
          urgent(on(shopTeamB, result(cves, image, cve1, skip)), immediate),
      }
      hub, spoke := servers(t)
      put(t, hub, results...)
      require.NoError(t, newBuilder(t, hub, spoke).compare(t.Context()))

      var wanted []client.ObjectKey
      for _, r := range results {
          if fleetv1alpha1.NeedsAction(r.Outcome, r.Properties[fleetv1alpha1.PropertyUrgency]) {
              wanted = append(wanted, keyOf(refOf(r.Resource)))
          }
      }
      needsAction, err := labels.Parse(clusterv1alpha1.LabelUrgency + " in (Immediate,OutOfCycle)")
      require.NoError(t, err)
      var namespaced clusterv1alpha1.ResourceReportList
      require.NoError(t, spoke.List(t.Context(), &namespaced, client.MatchingLabelsSelector{Selector: needsAction}))
      var clusterScoped clusterv1alpha1.ClusterResourceReportList
      require.NoError(t, spoke.List(t.Context(), &clusterScoped, client.MatchingLabelsSelector{Selector: needsAction}))
      got := make([]client.ObjectKey, 0, len(namespaced.Items)+len(clusterScoped.Items))
      for _, r := range namespaced.Items {
          got = append(got, client.ObjectKeyFromObject(&r))
      }
      for _, r := range clusterScoped.Items {
          got = append(got, client.ObjectKeyFromObject(&r))
      }
      require.ElementsMatch(t, wanted, got)
      require.ElementsMatch(t, []client.ObjectKey{shopKey, adminKey}, got)
  }
  ```

- [ ] **Step 3: Run them, and see them bite.** Run: `go test ./internal/controller/hub/reports/`. Expected: PASS. Drop
  the label's read in `list`'s loop of ClusterResourceReports for a moment: the first test fails on the second
  comparison's write. Let a pass give its step in `build`: the second fails. Undo both.
- [ ] **Step 4: The README.** In the lines on the reports: each carries the most urgent step of its results as the
  label `cluster.vexplain.bedag.ch/urgency`, so that a namespace's viewers list the reports that need action with
  `kubectl get resourcereports -n team-a -l 'cluster.vexplain.bedag.ch/urgency in (Immediate,OutOfCycle)'`.
- [ ] **Step 5: Run** `make manifests generate && git status --short` (the picks' files alone) and `make test`.
  Expected: PASS.
- [ ] **Step 6: Commit** (`feat: a report carries its most urgent step as a label`).

### Task 4: A report that can't hold its rows keeps their step **[call]**

**Files:**
- Modify: `internal/controller/hub/reports/build.go`, `compare.go`, `api/cluster/v1alpha1/report_types.go`
- Test: `internal/controller/hub/reports/compare_test.go`

**Interfaces:**
- Consumes: `Content.Urgency` and `urgencyRank` (task 3).
- In `reports`:
  ```go
  // mostUrgent returns the most urgent step that a row which neither passes nor skips holds as its result's own
  // urgency; empty without one.
  func mostUrgent(rows []row) string
  // errorReport returns what a report holds that can't hold its rows: row alone, under scope, a summary of one
  // error, and urgency, the step of the results that it stands for.
  func errorReport(scope clusterv1alpha1.ReportScope, row clusterv1alpha1.ReportResult, urgency string) Content
  ```
  `build` takes `Content.Urgency` from `mostUrgent`, and `refusalReport` passes `want.Urgency`. `plan.unplaced`
  becomes a `map[client.ObjectKey]Content`: the error report of each resource that discovery can't place, with
  `mostUrgent` of its rows and no scope, which `found` takes from the report that the cluster holds.
- `clusterv1alpha1.LabelUrgency`'s comment adds that a report that holds one error row in place of its rows carries
  the step of the results that it stands for.

- [ ] **Step 1: Write the failing tests** in `compare_test.go`:
  - `TestARefusedReportsErrorRowCarriesTheStepOfItsResults` replaces `TestARefusedReportsErrorRowCarriesNoUrgency`,
    with its set-up and refusals. Both reports, shop's, which is updated, and team-b's, which is created, hold the
    error row, `summary(0, 0, 0, 1, 0)` and the labels
    `{ManagedByLabel: ManagedBy, clusterv1alpha1.LabelUrgency: immediate}`, and a second comparison writes nothing.
    Then, for review focus 3, `change` both fails to `urgent(…, scheduled)`: the next comparison, with the spoke still
    refusing, writes each report once, and each holds its error row and the label `Scheduled`.
  - `TestAnUnplacedResourcesErrorRowCarriesTheStepOfItsResults`, for review focus 4: `widget("w1")`, of a kind that
    `mapper()` doesn't serve, with the results `on(w1, urgent(shopPassed, immediate))` and
    `on(w1, urgent(shopFailed, outOfCycle))`, and a labelled report of w1 from before, made as in
    `TestAResourceThatDiscoveryCantPlaceShowsAnError`. After a comparison:

    ```go
    _, c := reportAt(t, spoke, w1Key)
    require.Equal(t, Content{Scope: scope, Summary: summary(0, 0, 0, 1, 0),
        Results: []clusterv1alpha1.ReportResult{{Source: Source, Policy: cves, Result: clusterv1alpha1.ResultError,
            Message: ptr.To("the kind Widget.example.com isn't served by the cluster's API")}},
        Urgency: outOfCycle, // the fail's step, not the pass's
    }, c)
    ```

    and a second comparison writes nothing.
- [ ] **Step 2: Run them, and see them fail.** Run: `go test ./internal/controller/hub/reports/ -run
  'ErrorRowCarriesTheStep'`. Expected: FAIL, without the label.
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4: Run the package, and see it pass,** `TestAResourceThatDiscoveryCantPlaceShowsAnError` among its tests,
  whose results are passes and give no step: `go test ./internal/controller/hub/reports/`.
- [ ] **Step 5: Commit** (`feat: a report that can't hold its rows keeps their step`)**, and open PR 3.**

## PR 4: the columns

### Task 5: The spoke's tables of reports

**Files:**
- Modify: `internal/apiserver/cluster/kinds.go`, `README.md`
- Test: `internal/apiserver/cluster/kinds_test.go`, `internal/apiserver/registry/registry_test.go`,
  `test/e2e/reports_test.go`

**Interfaces:**
- Consumes: `clusterv1alpha1.LabelUrgency` (task 3).
- In `cluster`: `reportColumns []registry.Column`, the `Columns` of both report kinds, as the global constraints'
  table has them; `countColumn(name, description string, priority int32, count func(v1alpha1.ReportSummary) *int32)
  registry.Column`, whose cell is an `int64`, since a table row's deep copy takes no `int32`, or nil without the
  count; `asReport(obj runtime.Object) *v1alpha1.ResourceReport`.

- [ ] **Step 1: Bring the draft's commit.** `git switch -c feat/namespace-view-columns feat/namespace-view-urgency`,
  then `git cherry-pick -n 50c95089`. It brings the columns and
  `TestTheReportsTablesShowTheResourceTheUrgencyAndTheCounts`: for both kinds, the names, priorities and types of the
  table, the cells with the label and every count, and nil cells without the label and a count; the registry's test
  keeps the default table for a kind without columns.
- [ ] **Step 2: Run them, and see them bite.** Run:
  `go test ./internal/apiserver/cluster/ ./internal/apiserver/registry/`. Expected: PASS. Take
  `Columns: reportColumns` from `resourcereports` for a moment: the test fails. Undo.
- [ ] **Step 3: Write the e2e check of review focus 5.** In `test/e2e/reports_test.go`, the spec "a namespace's users
  read only their own namespace's reports" also reads team-a's table as `reportsOwner`, inside its first `Eventually`,
  from kubectl's standard output alone, as the spec of the field selectors does, so that no warning comes first:

  ```go
  plain, err := utils.RunStdout(exec.Command("kubectl", "get", "resourcereports.cluster.vexplain.bedag.ch",
      "-n", "team-a", reportsOwner))
  g.Expect(err).NotTo(HaveOccurred(), plain)
  g.Expect(strings.SplitN(plain, "\n", 2)[0]).To(MatchRegexp(
      `^NAME\s+KIND\s+RESOURCE\s+URGENCY\s+FAILED\s+OPEN\s+NOT CHECKED\s+AGE\s*$`))
  g.Expect(plain).To(MatchRegexp(`(?m)^` + scannedA.Name + `\s+StatefulSet\s+scanned\s`))
  wide, err := utils.RunStdout(exec.Command("kubectl", "get", "resourcereports.cluster.vexplain.bedag.ch",
      "-n", "team-a", "-o", "wide", reportsOwner))
  g.Expect(err).NotTo(HaveOccurred(), wide)
  g.Expect(strings.SplitN(wide, "\n", 2)[0]).To(MatchRegexp(
      `^NAME\s+KIND\s+RESOURCE\s+URGENCY\s+FAILED\s+OPEN\s+NOT CHECKED\s+AGE\s+PASSED\s+SKIPPED\s*$`))
  ```

  Run: `go vet -tags e2e ./test/e2e/`. Expected: no error.
- [ ] **Step 4: The README.** In the lines on the reports: kubectl shows each report's resource, its step and its
  counts, KIND, RESOURCE, URGENCY, FAILED, OPEN (what no rule settled yet), NOT CHECKED and AGE, and with `-o wide`
  PASSED and SKIPPED.
- [ ] **Step 5: Run `make test`, then the end-to-end suite** as the global constraints say. Expected: PASS.
- [ ] **Step 6: Commit** (`feat: kubectl shows a report's resource, urgency and counts`)**, and open PR 4.**
