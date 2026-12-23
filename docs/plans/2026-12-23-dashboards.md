# The SOC's dashboards: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** vexplain ships the SOC's five Grafana dashboards as JSON, held to their design by tests, with a guide by
which an admin connects any Grafana to the hub, with each person's token from any OIDC provider, or with the admins'
fallback where the hub's kube-apiserver can't take Grafana's tokens.

**Architecture:** three pull requests, stacked on the view for namespace users, each useful and green alone. The first
brings the documents. The second ships the five dashboards in `config/grafana/` with the tests that hold them to the
design, an end-to-end spec that sends every request of every dashboard as the subjects that the design names, and
`make build-installer` puts them beside `install.yaml`. The third brings the admins' guide, `docs/dashboards.md`, and
a test that every authentication file of the guides is one that the kube-apiserver loads.

**Tech stack:** Grafana dashboards of `schemaVersion` 41, tried with Grafana 13.3 and the Infinity data source 4.1.9
(its backend parser, whose root selector takes JSONata); Go tests in `hack/` with testify, the e2e suite with Ginkgo on
kind, and `k8s.io/apiserver` v0.37's own validation of an `AuthenticationConfiguration`. No new dependency.

**Spec:**
- [the SOC's dashboards](../design/dashboards.md), whose changes of 2026-12-23 the owner approved, with this plan, on
  2026-12-23, and decisions
  [0037](../decisions/0037-dashboards-read-with-each-persons-token.md) and
  [0038](../decisions/0038-dashboards-say-what-they-cant-speak-for.md);
- what it changes: [the fleet view's guide](../fleet-view.md), section "Dashboards", and the README.

## The pull requests

| # | Branch | What it brings | What it costs at an upgrade |
|---|---|---|---|
| 1 | `docs/dashboards-design` | The design, records 0037 and 0038, and this plan | Nothing |
| 2 | `feat/dashboards` | The five dashboards in `config/grafana/`, the tests that hold them to the design, the e2e spec of their requests, and the dashboards in `dist/grafana/` beside `install.yaml` | Nothing: a site provisions the dashboards and binds the role, as PR 3's guide says |
| 3 | `docs/dashboards-guide` | The admins' guide, `docs/dashboards.md`; the fleet view's guide points to it, and its sketch of one issuer told apart by `azp` is one that the kube-apiserver loads | Nothing |

- **The pull requests come in their order,** each branched from the one before, which is its base until that one is
  merged. PR 1 is branched from the teams' view's last branch, `feat/namespace-view-columns`, or from `main` once the
  teams' view has merged. The owner merges.
- **PR 2 needs both stacks below it:** the bound's PR 5, which lets `vexplain-hub-dashboard-reader` list results, and
  the teams' view's PR 2, which gives every result the label `fleet.vexplain.bedag.ch/namespace` that the Namespace
  dropdown selects by. `config/apiserver/hub/roles.yaml` holds what the dashboards need then; this plan doesn't touch
  it.
- **Shared files:** PR 1 adds a line each to `docs/decisions/README.md`, `docs/design/architecture.md` and
  `AGENTS.md`, beside the bound's and the teams' view's. PR 3 changes `docs/fleet-view.md` in its section
  "Dashboards" alone, in other paragraphs than the sentence that the teams' view's PR 1 adds there; the bound's PRs 3
  and 5 change other sections.
- **The draft's work is reused as it is,** from the branch `docs/dashboards`, which also holds the draft's samples and
  is never merged or pushed: the documents and `config/grafana/` as they stand there, and its commits 3b3942d1 (the
  tests of the JSON), 9a71c333 (the e2e spec) and 9b52d100 (the test of the guides' files, with the sketch that it
  fixes). The documents of the teams' view, which that branch holds too, come with the teams' view's PR 1.
- **Tried on 2026-12-23,** on main (78a7e53b) with the bound's documents and role and the teams' view's documents and
  namespace label applied first: PR 1's documents apply, the shared files take only the lines of task 1, and every
  relative link of the three documents resolves; the three picks apply without a conflict; `go test ./hack/`,
  `go test ./internal/setup/`, `go vet -tags e2e ./test/e2e/`, `go build ./...`, `hack/check-comments.sh` and
  golangci-lint over `hack` and the e2e suite pass; each new test fails where a step says it bites. The e2e spec's
  requests were sent to the hub of the draft's samples on kind, as its three specs send them, with the outcomes that
  they expect. The e2e suite itself, `make test` as a whole and `make test-postgres` weren't run.

## Where the plan is more exact than the design

- **[call] The JSON is kept by hand,** and the command that wrote it, `hack/dashboards/dashboards`, stays on the draft's
  branch. The JSON is what a site provisions and what a reviewer reads; the owner wants few scripts and plain
  standard tools. What the command kept alike by construction, the tests of task 2 keep alike by checking it: the
  selections of results, the narrowing of every list, the requirements of the dropdowns, the text on every panel that
  asks the hub, the owner's expression, the keys of a join and the series that the panels read. A change of a shared
  piece touches up to five files, and the tests name each one that disagrees.
- **[call] The samples stay out:** `hack/dashboards/` (`up.sh`, `mockfleet`, Keycloak, Grafana's provisioning) and the
  samples for teams (e9bd72bb) stay on the draft's branch. The e2e spec checks what vexplain ships against a real hub,
  the role and the requests, and the guide carries the setup; the per-person token's check is the kube-apiserver's
  own, which the guide shows with `kubectl auth whoami`, and the test of task 4 holds its files.
- **The e2e spec checks the requests, not Grafana:** it reads each request of each dashboard from the JSON, fills the
  variables as the dropdowns' hidden variables make them, and sends it through the kube-apiserver by impersonation, as
  Grafana's prefixed group and as the fallback's ServiceAccount. Infinity's expressions and Grafana's transformations
  aren't run there; the design's trial on kind ran them.
- **The guides' authentication files load:** a test decodes each `AuthenticationConfiguration` of the guides and
  validates it as the kube-apiserver does, CEL included. It found the fleet view's sketch of one issuer refused, which
  the design's section 5.3 says: the fix comes with the test, in PR 3.
- **The review of the finished dashboards** changed what they claim: a count is known only where every playbook has
  judged the cluster, no panel without rows says more than that nothing is listed, Cluster narrows the rows too,
  Workloads counts workloads, a link keeps the data sources and the dropdowns, and an empty list shows no red mark. The
  design's sections 3, 4.1 and 6 say so, and the tests of task 2 hold what the JSON can show.
- **The release:** `make build-installer` copies the five files to `dist/grafana/`, beside `dist/install.yaml` and
  `dist/monitoring.yaml`.
- **The statuses** of the design, 0037 and 0038 say that the owner approved them, on the day of the approval of this
  plan, the design's **[new call]**s read **[call]**, and its sections 8, 10 and 11 say what this plan's two calls
  decide (task 1).
- **Should the owner turn a call at this plan's review,** the plan follows the design:

  | The design's call | The tasks that change |
  |---|---|
  | The package's page names no owner (3.3) | 2: the package's rows get the presence rows and an Owner column |
  | One key, a constant that the site sets (3.6) | 2, and 5's step that sets the key |
  | The workload's own label first (3.6) | 2: the owner's expression and the test's `ownerOf` |
  | The presence rows of each workload (3.6), and the expressions in the requests (4.1) | 2 and 3 |
  | Any OIDC provider, Grafana's entry alone, no proxy that impersonates (5.2, 5.3, 5.7) | 5 |
  | The fallback: its account, its token of 30 days, its organization and its membership (5.9) | 3's fallback account, and 5 |

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or pull
  requests. Descriptions are short, with the upgrade's cost of the table above.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit.
- `make test-e2e` runs at the last task of PR 2, on kind clusters of its own:
  `make test-e2e KIND_CLUSTER=dashboards-e2e E2E_KUBECONFIG="$PWD/bin/dashboards-e2e.kubeconfig"`, then
  `make cleanup-test-e2e` with the same variables. Never while another session's suite runs: they share the registry
  on `127.0.0.1:5001`. No real model calls: the suite has its scripted model.
- kind only, with a kubeconfig of its own; never another cluster, and no live access.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data: fixtures use `cluster-a`, `team-a`, `team-d`, `artifacts.example` and `CVE-2099-0001`; no name,
  label key or figure of a real platform goes into a commit, a guide or a pull request. The samples' owner key is
  `team`.
- Exact names and values, copied from the spec:
  - the dashboards, by file and `uid`: `needs-action.json` `vexplain-needs-action`, `vulnerability.json`
    `vexplain-vulnerability`, `package.json` `vexplain-package`, `images.json` `vexplain-images`, `health.json`
    `vexplain-health`; each with the tag `vexplain`, `editable: false`, and the data source variables `hub` (type
    `yesoreyeram-infinity-datasource`) and `prometheus`;
  - results are listed by `fleet.vexplain.bedag.ch/needs-action=Immediate`, `=OutOfCycle`,
    `finding.vexplain.bedag.ch/vulnerabilityID=${vulnerability}` or
    `fleet.vexplain.bedag.ch/finding=none${playbookLabel}` alone, followed by `${clusterLabel}${namespaceLabel}`
    where the page has the Cluster dropdown, else `${namespaceLabel}`; rows end with `${clusterField}${namespaceField}`
    or `${namespaceField}` in the same way; only a summary asks for a page, `limit=1`;
  - a hidden requirement makes `""` for All (`*`), `,<key>=<value>` for a value, and `,<key>=?` for no choice;
  - the owner: the constant variable `owner`, `team` as shipped; the expression
    `[data.workloads.labels[key = "${owner}"].value, data.workloads.namespaceLabels[key = "${owner}"].value,
    data.workloads.namespaceAnnotations[key = "${owner}"].value][0]`;
  - the panels' text of the hub's statuses, word for word: `If it shows 429 Too Many Requests, the hub was busy:
    Grafana doesn't ask again by itself, so refresh in a moment. 403 Forbidden: your groups may not read this. 410
    Gone: the answer would be more than the hub gives at once, so narrow the page, such as to one namespace.`;
  - Grafana's prefix `grafana:`, and the SOC's group `grafana:soc` in examples;
  - the fallback: the ServiceAccount `vexplain-dashboards` in `vexplain-hub`, the ClusterRoleBinding
    `vexplain-dashboards-fallback` to `vexplain-hub-dashboard-reader` alone, a token of `--duration=720h`.

## Review focus

1. **A dropdown that has no choice,** as Playbook when Prometheus doesn't answer: the hub refuses the list with 400, so
   that its panels show their red mark, never a false "none listed". Task 2,
   `TestAChoiceThatIsNoneIsAQueryTheHubRefuses`, and task 3, "refuses a list whose dropdown has no choice".
2. **A group that the role isn't bound to,** and the two subjects that it is: every request of every dashboard is
   forbidden to the first, and answers for Grafana's prefixed group and the fallback's account alike, on All and
   narrowed. Task 3, "answers every request of every dashboard for the dashboard role alone".
3. **A reader without the withheld fields:** the presence rows come without their owner fields, so Owner reads –; with
   the dashboard role they carry them. Task 3, "gives the dashboard role the owners of the presence rows".
4. **A series renamed or dropped in vexplain's code:** a panel would read "not known" forever, and look like an
   outage. Task 2, `TestTheDashboardsReadOnlySeriesThatVexplainTells`.
5. **An authentication file of a guide that the kube-apiserver refuses:** it keeps the file that it had and says so
   only in its log, so an admin who follows the guide sees nothing. Task 4, `TestTheGuidesAuthenticationFilesLoad`.

## The files

| File | What changes |
|---|---|
| `docs/design/dashboards.md`, `docs/decisions/0037-…`, `0038-…`, this plan; a line each in `docs/decisions/README.md`, `docs/design/architecture.md` and `AGENTS.md` | PR 1 |
| `config/grafana/*.json`, `hack/dashboards_test.go`, `hack/guide_test.go` (`codeSeries`), `Makefile` (`build-installer`), `.github/workflows/images.yml`, `test/e2e/dashboards_test.go` | PR 2 |
| `docs/dashboards.md`, `hack/guide_test.go` (the guides' files and bindings), `docs/fleet-view.md` (section "Dashboards"), `README.md` | PR 3 |

---

## PR 1: the documents

### Task 1: The design, records 0037 and 0038, and this plan, on the stack

**Files:**
- Create: `docs/design/dashboards.md`, `docs/decisions/0037-dashboards-read-with-each-persons-token.md`,
  `docs/decisions/0038-dashboards-say-what-they-cant-speak-for.md`, `docs/plans/2026-12-23-dashboards.md`
- Modify: `docs/decisions/README.md`, `docs/design/architecture.md`, `AGENTS.md`

- [ ] **Step 1: Make the branch and bring the documents that hold the dashboards alone.**

  ```bash
  BASE=feat/namespace-view-columns  # main, once the teams' view has merged
  git switch -c docs/dashboards-design "$BASE"
  git diff a5edfff5 docs/dashboards -- docs/design/dashboards.md \
    docs/decisions/0037-dashboards-read-with-each-persons-token.md \
    docs/decisions/0038-dashboards-say-what-they-cant-speak-for.md docs/plans/2026-12-23-dashboards.md | git apply -3
  ```

- [ ] **Step 2: Add the shared lines by hand,** since `docs/dashboards` holds the teams' view's beside them. After the
  line of 0036 in `docs/decisions/README.md`:

  ```markdown
  | [0037](0037-dashboards-read-with-each-persons-token.md) | Dashboards read the hub with each person's own token, which the hub's cluster prefixes |
  | [0038](0038-dashboards-say-what-they-cant-speak-for.md) | vexplain ships five dashboards that ask the hub little, and say what they can't speak for |
  ```

  Before the row of the view for namespace users in `docs/design/architecture.md`:

  ```markdown
  | [The SOC's dashboards](dashboards.md) | What the SOC looks up in Grafana, and how Grafana reads the hub with each person's own token |
  ```

  After the line of metrics and alerts among the design documents of `AGENTS.md`:

  ```markdown
  - **What the SOC looks up in Grafana, and how an admin connects Grafana to the hub:** [the SOC's dashboards](docs/design/dashboards.md).
  ```

- [ ] **Step 3: Mark them approved, and bring the design in line with this plan's two calls.** 0037's and 0038's
  status lines say `Accepted on <the day the owner approved this plan>`, and no longer that the changes of 2026-12-23
  wait for the owner's review. The design's status line says the same, and its **[new call]**s read **[call]**; a call
  that the owner turned is written as the owner decided. Where the design says how the dashboards are made and tried:
  section 8's second bullet says that the JSON is kept by hand and held to the design by the tests of
  `hack/dashboards_test.go`; section 10 names those tests, the e2e spec and `make build-installer` in place of the
  command and `mockfleet`; section 11 says that the samples on kind stay on the draft's branch, and that the
  repository's tests are those of this plan; 0038's first bullet says "kept by hand, and checked by tests" in place of
  "A small command writes them".
- [ ] **Step 4: Check what it brings.** Run: `git diff --stat "$BASE"`. Expected: the seven files, and in the three
  shared ones only the lines of step 2. Run, for the relative links:

  ```bash
  for f in docs/design/dashboards.md docs/decisions/0037-*.md docs/decisions/0038-*.md; do
    grep -o '](\([^)#]*\)' "$f" | sed 's/^](//' | grep -v '^http' | sort -u |
      while read -r l; do [ -e "$(dirname "$f")/$l" ] || echo "$f: $l"; done
  done
  ```

  Expected: no output, since the bound's and the teams' view's documents are on the stack.
- [ ] **Step 5: Commit** (`docs: the SOC's dashboards (0037, 0038), and their plan`)**, and open PR 1** onto `$BASE`.

## PR 2: the dashboards

### Task 2: The five dashboards, and the tests that hold them to the design

**Files:**
- Create: `config/grafana/needs-action.json`, `vulnerability.json`, `package.json`, `images.json`, `health.json`,
  `hack/dashboards_test.go`
- Modify: `hack/guide_test.go`, `Makefile`, `.github/workflows/images.yml`

**Interfaces:**
- Produces, in the tests of package `hack`:
  ```go
  // codeSeries returns the series that the Go code of the repository registers, the collectors' modules included.
  func codeSeries(t *testing.T) []string
  // readDashboards returns the dashboards of config/grafana, by file.
  func readDashboards(t *testing.T) map[string]dashboard
  // hubRequests returns every request of d to the hub, the variables' among them.
  func hubRequests(d dashboard) []hubRequest // hubRequest{where, path, root, parser string; params map[string]string}
  ```
  `TestTheGuideNamesEverySeries` reads its series from `codeSeries`, unchanged in what it checks.

- [ ] **Step 1: Bring the tests first.** `git switch -c feat/dashboards docs/dashboards-design`, then
  `git cherry-pick 3b3942d1`. It brings `hack/dashboards_test.go` and `codeSeries`:
  `TestTheDashboardsAreTheFive`, `TestNoPanelListsResultsWithoutALabelSelector`, `TestEveryListIsNarrowedOnItsPage`,
  `TestAChoiceThatIsNoneIsAQueryTheHubRefuses`, `TestEveryPanelThatAsksTheHubSaysWhatItsErrorsMean`,
  `TestTheOwnerIsReadByTheSettingAlone`, `TestEveryJoinOfResultsAndTheirPresenceRowsHasOneKey` and
  `TestTheDashboardsReadOnlySeriesThatVexplainTells`.
- [ ] **Step 2: See them fail without the dashboards.** Run:
  `go test ./hack/ -run 'Dashboard|Panel|Owner|Choice|Join|Series'`. Expected: FAIL, with `TestTheDashboardsAreTheFive`
  finding no file in `config/grafana`.
- [ ] **Step 3: Bring the dashboards.** `git diff a5edfff5 docs/dashboards -- config/grafana/ | git apply`, five new
  files. Run: `make kustomize promtool && go test ./hack/`. Expected: PASS, every test of the package.
- [ ] **Step 4: See each test bite.** Make each change, run the test that the table names, and undo with
  `git checkout -- config/grafana`. Expected: each fails, and passes again after the undo.

  | Change | Test that fails |
  |---|---|
  | `images.json`: a query's `"parser": "backend"` to `"frontend"` | `TestTheDashboardsAreTheFive` |
  | `needs-action.json`: `fleet.vexplain.bedag.ch/needs-action=OutOfCycle` to `fleet.vexplain.bedag.ch/cluster=cluster-a` | `TestNoPanelListsResultsWithoutALabelSelector` |
  | `vulnerability.json`: `each=workloads${namespaceField}` to `each=workloads` | `TestEveryListIsNarrowedOnItsPage` |
  | `needs-action.json`: a requirement's first `=?\"}]` to `=\"}]` | `TestAChoiceThatIsNoneIsAQueryTheHubRefuses` |
  | `package.json`: `410 Gone: the answer would be` to `410 Gone: an answer would be` | `TestEveryPanelThatAsksTheHubSaysWhatItsErrorsMean` |
  | `images.json`: `namespaceLabels[key = \"${owner}\"]` to `namespaceLabels[key = \"team\"]` | `TestTheOwnerIsReadByTheSettingAlone` |
  | `vulnerability.json`: `{\"Key\": resource.cluster & \"/\" & resource.namespace` to `{\"Key\": resource.namespace & \"/\" & resource.cluster` | `TestEveryJoinOfResultsAndTheirPresenceRowsHasOneKey` |
  | `health.json`: `vexplain_rows_missing_records` to `vexplain_rows_missing` | `TestTheDashboardsReadOnlySeriesThatVexplainTells` |

- [ ] **Step 5: Ship them beside the install.** In `Makefile`, `build-installer` ends with
  `mkdir -p dist/grafana && cp config/grafana/*.json dist/grafana/`, and its help names the dashboards for Grafana.
  Run: `make build-installer && ls dist/grafana`. Expected: the five files. In
  `.github/workflows/images.yml`, the release step also uploads `dist/grafana/*.json`.
- [ ] **Step 6: Commit** (`feat: ship the SOC's five dashboards, beside the install`).

### Task 3: Every request of the dashboards, as their subjects, on kind

**Files:**
- Create: `test/e2e/dashboards_test.go`

**Interfaces:**
- Consumes, of the e2e suite: `kubectl`, `k8s`, `linkedDeployment`, `linkedDigest`, `collectLabel`, `ownerLabel`,
  `collectedCVEs`, `hubCluster`, `collectTimeout`, `utils.GetProjectDir`.
- Produces: `dashboardRequests(values map[string]string) []string`, the address of each request of the dashboards
  with the values in place of their variables; `dashboardsOnAll()` and `dashboardsOnTeamD()`, the values with every
  dropdown on All, and narrowed to `cluster-a` and `team-d`.

- [ ] **Step 1: Bring the spec.** `git cherry-pick 9a71c333`. "The SOC's dashboards" binds
  `vexplain-hub-dashboard-reader` to `grafana:soc` and to the ServiceAccount `team-d/e2e-dashboards`, runs the suite's
  linked image in `team-d` with the owner's label `team-d`, and checks:
  - "answers every request of every dashboard for the dashboard role alone, and refuses it to other groups": on All and
    narrowed, each request answers as `grafana:someone` in `grafana:soc` and as the account, and is `Forbidden` in
    `grafana:other`;
  - "refuses a list whose dropdown has no choice, so that its panels show their red mark": the list of the images that
    can't be judged, with `,fleet.vexplain.bedag.ch/playbook=?`, gets `BadRequest`;
  - "gives the dashboard role the owners of the presence rows, and a role without withheld fields none": the presence
    rows of `team-d` carry `{key: e2e.vexplain.bedag.ch/owner, value: team-d}` among `namespaceLabels` for
    `grafana:soc`, and none for a group bound to `get` on the presence type's rows without `evidencerows/withheld`.
- [ ] **Step 2: Check that it builds.** Run: `go vet -tags e2e ./test/e2e/`. Expected: no output.
- [ ] **Step 3: Run the e2e suite** as the global constraints say. Expected: PASS, the three specs among them. Delete
  the clusters afterwards.
- [ ] **Step 4: Commit** (the pick is the commit)**, and open PR 2.**

## PR 3: the admins' guide

### Task 4: Every authentication file of the guides is one that the kube-apiserver loads

**Files:**
- Modify: `hack/guide_test.go`, `docs/fleet-view.md`

**Interfaces:**
- Produces, in the tests of package `hack`: `yamlBlock`, the pattern of a fenced YAML block of a guide, and
  `TestTheGuidesAuthenticationFilesLoad`, which decodes each `AuthenticationConfiguration` of the guides that it names
  with the scheme of `k8s.io/apiserver/pkg/apis/apiserver/install`, strictly, and requires
  `validation.ValidateAuthenticationConfiguration(authenticationcel.NewDefaultCompiler(), &c, nil)` to be empty.

- [ ] **Step 1: Bring the test and the fix.** `git switch -c docs/dashboards-guide feat/dashboards`, then
  `git cherry-pick 9b52d100`. It brings the test over `docs/fleet-view.md`, and the guide's sketch of one issuer told
  apart by `azp` as it was tried on kind: `!has(claims.groups) ? [] :` before it, `dyn(claims.groups)` before
  `filter` and `map`, and a sentence on why.
- [ ] **Step 2: See it bite.** Put the sketch's `dyn(claims.groups)` back to `claims.groups` for a moment. Run:
  `go test ./hack/ -run TestTheGuidesAuthenticationFilesLoad`. Expected: FAIL with `expression of type 'any' cannot be
  range of a comprehension`. Undo, run it again. Expected: PASS.
- [ ] **Step 3: Commit** (the pick is the commit).

### Task 5: The admins' guide, `docs/dashboards.md`

**Files:**
- Create: `docs/dashboards.md`
- Modify: `hack/guide_test.go`, `docs/fleet-view.md`, `README.md`

**Interfaces:**
- Consumes: `yamlBlock` (task 4).
- Produces: `TestTheDashboardsGuideBindsTheDashboardRoleAlone`, and `../docs/dashboards.md` among the guides of
  `TestTheGuidesAuthenticationFilesLoad`.

- [ ] **Step 1: Write the failing tests.** Add `"../docs/dashboards.md"` to the guides of
  `TestTheGuidesAuthenticationFilesLoad`, and:

  ```go
  // TestTheDashboardsGuideBindsTheDashboardRoleAlone checks the bindings that the admins' guide of the dashboards
  // shows: each binds vexplain-hub-dashboard-reader, to a group with Grafana's prefix or to the fallback's account,
  // and never to system:authenticated, which every prefixed token holds too.
  func TestTheDashboardsGuideBindsTheDashboardRoleAlone(t *testing.T)
  ```

  It reads each YAML document of the guide's blocks into an `rbacv1.ClusterRoleBinding`, and for each of kind
  `ClusterRoleBinding` or `RoleBinding` requires `RoleRef.Name == "vexplain-hub-dashboard-reader"`, each `Group`
  subject's name to start with `grafana:`, each `ServiceAccount` subject to be `vexplain-dashboards`, no subject of
  another kind, and at least one binding in the guide.
- [ ] **Step 2: Run them.** Run: `go test ./hack/ -run 'TestTheGuidesAuthenticationFilesLoad|TestTheDashboardsGuide'`.
  Expected: FAIL, as `docs/dashboards.md` doesn't exist.
- [ ] **Step 3: Write the guide,** for an admin at another site, who plugs Grafana in from it alone, in the design's
  words and values (sections 3.6, 5, 8 and 9), with Keycloak as the example and any OIDC provider in view:
  1. **What you need:** Grafana with the Infinity data source, as tried, Grafana 13.3 and Infinity 4.1.9; an OIDC
     provider whose access token is a JWT; a kube-apiserver of the hub's cluster of Kubernetes 1.34 or later, whose
     `--authentication-config` the platform may change; a network path from Grafana to it, and from it to the
     provider.
  2. **The dashboards:** from `dist/grafana/` of a release, or `config/grafana/`; setting the owner's key, the constant
     `owner`, before provisioning, with one line of `jq` over the five files; provisioning them in a folder, with
     `editable` kept off; the two data source variables.
  3. **The identity provider:** the design's table of what it gives, with Keycloak's way of giving each (the client
     `grafana`, an audience mapper, a group mapper without the full path, refresh tokens); the notes on Entra ID,
     Okta, Auth0, Dex and Google from the design's section 5.2; how to check a token with `kubectl auth whoami`.
  4. **The kube-apiserver:** Grafana's entry alone, as a complete `AuthenticationConfiguration`; the issuer of
     Grafana's own beside kubectl's, as a complete file; the second way's file, which the fleet view's guide holds;
     `--authentication-config` and its reload; `discoveryURL` and the provider's authority.
  5. **Grafana:** the sign-in (generic OAuth, `use_refresh_token`, `use_pkce`, the login and groups attribute paths,
     Viewer for the SOC); the data source, provisioned, with `oauthPassThru`, allowed hosts set to the hub's
     kube-apiserver alone and its authority; the query cache off; snapshots and public dashboards off.
  6. **The binding** of `vexplain-hub-dashboard-reader` to `grafana:soc`, and its check with
     `kubectl auth can-i --as=grafana:someone --as-group=grafana:soc`.
  7. **Where the kube-apiserver can't take Grafana's tokens: the fallback,** with the design's cases: the account and
     its binding (the design's YAML); the token, `kubectl -n vexplain-hub create token vexplain-dashboards
     --duration=720h`, whose `-o yaml` says when it ends; its renewal, and its revocation by making the account anew;
     an organization of Grafana's for the admins, with their group mapped into it at sign-in
     (`GF_AUTH_GENERIC_OAUTH_ORG_ATTRIBUTE_PATH`, `GF_AUTH_GENERIC_OAUTH_ORG_MAPPING`), holding the token's data
     source (`auth_method: bearerToken`, allowed hosts), a Prometheus data source and the same dashboards; data source
     permissions in their place in Grafana Enterprise and Cloud; what a member of that organization can still send.
  8. **What runs without a person:** Grafana's alerting, reports and image renderer get no token; alerts come from
     Prometheus.
- [ ] **Step 4: Point the fleet view's guide at it.** In `docs/fleet-view.md`, section "Dashboards", the first
  paragraph names `docs/dashboards.md` for Grafana, and "One token for everybody" says that it serves scripts, and
  that Grafana's is the admins' fallback of the dashboards' guide.
- [ ] **Step 5: The README.** Among its documents, after the fleet view's line:

  ```markdown
  - [The SOC's dashboards](docs/dashboards.md), for admins who connect Grafana, on its [design](docs/design/dashboards.md)
  ```
- [ ] **Step 6: Run the tests.** Run: `go test ./hack/`. Expected: PASS. Put `system:authenticated` as a subject of the
  guide's binding for a moment: `TestTheDashboardsGuideBindsTheDashboardRoleAlone` fails. Undo.
- [ ] **Step 7: Commit** (`docs: the admins' guide to the SOC's dashboards`)**, and open PR 3.**
