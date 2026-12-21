# The fleet view: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** people and dashboards look up any evidence of the fleet as rows on the hub, and find the results about one
finding, each with the rights that RBAC gives them.

**Architecture:** eight pull requests, each useful on its own. The first gives Results labels and columns. The second
reads a type's JSON Schema as a table, in a package of its own. The others build the kind `EvidenceRow`: the hub's API
server follows its own evidence into a SQLite file beside its store, and answers every list from one snapshot of that
file.

**Tech stack:** Go, `k8s.io/apiserver`, SQLite through `modernc.org/sqlite`, the Prometheus client that the API server
has already, controller-runtime and envtest, Ginkgo for e2e on kind. No new dependency.

**Spec:** [fleet view](../design/fleet-view.md); decisions [0029](../decisions/0029-evidence-as-rows.md),
[0030](../decisions/0030-rows-in-a-file-of-their-own.md) and [0031](../decisions/0031-labels-that-find-results.md);
[data plane](../design/data-plane.md), sections 6.2, 7.3 and 8; [collector API](../design/collector-api.md), sections 7,
8 and 11.

## The pull requests

| # | Branch | What it brings | What it costs at an upgrade |
|---|---|---|---|
| 1 | `feat/fleet-view-results` | The SOC finds everything that was decided about a vulnerability with one selector. `kubectl get results` says something | The hub writes every result once more: 4 to 7 minutes for 100,000 results, in which its one run worker does little else. With the labels alone a result keeps its time, and no report is written again. The urgency in the same release also changes the properties of nearly every result of the sample playbook, so these get a new time, and their reports are written again. Until the new manager runs, the API server refuses the old one's results, which it tries again |
| 2 | `feat/fleet-view-schemas` | A collector's author learns from an event that a type has no schema, or one that can't be read as a table | Nothing |
| 3 | `feat/fleet-view-overview` | `kubectl get evidencerows` says for each type how many subjects are current, partial, stale or missing. Two numbers for Prometheus | A new file on the hub's volume, filled at the first start, and again after each later upgrade. The memory limits stay, as measured |
| 4 | `feat/fleet-view-records` | "Which images have no SBOM?", and "what does the hub know about this namespace?" | Nothing more |
| 5 | `feat/fleet-view-lists` | A record's lists as rows: the packages of an image, the workloads that run it | The file stays below the size of the evidence: it holds no `x-vexplain-detail` document. Filling it takes seconds for 1,000 images, minutes for 10,000, and more with large SBOM documents; task 23 measures it. In one release with PR 6 |
| 6 | `feat/fleet-view-search` | "Which images hold this package?", for the whole fleet. Limits of the hub's API server that were measured with all of it | The limits stay. Whole answers end at 4 MiB of rows (about 3,200 package rows), and more than 8 lists waiting at once get 429. One fill from nothing at the rollout |
| 7 | `feat/fleet-view-names` | Images by name and tag instead of a digest, and columns with short titles | Every image is judged once more for each cluster, and so is every config-secrets record that lists a reader, as each reader now names its namespace. Presence's rows and config-secrets' rows are made again once, at the first new heartbeat; lists of the types about Image and of config-secrets wait, or ask to try again, until then. Rules read presence, exposure and config-secrets untyped until every cluster runs the new collectors. Collectors and hub may be upgraded in either order |
| 8 | `feat/fleet-view-dashboards` | A role for dashboards, and the guide for admins with both ways to sign in | Nothing |

- **PR 1 comes before the urgency of what needs action and before the metrics' counts,** which build on its labels. It
  goes out in one release with the urgency, which also has the hub write every result once more.
- **PR 2 waits for no other plan.** PRs 2 to 4 are stacked: each is branched from the one before, not from `main`. PRs
  5 to 8 come in their order, each branched from `main` once the one before is merged. PR 5 also needs PR 2.
- **PRs 5 and 6 go out in one release.** PR 5 lets in 16 whole answers of 10,000 rows at once, and PR 6 measured what
  they take of the hub's memory and cut the bound to 4 MiB of rows.
- **PR 3 is the largest,** about 1,100 lines besides its tests by an estimate, since a cache is of no use without a kind
  that asks it. Its five tasks are commits that can be read one by one. The others have 100 to 800 lines.
- **PR 7 waits for no other plan.** The field `knownExploitedSince` of what needs action comes earlier, in the release
  of PR 1, since `vulnerable-packages` has one producer, on the hub, and so is never read untyped for it. Task 26 gives
  the field its title.

## Where the plan is more exact than the approved design

Reading the code for the plan showed seven points that the design left open or got wrong. Each is in the design now:

- **A result keeps its time when only its labels are new** (section 7). With a new time, every report would be written
  again, and every open case would count from the day of the upgrade. A new property, such as the urgency, still changes
  the time.
- **At most half of the reads that the server lets in may wait for rows** (6.2). Otherwise waiting lists would shut out
  the engine's reads during a fill.
- **A file that can't be opened stops nothing** (6.4), as a full or broken one.
- **An entry inside another one that names an object is found by it** (3.4), such as a reader in config-secrets. The
  design had said so in one place, and the opposite in another.
- **A type that the caller may not read is forbidden, whether it exists or not** (5.1), and errors name only types that
  they may read.
- **One event names every type without a table** (4.4). client-go merges events that differ by their text alone, so of
  several only the first would arrive.
- **The second number for Prometheus says when the rows last held everything** (6.5), as the metrics' design has it.

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or pull
  requests. Descriptions are short.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every
  commit.
- `make test-e2e` runs on kind clusters with their own kubeconfigs only. Run it once for each pull request that the
  plan says it for, at its last task.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data: fixtures use `cluster-a`, `team-a` and `artifacts.example`.
- **Evidence and results never wait for the rows:** nothing of the rows takes a lock of the store, and an error of the
  rows' file never reaches a write, readiness or liveness.
- **Names in the rows' SQL are numbers.** Whatever comes from a schema, a record or a request is bound as a value.
- Exact names and values, copied from the spec:
  - the kind `EvidenceRow`, its resource `evidencerows`, singular `evidencerow`, short name `er`, with get and list;
  - the fields to select by: `type`, `each`, `state`, `subject.name`, `resource.cluster`, `resource.namespace`,
    `resource.kind`, `resource.name` and `data.<path>`; `!=` for `state` and `data.<path>` alone;
  - the states `Current`, `Partial`, `Stale` and `Missing`;
  - the right to a type, `get` on `evidencerows` with the type as the resource's name, and to its withheld fields,
    `get` on `evidencerows/withheld`;
  - the keywords `title`, `x-vexplain-wide` and `x-vexplain-subject-name`, beside `x-vexplain-withheld` and
    `x-vexplain-detail`;
  - the labels `finding.vexplain.bedag.ch/<field>` and `fleet.vexplain.bedag.ch/finding: none`;
  - the event `Warning NoSchema`;
  - the flags `--rows-sqlite-path` and `--rows-max-bytes` (2 GiB);
  - the roles `soc-reader` and `dashboard-reader`;
  - the metrics `vexplain_rows_missing_records` and `vexplain_up_to_date_timestamp_seconds{part="rows"}`, as the
    metrics' design names them;
  - 10,000 rows at most without a limit, the first 10 resources, 1,000 fields at most, 3 seconds of waiting, and a
    second until the next try.

## Review focus

1. **An upgrade while a cluster is out of reach.** Its stored results have no label for their finding, and the engine
   only copies them. Expected: a stored pass still turns into warn, and every kept result gets its labels. Pinned in
   task 2.
2. **Evidence and results while the rows are behind, or their file is locked, broken, full or can't be opened.**
   Expected: every read and write goes on as before, and lists of rows say what is wrong. Pinned in tasks 9, 11 and 12.
3. **A list right after a write, or in the middle of a fill.** Expected: the right rows or an error that asks to try
   again, never fewer rows. Pinned in tasks 11 and 17.
4. **Names and values that an author or a cluster chooses,** such as a field with a quote or a dot in its name, a
   label's key with a slash, and a value with a comma, a `%` or a backslash. Expected: the one row that holds it, and
   never an error of SQL. Pinned in tasks 17 and 20.
5. **A container with a read-only root and little memory.** SQLite sorts a large index in a temporary file, and fails
   with "disk I/O error" where it finds no folder for it; in memory, the sort of 1.8 million rows took 220 MB more.
   Expected: the file's own folder, and bounded memory for a record of 64 MiB. Pinned in tasks 16 and 21.

## New files

| File | Does |
|---|---|
| `internal/evidenceschema/marks.go`, `table.go` | Reads a type's schema: the fields that it marks, and the tables that its data makes |
| `api/fleet/v1alpha1/evidencerow_types.go` | The kind |
| `internal/apiserver/fleet/rows/rows.go` | What the server uses of the package: `New`, `Run`, `REST`, `Close` |
| `…/rows/file.go` | The SQLite file: how it is made, replaced and bounded |
| `…/rows/declarations.go` | What the collectors declare of each type, and a record's state |
| `…/rows/follower.go`, `metrics.go` | Keeps the file equal to the store, and says how far behind it is |
| `…/rows/choice.go` | Reads a selector, and finds what it reaches |
| `…/rows/read.go` | A record's data as rows, read as a stream |
| `…/rows/list.go` | An answer, from one snapshot |
| `…/rows/rowdata.go` | Reads a list's entries: their data, counts and resources, and what a caller may see of them |
| `…/rows/rest.go` | Get and List, the rights, and kubectl's table |
| `…/rows/fixture_test.go`, `walk_test.go` | Invented records, and the plain walk that every answer is compared with |

`rows` lies under `internal/apiserver/fleet`, so the depguard rule `hub-imports-no-spoke-code` holds for it.

---

## PR 1: results that name their finding

### Task 1: A Result's labels name its finding

**Files:**
- Modify: `api/fleet/v1alpha1/result_types.go` (the labels' constants, `DerivedLabels`, the comment of `Result`)
- Modify: `api/triage/v1alpha1/names.go`, which loses `FindingLabelPrefix` and `LabelValue`, with their test in
  `names_test.go:67`, and their users: `internal/controller/hub/triage/triage.go:249-270`, `…/select_test.go`,
  `…/investigation_test.go`, `…/verdict_test.go` and `test/e2e/triage_test.go:849,887`
- Modify: `internal/apiserver/registry/evidence.go`, `internal/apiserver/fleet/kinds.go:125-137`
- Test: `api/fleet/v1alpha1/types_test.go`, `internal/apiserver/fleet/kinds_test.go`,
  `internal/apiserver/server/server_test.go`, the `Makefile`'s `POSTGRES_TESTS`, and two that hold labels of before:
  `resultMeta` in `internal/engine/run_test.go:160`, and `TestTheServerAcceptsWhatTheEngineWrites` in
  `internal/controller/hub/results_test.go:325`

**Interfaces:**
- Produces, in `api/fleet/v1alpha1`:
  ```go
  const (
  	LabelFinding       = "fleet.vexplain.bedag.ch/finding" // on a Result without a finding alone, as FindingNone
  	FindingNone        = "none"
  	FindingLabelPrefix = "finding.vexplain.bedag.ch/" // starts one label per field of a finding
  )
  func LabelValue(v string) string // moved, unchanged
  // FindingLabels returns a label for each field of finding, and none for a field whose name makes no label key.
  func FindingLabels(finding map[string]string) map[string]string
  ```
  `Result.DerivedLabels` adds `FindingLabels(r.Finding)`, or `LabelFinding: FindingNone` for an empty finding.
- Produces, in `internal/apiserver/registry`:
  `func UnderivedLabels(labels, derived map[string]string, what string, prefixes ...string) field.ErrorList`, which
  forbids each of labels that starts with one of prefixes and isn't in derived. A label that only some results carry,
  such as the one of what needs action, then joins `DerivedLabels` alone: the server asks for it where it derives, and
  forbids it elsewhere.

- [ ] **Step 1: Write the failing tests**
  - `types_test.go`, `TestAResultsNameAndLabelsDeriveFromItsFields`: the result about `CVE-1` in `pkg-a` also has
    `finding.vexplain.bedag.ch/vulnerabilityID: CVE-1` and `finding.vexplain.bedag.ch/packageID: pkg-a`, and no
    `LabelFinding`. With a nil and with an empty finding, it has `fleet.vexplain.bedag.ch/finding: none` and no label
    under the prefix.
  - `types_test.go`, `TestAFindingsLabels`: `pkg:deb/debian/openssl@3.0.13` as `packageID` gives
    `dca7af15e8fd83e59619b890880620456674ba36`; the fields `_internal` and `id_` give no label.
  - `kinds_test.go`, `TestAResultsLabelsAndNameFollowItsFields`: the loop over the four labels also takes
    `finding.vexplain.bedag.ch/vulnerabilityID` (without it `Required`, with another value `Invalid`). New cases, each
    `Forbidden` at its label: `finding.vexplain.bedag.ch/other` beside the finding's own,
    `fleet.vexplain.bedag.ch/finding: none` on a result with a finding, and `fleet.vexplain.bedag.ch/other`.
    `example.com/team` stays allowed.
  - `TestAResultTakesWhatTheEngineWritesAndNoMore` and `TestTheServerAcceptsWhatTheEngineWrites` derive the labels again
    after they changed the finding, and `resultMeta` takes the finding too.
  - `server_test.go`, `TestAFindingsLabelFindsItsResults`, over both `databases` and named in `POSTGRES_TESTS`: of two
    results about `CVE-1`, one about `CVE-2` and one without a finding,
    `finding.vexplain.bedag.ch/vulnerabilityID=CVE-1` lists the two, and `fleet.vexplain.bedag.ch/finding=none` the
    last.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./api/fleet/... ./internal/apiserver/fleet/ ./internal/apiserver/server/ -run 'Labels?|TakesWhat'`
  Expected: compile errors on the new names, then missing labels.

- [ ] **Step 3: Implement.** In `kinds.go`, `registry.DerivedLabels(…, "result")` replaces the loop, with
  `UnderivedLabels` beside it for the prefixes `fleet.vexplain.bedag.ch/` and `finding.vexplain.bedag.ch/`. In
  `triage.go`, `labelsOf` copies `FindingLabels` and keeps its log line for a field without a label.
- [ ] **Step 4: Run them and see them pass**

  Run: `make manifests generate && go test ./api/... ./internal/apiserver/... ./internal/engine/...
  ./internal/controller/hub/...`
  Expected: PASS.

- [ ] **Step 5: Commit**: `feat: label a result with the fields of its finding`

### Task 2: The engine labels anew what it keeps, and leaves the times

**Files:**
- Modify: `internal/controller/hub/results.go:47-81` (`Replace` and its comment) and `:151-159` (`update`)
- Test: `internal/controller/hub/results_test.go`

**Interfaces:**
- Consumes: `Result.DerivedLabels` from task 1.

- [ ] **Step 1: Write the failing tests.** Their helper
  `storeAsBefore(t *testing.T, s store.Store, r fleetv1alpha1.Result)` writes r into the store itself, with the four
  labels of before, since the API server refuses it.
  - `TestReplaceLabelsAnewWhatItKeeps`, about one resource that the run keeps, with a pass, a fail and a warn stored as
    before:
    - with `engine.Kept{Resource: other, HeldOpen: heldOpen}`, the pass is warn with the message `heldOpen`, and has the
      label of its finding; the fail and the warn keep outcome, rule, message and time, and have theirs;
    - with `engine.Kept{Resource: other}`, the pass stays a pass, and has its label;
    - a second run with the same arguments writes nothing.
  - `TestReplaceLeavesTheTimeWhereOnlyLabelsAreNew`: of two results stored as before, a run an hour later says the same
    about one and has another message for the other. Both get their labels. The first keeps its time, and the second has
    the run's.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/controller/hub/ -run 'TestReplaceL'`
  Expected: FAIL. `Replace` returns the API server's `Invalid`, the pass is still a pass, and both times are the run's.

- [ ] **Step 3: Implement.** For every kept result, `Replace` copies it, holds it open as today where it must, sets
  `Labels = DerivedLabels()` last, and hands it to `update`, which writes only a difference. Where that is the labels
  alone, `update` writes the old time: a report carries it as its result's timestamp, and a case counts from it how long
  it has been open.
  A kept result that the server refuses as `Invalid` is collected, and `Replace` goes on to the later kept resources, so
  that their passes are held open; it writes the run's results and deletes the rest, and only then returns the refusals
  joined, since a refused result belongs to a resource that this run didn't judge and the old results of the others must
  not stand on every retry; it returns any other error at once.
- [ ] **Step 4: Run the package's tests and see them pass**

  Run: `go test ./internal/controller/hub/`
  Expected: PASS, `TestReplaceHoldsOpenThePassAndSkipOfAKeptResource` unchanged.

- [ ] **Step 5: Commit**: `feat: label stored results anew without changing their time`

### Task 3: Columns, and no managed fields

**Files:**
- Modify: `internal/apiserver/fleet/kinds.go` (the kind `results`), `internal/apiserver/registry/registry.go:73-77` (the
  comment of `KeepsNoManagedFields`)
- Modify: `internal/apitest/scale.go`: its results carry no managed fields, and `fieldsOf` goes
- Test: `internal/apiserver/fleet/kinds_test.go`, `internal/apiserver/server/server_test.go`

- [ ] **Step 1: Write the failing tests**
  - `TestTheResultsTableShowsItsColumns`, as `TestTheLedgersTableShowsItsColumns` is written: the names are `Cluster`,
    `Resource`, `Outcome`, `Urgency`, `Rule`, `Message`, `Age` and, with priority 1, `Finding`. The cells of
    `resultExample` are `cluster-a`, `Deployment/team-a/shop`, `pass`, `high`, `mitigated-by-config`, its message, `5m`
    and `packageID=pkg:deb/debian/openssl@3.0.13,vulnerabilityID=CVE-2026-1111`. Without a rule, a message, an urgency
    or a finding, the cell is nil.
  - `TestAResultKeepsNoManagedFields` (server): after a create and an update, `ManagedFields` is empty. The subtest of
    `TestEvidenceRefusesServerSideApply` in which a result takes an apply stays.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/apiserver/fleet/ ./internal/apiserver/server/ -run 'ResultsTable|ResultKeeps'`
  Expected: FAIL. The kind has no columns.

- [ ] **Step 3: Implement.** The urgency is the property `urgency`. The resource is written by `registry.SubjectCell`
  without its group.
- [ ] **Step 4: Run them, and the tests that read results at scale**

  Run: `go test ./internal/apiserver/... ./internal/controller/hub/... ./internal/setup/ ./internal/apitest/...`
  Expected: PASS.

- [ ] **Step 5: Commit**: `feat: print a result's outcome, urgency and message with kubectl`

### Task 4: The documents, and the results on kind

**Files:**
- Modify: `README.md:22-23`, with the lookup by a vulnerability beside the one by a playbook
- Test: `test/e2e/engine_test.go`: the spec "a mitigation in one workload passes there and fails in the other workload
  of the same image", and the one at `:168-187` that compares the labels of the role review whole

- [ ] **Step 1: Write the failing check:** the spec of the mitigation also runs `kubectl get results -l
  fleet.vexplain.bedag.ch/playbook=<its playbook>,finding.vexplain.bedag.ch/vulnerabilityID=<its CVE>`, and expects
  exactly the results about that vulnerability, under the header
  `NAME CLUSTER RESOURCE OUTCOME URGENCY RULE MESSAGE AGE`. The role review's results also have
  `fleet.vexplain.bedag.ch/finding: none`.
- [ ] **Step 2: Run the suite**

  Run: `make test-e2e`
  Expected: PASS with tasks 1 to 3. On `main`, the new check finds no result.

- [ ] **Step 3: Write the README's sentence, commit** (`docs: find the results about a vulnerability`)**, and open PR
  1.** Its description says what the upgrade costs, and that it belongs into one release with the urgency.

## PR 2: a schema read as a table

### Task 5: One package reads a schema's marks

**Files:**
- Create: `internal/evidenceschema/marks.go`, with what moves there from `internal/agent/evidence/hub.go:54-61,404-695`:
  the walk, `keyTwice` and the two keywords
- Modify: `internal/agent/evidence/hub.go`, `internal/agent/evidence/evidence.go` (`Withhold` uses `KeyTwice`)
- Modify: `.golangci.yml`: the rule `the-engine-holds-no-kubernetes-client` also covers `**/internal/evidenceschema/**`;
  `AGENTS.md`, where it lists that rule's packages and what `evidence` imports

**Interfaces:**
- Produces, in `internal/evidenceschema`:
  ```go
  const (
  	WithheldKeyword = "x-vexplain-withheld"
  	DetailKeyword   = "x-vexplain-detail"
  )
  // Marks holds the JSON pointers of the fields that a schema marks, * for every element or member; "" is all the data.
  type Marks struct{ Withheld, Details []string }
  func MarksIn(schema []byte) Marks
  // MarksOf returns what the given schemas of a type mark together, and the SDK's own schema of it, if it has one.
  func MarksOf(evidenceType string, schemas ...[]byte) Marks
  func KeyTwice(raw []byte) bool
  // Union merges marks into one sorted list each, without doubles. It is the one merge: MarksOf and Hub.marksOf use it.
  func (m Marks) Union(o Marks) Marks
  // Refs holds a schema's local $defs. Follow is the one resolver of a $ref: it refuses a form that it doesn't read and
  // one that comes round, and hands each definition to a function.
  func NewRefs(root map[string]any) *Refs
  func Follow[T any](r *Refs, ref any, use func(name string, def any, pointer string) (T, error)) (T, error)
  ```

- [ ] **Step 1: Move the code** without a change of behaviour. `Hub` keeps its maps and their lock, and calls `MarksIn`;
  `Hub.marksOf` keeps its cache through `Union`.
- [ ] **Step 2: Run the tests of `internal/agent/evidence` unchanged**

  Run: `go test ./internal/agent/... ./internal/evidenceschema/`
  Expected: PASS. They pin what vexplain-mcp withholds, so no test of theirs changes.

- [ ] **Step 3: Commit**: `refactor: read a schema's marks in a package of its own`

### Task 6: A schema as tables

**Files:**
- Create: `internal/evidenceschema/table.go`
- Test: `internal/evidenceschema/table_test.go`

**Interfaces:**
- Produces:
  ```go
  // Table says how the data of one type reads as tables.
  type Table struct {
  	Title string // the schema's own title; "" without one
  	Lists []List // the record itself first, then each list of objects, each before those that lie inside it
  }
  type List struct {
  	Path   string  // "" for the record itself, else such as platforms.catalogerFailures
  	Within int     // the index in Lists of what the list lies in; -1 for the record itself
  	Fields []Field // its own columns, in the schema's order
  }
  type Field struct {
  	Path     string // from the root of the data, such as packages.name
  	Title    string // "" without one
  	Form     Form
  	Wide     bool
  	Withheld bool
  }
  type Form string
  const (
  	One   Form = "One"   // one value
  	Many  Form = "Many"  // a list of plain values
  	Map   Form = "Map"   // plain values by a key: an object with additionalProperties
  	Pairs Form = "Pairs" // the same, written as a list of objects with the fields key and value alone
  	JSON  Form = "JSON"  // what the reading can't follow
  )
  const MaxFields = 1000 // of a type, over all its lists
  const WideKeyword = "x-vexplain-wide"
  // TableOf reads the schemas that a type's collectors declare, together. Its error says to the type's author why the
  // type has no table.
  func TableOf(schemas [][]byte, marks Marks) (Table, error)
  ```

- [ ] **Step 1: Write the failing tests**
  - `TestTheBuiltInSchemasReadAsTables`: the lists of each schema, which the test reads by its path in the repository:
    - presence: `""`, `workloads`, `workloads.pods`, `workloads.pods.containers`;
    - exposure: `""`, `external.entryPoints`, `widenedBy`;
    - sbom: `""`, `packages`, `platforms`, `platforms.catalogerFailures`;
    - vulnerable-packages: `""`, `vulnerabilities`, `vulnerabilities.cvss`;
    - config-secrets: `""`, `keys`, `keys.readBy`;
    - the scanner's image-contents: `""`, `platforms`, `platforms.packages`, `platforms.libraries`, of which the last
      two may be null.

    The fields of `packages` are `id`, `name`, `version`, `type`, `purl`, `cpes` (Many), `modularityLabel` and
      `platforms` (Many), each with the path before it. `workloads.labels` is Pairs and withheld. No field's path starts
      with `platforms.document`, which is a detail.
  - `TestTheFormsOfFields`, a table of one-field schemas: a string, a number, a boolean and an `enum` without a type are
    One; an array of strings is Many; `{"type":"object","additionalProperties":{"type":"string"}}` is Map; a list of
    objects with exactly `key` and `value` is Pairs; a `oneOf`, an `{}` and an array of arrays are JSON; a definition
    that refers to itself is JSON where it comes round, and so is a `$ref` that `Follow` refuses and an object with
    `patternProperties`, since a pattern can cover a declared property and a column can't tell which. an object with
    `"properties":{}` and a plain `additionalProperties` is still a Map. `["array", "null"]` reads as `array`.
  - `TestATitleAndWideComeFromTheFieldOrItsDefinition`: of a `$ref` beside a `title`, the field's own title counts.
  - `TestTwoSchemasReadAsOne`: a field that only one schema has is there once. One that is a string in one and a list of
    objects in the other is one JSON field, and its list is gone.
  - `TestAFieldTakesTheMarksInsideIt`: a `oneOf` with a withheld field in one branch is withheld whole. One with a
    detail inside is left out.
  - `TestATypeWithoutATable`: no schema gives `it declares no schema`; `{` gives `its schema isn't valid JSON`; a
    withheld mark that can't be placed gives `a mark in its schema can't be placed`; a root that is no object, such as
    `true`, gives `its schema doesn't describe an object`; an object without properties gives `its schema names no
    properties`; 1,001 fields give `it has 1001 fields, and a table takes 1000`; a schema whose `$ref`s double at each
    level stops at the node budget with `it has more than 1000 fields, and a table takes 1000`.
  - `TestAnObjectWithPatternPropertiesReadsAsJSON`: a withheld mark under `patternProperties` reaches the column of a
    declared property that it covers.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/evidenceschema/`
  Expected: FAIL. `TableOf` isn't defined.

- [ ] **Step 3: Implement** `TableOf`. It reads `properties` with a token decoder, since a map loses the author's order,
  and follows `#/$defs/<name>` through `Follow`, as the walk for the marks does. It reads at most `4 * MaxFields`
  nodes of one schema (a field costs up to two, its `$ref` and its definition), so a `$ref` that fans out gives the
  too-many-fields error early. A pointer of a mark, such as `/workloads/*/labels`, is
  the path `workloads.labels`.
- [ ] **Step 4: Run them and see them pass**

  Run: `go test ./internal/evidenceschema/`
  Expected: PASS.

- [ ] **Step 5: Commit**: `feat: read a type's schema as tables`

### Task 7: The event for a type without a table

**Files:**
- Modify: `internal/controller/config/collector_controller.go:580-638` (`record`)
- Modify: `docs/collectors.md`, "Types": what a type without a schema lacks, and the event
- Test: `internal/controller/config/collector_controller_test.go`

**Interfaces:**
- Consumes: `evidenceschema.TableOf`, `evidenceschema.MarksOf`.
- Produces: `const eventReasonNoSchema = "NoSchema"`.

- [ ] **Step 1: Write the failing spec** `It("tells the author which types have no table")`, with a fixture that
  declares `com.example.backups.v1alpha1` without a schema and `com.example.tapes.v1alpha1` with the schema
  `{"type":"string"}` (the API server refuses `{` before it reaches the status):
  - one `Warning` event `NoSchema` about the Collector, whose note is `The hub can't show the data of these types as
    tables. com.example.backups.v1alpha1: it declares no schema. com.example.tapes.v1alpha1: its schema doesn't
    describe an object.`;
  - none more within 3 seconds of resyncs;
  - once the fixture declares a third such type, another event that names all three;
  - with 20 such types of 60 characters each, a note of at most 1,024 bytes, what Kubernetes takes, that ends with how
    many more there are;
  - none for a Collector whose types have tables.
- [ ] **Step 2: Run it and see it fail**

  Run: `go test ./internal/controller/config/ -ginkgo.focus 'have no table'`
  Expected: FAIL. No such event.

- [ ] **Step 3: Implement:** the event is sent when `status.capabilities` changes: after a status update that changed it,
  one event for all produced types
  that `TableOf` refuses, with its error for each. client-go merges events that differ by their note alone, so of one
  for each type all but the first would be lost.
- [ ] **Step 4: Run the package's tests, commit** (`feat: tell a collector's author which types have no table`)**, and
  open PR 2.** It needs no e2e run.

## PR 3: the overview

### Task 8: The kind

**Files:**
- Modify: `internal/apiserver/fleet/kinds.go` (registers the internal types, and a conversion of field labels that takes
  every label), `.golangci.yml` (an exclusion for `EvidenceRowList.Items`)
- Create: `api/fleet/v1alpha1/evidencerow_types.go`; regenerate deepcopy and the OpenAPI
- Modify: `api/fleet/v1alpha1/groupversion_info.go`; `.golangci.yml:201-210`, which takes `EvidenceRow.Type` too, with a
  reason of its own: nobody writes this kind, and the server never leaves a required field out
- Test: `internal/apiserver/openapi/openapi_test.go` (the kinds and their required fields),
  `api/fleet/v1alpha1/types_test.go`

**Interfaces:**
- Produces, in `api/fleet/v1alpha1`. Fields come with the pull request that fills them: this one's are `type` and
  `summary`. The markers are those of `result_types.go`, with a bound on each string, list and map. An optional single
  value is a pointer, as kube-api-linter asks.
  ```go
  // EvidenceState says how far a record can be relied on, or that there is none.
  type EvidenceState string
  const (
  	EvidenceCurrent EvidenceState = "Current"
  	EvidencePartial EvidenceState = "Partial"
  	EvidenceStale   EvidenceState = "Stale"
  	EvidenceMissing EvidenceState = "Missing"
  )
  type EvidenceRow struct {
  	metav1.TypeMeta   `json:",inline"`
  	metav1.ObjectMeta `json:"metadata,omitzero"`
  	Type              string              `json:"type,omitempty"`    // required: every row has one
  	Summary           *EvidenceRowSummary `json:"summary,omitempty"` // on the row of a type
  }
  // EvidenceRowSummary counts subjects, each once, by its worst record: stale, then partial, then current.
  type EvidenceRowSummary struct {
  	Current *int32 `json:"current,omitempty"`
  	Partial *int32 `json:"partial,omitempty"`
  	Stale   *int32 `json:"stale,omitempty"`
  	Missing *int32 `json:"missing,omitempty"` // absent where nothing can be missing
  }
  type EvidenceRowList struct {
  	metav1.TypeMeta `json:",inline"`
  	metav1.ListMeta `json:"metadata,omitzero"`
  	Summary         *EvidenceRowSummary `json:"summary,omitempty"`
  	Items           []EvidenceRow       `json:"items"`
  }
  ```

- [ ] **Step 1: Extend the tests** of the OpenAPI with `EvidenceRow`, which requires `type`, and `EvidenceRowList`, and
  see them fail: `go test ./internal/apiserver/openapi/`.
- [ ] **Step 2: Implement,** with a comment of the kind that says what `kubectl explain evidencerow` should: that nobody
  writes it, what a list without `type` gives, and the fields to select by as each pull request adds them.
- [ ] **Step 3: Run** `make manifests generate && make lint && go test ./api/... ./internal/apiserver/openapi/` and see
  them pass.
- [ ] **Step 4: Commit**: `feat: add the kind EvidenceRow`

### Task 9: The file

**Files:**
- Create: `internal/apiserver/fleet/rows/file.go`
- Test: `internal/apiserver/fleet/rows/file_test.go`

**Interfaces:**
- Produces, inside the package:
  ```go
  // record is what the file holds of a record besides its rows.
  type record struct {
  	name, evidenceType, source, cluster string
  	version   uint64
  	made      time.Time
  	coverage  *int32
  	subject   playbook.Ref
  	resources []playbook.Ref
  }
  // openFile opens the file at path, and makes it anew when it is broken or another program made it.
  func openFile(ctx context.Context, path string, maxBytes int64, madeBy string) (*file, error)
  func (f *file) versions(ctx context.Context) (map[string]uint64, error)
  // change runs write in one transaction.
  func (f *file) change(ctx context.Context, write func(*batch) error) error
  func (b *batch) put(r record) error       // in place of what the file holds of the record
  func (b *batch) drop(name string) error
  func (f *file) snapshot(ctx context.Context) (*sql.Tx, error) // a read transaction
  func (f *file) close() error
  func (f *file) discard() error // closes it, and deletes it with its log
  var errFull = errors.New("the rows' file is full: raise --rows-max-bytes") // change's error past maxBytes
  func broken(err error) bool // SQLite's codes 26 and 11: no database, and a damaged one
  func executable() (string, error) // the SHA-256 of the running program, openFile's madeBy
  ```

- [ ] **Step 1: Write the failing tests**
  - `TestAFileHoldsItsRecords`: two records that share a resource, one replaced with fewer resources, one dropped. What
    a snapshot shows is what was put last, and an object that no record names any more is gone.
  - `TestAFileOfAnotherProgramIsMadeAnew`: opened with another `madeBy`, it is empty. With the same one, it isn't.
  - `TestABrokenFileIsMadeAnew`: with its first 4 KiB overwritten, `openFile` gives an empty file and no error.
  - `TestAPathThatCantBeUsedIsAnError`: for a folder at the path, `openFile` fails and deletes nothing.
  - `TestAFullFileKeepsWhatItHolds`: with `maxBytes` of 256 KiB, a `change` with many records gives `errFull`, and the
    records from before are still there.
  - `TestAReaderSeesOneSnapshot`: a snapshot taken before a `change` goes on showing the old rows.
- [ ] **Step 2: Run them and see them fail:** `go test ./internal/apiserver/fleet/rows/`
- [ ] **Step 3: Implement** with a write-ahead log and `synchronous(NORMAL)`, so that a power loss can lose the last
  rows and never break the file unnoticed; one connection that writes; and `max_page_count` for the size. Past it,
  SQLite gives code 13 and ends the transaction by itself, so that the rollback after it fails too. The objects that
  records name are a table of their own, which subjects and resources refer to. `openFile` makes a file anew only when
  it is broken or another build made it; a database without `meta` is an error, and stays. `journal_size_limit` (64
  MiB) cuts the log back, and the tests list grows with it.
- [ ] **Step 4: Run them and see them pass,** with `-race`.
- [ ] **Step 5: Commit**: `feat: keep what rows need of the hub's records in a file`

### Task 10: What the collectors declare

**Files:**
- Create: `internal/apiserver/fleet/rows/declarations.go`
- Modify: `internal/apiserver/server/server_test.go:574-587` (`TestEachBinaryLinksOnlyItsOwnCode`): `cmd/apiserver` may
  link `internal/collector/records`, and no other package under `internal/collector`; the `Makefile`'s race list takes
  the rows
- Test: `internal/apiserver/fleet/rows/declarations_test.go`

**Interfaces:**
- Consumes: `catalog.HeartbeatsOf`, and of the catalog only `Tick`, `Fresh` and `MaxAge`, which answer `state`;
  `playbook.Current`. `declarations` keeps its own held entries from `catalog.HeartbeatsOf`: a role that a heartbeat no
  longer has goes, and `subjects`, `streamed` and `onRequest` come from every held declaration.
- Produces, inside the package:
  ```go
  // declared is what every declaration that the hub holds says of a type.
  type declared struct {
  	name      string
  	subjects  []schema.GroupKind
  	streamed  bool // no operation produces it: its records say that a subject exists
  	onRequest bool // only operations that are asked on request produce it: nothing of it is missing
  }
  func newDeclarations() *declarations
  func (d *declarations) put(h *fleetv1alpha1.CollectorHeartbeat, now time.Time)
  func (d *declarations) forget(heartbeat string, now time.Time)
  func (d *declarations) of(evidenceType string) (declared, bool)
  func (d *declarations) types() []string // sorted
  func (d *declarations) state(r record, now time.Time) fleetv1alpha1.EvidenceState
  ```

- [ ] **Step 1: Write the failing tests**
  - `TestATypeIsWhatEveryDeclarationSays`: two clusters that declare other subject kinds give their union, also when one
    of the heartbeats is past its grace. Once the last heartbeat that declares it goes, `of` gives false.
  - `TestAStreamSaysThatASubjectExists`: presence is streamed; a type that an `EverySubject` operation produces is
    neither; one that only an `OnRequest` operation produces is `onRequest`.
  - `TestTheStateIsTheEngines`: for a fresh, a silent and a missing collector, a record within and past its maximum age,
    and coverage of 100, 50 and none: the state is Stale exactly where `playbook.Current` says false, Partial for 50,
    and Current for the others. One collector runs in two clusters, and its declarations give a maximum age of an hour
    in the first and of a day in the second. Once the first is silent, a record of the second that is two hours old is
    Current, which takes a `Tick` before the question.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/apiserver/fleet/rows/ ./internal/apiserver/server/ -run 'Declaration|Stream|State|LinksOnly'`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass,** with the same command
- [ ] **Step 5: Commit**: `feat: know each evidence type from the collectors' heartbeats`

### Task 11: The follower

**Files:**
- Create: `internal/apiserver/fleet/rows/follower.go`, `metrics.go`
- Modify: `docs/metrics.md`: fill the rows of its table that name both numbers (rows 72 and 107), and delete
  `comingSeries` in `hack/guide_test.go`. `TestTheGuideNamesEverySeries` asks for every literal `"vexplain_…"` of a Go
  file that is no test
- Test: `internal/apiserver/fleet/rows/follower_test.go`

**Interfaces:**
- Consumes: `store.Store` (`List`, `Get`, `Watch`, `CurrentVersion`), the file and the declarations of tasks 9 and 10.
- Produces, inside the package:
  ```go
  // newFollower returns a follower of s. open is openFile with its arguments: the follower opens its file itself, every
  // 10 seconds again while it can't, and once more after it discarded a broken one.
  func newFollower(s store.Store, open func(context.Context) (*file, error), d *declarations) *follower
  func (f *follower) run(ctx context.Context) // until ctx ends
  // wait waits until the file holds everything that the store held when wait was called, and returns a snapshot of it,
  // taken before anything else changes it. After patience, its error is a Timeout that asks to try again in a second
  // and says how many records are left. Without an open file it fails at once with the open error, a 503 that names the
  // path; with a full file, a 503 that names the flag; after the server stops, "the rows have stopped".
  func (f *follower) wait(ctx context.Context) (*sql.Tx, error)
  // failed takes an error that a reader got from the file. Of a broken file it has a new one made, and returns a
  // Timeout as wait does; any other error it returns as it is.
  func (f *follower) failed(err error) error
  // behind returns how many records wait, and the time up to which the file is up to date: the scrape's time while none
  // waits, else when the record that has waited longest began to wait. While the file is shut or not yet compared, at
  // least 1 record is behind and the time stands; before the first fill it is newFollower's time.
  func (f *follower) behind() (records int, heldAll time.Time)
  ```
- **How it knows that it has everything:** the store promises that each change up to `CurrentVersion` is already in the
  channel of every watch that it hasn't closed. So the follower reads that version, takes in as many events as its
  channels hold then, and looks whether one has closed, as `periodicBookmark` in `internal/apiserver/storage` does. A
  closed one has lost a change, so it lists again.
- **What it does with a change:** it notes the record's name, and since when the record waits. A worker reads the record
  as it then is, up to 64 of them in one transaction and one at a time in memory. A record that changes again meanwhile
  goes on waiting since its first change.

- [ ] **Step 1: Write the failing tests,** over `store.NewMemory` and over SQLite
  - `TestTheRowsFollowTheEvidence`: after creates, updates and deletes, the snapshot of one `wait` holds the store's
    names and versions.
  - `TestAListHoldsWhatWasWrittenBeforeIt` (review focus 3): 300 rounds in which one goroutine writes and then waits,
    while another writes other records without a pause. Each time, the snapshot holds the record at the version written,
    or a later one.
  - `TestAStartMakesOnlyWhatDiffers`: with a file from before, a store that counts `Get` sees one for each changed or
    new record, and none for the others. What was deleted meanwhile is gone.
  - `TestAClosedWatchIsTakenUpAgain`: with `store.Options{History: 1, Buffer: 1}` and a burst of 200 writes, `wait`
    still ends with an equal file.
  - `TestAFileThatBreaksLaterIsMadeAnew`: under an open follower, all of the file but its first 4 KiB is overwritten.
    Once by a changed record and once by a reader's error given to `failed`, the follower learns of it, and a later
    `wait` ends with a file that equals the store.
  - `TestAWaitGivesUp`: with a store whose `Get` hangs, and patience set to 50 ms for the test, the error is a Timeout
    with `RetryAfterSeconds: 1` and the number of records.
  - `TestWritesNeverWaitForTheRows` (review focus 2): while a list holds a snapshot, another connection the file's
    write lock and the test the follower's mutex, more writes than the reader's watch holds end, which they never would
    if they waited for the rows; then `wait` gives up, and the rows catch up. With a full file and a patience of a
    minute, `wait` answers ServiceUnavailable, not a Timeout, with the name of the flag. No bound on time.
  - `TestTheNumbersForPrometheus`: `vexplain_rows_missing_records` is 2 while two records wait, and then 0.
    `vexplain_up_to_date_timestamp_seconds{part="rows"}` is meanwhile the time when the longest-waiting record began
    to wait, and then the time of the scrape. Before the first fill is done, it is the time of the start.
  - The tests of the time: `TestAHeartbeatIsDeclaredBeforeAWait`, `TestTheTimeStandsStillWhileTheFileIsShut`,
    `TestHeartbeatsDuringTheEvidencesListAreTakenUpAlone` and `TestARecordThatCantBeReadHoldsNothingUp`.
- [ ] **Step 2: Run them and see them fail:** `go test -race ./internal/apiserver/fleet/rows/`
- [ ] **Step 3: Implement.** It follows `hubevidences` and `collectorheartbeats`. The store holds an object as its JSON,
  so `encoding/json` reads a record into a struct without the two fields of the data, and steps over them: the largest
  record holds 50 MiB of it. Pages of its lists end at 32 MiB. The collector of the two numbers joins `legacyregistry`
  once for the process, and reads the rows that run last, since tests start several servers in one.
- [ ] **Step 4: Run them and see them pass,** three times with `-race`.
- [ ] **Step 5: Commit**: `feat: follow the hub's evidence into the rows' file`

### Task 12: `kubectl get evidencerows`

**Files:**
- Create: `internal/apiserver/fleet/rows/rows.go`, `rest.go`, `table.go` (`NewTableConvertor`), `registry.go`
  (`APIGroupInfo` takes `others`, and refuses a resource that is served twice) and `registry_test.go`; the two
  validate cases that were edited
- Modify: `internal/apiserver/server/server.go` (`Options`, `AddFlags`, `Validate`, `New`, `Run`),
  `internal/apiserver/server/servertest/servertest.go` (a hub gets its rows in a temporary folder),
  `cmd/apiserver/main.go` (its comment). EvidenceRow is served by its own storage, outside `fleet.Kinds()`
- Modify: `config/apiserver/hub/kustomization.yaml` (`--rows-sqlite-path=/var/lib/vexplain/rows.db`, and the limits),
  `config/apiserver/hub/roles.yaml` (`evidencerows` with get and list for `soc-reader`)
- Create: `docs/fleet-view.md`, the guide: what the overview says, and who may read which type
- Modify: `AGENTS.md` (the two packages, the storage), `README.md`
- Test: `internal/apiserver/fleet/rows/rest_test.go`, `internal/apiserver/server/{server,discovery,delegation}_test.go`,
  the `Makefile`'s `POSTGRES_TESTS`, `internal/setup/install_test.go`, `test/e2e/collectors_test.go`

**Interfaces:**
- Produces, in `internal/apiserver/fleet/rows`:
  ```go
  type Options struct {
  	Path       string
  	MaxBytes   int64
  	MaxWaiting int // how many lists may wait at once; another that has to wait fails at once. 0: every one waits
  }
  func New(s store.Store, o Options) *Rows // opens nothing yet
  func (r *Rows) Run(ctx context.Context)  // until ctx ends; while the file can't be opened, every list says why
  func (r *Rows) REST(a authorizer.Authorizer) rest.Storage // a nil authorizer allows everything, as the chain does
  func (r *Rows) Close() error // waits for the end of Run, if it ever ran
  ```
- `Options.Rows(s) *rows.Rows` builds the rows for both `Run` and servertest, so that the path and `MaxWaiting` are
  written once.
- `server.New(mode, config, s, kept, r *rows.Rows)`: nil for the spoke. A post-start hook `evidence-rows` starts `Run`
  and returns at once, so that readiness doesn't wait for it. `Options.Rows` gives the rows half of
  `--max-requests-inflight` as `MaxWaiting`, at least 1 when that is bounded, so that the engine's reads always find
  room while lists wait. A list that finds the cap full answers 429 with `Retry-After: 1`.
  kube-apiserver refuses lists at once while its watch cache fills, for the same reason (KEP-4568).

- [ ] **Step 1: Write the failing tests**
  - `rest_test.go`, with a fake authorizer:
    - `TestTheOverviewCountsSubjects`: an image with two presence records counts once; with one of its two collectors
      silent, it is stale; an image without an SBOM is missing for that type; one that runs nowhere and has an SBOM is
      current there, and isn't missing for presence; a type on request has no `missing`.
    - `TestTheOverviewShowsWhatTheCallerMayGet`: two of three types. Without any, an empty list and a warning that names
      `get` on `evidencerows/<type>`.
    - `TestAListThatMeetsABrokenFileAsksToTryAgain`: all of the file but its first 4 KiB is overwritten. The overview
      fails with a Timeout, and a later one is right.
    - `TestAType`: `Get` of a declared type gives its row, and NotFound for another name.
    - `TestTheTableOfTypes`: `Name`, `Subjects`, `Current`, `Partial`, `Stale`, `Missing`, with `-` where nothing can be
      missing.
    - `TestAListIsRefusedWhatItCantDo`: a label selector is a BadRequest, since rows have no labels, and so is every
      field selector so far, `metadata.name` too.
  - `server_test.go`: the hub serves `evidencerows` with `get` and `list` alone (`requireServes` takes the verbs), and a
    create answers MethodNotAllowed. `discovery_test.go`: `{"evidencerow", ["er"], "EvidenceRow"}`.
    `TestRowsHoldWhatWasWrittenBefore`, over both `databases` and named in `POSTGRES_TESTS`: after each create, update
    and delete of a record by a client, the next list counts it. `TestWaitingListsLeaveRoom` (review focus 2), with
    `--max-requests-inflight=4` and rows over a store whose `Get` hangs: of 8 lists, 2 wait, and the others end within a
    second with an error that asks to try again. Meanwhile a result is read within a second.
    `TestAFileThatCantBeOpenedStopsNothing` (review focus 2): with a folder at the rows' path, the hub gets ready and
    takes a record and a result, and a list of rows fails with a message that names the path. The options: the hub needs
    `--rows-sqlite-path`, the spoke refuses it, it must differ from the two other paths, and `--rows-max-bytes` is above
    0.
  - `delegation_test.go`, `TestTheHubAsksForTheRightToEachType`, with envtest's kube-apiserver and real RBAC: an account
    bound by its name, and one bound by its group `system:serviceaccounts:<namespace>`, each see the one type that their
    role names in `resourceNames`. An account with `list` alone sees none, and one without a role is Forbidden.
  - `install_test.go`: `evidencerows` and `evidencerows/withheld` join the guarded resources; `soc-reader` has get and
    list on the first; the hub's path lies on the server's volume and differs from the two others.
  - `collectors_test.go`, after the spec that scans an image:
    `It("counts for each evidence type how many subjects are current")` expects the rows of presence and of the SBOM
    with at least one current subject each.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/apiserver/... ./internal/setup/ -run
  'Overview|AType|TableOfTypes|Refused|Broken|Rows|Waiting|Opened|Right|Serves|Discovery|Options|AdminsAndTheSOC'`
  Expected: FAIL.

- [ ] **Step 3: Implement.** `Get` checks the rights, and then waits. `List` waits, and then checks each type, since the
  types are known only after the wait; it reads the snapshot that `wait` returns, and nothing else. The check asks `a`
  for `get` on `evidencerows` with the type as its name, for the request's user. An authorizer's error is a 500, never a
  refusal. `choice.go` (`choice`, `reach{summary}` and `reached`), `fixture_test.go`, `walk_test.go` and the overview's
  count were made in this task, so that the oracle checks every overview assertion. Task 13 extends them.
- [ ] **Step 4: Run them and see them pass,** with the same command
- [ ] **Step 5: Measure, on a kind cluster of its own,** the create of the largest record that the hub takes, 50 MiB
  gzipped, while the follower reads it. The comment in `config/apiserver/hub/kustomization.yaml` says how, and the rule
  for the limits: they stay at 1280Mi and `GOMEMLIMIT` at 1000MiB, which leave about 237 MiB above the highest
  anonymous peak and 280 MiB above the runtime's soft limit. `TestEachAPIServerHasTheLimitsOfItsMode`
  follows.
- [ ] **Step 6: Run** `make test-e2e`, which writes such a record and fails when a server restarts. Expected: PASS.
- [ ] **Step 7: Commit** (`feat: show how the hub's evidence stands, by type`)**, and open PR 3.**

## PR 4: records as rows

### Task 13: What a choice reaches

**Files:**
- Extend (made in task 12): `internal/apiserver/fleet/rows/choice.go`, `fixture_test.go`, `walk_test.go`. `walk` gains
  its selector, `missing` returns the subjects, and the fixture gains an on-request type
- Modify: `api/fleet/v1alpha1/evidencerow_types.go`
- Test: `internal/apiserver/fleet/rows/choice_test.go`

**Interfaces:**
- Produces, in `EvidenceRow`: `Subject *ObjectRef`, `Source *string`, `Cluster *string`, `State *EvidenceState`,
  `Time *metav1.Time`, `CoveragePercent *int32`, `ResourceCount *int32` and `Resources []ObjectRef` (at most 10), under
  the JSON names of the design's section 3.2.
- Produces, inside the package:
  ```go
  // choice is what a list asks for, read from its field selector.
  type choice struct {
  	evidenceType string // "": the overview
  	subjectName  *string
  	resource     struct{ cluster, namespace, kind, name *string }
  	state        func(fleetv1alpha1.EvidenceState) bool
  	missing      bool // state=Missing
  	// page holds the cursor and the cap, which go into reached: the records and the gaps up to after and afterGap were
  	// listed before, at most keep of each are held, and summaryOnly holds none.
  	page struct {
  		after, afterGap string
  		none            bool
  		keep            int
  		summaryOnly     bool
  	}
  }
  // choose reads a selector. A type that may refuses is Forbidden, whether there is one of that name or not. Any other
  // error is a BadRequest that says what there is, and of the types only those that may allows.
  // may returns (bool, error), as the authorizer's check does, so choose takes that form or wraps it.
  func choose(s fields.Selector, d *declarations, may func(evidenceType string) (bool, error)) (choice, error)
  // reach is what a choice reaches of its type: the records by their names, each with its state, the subjects without
  // one by cluster, group, kind, namespace and name, and how many subjects there are in each state. It holds only a
  // page of the records and of the gaps, and counts the rest: `gaps` is every gap.
  type reach struct {
  	records []standing
  	missing []gap
  	gaps    int32
  	summary fleetv1alpha1.EvidenceRowSummary
  }
  type gap struct { // a playbook.Ref with the file's id
  	playbook.Ref
  	id int64
  }
  type standing struct {
  	record
  	state     fleetv1alpha1.EvidenceState
  	id        int64 // the file's numbers of the record and of its subject
  	subjectID int64
  }
  func reached(ctx context.Context, tx *sql.Tx, c choice, d *declarations, now time.Time) (reach, error)
  ```
- Produces, for the tests of this and the next pull requests:
  - `fixture(t *testing.T, now time.Time) ([]fleetv1alpha1.HubEvidence, []fleetv1alpha1.CollectorHeartbeat)`. The collectors of
    `cluster-a` and `cluster-b` and the hub's scanner are fresh, and those of `cluster-c` silent:
    - image `aa11` runs in `cluster-a` as the Deployments `team-a/shop` and `team-b/shop` and in `cluster-b` as
      `team-a/shop`, and has a whole SBOM;
    - `bb22` runs in `cluster-a` as `team-b/cart`, and has no SBOM;
    - `cc33` runs in `cluster-c` as `team-a/legacy`, with an SBOM of 50%;
    - `dd44` has a whole SBOM and runs nowhere;
    - `ee55` runs in `cluster-a` for a `Rollout` of `argoproj.io` in `team-a`, with its Pod as the resource, and as the
      Deployment `team-b/web`, and has no SBOM;
    - an exposure of `cluster-a`'s Deployment `team-a/shop` alone, which a NetworkPolicy of `team-a` widens;
    - a stream of `cluster-a` alone, `com.example.pulls.v1alpha1`, without a schema, has a record about `aa11`, whose
      one resource is `cluster-a`'s `team-a/shop`.
  - `walk(records, heartbeats, selector string, now) (*fleetv1alpha1.EvidenceRowList, error)`, the design's section 3 in
    plain loops over the decoded records. It shares no code with the rows.

- [ ] **Step 1: Write the failing tests**
  - `TestAChoiceReachesWhatAPlainWalkFinds`: for every combination of `type`, `state` with `=` and `!=`, `subject.name`
    and each subset of `resource.*` over the values in the fixture, a typed choice gives the same whole answer
    (`answer` against `walk`) and a typeless one the same summary. `state` is combined only with a type.
  - `TestAChoiceReachesWhatItNames`, by name, so that a wrong walk is noticed too:
    - `resource.cluster=cluster-b,resource.namespace=team-b` reaches nothing, though `aa11` runs in both;
    - `resource.namespace=team-b` reaches the SBOM of `aa11`, and of its presence the record of `cluster-a` alone;
    - exposure, asked with `resource.cluster=cluster-a`, is missing for `team-b/shop`, and not for
      `team-a/shop`; it is checked with Contains, since other subjects are gaps too;
    - presence isn't missing for `dd44`, whose SBOM counts as current;
    - one cluster's record is enough: `com.example.pulls.v1alpha1` isn't missing for `aa11`, but is with
      `resource.cluster=cluster-b`.
  - `TestAChoiceThatMakesNoSense`: `stat=Current`, `cluster=cluster-a`, an unknown type, `state=Fresh`, `state=Current`
    or `state!=Current` without a type, and `subject.name!=x` are each a BadRequest that names what there is.
    `state!=Current` with a type isn't. `each` and `data.<path>` are a BadRequest, "not served yet", until tasks 18
    and 20. A hub that knows no type says so, and does not say that the caller may read none.
  - `TestAChoiceOfATypeThatTheCallerMayNotGet`: one that exists and one that doesn't give the same Forbidden, which names `get`
    on `evidencerows/<type>`. The BadRequest for `type=x` names only the types that the caller may get. The run command
    of steps 2 and 4 must name it.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/apiserver/fleet/rows/ -run Choice`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass,** with the same command
- [ ] **Step 5: Run `make manifests generate`,** since the kind gains fields.
- [ ] **Step 6: Commit**: `feat: choose the hub's evidence by subject, resource and state`

### Task 14: A row for each record, and for each gap

**Files:**
- Create: `internal/apiserver/fleet/rows/list.go`
- Modify: `internal/apiserver/fleet/rows/rest.go`. The conversion of field labels in `kinds.go` already takes every
  label (task 8), so that it is `choose` that refuses one
- Test: `internal/apiserver/fleet/rows/list_test.go`, `rest_test.go` (`TestAListIsRefusedWhatItCantDo` is rewritten,
  since field selectors become valid), `internal/apiserver/server/{server,delegation}_test.go`

**Interfaces:**
- Produces, inside the package:
  ```go
  const (
  	maxRows        = 10000
  	maxAnswerBytes = 4 << 20 // of the text in an answer's rows: 16 answers of it fit in the hub's memory
  )
  // position is where a page ended: a record by its name, or a missing subject by its key. Task 18 adds `Version`
  // and `Row`, a record at a version and the number of its last row, which `each` needs.
  type position struct {
  	Record  string `json:"r,omitempty"`
  	Missing string `json:"m,omitempty"`
  }
  // bounds are the most rows and bytes of an answer.
  type bounds struct{ rows, bytes int }
  func answer(ctx context.Context, tx *sql.Tx, c choice, d *declarations, now time.Time, limit int64, token string,
  	b bounds) (*fleetv1alpha1.EvidenceRowList, error)
  ```

- [ ] **Step 1: Write the failing tests**
  - `TestARowForEachRecordIsWhatAPlainWalkFinds`: whole lists equal `walk`'s, rows, order and summary.
  - `TestARowShowsTheResourcesThatWereChosen`: with `resource.cluster=cluster-b`, the row of `aa11`'s SBOM has one
    resource and counts one, and without it three.
  - `TestTheRowOfAMissingSubject`: it is named `missing-` and the subject's label value, and has the subject, its
    resources and the state alone.
  - `TestTheOverviewOfOneNamespace`: `resource.namespace=team-b` without a type counts the subjects that run there.
  - `TestTheRightToATypeIncludesWhereItsSubjectsRun`: a caller who may get the SBOM type alone sees the rows' resources,
    and finds them by `resource.namespace`.
  - `TestPagesAddUpToTheWhole`: with limits of 1, 2 and 3, the pages hold the same rows once each. `cc33`'s record is
    replaced, `aa11`'s is deleted and one is added between two pages: every record that was there all along comes.
  - `TestAPageOutlivesARestart`: the second page comes from rows that were opened again over an empty file.
  - `TestAnAnswerIsWholeOrAnError`: with small `bounds` instead of 10,001 records, one row more than the bounds allow
    without a limit is a BadRequest that names `resource.namespace` and `limit`, and the rows that fit come. Rows of
    more bytes than the bounds are the same error, and with a limit the page ends early.
  - `TestAPageHoldsAPageOfGapsAndCountsTheRest`: `reached` holds the gaps after the cursor, at most `keep`, and counts
    every one. The records are held the same way.
  - `TestWhatTheHubKnowsNothingOf`: `type=...,resource.namespace=nowhere` gives an empty list and a warning. An empty
    selector gives none, and the overview gives it too.
  - `TestABadContinueTokenIsABadRequest`, `TestANegativeLimitIsNoLimit` (`limit <= 0` is no limit) and
    `TestAnAuthorizerThatFailsIsAnErrorForATypeToo`.
  - `TestTheTableOfRecords`: `Subject`, `Resources`, `State`, and with priority 1 `Coverage` and `Age`. A subject with a
    namespace reads `Deployment.apps/team-a/shop` (`registry.SubjectCell`), and two resources read
    `cluster-a/team-a/Deployment/shop +1`.
  - `server_test.go`, `TestAListOfRowsSaysWhenToTryAgain`: a list waits for the rows before it reads its selector,
    so that a type that a heartbeat has just declared is known. Behind a hanging store, the first answer is 504 with
    `Retry-After: 1`. `TestAMisspeltFieldNamesTheOthers`: `stat=Current` through the server gives the BadRequest of
    `choose`.
  - `delegation_test.go`, `TestTheHubAsksForTheRightToEachType` also lists: both accounts get the rows of their one
    type, and a Forbidden for another.
- [ ] **Step 2: Run them and see them fail:** `go test ./internal/apiserver/fleet/rows/ ./internal/apiserver/server/`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass,** with the same command
- [ ] **Step 5: Commit**: `feat: list the hub's records, and the subjects that have none`

### Task 15: The gaps on kind, and the guide

**Files:**
- Modify: `docs/fleet-view.md` (choosing records, the states, the gaps)
- Test: `test/e2e/reports_test.go`, after "the workloads of an image that can't be scanned show error, never pass"

- [ ] **Step 1: Write the failing spec** `It("lists the image that can't be scanned as one without a record")`: `kubectl
  get evidencerows --field-selector type=<the suite's findings type>,state=Missing` shows a line with `sha256:cc33`
  and `<the hub's cluster>/team-a/StatefulSet/legacy`, and none with `ee55` or `dd44`.
- [ ] **Step 2: Run** `make test-e2e`. Expected: PASS with tasks 13 and 14.
- [ ] **Step 3: Write the guide's part, commit** (`docs: find what nobody looked at`)**, and open PR 4.** The guide
  covers type, state, subject and resources; `each`, `data.<path>` and the search's warning come with the PRs that
  serve them.

## PR 5: lists as rows

### Task 16: A record's data as rows

**Files:**
- Create: `internal/apiserver/fleet/rows/read.go`
- Modify: `internal/collector/records/data.go`; `internal/evidenceschema/table.go` and `table_test.go`, for `Segs`,
  `List.Withheld`, and the error where two lists or fields have one path; triage's
  `schema/ch.bedag.vexplain.triage.v1alpha1.json` and its `server.go`, which embeds it with `go:embed`
- Test: `internal/apiserver/fleet/rows/{read,fixture}_test.go`, `internal/collector/records/data_test.go`

**Interfaces:**
- Consumes: `evidenceschema.Table` from task 6.
- Produces, in `internal/collector/records`: `func Open(data runtime.RawExtension, binaryData []byte, encoding string)
  (io.Reader, error)`, what `Data` reads, as a stream that fails past `collector.MaxDataBytes`. `Data` reads from it.
- Produces, for the tests from here on, data in the fixture's records, as each type's schema has it, and a record of
  each other type that ships:
  - vulnerable-packages about `aa11`: two vulnerabilities, of which one is known to be exploited, has an `epssPermille`
    of 944 and two CVSS scores;
  - the scanner's image-contents about `aa11`, and the triage collector's case about it;
  - config-secrets about `cluster-a`'s ConfigMap `team-a/settings`: one key, which the Deployments `shop` and `worker`
    read, the record's two resources.
- Produces, inside the package:
  ```go
  // row is one row of a list of the table: its number in the record's list, the number of the row that it lies in, its
  // own fields as JSON, "" where the record has none, and how many entries each of its own lists has.
  type row struct {
  	list, number, within int
  	cells  []string
  	counts []int
  }
  // readRows reads a record's data as a stream, and hands over each row once it is complete.
  func readRows(data io.Reader, t evidenceschema.Table, yield func(row) error) error
  ```

- [ ] **Step 1: Write the failing tests**
  - `TestTheRowsOfARecord`, with the fixture's record of each type: the rows of
    `workloads.pods.containers` are numbered through the whole record, and each names its pod.
  - `TestTheOrderOfKeysDoesntMatter`: an entry whose nested list comes before its name gives the same rows.
  - `TestWhatTheSchemaDoesntNameIsLeftOut`, also when it is named as a field elsewhere.
  - `TestDataThatCantBeRead`: data cut in half, and a list where the schema has a string, are errors. In `records`, so
    is the byte past 64 MiB, and the one before it isn't.
  - `TestALargeRecordTakesLittleMemory` (review focus 5): an SBOM of 64 MiB, of which 60 MiB are one platform's
    document, comes from a reader that collects garbage every 8 MiB and notes the heap. It grows by less than 16 MiB.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/apiserver/fleet/rows/ ./internal/collector/records/`
- [ ] **Step 3: Implement** with `json.Decoder`, which steps over what no field holds token by token: its `Decode` would
  hold the whole value in its buffer, and allocated 257 MiB to pass 60 MiB, against 104 MiB by tokens.
- [ ] **Step 4: Run them and see them pass,** with the same command
- [ ] **Step 5: Commit**: `feat: read a record's data as rows`

### Task 17: The tables of a type

**Files:**
- Create: `internal/apiserver/fleet/rows/choice.go`
- Modify: `internal/apiserver/fleet/rows/file.go`, `follower.go`, `declarations.go`
- Test: `internal/apiserver/fleet/rows/tables_test.go`, `follower_test.go`, `file_test.go`

**Interfaces:**
- Produces, inside the package:
  - `declared.table evidenceschema.Table` and `declared.noTable string`, the reason why a type has none, from every
    schema that the hub holds of the type, in the order of the heartbeats' names;
  - `func fingerprint(t evidenceschema.Table) string`: a digest of the lists, and of their fields' paths and forms.
    Titles and the marks wide and withheld aren't in it. `declared.fingerprint` holds it, and
    `declarations.shapes()` gives the declared types with a version that moves when a fingerprint does;
  - `func (b *batch) put(r record, t evidenceschema.Table, data io.Reader) error`, which writes the rows as it reads
    them. Where the data can't be read, the record stays, without rows and marked so;
  - `func (f *follower) wait(ctx context.Context, types ...declared) (*sql.Tx, error)`: the snapshot also holds all rows
    of these types, in the tables that the caller knows. Where a type's fields have changed since the caller read them,
    the error asks to try again.

- [ ] **Step 1: Write the failing tests**
  - `TestTheOrderOfDeclarationsChangesNothing`: two heartbeats whose schemas differ, put in both orders and one of them
    twice, give one fingerprint.
  - `TestARecordsRowsAreReplacedWhole`: a new version of an SBOM with fewer packages leaves none of the old ones.
  - `TestChangedFieldsMakeATypesRowsAgain`: a new field in the schema makes them again, and meanwhile `wait` for that
    type ends with its error, while `wait` for another type returns at once. A new title makes nothing again.
  - `TestNoListIsShortWhileFieldsChange` (review focus 3): one goroutine changes the SBOM's schema back and forth 50
    times, and another goes on asking. Each snapshot that it gets has a row for every package of the fixture, with its
    name under `packages.name`.
  - `TestATypeThatNobodyDeclaresHasNoRows`: with its last heartbeat, its tables go. With a silent collector, they stay.
  - `TestARecordThatCantBeReadHoldsNothingUp`: the test's own records gain `ff66`, not `fixture()`,
    which runs in `cluster-a` as `team-c/batch` and whose SBOM isn't the gzip that it says. It has no rows, `wait`
    returns, and its state is Partial, whatever its coverage.
  - `TestAnAuthorsNamesAreNoSQL` (review focus 4): a schema with the fields `a"b`, `x'); DROP TABLE records;--`, `50%`
    and `select` gives rows that hold each value under its own field.
  - `TestAStartMakesOnlyWhatDiffers` also counts rows: nothing is made again at an unchanged fingerprint.
- [ ] **Step 2: Run them and see them fail:** `go test -race ./internal/apiserver/fleet/rows/`
- [ ] **Step 3: Implement.** The file holds `types(id, name, fingerprint)`, `records.fields` (the fingerprint that a
  record's rows were made with) and `records.unreadable`. Each list is a table `l<type id>_<list>`, with a column
  `c<i>` for each field and `n<j>` for each count. A list's row names the row that it lies in, and repeats none of its
  values. The worker aligns the file with the declarations at the start of each change: it drops the tables of a type
  whose fields changed, and makes the records that the file names as made with other fields again. This deviates from
  the design's F5, which asked for the tables to be made at once. The first align waits for the first list of the
  heartbeats, so that a start never drops every table against declarations that are still empty.
- [ ] **Step 4: Run them and see them pass,** with the same command
- [ ] **Step 5: Commit**: `feat: keep the rows of every type's lists`

### Task 18: `each`, the columns, and a type's fields

**Files:**
- Modify: `internal/apiserver/fleet/rows/choice.go`, `list.go`, `rest.go`, `walk_test.go`;
  `api/fleet/v1alpha1/evidencerow_types.go`; `.golangci.yml:216`, for `EvidenceRowFields.Fields` and
  `EvidenceRowField.Path`, as for the row's type
- Test: `internal/apiserver/fleet/rows/list_test.go`, `rest_test.go`; `internal/apiserver/openapi/openapi_test.go`,
  whose rule that the values of a map have a `maxLength` then asks it of strings alone

**Interfaces:**
- Produces, in `EvidenceRow`: `Title *string`, `Lists []EvidenceRowFields`, `Each *string`, `Counts map[string]int32`
  and `Data *runtime.RawExtension`. `Counts` takes a `//nolint:kubeapilinter` that says why: numbers by name, as a
  ResourceQuota's.
  ```go
  // EvidenceRowFields says what one can ask of one list of a type, or of the record itself.
  type EvidenceRowFields struct {
  	Each   *string            `json:"each,omitempty"`   // absent for the record itself, which comes first
  	Fields []EvidenceRowField `json:"fields,omitempty"` // required
  }
  type EvidenceRowField struct {
  	Path  string  `json:"path,omitempty"` // required
  	Title *string `json:"title,omitempty"`
  }
  ```
- `choice` gains `each string`. The overview gains the column `Each` after the name.
- **Paging seam:** `reached` keeps `keep = size+1` records, which assumes that each record gives at least one row.
  With `each`, a record whose list is empty gives none, and a page could end without `Continue` while records remain.
  What was built is `reach.capped` and a token, `pastTheEnd`: a page may be short or empty and still carry `Continue`,
  and there is no count in SQL. `position` gets `Version` and `Row`
  back, and `reached` still selects `r.version` for them.
- **Which resources an entry has,** as spec 3.4 says: an entry that names another object has the record's resources in
  its namespace, else all of them. An entry with `kind` and `name` but no `namespace` of its own follows the entry
  around it, so that readBy matches both Deployments.

- [ ] **Step 1: Write the failing tests**
  - `TestTheRowsOfAListAreWhatAPlainWalkFinds`: for every list of every built-in type and each subset of `resource.*`.
  - By name:
    - `each=workloads,resource.namespace=team-a` gives the four entries in `team-a`, the `Rollout` among them, and no
      entry of `team-b`;
    - `each=workloads.pods,resource.namespace=team-a` gives the pods of those entries alone;
    - `type=ch.bedag.vexplain.exposure.v1alpha1,each=widenedBy,resource.name=shop` gives the policies that widen it,
      though each names a policy and not the Deployment;
    - a row of `vulnerabilities.cvss` has its vulnerability's `severity`.
  - `TestARowsName`: the record's name, a dash and the number.
  - `TestPagesAddUpToTheWhole` gains `each=workloads.pods.containers` with a limit of 1, and `each=packages` with a
    record that is replaced in the middle of its entries: they come again from the first.
  - `TestTheColumnsOfAList`: the titles of the fields, in their order; Many, Map, Pairs and wide fields with priority 1;
    two equal titles show both paths; the columns are the same for an empty field; a Pairs cell reads
    `team=payments,tier=web`.
  - `TestAListThatDoesntExist`: `each=package` is a BadRequest that names the lists that there are.
  - `TestATypesFields`: `Get` gives the title, the lists and the fields that the caller may read.
  - `TestATypeWithoutATable`: it has rows without `data`, `-` under `Each`, and `each=items` is a BadRequest that says
    why.
- [ ] **Step 2: Run them and see them fail:** `go test ./internal/apiserver/...`
- [ ] **Step 3: Implement.** A table learns its type and list from the first row of the answer, so an empty page that
  carries `Continue` has no column definitions, and an empty whole answer has the fixed columns alone.
- [ ] **Step 4: Run them and see them pass,** with the same command
- [ ] **Step 5: Commit**: `feat: make each entry of a record's list a row`

### Task 19: The fields that are kept from models

**Files:**
- Modify: `internal/apiserver/fleet/rows/rest.go`, `list.go`; `config/apiserver/hub/roles.yaml` (`evidencerows/withheld`
  with get for `soc-reader`); `docs/collectors.md`, "Fields that an agent must not see"; `docs/fleet-view.md`
- Test: `internal/apiserver/fleet/rows/rest_test.go`, `internal/apiserver/server/delegation_test.go`,
  `internal/setup/install_test.go`, `test/e2e/collectors_test.go`

- [ ] **Step 1: Write the failing tests**
  - `TestWithheldFieldsNeedTheirRight`: without it, `workloads.labels` is in no row, no column and no list of fields,
    and nothing else is missing. With it, for presence alone, it is there for presence and for no other type. A JSON
    field with a withheld one inside is left out whole.
  - `TestTheHubAsksForTheRightToEachType` gains `evidencerows/withheld` with `resourceNames`.
  - `install_test.go`: no role but `soc-reader` holds `evidencerows/withheld`, vexplain-mcp's by name.
  - `collectors_test.go`: once the scanner has answered for the suite's image, `kubectl get evidencerows
    --field-selector type=ch.bedag.vexplain.sbom.v1alpha1,each=packages` shows a package of it.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/apiserver/... ./internal/setup/ -run 'Withheld|Right|AdminsAndTheSOC'`
- [ ] **Step 3: Implement.** The marks are those of `evidenceschema.MarksOf`, over every schema that the hub holds.
- [ ] **Step 4: Run them, then** `make test-e2e`. Expected: PASS.
- [ ] **Step 5: Commit** (`feat: show withheld fields to whoever may see them`)**, and open PR 5.**

## PR 6: search by value, and the limits

### Task 20: `data.<path>`

**Files:**
- Modify: `internal/apiserver/fleet/rows/choice.go`, `list.go`, `walk_test.go`
- Test: `internal/apiserver/fleet/rows/search_test.go`

**Interfaces:**
- `choice` gains `data []wanted`, with `type wanted struct{ list, field int; key, value string; not bool }`, where
  `list` and `field` name the list and the field in it, and `key` is a map's key.

- [ ] **Step 1: Write the failing tests**
  - `TestASearchFindsWhatAPlainWalkFinds`: for every field of every list in the fixture, each of its values, an empty
    one and one that nothing has, with `=` and with `!=`, alone and together with `resource.namespace=team-a`.
  - By name:
    - `true` and `944` find a boolean and a number; an empty value finds what has none;
    - `data.packages.platforms=linux/amd64` finds a package of two platforms, and `!=` doesn't;
    - `!=` finds a package without a version;
    - `data.workloads.namespaceLabels.app.kubernetes.io/name=shop` finds the key with dots and a slash.
  - `TestValuesArentReadAsAnythingElse` (review focus 4): values with `'`, `"`, `%`, `_`, `\`, a comma, an equals sign
    and a line break each find their own row alone.
  - `TestASearchReturnsHitsAlone`: no row of a missing subject, whatever `state` says but `state=Missing`, which is a
    BadRequest that says to ask without `each` and `data`.
  - `TestAFieldThatDoesntExist`: `data.packages.nam=x` names the fields that there are; `data.packages.name=x` without
    `each` says `each=packages`; a map's key that no row has gives an empty list and a warning.
  - `TestAWithheldFieldCantBeSearched`: without the right, Forbidden, and the message names `get` on
    `evidencerows/withheld`.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/apiserver/fleet/rows/ -run 'Search|Values|Field'`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass,** with the same command
- [ ] **Step 5: Commit**: `feat: find rows by a value of their data`

### Task 21: Indexes, and where SQLite sorts

**Files:**
- Modify: `internal/apiserver/fleet/rows/file.go`, `follower.go`. `SQLITE_TMPDIR` (the folder of the rows' file, in
  `config/apiserver/hub/kustomization.yaml`) and its test in `install_test.go` were made in PR 3, since the overview's
  `missing` query needs it on a large fleet
- Test: `internal/apiserver/fleet/rows/tables_test.go`

- [ ] **Step 1: Write the failing tests**
  - `TestASearchUsesAnIndex`: `EXPLAIN QUERY PLAN` of a search for a One field names an index, for a list of the record
    and for one inside another.
  - `TestATypesIndexesComeAfterItsRows`: during a fill from nothing, the type's tables have none; `wait` returns once
    they have them all. A single changed record later drops none.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/apiserver/fleet/rows/ -run 'Index'`
- [ ] **Step 3: Implement:** an index for each One field, over the rows that have a value, made once the file holds the
  listing and no record waits to be made again, taking turns with batches, and a failed type is tried again after a
  pause, with `temp_store(FILE)` and a comment that says why the store's `MEMORY` won't do. `SQLITE_TMPDIR` is already set by the
  deployment: the program can't set it itself, SQLite wouldn't see it.
- [ ] **Step 4: Run them and see them pass,** with the same command
- [ ] **Step 5: Commit**: `feat: index the rows after a fill`

### Task 22: What a search says besides its rows

**Files:**
- Modify: `internal/apiserver/fleet/rows/rest.go`; `internal/apiserver/server/server.go`, beside `refuseEvidenceApply`
- Modify: `docs/fleet-view.md` (searching, special characters, pages)
- Test: `internal/apiserver/server/server_test.go`, `internal/apiserver/fleet/rows/rest_test.go`,
  `test/e2e/apiservers_test.go`

**Interfaces:**
- Produces, in the server: `func explainSelector(next http.Handler) http.Handler`, which answers a GET of `evidencerows`
  whose `fieldSelector` doesn't parse with a BadRequest.

- [ ] **Step 1: Write the failing tests**
  - `TestASearchSaysWhatItCantSpeakFor`: the warning `this search can't speak for all 6 Images: 2 have no such record
    (state=Missing lists them), 2 are covered only in part (state=Partial)`, on the first page alone; none when every
    subject is current.
  - `TestASelectorThatDoesntParse`: for `data.packages.purl=pkg:deb/debian/openssl@3.0.13?arch=amd64` the message says
    that a comma, an equals sign and a backslash in a value take a backslash before them, and with one the list answers.
  - `apiservers_test.go`: the suite plays a collector that the hub knows nothing of, with the type
    `com.example.certificates.v1alpha1`, its schema and one record. A search for one of its values finds the entry, and
    `kubectl get evidencerow com.example.certificates.v1alpha1 -o yaml` lists its fields.
- [ ] **Step 2: Run them and see them fail:** `go test ./internal/apiserver/... -run 'SpeakFor|Parse'`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass,** with the same command. The suite runs at the end of task 23.
- [ ] **Step 5: Commit**: `feat: say what a search can't speak for`

### Task 23: What the hub can bear

**Files:**
- Modify: `config/apiserver/hub/kustomization.yaml` (the limits and the comment that gives their reason),
  `internal/setup/install_test.go` (`TestEachAPIServerHasTheLimitsOfItsMode`), `internal/apiserver/fleet/rows/list.go`
  (`maxRows`, `maxAnswerBytes`), and section 3.6 of the design if a number changes

- [ ] **Step 1: Measure on a kind cluster of its own,** with the install's limits and invented records about 1,000
  images, as the comment in `kustomization.yaml` describes its own measurement:
  - the making of the rows of the largest record that the hub takes, right after its create;
  - 16 whole answers of 10,000 packages at once, while 100 results a second are written (the bound came out at
    4 MiB of rows, about 3,200 package rows);
  - a start without the rows' file.

  Write down `memory.peak`, its anonymous share, and the slowest write of a result in each.
- [ ] **Step 2: Set the limits:** the container's memory with the measured headroom of PR 3, about 237 MiB above the
  highest anonymous peak and 280 MiB above the runtime's soft limit, and `GOMEMLIMIT` with it. If 16 answers alone need
  more than half of the hub's memory of today, `maxRows` or `maxAnswerBytes` goes down instead.
- [ ] **Step 3: Run** `go test ./internal/setup/ ./internal/apiserver/...`, then `make test-e2e` with the spec of task
  22. Expected: PASS.
- [ ] **Step 4: Commit** (`chore: size the hub's API server for its rows`)**, and open PR 6.**

## PR 7: names and titles

### Task 24: The image as its pods write it

**Files:**
- Modify: `sdk/workloads/digest.go` (`ImageRef`, `PodImages`), `sdk/evidence/presence.go`,
  `sdk/evidence/schemas/ch.bedag.vexplain.presence.v1alpha1.json`,
  `collectors/workloads/internal/presence/build.go:242-310,428-457`
- Test: `sdk/workloads/digest_test.go`, `sdk/evidence/presence_test.go`,
  `collectors/workloads/internal/presence/build_test.go`

**Interfaces:**
- Produces: `ImageRef.References []string`, the `image` of each container that runs the image, without a digest, sorted
  and each once; `Presence.References []string` (`json:"references,omitempty"`), the same over every pod.

- [ ] **Step 1: Write the failing tests**
  - `TestPodImages`: `artifacts.example/shop:1.0` gives itself; `artifacts.example/shop:1.0@sha256:…` gives it without
    the digest; `artifacts.example/shop@sha256:…` gives `artifacts.example/shop`; two containers of one digest with two
    tags give both.
  - `TestADeploymentsImageListsTheDeploymentWithItsUIDAndItsPods` expects `References`, and the same image under two
    tags in two pods lists both, sorted.
  - `presence_test.go`: data with `references` passes the schema, and so does data without it.
- [ ] **Step 2: Run them and see them fail,** in the SDK, `collectors/workloads` and `collectors/scanner` with
  `go test ./...`, and in the root module
  `go test ./internal/evidenceschema/ ./internal/apiserver/fleet/rows/ ./internal/agent/evidence/`
- [ ] **Step 3: Implement,** with the mark `x-vexplain-subject-name` on `references` in the schema, which task 25 reads.
- [ ] **Step 4: Run them and see them pass,** with the same command, the conformance kit among them
- [ ] **Step 5: Commit**: `feat: keep an image's tag in its presence`

### Task 25: The field that names a subject

**Files:**
- Modify: `internal/evidenceschema/table.go`, `internal/apiserver/fleet/rows/{declarations,list,rest,choice}.go`,
  `api/fleet/v1alpha1/evidencerow_types.go` (`SubjectName *string`), the generated `zz_generated.deepcopy.go` and
  `zz_generated.openapi.go`, and `docs/fleet-view.md`; `follower.go` stays as it is
- Test: `internal/evidenceschema/table_test.go`,
  `internal/apiserver/fleet/rows/{names,fixture,walk,list}_test.go`

**Interfaces:**
- Produces: `const SubjectNameKeyword = "x-vexplain-subject-name"` and `Table.SubjectName string`, the path of the
  marked One or Many field of the record itself; "" without one.

- [ ] **Step 1: Write the failing tests**
  - `TestWhichFieldNamesASubject`: the mark counts on a field of the record itself that is One or Many. It names nothing
    on a field that is withheld or a detail, on one inside such a field, on a Map, and inside a list.
  - `TestEveryRowSaysWhatItsSubjectIsCalled`: the fixture's presence gains `references`. The SBOM's and the
    vulnerabilities' rows of `aa11` have the first of all references in alphabetical order, over both clusters. The
    table reads `artifacts.example/shop:1.0@sha256:` and 12 digits. A subject that nobody names reads as before.
  - `TestAListWaitsForNames`: while presence is made again, a list of SBOMs waits, and one of a type about another kind
    of subject doesn't.
  - `TestANewNameMakesNoRowAgain`: a new reference changes what the SBOM's row says, and writes no row of the SBOM.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/evidenceschema/ ./internal/apiserver/fleet/rows/`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass,** with the same command
- [ ] **Step 5: Commit**: `feat: show what people call a subject`

### Task 26: Titles for the built-in types

**Files:**
- Modify: the schemas of presence, exposure, sbom and vulnerable-packages in `sdk/evidence/schemas/`, and of
  config-secrets and of the scanner's image-contents in their collectors; the triage collector's schema has
  already moved into `collectors/triage/internal/server/schema/ch.bedag.vexplain.triage.v1alpha1.json` (PR 5), and this
  task edits that file only
- Modify: `collectors/config-secrets/internal/secrets/{types,watcher}.go` and its schema: each reader names its
  `namespace`, the ConfigMap's
- Modify: `docs/collectors.md`: a section "How a schema becomes a table", with what an author can add
- Test: `internal/evidenceschema/builtin_test.go` (new), `collectors/config-secrets/internal/secrets/watcher_test.go`,
  `internal/apiserver/fleet/rows/list_test.go`, `test/e2e/collectors_test.go`

- [ ] **Step 1: Write the failing tests**
  - `TestTheBuiltInTypesHaveShortColumns`: of every list of every built-in schema, each One field that isn't wide has a
    title of at most 20 characters, no two of one table are equal, and at most 9 show by default. For `vulnerabilities`
    they are `CVE`, `Package`, `Version`, `Severity`, `Fix`, `Fixed in`, `Exploited` and `EPSS per mille`.
    `knownExploitedSince` has the title `Exploited since` and is wide.
  - `watcher_test.go`: a reader has its namespace. `list_test.go`
    (`TestAnEntryNarrowsToTheResourceItNames`): with it in the fixture, `each=keys.readBy,resource.name=worker` gives
    the one reader `worker`, and before this task both.
  - `collectors_test.go`: the row of the suite's image starts with the reference that its pod is written with.
- [ ] **Step 2: Run them and see them fail:** `go test ./internal/evidenceschema/ ./internal/apiserver/fleet/rows/ &&
  (cd collectors/config-secrets && go test ./...)`
- [ ] **Step 3: Write the titles,** the reader's namespace and the guide's section.
- [ ] **Step 4: Run them, then** `make test-e2e`. Expected: PASS.
- [ ] **Step 5: Commit** (`feat: give the built-in types short columns`)**, and open PR 7.** Its description says what
  the upgrade costs.

## PR 8: dashboards

### Task 27: The role for dashboards

**Files:**
- Modify: `config/apiserver/hub/roles.yaml`
- Test: `internal/setup/install_test.go`

- [ ] **Step 1: Write the failing test** `TestDashboardsReadTheBuiltInTypesButConfigSecrets`:
  `vexplain-hub-dashboard-reader` may list `evidencerows`, and get `evidencerows` and `evidencerows/withheld` for
  exactly the types that have a schema file in `sdk/evidence/schemas/` or in `collectors/*/internal/*/schema/`, less
  `ch.bedag.vexplain.config-secrets.v1alpha1`. It holds nothing on results, evidence or the ledger, and no binding of an
  install names it. `TestEvidenceAndResultsAreForAdminsAndTheSOC` takes it as the third role with rows.
- [ ] **Step 2: Run it and see it fail:** `go test ./internal/setup/ -run 'Dashboards|AdminsAndTheSOC'`
- [ ] **Step 3: Add the role,** with a comment that results follow once the API servers bound a list without a limit.
- [ ] **Step 4: Run it and see it pass,** with the same command
- [ ] **Step 5: Commit**: `feat: add a role for dashboards`

### Task 28: The guide for admins

**Files:**
- Modify: `docs/fleet-view.md`: the two ways to sign in, with both bindings, what each needs, and why the tokens of an
  identity provider need a prefix; how an admin adds a later type. (The rows' file, its size, its two numbers and the
  link to `docs/metrics.md` were already in the guide's "How it stays right".)
- Modify: `docs/collectors.md`: who sees withheld fields

- [ ] **Step 1: Write it,** for an admin who hasn't read the design.
- [ ] **Step 2: Follow it on a kind cluster of its own,** with invented data about 1,000 images, word for word: both
  bindings, with an account and with a group (checked by impersonation, with no identity provider); a search from the
  overview to a package's workloads; the 10-second cache of the rights; a type that an admin adds; and a hub that
  starts again without the rows' file. What doesn't go as written is corrected, in the guide or in
  the code.
- [ ] **Step 3: Commit** (`docs: say how dashboards read the fleet's evidence`)**, and open PR 8.**
