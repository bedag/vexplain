# A finding that vanishes leaves a line in the log: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** whoever asks where a finding went, although its image still runs, finds the answer in the log of the hub's
manager.

**Architecture:** `results.Replace` knows a run's old and new results. Before it writes, it hands both to a new
file, `vanished.go`, which works out the findings that went from resources that are still judged, and logs them. Nothing
is stored, and no API, role, setting or metric changes.

**Tech stack:** Go, controller-runtime's logger, testify, and `funcr` of `go-logr` to read the log in the tests. No new
dependency.

**Spec:** [a finding that vanishes leaves a line in the log](../design/vanished-findings.md), approved by the owner on
2026-12-30, and decision [0054](../decisions/0054-a-vanished-finding-is-logged.md).

**One pull request,** `feat/vanished-findings`, branched from `docs/vanished-findings`, so that it brings the design,
the record and this plan along. An upgrade costs nothing: no result changes.

## Where the plan is more exact than the design

- **"Still judged"** means that the run gives the resource the subject's own result, the one without a finding, with
  another outcome than error. So a playbook that loses its `findings` section writes lines in its next run, and none
  after that.
- **"New"** is counted for each resource: a result with a finding whose name isn't stored, on a resource that lost the
  finding. So what another resource had before, while this one waited, is new for this one.
- **"The same value"** is one of the same field: `packageID` is compared with `packageID`.
- **A result that passes or is skipped ranks as one without an urgency,** since a note can leave an urgency on a pass.
- **`newForSameKey` leaves out a new finding in which nothing differs,** as when the playbook's key lost a field, since
  it would be an empty text. Several fields that differ are joined with a space, in the order of the fields' names.
- **The order of the lines:** by the urgency, and within one by the finding's JSON.
- **The report builder's ranks are used,** `urgencyRank` in `reports/build.go`, which becomes `UrgencyRank`. The hub's
  package may import `reports`; the depguard rule is about the other direction.
- **The code was tried** on 2026-12-30 in a throwaway copy of `main`: the tests of task 1 pass, with those of the two
  packages, and each fault that was put in on purpose fails one of them: errors that count as judged, a pass that counts
  as urgent, an empty text, what is new on another resource, and the call after the writes.

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or the pull
  request. Its description is a few lines.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit.
- Unit and envtest tests only: no live cluster, and no `make test-e2e`, since another build uses the kind clusters. The
  log's line needs no end-to-end test of its own, and CI runs the suite on the pull request.
- The names and versions of the APIs stay as they are on `main`. `docs/design/data-plane.md` and
  `docs/design/architecture.md` get the one bullet and the one row of task 2 and nothing else, since another build
  changes them too.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data and no figure of a real platform.
- Exact texts:
  - `Finding no longer reported, though its subject is still judged`, with the fields `playbook`, `subject`, `finding`,
    `outcome`, `properties`, `resources` and `newForSameKey`
  - `More findings no longer reported, though their subject is still judged`, with `playbook`, `subject` and `more`
  - at most 20 findings of a subject in one run, and at most 10 values in `newForSameKey`

## Review focus

What the design doesn't spell out, most likely first, and the test that holds it:

1. **A playbook whose key changed:** every line is right, and `newForSameKey` holds no empty text
   (`TestReplaceLogsTheFindingsThatVanish`, the row "another key").
2. **A workload that goes while another keeps the image:** only what the other lost is told (the rows "no longer named"
   and "only what is judged").
3. **A resource that waited** while the others got what is new names it once it is judged
   (`TestAResourceThatWaitedNamesWhatIsNewForIt`).
4. **A run that fails** has told the finding and what is new before it (`TestAFailedRunHasToldTheFinding`).
5. **A subject with thousands of findings that all go** costs no comparison of each with each: only the 20 that are
   named look for what is new. The reviewer checks it in the code; no test measures it.

## Task 1: the hub logs what vanishes

**Files:**
- Create: `internal/controller/hub/vanished.go`, `internal/controller/hub/vanished_test.go`
- Modify: `internal/controller/hub/results.go` (`Replace`), `internal/controller/hub/reports/build.go` (`UrgencyRank`)

**Interfaces:**
- Consumes: `reports.Subject(fleetv1alpha1.ObjectRef) string`; `fleetv1alpha1.PropertyUrgency`; the logger of the
  context, which the hub already names `engine`.
- Produces: `func logVanished(ctx context.Context, name string, subject playbook.Ref, stored
  map[string]*fleetv1alpha1.Result, want []fleetv1alpha1.Result)`, where `stored` is by name, without the results of the
  resources that wait.

- [ ] **Step 1: Write the failing tests** in `vanished_test.go`, package `hub`, against the hub API server of `newHub`,
  as those of `results_test.go`. The tests' helpers `result`, `at`, `image`, `shop`, `made` and `immediate` are there.
  The log is read with `funcr.NewJSON` in the context (`logr.NewContext`), each line decoded into a map, without `level`
  and `logger`.

  `TestReplaceLogsTheFindingsThatVanish`: a first `Replace` stores, on `shop` and on `shop-canary`, the own result
  (pass) and the finding `{vulnerabilityID: CVE-2026-1111, packageID: pkg-brotli}` (fail), `Scheduled` on `shop` and
  `Immediate` on `shop-canary`, each with the property `package: brotli v1.2.0`. It must log nothing. Then a second
  `Replace`, by row:

  | Row | The second run | Its log |
  |---|---|---|
  | all lost it | both own results | one line: `Immediate`, `resources` 2, `newForSameKey` `[]` |
  | a successor | besides, CVE-2026-2222 in `pkg-brotli` on both, and CVE-2026-3333 in `pkg-perl` on `shop` | the same line with `["CVE-2026-2222"]` |
  | only the other one | both own results, and on `shop` its old finding and CVE-2026-2222 in `pkg-brotli` | one line: `Immediate`, `resources` 1, `newForSameKey` `[]` |
  | another key | both own results, and the finding `{vulnerabilityID: CVE-2026-1111}` on `shop` | the line of the first row |
  | low coverage | both own results as warn | the line of the first row |
  | no longer named | `shop` as before, nothing about `shop-canary` | nothing |
  | only what is judged | the own result of `shop` alone | one line: `Scheduled`, `resources` 1 |
  | nothing judged | no results | nothing |
  | can't be read | both own results as error | nothing |
  | a resource waits | `shop` as before, `shop-canary` in `keep` | nothing |
  | unchanged | the results of the first run | nothing |

  Each row compares whole lines. That of the first row is:

  ```go
  map[string]any{
  	"msg": "Finding no longer reported, though its subject is still judged",
  	"playbook": "cves", "subject": "Image.vexplain.bedag.ch/sha256:aa11", "outcome": "fail",
  	"finding":    map[string]any{"vulnerabilityID": "CVE-2026-1111", "packageID": "pkg-brotli"},
  	"properties": map[string]any{"package": "brotli v1.2.0", "urgency": "Immediate"},
  	"resources":  float64(2), "newForSameKey": []any{},
  }
  ```

  Five more:

  - `TestReplaceNamesTwentyVanishedFindingsAndCountsTheOthers`, with 20 and with 23 findings of `shop` that go, all
    `Scheduled` but the one with the last vulnerability ID, which is `Immediate`. The first line is that one, the second
    the one with the first ID. With 20 there are 20 lines. With 23 there are 21, the last with `more` 3 and only `msg`,
    `playbook` and `subject` beside it.
  - `TestAVanishedFindingNamesTenNewOnes`: 12 new vulnerabilities in the same package; the line names the 10 with the
    first IDs.
  - `TestAFailedRunHasToldTheFinding`, once with a client whose `Create` fails and once with one whose `Delete` fails
    (`interceptor.Funcs`): `shop` loses CVE-2026-1111 and gets CVE-2026-2222 in the same package. `Replace` fails with
    one line logged, whose `newForSameKey` is `["CVE-2026-2222"]`. The next `Replace`, with a client that works,
    succeeds and logs a second line.
  - `TestAResourceThatWaitedNamesWhatIsNewForIt`: both have CVE-2026-1111. A run gives `shop` CVE-2026-2222 in its place
    while `shop-canary` waits, the next one gives it to `shop-canary` too. Each logs one line, with `resources` 1 and
    `["CVE-2026-2222"]`.
  - `TestAPassIsNotTheMostUrgent`: `shop-canary` passes the finding with the urgency `Immediate`, `shop` fails it with
    `Scheduled`. Both lose it, and the line says `fail` and `Scheduled`, with `resources` 2. The labels of the passed
    result are derived after its outcome is set, or the hub refuses it.

  The linter wants the name `shop-canary` as a constant, since `results_test.go` has it too.

- [ ] **Step 2: Run them to see them fail**

  Run: `go test ./internal/controller/hub -run 'Vanish|Told|Waited|NotTheMost'`
  Expected: FAIL. The rows that expect a line get none.

- [ ] **Step 3: Rename `urgencyRank` to `UrgencyRank`** in `internal/controller/hub/reports`, with its comment and its
  callers.

- [ ] **Step 4: Write `logVanished` in `vanished.go`**
  - The lost results are those of `stored` that have a finding, whose name is not in `want`, and whose resource is still
    judged, as above. They are grouped by the finding's JSON. Of a group, the result with the lowest rank gives
    `outcome` and `properties`, on a tie the first by the result's name. The rank is the `UrgencyRank` of the property
    `urgency`, and that of no urgency for a pass or a skip.
  - Without a lost result it returns before it looks at what is new.
  - The new findings are gathered once, by their resource, and only the 20 findings that are named are compared with
    those of the resources that lost them.
  - The bounds are the constants `maxVanished = 20` and `maxNewForSameKey = 10`, with the reason in the comment: a
    change of the playbook or a collector can take nearly every finding at once, and somebody pays for the lines.

- [ ] **Step 5: Call it in `Replace`,** after the loop over `keep` and before the first write. The comment there says
  why it comes first: a run that fails comes again, and would no longer see what this one found new. The comment of
  `Replace` names the log.

- [ ] **Step 6: Run the tests**

  Run: `go test ./internal/controller/hub ./internal/controller/hub/reports`
  Expected: PASS

- [ ] **Step 7: Run the checks of the global constraints, and commit**

  ```bash
  git add internal/controller/hub
  git commit -m "feat(hub): log the findings that vanish while their subject is still judged"
  ```

## Task 2: the documents

**Files:** `docs/metrics.md`, `docs/design/data-plane.md`, `docs/design/architecture.md`,
`docs/design/vanished-findings.md`

- [ ] **Step 1: The guide.** Put the section "Where did a finding go?" of the design's section 6 into `docs/metrics.md`,
  word for word, before "What the counts can't say".
- [ ] **Step 2: The data plane,** section 6.5, a bullet after the second:

  ```markdown
  - **A finding that goes while its subject is still judged leaves a line in the hub's log,** with what it was and what
    is new for the same key, at most 20 for a subject in one run: the vulnerability data can change while the image
    stays ([a finding that vanishes](vanished-findings.md)).
  ```

- [ ] **Step 3: The architecture's list of designs,** a row at its end:

  ```markdown
  | [A finding that vanishes](vanished-findings.md) | The line in the hub's log when a finding goes although its image still runs |
  ```

  Other branches add rows there too, so a conflict is solved by keeping both.
- [ ] **Step 4: The design's status** says that it is built, with the pull request.
- [ ] **Step 5: Check the links, and commit**

  ```bash
  git add docs
  git commit -m "docs: say where a finding went"
  ```
