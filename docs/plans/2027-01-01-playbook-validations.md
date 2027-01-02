# Validations read evidence by name, and the Playbook checks them: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** a playbook's validation that wants something absent refuses the pass when nobody looked, and a wrong expression
in a playbook's triage section shows on the Playbook, in a metric and wherever its cases wait.

**Architecture:** each type under `triage.evidence` gets a `name`, and `internal/agent/check` binds the run's records as
`evidence.<name>` in place of `ledger`. `check.Triage` checks the whole section. The manager's setup hands it to the
Playbook controller, which writes the condition `TriageValid`. The triage controller and `vexplain-mcp` read the
condition, and the hub's metrics tell it.

**Tech stack:** Go, cel-go through Kubernetes' CEL environment, controller-runtime, kubebuilder markers, testify, Ginkgo
with envtest, promtool. No new dependency.

**Spec:** [the triage plane](../design/triage-plane.md), sections 6, 6.1, 12, 12.1, 12.2, 19 and 21, approved by the owner
on 2027-01-01, and decision [0059](../decisions/0059-validations-read-evidence-by-name.md). The owner
accepted the fourth limit of section 12.2 on 2027-01-02.

## The pull requests

| # | Branch | What it brings |
|---|---|---|
| 1 | `docs/playbook-validations` | The design, the decision and this plan |
| 2 | `feat/evidence-by-name` | `name`, `evidence.<name>`, typed records, the messages, and the guide to writing a validation |
| 3 | `feat/playbook-triage-valid` | `TriageValid`, who waits for it, the metric and the alert's text, and their guide |

- **The build starts once the coordinator says so,** after the three pull requests of [the Secrets
  plan](2027-01-01-secrets.md) are merged. 2 starts from that `main`, and 3 from 2. The owner merges.
- **2 works alone:** until 3 is merged, a validation that doesn't compile is refused when a proposal is submitted, as
  today, with the better message.
- **No step for an install that exists,** since no install is upgraded before version 1.

## Before the start

The names here are those of `main` at e2c7d994. The designer compares the plan with the `main` that has the Secrets build.
Both builds change these files:

| File | The Secrets build | This one |
|---|---|---|
| `internal/setup/setup.go` | `Options`, `registerAPIServers`, the permissions' check | two fields of the Playbook controller in `registerEngine` (task 4) |
| `test/e2e/config/triage/triage.yaml` | namespaces | names, validations (tasks 1 and 2) |
| `internal/agent/mcpserver/casefile.go` | a marker for the permissions | `findingOf` (task 2) |
| `api/config/v1beta1/common_types.go` | descriptions | a constant (task 4) |
| `docs/triage.md` | namespaces, "What each part can reach" | "Enable a playbook", the reasons of `Ready`, "When a case doesn't run" (tasks 3 and 7) |
| `docs/metrics.md` | namespaces | `vexplain_ready`, "VexplainNotReady" (task 7) |
| `docs/design/metrics.md`, `docs/design/triage-plane.md` | namespaces, permissions | section 4; the head, when the build is done (task 7) |
| `AGENTS.md` | the third namespace, permissions | the Playbook controller is handed the check (task 7) |

They share two more that this build needn't change: `test/e2e/triage_test.go`, since the suite's Investigations only hand
cases out once `TriageValid` is true, and `internal/controller/config/playbook_api_test.go`, which reads the sample.

**The reference** is the trial's patch against e2c7d994, which the designer gives the build. Every package's tests pass
with it, but for the end-to-end suite, which wasn't run. It isn't ready to merge: its tests print more than they check,
and it writes the condition's name as text. Each task writes its tests first all the same.

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or pull
  requests. Descriptions are a few lines.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit.
  After a change under `config/` or in `hack/testdata`, also `go test -count=1 ./internal/setup/ ./hack/`.
- No `make test-e2e` without the coordinator's word, since the kind clusters are shared. CI runs the suite on each pull
  request. Never a real model, never a live cluster.
- `internal/controller/hub/config` doesn't import `internal/agent`. Only `internal/setup` knows both.
- A message may repeat what the playbook says, and never a record's value.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns. Names in
  fixtures are neutral.
- The linter knows `presense` as a misspelling: a test that needs a wrong name takes `sbon`.

## Review focus

What people will meet that the design doesn't spell out, most likely first, and what holds it:

1. **A validation mended while cases wait:** they go out without a new edit or a restart
   (`It("hands out again once the section is mended")`, task 5).
2. **The API server refuses the status write right after an edit of the rules:** the new rules judge all the same
   (`TestTheRulesTakeEffectWhenTheTriageConditionCantBeWritten`, task 4).
3. **A playbook that loses its triage section:** the condition goes, and so does the series
   (`TestTheTriageConditionGoesWithTheSection`, task 4; `TestThePlaybooksTriageSectionHasASeries`, task 6).
4. **A key from the record itself that isn't there,** `r.data.m[r.data.secret]`: the message names nothing
   (`TestAMessageNamesAMissingFieldAndNoValue`, task 2).
5. **A hub whose Playbook controller waits for a cluster that is away:** the triage section is checked all the same
   (`TestTheTriageSectionIsCheckedBeforeTheCatalogIsRead`, task 4).

---

## PR 2: `feat/evidence-by-name`

### Task 1: each type under `evidence` has a name

**Files:** modify `api/config/v1beta1/playbook_types.go` and what it generates,
`config/samples/config_v1beta1_playbook.yaml`, `test/e2e/config/triage/triage.yaml`,
`internal/agent/mcpserver/mcpservertest/mcpservertest.go`, and every test that builds a `TriageEvidenceType`; test
`api/config/v1alpha1/triage_types_test.go`.

**Interfaces, produced:** `TriageEvidenceType.Name string`, `json:"name,omitempty"`, required, with the pattern
`^[a-z][a-zA-Z0-9]{0,62}$`, as the name of a Rule's input, `MinLength=1` and `MaxLength=63`. Its description: "name is
what the validations call the type: evidence.<name> is the list of its records."

- [ ] **Step 1: write the failing tests** in `triage_types_test.go`, beside "refuses a type under include and onDemand at
  once". Its constant with the design's sample gets the names.

  | The playbook has | Refused with |
  |---|---|
  | the same type under `include` and `onDemand`, with two names | `a type and a name are used once across include and onDemand` |
  | the same name under `include` and `onDemand`, for two types | the same |
  | the same type twice under `include`, with two names | the same |
  | the same name twice under `include` | `Duplicate value` |
  | no name | `spec.triage.evidence.include[0].name: Required value` |
  | the name `SBOM`, and the name `a-b` | `should match` |

- [ ] **Step 2:** `go test -count=1 ./api/config/v1alpha1/`. Expected: FAIL, unknown field `Name`.
- [ ] **Step 3: add the field.** `include` and `onDemand` become `+listType=map` with `+listMapKey=name`. The two rules
  that name a type once stay, with the new message. The one across the lists becomes
  `self.include.all(i, !self.onDemand.exists(o, o.type == i.type || o.name == i.name))` after its two `has()`.
- [ ] **Step 4:** `make manifests generate`. In the samples, the e2e playbook and the fixtures, the names are `sbom` and
  `presence`, and otherwise the last part of the type's name before its version. The validations stay as they are.
- [ ] **Step 5:** the checks of "Global constraints". Expected: PASS.
- [ ] **Step 6:** commit, `feat: name each evidence type of a playbook's triage section`.

### Task 2: validations read `evidence.<name>`

**Files:** modify `internal/agent/check/check.go`, `internal/agent/cases/cel.go`, `internal/rules/env.go` and `rules.go`,
`internal/agent/mcpserver/submit.go` and `casefile.go`, the two YAML files and the fixtures of task 1; tests
`internal/agent/check/check_test.go` and `sample_test.go`, a new `names_test.go` beside them,
`internal/agent/cases/cel_test.go`, `internal/agent/mcpserver/submit_test.go`, `api/config/v1alpha1/triage_types_test.go`.

**Interfaces, produced:**

```go
// package rules: shared with the triage plane's expressions
var RefType *apiservercel.DeclType
func ObjectType(name string, fields map[string]*apiservercel.DeclType) *apiservercel.DeclType
func OneLine(s string) string

// package cases
func Env(declared []*apiservercel.DeclType, variables ...cel.EnvOption) (*cel.Env, error)

// package check
func Compile(t *configv1beta1.PlaybookTriage) (*Validations, error)
// finding is the ID of the entry that holds the case's finding in place of its record's data, "" for none.
func Check(p proposal.Proposal, c cases.Case, entries []ledger.Entry, finding string, v *Validations) []Problem
```

What decides the code:

- **Each type under `include` is a variable `evidence.<name>`,** declared as a list of `vexplain.Record`: `name`, `id`,
  `kind`, `tool`, `type`, `source` and `cluster` as strings, `ok` and `stale` as booleans, `subject` as `RefType`,
  `resources` as a list of it, `time` as a timestamp, `coveragePercent` as an integer, and `data` as dyn. `proposal` stays
  dyn, and `ledger` goes.
- **A name whose type has no record in the run is left out of the variables,** never bound to an empty list. So is every
  name while an entry of the kind `Evidence` has no record. The entry `finding` is in no list.
- **Every entry has `name`:** that of its type under `include` or `onDemand`, and `""` for any other and for `finding`.
- **A name that isn't there** has a message of its own, only where CEL says `undeclared reference to 'evidence'`:
  `validations[<validation>]: no type under include has the name "<name>" (the names are <a>, <b>)`. Without a type under
  `include`, the brackets say `(there are none)`. Every other error is CEL's own, through `OneLine`.
- **A field that isn't there:** where CEL's error is `no such key: <word>` and the expression reads a field of that name,
  the problem ends with `(the validation's expression failed: there is no field <word>)`. In every other case it stays
  `(the validation's expression failed)`.

- [ ] **Step 1: write the failing tests.** Fixtures: `sbom` and `presence` under `include`, `exposure` under `onDemand`;
  the run has an SBOM record with coverage 95 and two presence records, of `cluster-a` with the namespace `web` and of
  `cluster-b` with `shop`.

  `TestAWrongExpressionDoesNotCompile`:

  | Expression | Its error has |
  |---|---|
  | `!evidence.sbon.exists(r, true)` | `no type under include has the name "sbon" (the names are sbom, presence)` |
  | `evidence.exposure.exists(r, true)` | `no type under include has the name "exposure"` |
  | `!evidence["sbom"].exists(r, true)`, `!("sbom" in evidence)`, `!dyn(evidence).sbom.exists(r, true)`, `!.evidence.sbon.exists(r, true)`, `!evidence.?sbon.hasValue()`, `size(evidence) == 0` | its name, `validations[v]` |
  | `!ledger.exists(e, e.type == "x")` | `undeclared reference to 'ledger'` |
  | `!evidence.presence.workloads.exists(w, true)` | `does not support field selection` |
  | `evidence.sbom.exists(r, r.coverage >= 90)`, `!evidence.sbom.exists(r, has(r.coverage))`, `!evidence.sbom.exists(r, r.?coverage.hasValue())` | `undefined field 'coverage'` |
  | `evidence.presence.filter(r, r.stale)` | `gives list(vexplain.Record), not bool` |

  None has a line break.

  `TestAValidationThatWantsSomethingAbsent`, each with a pass that cites the SBOM:

  | Expression | The run | The pass is |
  |---|---|---|
  | `!evidence.presence.exists(r, r.data.workloads.exists(w, w.namespace == "shop"))` | as above | refused |
  | the same | without `cluster-b` | let through |
  | `evidence.presence.all(r, !r.data.workloads.exists(w, w.namespace == "shop"))` | as above | refused |
  | the first one | no presence record | refused, `expression failed)` |
  | the first one | a presence entry whose record is gone, beside the one of `cluster-a` | refused |
  | the first one | presence only as the entry `finding` | refused |
  | the first one | the presence data has `places` in place of `workloads` | refused, `there is no field workloads` |

  `TestACitedEntryHasAName`: `proposal.cited.exists(e, e.name == "sbom")` holds for a cited SBOM, and not for a tool's
  result or the entry `finding`. `proposal.cited.all(e, e.name != "exposure")` holds when a tool's result is cited.

  `TestAMessageNamesAMissingFieldAndNoValue`: with the data `{"secret": "s3cr3t", "m": {"a": 1}}`,
  `evidence.sbom.exists(r, r.data.m[r.data.secret] == 1)` gives the problem `(the validation's expression failed)`
  alone. `case.nope == 1` gives `there is no field nope`.

  In `submit_test.go`: a playbook that includes the findings' type has its whole record under its name, and the entry of
  the finding stays out of the list.

- [ ] **Step 2:** `go test -count=1 ./internal/agent/check/ ./internal/agent/cases/`. Expected: FAIL to compile.
- [ ] **Step 3: write the code.** In `casefile.go`, `findingOf(r *run) int` gives the index of the finding's entry or -1,
  for `caseOf` and for `submitProposal`.
- [ ] **Step 4: rewrite every validation that reads `ledger`** in the sample, in `triage.yaml` and in the tests, as the
  design's section 6 has them. `TestAValidationThatErrsRejects` now expects the field's name in its first two rows.
- [ ] **Step 5:** the checks of "Global constraints". Expected: PASS.
- [ ] **Step 6:** commit, `feat: let validations read evidence by name`.

### Task 3: the guide to writing a validation

**Files:** `docs/triage.md` ("Enable a playbook"), `docs/collectors.md`, `docs/upgrading.md` (step 4),
`docs/design/api-versions.md` (section 6), `docs/design/casework-after-trial.md`,
`docs/decisions/0050-a-types-version-counts-its-schemas.md`.

- [ ] **Step 1: `docs/triage.md`.** The sample gets the names and the new expression, as in the design's section 6. An
  entry is `{name, type, key?}`, a name has letters and digits, with a small letter first, a name and a type each stand
  once across the two lists, and after "the records about the case's subject": "Under `include`, a type about something
  else, such as the exposure of workloads for an image, needs a `key`: without one, the record never comes, and every
  case waits."

  The point on `validations` becomes:

  > - **`validations`** say what a pass or a skip needs. Each is CEL over three things:
  >   - `case`, as above;
  >   - `evidence.<name>`, the list of the run's records of a type under `include`. A record has `type`, `source`,
  >     `cluster`, `subject`, `resources`, `time`, `coveragePercent`, `stale` and `data`. What is in `data`, the type's
  >     schema says;
  >   - `proposal`: what was submitted, and `cited`, the entries that its claims cite. An entry has `kind`, `tool` and
  >     `ok`, for a record also its fields, and `name`, which is `""` for an entry that is no record of a type under
  >     `evidence`, and for the one that holds the case's finding.
  >
  >   Where a record must be there, ask for a fresh one, with `!r.stale`. An expression that is false, fails or runs
  >   past its cost limit rejects the proposal with the validation's message. **A playbook without any gets no pass and
  >   no skip from the agent,** only fail and warn.

  "To hold a pass back because of what a record says" becomes:

  > **To hold a pass back because of what a record says,** list the record's type under `include`, and ask that no record
  > says it. With this validation, the agent can propose no pass and no skip for an image that runs in the namespace
  > `shop`:
  >
  > ```yaml
  >     evidence:
  >       include:
  >       - {name: presence, type: ch.bedag.vexplain.presence.v1}
  >     validations:
  >     - name: not-in-shop
  >       expression: >-
  >         !evidence.presence.exists(r, r.data.workloads.exists(w, w.namespace == "shop"))
  >       message: The image runs in the namespace shop, so a pass or a skip can't be proposed.
  > ```
  >
  > If there is no presence record, or its field has another name, the expression fails and the pass is refused. Four
  > things can still let a wrong pass through:
  >
  > - **What the agent didn't cite.** It can read a record and not cite it. Ask `evidence.<name>` for what must not be
  >   there, and not `proposal.cited`.
  > - **Asking whether a field of `data` is there,** with `has()`, `.?` or `in`. If the field's name is misspelled or gone,
  >   the answer is no, and nothing reports it. Ask only for a field that the type's schema leaves optional, check its
  >   spelling, and look at it again when you change the type's version.
  > - **Asking for one record that is fine,** `evidence.presence.exists(r, !…)`. An image has a presence record for each
  >   cluster that runs it, and one that is fine is enough.
  > - **Asking a list that is cut.** A presence record lists at most 16 `pods` of a workload, and a record at most 4096
  >   `resources`. Don't ask them for what must not be there. `workloads` lists all that are in vexplain's scope. A
  >   namespace or a pod that the cluster's `spec.scope` leaves out is never there. The type's schema says which lists
  >   are cut.
  >
  > When you take a new version of a type, or write a new validation, run one case first: a field that isn't there shows
  > only then, in the reason for which the proposal is refused. Mending a validation doesn't undo an earlier decision, so
  > look through those of the playbook.

  The last point after the old sample keeps what it says of `include`. Its sentence on `onDemand` becomes: "A type under
  `onDemand` isn't under `evidence`, since the agent may not have asked for it."
- [ ] **Step 2: the texts that say vexplain can't see a type's name in a validation.** In decision 0050 and in
  `api-versions.md`, "inside a condition or a validation" becomes "inside a `matchConditions` expression, or one that a
  validation compares with `type`", and the sentence on a validation that is true for a name that is gone goes. In
  `upgrading.md`, the example with `!ledger.exists` goes, and the sentence asks to search the conditions and
  validations, since vexplain can't report a name in a condition, or one that a validation compares with `type`.
- [ ] **Step 3: `docs/collectors.md` and `casework-after-trial.md`,** where a failing expression's message "says which one,
  and not why": for a validation it also names a field that isn't there, and never what was read.
- [ ] **Step 4:** look for what is left:

  ```sh
  git grep -n 'ledger.exists\|ledger.all' -- api docs config test internal ':!docs/plans' ':!docs/design/triage-plane.md'
  ```

  Expected: nothing but tests that say `ledger` doesn't compile, and the cost test in `cases`. Then the checks of "Global
  constraints".
- [ ] **Step 5:** commit, `docs: say how a validation reads evidence`, and open the pull request.

---

## PR 3: `feat/playbook-triage-valid`

### Task 4: the Playbook controller writes `TriageValid`

**Files:** modify `internal/agent/check/check.go`, `internal/controller/hub/config/playbook_controller.go`,
`api/config/v1beta1/common_types.go` and `playbook_types.go` with what they generate, `internal/setup/setup.go`; create
`internal/conditions/at.go` with a test; tests `check_test.go` and `playbook_controller_test.go`.

**Interfaces, produced:**

```go
// package configv1beta1. A preview, as spec.triage is, which its comment says.
const ConditionTriageValid = "TriageValid"

// package check: Triage returns the first of the section's expressions that is wrong.
func Triage(t *configv1beta1.PlaybookTriage) error

// package conditions: At returns the condition as its controller wrote it for the generation, or nil while it is missing
// or older.
func At(conds []metav1.Condition, conditionType string, generation int64) *metav1.Condition

// fields of PlaybookReconciler
Triage   func(*configv1beta1.PlaybookTriage) error // nil: nothing checks the section, and no condition is written
Recorder events.EventRecorder
```

- **The order in `Reconcile`:** first the section and its condition, then everything that the controller does today. An
  error of the first is joined to that of the second, and keeps no plan from the engine.
- **The condition:** reason `Valid` with the message `The triage section's expressions compile.`, or `Invalid` with
  the error, cut by `text.TruncateChars`, and always `observedGeneration`. `Ready` and kstatus' two stay as they are.
- **The event** `PlaybookTriageInvalid`, a Warning with the condition's message, once the status is written, and only when
  the condition turns false.
- **The print column** `Triage`, after `Ready`:
  `.status.conditions[?(@.type=="TriageValid")].status`.
- **The names in errors** of a key: `the key of <type>: …`, as its own error has no name.

- [ ] **Step 1: write the failing tests.**
  - `TestTriageFindsWhatIsWrong` (`check`): a wrong match condition, a wrong key under `include`, one under `onDemand`,
    a wrong validation, and `evidence.sbom` in a match condition. Each error names its place. The sample has none.
  - `TestTheTriageConditionSaysWhatIsWrong`: false with the message while `Ready` is true and the plan is set; a second
    look writes nothing and records no second event; mended, it is true for the new generation.
  - `TestTheTriageSectionIsCheckedBeforeTheCatalogIsRead`: with a catalog that isn't synced, and with clusters that
    aren't read, `Ready` is `Unknown` and `TriageValid` is there.
  - `TestTheRulesTakeEffectWhenTheTriageConditionCantBeWritten`: after an edit of the rules, with a client whose status
    update fails, `Reconcile` returns an error and the engine has the new plan.
  - `TestTheTriageConditionGoesWithTheSection`.
  - `TestAt`: missing, older, and of the generation.
- [ ] **Step 2:** `go test -count=1 ./internal/agent/check/ ./internal/conditions/ ./internal/controller/hub/config/`.
  Expected: FAIL to compile.
- [ ] **Step 3: write the code.** `registerEngine` in `setup.go` passes `check.Triage` and
  `mgr.GetEventRecorder(eventSource)`.
- [ ] **Step 4:** the checks of "Global constraints".
  `git grep -n 'vexplain/internal/agent' -- internal/controller/hub/config` finds nothing. Expected: PASS.
- [ ] **Step 5:** commit, `feat: check a playbook's triage section where it is written`.

### Task 5: cases wait for the condition

**Files:** modify `internal/controller/hub/triage/investigation.go` (`holdOf`, `Reconcile`), `handout.go` (`dispatch`),
`assessment.go` (`profileNameOf`), `internal/agent/mcpserver/submit.go`, `take.go` (`interactiveOf`), `investigations.go`
(`planStart`) and `mcpservertest.go`; tests in both packages. The triage suite runs the real Playbook controller, with
`catalog.New()`, which never loads, and a `PlanSink` that does nothing.

**Interfaces, consumed:** `conditions.At`, `configv1beta1.ConditionTriageValid`.

| Who | Missing or older | False |
|---|---|---|
| The Investigation | returns with `notSyncedRetry` and writes nothing | held, `Stalled`, with the condition's reason: `The triage section of the Playbook <name> isn't valid, so nothing is handed out: <message>` |
| `dispatch` | leaves the queued case out and writes nothing | the case waits: `The triage section of the Playbook <name> isn't valid: <message>` |
| `take_case`, `submit_proposal` | `the Playbook <name> was just changed and isn't checked yet: try again in a few seconds` | `the triage section of the Playbook <name> isn't valid, so its cases wait: <message>` |
| `start_investigation` | starts it | `notStarted`, without a question: `its triage section isn't valid, so none of its cases is handed out: <message>` |

- **`dispatch` reads the Playbook once,** for the profile's name and the condition.
- **The tools refuse before anything is written into the ledger,** so no refusal counts as the run's repair.
- **`planStart` is at the linter's limit for branches.** What turns a playbook into an Investigation or a reason moves
  into a function of its own. Its texts stay.
- **The Investigation's own `matchConditions`** are checked as today.

- [ ] **Step 1: write the failing tests.**
  - `TestDispatchWaitsForThePlaybooksCheck`: older and missing leave the case `Queued` with its status unchanged and send
    nothing; false says why and sends nothing; true sends.
  - `It("holds an Investigation while the playbook's triage section is wrong")`, with its reason and message, and
    `It("hands out again once the section is mended")`, without a tick of the fake clock.
  - `TestAnEditWakesALongQueueOnce`: with 299 queued cases and no free place, an edit costs at most 300 looks at a case.
  - `TestSubmitWaitsForThePlaybooksCheck` and `TestTakeWaitsForThePlaybooksCheck`, by the table. After the refusals, a
    wrong proposal still gets its one repair.
  - `TestStartTellsThatThePlaybooksTriageSectionIsWrong`: nobody is asked, nothing is written, and `notStarted` has the
    playbook and the message.
- [ ] **Step 2:** `go test -count=1 ./internal/agent/mcpserver/ ./internal/controller/hub/triage/`. Expected: FAIL.
- [ ] **Step 3: write the code.** The fixtures' playbooks get the condition.
- [ ] **Step 4:** the checks of "Global constraints". Expected: PASS.
- [ ] **Step 5:** commit, `feat: hand out no case of a playbook whose triage section is wrong`.

### Task 6: the metric and the alert

**Files:** modify `internal/controller/hub/metrics/metrics.go`, `config/prometheus-hub/alerts.yaml`; tests
`metrics_test.go`, `hack/testdata/alerts.test.yaml`.

- [ ] **Step 1: write the failing tests.**
  - `TestThePlaybooksTriageSectionHasASeries`: `vexplain_ready{kind="Playbook triage", name, cluster=""}` is 1 while
    `TriageValid` is true for the generation, and 0 while it is false, missing or older. A playbook without the section has
    none. The series with the kind `Playbook` doesn't change.
  - In `alerts.test.yaml`, a playbook with `1x59` and its triage section with `1x9 0x49`: `VexplainNotReady` is quiet at
    minute 23 and fires at minute 25 with `kind="Playbook triage"`. One that is at 0 for five minutes never fires.
- [ ] **Step 2:** `go test -count=1 ./internal/controller/hub/metrics/ -run TriageSection`. Expected: FAIL. The alert's
  test passes already, since its expression covers every kind.
- [ ] **Step 3: write the series,** and the metric's help: `1 when the object's Ready condition, or a playbook's
  TriageValid, is True for its latest generation, else 0.` In the alert, `Its Ready condition says why.` becomes `Its
  conditions say why.`
- [ ] **Step 4:** the checks of "Global constraints". Expected: PASS.
- [ ] **Step 5:** commit, `feat: tell the SOC that a playbook's triage section is wrong`.

### Task 7: the guides

**Files:** `docs/triage.md`, `docs/metrics.md`, `docs/design/metrics.md` (section 4), `docs/design/api-versions.md`,
`docs/design/triage-plane.md` (its head), `AGENTS.md`.

- [ ] **Step 1: `docs/triage.md`.** After the sample of "Enable a playbook":

  > **A few seconds after each edit, look whether the section is right:**
  >
  > ```sh
  > kubectl get playbooks
  > ```
  >
  > The column `Triage` is `True` when every expression of the section compiles. If it is `False`, `kubectl describe
  > playbook <name>` says which one is wrong and where, or the first one if several are. Until it is mended, none of the
  > playbook's cases is handed out and no proposal is taken, and its rules go on judging. A field of a record's `data`
  > that is misspelled doesn't show here, but when a case runs.

  The reasons of an Investigation's `Ready` gain `Invalid` (the playbook's triage section is wrong). In "When a case
  doesn't run", a point:

  > - **The playbook's triage section was wrong while cases ran, or one of its validations failed for every case:** some
  >   may have ended without a verdict, and they aren't handed out again, since their evidence is the same. Delete their
  >   Assessments, and start an Investigation if the last one is done or has spent its `maxCases`. Their ledgers go with
  >   them, so if you want to know why a case failed, read its ledger first. The command also takes the cases that the
  >   agent gave up for another reason, and those that a person has decided since. Their ledgers go too, and their
  >   findings are open again until they are judged anew. Then the Verdict decides them again if it still selects them.
  >   To see which these are, run `kubectl get assessments` with the same labels first: the column `Verdict` names the
  >   decision.
  >
  >   ```sh
  >   kubectl delete assessments \
  >     -l triage.vexplain.bedag.ch/playbook=<name>,triage.vexplain.bedag.ch/outcome=NoVerdict
  >   ```
- [ ] **Step 2: `docs/metrics.md` and `docs/design/metrics.md`.** `vexplain_ready` also tells each playbook's triage
  section, with the kind `Playbook triage`, 1 while its `TriageValid` is true. In "VexplainNotReady": "For the kind
  `Playbook triage`, run `kubectl describe playbook <name>` and read `TriageValid`. Its rules go on judging, but the agent
  gets none of its cases."
- [ ] **Step 3: `api-versions.md`,** where the Playbook's `triage` is a preview: its condition `TriageValid`, the column
  and the series are too. `AGENTS.md`: the Playbook controller is handed the check of the triage section by
  `internal/setup`, writes `TriageValid`, and doesn't import `internal/agent`; the triage controller and `vexplain-mcp`
  depend on that condition. The design's head says that it is built.
- [ ] **Step 4: read every text of the two pull requests against the built code.** Run each command of the guide that
  reads something in an envtest or on a kind cluster that is there anyway.
- [ ] **Step 5:** the checks of "Global constraints". Commit, `docs: say where a wrong triage section shows`, and open the
  pull request. The designer compares both with the design before the owner is asked to merge.

### Task 8: a look on kind

Once the coordinator gives a kind cluster free, with a kubeconfig of its own and the suite's stand-in for the model:

- [ ] **Step 1: by the guide,** enable the sample playbook. `kubectl get playbooks` shows `Triage` as `True`.
- [ ] **Step 2: misspell a name** in a validation. Within seconds the column is `False`, the event is there, a new
  Investigation says why, the rules' results stay, and the hub's `/metrics` has the series at 0.
- [ ] **Step 3: mend it.** The Investigation hands out without a restart, and a pass for an image in `shop` is refused by
  `not-in-shop`.
- [ ] **Step 4:** delete the cluster, and write what was seen into the pull request in two or three lines.
