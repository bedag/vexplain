# The triage collector: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** bring what the triage plane decided back into Results and ResourceReports, through a collector of the hub
and one rule per playbook, without a second writer of results.

**Architecture:** three pull requests, each working on its own:
1. Rules state their outcome, message and properties as CEL. The engine marks every warn that it holds open for
   missing evidence.
2. The deciding Verdict's message and properties go onto the Assessment, and cases whose warns only wait for evidence
   aren't handed out.
3. `collectors/triage` answers one record per subject from the Assessments, and the sample playbook reads it with
   the triage rule.

PRs 1 and 2 branch from `main` and don't depend on each other. PR 3 branches from `main` once both are merged.

**Tech stack:** Go, kubebuilder and controller-runtime, cel-go with Kubernetes' CEL environment
(`k8s.io/apiserver/pkg/cel`), vexplain's collector SDK (`sdk/collector`), envtest, Ginkgo for e2e on kind.

**Spec:**
- [triage plane, section 10](../design/triage-plane.md#10-how-decisions-come-back), and its sections 7, 9, 19 and 21;
- [data plane](../design/data-plane.md), sections 3, 4.3, 5 and 6.4;
- decisions [0027](../decisions/0027-rules-are-expressions.md) and [0028](../decisions/0028-triage-decisions-as-evidence.md).

## Global constraints

- Never commit to `main`. Each PR has its own branch: `feat/rules-as-expressions`, `feat/triage-verdict-on-assessment`
  and `feat/triage-collector`.
- Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or PRs. PR descriptions are short.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every
  commit.
- `make test-e2e` runs on kind clusters with their own kubeconfigs only, never against a cluster from a developer's
  kubeconfig. Run it once per PR, at its last task.
- No real model calls. The e2e uses the scripted model the triage suite already has.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data: fixtures use `cluster-a`, `team-a` and `artifacts.example`.
- Exact names, copied from the spec:
  - type `ch.bedag.vexplain.triage.v1alpha1`;
  - the collector's directory `collectors/triage` and its Collector `triage`, with `spec.role: Hub`;
  - the property `missingEvidence`;
  - the case states `Decided`, `AwaitingVerdict`, `NoVerdict`, `Investigating` and `Superseded`;
  - the property keys `triage.state`, `triage.decided-by`, `triage.verdict`, `triage.proposal`, `triage.reason` and
    `triage.assessment`;
  - at most 32 entries from `propertiesExpression`;
  - the triage rule at `priority: 30` in the sample playbook.

## Review focus

1. **A cluster upgraded from today's Rules,** whose stored objects still hold `spec.outcome` and `spec.properties`.
   The API server would drop unknown fields on read, which would silently turn a Fail rule into a note. Expected: the
   old fields stay in the schema, deprecated, and a Rule that sets either doesn't compile, so its playbook turns not
   Ready, naming the field to move to. Pinned in task 1.
2. **A record whose `outcome` is a value this version doesn't know,** such as one from a newer collector. Expected:
   the triage rule fails and the finding is error, never pass. Pinned in task 2.
3. **A Verdict whose properties hold a `triage.*` key,** or that hits the 16-property limit with the collector's keys
   on top. Expected: the collector's keys win, and the map stays within 32 entries. Pinned in task 7.
4. **An Assessment queued again, or being deleted, after it was judged.** Expected: `Investigating`, or left out of
   the list, and never `Decided` from a stale `InForce`. Pinned in task 7.
5. **A playbook that lists the triage rule while no collector produces its type.** Expected: every pass is held open
   with `missingEvidence`, and the playbook's status lists the unfed rule. Pinned in task 3.

---

## PR 1: rules as expressions, and `missingEvidence`

### Task 1: The Rule API and `internal/rules` compile the three expressions

**Files:**
- Modify: `api/config/v1alpha1/rule_types.go`, then regenerate `zz_generated.deepcopy.go` and
  `config/crd/bases/config.vexplain.bedag.ch_rules.yaml`
- Modify: `internal/rules/rules.go`
- Modify: `internal/playbook/compile.go:275-277` (where `step.outcome` is set)
- Modify the Go fixtures that set `Outcome` or `Properties`: `internal/rules/rules_test.go`,
  `internal/playbook/judge_test.go`, `internal/playbook/findings_test.go`, `internal/playbook/playbooktest/`,
  `internal/engine/run_test.go`, `internal/controller/config/rule_api_test.go`, and any `test/e2e/*.go` that builds a
  Rule in Go
- Test: `internal/rules/rules_test.go`, `internal/controller/config/rule_api_test.go`

**Interfaces:**
- Produces, in `api/config/v1alpha1`:
  - `RuleSpec.OutcomeExpression *string` (`json:"outcomeExpression,omitempty"`, MinLength 1, MaxLength 4096);
  - `RuleSpec.PropertiesExpression *string` (`json:"propertiesExpression,omitempty"`, MinLength 1, MaxLength 4096);
  - `RuleSpec.Outcome` and `RuleSpec.Properties` stay, with comments that mark them deprecated and refused;
  - `RuleOutcome` and its constants stay, since the engine uses them.
- Produces, in `internal/rules`:
  - `func ConstantOutcome(spec configv1alpha1.RuleSpec) (configv1alpha1.RuleOutcome, bool)`: the outcome of a rule
    whose `outcomeExpression` is one string literal, such as `'Fail'`, and true; `""` and true without an
    `outcomeExpression`; `""` and false otherwise. It parses but doesn't compile, so it answers for a rule that
    doesn't compile too.
  - `Evaluation.Outcome configv1alpha1.RuleOutcome`, set when held.
  - `const MaxProperties = 32`.

- [ ] **Step 1: Write the failing tests** in `internal/rules/rules_test.go`:
  - `TestAConstantOutcomeIsKnownBeforeTheRuleRuns`: `ConstantOutcome` gives `("Fail", true)` for `"'Fail'"`,
    `("", true)` without an expression, and `("", false)` for `"variables.mine[0].outcome"`.
  - `TestAConstantOutcomeThatIsNoOutcomeDoesntCompile`: `outcomeExpression: "'Affected'"` fails `Compile` with an
    error that contains `spec.outcomeExpression`.
  - `TestAnOutcomeFromEvidenceIsEvaluated`: a rule over an input `{"outcome": "Skip"}` with
    `outcomeExpression: "triage.outcome"` gives `Evaluation{Held: true, Outcome: "Skip"}`. Over `{"outcome": ""}` it
    gives `Outcome: ""` and `Held: true`.
  - `TestAnUnknownOutcomeFromEvidenceFails`: over `{"outcome": "Accepted"}` `Evaluate` returns an error that names
    `spec.outcomeExpression` and the value.
  - `TestPropertiesComeFromOneMap`: `propertiesExpression: "{'vex.status': 'affected', 'k': input.v}"` gives both
    entries. A map from evidence with 33 entries returns an error that names `spec.propertiesExpression`. A map value
    that isn't a string returns an error.
  - `TestTheOldFieldsAreRefused`: a spec with `Outcome` set, or with `Properties` set, fails `Compile` with
    `spec.outcome is replaced by spec.outcomeExpression`, or with `spec.properties is replaced by
    spec.propertiesExpression`.

  In `internal/controller/config/rule_api_test.go` (envtest), replace the old checks:
  - a Rule with `outcomeExpression` and no `messageExpression` is refused with
    `a rule with an outcomeExpression needs a messageExpression`;
  - an `outcomeExpression` of 4097 characters is refused.

- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/rules/ ./internal/controller/config/ -run 'Constant|Outcome|Properties|OldFields|Rule'`
  Expected: compile errors on the missing fields and functions.

- [ ] **Step 3: Implement**
  - **The API:**
    - Swap the XValidation for `!has(self.outcomeExpression) || has(self.messageExpression)`.
    - Point the `Outcome` print column at `.spec.outcomeExpression`.
    - Update the comment on `RuleSpec` (what the CEL sees stays the same).
    - Run `make manifests generate`.
  - **`Compile`:**
    - Compile `outcomeExpression` as `cel.StringType`.
    - A literal goes through `ConstantOutcome` and must be one of `Pass`, `Fail`, `Skip`, `Warn` or `''`.
    - Compile `propertiesExpression` as `cel.MapType(cel.StringType, cel.StringType)`. `fits` already lets `dyn`
      through to the run-time checks.
    - Delete the loop over `spec.Properties` and the `properties []named` field it filled.
  - **`Evaluate`:**
    - Fill `Outcome` from the expression, or from the constant.
    - Fill `Properties` by converting the map, refusing any value that isn't a string and more than `MaxProperties`
      entries.
  - **`compileRule`:** `outcome, _ := rules.ConstantOutcome(spec)` replaces `ptr.Deref(spec.Outcome, "")`. Task 2
    adds the dynamic case.
  - **The Go fixtures:** move each `Outcome: ptr.To(X)` to `OutcomeExpression: ptr.To("'X'")`, and each `Properties`
    list to one `PropertiesExpression` map literal.

- [ ] **Step 4: Run them and see them pass**

  Run: `go test ./internal/rules/ ./internal/playbook/... ./internal/engine/... ./internal/controller/config/`
  Expected: PASS, with today's playbook and engine tests unchanged in what they assert.

- [ ] **Step 5: Commit**: `feat: state a rule's outcome and properties as CEL expressions`

### Task 2: The engine judges a rule whose outcome reads evidence

**Files:**
- Modify: `internal/playbook/compile.go` (`step`), `internal/playbook/judge.go` (`walk`, `evaluate`,
  `towardsFailOrWarn`)
- Test: `internal/playbook/judge_test.go`

**Interfaces:**
- Consumes: `rules.ConstantOutcome` and `Evaluation.Outcome` from task 1.
- Produces: `step.dynamic bool`, true when the outcome reads evidence. Only `internal/playbook` uses it.

- [ ] **Step 1: Write the failing tests** in `internal/playbook/judge_test.go`, each with a rule
  `outcomeExpression: "role.verdict"` over the grants input:
  - `TestAnOutcomeFromEvidenceThatCantRunHoldsPassesOpen`: the record is missing. A later Pass rule that holds gives
    warn, naming the dynamic rule as the one that couldn't run.
  - `TestAnOutcomeFromEvidenceSettles`: `verdict: "Fail"` gives fail with that rule's message and properties, and a
    later rule doesn't run.
  - `TestAnEmptyOutcomeIsANote`: `verdict: ""`. The finding is settled by the next rule, and the dynamic rule's
    properties join it.
  - `TestAnOutcomeFromEvidenceRunsAfterASettle`: a higher-priority Fail settles first. The dynamic rule's
    `verdict: ""` properties join, and its `verdict: "Pass"` counts for nothing.
  - `TestSeveralRecordsTakeTheMostCautiousOutcome`: two records from two clusters giving `Pass` and `Warn` give warn.
    `Pass` and `Pass` give pass. `Pass` and `""` don't settle the finding towards pass.
  - `TestAnUnknownOutcomeIsAnError`: `verdict: "Accepted"` gives error, naming the rule.
  - `TestAKeyLiteralThatLeavesOutAFieldMatchesNoCase`: a triage-shaped record
    `{"cases": [{"playbook": "p", "findingKey": {"a": "1", "b": "2"}, "outcome": "Pass", …}]}` read with
    `c.findingKey == {'a': finding.a}` doesn't settle the finding, and with `{'a': finding.a, 'b': finding.b}` passes
    it.

- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/playbook/ -run 'OutcomeFromEvidence|EmptyOutcome|SeveralRecords|UnknownOutcome|KeyLiteral'`
  Expected: FAIL. The dynamic rule is treated as a note.

- [ ] **Step 3: Implement**
  - `compileRule` sets `s.dynamic = !constant` from `ConstantOutcome`.
  - `towardsFailOrWarn` takes the step and is true for a dynamic one, so it holds passes open while the rule can't run.
  - `walk` skips a settled finding's later rules only when they are constant and have an outcome.
  - `result` gains `outcome`. `evaluate` aggregates the outcomes of the combinations that hold, by data plane section
    3:
    - towards fail or warn when any gives one, the most cautious (fail, then warn);
    - towards pass or skip only when every combination holds, none lacks an input, and all give the same;
    - a note when every combination that holds gives `""`.
  - In `walk`, a dynamic result with outcome `""` takes the note branch. One with an outcome, once the finding is
    settled, adds nothing.

- [ ] **Step 4: Run them and see them pass**

  Run: `go test ./internal/playbook/... ./internal/engine/...`
  Expected: PASS.

- [ ] **Step 5: Commit**: `feat: judge a rule whose outcome comes from its evidence`

### Task 3: The engine marks a warn held open for missing evidence

**Files:**
- Modify: `internal/playbook/judge.go:154-158` (the rule that couldn't run)
- Modify: `internal/playbook/findings.go:88-93` (a finding that only stale records list) and `:192-193` (the subject's
  own result, when every record of a source is stale)
- Modify: `internal/engine/engine.go` (`Kept`), `internal/engine/run.go:81-99`, `internal/controller/hub/results.go:66-73`
  (a stored pass held open while the hub doesn't know the namespace's labels)
- Test: `internal/playbook/judge_test.go`, `internal/playbook/findings_test.go`, `internal/engine/run_test.go`,
  `internal/controller/hub/results_test.go`

**Interfaces:**
- Produces:
  - the result property `missingEvidence`, whose value is the type whose record is missing or stale;
  - `engine.Kept.MissingEvidence string`, the type of a stale record that lists the resource, set with `HeldOpen`.

- [ ] **Step 1: Write the failing tests:**
  - `TestARuleThatCantRunMarksItsWarn` (judge): the warn of a rule that couldn't run has
    `Properties["missingEvidence"] == playbooktest.Grants`, and so does a pass that it turned into warn.
  - `TestTheEngineKeyWinsOverARulesProperty` (judge): a note that sets `missingEvidence: "x"` on a finding that is
    then held open leaves the engine's value. On a finding that settles, a rule's `missingEvidence` is dropped, since
    the key is the engine's.
  - `TestAWarnFromStaleFindingsIsMarked` (findings): a finding that only stale records list carries
    `missingEvidence` with the findings type, and so does the subject's own warn when every record of a source is
    stale. The coverage warns carry none.
  - `TestAKeptResourceNamesItsStaleType` (engine run): `Kept.MissingEvidence` is the stale record's type.
    `results_test.go`: the held-open Result carries it in its properties.
  - `TestATriageRuleWithoutAProducerHoldsEveryPassOpen` (judge, review focus 5): a dynamic rule whose input type has
    no producer holds a later pass open, marked with that type, and the plan lists the rule as unfed.

- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/playbook/... ./internal/engine/... ./internal/controller/hub/ -run 'Mark|EngineKey|Stale|Kept|WithoutAProducer'`
  Expected: FAIL. No `missingEvidence` is written.

- [ ] **Step 3: Implement:** one helper in `internal/playbook`,
  `func markMissing(properties map[string]string, evidenceType string) map[string]string`, which sets the key whatever
  a rule set. Call it on each of the four paths. Before a result is stored, a rule's own `missingEvidence` on a settled
  finding is deleted.

- [ ] **Step 4: Run them and see them pass**

  Run: `go test ./internal/playbook/... ./internal/engine/... ./internal/controller/hub/`
  Expected: PASS.

- [ ] **Step 5: Commit**: `feat: mark a warn that waits for missing evidence`

### Task 4: Move the shipped rules and docs, and run the e2e

**Files:**
- Modify: `config/samples/config_v1alpha1_rule.yaml` (four rules), `collectors/config-secrets/use-case/rules.yaml`
  (three rules), `test/e2e/config/triage/triage.yaml`, `docs/collectors.md` (the rule example near line 792, and the
  text on `outcome` and `properties`), `README.md` and `docs/triage.md` wherever they show a Rule's `outcome:`
- Modify: `internal/controller/config/samples_test.go`, or whichever test loads the samples (find it with
  `grep -rln config_v1alpha1_rule.yaml internal test`)

- [ ] **Step 1: Write the failing test:** the samples test applies `config_v1alpha1_rule.yaml` and the config-secrets
  rules, and expects every Rule `Ready=True`. It fails while they still use `outcome:`.
- [ ] **Step 2: Run it and see it fail**

  Run: `go test ./internal/controller/config/ -run Sample`
  Expected: FAIL, reason RuleInvalid, `spec.outcome is replaced by spec.outcomeExpression`.

- [ ] **Step 3: Move them**, one to one, as data plane section 3 shows. For example, `fix-available` becomes
  `outcomeExpression: "'Fail'"` and
  `propertiesExpression: "{'vex.status': 'affected', 'vex.action': 'update ' + finding.packageName + (has(finding.fixTarget) ? ' to ' + finding.fixTarget : '')}"`.
  Add an upgrade note to `docs/collectors.md`: rules that still use `outcome` or `properties` stop compiling, and
  their playbooks turn not Ready until they move.
- [ ] **Step 4: Run the samples test and the e2e**

  Run: `go test ./internal/controller/config/ -run Sample && make test-e2e`
  Expected: PASS. The container-CVE and config-secrets scenarios give the same outcomes as before.

- [ ] **Step 5: Commit** (`docs: move the shipped rules to expressions`). Then open PR 1 with a short description.

## PR 2: the Verdict on the Assessment, and cases that wait

### Task 5: `status.verdict` holds the deciding Verdict's message and properties

**Files:**
- Modify: `api/triage/v1alpha1/assessment_types.go` (`DecidingVerdict`), then regenerate
- Modify: `internal/controller/hub/triage/inforce.go` (`apply`)
- Test: `internal/controller/hub/triage/inforce_test.go`

**Interfaces:**
- Produces:
  - `DecidingVerdict.Message string` (`json:"message,omitempty"`, MinLength 1, MaxLength 1024, the bounds of the
    Verdict's message);
  - `DecidingVerdict.Properties map[string]string` (`json:"properties,omitempty"`, with the Proposal's CEL limits: 16
    keys, keys up to 63 characters, values up to 1024).

- [ ] **Step 1: Write the failing tests:**
  - `TestTheDecidingVerdictsMessageAndPropertiesAreWritten`: a Verdict with message `m` and properties `{a: b}` gives
    `status.verdict` `{Name, Outcome, Message: "m", Properties: {a: b}}`.
  - `TestAConfirmingVerdictWithoutPropertiesKeepsTheProposals`: a Pass Verdict without properties, over a Pass
    proposal with `{vex.status: fixed}`, gives `Properties: {vex.status: fixed}`. Over a Fail proposal it gives none,
    since that is an overruling.
  - `TestAChangedMessageIsWrittenAgain`: changing only the Verdict's message changes `status.verdict`, and `apply`
    reports a change.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/controller/hub/triage/ -run 'DecidingVerdict|ConfirmingVerdict|ChangedMessage'`
  Expected: FAIL.

- [ ] **Step 3: Implement** in `apply`: build `DecidingVerdict` from `d.verdict.Spec.Message` and the properties that
  count. Those are the Verdict's own, or the proposal's when the Verdict sets none and `d.outcome` equals the proposal's
  outcome.
- [ ] **Step 4: Run them and see them pass**

  Run: `make manifests generate && go test ./internal/controller/hub/triage/ ./api/triage/...`
  Expected: PASS.

- [ ] **Step 5: Commit**: `feat: write the deciding Verdict's message and properties into the Assessment`

### Task 6: A case whose warns only wait for evidence isn't open

**Files:**
- Modify: `internal/agent/cases/cases.go` (`Results`, the counting near line 177, `Open`)
- Test: `internal/agent/cases/cases_test.go`, `internal/controller/hub/triage/select_test.go`

**Interfaces:**
- Consumes: the property `missingEvidence` (task 3), read by name. PR 2 doesn't need PR 1 merged; its tests build the
  Results themselves.
- Produces: `cases.Results.WaitingForEvidence int`. `Case.Open()` is `Warn > WaitingForEvidence`.

- [ ] **Step 1: Write the failing tests:**
  - `TestAWarnThatWaitsForEvidenceOpensNoCase` (cases): two warn Results with `missingEvidence` give
    `WaitingForEvidence == 2` and `Open() == false`. Adding one plain warn gives `Open() == true`.
  - In `select_test.go`, `TestACaseThatOnlyWaitsForEvidenceIsNotHandedOut`: an Investigation selects nothing from such
    a case, and does hand it out once its warn no longer carries the property.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/agent/cases/ ./internal/controller/hub/triage/ -run 'WaitsForEvidence|OnlyWaitsForEvidence'`
  Expected: FAIL.

- [ ] **Step 3: Implement:** count a warn whose `Properties` holds `missingEvidence`, and change `Open`, with the
  one-line comment from the spec's reason: such a warn passes or fails by itself once the evidence is back.
- [ ] **Step 4: Run them and see them pass**

  Run: `go test ./internal/agent/... ./internal/controller/hub/triage/`
  Expected: PASS.

- [ ] **Step 5: Commit** (`feat: let a case wait while its warns wait for evidence`). Then run `make test-e2e` and
  open PR 2.

## PR 3: the triage collector

PR 3 starts once PRs 1 and 2 are merged. Take `collectors/vulnerabilities` as the template: a module of its own that
depends on the SDK alone, `cmd/main.go` with `collector.Serve`, a feed, `EverySubject` operations and a
`Dockerfile`.

### Task 7: The cases of a subject, from its Assessments

**Files:**
- Create: `collectors/triage/go.mod` (module `github.com/bedag/vexplain/collectors/triage`, `replace` to `../../sdk`),
  and add it to `go.work`
- Create: `collectors/triage/internal/cases/assessment.go`, which decodes only the fields read below from the
  Assessment's JSON, since collectors don't import the operator's module
- Create: `collectors/triage/internal/cases/cases.go`
- Test: `collectors/triage/internal/cases/cases_test.go`

**Interfaces:**
- Produces:
  ```go
  // Case is one entry of data.cases.
  type Case struct {
  	Playbook   string            `json:"playbook"`
  	FindingKey map[string]string `json:"findingKey,omitempty"`
  	State      string            `json:"state"`
  	Outcome    string            `json:"outcome"`
  	Message    string            `json:"message"`
  	Properties map[string]string `json:"properties"`
  }
  type Data struct {
  	Cases []Case `json:"cases"` // [] when none, never null
  }
  func Of(assessments []Assessment, subject collector.Ref) Data // sorted by playbook, then the key's JSON
  ```
  Here `Assessment` is the decoded form: `Name`, `Deleting bool`, `Playbook`, `Subject`, `FindingKey`, `Ready`
  (reason of the `Ready` condition), `InForce` (status and reason), `Proposal` (outcome, message, properties),
  `NoVerdict` (reason, message) and `Verdict` (name, outcome, message, properties).

- [ ] **Step 1: Write the failing tests**, one per row of the table in triage plane section 10.3:
  - `TestAQueuedOrRunningCaseIsInvestigating`;
  - `TestAProposedFailIsDecidedByTheAgent`;
  - `TestAVerdictDecides`, with `triage.verdict`, `triage.proposal` and the Verdict's properties;
  - `TestAProposedPassAwaitsAVerdict`;
  - `TestARunWithoutAProposalHasNoVerdict`, with `triage.reason`;
  - `TestASupersededCaseCountsForNothing`.

  Then:
  - `TestTheCollectorsKeysWin` (review focus 3): a Verdict whose properties hold `triage.decided-by: x` gives
    `Agent` or `Verdict`, never `x`, and 16 properties plus the collector's six stay within 32.
  - `TestAJudgedInForceCountsOnlyWhileJudged` (review focus 4): `InForce=True` with `Ready` reason `Queued` gives
    `Investigating`, and a deleting Assessment is left out.
  - `TestASubjectWithoutCasesGetsAnEmptyList`: the JSON is `{"cases":[]}`.
  - `TestOnlyTheSubjectsAssessmentsCount`: an Assessment about the same image name on another cluster's Role isn't
    listed. Subjects compare group, kind, cluster, namespace and name.
- [ ] **Step 2: Run them and see them fail**

  Run: `cd collectors/triage && go test ./internal/cases/`
  Expected: FAIL. `Of` isn't defined.

- [ ] **Step 3: Implement `Of`** by the table. The messages for `Investigating` and `Superseded` are
  `the agent is investigating the case` and `the evidence changed since the agent judged the case`.
- [ ] **Step 4: Run them and see them pass**

  Run: `cd collectors/triage && go test ./internal/cases/`
  Expected: PASS.

- [ ] **Step 5: Commit**: `feat: build a subject's triage cases from its Assessments`

### Task 8: The collector: declaration, operations and feed

**Files:**
- Create: `collectors/triage/internal/server/server.go`, `collectors/triage/cmd/main.go`, `collectors/triage/Dockerfile`
- Test: `collectors/triage/internal/server/server_test.go`, `collectors/triage/cmd/main_test.go`

**Interfaces:**
- Consumes: `cases.Of`, `cases.Data` (task 7); `sdk/collector`'s `Capabilities`, `Invoker`, `Watcher`, `Sink`,
  `Feeder`.
- Produces:
  - `func Kinds(playbooks []unstructured.Unstructured) []schema.GroupKind`: the sorted, distinct `spec.subject` of
    the Playbooks with `spec.triage`;
  - `func Capabilities(kinds []schema.GroupKind) collector.Capabilities`: role Hub; one type
    `ch.bedag.vexplain.triage.v1alpha1` with those subjects, max age 0 and the JSON Schema of `cases.Data`; one
    operation per kind, named `cases-<kind lowercased>`, `EverySubject`, producing that type; the Kubernetes
    permissions get, list and watch on `config.vexplain.bedag.ch` `playbooks` and `triage.vexplain.bedag.ch`
    `assessments`. With no kind there is no type and no operation;
  - the feed `assessments`, whose version is the start time of the latest `Watch`, in RFC 3339 with nanoseconds.

- [ ] **Step 1: Write the failing tests:**
  - `TestKindsFollowThePlaybooksWithTriage`: playbooks with and without `spec.triage` give only the former's kinds.
  - `TestNoKindDeclaresNothing`: `Capabilities(nil)` passes `collector.CheckCapabilities` with no type and no
    operation.
  - `TestAnAnswerListsTheSubjectsCases` (server, with a fake lister): `Invoke` for an image returns one record of the
    type whose data is `cases.Of` of the listed Assessments.
  - `TestAChangedAssessmentNamesItsSubject`: after `Synced`, an Assessment update calls
    `FeedChanged(Feed{Name: "assessments", Version: v}, subject)` with that Assessment's subject, and v is the same as
    this stream's first `FeedChanged`. A second `Watch` moves the version.
  - `TestANewSubjectKindStopsTheCollector`: a playbook that gains `spec.triage` with a new kind makes the run function
    return `errKindsChanged`, so `main` exits and the Deployment starts it again.
  - `cmd/main_test.go`: the conformance kit (`sdk/conformance`) passes against the collector with one image playbook.
- [ ] **Step 2: Run them and see them fail**

  Run: `cd collectors/triage && go test ./...`
  Expected: FAIL.

- [ ] **Step 3: Implement**
  - `main` lists Playbooks and Assessments through client-go's dynamic informers, computes `Kinds`, and serves
    `Capabilities(kinds)`.
  - The Assessment informer's update handler calls `FeedChanged` with the Assessment's subject, and with both the old
    and the new subject when they differ.
  - The Playbook informer compares `Kinds` with the served set and stops the server on a difference.
- [ ] **Step 4: Run them and see them pass**

  Run: `cd collectors/triage && go test ./...`
  Expected: PASS, the conformance kit included.

- [ ] **Step 5: Commit**: `feat: add the triage collector`

### Task 9: Install, permissions and images

**Files:**
- Create: `config/collectors/triage.yaml` (Collector `triage`, `spec.role: Hub`, `package: triage:latest`), and add it
  to `config/collectors/kustomization.yaml`
- Create: `config/rbac/triage/roles.yaml` and `kustomization.yaml`: a ClusterRole `triage-defaults`, labelled
  `rbac.vexplain.bedag.ch/aggregate-to-collector: "true"`, with get, list and watch on playbooks and assessments.
  Include it wherever `config/rbac/scanner` is included, so that the spoke's install leaves it out
- Modify: `Makefile` (`TRIAGE_IMG ?= triage:latest`, a `docker-build` line beside the scanner's, and the e2e load
  list), `.github/workflows/images.yml` (`"TRIAGE_IMG=triage"`), `test/e2e/e2e_suite_test.go`
  (`"TRIAGE_IMG": "example.com/vexplain-triage:e2e"`), and `test/e2e/collectors_test.go` (`builtInCollectors`)
- Test: `test/e2e/collectors_test.go` (existing specs cover a built-in collector's Ready state)

- [ ] **Step 1: Add `triage` to `builtInCollectors`,** and see the e2e spec fail while the Collector isn't installed:
  `make test-e2e` reports the `triage` Collector not Ready.
- [ ] **Step 2: Add the files above.** Check that the spoke's install renders no `triage-defaults`:
  `kustomize build config/spoke | grep -c triage-defaults` gives 0, where `config/spoke` is the spoke's install
  directory (follow the scanner's).
- [ ] **Step 3: Run the e2e**

  Run: `make test-e2e`
  Expected: PASS, with the `triage` Collector Ready and its heartbeat available on the hub.

- [ ] **Step 4: Commit**: `feat: install the triage collector on the hub`

### Task 10: The triage rule in the sample playbook, the docs, and the scenario on kind

**Files:**
- Modify: `config/samples/config_v1alpha1_rule.yaml` (add `container-cves-triage`, exactly as triage plane section
  10.4 shows, with a comment that a second playbook copies it with its own name and key), and
  `config/samples/config_v1alpha1_playbook.yaml` (`- rule: container-cves-triage` with `priority: 30`, first)
- Modify: `docs/triage.md`, with a section "How a decision reaches the reports": the states, the properties, what a
  report shows, the warning against listing the triage type under `triage.evidence.include`, and the line in section
  21 that is still to come (around line 595)
- Modify: `AGENTS.md` (the triage collector among the built-in collectors, and its role file `config/rbac/triage`),
  and `README.md` status
- Test: `test/e2e/triage_test.go`

- [ ] **Step 1: Write the failing e2e spec** in the ordered `Describe` of `triage_test.go`:
  `It("follows a decision into the reports: on hold, then passed, and the agent's fail at once")`. It reuses the CVE
  case of the spec at line 255 and the fail of the spec at line 341:
  - while the proposal of Pass awaits a Verdict, the workload's ResourceReport on both clusters has a warn row with
    `triage.state: AwaitingVerdict` and `triage.proposal: Pass`;
  - after the confirming Verdict, the row is `pass`, rule `container-cves-triage`, with `triage.decided-by: Verdict`,
    the Verdict's message and its `vex.status`;
  - the proposed fail shows as `fail` with `triage.decided-by: Agent` before any Verdict;
  - scaling the triage collector to 0 and waiting past its grace turns the pass into a warn with
    `missingEvidence: ch.bedag.vexplain.triage.v1alpha1`, and no Assessment is queued meanwhile. Scaling it back
    returns the pass.
- [ ] **Step 2: Run it and see it fail**

  Run: `make test-e2e`
  Expected: FAIL. The sample playbook has no triage rule yet.

- [ ] **Step 3: Add the rule, the playbook entry and the docs.**
- [ ] **Step 4: Run it and see it pass**

  Run: `make test-e2e`
  Expected: PASS.

- [ ] **Step 5: Commit** (`feat: read the triage plane's decisions in the sample playbook`). Then open PR 3 with a
  short description.
