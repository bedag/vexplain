# What needs action now: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** a rule says how soon somebody has to act on a finding, and the results that can't wait carry a label that
dashboards, alerts and the analyst's agent all read.

**Architecture:** three pull requests, each useful on its own. The first lets rules read fields that they can't read
today. The second gives Rules an `urgencyExpression`. The judgement of a finding takes the first urgency that a rule
gives and writes it into the result's properties, and the label derives from those. The third brings the day since
when a vulnerability is known to be exploited from the collector into the result.

**Tech stack:** Go, kubebuilder and controller-runtime, cel-go with Kubernetes' CEL environment, vexplain's collector
SDK, envtest, Ginkgo for e2e on kind. No new dependency.

**Spec:**
- [what needs action now](../design/needs-action.md);
- [data plane](../design/data-plane.md), sections 3, 4.2, 4.3, 6.2, 6.4 and 7.1;
- decisions [0039](../decisions/0039-a-rule-says-how-soon-to-act.md),
  [0040](../decisions/0040-a-vulnerability-follows-ssvc.md) and
  [0041](../decisions/0041-one-label-for-what-needs-action.md).

## The pull requests

| # | Branch | What it brings | What it costs at an upgrade |
|---|---|---|---|
| 1 | `fix/rules-read-lists-of-texts` | Rule authors can use eight more fields of the built-in types, such as `internalReach` and `external.unchecked` of an exposure, and such fields of any other collector's types | Nothing |
| 2 | `feat/needs-action-urgency` | The SOC lists what can't wait with one selector, `fleet.vexplain.bedag.ch/needs-action=Immediate`. An admin marks the findings of any use case with one line in a rule, and lowers a case that the site knows better | When the new rules are applied, the hub writes every result of the playbook once more, and every report that shows one. They all then say that they changed at the upgrade, and an open case counts from that day. Three things of before stop working, see PR 2 |
| 3 | `feat/needs-action-exploited-since` | The SOC and a workload's owners see since when a vulnerability is known to be exploited, so a long list can be sorted by it | Nothing. The day shows from the next version of the vulnerability database on, see PR 3 |

- **PR 1 waits for nothing.**
- **PR 2 branches from `main` once PR 1 and the fleet view's first pull request are merged.** Its tests run the
  design's example that reads `external.unchecked`, which PR 1 makes readable. The fleet view's,
  `feat/fleet-view-results`, changes `Result.DerivedLabels`, has the hub API server refuse any label of vexplain's own
  that a result's fields don't give, and has the writer label anew what it keeps. With it, the label of this plan is
  one more derived label, and neither the server's check nor the writer changes here. Both go out in one release,
  since each has the hub write every result once more.
- **PR 3 branches from `main` once PR 2 is merged,** since both change the sample rules and their test. It needs
  nothing of the urgency, and can go out in one release with PR 2. It waits for no other change of a built-in schema:
  `vulnerable-packages` has one producer, on the hub, so no rule reads it untyped meanwhile.
- **The metrics' count** of what needs action comes after PR 2, and reads what task 3 names.
- **The documents** on `docs/needs-action`, this plan among them, reach `main` before PR 2, whose code they describe.

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or pull
  requests. Descriptions are short.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every
  commit.
- `make test-e2e` runs on kind clusters with their own kubeconfigs only. Run it once for PR 2 and once for PR 3, at
  the last task of each.
- No real model calls: the e2e suite has its scripted model.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data: fixtures use `cluster-a`, `team-a` and `artifacts.example`.
- Exact names and values, copied from the spec:
  - the field `urgencyExpression`, with the steps `Immediate`, `OutOfCycle`, `Scheduled` and `Defer`, or `''`;
  - SSVC's set `ssvc:DSOI:1.0.0`. Its texts are linked and never copied;
  - the properties `urgency`, `urgencyRule` and `urgencyMissingEvidence`;
  - the label `fleet.vexplain.bedag.ch/needs-action`, whose value is `Immediate` or `OutOfCycle`;
  - the sample rules `urgency-not-exposed` and `urgency`, last in the sample playbook, in this order and without a
    priority;
  - the evidence field `knownExploitedSince` and the property `known-exploited-since`.

## Review focus

1. **A site that upgrades with rules of before.** Its note still gives `urgency: high` as a property. Expected: the
   property is dropped, so that the old word never stands beside the new ones, and the guide says how to move. Pinned
   in task 4.
2. **A word that is no step,** such as `immediate` from a site's own collector. Expected: the finding is an error that
   names the rule, and keeps the urgency that the next rule gives. Pinned in task 4.
3. **An urgent finding at the edge of a result,** with 512 properties, or as a pass that the writer holds open while a
   cluster is out of reach. Expected: the error stays on the list, and the API server takes both. Pinned in tasks 3
   and 4.
4. **CVSS as sources write it:** version 2 alone, an empty list, version 4.0 with its own word on automation, two
   sources that disagree. Expected: what isn't known counts as the worst, and no source's word lowers an urgency.
   Pinned in task 5.
5. **The new sample note while the old collector still runs.** Expected: the playbook stays Ready, and the results
   have no day. Pinned in task 7.

---

## PR 1: rules read a list of texts

### Task 1: A field that lists its texts without a type reads as text

**Files:**
- Modify: `internal/catalog/schema.go` (`inliner.inline`)
- Modify: `docs/collectors.md`, "Types": a field whose `enum` lists texts alone needs no `type`
- Test: `internal/catalog/schema_test.go`

**Interfaces:**
- `catalog.Schema(raw []byte) common.Schema` keeps its signature.

- [ ] **Step 1: Write the failing tests**
  - `TestAListOfTextsReadsAsText`: over a schema with `state: {enum: [On, Off]}`,
    `gaps: {type: array, items: {enum: [NoAddress]}}`, `way` as a `$ref` to a definition `{enum: [In, Out]}`, and
    `mixed: {enum: [On, 1]}`, a rule with `d.state == 'On' && 'NoAddress' in d.gaps && d.way.startsWith('I')`
    compiles. `d.state == 1` fails with `no matching overload`, and `d.mixed == 'On'` with `undefined field 'mixed'`.
  - `TestARuleReadsEveryListOfTextsOfTheBuiltInTypes`: one condition for each compiles over the schemas that ship: of
    exposure `external.unchecked`, `external.entryPoints[].protocol`, `internalReach` and `unseen`; of presence
    `digestKind` and `workloads[].pods[].containers[].kind`; of sbom `platforms[].document.format`; of config-secrets
    `keys[].readBy[].via`.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/catalog/ -run 'ListOfTexts'`
  Expected: FAIL, `undefined field 'state'`.

- [ ] **Step 3: Implement:** after its `$ref` is inlined, a schema that has no `type`, and whose `enum` isn't empty
  and holds strings alone, gets `type: string`.
- [ ] **Step 4: Run them and see them pass**

  Run: `go test ./internal/catalog/ ./internal/rules/ ./internal/playbook/... ./internal/engine/...`
  Expected: PASS.

- [ ] **Step 5: Commit** (`fix: let a rule read a field that lists its texts without a type`)**, and open PR 1.**

## PR 2: the urgency

**What stops working at the upgrade, without an error.** The description of the pull request says it, and so does
`docs/collectors.md` (task 5):
- A rule that gives `urgency` as a property still compiles, and the property is dropped. Until a site replaces
  `exposed-to-internet` by the two new rules, no finding has an urgency.
- A condition of an Investigation, or of a playbook's `triage` section, that asks for an old word selects nothing once
  the new rules run, such as `'high' in case.results.propertyValues.urgency`.
- Whoever filters reports or results by `urgency: high` finds nothing.

### Task 2: A rule gives an urgency

**Files:**
- Modify: `api/config/v1alpha1/rule_types.go`, with the comments of `RuleSpec` and of `outcomeExpression`, which say
  what a rule can give, then regenerate `zz_generated.deepcopy.go` and
  `config/crd/bases/config.vexplain.bedag.ch_rules.yaml`
- Modify: `internal/rules/rules.go`
- Test: `internal/rules/rules_test.go`, `internal/controller/config/rule_api_test.go`

**Interfaces:**
- Produces, in `api/config/v1alpha1`:
  - `type RuleUrgency string`, with `RuleUrgencyImmediate`, `RuleUrgencyOutOfCycle`, `RuleUrgencyScheduled` and
    `RuleUrgencyDefer`;
  - `RuleSpec.UrgencyExpression *string` (`json:"urgencyExpression,omitempty"`, MinLength 1, MaxLength 4096).
- Produces, in `internal/rules`: `Evaluation.Urgency configv1alpha1.RuleUrgency`, when held; `""` when the rule can't
  say or has no `urgencyExpression`.

- [ ] **Step 1: Write the failing tests**
  - `TestARuleGivesAnUrgency`: each of the four steps and `''`, as a literal and as `input.step` from evidence, gives
    `Evaluation{Held: true, Urgency: <step>}`.
  - `TestAnUrgencyThatIsNoStepIsRefused`: `'high'`, `'immediate'` and `'Out-of-Cycle'` don't compile, with
    `spec.urgencyExpression: gives "high", not one of Immediate, OutOfCycle, Scheduled, Defer or ''`. `1 + 1` doesn't,
    with `gives int, not string`. `input.step` over `high` fails `Evaluate` with the first text.
  - `rule_api_test.go` (envtest): an `urgencyExpression` of 4097 characters is refused, and a Rule with a condition
    and an `urgencyExpression` alone is taken.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/rules/ -run Urgency; go test ./internal/controller/config/ -ginkgo.focus 'Rule API'`
  Expected: compile errors on the missing names.

- [ ] **Step 3: Implement,** as the outcome is compiled and evaluated. `ConstantOutcome`'s way to read a literal
  serves both. The field's comment is what `kubectl explain` shows:

  ```go
  // urgencyExpression is CEL that gives how soon somebody has to act on the finding: Immediate, OutOfCycle,
  // Scheduled or Defer, or '' when the rule can't say. Any other value fails the rule. The first rule that gives
  // one decides. A result needs action when its urgency is Immediate or OutOfCycle and it is neither a pass nor a
  // skip. The steps are SSVC's set ssvc:DSOI:1.0.0:
  // https://certcc.github.io/SSVC/howto/deployer_tree/#deployer-decision-outcomes
  ```
- [ ] **Step 4: Run them and see them pass,** after `make manifests generate`, with the same command
- [ ] **Step 5: Commit**: `feat: let a rule say how soon to act on a finding`

### Task 3: A result that needs action is labelled

**Files:**
- Modify: `api/fleet/v1alpha1/result_types.go` (the constants, `DerivedLabels`, the comment of `Result`), then
  regenerate `internal/apiserver/openapi/zz_generated.openapi.go`
- Modify: `internal/apiserver/fleet/kinds.go`: the column `Urgency` reads `PropertyUrgency`
- Test: `api/fleet/v1alpha1/types_test.go`, `internal/apiserver/fleet/kinds_test.go`,
  `internal/controller/hub/results_test.go`

**Interfaces:**
- Consumes: `RuleUrgency` (task 2). From the fleet view's first pull request: `registry.UnderivedLabels`, which
  forbids a label under `fleet.vexplain.bedag.ch/` that the fields don't give, and `Replace`, which derives the labels
  of what it keeps. Should that check have come out otherwise, `kinds.go` forbids the label where it isn't derived, as
  it does for the ledger's `submission`.
- Produces, in `api/fleet/v1alpha1`:
  ```go
  const LabelNeedsAction = "fleet.vexplain.bedag.ch/needs-action"
  const (
  	PropertyUrgency                = "urgency"                // the step, on every finding that a rule rated
  	PropertyUrgencyRule            = "urgencyRule"            // who gave it, on a result that needs action alone
  	PropertyUrgencyMissingEvidence = "urgencyMissingEvidence" // what a rule before it lacked, likewise
  )
  // NeedsAction says whether a result of this outcome and urgency needs somebody ahead of the next regular update.
  func NeedsAction(outcome Outcome, urgency string) bool
  ```
- **For the metrics' count:** `LabelNeedsAction` on the results that `results.Replace`, in `internal/controller/hub`,
  writes and keeps. Its two values are `RuleUrgencyImmediate` and `RuleUrgencyOutOfCycle`. A playbook whose rules give
  no urgency writes no such label, so its results add nothing to either, and nobody has to ask whether a playbook
  rates its findings. The 0 itself comes from the playbook: `Hub.SetPlan` hears of each one's plan, and whether it is
  Ready.

- [ ] **Step 1: Write the failing tests**
  - `TestAResultThatNeedsActionIsLabelledWithItsUrgency`: over the five outcomes, and over `urgency` as each of the
    four steps, `""` and `high`, the label is there for fail, warn and error with `Immediate` and `OutOfCycle` alone,
    and its value is the step.
  - `TestAResultCarriesNeedsActionOnlyWhenItDoes` (kinds): a warn with `Immediate` and an error with `OutOfCycle` are
    taken with their label. The label missing on a fail with `Immediate` is `Required`, and the other step there
    `Invalid`. The label on a pass with `Immediate`, and on a fail with `Scheduled`, is `Forbidden`. A pass with
    `Immediate` and no label is taken.
  - `results_test.go`, `TestReplaceHoldsOpenThePassAndSkipOfAKeptResource`: the stored pass also has
    `urgency: Immediate`. Held open, it has `missingEvidence` alone and no label, and the API server takes it.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./api/fleet/... ./internal/apiserver/fleet/ ./internal/controller/hub/ -run 'NeedsAction|Replace'`
  Expected: compile errors on the new names.

- [ ] **Step 3: Implement.** `DerivedLabels` adds the label when
  `NeedsAction(r.Outcome, r.Properties[PropertyUrgency])`.
- [ ] **Step 4: Run them and see them pass,** after `make generate`, with the same command
- [ ] **Step 5: Commit**: `feat: label a result that needs action`

### Task 4: One urgency for each finding

**Files:**
- Create: `internal/playbook/urgency.go`: which rule's urgency counts, which entry's stands, and how it gets into a
  verdict's properties
- Modify: `internal/playbook/judge.go` (`walk`, `evaluate`, and `withinLimit`, which comes last of all),
  `internal/playbook/findings.go:77-88`, `internal/playbook/compile.go` (`step`, `compileRule`)
- Test: `internal/playbook/urgency_test.go` (new), `internal/playbook/judge_test.go`, `internal/engine/run_test.go`

**Interfaces:**
- Consumes: `Evaluation.Urgency` (task 2); `NeedsAction` and the three properties' names (task 3).
- Produces: `Judge` writes the three properties into `Verdict.Properties`, as it writes `missingEvidence`, since that
  is where a result's properties are counted. The exported fields of `Verdict` and `internal/engine` don't change:
  `resultOf` derives the label from what it gets.

**How it works out the urgency:**
- A rule can give one when it has an `urgencyExpression` and no constant `Pass` or `Skip`. `urgencyMissingEvidence` is
  the type that the first such rule lacked of those before the one that gave the urgency.
- What a rule gives counts unless it passes or skips the finding, also by an outcome from evidence, or gives an
  outcome after another rule settled the finding.
- **A rule that fails no longer ends the walk.** The verdict is the first failure's, as today: error, its message, and
  the properties of the notes before it. The rules go on as if that one weren't there, for the urgency alone.
- Of the records for which a rule holds, the most urgent step counts, whichever gives the message and the properties.
- Of the entries that deliver one finding, the most urgent step stands, whichever outcome does, and the first on a
  tie.
- **The last step of `Judge`,** once outcome and properties are final: a rule's own values of the three keys go, then
  the step is written, and the two others where `NeedsAction` holds. Only then are the properties counted. A verdict
  with more than 512 becomes an error whose properties are these three alone.

- [ ] **Step 1: Write the failing tests**
  - `TestTheFirstRuleThatGivesAnUrgencyDecides`: `OutOfCycle` before `Immediate` in the list stands, and with a
    priority on the second it is `Immediate`. A rule that gives `''`, or whose condition doesn't hold, leaves it to
    the next. Without any, there is no property. `Scheduled` comes without `urgencyRule`.
  - `TestARuleThatSettlesGivesItsUrgencyUnlessItPasses`: a fail and a guard give theirs. A pass, a skip and a pass
    held open give none, and a note behind them rates the finding. A constant outcome after the first is skipped with
    its urgency. A pass rule that can't run leaves no `urgencyMissingEvidence`.
  - `TestAPassFromEvidenceGivesNoUrgency` and `TestAnOutcomeThatComesTooLateGivesNoUrgency`: a rule with
    `outcomeExpression: role.verdict` and the urgency `Immediate`. It gives none with `Pass`, nor with `Fail` after a
    guard settled the finding. It gives `Immediate` with `Fail` as the first, and with `''` after the guard.
  - `TestARuleThatFailsHidesNoUrgency`: a rule that fails before the urgency rule, after it, and as a site's own
    urgency rule in front. Each time the verdict is the first failure's, with the urgency `Immediate` and its rule. A
    failing last urgency rule leaves none. A step `immediate` from evidence fails its rule, and the next one decides.
    Notes after the failure add no properties.
  - `TestAnUrgencyNamesTheEvidenceThatARuleBeforeItLacked`: without a record and with a stale one,
    `urgencyMissingEvidence` is the type. With a record whose rule leaves it to the next, it isn't there, and neither
    is it on `Scheduled`.
  - `TestARulesUrgencyIsTheMostUrgentOfItsRecords`: over four records of the input, for one of which the condition
    doesn't hold, and which give `''`, `Scheduled` and `Immediate`, in this order and in the other, a note gives
    `Immediate`, and so does a fail.
  - `TestNoRuleSetsTheUrgencyAsAProperty`: an outcome from evidence with the properties `urgency: Scheduled`,
    `urgencyRule` and `urgencyMissingEvidence`, as an agent could propose them, before a rule that gives `Immediate`:
    the result has `Immediate` and that rule. Without an urgency rule it has none of the three.
  - `TestTheMostUrgentOfAFindingsEntriesStands`: of two sources one says `exploited: true` and is held open, the other
    fails for its fix. The verdict is fail with `Immediate`, whichever comes first. A pass that only a stale record
    lists is warn with `missingEvidence` and the note's urgency.
  - `TestAFindingWithTooManyPropertiesKeepsItsUrgency`: a pass with 512 properties and a note's `Immediate` is the
    error `the finding has 513 properties, more than the 512 properties of a result`, with `urgency` and `urgencyRule`
    alone.
  - `run_test.go`, `TestARunLabelsWhatNeedsAction`: of two findings on two Deployments, the one fail with `Immediate`
    has the label. The fail with `Scheduled`, the passes and the subject's own results have none.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/playbook/ ./internal/engine/ -run 'Urgency|Urgent|NeedsAction'`
  Expected: FAIL. No verdict has an urgency.

- [ ] **Step 3: Implement.** Four tests of `judge_test.go` use `urgency` as a made-up key of their notes: give it
  another word. What they assert stays.
- [ ] **Step 4: Run the packages' tests and see them pass**

  Run: `go test ./internal/playbook/... ./internal/engine/... ./internal/controller/hub/...`
  Expected: PASS.

- [ ] **Step 5: Commit**: `feat: work out how soon to act on each finding`

### Task 5: The shipped rules, the guide, and kind

**Files:**
- Modify: `config/samples/config_v1alpha1_rule.yaml`: `exposed-to-internet` gives way to the two rules of the design's
  section 5, as they stand there, and the comment at the top names them.
  `config/samples/config_v1alpha1_playbook.yaml` lists them last
- Modify: `collectors/config-secrets/use-case/rules.yaml`: `config-secret-known-format` gets
  `urgencyExpression: "'Immediate'"`
- Modify: `docs/collectors.md`, "Writing rules over a type"; `README.md`, beside the lookup of results; the example
  values of `urgency` in `docs/design/triage-plane.md:299`, as `[Immediate, Scheduled]`
- Create: `internal/playbook/containercves_test.go`
- Modify: `internal/playbook/configsecrets_test.go`, `internal/playbook/playbooktest/playbooktest.go` (`NewKinds` also
  knows `DaemonSet`, which the sample reports on; the linter then wants a constant for `apps`),
  `internal/rules/rules_test.go` (`urgency-not-exposed` in place of `exposed-to-internet`),
  `internal/controller/config/rule_api_test.go:65` (the samples are seven Rules)
- Modify: `test/e2e/collectors_test.go`, `test/e2e/triage_test.go`

- [ ] **Step 1: Write the failing tests** in `containercves_test.go`. They judge the sample playbook with the sample
  Rules, over the schemas of `sdk/evidence`, with data decoded as the hub does (`k8s.io/apimachinery/pkg/util/json`):
  - `TestTheSamplePlaybookFollowsSSVC`, for a workload that is reached, one that isn't, and one without an exposure
    record, which gives what the reached one gives:

    | Exploited | EPSS, per mille | Can be automated | Reached, or not known | Not reached |
    |---|---|---|---|---|
    | yes | none or 900 | yes | `Immediate` | `OutOfCycle` |
    | yes | none or 900 | no | `OutOfCycle` | `OutOfCycle` |
    | no | 100 | yes | `OutOfCycle` | `Scheduled` |
    | no | 100 | no | `Scheduled` | `Scheduled` |
    | no | 99 or none | yes | `Scheduled` | `Scheduled` |

  - `TestTheSamplePlaybookReadsWhatCanBeAutomated`, exploited and reached: no `cvss`, an empty list, a vector of CVSS
    2 alone, a CVSS 4.0 vector that meets the four conditions, also with `AU:N`, one with `PR:L` and `AU:Y`, and two
    sources of which one meets the four, give `Immediate`. A CVSS 4.0 vector with `PR:L` and `AU:N`, `AU:X` or
    neither, a CVSS 3.1 vector with `PR:L` beside one of CVSS 2, and one with `AV:L` beside a CVSS 2 vector with
    `Au:N`, give `OutOfCycle`.
  - `TestASitesOwnRuleInFrontLowersTheUrgency`, with each rule of the design's section 6 in front. The one that asks
    the reverse proxy gives `OutOfCycle` where it publishes nothing, and leaves `Immediate` where it does or hasn't
    answered yet. The one about one vulnerability on one workload lowers that Deployment alone: the same name in
    another cluster, another Deployment and a StatefulSet of that name stay `Immediate`, and so does the Deployment
    itself without an exposure record.
  - `TestEachResourceIsRatedByItsOwnEvidence`: of two Deployments in one judgement, the one without an exposure record
    is `Immediate` with `urgencyMissingEvidence`, and the one that nothing outside reaches is `OutOfCycle` without it.
  - `TestAnOutageOfTheExposuresChangesOnlyWhatNeedsAction`, for a workload that isn't reached, with `network-reach`
    out of reach. The verdict on a finding that is `Scheduled` in both columns is equal to the one before. A likely
    one that can be automated goes from `Scheduled` to `OutOfCycle`, and an exploited one from `OutOfCycle` by
    `urgency-not-exposed` to `Immediate` by `urgency`, both with `urgencyMissingEvidence`.

  In `configsecrets_test.go`, a key with a detector also has `urgency: Immediate` and
  `urgencyRule: config-secret-known-format`.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/playbook/ -run 'Sample|OwnRule|EachResource|Outage|ConfigSecrets'`
  Expected: FAIL. The sample playbook has no such rules.

- [ ] **Step 3: Change the rules and the playbook, and run the suites that read them**

  Run: `go test ./internal/playbook/... ./internal/rules/ ./internal/controller/{config,hub/config}/`
  Expected: PASS, `TestTheShippedRulesAreReady` among them.

- [ ] **Step 4: Write the guide.** In `docs/collectors.md`:
  - how a rule gives an urgency, in the rule that settles a finding or in a note beside it, and that the first
    decides;
  - that a use case whose urgency rests on evidence ends with a rule that needs none, where it can;
  - a rule of the site's own in front, with the two examples of the design's section 6, and that it has no end date;
  - that a rule which opens a finding with `Warn` for one workload lets a Verdict decide for the others too, as the
    design's section 9 has it;
  - that the three properties are the engine's;
  - under **Upgrade**, what stops working, as listed above, and to apply the new rules together with the release.

  `README.md` gets the list of what can't wait,
  `kubectl get results -l fleet.vexplain.bedag.ch/needs-action=Immediate`, and that the findings of a playbook that
  isn't Ready aren't on it.
- [ ] **Step 5: Extend the specs on kind**
  - `collectors_test.go`, the spec of the ConfigMap with a credential: leaky's results and rows also have
    `urgency: Immediate` and `urgencyRule`, which `leakyAs` gives a fail, since the spec after it compares them as
    well. The selector `needs-action=Immediate` with the playbook's label lists exactly these two.
  - `collectors_test.go`, a new spec after it:
    `It("lists an exploited vulnerability where something outside reaches the workload first")`. The suite's stand-in
    collector writes a record of its own findings type about an invented image, with one exploited vulnerability that
    can be automated, for the Deployments `linked`, which the spec gives a Service of type NodePort, and `reader`. A
    playbook with the sample's `known-exploited`, `urgency-not-exposed` and `urgency` gives `linked` `Immediate`, and
    `reader` `OutOfCycle`. `BeforeAll` registers the cleanup, since the next spec reads the results.
  - `collectors_test.go`, the spec that takes config-secrets out of reach: it takes network-reach out of reach in the
    same way and with the same wait. Both Deployments are then `Immediate`, with
    `urgencyMissingEvidence: ch.bedag.vexplain.exposure.v1alpha1`, and as before once it is back.
  - `triage_test.go`, the spec that follows a decision into the reports: the playbook also lists a rule of the suite's
    own before `urgency-not-exposed`, with the condition `true` and the urgency `Immediate`. On both clusters, the
    finding on hold has the label until the Verdict passes it, and the agent's fail keeps it.
- [ ] **Step 6: Run the suite**

  Run: `make test-e2e`
  Expected: PASS.

- [ ] **Step 7: Commit** (`feat: rate vulnerabilities by SSVC in the sample playbook`)**, and open PR 2.** Its
  description says what stops working, and that it belongs into one release with the labels of a result's finding.

## PR 3: since when a vulnerability is exploited

**The order of the upgrade doesn't matter:** with the old collector, or with the old sample note, a result just has no
day. An upgrade of a collector asks nothing again, so the day shows from the next version of the vulnerability
database on.

### Task 6: The day in the record

**Files:**
- Modify: `sdk/evidence/vulnerable_packages.go`,
  `sdk/evidence/schemas/ch.bedag.vexplain.vulnerable-packages.v1alpha1.json`
- Modify: `collectors/vulnerabilities/internal/grype/grype.go`, `collectors/vulnerabilities/internal/match/targets.go`
  (`matchOf`, `mergeMatches`)
- Test: `sdk/evidence/vulnerable_packages_test.go`, `collectors/vulnerabilities/internal/grype/grype_test.go`,
  `collectors/vulnerabilities/internal/match/operation_test.go`

**Interfaces:**
- Produces: `evidence.Match.KnownExploitedSince string` (`json:"knownExploitedSince,omitempty"`), a day as
  `2026-10-27`; `grype.Match.KnownExploitedSince string`, `""` where no entry names a day.
- In the schema, the field is optional, with `type: string` and `pattern: ^[0-9]{4}-[0-9]{2}-[0-9]{2}$`. It has no
  `format: date`, with which Kubernetes' CEL reads a timestamp, and not a text that a property takes. If the built-in
  types have their titles by then, it gets `title: Exploited since` and `x-vexplain-wide: true`.

- [ ] **Step 1: Write the failing tests**
  - `TestVulnerablePackagesPassTheirSchema` with `2026-10-27`, and among the data that is refused, `last week`.
  - `goldenMatches`: the entry of CVE-2026-111497 has `2026-10-27`.
  - `TestKnownExploitationFollowsGrypesList`: of two entries with `dateAdded` `2026-11-03` and `2026-10-27`, the
    earlier. Of one without and one with a day, that day. `03.11.2026`, `""` and a number give none, and the
    vulnerability stays exploited.
  - `TestMatchesOfOneVulnerabilityAndPackageMergeTheSameWayInEveryOrder`: the earlier of two days, and the day of the
    one that has it where the other has none, in both orders.
- [ ] **Step 2: Run them and see them fail**

  Run: `(cd sdk && go test ./evidence/) && (cd collectors/vulnerabilities && go test ./internal/...)`
  Expected: compile errors on the new field.

- [ ] **Step 3: Implement.** Grype's entries are read one by one and leniently, as today: an entry that doesn't read
  still says that the vulnerability is exploited. A day that `time.DateOnly` doesn't parse is left out, since the hub
  refuses a whole record for one value that breaks its schema.
- [ ] **Step 4: Run them and see them pass,** with the same command, the conformance kit among them
- [ ] **Step 5: Commit**: `feat: say since when a vulnerability is known to be exploited`

### Task 7: The day in the results

**Files:**
- Modify: `config/samples/config_v1alpha1_rule.yaml` (`vulnerability-facts`), `docs/collectors.md` ("vulnerabilities")
- Test: `internal/playbook/containercves_test.go`

- [ ] **Step 1: Write the failing test** `TestTheSampleFactsSaySinceWhenAVulnerabilityIsExploited`: with
  `knownExploitedSince: "2026-10-27"` the result has `known-exploited-since: "2026-10-27"`. Without the field it has
  no such property. Over a schema that doesn't name the field, as the old collector's, the playbook is Ready and the
  result has no such property, also where a record already holds the day.
- [ ] **Step 2: Run it and see it fail:** `go test ./internal/playbook/ -run SampleFacts`
- [ ] **Step 3: Implement:** one more entry in the note's map,
  `?'known-exploited-since': dyn(finding).?knownExploitedSince.optMap(day, string(day))`. With `dyn`, the note
  compiles over a schema that doesn't name the field yet, and a comment in the sample says so. The `string(…)` gives
  the map's values one type.
- [ ] **Step 4: Run it and see it pass,** with `TestTheShippedRulesAreReady`:
  `go test ./internal/playbook/ ./internal/controller/hub/config/`
- [ ] **Step 5: Write the guide's line, run** `make test-e2e`, in which the hub takes the running collector's records
  by the new schema, **commit** (`feat: show since when a vulnerability is exploited in the sample`)**, and open PR
  3.** Its description says from when on the day shows.
