# Casework after the analyst trial: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** an analyst's agent lists a group of cases whole, sees in one answer where everything that needs action
stands, reads what the rules say of a case, and learns why a subject couldn't be judged and which role its person
lacks; and no rule hands a model what a type withholds.

**Architecture:** seven pull requests, stacked on the dashboards, each useful and green alone. The first brings the
documents. The second makes the playbook's compile refuse a rule that writes a withheld field: `internal/rules` walks
the checked tree of each expression whose value a model can read, with the marks that the catalog hands on. The next
four change what `vexplain-mcp` answers: the texts of results and rules, the overview, the pages of a group, and the
reasons that the engine now gives. The last names the role that a person lacks, tells clients which tools write, links
a value to the table of its owners, and finishes the guide.

**Tech stack:** Go, cel-go with the CEL library of `k8s.io/apiserver` v0.37, the MCP Go SDK, controller-gen's RBAC
markers, testify, envtest, and Ginkgo for e2e on kind. No new dependency.

**Spec:**
- [casework after the analyst trial](../design/casework-after-trial.md), with decisions
  [0046](../decisions/0046-models-read-what-rules-write.md) and
  [0047](../decisions/0047-a-persons-agent-reads-as-the-person.md);
- what it changes: sections 5.1 to 5.3 of the [SOC's casework](../design/soc-casework.md), section 7 of the
  [triage plane](../design/triage-plane.md), and the guides [`docs/triage.md`](../triage.md) and
  [`docs/collectors.md`](../collectors.md).

## The pull requests

| # | Branch | What it brings | What it costs at an upgrade |
|---|---|---|---|
| 1 | `docs/casework-after-trial` | The design, records 0046 and 0047, and this plan | Nothing |
| 2 | `feat/withheld-in-rules` | A playbook whose rule writes a withheld field doesn't compile. An expression that reads one and fails, and a match condition that fails, say which and not why | A site's rule that writes such a field turns its playbooks `RuleInvalid`, and their results error until it is mended. No rule that vexplain ships does |
| 3 | `feat/rule-texts-for-models` | Groups and cases show the messages and properties of their results and what each rule is for; the sample's rules say it, and name the package | What rules write goes to the model's provider. Working a case with one's own agent needs `list` on `results` too, which `vexplain-hub-soc-reader` grants. The sample's rules are applied again, which writes the playbook's results once more; no case is judged again |
| 4 | `feat/overview-by-state` | The overview holds every playbook and counts where results stand; examples spread over the subjects | Nothing |
| 5 | `feat/group-pages` | A cursor on each group of a value, and the group's cases page by page | `vexplain-mcp`'s role gets `get` and `list` on `evidencerows`, with the install |
| 6 | `feat/reasons` | The engine says in a word why it couldn't judge a subject, or only in part, and `cannotTell` groups by it | The own results of such subjects, and their reports, get the property `reason` and are written once more |
| 7 | `feat/casework-roles` | A refusal names the role; tools carry MCP's annotations; `--owner-link`; a sample of the bindings; the rest of the guide | Nothing |

- **The pull requests come in their order,** each branched from the one before, which is its base until that one is
  merged. PR 1 is branched from `fix/informer-relist`, which stands on the dashboards' last branch, or from
  `main` once that has merged. The owner merges.
- **PR 2 goes before PR 3,** so that no model reads a rule's text before the check holds. PRs 4 to 7 change the same
  files of `internal/agent/mcpserver`, so they don't go side by side.
- **What it needs below it:** the bound's `fleetclient`, whose lists come in pages, since the hub refuses a list of the
  rows of more than 4 MiB without a limit, and `apitest.Paged`, which refuses one in tests; and the dashboard
  `vexplain-vulnerability` with its variable `vulnerability`, which the example of `--owner-link` opens.
- **Shared files:** PR 1 adds lines to `docs/decisions/README.md`, `docs/design/architecture.md`, `AGENTS.md` and
  `docs/design/soc-casework.md`. PR 7 changes one sentence each of `AGENTS.md` (the people's roles) and
  `docs/fleet-view.md` (the roles of the rows), beside the dashboards' lines and not in them.
- **The draft's commits are reused as they are,** from the local branch `spike/casework-after-trial`, which is never
  merged or pushed: nine commits, one for each of tasks 2 to 10, each with its tests and its part of the guides. A
  tenth, on top of them, is a tool that task 2 runs, and isn't picked. What the branch holds below them is the
  dashboards' and comes with their plan.
- **Tried on 2026-12-23,** on `feat/namespace-view-columns` (a4e0e896), with the documents and the draft's commits of
  the dashboards' plan applied first (`docs/dashboards` at 703cb630):
  - task 1's documents apply, the shared files take only its lines, and every relative link resolves;
  - the nine picks apply without a conflict, in the tasks' order and on their branches, and the tests that each task
    runs pass;
  - each of the 46 changes of the tables makes its test fail;
  - lint and vet are clean at each of the nine commits, and on the finished stack `make manifests generate`,
    `proto-check`, `lint`, `test` and `test-postgres` all pass and change no file;
  - task 2's tool ran for 10 minutes: 136,380 of its expressions compiled, and none showed a withheld field. On the
    walk without its last two closings, it found 20 that did in a minute;
  - the 77 specs of the e2e suite passed on kind, in two runs: 62 in one, and phase 7's 15 in another, once a wrong
    call in the draft's own new step was mended. The second run met the fault of phase 7's setup that the global
    constraints name, and went on after the hub's manager was restarted by hand.

  Not tried: a real model.
- **What to look at again on the real base,** since the dashboards weren't built when this was tried:
  - the picks, in the four shared files, in `internal/setup/install_test.go`, which pins the roles, and in
    `test/e2e/`, if the dashboards changed the lines beside;
  - `jq -r '.uid, .templating.list[].name' config/grafana/vulnerability.json` still names `vexplain-vulnerability` and
    `vulnerability` (task 10);
  - `go test ./hack/`, whose tests read the guides, the dashboards' new ones among them, after each pick.

  Looked at on 2026-12-24, on `fix/informer-relist` (ecf9ab10): the nine picks apply without a conflict, the names
  still hold, and lint and the tests of the nine together pass.

## Where the plan is more exact than the design

- **What the walk knows beyond the design's table.** Trying the draft out found three ways around the spike's walk,
  each closed and pinned by a line in the table of task 2's test:
  - a loop's variable that takes an input's name, since `.finding`, with a dot, still means the finding inside
    `['a'].map(finding, .finding.match)`;
  - `variables` as a value, as in `dyn(variables)['m']`, which is refused for what `m` reads;
  - the names of a map's members in a loop with two variables: where the member itself is withheld, its name says that
    it is there, and the redaction leaves it out.

  Also, `orValue` and `value` name what the optional holds, and `hasValue` reads no value, as `size` doesn't. A name is
  compared as it is and unescaped, since a typed value takes `owner__dash__team` and an untyped one `owner-team`. The
  error names the variable through which a field is read.
- **[call] A match condition that fails says why nowhere,** in no log either: CEL's error can quote the finding, and a
  log is read by more people than the finding is.
- **[call] The texts of one group or case take 4,000 bytes at most,** so that a group with long messages leaves room
  for the next. Up to three messages, and five values of each property, as the design says. A rule's description comes
  with the first group that names the rule, and `detailsLeft` counts the groups that came without their texts.
- **`get_case` shows the five most common values of each property** in `results.propertyValues`, with
  `propertyValuesLeft`. The playbook's conditions, keys and validations read every value, as before.
- **An error counts as `notJudged` before anything else,** the triage rule's own error too.
- **No new list in `internal/fleetclient`:** its `List` pages any kind and answers whole.
- **A page's edges:** a case whose entry alone would pass an answer shows its key. A subject's name and coverage come
  from the row of its first case on the page, its workloads from all of its cases in the group. A group that no case is
  in any more gives an empty page. Two groups that differ by a Verdict's message alone share their pages.
- **[call] The hub's "bad request" for rows means none,** as for a type without a schema: the page shows the keys, and
  the log says why. Any other error of the hub ends the call.
- **`LabelsUnknown` stands on a subject's own result alone,** and an own error has its `reason` as its only property,
  since the others would describe a list that the error contradicts.
- **[call] What a playbook can't tell can shrink to its counts,** where many playbooks have long lists, since these
  lists and the groups share one answer. More than about 60 playbooks can still pass it, which the code says.
- **Every refusal for a right goes through one function,** `mayAll`, those of reading, writing and working a case.
  "Until then …" follows only where the right to create Verdicts is missing.
- **`vexplain-mcp` dropped a forwarded tool's annotations in two places,** the gateway's list and the server's offer.
  Both hand them on.
- **`idempotentHint: false` shows on every tool:** the SDK always writes it, and it is the protocol's default.
- **Should a call of the design be turned at this plan's review,** these tasks change:

  | The design's call | The tasks |
  |---|---|
  | No rule writes a withheld field, and one may decide on it (5.2) | 2 |
  | Every message and property goes to models, in the bounds above (5.1) | 4 |
  | The descriptions and `package` of the sample's rules (5.4) | 4 |
  | The third right that working a case takes, `list` on `results` (5.1) | 4 |
  | One subject a group in a playbook without a findings line, and turns for the room (4) | 4 and 5 |
  | A page's findings from the rows, and `vexplain-mcp`'s right on them (3.3) | 6 |
  | `find_cases` with a cursor, and no tool of its own (3.2) | 6 |
  | The engine's `reason` and its sentences (6) | 7 |
  | The role's name in a refusal, and one group for the sample's three bindings (7.1, 7.2) | 8 |
  | The annotations, and case tools as reading (7.3) | 9 |
  | `--owner-link` in place of an owner in the answers (8) | 10 |

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or pull
  requests. Descriptions are short, with the upgrade's cost of the table above.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit;
  after a pick, before the pull request. A test that times out while another build runs may only be short of the
  machine: run it again alone before you look for a bug.
- `make test-e2e` runs at the last task of PRs 2, 5, 6 and 7, on kind clusters of its own:
  `make test-e2e KIND_CLUSTER=casework-e2e E2E_KUBECONFIG="$PWD/bin/casework-e2e.kubeconfig"`, then
  `make cleanup-test-e2e` with the same variables. Never while another session's suite runs: they share the registry on
  `127.0.0.1:5001`. No real model calls: the suite has its scripted model. The trial's questions with a real model
  aren't part of this plan: they wait for the owner's own yes.
- Phase 7's setup sometimes waits in vain for the AgentProfiles to turn `Ready`: the hub's manager then stands without a
  watch on them, or on the ModelConfigs. That is a known fault of `main`, seen on CI before, and no reason to look for a
  bug here. Run the suite again.
- **Models, for subagents:** a mid-size model brings a pick, makes its tests bite and runs the checks. The most capable
  model takes task 2 whole, the reviews of tasks 2, 4, 6 and 8 (what reaches a model, and what a person may do), and one
  review of the whole stack at the end, over `git diff docs/casework-after-trial feat/casework-roles`. A mid-size model
  reviews the others.
- kind only, with a kubeconfig of its own; never another cluster, and no live access.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data: fixtures use `cluster-a`, `team-a`, `shop`, `artifacts.example` and `CVE-2026-0001`; no name, figure
  or text of a real platform goes into a commit, a guide or a pull request.
- Exact names and values, copied from the spec:
  - the mark is `x-vexplain-withheld`; the condition's reason is `RuleInvalid`, and `Invalid` for `findings.key`; the
    text is `<expression>: reads <field>, which its type withholds from models (x-vexplain-withheld)`;
  - an answer of `vexplain-mcp` holds 40,000 characters: 5 examples a group, 3 messages, 5 values of a property, 20
    workloads of a subject on a page, 3 messages of a reason;
  - of `find_cases`: `cursor`, `nextCursor`, `subjectsLeft`, `resourcesLeft`, `messages`, `messagesLeft`, `properties`,
    `propertiesLeft`, `ruleDescriptions`, `detailsLeft`, `evidenceTypes`, `waitingForPeople`, `ownerLink`, and
    `resultsByState` with `notJudged`, `waitingForEvidence`, `decided`, `settled`, `awaitingVerdict` and `open`;
  - of `cannotTell.subjects`: `reason`, `means`, `subjects`, `coveragePercent` with `min` and `max`,
    `minCoveragePercent`, `messages` with `message` and `subjects`, and `messagesLeft`;
  - the property `reason`: `CoverageBelowMinimum`, `CoverageUnknown`, `SourceStale` and `LabelsUnknown` on a warn,
    `FindingsStale`, `FindingsMissing`, `FindingsMalformed` and `PlaybookNotReady` on an error;
  - the roles in a refusal: `soc-reader (vexplain-hub-soc-reader as vexplain installs it)`, and `soc-investigator` and
    `soc-decider` in the same form, installed as `vexplain-soc-investigator` and `vexplain-soc-decider`;
  - `--owner-link`, a URL with `{value}` where the value goes, off by default.

## Review focus

1. **A rule that hides what it reads:** behind `dyn`, a computed key, an optional, a loop, a variable of a variable, or
   an input that is a list of records. Each is refused, with the field's name. Task 2,
   `TestWhatAModelReadsCopiesNoWithheldField` and `TestAMarkCountsForEachRecordOfAKeysInput`.
2. **A mark that only one cluster's collector declares,** while its heartbeat is late or another version runs beside
   it: the field stays withheld, and the playbook doesn't turn with a heartbeat. Task 2,
   `TestATypeWithholdsWhatAnyDeclarationMarks`.
3. **Results that change while a client pages:** no case shows twice, and none is skipped that was behind the cursor
   all along. Task 6, `TestResultsChangeBetweenTwoPages`.
4. **More than an answer holds:** long texts, a case larger than a page, many playbooks that can't tell much. The list
   comes before its texts, every cut is counted, and paging never stands still. Task 4,
   `TestGroupsComeBeforeTheirTexts`; task 6, `TestAnEntryThatNoPageHolds`; task 7,
   `TestWhatManyPlaybooksCantTellStillFits`.
5. **A person who holds some of the rights,** such as `list` on results and nothing on the rows: a refusal that names
   what is missing and its role, before anything is read or written. Task 6, `TestAPageNeedsTheRightsOnTheRows`; task
   8, `TestARefusalNamesTheRoleAndWhatHappensMeanwhile`.

## The files

| File | What changes |
|---|---|
| `docs/design/casework-after-trial.md`, `docs/decisions/0046-…`, `0047-…`, this plan; lines in `docs/decisions/README.md`, `docs/design/architecture.md`, `docs/design/soc-casework.md` and `AGENTS.md` | PR 1 |
| `internal/rules/{withheld,rules}.go`, `internal/evidenceschema/marks.go`, `internal/catalog/catalog.go`, `internal/playbook/{types,compile}.go`, `internal/agent/mcpserver/shown.go`, `internal/agent/cases/cel.go`; `docs/collectors.md`, `docs/triage.md`; `test/e2e/engine_test.go` | PR 2 |
| `internal/agent/mcpserver/{texts,lookup,casefile,take,server}.go`, `internal/agent/prompt/`, `config/samples/config_v1alpha1_rule.yaml`; `docs/triage.md`, `docs/collectors.md`, the designs' `needs-action.md` and `triage-plane.md` | PR 3 |
| `internal/agent/mcpserver/{lookup,cannottell,investigations,verdicts}.go`; `docs/triage.md` | PR 4 |
| `internal/agent/mcpserver/{pages,lookup,people,verdicts}.go` and `mcpservertest/`, `config/mcp/role.yaml`, `internal/setup/install_test.go`; `docs/triage.md`; `test/e2e/triage_test.go` | PR 5 |
| `api/fleet/v1alpha1/result_types.go`, `internal/playbook/{findings,judge}.go`, `internal/controller/hub/results.go`, `internal/agent/mcpserver/{cannottell,lookup}.go`; `docs/triage.md`, `docs/collectors.md`; `test/e2e/{engine,reports}_test.go` | PR 6 |
| `internal/agent/mcpserver/{people,investigations,verdicts,take,server,forward,lookup}.go`, `internal/agent/gateway/gateway.go`, `cmd/mcp/main.go`, `config/samples/rbac_v1_soc_bindings.yaml`; `docs/triage.md`, `docs/fleet-view.md`, `AGENTS.md`; `test/e2e/triage_test.go` | PR 7 |

---

## PR 1: the documents

### Task 1: The design, records 0046 and 0047, and this plan, on the stack

**Files:**
- Create: `docs/design/casework-after-trial.md`, `docs/decisions/0046-models-read-what-rules-write.md`,
  `docs/decisions/0047-a-persons-agent-reads-as-the-person.md`, `docs/plans/2026-12-23-casework-after-trial.md`
- Modify: `docs/decisions/README.md`, `docs/design/architecture.md`, `docs/design/soc-casework.md`, `AGENTS.md`

- [ ] **Step 1: Make the branch and bring the documents.** All four are new files:

  ```bash
  BASE=fix/informer-relist  # main, once it has merged
  git switch -c docs/casework-after-trial "$BASE"
  git checkout docs/casework-trial -- docs/design/casework-after-trial.md \
    docs/decisions/0046-models-read-what-rules-write.md docs/decisions/0047-a-persons-agent-reads-as-the-person.md \
    docs/plans/2026-12-23-casework-after-trial.md
  ```

- [ ] **Step 2: Add the shared lines by hand.** After the line of 0045 in `docs/decisions/README.md`:

  ```markdown
  | [0046](0046-models-read-what-rules-write.md) | A model reads what rules write, and a rule may not write what its type withholds |
  | [0047](0047-a-persons-agent-reads-as-the-person.md) | A person's own agent reads what the person may read |
  ```

  After the row of the SOC's casework in `docs/design/architecture.md`:

  ```markdown
  | [Casework after the analyst trial](casework-after-trial.md) | What an analyst's agent may read, what `vexplain-mcp`'s lookups answer, and the check that keeps a withheld field out of what rules write |
  ```

  After the line of the SOC's casework in `AGENTS.md`:

  ```markdown
  - **What `vexplain-mcp`'s lookups answer, and what a model reads of results and rules:** [casework after the analyst trial](docs/design/casework-after-trial.md).
  ```

  After the status in `docs/design/soc-casework.md`:

  ```markdown
  - **Changed since:** [casework after the analyst trial](casework-after-trial.md) changes sections 5.1 to 5.3, and
    replaces the anti-goal that a model reads more through a person than vexplain's own agent may (its section 2.1).
  ```

- [ ] **Step 3: Mark them approved.** The status lines of 0046 and 0047 begin with `Accepted on 2026-12-23` in
  place of `Proposed on 2026-12-23`. The design's begins with `approved on 2026-12-23, from the owner's design session
  of that day`, and says that its **[call]**s stand and are the first candidates to revisit: none was turned at the
  review.
- [ ] **Step 4: Check what it brings.** Run: `git add -A docs AGENTS.md && git diff --cached --stat`. Expected: the
  eight files, the four shared ones with the lines of step 2 alone. Run, for the relative links:

  ```bash
  for f in docs/design/casework-after-trial.md docs/decisions/0046-*.md docs/decisions/0047-*.md \
    docs/plans/2026-12-23-casework-after-trial.md; do
    sed '/^ *```/,/^ *```/d' "$f" | grep -o '](\([^)#]*\)' | sed 's/^](//' | grep -v '^http' | sort -u |
      while read -r l; do [ -e "$(dirname "$f")/$l" ] || echo "$f: $l"; done
  done
  ```

  Expected: no output.
- [ ] **Step 5: Commit** (`docs: casework after the analyst trial (0046, 0047), and its plan`)**, and open PR 1** onto
  `$BASE`.

## PR 2: what a type withholds stays out of what rules write

### Task 2: The walk, and the playbook's compile that refuses

**Files:**
- Create: `internal/rules/withheld.go`, `internal/rules/withheld_test.go`
- Modify: `internal/rules/rules.go`, `internal/evidenceschema/marks.go`, `internal/catalog/catalog.go`,
  `internal/playbook/types.go`, `internal/playbook/compile.go`, `internal/agent/mcpserver/shown.go`, their tests,
  `test/e2e/engine_test.go`, `docs/collectors.md`

**Interfaces:**
- Produces:
  ```go
  // internal/rules: by input name, and under finding, the JSON pointers of the withheld fields, * for any element or
  // member and "" for all of the data.
  Declarations.Withheld map[string][]string
  // internal/playbook: what any held declaration of the type marks, and the SDK's own schema of it.
  Type.Withheld []string
  // internal/evidenceschema: the pointers into the data as pointers into an entry of its list each.
  func InEntries(pointers []string, each string) []string
  ```

- [ ] **Step 1: Bring the commit.** `git switch -c feat/withheld-in-rules docs/casework-after-trial`, then
  `git cherry-pick a1f8c135`. It brings the check with `TestWhatAModelReadsCopiesNoWithheldField`,
  `TestEveryPlaceThatAModelReadsIsChecked`, `TestAMarkCountsForEachRecordOfAKeysInput`,
  `TestAnErrorQuotesNoWithheldValue`, `TestATypeWithholdsWhatAnyDeclarationMarks`, `TestAMarkAloneChangesAType`,
  `TestARuleWritesNothingThatItsTypesWithhold` and `TestInEntries`, the e2e spec "refuses a playbook whose rule writes
  what a type withholds from models" in phase 4, and what a mark binds in `docs/collectors.md`.
- [ ] **Step 2: Look for a way around the walk.** The draft's last commit isn't picked. It holds a test that makes
  random expressions and evaluates each one that compiles over two pairs of records, which differ in the withheld
  fields alone. Read its grammar and `withheld.go` against the CEL functions of `k8s.io/apiserver` v0.37, add to the
  grammar what it lacks, and run it:

  ```bash
  git show 25a5a4b0:internal/rules/walk_generator_test.go > internal/rules/walk_generator_test.go
  WALK_FOR=10m go test ./internal/rules/ -run TestNothingWithheldShows -v -timeout 15m
  rm internal/rules/walk_generator_test.go
  ```

  Expected: PASS, with `0 show a withheld one`. An expression that does is a hole: close it here, and add it to the
  table of `TestWhatAModelReadsCopiesNoWithheldField`. The panics that it counts are cel-go's own, of `{?'a': x}` where
  `x` is no optional.
- [ ] **Step 3: See each test bite.** Make each change, in `internal/`, run the test that the table names, and undo with
  `git checkout -- <file>`. Expected: each fails, and passes again after the undo.

  | Change | Test that fails |
  |---|---|
  | `rules/withheld.go`: `own: scope{variablesName: {variablesName}}` to `own: scope{}` | `TestWhatAModelReadsCopiesNoWithheldField` |
  | `rules/withheld.go`: `return r.own[name]` to `return names[name]` | `TestWhatAModelReadsCopiesNoWithheldField` |
  | `rules/withheld.go`: `r.note(member, false)` to `_ = member` | `TestWhatAModelReadsCopiesNoWithheldField` |
  | `rules/withheld.go`: `named == declared \|\| ` out | `TestWhatAModelReadsCopiesNoWithheldField` |
  | `rules/withheld.go`: `if in.Keys != nil {` to `if false {` | `TestAMarkCountsForEachRecordOfAKeysInput` |
  | `rules/rules.go`: `case e.reads != "":` to `case false:` | `TestAnErrorQuotesNoWithheldValue` |
  | `rules/rules.go`: `compileShown(env, hidden, "spec.inputs["+in.Name+"].keys"` to `compileShown(env, withheld{}, "spec.inputs["+in.Name+"].keys"` | `TestEveryPlaceThatAModelReadsIsChecked` |
  | `catalog/catalog.go`: `slices.Concat(decls, staleTypes[evidenceType])` to `decls` | `TestATypeWithholdsWhatAnyDeclarationMarks` |
  | `catalog/catalog.go`: `slices.Equal(e.Withheld, other.Withheld) && ` out | `TestAMarkAloneChangesAType` |
  | `playbook/compile.go`: `p == "" \|\| first == "*" \|\| first == key` to `first == key` | `TestARuleWritesNothingThatItsTypesWithhold` |
  | `evidenceschema/marks.go`: `len(segments) <= 3` to `len(segments) < 3` | `TestInEntries` |

- [ ] **Step 4: Run the packages.** Run: `go test ./internal/rules/ ./internal/evidenceschema/ ./internal/catalog/
  ./internal/playbook/... ./internal/engine/ ./internal/controller/config/ ./internal/controller/hub/config/
  ./internal/agent/mcpserver/ ./hack/` and `go vet -tags e2e ./test/e2e/`. Expected: PASS, and no output of vet.
- [ ] **Step 5: Commit** (the pick is the commit; what step 2 closed goes into one of its own).

### Task 3: A match condition that fails says which, and not why

**Files:**
- Modify: `internal/agent/cases/cel.go`, `internal/agent/cases/cel_test.go`, `docs/triage.md`

- [ ] **Step 1: Bring the commit.** `git cherry-pick b58be149`. An expression over a case that fails answers
  `<its name>: failed, and why isn't shown, as it could quote the case's finding: a finding can lack a field, which
  has() tells`, in the Investigation's status and in `start_investigation`'s answer, which take it from one place. One
  past the cost limit still says so.
- [ ] **Step 2: See it bite,** as in task 2, and run `go test ./internal/agent/cases/ ./internal/agent/selection/
  ./internal/controller/hub/triage/ ./internal/agent/mcpserver/` after the undo. Expected: PASS.

  | Change | Test that fails |
  |---|---|
  | `agent/cases/cel.go`: `e.name, errFailed)` to `e.name, err)` | `TestAFailureQuotesNothingOfTheCase` |

- [ ] **Step 3: Run the e2e suite** as the global constraints say. Expected: PASS, task 2's spec among them.
- [ ] **Step 4: Open PR 2.**

## PR 3: what a model reads of rules and results

### Task 4: Messages, properties and descriptions, in groups and in cases

**Files:**
- Create: `internal/agent/mcpserver/texts.go`, `internal/agent/mcpserver/texts_test.go`
- Modify: `internal/agent/mcpserver/{lookup,casefile,take,server}.go`, their tests,
  `internal/agent/prompt/{core.md,guidance.md,prompt.go}`, `config/samples/config_v1alpha1_rule.yaml`,
  `internal/playbook/containercves_test.go`, `docs/triage.md`, `docs/collectors.md`, `docs/design/needs-action.md`,
  `docs/design/triage-plane.md`

**Interfaces:**
- Consumes: the check of task 2.
- Produces, in `mcpserver`:
  ```go
  // texts counts results by the texts written into them: how many hold each message, and by property each value.
  type texts map[string]map[string]int
  func (t texts) add(r fleetv1alpha1.Result)
  func (t texts) join(o texts)
  // groupDetails returns the texts that a group shows, with the rules that it names, rule among them, "" for none.
  func (t texts) groupDetails(rule string) *details
  // fitAnswer places the groups by turns of the playbooks, then their texts, and counts what is left of each.
  func fitAnswer[G interface{ detail() *details }](answer *findAnswer[G])
  func turns(lengths []int, take func(p, group int) bool) []int
  // caseNameOf returns the name of the case, of the playbook of the name, that r is a result of.
  func caseNameOf(name string, r fleetv1alpha1.Result) string
  ```

- [ ] **Step 1: Bring the commit.** `git switch -c feat/rule-texts-for-models feat/withheld-in-rules`, then
  `git cherry-pick 4b94efda`. It brings the texts and the descriptions in `find_cases`, the case's `messages` and
  `propertyValues` in `get_case`, the right to list `results` for whoever works a case, the contract `v10`, and the
  sample's descriptions with `package`. `TestTheModelSeesNoPropertyValueOfTheResults` and
  `TestNoPropertyReachesTheAnswer` turn round into `TestTheModelSeesWhatTheResultsSay` and
  `TestEveryPropertyReachesTheAnswerQuoted`.
- [ ] **Step 2: See each test bite,** as in task 2, in `internal/agent/mcpserver/`:

  | Change | Test that fails |
  |---|---|
  | `texts.go`: `return quote(v)` to `return v` | `TestAGroupShowsItsMostCommonTexts` |
  | `texts.go`: `if len(raw)+1 > limit {` to `if false {` | `TestLongTextsLeaveRoomForTheNextGroups` |
  | `lookup.go`: `*g.detail() = details{}` to `_ = g` | `TestGroupsComeBeforeTheirTexts` |
  | `lookup.go`: ` && described[p][name] == ""` out | `TestADescriptionTakesItsRoomOnce` |
  | `casefile.go`: `budget -= wrote.details(` to `wrote.details(` | `TestTheResultsTextsCountWithinTheCasesBudget` |
  | `casefile.go`: `if caseNameOf(c.Playbook, result) == r.assessment.Name {` to `if result.Outcome != "" {` | `TestTheModelSeesWhatTheResultsSay` |
  | `take.go`: `, access{right: right{verbList, fleetGroup, results}}` out | `TestAPersonWithoutARightTakesNothing` |

- [ ] **Step 3: Run the packages.** Run: `go test ./internal/agent/... ./internal/playbook/...
  ./internal/controller/config/ ./hack/...`. Expected: PASS, `TestEverySampleRuleSaysWhatItIsFor` and
  `TestTheSampleFactsNameThePackage` among them.
- [ ] **Step 4: Commit** (the pick is the commit)**, and open PR 3.**

## PR 4: the overview

### Task 5: Where results stand, every playbook, and examples that spread

**Files:**
- Modify: `internal/agent/mcpserver/{lookup,cannottell,investigations,verdicts}.go`, their tests, `docs/triage.md`

**Interfaces:**
- Consumes: `texts`, `fitAnswer` and `caseNameOf` (task 4).
- Produces: `stands(r fleetv1alpha1.Result, triage string) string`, the row of `resultsByState` that r counts in, where
  triage is the playbook's triage rule, "" for none; and of `ranks`, `triageRule() string`, as `record_verdict` finds
  it.

- [ ] **Step 1: Bring the commit.** `git switch -c feat/overview-by-state feat/rule-texts-for-models`, then
  `git cherry-pick f039a282`. It brings `TestTheListCountsWhereResultsStand`,
  `TestAPlaybookWithoutAFindingsLineIsOnTheList`, `TestTheListSaysThatNoCaseWaits`, `TestExamplesSpreadOverTheImages`
  and `TestWhatNoAgentInvestigatesStartsNothing`: `start_investigation` refuses a playbook without `triage`, whose
  subjects the overview now shows.
- [ ] **Step 2: See each test bite,** as in task 2, in `internal/agent/mcpserver/`:

  | Change | Test that fails |
  |---|---|
  | `lookup.go`: `return value != "" && p.Spec.Findings == nil \|\|` to `return p.Spec.Findings == nil \|\|` | `TestAPlaybookWithoutAFindingsLineIsOnTheList` |
  | `lookup.go`: `case r.Outcome == fleetv1alpha1.OutcomeWarn && waits:` to `case false && waits:` | `TestTheListCountsWhereResultsStand` |
  | `lookup.go`: `if turn >= len(named[subject]) \|\|` to `if turn > 0 \|\|` | `TestExamplesSpreadOverTheImages` |
  | `lookup.go`: `answer.WaitingForPeople = &waiting` to `if waiting > 0 { answer.WaitingForPeople = &waiting }` | `TestTheListSaysThatNoCaseWaits` |

- [ ] **Step 3: Run** `go test ./internal/agent/mcpserver/ ./hack/`. Expected: PASS.
- [ ] **Step 4: Commit** (the pick is the commit)**, and open PR 4.**

## PR 5: a group, page by page

### Task 6: The cursor and its pages

**Files:**
- Create: `internal/agent/mcpserver/pages.go`, `internal/agent/mcpserver/pages_test.go`
- Modify: `internal/agent/mcpserver/{lookup,people,verdicts}.go`,
  `internal/agent/mcpserver/mcpservertest/mcpservertest.go`, `config/mcp/role.yaml`, `internal/setup/install_test.go`,
  `test/e2e/triage_test.go`, `docs/triage.md`

**Interfaces:**
- Consumes: `caseNameOf` (task 4); `fleetclient.List`, whose lists come in pages.
- Produces:
  ```go
  // cursor is where a page of a group starts, as JSON in base64url: v, which is 1, value, playbook, group, subject
  // and case.
  func (c cursor) String() string
  func readCursor(text string) (cursor, error)
  // page returns the cases of the cursor's group that come after it, as many as fit an answer.
  func (s *Server) page(ctx context.Context, text string) (any, error)
  ```
  The argument `cursor` of `find_cases` stands alone. Of the test's fixture: `Setup.Rows []fleetv1alpha1.EvidenceRow`,
  the rows of the fleet view that the hub answers with.

- [ ] **Step 1: Bring the commit.** `git switch -c feat/group-pages feat/overview-by-state`, then
  `git cherry-pick d8aacb7d`. It brings the pages with the eleven tests of `pages_test.go`, the right on `evidencerows`
  by a marker, and the e2e spec "lists a group's cases page by page, each with what its finding's row holds" in phase 7.
- [ ] **Step 2: See each test bite,** as in task 2, in `internal/agent/mcpserver/`:

  | Change | Test that fails |
  |---|---|
  | `pages.go`: `cmp.Compare(name, at.Case)) <= 0` to `cmp.Compare(name, at.Case)) < 0` | `TestAGroupComesPageByPage` |
  | `pages.go`: `return compareSubjects(cases.Ref(a.Subject), cases.Ref(b.Subject))` to `return cmp.Compare(b.Results.Warn, a.Results.Warn)` | `TestResultsChangeBetweenTwoPages` |
  | `pages.go`: `cmp.Compare(ptr.Deref(a.Cluster, ""), ptr.Deref(b.Cluster, "")),` out | `TestSubjectsOfOneNameHaveTheirOwnPages` |
  | `pages.go`: `if known, ok := rows[name]; !ok \|\| fresher(row, known.EvidenceRow) {` to `if _, ok := rows[name]; !ok {` | `TestAFindingComesFromItsRow` |
  | `pages.go`: `case apierrors.IsBadRequest(err):` to `case false && apierrors.IsBadRequest(err):` | `TestAPageOfATypeWithoutRowsShowsTheKeys` |
  | `pages.go`: `.standing != at.Group` to `.State != at.Group.State` | `TestEachGroupHasItsOwnPages` |
  | `pages.go`: ` \|\| c.Version != cursorVersion` out | `TestACursorIsTakenAsItWasGiven` |
  | `pages.go`: `, {verbGet, p.Spec.Findings.Type}` out | `TestAPageNeedsTheRightsOnTheRows` |
  | `pages.go`: `shown.Finding = quote(c.FindingKey)` to `_ = c.FindingKey` | `TestAnEntryThatNoPageHolds` |

- [ ] **Step 3: Check the role.** Run: `make manifests && git diff --exit-code config && go test ./internal/setup/
  ./internal/agent/mcpserver/ ./hack/`. Expected: no change, and PASS.
- [ ] **Step 4: Run the e2e suite** as the global constraints say. Expected: PASS, the new spec among them. Its group
  fits one page: that several follow one another is the unit tests'.
- [ ] **Step 5: Commit** (the pick is the commit)**, and open PR 5.**

## PR 6: why a subject couldn't be judged

### Task 7: A reason on each own result, and `cannotTell` by it

**Files:**
- Modify: `api/fleet/v1alpha1/result_types.go`, `internal/playbook/{findings,judge}.go`,
  `internal/controller/hub/results.go`, `internal/agent/mcpserver/{cannottell,lookup}.go`, their tests,
  `test/e2e/engine_test.go`, `test/e2e/reports_test.go`, `docs/triage.md`, `docs/collectors.md`

**Interfaces:**
- Consumes: `fitAnswer` (task 4).
- Produces: `fleetv1alpha1.PropertyReason = "reason"` and the eight `fleetv1alpha1.Reason…` of the global constraints;
  in `internal/playbook`, `ownError(reason, message string) Verdict`.

- [ ] **Step 1: Bring the commit.** `git switch -c feat/reasons feat/group-pages`, then `git cherry-pick e98c1c00`. It
  brings `TestWhatCouldNotBeJudgedGroupsByReason`, `TestEachReasonSaysWhatItMeans` and
  `TestWhatManyPlaybooksCantTellStillFits`, and the reasons in what the tests of the engine and of the hub's results
  expect, as in two e2e specs. A result of before the upgrade has no reason, and stands under its whole message.
- [ ] **Step 2: See each test bite,** as in task 2:

  | Change | Test that fails |
  |---|---|
  | `agent/mcpserver/cannottell.go`: `if c.reason == "" {` to `if false {` | `TestWhatCouldNotBeJudgedGroupsByReason` |
  | `agent/mcpserver/cannottell.go`: `u.MinCoveragePercent = ptr.To(ptr.Deref(p.Spec.Findings.MinCoveragePercent, 100))` to `_ = u` | `TestWhatCouldNotBeJudgedGroupsByReason` |
  | `agent/mcpserver/lookup.go`: `answer.Playbooks[i].CannotTell.shrink(min(n, maxUnjudged), n)` to `_ = i` | `TestWhatManyPlaybooksCantTellStillFits` |
  | `playbook/judge.go`: `ownError(fleetv1alpha1.ReasonPlaybookNotReady, ` to `ownError("", ` | `TestANotReadyPlaybookGivesEachResourceOneError` |
  | `playbook/findings.go`: `own.Properties[fleetv1alpha1.PropertyReason] = fleetv1alpha1.ReasonSourceStale` to `_ = own` | `TestTheSubjectsOwnResult` |
  | `controller/hub/results.go`: `if len(s.Finding) == 0 {` to `if true {` | `TestReplaceHoldsOpenThePassAndSkipOfAKeptResource` |

- [ ] **Step 3: Run the packages.** Run: `go test ./api/... ./internal/playbook/... ./internal/engine/
  ./internal/controller/hub/ ./internal/agent/mcpserver/ ./hack/`. Expected: PASS.
- [ ] **Step 4: Run the e2e suite** as the global constraints say. Expected: PASS.
- [ ] **Step 5: Commit** (the pick is the commit)**, and open PR 6.**

## PR 7: roles, annotations and the owners' table

### Task 8: A refusal names the role that a person lacks

**Files:**
- Create: `internal/agent/mcpserver/roles_test.go`, `config/samples/rbac_v1_soc_bindings.yaml`
- Modify: `internal/agent/mcpserver/{people,investigations,verdicts,take}.go`, their tests,
  `internal/setup/install_test.go`, `config/samples/kustomization.yaml`, `test/e2e/triage_test.go`, `docs/triage.md`,
  `docs/fleet-view.md`, `AGENTS.md`

**Interfaces:**
- Produces:
  ```go
  // role names the role that vexplain ships for the right, as it is called and as the default install names it.
  func (r right) role() string
  // mayAll returns nil when the API server says that the caller may do all of needs, or a refusal that names each right
  // that they lack, why the tool needs it, and vexplain's role for each.
  func (s *Server) mayAll(ctx context.Context, who identity.Caller, why string, needs ...access) error
  ```

- [ ] **Step 1: Bring the commit.** `git switch -c feat/casework-roles feat/reasons`, then
  `git cherry-pick 0e8afd3e`. It brings `TestARefusalNamesTheRoleAndWhatHappensMeanwhile`,
  `TestTheRolesThatARefusalNamesAreEnough`, which binds each role that a refusal names and calls again,
  `TestTheSampleOfTheSOCsBindingsBindsTheInstallsRoles`, a step in phase 7 of the e2e suite in which a reader is
  refused a Verdict, and the guide on the three roles and a second person.
- [ ] **Step 2: See each test bite,** as in task 2, in `internal/agent/mcpserver/`:

  | Change | Test that fails |
  |---|---|
  | `people.go`: `case r.verb == verbGet \|\| r.verb == verbList:` to `case r.verb == verbList:` | `TestARefusalNamesTheRoleAndWhatHappensMeanwhile` |
  | `people.go`: `case r.resource == verdictsResource:` to `case false:` | `TestTheRolesThatARefusalNamesAreEnough` |
  | `people.go`: `if n.right == decides {` to `if len(lacks) > 0 {` | `TestARefusalNamesTheRoleAndWhatHappensMeanwhile` |

- [ ] **Step 3: Run** `go test ./internal/agent/mcpserver/ ./internal/setup/ ./hack/`. Expected: PASS.
- [ ] **Step 4: Commit** (the pick is the commit).

### Task 9: A tool says whether it writes

**Files:**
- Modify: `internal/agent/mcpserver/{server,forward,people,investigations,verdicts,take}.go`,
  `internal/agent/gateway/gateway.go`, their tests, `docs/triage.md`

**Interfaces:**
- Produces, in `mcpserver`: `reads`, `adds` and `takesAway`, the `*mcp.ToolAnnotations` that each tool names one of.

- [ ] **Step 1: Bring the commit.** `git cherry-pick a5f83aad`. It brings `TestEachToolSaysWhetherItWrites`, which holds
  the table of the design's section 7.3, and what a forwarded tool keeps in
  `TestAToolOffTheServersListIsNeverOffered`.
- [ ] **Step 2: See each test bite,** as in task 2:

  | Change | Test that fails |
  |---|---|
  | `agent/mcpserver/server.go`: `&mcp.ToolAnnotations{ReadOnlyHint: true,` to `&mcp.ToolAnnotations{ReadOnlyHint: false,` | `TestEachToolSaysWhetherItWrites` |
  | `agent/mcpserver/forward.go`: `, Annotations: offer.Annotations` out | `TestEachToolSaysWhetherItWrites` |
  | `agent/gateway/gateway.go`: `, Annotations: tool.Annotations` out | `TestAToolOffTheServersListIsNeverOffered` |

- [ ] **Step 3: Run** `go test ./internal/agent/mcpserver/ ./internal/agent/gateway/`. Expected: PASS.
- [ ] **Step 4: Commit** (the pick is the commit).

### Task 10: A value links to its owners, and the rest of the guide

**Files:**
- Modify: `cmd/mcp/main.go`, `cmd/mcp/main_test.go`, `internal/agent/mcpserver/{server,lookup}.go`,
  `internal/agent/mcpserver/lookup_test.go`, `docs/triage.md`

**Interfaces:**
- Produces: `mcpserver.Options.OwnerLink string`, a URL with `{value}`, "" for none; in `cmd/mcp`,
  `checkOwnerLink(link string) error`, which stops the start on a link that no value makes a URL.

- [ ] **Step 1: Bring the commit.** `git cherry-pick 01077986`. It brings `TestAValueLinksToItsOwners`,
  `TestTheOwnerLinkIsAURLWithTheValue`, and in the guide why a port-forward doesn't reach `vexplain-mcp`, what a case
  is, and where a description and an owner come from.
- [ ] **Step 2: See each test bite,** as in task 2, here from the root:

  | Change | Test that fails |
  |---|---|
  | `internal/agent/mcpserver/lookup.go`: `strings.ReplaceAll(url.QueryEscape(value), "+", "%20")` to `url.QueryEscape(value)` | `TestAValueLinksToItsOwners` |
  | `cmd/mcp/main.go`: `!strings.Contains(link, "{value}") {` to `false {` | `TestTheOwnerLinkIsAURLWithTheValue` |

- [ ] **Step 3: Check the example against the dashboards.** Run:
  `jq -r '.uid, .templating.list[].name' config/grafana/vulnerability.json`. Expected: `vexplain-vulnerability` and
  `vulnerability` among them, as the flag's help and the guide have them.
- [ ] **Step 4: Run the whole of the checks and the e2e suite** as the global constraints say. Expected: PASS.
- [ ] **Step 5: Commit** (the pick is the commit)**, and open PR 7.**
- [ ] **Step 6: One review of the whole stack,** by the most capable model, with the design's sections 2 to 8 beside
  the diff. A fix goes into the pull request that brought the fault, and is then merged up into the ones above, not
  rebased: that needs no force push.
