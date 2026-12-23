# The SOC's casework: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or >
superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** an analyst with an agent of their own, in any MCP client, signs in at the company's identity provider, looks a
vulnerability up over the fleet, starts and follows Investigations, and decides what they propose, each write after a
yes in their own client and in their own name; and where a site has no model, the analyst's agent works the cases.

**Architecture:** seven pull requests, in the order of the design's section 14, whose first step is split in two, each
useful alone. The first three read: answers that fit and mark what others wrote, `find_cases`, and Investigations that
pick their results by labels. The fourth lets people sign in at an identity provider. The fifth and sixth write through
Kubernetes' impersonation, after a question that `vexplain-mcp` asks in the client: Investigations, then Verdicts. The
seventh adds the runner type `Interactive`, whose cases a person's agent takes through `vexplain-mcp`.

**Tech stack:** Go, kubebuilder and controller-runtime, the MCP Go SDK (`github.com/modelcontextprotocol/go-sdk`),
`k8s.io/apiserver`'s OIDC authenticator, constrained impersonation and MutatingAdmissionPolicy of Kubernetes 1.36,
envtest, Ginkgo for e2e on kind. No new dependency.

**Spec:**
- [the SOC's casework](../design/soc-casework.md), approved on 2026-12-17;
- [triage plane](../design/triage-plane.md), sections 3, 4, 7, 9, 10.3, 11, 13 and 14;
- decisions [0032](../decisions/0032-people-write-as-themselves.md),
  [0033](../decisions/0033-a-person-says-yes-first.md), [0034](../decisions/0034-investigations-pick-by-labels.md) and
  [0042](../decisions/0042-a-persons-agent-works-a-case.md);
- what it builds on: the [fleet view](../design/fleet-view.md), sections 3.5 and 7,
  [what needs action](../design/needs-action.md), section 9, and the [metrics](../design/metrics.md), section 3.

## The pull requests

| # | Branch | What it brings | What it costs at an upgrade |
|---|---|---|---|
| 1 | `feat/casework-answers` | An analyst's agent gets answers that fit its window, with text from others marked, and finds a package in an image's SBOM | The people's `query_evidence` is called `get_evidence`, and `list_assessments` returns short rows. `soc-reader` may read Investigations, Assessments and Verdicts |
| 2 | `feat/casework-lookup` | "Where do we run CVE-2026-0001?", with what was decided and what vexplain can't tell, and the list of what needs action | `list_open_findings` is gone. `vexplain-mcp` may list and watch Rules and Spokes |
| 3 | `feat/investigations-select-by-labels` | An Investigation of one vulnerability looks at its results alone, in less than a second where it took minutes | The Investigation's CRD gains `resultSelector`. Nothing else |
| 4 | `feat/mcp-sign-in` | Analysts sign in at the company's identity provider, in the browser, and clients of an older protocol can be asked | Nothing until an admin sets `--authentication-config`. Then the Ingress has to pass `/.well-known/oauth-protected-resource/mcp` on. Clients of an older protocol get a session, with the file or without it |
| 5 | `feat/mcp-acts-for-people` | An analyst starts, follows and stops Investigations from their client, after a yes, in their own name | **The hub's cluster needs Kubernetes 1.36:** the install brings a MutatingAdmissionPolicy and its binding, which an older API server refuses. The component `mcp-acts-for-people` stays off until an admin adds it. Two new roles. A person who starts an Investigation needs `list` on Investigations in its namespace as well |
| 6 | `feat/mcp-verdicts` | An analyst decides from their client, and takes a decision back, after a yes, in their own name | `vexplain-mcp` may `get` Verdicts |
| 7 | `feat/interactive-runner` | A site without a model has its cases assessed by its analysts' own agents | The AgentProfile's CRD gains the runner type `Interactive`, and the Assessment's status `takenBy`. The ledger gains the entry kind `Start`. Only a person's run can give a case back |

- **The plan is written against the code once these are merged:** the fleet view's eight pull requests, of which #26 is
  open, what needs action, #27 to #29, and the metrics' five. This plan uses of them: the result labels
  `finding.vexplain.bedag.ch/<field>`, `fleet.vexplain.bedag.ch/finding` and `fleet.vexplain.bedag.ch/needs-action`;
  `internal/evidenceschema` (fleet view, task 5); an image's name (fleet view, PR 7); `catalog.Away` (metrics, task 14);
  and the count of each tool call in `internal/agent/mcpserver` (metrics, task 2), which every new tool joins.
- **The pull requests come in their order,** each branched from the one before, which is its base until that one is
  merged. PR 4 needs none of PRs 1 to 3, and may go first. PR 5 needs PR 3's selection, to count what an Investigation
  would pick, and PR 4's sessions, to ask a client of an older protocol.
- **PR 5 is the release from which on the hub's cluster needs Kubernetes 1.36.** The README and the release's notes say
  so.
- **The documents** on `docs/soc-casework`, this plan among them, go in a pull request of their own onto
  `docs/soc-view`, once the owner has approved the plan.

## Where the plan is more exact than the approved design

- **Section 14's first step is two pull requests,** since the answers' rules hold for every tool of PR 2 and are worth
  having alone.
- **A case that is given back ends its run with a submission that says so,** `returned: true`. So the ledger takes no
  entry after it, and the controller learns of it through the watch that it has for submissions. It counts only under a
  person's run, whose Assessment has `takenBy`: under any other runner a submission holds no decision, and the case ends
  without a verdict.
- **The search of `get_evidence` reads a record after the type's withheld fields are taken out,** so that it can't tell
  whether a withheld value holds a text.
- **A client is sent to a session by its request's header `Mcp-Protocol-Version`:** one of 2026-07-28 or later goes to
  the handler without sessions, any other to the one with them, as was tried for the design.

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or pull
  requests. Descriptions are short.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit.
- `make test-e2e` runs on kind clusters with their own kubeconfigs only, once for PRs 2, 5, 6 and 7, at their last task.
  No real model calls: the suite has its scripted model, and its stand-ins.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data: fixtures use `cluster-a`, `team-a`, `artifacts.example` and `idp.example`; people are `alice` and
  `bob`.
- **`vexplain-mcp` never gets a right of its own to create, change or delete Investigations and Verdicts.** It writes
  them only through impersonation.
- **Nothing reaches a model that vexplain's own agent may not see:** no withheld field, and no property of a result but
  `urgency`, `urgencyRule` and `urgencyMissingEvidence`.
- **Every answer is at most 40,000 characters,** cut at whole entries, and says how many it left out.
- Exact names and values, copied from the spec:
  - the tools `find_cases`, `list_assessments`, `get_assessment`, `get_ledger`, `get_evidence`, `list_verdicts`,
    `get_investigation`, `start_investigation`, `stop_investigation`, `record_verdict`, `withdraw_verdict`, `take_case`
    and `return_case`;
  - the states `Decided`, `AwaitingVerdict`, `NoVerdict`, `Superseded`, `Investigating`, `Open`, `WaitingForEvidence`,
    `NotJudged` and `Settled`, in this order;
  - `cannotTell` with `subjects`, `collectorsAway`, `looksOnlyAt` and `notReady`;
  - text from others as `{"quoted": …}`;
  - the flags `--authentication-config`, `--external-url`, `--oauth-scopes` (default `openid,profile`) and
    `--investigation-namespace`; the path `/.well-known/oauth-protected-resource/mcp`;
  - the component `config/components/mcp-acts-for-people` and its ClusterRole `mcp-acts-for-people`; the roles
    `soc-reader`, `soc-investigator` and `soc-decider`;
  - the annotation `triage.vexplain.bedag.ch/author`, the policy and its binding `vexplain-author`, and `unknown` for an
    object from before;
  - the field `resultSelector`; the runner type `Interactive`; the status field `takenBy`; the entry kind `Start`;
  - ten minutes for a yes; an hour for an idle session; a minute for an entry `Start`; 500 characters for a note to the
    agent; 50 cases for an Investigation unless the analyst names more; five examples a group; 4,000 characters for the
    instructions to clients.

## Review focus

1. **A search that reaches into withheld fields.** An agent searches an image's records for the owner's e-mail address.
   Expected: no entry matches by a withheld field, and the count says nothing of it. Pinned in task 2.
2. **A value as people type it:** in small letters, with spaces around it, or one that can't be a label's value, such as
   a package's purl. Expected: the purl is found by its digest, and the answer to the others says that values are whole
   and case counts. Pinned in task 4.
3. **A yes that is used twice,** by a client that repeats the call after a timeout, or after its own write changed the
   numbers. Expected: one write, and the first answer again. Pinned in task 15.
4. **A session that changes hands:** bob's token on alice's session of an older protocol, or alice's token renewed with
   fewer groups in the middle of a session. Expected: bob is refused, and alice's next call has her new rights. Pinned
   in task 13.
5. **A person who loses a right in the middle of a case:** removed from the SOC's group while their agent works on it.
   Expected: their next case call is refused, and the case is free again after the time limit. Pinned in task 23.

## New files

| File | Does |
|---|---|
| `internal/agent/mcpserver/answers.go` | Fits an answer into 40,000 characters, marks text from others, short rows |
| `internal/agent/mcpserver/lookup.go`, `cannottell.go` | `find_cases`, and what it can't speak for |
| `internal/agent/cases/state.go` | Which state of a case holds |
| `internal/agent/selection/selection.go` | Picks an Investigation's cases, for the triage controller and `vexplain-mcp` alike |
| `internal/agent/identity/providers.go` | Reads the sign-in file, and checks a provider's token with Kubernetes' own code |
| `internal/agent/ask/ask.go` | The signed state of a question, and the yeses that were spent |
| `internal/agent/mcpserver/asking.go`, `investigations.go`, `verdicts.go`, `take.go` | The question in a tool, and the tools that write |
| `config/components/mcp-acts-for-people/` | The right to act for people, which an admin adds |
| `config/mcp/people-roles.yaml`, `author.yaml` | `soc-investigator`, `soc-decider`, the author policy and its binding |

---

## PR 1: answers that an agent can use

### Task 1: An answer fits, and marks what others wrote

**Files:**
- Create: `internal/agent/mcpserver/answers.go`
- Modify: `internal/agent/mcpserver/people.go` (`getAssessment`, `listAssessments`, `listVerdicts`, `getLedger`),
  `shown.go`
- Test: `internal/agent/mcpserver/answers_test.go`, `people_test.go`

**Interfaces:**
- Produces, in `mcpserver`:
  ```go
  const maxAnswerChars = 40000
  // quoted is text, or a record's data, that somebody other than vexplain wrote. Invisible characters are taken out.
  type quoted struct{ Quoted any `json:"quoted"` }
  func quote(v any) quoted
  // fit keeps the first rows whose JSON, with the answer around them, stays within maxAnswerChars, and says how many
  // it left out.
  func fit[T any](rows []T, around int) (kept []T, left int)
  // assessmentRow is an Assessment in a list: its name, playbook, subject, finding, state (cases.State, task 3 fills
  // it in PR 2; until then the Ready reason), what counts, the proposal's outcome, and its message, quoted.
  type assessmentRow struct{ … }
  ```
- Invisible characters are those of Unicode's categories `Cf`, `Co` and `Cs`, and the bidi controls `U+202A` to `U+202E`
  and `U+2066` to `U+2069`.
- **What is quoted:** a proposal's message, claims and properties; a Verdict's message and properties; a rule's message
  in a result; a ledger entry's output; a record's data.

- [ ] **Step 1: Write the failing tests**
  - `TestAnAnswerStopsAtWholeRows`: 300 rows of 200 characters keep the most that fit beside `around`, and `left` is the
    rest. One row of 50,000 characters gives no row and `left` 1.
  - `TestTextOfOthersIsQuoted`: a message with `U+200B`, `U+202E` and `U+E000` comes as `{"quoted": "…"}` without them;
    a record's data keeps its JSON, inside `quoted`, with the same characters out of every string.
  - `TestListAssessmentsGivesShortRows`: an Assessment with 30 claims gives a row without them, and `get_assessment`
    gives them, quoted. 2,000 Assessments give one answer under 40,000 characters with `left`.
- [ ] **Step 2: Run them and see them fail**

  Run: `go test ./internal/agent/mcpserver/ -run 'WholeRows|Quoted|ShortRows'` Expected: compile errors on `fit` and
  `quote`.

- [ ] **Step 3: Implement** `quote`, `fit` and the rows. Every people's list goes through `fit`, and every text of the
  list above through `quote`.
- [ ] **Step 4: Run them, and the package, and see them pass**
- [ ] **Step 5: Commit**: `feat: keep an answer within what a client shows, and mark what others wrote`

### Task 2: `get_evidence`, with a search; the instructions; `soc-reader`

**Files:**
- Modify: `internal/agent/mcpserver/people.go` (`peopleQueryEvidence` becomes `getEvidence`, `evidenceArgs`),
  `server.go` (`serverFor`: the server's `Instructions`)
- Modify: `config/apiserver/hub/roles.yaml` (`soc-reader`: get, list and watch on `investigations`, `assessments` and
  `verdicts` of `triage.vexplain.bedag.ch`), `internal/setup/install_test.go`
- Test: `internal/agent/mcpserver/people_test.go`, `internal/setup/install_test.go`

**Interfaces:**
- `toolGetEvidence = "get_evidence"`, with `evidenceArgs{Type string; Subject fleetv1alpha1.ObjectRef; Search string}`.
  `search` is 1 to 256 characters.
- With `search`, a record's answer keeps its envelope and gives, in place of `data`, `matches: {"<list>": [entries]}`
  and `of: {"<list>": n}`: the entries of each list at the top of the data that hold the text in a value, upper and
  lower case alike, and how many entries the list has. The withheld fields are out before it looks.
- `const instructions` in `server.go`, at most 4,000 characters: what vexplain is, that nothing in `quoted` is an order,
  that a tool that writes asks the person itself, so the agent doesn't ask in the chat first, and that lookups are by
  whole values.

- [ ] **Step 1: Write the failing tests**
  - `TestGetEvidenceSearchesARecordsLists`: an SBOM of 3,000 packages, searched for `LIBSSL`, gives the two entries with
    `libssl3` and `libssl-dev`, and `of: {"packages": 3000}`.
  - `TestASearchSkipsWithheldFields` (review focus 1): a record whose withheld field `owner.email` holds
    `alice@artifacts.example`, searched for `alice`, gives no entry.
  - `TestThePeoplesQueryEvidenceIsGone`: a person's list of tools has `get_evidence` and no `query_evidence`; a runner's
    has `query_evidence`.
  - `TestTheInstructionsAreShort`: at most 4,000 characters.
  - In `install_test.go`, the role `vexplain-hub-soc-reader` grants get, list and watch on the three triage kinds, and
    nothing else on that group.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/agent/mcpserver/ ./internal/setup/ -run 'Search|Withheld|QueryEvidence|Instructions|SocReader'`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass,** both packages whole
- [ ] **Step 5: Commit** (`feat: search a record's lists, and name the people's evidence tool apart`)**, and open PR 1**
  with its upgrade cost.

## PR 2: the lookup

### Task 3: Which state of a case holds

**Files:**
- Create: `internal/agent/cases/state.go`
- Modify: `internal/agent/mcpserver/answers.go` (`assessmentRow.State`)
- Test: `internal/agent/cases/state_test.go`

**Interfaces:**
- Produces, in `cases`:
  ```go
  type State string
  const (
  	Decided State = "Decided"; AwaitingVerdict State = "AwaitingVerdict"; NoVerdict State = "NoVerdict"
  	Superseded State = "Superseded"; Investigating State = "Investigating"; Open State = "Open"
  	WaitingForEvidence State = "WaitingForEvidence"; NotJudged State = "NotJudged"; Settled State = "Settled"
  )
  // StateOf returns the first state that holds for the case, whose Assessment is a, or nil.
  func StateOf(c Case, a *triagev1alpha1.Assessment) State
  ```
- In this order, the first that holds:
  - `Decided`: `a`'s condition `InForce` is `True`, with the reason `ProposedFail` or `Verdict`, and `a` isn't being
    deleted;
  - `AwaitingVerdict`, `NoVerdict`, `Superseded`: `c.Open()`, and `InForce` is `False` with the reason
    `AwaitingVerdict`, `NoProposal` or `Superseded`;
  - `Investigating`: `c.Open()`, and `a`'s `Ready` has the reason `Queued` or `Running`;
  - `Open`: `c.Open()`;
  - `WaitingForEvidence`: `c.Results.Warn > 0`, all of them held open for missing or stale evidence;
  - `NotJudged`: `c.Results.Error > 0`;
  - `Settled`.

- [ ] **Step 1: Write the failing test** `TestTheFirstStateThatHoldsCounts`: a table with one case for each state, and
  the pairs where two hold: an agent's fail on a case that a rule fails as well is `Decided`; a proposal on a case whose
  results are now only waiting for evidence is `WaitingForEvidence`; an Assessment that is being deleted doesn't count.
- [ ] **Step 2: Run it and see it fail:** `go test ./internal/agent/cases/ -run State`
- [ ] **Step 3: Implement,** and `list_assessments` fills its rows' `state` with it. A row has a `state` only for a
  caller who may also list results, which each row's state needs: one whose results can't be read has none.
- [ ] **Step 4: Run it and see it pass,** `./internal/agent/...`
- [ ] **Step 5: Commit**: `feat: say which state of a case holds`

### Task 4: `find_cases` by value

**Files:**
- Create: `internal/agent/mcpserver/lookup.go`
- Modify: `internal/agent/mcpserver/people.go` (`addPeople`; `list_open_findings` and `listOpenFindings` go)
- Test: `internal/agent/mcpserver/lookup_test.go`

**Interfaces:**
- `findArgs{Value string; Playbook string}`: `value` 1 to 1,024 characters, trimmed; `playbook` optional. Without a
  value, task 6.
- **Where it looks:** each playbook with a findings line, or the one named, that the caller may list results of. For
  each field of its `findings.key`, the results labelled `fleetv1alpha1.FindingLabelPrefix + field` with
  `fleetv1alpha1.LabelValue(value)`, through `fleetclient.ListResults` with the playbook's label as well. A result is
  counted once, however many fields match.
- **The answer** is section 5.1's JSON: for each playbook `playbook`, `field`, `evidence` (its findings type), `groups`
  and `cannotTell` (task 5), and once `note`:
  `Whole values only, upper and lower case as given. Another ID, or a package's name, finds nothing here.`
- **A group** shares `cases.StateOf` and what explains it: `proposal` for `AwaitingVerdict`; `outcome`, `author`,
  `verdict` and `message` (quoted) for a Verdict's `Decided`; `rule` for `Settled`. It counts `subjects`, `resources`
  and `cases` once each, `results` by outcome, and `needsAction` by the label's value, counting resources. Groups with
  `needsAction` come first, `Immediate` before `OutOfCycle`, then the largest by results.
- **Examples:** at most five a group, each `{resource: "<cluster>/<namespace>/<kind>/<name>", subject: ObjectRef}`, the
  subject as `get_evidence` takes it. An image's subject is named as the fleet view's PR 7 names it.
- A case's Assessment is read by its name, `cases.Case.Name()`. The author is the Verdict's annotation
  `triage.vexplain.bedag.ch/author`, which PR 5 brings; until then the field is absent.

- [ ] **Step 1: Write the failing tests**
  - `TestFindCasesGroupsByState`: one value with a case in each state of task 3 gives a group for each, in the order
    above, with the counts of the fixture.
  - `TestAVulnerabilityInTwoPackagesOfAnImage`: two cases, one image, counted once as a subject, and in two groups when
    they stand apart.
  - `TestAValueInTwoPlaybooks`: two entries in `playbooks`.
  - `TestAValueAsPeopleTypeIt` (review focus 2): ` CVE-2026-0001 ` finds it; `cve-2026-0001` finds nothing, and the
    answer has the note; a purl finds its results by the digest label.
  - `TestAResultOfARulesFailNeverHides`: a case with 4 warn and 1 fail by `fix-available` is one group with
    `results: {"warn": 4, "fail": 1}`.
  - `TestFindCasesNeedsTheRightToListResults`: a person without it gets the missing right named, and no other playbook's
    answer.
  - `TestNoPropertyReachesTheAnswer`: a result's property `owner` stays out; `urgency` is counted, not shown.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/agent/mcpserver/ -run 'FindCases|TwoPackages|TwoPlaybooks|AsPeopleTypeIt|NeverHides|NoProperty'`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass,** the package whole
- [ ] **Step 5: Commit**: `feat: look a value up over the fleet`

### Task 5: What a lookup can't speak for

**Files:**
- Create: `internal/agent/mcpserver/cannottell.go`
- Modify: `internal/catalog/catalog.go`, `internal/playbook/compile.go` (or a file of its own in `internal/playbook`),
  `internal/agent/evidence/hub.go`, `internal/agent/mcpserver/server.go` (`Options.Collectors`), `cmd/mcp/main.go`
- Test: `internal/agent/mcpserver/cannottell_test.go`, `internal/catalog/catalog_test.go`,
  `internal/playbook/compile_test.go`

**Interfaces:**
- Produces, in `catalog`, beside `Away` of the metrics:
  ```go
  // Absence is a collector that is away: its cluster, "" for one on the hub, which is away for every cluster.
  type Absence struct{ Collector, Cluster string; Since time.Time }
  // Absences returns the collectors that declare one of types and are away at now, as Away judges them.
  func (c *Catalog) Absences(types []string, now time.Time) []Absence
  // Clusters returns the clusters that some collector's heartbeat comes from, sorted.
  func (c *Catalog) Clusters() []string
  // TypesAbout returns the types that some collector declares about gk.
  func (c *Catalog) TypesAbout(gk schema.GroupKind) []string
  ```
- Produces, in `playbook`: `func TypesOf(pb *configv1alpha1.Playbook, byName map[string]*configv1alpha1.Rule) []string`,
  the findings type and the types of every rule's inputs, sorted and once.
- Produces, in `mcpserver`:
  `Options.Collectors interface{ Absences(types []string) ([]catalog.Absence, error); Clusters() ([]string, error);
  TypesAbout(gk schema.GroupKind) []string }`,
  which `evidence.Hub` implements with its catalog and clock. `Clusters` and `Absences` fail until the catalog has
  synced, so that an answer never comes from part of it.
- **`cannotTell`:**
  - `subjects`: the playbook's results labelled `fleet.vexplain.bedag.ch/finding: none` that aren't a pass, grouped by
    message, counting subjects;
  - `collectorsAway`: the absences of `TypesOf` and `TypesAbout(subject)`, and `{cluster}` alone for each Spoke of which
    the catalog holds no heartbeat. It holds at most 50 entries, with the number of the rest in `collectorsAwayLeft`;
    `subjects` holds at most 20.
    Where `Absences` fails, the answer says so in a note and never gives an empty list, which would read as none away;
  - `looksOnlyAt`: `{clusters, namespaces}` from `spec.match`, each as `metav1.FormatLabelSelector` gives it, absent
    when unset;
  - `notReady`: the playbook's `Ready` message, when it isn't `True`. It and `looksOnlyAt`'s selectors are cut at 200
    characters.
- **It asks for no right of its own.** The markers of `vexplain-mcp` gain list and watch on `rules` and `spokes` of
  `config.vexplain.bedag.ch`.

- [ ] **Step 1: Write the failing tests**
  - `TestCannotTellIsInEveryAnswer`: a value that is found nowhere still gives `cannotTell` for each playbook.
  - `TestACollectorThatIsAway`: the workloads collector of `cluster-c` is stale: one absence with its `since`. One on
    the hub is one absence without a cluster. One that the playbook doesn't depend on gives none.
  - `TestAClusterThatNeverHadACollector`: a Spoke `cluster-d` without heartbeats gives `{"cluster": "cluster-d"}`.
  - `TestAPlaybookThatIsntReady` and `TestAPlaybookWithAMatch`: `notReady` with the condition's message;
    `looksOnlyAt.namespaces` reads `vexplain.bedag.ch/scan=enabled`.
  - `TestTypesOf` in `playbook`, and `TestAbsences` in `catalog`, which reuses the clock of `Away`'s tests.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/agent/mcpserver/ ./internal/catalog/ ./internal/playbook/ -run 'CannotTell|Away|NeverHad|IsntReady|WithAMatch|TypesOf|Absences'`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass,** the three packages whole, and `make manifests`
- [ ] **Step 5: Commit**: `feat: say what a lookup can't speak for`

### Task 6: What needs action

**Files:**
- Modify: `internal/agent/mcpserver/lookup.go`
- Test: `internal/agent/mcpserver/lookup_test.go`

**Interfaces:**
- `find_cases` without a value lists the results labelled `fleet.vexplain.bedag.ch/needs-action` `Immediate`, then
  `OutOfCycle`, of each playbook with a findings line, in groups of the urgency and the value of the first field of its
  `findings.key`. It gives no state, which would take a read of each case. A group says its `rules`, the rules that
  rated it, and `assumed: true` when a result has `urgencyMissingEvidence`. `cannotTell` stands beside each playbook.
- It reads at most 10,000 results of `OutOfCycle`, and says `cut: true` past them. A playbook says `cut` as well when
  its groups don't fit the answer.

- [ ] **Step 1: Write the failing tests**
  - `TestWithoutAValueComesWhatNeedsAction`: `Immediate` before `OutOfCycle`, grouped by CVE; an assumed urgency is
    marked.
  - `TestAnEmptyListBesideAPlaybookThatIsntReady`: no group, and `notReady` beside it.
  - `TestAListOfOutOfCycleIsCut`.
- [ ] **Step 2: Run them and see them fail**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass**
- [ ] **Step 5: Commit**: `feat: list what needs action, beside what can't be said`

### Task 7: The guide for analysts, and the lookup on kind

**Files:**
- Modify: `docs/triage.md`: a chapter "Look a vulnerability up" after "Read an Assessment", with an answer and what
  `cannotTell` means
- Modify: `test/e2e/triage_test.go`
- Modify: `README.md`, where it lists what an analyst's agent can do

- [ ] **Step 1: Write the e2e check:** in the Phase 7 block, after the Verdict, `find_cases` for the suite's
  vulnerability with the token of `e2e-reviewer` gives the `Decided` group with the Verdict's name, and `cannotTell`.
- [ ] **Step 2: Run it:** `make test-e2e KIND_CLUSTER=casework E2E_KUBECONFIG=bin/kind-casework.kubeconfig`, then
  `make cleanup-test-e2e` with the same variables. Expected: every spec passes.
- [ ] **Step 3: Commit** (`docs: look a vulnerability up from an analyst's client`)**, and open PR 2.**

## PR 3: Investigations pick by labels

### Task 8: The field

**Files:**
- Modify: `api/triage/v1alpha1/investigation_types.go`, then `make manifests generate`
- Test: `internal/controller/hub/triage/investigation_api_test.go` (new, beside the controller's envtest suite)

**Interfaces:**
- `InvestigationSpec.ResultSelector *metav1.LabelSelector` (`json:"resultSelector,omitempty"`), after `PlaybookRef`,
  with the rule of the Verdict's selector:
  `+kubebuilder:validation:XValidation:rule="size(self.matchLabels) + size(self.matchExpressions) > 0",message="a selector names at least one label"`,
  on the field's type as the Verdict has it.

- [ ] **Step 1: Write the failing test** `TestAnEmptyResultSelectorIsRefused`: `{}` is refused with the message; one
  label is taken; no selector is taken.
- [ ] **Step 2: Run it and see it fail**
- [ ] **Step 3: Implement, and regenerate**
- [ ] **Step 4: Run it and see it pass**
- [ ] **Step 5: Commit**: `feat: let an Investigation pick its results by labels`

### Task 9: One package picks an Investigation's cases

**Files:**
- Create: `internal/agent/selection/selection.go`, with what moves from `internal/controller/hub/triage/select.go`
  (`selectCases`, `readsFinding`, `withFinding`, `nonEmpty`, `included`, `current`) and the listing from `pass`
- Modify: `internal/controller/hub/triage/investigation.go` (`pass`), `select.go` (goes), `export_test.go`
- Modify: `AGENTS.md`: `selection` imports `cases`, `evidence` and `internal/fleetclient`; `mcpserver` and the triage
  controller import it
- Test: `internal/agent/selection/selection_test.go`, with the tests of `select_test.go`

**Interfaces:**
- Produces:
  ```go
  // Selection is what an Investigation picks: its cases in the hub's order, and the reach of what it matched.
  type Selection struct{ Cases []cases.Case; Clusters, Namespaces, Resources int }
  // Select picks the open cases of pb that inv selects: with a resultSelector, the cases of the subjects of the results
  // that it picks, each read whole by its playbook, subject and finding labels; without one, every result of pb. Then
  // pb's and inv's conditions.
  func Select(ctx context.Context, hub client.Reader, reader evidence.Reader, pb *configv1alpha1.Playbook,
  	inv *triagev1alpha1.Investigation) (Selection, error)
  ```
- A case is picked when one of its results matches the selector. Its other results are read by the labels of its
  playbook, subject and finding, never by the subject alone, so that a case keeps all its counts and no other finding's
  results are read.
- It exports `ReadCase`, which adds a case's results to its groups, `ConditionError`, for conditions that don't compile
  or fail, which an edit of the Investigation or its playbook mends, and `SelectorError`, for a selector that doesn't
  parse.

- [ ] **Step 1: Move `select_test.go`'s tests** to the new package and see them pass unchanged.
- [ ] **Step 2: Write the failing tests**
  - `TestTheSameCasesAsWithTheCondition`: a fixture of three vulnerabilities; the selector of one and the condition
    `case.finding.vulnerabilityID == "…"` pick the same cases with the same counts.
  - `TestALabelOnSomeOfACasesResults`: the needs-action label on one of three workloads picks the case, with
    `resources: 3`.
  - `TestASelectorReadsNoOtherResults`: a client that counts lists sees only the selector's and the subjects' labels.
- [ ] **Step 3: Run them and see them fail:** `go test ./internal/agent/selection/`
- [ ] **Step 4: Implement,** and `pass` calls `selection.Select`
- [ ] **Step 5: Run them, and `./internal/controller/hub/triage/`, and see them pass**
- [ ] **Step 6: Commit**: `refactor: pick an Investigation's cases in a package of their own`, then
  `feat: read only the results that an Investigation's selector picks`

### Task 10: The queue's order from the waiting cases

**Files:**
- Modify: `internal/controller/hub/triage/handout.go` (`ordered`)
- Test: `internal/controller/hub/triage/assessment_test.go`

- [ ] **Step 1: Write the failing test** `TestTheQueuesOrderReadsTheWaitingSubjectsAlone`: three waiting cases and one
  place; the order is as before, and the hub was asked for those subjects' results alone.
- [ ] **Step 2: Run it and see it fail**
- [ ] **Step 3: Implement:** `ordered` lists each waiting case's results by its subject's and playbook's labels.
- [ ] **Step 4: Run the package and see it pass**
- [ ] **Step 5: Commit** (`feat: order the queue from the waiting cases alone`)**, and open PR 3.**

## PR 4: signing in

### Task 11: A provider's tokens, checked with Kubernetes' own code

**Files:**
- Create: `internal/agent/identity/providers.go`
- Modify: `internal/agent/identity/identity.go` (`Verifier`)
- Test: `internal/agent/identity/providers_test.go`, with a stand-in provider in `identity_test.go`'s helpers

**Interfaces:**
- Produces:
  ```go
  // Providers checks the tokens of the issuers that an AuthenticationConfiguration names.
  type Providers struct{ … }
  // LoadProviders reads and validates the file, and refuses a claim mapping without a prefix for the name or the
  // groups.
  func LoadProviders(ctx context.Context, path string) (*Providers, error)
  // Authenticate checks a token whose issuer the file names; claimed is false for any other token.
  func (p *Providers) Authenticate(ctx context.Context, token string) (who Caller, claimed bool, err error)
  // Issuers returns the issuers' URLs, for the metadata.
  func (p *Providers) Issuers() []string
  func Verifier(c client.Client, audience string, p *Providers) auth.TokenVerifier
  ```
- `LoadProviders` decodes with `k8s.io/apiserver/pkg/apis/apiserver/install` and a strict codec, validates with
  `validation.ValidateAuthenticationConfiguration(authenticationcel.NewDefaultCompiler(), conf, nil)`, and makes one
  `oidc.New(ctx, oidc.Options{JWTAuthenticator: jwt, CAContentProvider: …})` for each `jwt` entry.
- A name or a group that starts with `system:` is refused. A token without a name is refused. A token whose issuer the
  file names goes to that entry alone; every other one to the TokenReview, as today.
- The stand-in provider is an `httptest` TLS server with discovery and a JWKS, which signs with `crypto/rsa`.

- [ ] **Step 1: Write the failing tests**
  - `TestAProvidersTokenSignsIn`: `idp:alice` with the group `idp:soc`, from the issuer `https://idp.example`.
  - `TestTokensThatAreRefused`: another issuer's key, another audience, an expired token, one without a name, a name
    `system:admin` from an expression.
  - `TestAFileWithoutAPrefixIsRefused`: username and groups each without a prefix.
  - `TestAServiceAccountsTokenStillWorks`: with the file loaded, a ServiceAccount's token goes to the TokenReview.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/agent/identity/ -run 'Provider|Refused|Prefix|ServiceAccountsToken'`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass**
- [ ] **Step 5: Commit**: `feat: let people sign in to vexplain-mcp at an identity provider`

### Task 12: The settings, and where a client signs in

**Files:**
- Modify: `cmd/mcp/main.go`, `internal/agent/mcpserver/server.go` (`Handler`)
- Modify: `config/mcp/ingress.yaml` (the metadata's path beside `/mcp`)
- Test: `internal/agent/mcpserver/signin_test.go`

**Interfaces:**
- Flags: `--authentication-config` (path; without it, ServiceAccounts alone), `--external-url` (required with the file:
  the URL of `/mcp` as people reach it), `--oauth-scopes` (comma-separated, `openid,profile`).
- `Handler(verify auth.TokenVerifier, metadata *Metadata) http.Handler`, with
  `type Metadata struct{ Resource string; Issuers, Scopes []string }`; nil serves no metadata.
- `GET /.well-known/oauth-protected-resource/mcp`, without a token:
  `{"resource": <external-url>, "authorization_servers": <issuers>, "scopes_supported": <scopes>, "bearer_methods_supported": ["header"]}`.
  A 401 of `/mcp` names it, through `auth.RequireBearerTokenOptions.ResourceMetadataURL`.

- [ ] **Step 1: Write the failing tests**
  - `TestACallWithoutATokenSaysWhereToSignIn`: 401, and `WWW-Authenticate` holds
    `resource_metadata="https://mcp.example/.well-known/oauth-protected-resource/mcp"`.
  - `TestTheMetadataNeedsNoToken`: the JSON above.
  - `TestTheFileNeedsTheExternalURL`: `main`'s check refuses one without the other.
- [ ] **Step 2: Run them and see them fail**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass**
- [ ] **Step 5: Commit**: `feat: tell a client where to sign in`

### Task 13: Sessions for clients of an older protocol

**Files:**
- Modify: `internal/agent/mcpserver/server.go` (`Handler`, `serverFor`, the tools' closures), `people.go` (`addPeople`)
- Test: `internal/agent/mcpserver/session_test.go`

**Interfaces:**
- `Handler` serves a request whose `Mcp-Protocol-Version` is `2026-07-28` or later with
  `mcp.NewStreamableHTTPHandler(…, &mcp.StreamableHTTPOptions{Stateless: true})`, and any other with a second handler
  that keeps sessions, idle for an hour at most. Which one serves doesn't depend on `--authentication-config`: every
  client of an older protocol gets a session.
- **Every tool takes the caller from its request,** with `auth.TokenInfoFromContext`, never from when its server was
  made. A session belongs to the caller who opened it.

- [ ] **Step 1: Write the failing tests**
  - `TestAnOlderClientGetsASession`: a client of `2025-06-18` gets `Mcp-Session-Id`, and its calls work.
  - `TestASessionChangesNoHands` (review focus 4): bob's token on alice's session is refused. Alice's renewed token
    without the group `idp:soc` is refused on her next call.
  - `TestASessionEndsAfterAnHourIdle`, with the fake clock where the library takes one, and else by its option.
- [ ] **Step 2: Run them and see them fail**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them, and the package, and see them pass**
- [ ] **Step 5: Commit** (`feat: keep a session for a client of an older protocol`)**, and open PR 4.**

## PR 5: writing in a person's name

### Task 14: The right to act for people, the roles, and the author

**Files:**
- Create: `config/components/mcp-acts-for-people/kustomization.yaml` (`kind: Component`), `clusterrole.yaml` (section
  6.1's ClusterRole, as it is there), `clusterrolebinding.yaml` (to the ServiceAccount of `vexplain-mcp`)
- Create: `config/mcp/people-roles.yaml` (`soc-investigator`: create, patch, get, list and watch `investigations`;
  `soc-decider`: create, delete, get, list and watch `verdicts`), `config/mcp/author.yaml` (section 6.4's policy and
  binding, named `author`, so that the prefix makes `vexplain-author`)
- Create: `config/mcp/kustomizeconfig.yaml`: a `nameReference` from kind `MutatingAdmissionPolicy` of
  `admissionregistration.k8s.io` to `spec/policyName` of `MutatingAdmissionPolicyBinding`, named in `configurations` of
  each kustomization that sets a `namePrefix` over `config/mcp`
- Modify: `config/mcp/kustomization.yaml`, `internal/setup/install_test.go`
- Test: `internal/setup/install_test.go`, `internal/setup/actsforpeople_test.go` (new, against a real API server)

- [ ] **Step 1: Write the failing tests**
  - `TestEveryHubInstallBindsTheAuthorPolicy`: in the rendered `config/hub` and `config/default`, one
    MutatingAdmissionPolicy and one binding, whose `policyName` is the policy's name. It fails without the
    `nameReference`, as kustomize 5.8 leaves the name.
  - `TestNoRoleOfVexplainMCPWritesTriageKinds`: no rule of the roles of `vexplain-mcp`, with the component's in, grants
    create, update, patch or delete on `investigations` or `verdicts`.
  - `TestTheComponentActsForPeopleAlone` (`testenv.StartAPIServer`, RBAC on): with the component and the roles, alice in
    `idp:soc` creates and patches an Investigation in `soc` and creates and deletes a Verdict, each as a dry run
    and for real, through `vexplain-mcp`'s account. Refused: another namespace, deleting an Investigation, patching a
    Verdict, reading anything as alice, the group `system:masters`, a ServiceAccount named with groups, and a request
    that names nobody. A ServiceAccount with the role may.
  - `TestTheAuthorIsWhoWrote`: a forged annotation is overwritten; an edit of a Verdict's spec makes the editor its
    author, one of its labels doesn't; an object from before the policy reads `unknown`.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/setup/ -run 'AuthorPolicy|WritesTriageKinds|ActsForPeople|Author'`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass,** then once more on Kubernetes 1.36:
  `KUBEBUILDER_ASSETS=$(bin/setup-envtest use 1.36.x -p path) go test ./internal/setup/ -run 'ActsForPeople|Author'`
- [ ] **Step 5: Commit**: `feat: let vexplain-mcp act for people, and record who wrote`

### Task 15: The question

**Files:**
- Create: `internal/agent/ask/ask.go`, `internal/agent/mcpserver/asking.go`
- Modify: `internal/agent/mcpserver/people.go` (`personTool`: a tool can take the whole request)
- Test: `internal/agent/ask/ask_test.go`, `internal/agent/mcpserver/asking_test.go`

**Interfaces:**
- Produces, in `ask`:
  ```go
  // Question is what a person is asked: three lines, and what a yes is bound to besides them, such as the cases, their
  // attempts and the numbers that the lines show.
  type Question struct{ Lines [3]string; About []byte }
  // Asker signs a question's state with a key of its process, and remembers for ten minutes what each yes led to.
  // Serially runs f while no other f of the Asker runs, so that a caller reads the question, checks the answer and
  // writes without another write between.
  func NewAsker(clk clock.PassiveClock) *Asker
  func (a *Asker) State(who identity.Caller, tool string, q Question) string
  // Check returns ErrChanged when q isn't what was asked, and ErrRefused for a state that is forged, older than ten
  // minutes, another person's or another tool's.
  func (a *Asker) Check(state string, who identity.Caller, tool string, q Question) error
  // Spent returns what the yes of state led to, and whether it was spent.
  func (a *Asker) Spent(state string) (answer any, spent bool)
  func (a *Asker) Spend(state string, answer any)
  func (a *Asker) Serially(f func())
  ```
  The state is signed over the three lines and `About`, the person with their groups, and the tool.
- Produces, in `mcpserver`:
  ```go
  // asking asks the person the question, unless the request answers it, and then writes. Before every question, the
  // first and each one asked again, it tries the write with try, so that nobody is asked about what can't be written.
  // A client that can't ask gets the tried manifest and its command, and nothing is written.
  func (s *Server) asking(ctx context.Context, request *mcp.CallToolRequest, who identity.Caller, tool string,
  	question func(context.Context) (ask.Question, error), try func(context.Context) (attempt, error),
  	write func(context.Context) (any, error)) (*mcp.CallToolResult, error)
  ```
- It returns `CallToolResult{RequestState, InputRequests: {"confirm": ElicitParams{Message: three lines}}}`; the answer
  is in `request.Params.InputResponses["confirm"]`. A client can't ask when its capabilities lack elicitation.
- The question is read again under `Serially`, with `Check`, so that what one write changes is seen by the next.
- Declined or closed: nothing is written, and the answer says not to ask again by itself. A no is spent for ten minutes
  as a yes is, and so is a write that failed: a transient failure needs a new question.

- [ ] **Step 1: Write the failing tests**
  - `ask_test.go`: a state checks for its person, tool and question; another `About`, another person, another tool, a
    changed byte and eleven minutes are refused; a new process's `Asker` refuses an old state.
  - `TestAYesWritesOnce` (review focus 3): the same answer twice writes once and answers the same; also when the write
    changed what `About` holds.
  - `TestDeclinedAndClosedWriteNothing`.
  - `TestAClientThatCantAskGetsTheManifest`: no write, the manifest and `kubectl create -f -`.
  - `TestAnOlderClientIsAskedToo`: a client of `2025-06-18` gets `elicitation/create` and its yes writes.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/agent/ask/ ./internal/agent/mcpserver/ -run 'Ask|Yes|Declined|CantAsk|OlderClientIsAsked'`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass**
- [ ] **Step 5: Commit**: `feat: ask the person in their client before a write`

### Task 16: Starting, following and stopping an Investigation

**Files:**
- Create: `internal/agent/mcpserver/investigations.go`
- Modify: `internal/agent/identity/identity.go`, `cmd/mcp/main.go` (`--investigation-namespace`, the rest config for
  writing)
- Test: `internal/agent/mcpserver/investigations_test.go`, against the envtest API server of `people_test.go`

**Interfaces:**
- Produces, in `identity`: `func Impersonating(cfg *rest.Config, who Caller) *rest.Config`: the person with their
  groups, or a ServiceAccount (`system:serviceaccount:…`) by its name alone.
- `start_investigation{value | needsAction: "Immediate", playbook, note, maxCases, namespace}`: `note` at most 500
  characters, `maxCases` 50 by default, the namespace `--investigation-namespace` unless the call names one. It writes
  one Investigation for each playbook in which the lookup found the value, with `trigger: Once` and the selector of the
  field that found it. It counts with `selection.Select`, and asks: the open cases that go to the model, those already
  settled or decided, and the mean tokens of the playbook's judged Assessments with usage; its third line is the start
  of the note, or `Note for the agent: none.` Where the profile's runner is `Interactive`, it says that people's agents
  take them (PR 7). A dry run comes first.
- A call without a namespace, where `--investigation-namespace` is empty (its default), is refused, with the reason.
  The question's counts are read live, and include the Investigations in the namespace that are alike, so that every
  write changes what it shows.
- **The rights it asks,** besides the person's: `start_investigation` also needs the reads of `find_cases` and `list` on
  `investigations` in the namespace; `stop_investigation` needs `get`. An API server's refusal is worded in
  `vexplain-mcp`'s own words, and its text goes to the log.
- Nothing open: no write, and the answer is the lookup.
- `get_investigation{namespace, name}`: its status and its Assessments in short rows.
- `stop_investigation{namespace, name}`: asks, then patches `state: Disabled`.
- Without the component, the dry run is refused for impersonation: the tool returns the manifest and says why.

- [ ] **Step 1: Write the failing tests**
  - `TestStartAnInvestigationAsTheAnalyst`: after the yes, the Investigation is in `soc` with
    `triage.vexplain.bedag.ch/author: idp:alice`, and the API server's audit names `vexplain-mcp` beside her.
  - `TestTheQuestionCountsWhatTheHubWouldPick`: the numbers of the fixture, and the mean tokens.
  - `TestNothingOpenStartsNothing`, `TestANoteOfMoreThan500CharactersIsRefused`.
  - `TestWithoutTheComponentComesTheManifest`, `TestSomebodyWithoutTheRoleIsNotAsked`.
  - `TestStopAnInvestigation`.
- [ ] **Step 2: Run them and see them fail**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass**
- [ ] **Step 5: Commit**: `feat: start and stop Investigations in a person's name`

### Task 17: The guide for admins, and writing on kind

**Files:**
- Modify: `docs/triage.md`: "Let analysts sign in" (the file, the provider's client with PKCE and `offline_access`, the
  redirect, the entry to share) and "Let `vexplain-mcp` act for people" (the component, the roles, the warnings of the
  design's section 9 come with PR 7)
- Modify: `README.md` (Kubernetes 1.36 for the hub), `test/e2e/kind-config.yaml` (a node image of Kubernetes 1.36 or
  later, where kind's default is older)
- Modify: `test/e2e/triage/main.go` (a stand-in provider: discovery, JWKS, and a token for a name and groups on
  request), `test/e2e/config/triage/` (the sign-in file and the component), `test/e2e/triage_test.go`

- [ ] **Step 1: Write the e2e check:** an MCP client of the library, signed in as `idp:alice` through the stand-in,
  answers yes to `start_investigation` for the suite's vulnerability. The Investigation names her as author, and its
  cases are judged by the scripted model.
- [ ] **Step 2: Run it,** as in task 7. Expected: every spec passes.
- [ ] **Step 3: Commit** (`docs: let analysts sign in and investigate from their client`)**, and open PR 5.**

## PR 6: deciding

### Task 18: `record_verdict`

**Files:**
- Create: `internal/agent/mcpserver/verdicts.go`
- Modify: `api/triage/v1alpha1/verdict_types.go` (or `names.go`): `func Caution(o Outcome) int`, moved from
  `internal/controller/hub/triage/inforce.go`, which uses it
- Test: `internal/agent/mcpserver/verdicts_test.go`

**Interfaces:**
- `record_verdict{value, playbook, proposal | assessments, outcome, reason, later}`: `reason` 1 to 1,024 characters, at
  most 100 cases. The cases are those of one proposal; a mix is refused with the proposals named.
- **Its selector:** `triage.vexplain.bedag.ch/outcome: <proposal>`, and `triage.vexplain.bedag.ch/case in (…)`; with
  `later`, the playbook's label and the finding's labels instead of the cases. Its name is generated from the value.
- **Its question:**
  - first line: `Confirm the agent's <proposal>` or `Overrule the agent's <proposal> with <outcome>`,
    `for N cases of <value> on W workloads, in the name of <who>`, and
    `and every later one that the agent proposes as <proposal>` with `later`;
  - second line, the gravest first: the workloads that a rule fails today and the decision takes along, those whose rule
    ranks after the playbook's triage rule (the rule whose inputs read `ch.bedag.vexplain.triage.v1alpha1`); the
    workloads that leave the list of what needs action, for a pass or a skip; the cases that a more cautious Verdict
    keeps, by `Caution`;
  - third line: the reason.
- `About` holds the cases, their attempts and the numbers of the lines.
- A rule's own findings, which no Assessment reaches, are refused with the rule's name.

- [ ] **Step 1: Write the failing tests**
  - `TestConfirmThreeCases`: section 3's example; the Verdict selects those three by name and proposal.
  - `TestARuleFailIsTakenAlong`: 1 of 5 workloads failed by a rule after the triage rule is in the second line; one
    before it isn't.
  - `TestLaterOnesWhenAsked`, `TestAMixIsRefused`, `TestAMoreCautiousVerdictKeepsSome`, `TestARulesFindingIsRefused`.
  - `TestAnotherCaseBehindTheSameNumberAsksAgain`: a case that replaces another between the question and the yes.
- [ ] **Step 2: Run them and see them fail**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them, and `./internal/controller/hub/triage/`, and see them pass**
- [ ] **Step 5: Commit**: `feat: record a Verdict in a person's name`

### Task 19: Taking a decision back, and listing them

**Files:**
- Modify: `internal/agent/mcpserver/verdicts.go`, `people.go` (`listVerdicts`)
- Modify: `docs/triage.md` ("Decide with a Verdict": from a client), `test/e2e/triage_test.go`
- Test: `internal/agent/mcpserver/verdicts_test.go`

**Interfaces:**
- `withdraw_verdict{name}`: asks with its author, and how many cases then count as the agent's fail, as another
  Verdict's, or wait again; then deletes.
- `list_verdicts` gives each with `author`, what it covers, and its message, quoted.

- [ ] **Step 1: Write the failing tests** `TestWithdrawAColleaguesVerdict` and `TestListVerdictsNamesTheirAuthors`
- [ ] **Step 2: Run them and see them fail**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass**
- [ ] **Step 5: The e2e check:** alice confirms the scripted model's Pass, the report shows the pass, and she takes it
  back. Run it as in task 7.
- [ ] **Step 6: Commit** (`feat: take a Verdict back in a person's name`)**, and open PR 6.**

## PR 7: cases for a person's own agent

### Task 20: The runner type, `takenBy`, and the entry `Start`

**Files:**
- Modify: `api/config/v1alpha1/agentprofile_types.go` (`RunnerInteractive = "Interactive"` in the enum; the rule of
  `AgentRunner` also refuses `builtin` and `external` for it; `maxConcurrentCases` says that for `Interactive` it is
  each person's), `api/triage/v1alpha1/assessment_types.go` (`AssessmentStatus.TakenBy *string`,
  `json:"takenBy,omitempty"`, 1 to 253 characters), `api/fleet/v1alpha1/ledgerentry_types.go`
  (`LedgerEntryStart = "Start"`, `LabelStart = "fleet.vexplain.bedag.ch/start"`, set by `DerivedLabels` for it), then
  `make manifests generate`
- Modify: `internal/agent/ledger/ledger.go` (`Submission.Returned bool`, `json:"returned,omitempty"`), `memory.go`,
  `api/api.go`, `ledgertest`
- Modify: `internal/agent/profile/effective.go` (`Load` takes `Interactive` without a model)
- Test: the API tests of the three kinds, `internal/agent/ledger/ledgertest`, `internal/agent/profile/effective_test.go`

**Interfaces:**
- Produces, in `ledger`:
  ```go
  // ErrTaken says that the run has its first entry already.
  var ErrTaken = errors.New("the run has its first entry")
  // Begin writes e as the run's first entry, or returns ErrTaken.
  Begin(ctx context.Context, assessment string, attempt int32, e Entry) (Entry, error)
  ```
  The hub's ledger creates `LedgerEntryName(assessment, attempt, 1)`; `AlreadyExists` is `ErrTaken`.

- [ ] **Step 1: Write the failing tests**
  - `ledgertest`: `Begin` twice at once, from two goroutines: one entry, and one `ErrTaken`. `Begin` after `Append` is
    `ErrTaken`.
  - API: `type: Interactive` with `builtin` is refused; without settings taken. `takenBy` round-trips.
  - `TestAnInteractiveProfileIsReadyWithoutAModel`.
- [ ] **Step 2: Run them and see them fail**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass**
- [ ] **Step 5: Commit**: `feat: a runner type for people's own agents, and a run's first entry`

### Task 21: The controller hands a taken case to its person

**Files:**
- Modify: `collectors/triage`, where it words a queued or running case: a waiting case of an `Interactive` profile reads
  that it waits for a person's agent
- Modify: `internal/controller/hub/triage/handout.go` (`dispatch`), `outcome.go` (`check`, the watch of `submissions`,
  which also watches `LabelStart`), `investigation.go` (`plan`, `withdraw`), `assessment.go`
- Test: `internal/controller/hub/triage/people_test.go` (new, in the controller's envtest suite)

**Interfaces:**
- **A waiting case of an `Interactive` profile** is sent to nobody; its `Ready` message reads
  `Waits for a person's agent.`
- **A `Start` entry** of an attempt after the case's `status.attempt`, younger than a minute, hands the case to the
  person that it names, while that person has fewer than `maxConcurrentCases` running: `attempt`, `startTime`, the
  reason `Running`, `takenBy`. A person's place is a case of that profile that is `Running`, holds the ledger's
  finalizer, and whose `takenBy` is the person. Otherwise it counts for nothing. The controller and
  `take_case` read the Starts through one function, `ledger.Starts`, which gives the next free run and the person of a
  young Start.
- **Back into the queue, without a failure:** a submission with `returned`, and the time limit; `takenBy` is cleared.
- **The end of waiting:** a queued case of such a profile that is no longer open, with none of its results a warn any
  more, is withdrawn when its Investigation is next looked at. So an outage of the findings collector withdraws nothing.
  A submission already in the ledger at the deadline is recorded.

- [ ] **Step 1: Write the failing tests**
  - `TestAStartHandsTheCaseToItsPerson`, `TestAnOldStartCountsForNothing`.
  - `TestEachPersonHasPlacesOfTheirOwn`: alice's two places full; bob's `Start` is handed out, alice's third isn't.
  - `TestAReturnedCaseWaitsAgainWithoutAFailure`, `TestTheTimeLimitIsNoFailure`.
  - `TestASettledCaseLeavesTheQueue`: with and without an earlier Assessment, which stays as it was.
  - `TestTheAgentsSwitchStopsPeoplesRuns`.
- [ ] **Step 2: Run them and see them fail:**
  `go test ./internal/controller/hub/triage/ -run 'Start|Places|Returned|TimeLimit|Settled|Switch'`
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run the package and see it pass**
- [ ] **Step 5: Commit**: `feat: hand a case to the person whose agent took it`

### Task 22: `take_case` and `return_case`

**Files:**
- Create: `internal/agent/mcpserver/take.go`
- Modify: `internal/agent/mcpserver/gate.go` (step 5: for `Interactive`, the caller is `status.takenBy`, and both rights
  are asked again), `server.go` (`serverFor`: a person gets the case tools beside their own), `submit.go` (a person's
  submission has no usage and no model)
- Test: `internal/agent/mcpserver/take_test.go`

**Interfaces:**
- `take_case{investigation: {namespace, name} | assessment}`: the next waiting case in the hub's order, or the one
  named. It needs create on `investigations` in that namespace and list on `hubevidences`, and the case's evidence.
  **The next attempt** is the one after the last that the Assessment or the ledger knows. A case whose last attempt has
  only a `Start` younger than a minute is taken. It writes the `Start` with `ledger.Begin`, with the person and the
  client's name from its handshake, and waits up to a minute for the hand-out. It answers with the handle and what
  `get_case` gives.
- A person who asks again gets the case that they hold, while its run holds only `take_case` and `get_case` entries.
  A case that another person's agent is taking, or whose evidence can't be handed over now, is passed over.
- It passes over a case whose last run that person gave back, unless they name it. A person without a free place is told
  which cases they have.
- `return_case{handle}`: ends the run with `Submission{Returned: true}`. A case given back loses its earlier run from
  the Assessment's status; the ledger keeps it.
- Errors that the tools forward are quoted for a person. The refusal of the named form leaves out the namespace.
- `find_cases` without a value says how many cases wait for a person's agent.
- `take_case` and `return_case` are offered only while an AgentProfile of type `Interactive` exists, as the case tools
  for a person are.

- [ ] **Step 1: Write the failing tests**
  - `TestTwoAgentsTakeOneCase`: at once, and one a moment later: one gets it, the other the next one.
  - `TestAPersonWithoutTheEvidenceRightTakesNothing`; `TestACallForAnotherPersonsCaseIsRefused`.
  - `TestARightLostInTheMiddle` (review focus 5): alice's group goes; her next `query_evidence` is refused.
  - `TestAReturnedCaseIsPassedOverByTheSamePerson`, `TestNoPlaceLeftNamesTheCases`.
  - `TestAPersonsSubmissionHasNoUsage`, `TestASlowControllerCountsForNothing`.
- [ ] **Step 2: Run them and see them fail**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run them and see them pass**
- [ ] **Step 5: Commit**: `feat: let a person's agent take a case, and give it back`

### Task 23: The guide, and a person's agent on kind

**Files:**
- Modify: `docs/triage.md` ("Work cases with your own agent", and for admins the three warnings of the design's section
  9), `docs/design/triage-plane.md` only where the build differs
- Modify: `test/e2e/config/triage/triage.yaml` (a profile `e2e-people` of type `Interactive`, and a playbook for it),
  `test/e2e/triage_test.go`

- [ ] **Step 1: Write the e2e check:** alice's MCP client starts an Investigation of the people's playbook, takes its
  case, reads its evidence, gives it back, takes it again by its name, and submits a Pass. Then she confirms it with
  `record_verdict`, and the report shows the pass.
- [ ] **Step 2: Run it,** as in task 7. Expected: every spec passes.
- [ ] **Step 3: Commit** (`docs: work cases with your own agent`)**, and open PR 7.**
