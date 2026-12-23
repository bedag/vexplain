# The bound on a list: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** no list takes vexplain's API servers past their memory: every answer ends at a bound that an admin can set,
a list without a limit that needs more is refused with 410, a read waits for room rather than getting 429 at once, and
vexplain's own clients page every list, so that Grafana's panels can list results with each person's token.

**Architecture:** six pull requests, stacked on `main`, each useful and green alone. The first
brings the documents. The second has vexplain's own clients page every list of the hub's kinds, so that nothing of
vexplain's meets the bound. The third ends every answer at `--max-list-bytes`, in the storage and in the rows, and
refuses with 410 a list without a limit that needs more. The fourth lets a read wait for room, as long as
`--inflight-wait`. The fifth lets `dashboard-reader` list results. The sixth adds the tool that fills a hub with results
shaped like a fleet's, to measure on kind.

**Tech stack:** Go, `k8s.io/apiserver` and client-go v0.37, controller-runtime, `golang.org/x/sync/semaphore`, envtest,
Ginkgo for e2e on kind. No new dependency.

**Spec:**
- [the bound on a list](../design/list-bound.md), approved on 2026-12-22, and decision
  [0043](../decisions/0043-an-answer-holds-one-page.md);
- what it changes: the [data plane](../design/data-plane.md), section 8.1, and the
  [fleet view](../design/fleet-view.md), sections 3.6 and 5.2.

## The pull requests

| # | Branch | What it brings | What it costs at an upgrade |
|---|---|---|---|
| 1 | `docs/list-bound-design` | The design, record 0043 and this plan | Nothing |
| 2 | `feat/list-bound-pages` | vexplain's lists of ledger entries and heartbeats read in pages, as its other lists do | Nothing |
| 3 | `feat/list-bound` | Every answer to a list ends at `--max-list-bytes`, 4 MiB by default; a list without a limit that needs more gets 410, the rows' too | A script or k9s that lists a large kind without a limit gets 410 and has to page. The rows answer 410 where they answered 400. The store reads 4 MiB at a time, for a list and a watch's state, where it read 32 MiB |
| 4 | `feat/list-bound-wait` | A read beyond `--max-requests-inflight` waits for room, up to `--inflight-wait`, 5 seconds by default | A burst of reads waits rather than getting 429 at once. Discovery and health checks no longer count among the reads. Large writes take their wait from `--inflight-wait` too |
| 5 | `feat/list-bound-dashboard-reader` | `dashboard-reader` lists results, and neither gets nor watches them | Whoever a site bound the role to reads every result of the fleet |
| 6 | `feat/list-bound-seed` | `hack/seed`, which fills a hub with results from a dump on disk, every name invented, and `hack/list-bound`, which runs the hub's API server alone on kind | Nothing |

- **The pull requests come in their order,** each branched from the one before, which is its base until that one is
  merged; PR 1's base is `main`, which holds the casework's stack (bedag/vexplain#25 to #50) since 2026-12-23. The
  owner merges the whole stack at the end. PR 6 needs none of the others, and may go anywhere.
- **PR 2 goes before PR 3,** so that no list of vexplain's own meets the bound, and PR 5 after PR 3, since the role is
  safe only once the bound holds.
- **The dashboards' build rebases on this stack:** both change `config/apiserver/hub/roles.yaml`, and the dashboards
  rely on the 410 and on the role.
- **The draft's code is reused where it is final,** from the branch `docs/list-bound`, which also holds the draft's
  sample and is never merged or pushed: its commits a49cbbc3 and d9489222 (the pages) and ce5cb599 (`hack/seed`) as
  they are, and the role as its final diff; 7cc91bfb (the bound) and bac91766 (the wait), which hold the bound, the
  wait and the rows' status as constants, are changed as tasks 4 to 6 say.

## Where the plan is more exact than the approved design

- **The documents are a pull request of their own,** the first of the stack, made from the documents of
  `docs/list-bound` alone.
- **The 410's message names the bound as it is set:** `4 MiB` when it is a whole number of MiB, else `3000000 bytes`.
- **The rows' message stays as it is,** and only its status changes. A bad continue token of the rows stays 400.
- **`--max-list-bytes` reaches the storage through `storage.RESTOptionsGetter.MaxListBytes`,** and the rows through
  `rows.Options.MaxAnswerBytes`. The rows' follower keeps its own pages of 32 MiB of the store, which answer nobody.
- **The wait is a parameter of both budgets,** not a variable of the package: the tests pass 50 milliseconds.
- **A member of `system:masters` passes both budgets when they are full,** as the generic server's filter of requests
  in flight lets that group pass its bounds on reads and on writes: it is a super-admin or the server's own loopback
  client. It takes room when there is some, and neither waits nor gets 429. The design doesn't name the group; the read
  budget keeps what the generic filter gave it, and the budget of large writes, which counted it until now, follows.
- **The installs set neither new flag:** the defaults are what the design measured at the installs' memory.
- **What the design leaves to the builder stays as it is:** the guard of the manager's informers (`fleetclient.InPages`,
  `fleetclient.NoWatchList`) stays, and the memory of reads and large writes together isn't measured here.

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or pull
  requests. Descriptions are short, with the upgrade's cost of the table above.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit.
- `make test-e2e` runs at the last task of PRs 3 and 4, on kind clusters of its own:
  `make test-e2e KIND_CLUSTER=list-bound-e2e E2E_KUBECONFIG=bin/list-bound-e2e.kubeconfig`, then
  `make cleanup-test-e2e` with the same variables. Never while another session's suite runs: they share the registry on
  `127.0.0.1:5001`. No real model calls: the suite has its scripted model.
- kind only, with a kubeconfig of its own; never another cluster.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data: fixtures use `cluster-a`, `team-a` and `artifacts.example`. `hack/seed` reads a dump's path at run
  time and invents every name; no dump, and no figure of a real platform, goes into a commit.
- Exact names and values, copied from the spec:
  - `--max-list-bytes`, an `int64` of bytes, `4194304` by default, above 0; one bound for every kind's answers and the
    rows'; the rows keep their 10,000 rows;
  - `--inflight-wait`, a `time.Duration`, `5s` by default, 0 or more; 0 answers 429 at once;
  - above the bound, `apierrors.NewResourceExpired`: `410 Expired`;
  - the help of both flags, word for word as the design's sections 4.5 and 4.6 print it;
  - the storage's message: `the list of <resource> is more than one answer holds, <bound>: ask for pages with limit,
    as kubectl does by itself, or choose fewer with a label selector`.

## Review focus

1. **A bound that isn't a whole number of MiB,** such as `--max-list-bytes=3000000`: the 410 names `3000000 bytes`,
   not a rounded MiB. Task 4, `TestTheRefusalNamesTheBoundAsSet`.
2. **A selection that fits, in a kind that doesn't,** such as the results of one label among many larger ones: it comes
   whole, since the store counts only what the selector takes. Task 4, `TestASelectionThatFitsComesWholeAmongMore`.
3. **One object larger than the bound:** whole when it is all that a list without a limit holds, 410 with a second one,
   and one to a page when paged. Task 4, `TestAnObjectLargerThanTheBoundComesAlone`.
4. **A read whose client leaves while it waits:** it takes no room, and the next read runs at once. Task 6,
   `TestAReadWhoseClientLeavesWhileItWaitsTakesNoRoom`.
5. **A watch's state of more than the bound** (`sendInitialEvents`): every object and the closing bookmark, never a
   410. Task 4, `TestAWatchsStateOfMoreThanTheBoundComesWhole`.

## The files

| File | What changes |
|---|---|
| `docs/design/list-bound.md`, `docs/decisions/0043-…`, this plan; one line each in `docs/decisions/README.md`, `docs/design/architecture.md`, `AGENTS.md`; the bound's bullet in `docs/design/data-plane.md` | PR 1 |
| `internal/fleetclient/fleetclient.go`, `internal/apitest/paged.go`, `internal/agent/ledger/api/api.go`, `internal/controller/hub/triage/assessment.go`, `internal/controller/hub/heartbeats/heartbeats.go`, `internal/controller/hub/config/spoke_controller.go`, and the suites that run on `apitest.Paged` | PR 2 |
| `internal/apiserver/storage/storage.go`, `internal/apiserver/fleet/rows/{rows,rest,list}.go`, `internal/apiserver/server/server.go`; the fleet view's section 3.6, `docs/fleet-view.md` | PR 3 |
| `internal/apiserver/server/budget.go`, `server.go` | PR 4 |
| `config/apiserver/hub/roles.yaml`, `internal/setup/install_test.go`; the fleet view's section 5.2, `docs/fleet-view.md` | PR 5 |
| `hack/seed/`, `hack/list-bound/` | PR 6 |

---

## PR 1: the documents

### Task 1: The design, record 0043 and this plan, on the stack

**Files:**
- Create: `docs/design/list-bound.md`, `docs/decisions/0043-an-answer-holds-one-page.md`,
  `docs/plans/2026-12-22-list-bound.md`
- Modify: `docs/decisions/README.md`, `docs/design/architecture.md`, `AGENTS.md`, `docs/design/data-plane.md`

- [ ] **Step 1: Make the branch and bring the documents.** The fleet view's documents stay out: PRs 3 and 5 change
  them.

  ```bash
  git switch -c docs/list-bound-design origin/main
  git diff a5edfff5 docs/list-bound -- docs/design/list-bound.md docs/decisions/0043-an-answer-holds-one-page.md \
    docs/plans/2026-12-22-list-bound.md docs/decisions/README.md docs/design/architecture.md AGENTS.md \
    docs/design/data-plane.md | git apply -3
  ```

- [ ] **Step 2: Check what it brings.** Run: `git diff --stat origin/main`. Expected: the seven files above,
  and in the four shared ones only the lines of the bound (`git diff origin/main -- AGENTS.md
  docs/decisions/README.md docs/design/architecture.md docs/design/data-plane.md`).
- [ ] **Step 3: Commit** (`docs: the bound on a list (0043), and its plan`)**, and open PR 1** onto
  `main`.

## PR 2: vexplain's own lists page

### Task 2: The ledger's lists in pages, and a guard on every list of the hub's kinds

**Files:**
- Modify: `internal/fleetclient/fleetclient.go`, `internal/agent/ledger/api/api.go`,
  `internal/controller/hub/triage/assessment.go`, `internal/apitest/paged.go`
- Test: `internal/fleetclient/fleetclient_test.go`, `internal/agent/ledger/api/api_test.go`,
  `internal/agent/evidence/hub_test.go`

**Interfaces:**
- Produces, in `fleetclient`:
  ```go
  // List lists what opts select into list, in pages of PageSize, and answers whole.
  func List(ctx context.Context, r client.Reader, list client.ObjectList, opts ...client.ListOption) error
  ```
- `apitest.Paged` refuses every list without a limit of a kind of the `fleet` group, lists of metadata included,
  where it refused those of `ResultList` and `HubEvidenceList` alone.

- [ ] **Step 1: Bring the draft's commit.** `git switch -c feat/list-bound-pages docs/list-bound-design`, then
  `git cherry-pick a49cbbc3`. It conflicts in `fleetclient_test.go` alone, where both sides named the playbook's
  constant: keep the stack's `playbookName`, the stack's `TestListResultsUpToCutsWhereAskedTo` and the draft's
  `TestListReadsInPagesAndAnswersWhole`. Tried on 2026-12-22: the plan's other picks and diffs apply to the stack
  without a conflict, it builds, and the tests of every package they touch pass, the casework's included.
- [ ] **Step 2: Run the tests it brings,** `TestListReadsInPagesAndAnswersWhole` among them:
  `go test ./internal/fleetclient/ ./internal/agent/ledger/... ./internal/controller/hub/triage/
  ./internal/agent/evidence/`. Expected: PASS.
- [ ] **Step 3: Run `make test`.** Should a test's helper list a kind of the `fleet` group without a limit, it now
  fails under `apitest.Paged` (none did in the try): make the helper read with `fleetclient.List`, as the draft did for
  `TestStalenessAgreesWithTheEngine`. Expected: PASS.
- [ ] **Step 4: Commit** (`feat: read the hub's ledger entries in pages`).

### Task 3: The heartbeats' lists in pages

**Files:**
- Modify: `internal/controller/hub/heartbeats/heartbeats.go`, `internal/controller/hub/config/spoke_controller.go`,
  `internal/agent/evidence/hub.go` and `internal/fleetclient/fleetclient.go` (comments)
- Test: `internal/controller/hub/heartbeats/heartbeats_test.go`, `internal/controller/hub/config/suite_test.go`,
  `internal/controller/hub/workers/suite_test.go`, `internal/controller/hub/reports/run_test.go`

- [ ] **Step 1: Bring the draft's commit:** `git cherry-pick d9489222`, keeping the stack's changes in
  `internal/agent/evidence/hub.go`.
- [ ] **Step 2: See the guard bite.** Put the sweep's old list back for a moment (`r.List` of a
  `CollectorHeartbeatList` without `fleetclient.List` in `heartbeats.go`) and run
  `go test ./internal/controller/hub/heartbeats/`. Expected: four tests fail with `a list of … without a limit`. Undo.
- [ ] **Step 3: Run the suites:**
  `go test ./internal/controller/hub/heartbeats/ ./internal/controller/hub/config/ ./internal/controller/hub/workers/
  ./internal/controller/hub/reports/`. Expected: PASS.
- [ ] **Step 4: Commit** (`fix: read the hub's heartbeats in pages`)**, and open PR 2.**

## PR 3: the bound

### Task 4: The stored kinds end every answer at `--max-list-bytes`, and refuse a list without a limit that needs more

**Files:**
- Modify: `internal/apiserver/storage/storage.go`, `internal/apiserver/server/server.go`
- Test: `internal/apiserver/storage/storage_test.go`, `internal/apiserver/server/server_test.go`

**Interfaces:**
- In `storage`:
  ```go
  func New(s store.Store, resource schema.GroupResource, prefix string, codec runtime.Codec,
      maxObjectBytes, maxListBytes int64, newFunc, _ func() runtime.Object) *Storage
  type RESTOptionsGetter struct { /* as today, and */ MaxListBytes int64 }
  // tooLarge refuses a list without a limit that one page doesn't hold, with 410, naming the bound.
  func tooLarge(resource schema.GroupResource, bound int64) error
  ```
  The constant `pageBytes` goes: a page of the store, for a list and for a watch's state, ends at `maxListBytes`.
- In `server`: `Options.MaxListBytes int64`, `4 << 20` in `NewOptions`, the flag `--max-list-bytes`, refused by
  `Validate` unless above 0 (`--max-list-bytes must be above 0, not %d`), passed to `RESTOptionsGetter`.
- Produces for task 5: `Options.MaxListBytes`.

- [ ] **Step 1: Bring the draft's commit:** `git switch -c feat/list-bound feat/list-bound-pages`, then
  `git cherry-pick 7cc91bfb`. It brings the refusal with the bound as a constant, its storage test, and
  `TestAnInformerListsAgainInPagesWhenTheObjectsNoLongerFitInOneAnswer` with `noWatchList`.
- [ ] **Step 2: Write the failing tests,** in `storage_test.go`, each with a storage made by `storage.New` with the
  bound it names:
  - `TestTheRefusalNamesTheBoundAsSet`: a list without a limit of three records of 1 MiB under a bound of 3,000,000
    is refused with `IsResourceExpired` and a message holding `3000000 bytes`; under `2 << 20`, `2 MiB`.
  - `TestASelectionThatFitsComesWholeAmongMore`: ten records of 1 MiB labelled `a`, and two of 1 KiB labelled `b`;
    under a bound of 4 MiB, a list without a limit of `b` gives both, and of everything gets 410.
  - `TestAnObjectLargerThanTheBoundComesAlone`: under a bound of 1 MiB, one record of 2 MiB comes whole without a
    limit; with a second, the list without a limit gets 410, and pages of `limit=10` give one record each, then no
    `continue`.
  - `TestAWatchsStateOfMoreThanTheBoundComesWhole`: three records of 2 MiB under a bound of 4 MiB; a watch with
    `SendInitialEvents` true and `AllowWatchBookmarks` gets three Added events, then the bookmark that ends the state.
  - In `server_test.go`, `TestTheLimitsComeFromTheirFlags` asserts `o.MaxListBytes`: 1,048,576 with
    `--max-list-bytes=1048576`, 4,194,304 without the flag; and the test of `Validate` refuses `--max-list-bytes=0`.
- [ ] **Step 3: Run them and see them fail:** `go test ./internal/apiserver/storage/ ./internal/apiserver/server/`.
  Expected: compile errors on `storage.New`'s arguments and `MaxListBytes`.
- [ ] **Step 4: Implement.** The message's bound reads `<n> MiB` when `n` is a whole number of MiB, else `<n> bytes`.
  The help of `--max-list-bytes` is the design's, word for word. `AddFlags`' comment lists the new flag.
- [ ] **Step 5: Run the packages, and see them pass:**
  `go test ./internal/apiserver/storage/ ./internal/apiserver/server/`, the informer's test included.
- [ ] **Step 6: Commit** (`feat(apiserver): end every answer to a list at --max-list-bytes, and refuse a list without a
  limit that needs more`).

### Task 5: The rows end at the same bound, and answer 410 above it

**Files:**
- Modify: `internal/apiserver/fleet/rows/rows.go`, `rest.go`, `list.go`; `internal/apiserver/server/server.go`;
  `docs/design/fleet-view.md` (section 3.6), `docs/fleet-view.md` (section "Pages")
- Test: `internal/apiserver/fleet/rows/list_test.go`, and the rows' helper that makes `Rows`

**Interfaces:**
- Consumes: `server.Options.MaxListBytes` (task 4).
- In `rows`: `Options.MaxAnswerBytes int64`, the most bytes of text that the rows of one answer hold; `Rows` keeps it,
  and `rest.go`'s call of `answer` takes `bounds{rows: maxRows, bytes: int(...)}` from it. The constant
  `maxAnswerBytes` goes; the tests use a constant of their own, `4 << 20`.
- In `server`: `rows.New(s, rows.Options{…, MaxAnswerBytes: o.MaxListBytes})`.

- [ ] **Step 1: Write the failing tests:**
  - `TestAnAnswerIsWholeOrAnError` and `TestANegativeLimitIsNoLimit` expect `IsResourceExpired` where they expect
    `IsBadRequest`, with the message unchanged. `TestABadContinueTokenIsABadRequest` stays as it is.
  - `TestTheRowsTakeTheirBoundFromTheOptions`: rows made with `MaxAnswerBytes: 2048` answer a list without a limit of
    three rows of about 1 KiB with 410, and pages of `limit=10` that end before 2,048 bytes of text.
- [ ] **Step 2: Run them and see them fail:** `go test ./internal/apiserver/fleet/rows/`.
- [ ] **Step 3: Implement,** with `apierrors.NewResourceExpired` in `list.go` where it has `NewBadRequest` for the
  bound. In the documents: the fleet view's section 3.6 says that more than 10,000 rows or the bound is an error, 410,
  and that the bound in bytes is `--max-list-bytes`, 4 MiB of rows by default; `docs/fleet-view.md`'s section "Pages"
  says the same in a user's words.
- [ ] **Step 4: Run the package and the server's, and see them pass:**
  `go test ./internal/apiserver/fleet/rows/ ./internal/apiserver/server/`.
- [ ] **Step 5: Run the end-to-end suite** as the global constraints say. Expected: PASS.
- [ ] **Step 6: Commit** (`feat(apiserver): let the rows end at the same bound, and answer 410 above it`)**, and open
  PR 3.**

## PR 4: a read waits for room

### Task 6: A read beyond the reads in flight waits, as long as `--inflight-wait`, which large writes take too

**Files:**
- Modify: `internal/apiserver/server/budget.go`, `server.go`
- Test: `internal/apiserver/server/budget_test.go`, `server_test.go`

**Interfaces:**
- In `server`:
  ```go
  func writeBudget(next http.Handler, budget int64, wait time.Duration) http.Handler
  func readBudget(next http.Handler, budget int64, wait time.Duration) http.Handler
  // acquire takes n of room for req, waiting up to wait, and returns what gives it back, or nil once it has answered
  // 429 with Retry-After and why. A member of system:masters takes room if there is some, and passes at once without
  // if there is none.
  func acquire(w http.ResponseWriter, req *http.Request, room *semaphore.Weighted, n int64, wait time.Duration,
      why string) (release func())
  ```
  `acquire` finds the group as the generic filter does: among the groups of `genericapirequest.UserFrom`, since the
  budgets run after authentication, equal to `user.SystemPrivilegedGroup` of `k8s.io/apiserver/pkg/authentication/user`.
  Both budgets call it, so both let the group pass; one that passes without room gets a release that does nothing.
  The variable `budgetWait` goes. `Options.InflightWait time.Duration`, `5 * time.Second` in `NewOptions`, the flag
  `--inflight-wait`, refused by `Validate` below 0 (`--inflight-wait must be 0 or more, not %s`).
- The chain: `config.MaxRequestsInFlight = 0`, and
  `genericapiserver.DefaultBuildHandlerChain(readBudget(writeBudget(h, o.MaxMutatingBytesInFlight, o.InflightWait),
  int64(o.MaxRequestsInFlight), o.InflightWait), c)`. The rows' waiting lists stay half of `o.MaxRequestsInFlight`.

- [ ] **Step 1: Bring the draft's commit:** `git switch -c feat/list-bound-wait feat/list-bound`, then
  `git cherry-pick bac91766`. It brings `readBudget`, its tests and the chain, with the wait as a variable.
- [ ] **Step 2: Write the failing tests:**
  - The budget's tests pass `50 * time.Millisecond` as the wait, where they set `budgetWait`.
  - `TestAReadWhoseClientLeavesWhileItWaitsTakesNoRoom`: with a budget of 1 held by a read, a second read whose
    context ends while it waits returns, and once the first read ends, a third runs without waiting.
  - `TestAWaitOfZeroAnswers429AtOnce`: with a budget of 1 held and a wait of 0, a read gets 429 in under a second,
    and a large write likewise.
  - `TestAMemberOfSystemMastersPassesAFullBudgetAtOnce`: its requests carry a user of `user.SystemPrivilegedGroup`
    through `genericapirequest.WithUser`. With a read budget of 1 held and a wait of 5 seconds, such a list reaches
    the handler within `eventually`'s second, and both reads answer 200 once released; such a large write passes a
    held write budget likewise. With room, such a read takes it: in a budget of 1 with a wait of 0, while it runs,
    a read of another user gets 429.
  - `TestTheLimitsComeFromTheirFlags`: `config.MaxRequestsInFlight` is 0, `o.MaxRequestsInFlight` comes from its flag,
    and `--inflight-wait=2s` gives 2 seconds, 5 without the flag; the test of `Validate` refuses `--inflight-wait=-1s`.
- [ ] **Step 3: Run them and see them fail:** `go test ./internal/apiserver/server/`.
- [ ] **Step 4: Implement.** The help of `--inflight-wait` is the design's, word for word; the help of
  `--max-requests-inflight` and of `--max-mutating-bytes-inflight` says that one more waits up to `--inflight-wait`.
- [ ] **Step 5: Run the package, and see it pass,** `TestReadsBeyondTheBudgetWaitAndRunInTurn`,
  `TestAReadWithoutRoomGets429` and `TestWatchesWritesAndTheServersOwnPathsDontWait` among its tests.
- [ ] **Step 6: Run the end-to-end suite** as the global constraints say. Expected: PASS.
- [ ] **Step 7: Commit** (`feat(apiserver): let a read wait for room, as long as --inflight-wait`)**, and open PR 4.**

## PR 5: the role for dashboards lists results

### Task 7: `dashboard-reader` lists results, and nothing more of them

**Files:**
- Modify: `config/apiserver/hub/roles.yaml`, `docs/design/fleet-view.md` (section 5.2), `docs/fleet-view.md`
- Test: `internal/setup/install_test.go`

- [ ] **Step 1: Bring the role as the draft left it.** Its two commits, dadafe44 and fea189e0, build on documents
  that the stack doesn't hold, so take the branch's final diff of the four files instead:

  ```bash
  git switch -c feat/list-bound-dashboard-reader feat/list-bound-wait
  git diff a5edfff5 docs/list-bound -- config/apiserver/hub/roles.yaml internal/setup/install_test.go \
    docs/design/fleet-view.md docs/fleet-view.md | git apply -3
  ```

  Keep the stack's changes in `roles.yaml` and `install_test.go`, and task 5's in the two documents.
- [ ] **Step 2: Check the pin:** `internal/setup/install_test.go` pins `vexplain-hub-dashboard-reader` with the rule
  `{APIGroups: ["fleet.vexplain.bedag.ch"], Resources: ["results"], Verbs: ["list"]}` and nothing else on results.
  Run: `go test ./internal/setup/`. Expected: PASS.
- [ ] **Step 3: The documents:** `docs/fleet-view.md` says that the role lists the results too, which a panel asks by
  a label selector, and that a list without a limit of more than the bound, 4 MiB by default, is refused; the fleet
  view's section 5.2 says the same. Both come with the diff; write `4 MiB by default` where they say `4 MiB`.
- [ ] **Step 4: Commit** (`feat(rbac): let dashboard-reader list results, and nothing more of them`)**, and open PR 5.**

## PR 6: a hub filled like a fleet, on kind

### Task 8: `hack/seed` and `hack/list-bound`

**Files:**
- Create: `hack/seed/main.go`, `hack/seed/main_test.go`, `hack/list-bound/README.md`, `kustomization.yaml`,
  `namespace.yaml`

- [ ] **Step 1: Bring the draft's commit:** `git switch -c feat/list-bound-seed feat/list-bound-dashboard-reader`,
  then `git cherry-pick ce5cb599`.
- [ ] **Step 2: Check it against the stack:** `go test ./hack/seed/`, and `bin/kustomize build hack/list-bound`,
  whose output names the hub's API server and its flags as `config/apiserver/hub` does. Expected: PASS, and no error.
- [ ] **Step 3: Measure on kind,** with a cluster of its own of 3 to 4 GiB, as `hack/list-bound/README.md` says, with
  the dump's path in the main checkout's `.superpowers/`: a list of every result answers 410 in under a second, 16
  pages of `limit=100000` at once each end at 4 MiB with `continue`, and `kubectl get results` reads every result in
  pages. The PR's description gives the hub's own figures alone, rounded, as facts: times, memory peaks and the sizes
  of pages. It gives no count taken from the dump, such as of results, clusters, namespaces, workloads or images, and
  no figure that grows with it, such as the time of reading every result: those are a real platform's figures, and
  stay in the main checkout's `.superpowers/`. Delete the cluster afterwards.
- [ ] **Step 4: Commit** (`feat(hack): fill a hub with results shaped like a fleet's, and run its API server alone on
  kind`)**, and open PR 6.**
