# Finding packages by a part of their name: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** whoever knows only a part of a package's name finds it, with how many running images hold it and in how many
versions, and sees how many packages there are: in two of vexplain's dashboards and in kubectl, with their own rights.

**Architecture:** the hub's rows get three field selectors. `contains.<path>` and `resource.cluster!=` narrow the lists
that there are. `by=<path>` makes a row of each different value, counted in SQL over the tables that the rows' file
already has. A list that counts or searches takes a place of its own before it takes one of the server's reads. Then the
pages "What is in our images" and "Where a package is" use all three.

**Tech stack:** Go, SQLite through `modernc.org/sqlite`, `k8s.io/apiserver` v0.37, testify and `testing/synctest`;
Grafana dashboards of `schemaVersion` 41, tried with Grafana 13.3.3 and Infinity 4.1.9; the e2e suite with Ginkgo on
kind. No new dependency, kind, role, table or index.

**Spec:**
- [the fleet view](../design/fleet-view.md), sections 3.3 to 3.7, 6.2, 6.3, 9 (item 8) and 10, and
  [the SOC's dashboards](../design/dashboards.md), sections 3, 3.3, 3.7 and 4, approved by the owner on 2026-12-28;
- decision [0048](../decisions/0048-find-by-a-part-and-count.md).

## The pull requests

| # | Branch | What it brings | What it costs at an upgrade |
|---|---|---|---|
| 1 | `docs/package-search` | The design, decision 0048 and this plan | Nothing |
| 2 | `feat/search-by-a-part` | `contains.<path>`, `resource.cluster!=`, and the places of the lists that count or search | Nothing: the rows' file is made again, as with every new build of the hub |
| 3 | `feat/count-values` | `by=<path>` with its pages and kubectl's columns, the measured number of places, the guide | Nothing, as PR 2 |
| 4 | `feat/package-search-dashboards` | The two dashboards, their tests, the e2e spec, the admins' guide | The hub of PR 3 first: an older one refuses the new requests (400), and the panels show their red mark |

- **The pull requests come in their order,** each branched from the one before, which is its base until that one is
  merged. PR 2 is branched from `main` once PR 1 and
  [bedag/vexplain#77](https://github.com/bedag/vexplain/pull/77) are merged. The owner merges.
- **The code builds on #77.** With it, a list that waits for the rows needs one of its 8 places only once it has waited
  for a second, by default (`--rows-wait`), as the owner decided on 2026-12-28, and at once while the rows are being
  made. So waiting lists can hold every read for that second. The engine's reads then wait as long, and aren't refused.
  The number of the new places is measured beside this.
- **[bedag/vexplain#78](https://github.com/bedag/vexplain/pull/78),** still a draft, purges tests, those of
  `server_test.go` among them, and changes the Makefile, the CI and `servertest.go`. The tests and the make targets
  named here are those of `main` on 2026-12-28; whoever builds takes those that `main` then has.

## Where the plan is more exact than the design

- **The number of places follows `--max-requests-inflight`** **[call]**: three eighths of it, beside the half that may
  wait for the rows, each at least 1. There is no flag of its own. Task 8 measured 1, 2, 4 and 6 places at the install's
  16 reads, and chose 6.

  | `--max-requests-inflight` | Lists that wait for the rows | Lists that count or search | Reads that neither can take |
  |---|---|---|---|
  | 16, the hub's install | 8 | 6 | 2 |
  | 4 | 2 | 1 | 1 |
  | 3 | 1 | 1 | 1 |
  | 1 or 2 | 1 | 1 | none: such lists can take every read for a while |
  | 0, no bound | no bound | no bound | no bound |

  For the first second of its wait, a list that waits for the rows needs no place, so it can hold one of the reads in
  the last column too.

- **What takes such a place:** a list of `evidencerows` with `by`, or with `contains.<path>` and a part that isn't
  empty. A selector that Kubernetes' parser can't read takes none, so the hub refuses it with 400 as it does today, also
  while every place is taken.
- **One wait for both:** the place comes first and the read after it, within one `--inflight-wait`.
- **An empty part is dropped after its field was read,** so a misspelt field stays an error.
- **A part is looked for in what a value reads as:** a number as SQLite writes it, such as `9.8`, a boolean as `true` or
  `false`.
- **Several `by` stand in the order of their paths,** since Kubernetes' parser sorts a selector's terms. Rows with equal
  counts follow the JSON text of their values, one without a value first. A row without any value has no `data`.
- **A number counts as it is written,** so `1` and `1.0` would be two values. No built-in type writes one in two ways.
- **A row's name is the FNV-1a hash of its values,** 64 bits as 16 hex digits. `continue` holds the number of rows
  before the page and the sum of their hashes, which neither their order nor their counts change.
- **The dropdown can't escape what is typed:** Grafana has no format for it. A comma, an equals sign or a backslash
  inside a text makes the hub refuse the selector. Grafana then offers only to take the text as it is, with Enter, and
  the page finds that name, since the hidden variable escapes it. Nothing typed that way reads as "no name holds it".
- **The two entries that speak of what was typed begin with it.** `"zzz": no name holds it` puts it in quotes, so that a
  blank at its end can be seen. `lib … more names hold it` begins with the text itself: where it stands is Grafana's to
  say, which sorts the entries by how well they match.
- **Infinity's expressions are pinned, not run, by the repository's tests** **[call]**, as those that there are. They
  stand here word for word as they were tried on 2026-12-28, in Grafana 13.3.3 against a stand-in for the hub that reads
  selectors with Kubernetes' own parser. Running them would take the JSONata library of Infinity as a dependency. The
  hub's side of what people may type is tested (task 2), and task 11 tries both sides together.
- **The tests that stand here as Go code were run** on 2026-12-28 against a throwaway build, but for those of tasks 9 to
  11, and they pass. Of the two in which a list waits for its place, one fails against a build that waits twice, and the
  other against one that takes the read first.

## Global constraints

- Never commit to `main`. Conventional Commits. No AI attribution and no `Co-authored-by` lines, in commits or pull
  requests. Descriptions are short, with the upgrade's cost of the table above.
- Run `make manifests generate && make proto-check && make lint && make test && make test-postgres` before every commit.
- `make test-e2e` runs at the last task of PR 4, on kind clusters of its own:
  `make test-e2e KIND_CLUSTER=package-search E2E_KUBECONFIG="$PWD/bin/package-search.kubeconfig"`, then
  `make cleanup-test-e2e` with the same variables. Never while another session's suite runs: they share the registry on
  `127.0.0.1:5001`.
- kind only, with a kubeconfig of its own; never another cluster, and no live access.
- Go comments state their reason in their own words, with no decision numbers. Lines wrap at 120 columns.
- No private data: no name or figure of a real platform goes into a commit, a guide or a pull request.
- Exact values from the spec: the selectors `contains.<path>`, `by` and `resource.cluster!=`; the fields `subjectCount`
  and `valueCounts`; the columns `SUBJECTS`, one for each `by`, and `VALUES`; the dashboards' `limit=1000`; the entries'
  values `*` and `?=`; the 410 of a page names `--chunk-size=10000`.
- **One text in four places,** the owner's words of 2026-12-28 in full:
  `A product's package can have another name: OpenSSL's library is libssl3 on Alpine.`

## Review focus

What people will do that the design doesn't spell out, most likely first, and the test that holds it:

1. **A name with a plus, a comma, an equals sign, a backslash or a double quote,** typed or clicked, is found or the
   request is refused, and never "no name holds it": `TestWhatSomebodyTypesIsFoundOrRefused` (task 2), the pinned
   expressions (tasks 9 and 10) and the trial (task 11).
2. **A hidden variable that fails, or has no value yet,** makes a request that the hub refuses, and never a list of all
   packages: the selectors name the field and the variable brings the operator, `data.packages.name${packageIs}`
   (`TestThePackagePagesSendTheirRequests`, task 9), and the e2e spec sends one with nothing in its place (task 11).
3. **`%`, `_` and `*` in a part** mean themselves: `TestAPartIsFoundAsItIsWritten` (task 1).
4. **A fleet that changes while somebody reads its pages:** changed counts alone go on, another value before the page is
   a 410: `TestAPageOfValuesAfterAChange` (task 6).
5. **`--max-requests-inflight` of 0, 1 or 2, and a selector that can't be parsed while every place is taken:**
   `TestThePlacesFollowTheReads` and `TestCountsLeaveRoomForTheOtherReads` (task 3).

## The files

| File | Responsible for | Tasks |
|---|---|---|
| `internal/apiserver/fleet/rows/choice.go` | Reading the three selectors, their refusals, and which lists take a place | 1, 2, 3, 5 |
| `internal/apiserver/fleet/rows/list.go`, `rowdata.go` | The SQL of a part; the resources that run somewhere; handing a list with `by` over | 1, 2, 5, 6 |
| `internal/apiserver/fleet/rows/read.go` | One spelling for one text | 4 |
| `internal/apiserver/fleet/rows/values.go`, new | The rows of values: their SQL, their order, their pages | 5, 6 |
| `internal/apiserver/fleet/rows/rest.go` | The warning above a count, and kubectl's columns | 5, 7 |
| `api/fleet/v1alpha1/evidencerow_types.go`, and what is generated from it | `subjectCount`, `valueCounts` | 5 |
| `internal/apiserver/server/budget.go`, `server.go` | The places | 3 |
| `config/grafana/package.json`, `sbom.json` | The two pages | 9, 10 |
| `hack/dashboards_test.go`, `test/e2e/dashboards_test.go` | What holds the pages to the design, and their requests to the hub | 9, 10, 11 |
| `docs/fleet-view.md`, `docs/dashboards.md`, `docs/collectors.md` | The guides | 1, 2, 3, 5, 8, 11 |
| `docs/design/fleet-view.md`, `docs/design/dashboards.md` | How the places follow the reads, the quotes of the dropdown's entries, and what the measurement and the trial showed | 3, 8, 9, 11 |
| `GLOSSARY.md` | "Evidence row" is a value too | 5 |

---

## PR 2: `feat/search-by-a-part`

### Task 1: a part of a value

**Files:** modify `rows/choice.go` (`fieldsHelp`, `choose`, `add`, `addData`), `rows/list.go` (`hits`, `wanted.sql`),
`docs/fleet-view.md` (section "Searching by value"); test `rows/search_test.go`, `rows/walk_test.go`,
`rows/choice_test.go`.

**Interfaces:** produces `const fieldPart = "contains."` and `wanted.part bool`, set where `wanted.value` is a part;
`addData(r fields.Requirement) error` reads both prefixes.

- [ ] **Step 1: teach the walk.** `walkAsk` gets `parts []fields.Requirement`: every `contains.` term but those with an
  empty value, which it drops. Parts need a type and stand beside `data` in every rule of `readWalkAsk`, `walk`,
  `ofType` and `matches`. `walkedHasPart(values []any, part string) bool` folds the bytes a to z alone, in plain Go.
- [ ] **Step 2: write the failing tests**

```go
// partOf is the middle half of value, with its letters in the other case. For each data.<path> that it asks for,
// TestASearchFindsWhatAPlainWalkFinds asks for contains.<path> with partOf(value) too, with = and with !=.
func partOf(value string) string

func TestAPartIsFoundAsItIsWritten(t *testing.T) {
	ids := []any{"100%", "a_b", "a*b", `a\b`, `a"b`, "a,b", "a=b", "a'b", "libstdc++6", "Log4j-Core", "ÄRGER", "sp ace"}
	// st serves a titled record about aa11, whose items have these ids, in their tags too, and under the key k of their
	// attrs and labels. idsOf is the one in TestValuesArentReadAsAnythingElse, made a helper: the ids of what is listed.
	for part, found := range map[string][]any{
		"%": {"100%"}, "_": {"a_b"}, "*": {"a*b"}, `\`: {`a\b`}, `"`: {`a"b`}, ",": {"a,b"}, "=": {"a=b"}, "'": {"a'b"},
		"C++": {"libstdc++6"}, " ": {"sp ace"}, "LOG4J": {"Log4j-Core"}, "log4j-c": {"Log4j-Core"},
		"Ärger": {"ÄRGER"}, "ärger": {}, // the letters a to z alone match in either case
	} {
		for _, path := range []string{"id", tagsField, "attrs.k", "labels.k"} {
			term := "contains.items." + path
			require.ElementsMatch(t, found, idsOf(t, st, term+"="+fields.EscapeValue(part)), "%s=%q", path, part)
			require.Len(t, idsOf(t, st, term+"!="+fields.EscapeValue(part)), len(ids)-len(found), "%s!=%q", path, part)
		}
	}
	// Of items whose count is 944, 9.8 and true, the part 94 finds the first, .8 the second and RU the third.
	// Two parts of one field narrow together: LOG4J and core find Log4j-Core, and LOG4J and api nothing.
}

func TestAnEmptyPartNarrowsNothing(t *testing.T) {
	packages := "type=" + sdkevidence.TypeSBOM + ",each=packages"
	missing := "type=" + sdkevidence.TypeExposure + ",state=Missing"
	for _, op := range []string{"=", "!="} {
		require.Equal(t, rowsOf(t, st, packages), rowsOf(t, st, packages+",contains.packages.name"+op))
		require.Equal(t, rowsOf(t, st, missing), rowsOf(t, st, missing+",contains.internalReach"+op))
		_, _, err := listed(t, st, packages+",contains.packages.nam"+op, 0, "")
		require.True(t, apierrors.IsBadRequest(err), "a misspelt field: %v", err)
	}
}
```

  The tests that there are get a part besides their values: `TestAFieldThatDoesntExist` (a misspelt field; a field
  without its `each`; a map without a key, whose error reads `contains.cases.findingKey.<key>`; a key that no row has,
  which warns), `TestAWithheldFieldCantBeSearched`, `TestASearchReturnsHitsAlone` (`contains.internalReach=names`),
  `TestASearchSaysWhatItCantSpeakFor`, and `TestAChoiceThatMakesNoSense` (`contains.packages.name=a` without a type).
- [ ] **Step 3: run them.** `go test ./internal/apiserver/fleet/rows/ -run 'Part|Search|Field|Choice'` fails with
  `there is no field "contains.items.id"`.
- [ ] **Step 4: implement.** A part matches by `instr(lower(<text>), lower(?)) > 0`, whose `lower` folds a to z alone,
  over the values that `elementsOf` takes apart. `hits` passes over a part, since no index leads to one. The errors name
  `contains.<path>` where the term does, and `fieldsHelp` names it.
- [ ] **Step 5: run them again:** all pass. The guide's "Searching by value" says what `contains.<path>` takes, with
  `contains.packages.name=log4j` as its example, that case doesn't matter, and that `*` is no pattern.
- [ ] **Step 6: commit** `feat: choose rows by a part of a value`

### Task 2: what runs somewhere

**Files:** modify `rows/choice.go` (`add`, `noResourceChosen`, `resourceChosen`, `reached`, `missing`), `rows/list.go`
(`standing.entries`, `runsSQL`, `runsOf`), `rows/rowdata.go` (`chooses`), `docs/fleet-view.md` (section "Choosing
records"); test `rows/choice_test.go`, `rows/list_test.go`, `rows/search_test.go`, `rows/walk_test.go`.

**Interfaces:** produces `choice.resource.somewhere bool`: one resource, the one that the other `resource.*` choose, has
a cluster.

- [ ] **Step 1: teach the walk** `resource.cluster!=` without a value (`walkAsk.somewhere`), in `chosen`, `reaches` and
  `entriesOf`. Any other `!=` on a `resource.*` stays its error.
- [ ] **Step 2: write the failing tests**

```go
// The resources of TestAChoiceReachesWhatAPlainWalkFinds get three more:
"resource.cluster!=", "resource.cluster!=,resource.cluster=" + clusterA,
"resource.cluster!=,resource.namespace=" + teamA

func TestAnImageThatNoLongerRunsIsLeftOut(t *testing.T) {
	records, beats := fixture(t, time.Now()) // dd44 has an SBOM, and nothing runs it
	_, st := served(t, records, beats, nil)
	sboms := "type=" + sdkevidence.TypeSBOM
	require.Equal(t, summary(2, 1, 0, ptr.To[int32](2)), rowsOf(t, st, sboms).Summary)
	for _, more := range []string{"", ",each=packages"} {
		selector := sboms + more + ",resource.cluster!="
		list := rowsOf(t, st, selector)
		require.Equal(t, summary(1, 1, 0, ptr.To[int32](2)), list.Summary, selector)
		require.False(t, slices.ContainsFunc(list.Items, func(r fleetv1alpha1.EvidenceRow) bool {
			return r.Subject.Name == dd44
		}), selector)
	}
}

// Grafana puts what somebody types into the dropdown's selector as it is. Whatever part of a name that is, the hub
// finds the name or refuses the selector, so that the dropdown never says that no name holds it.
func TestWhatSomebodyTypesIsFoundOrRefused(t *testing.T) {
	names := []string{"libstdc++6", "com,ma", "equ=al", "a!=b", `back\slash`, `quote"d`, "sp ace", "per%cent",
		"@scope/pkg", "ünicode"}
	// st serves the fixture's records and one of titledType about aa11, which runs, with an item for each name.
	refused := 0
	for _, name := range names {
		typed := []rune(name)
		for i := range typed {
			for j := i + 1; j <= len(typed); j++ {
				terms := "contains.items.id=" + string(typed[i:j]) + ",resource.cluster!="
				if _, err := fields.ParseSelector(terms); err != nil {
					refused++ // the server answers it 400 before it reaches the rows
					continue
				}
				require.Contains(t, idsOf(t, st, terms), name, "typed %q", string(typed[i:j]))
			}
		}
	}
	require.NotZero(t, refused)
	require.Contains(t, idsOf(t, st, "contains.items.id=c++,resource.cluster!="), "libstdc++6")
}
```

  `TestAChoiceThatMakesNoSense` keeps `resource.cluster!=a` and gets `resource.namespace!=`, `resource.kind!=` and
  `resource.name!=`; its errors say that `resource.cluster!=` takes no value.
- [ ] **Step 3: run them.** `go test ./internal/apiserver/fleet/rows/ -run 'Choice|NoLongerRuns|Types|Reaches'` fails
  with `resource.cluster takes = alone`.
- [ ] **Step 4: implement.** `somewhere` is `?7` in both SQL constants, so `runsSQL`'s limit becomes `?8`.
  `standing.entries` leaves an entry out as for any chosen resource, and `chooses` wants `r.Cluster != ""`.
- [ ] **Step 5: run them again:** all pass, those of the overview (a list without a type) among them. The guide says
  when one wants it: an image that nothing runs keeps its SBOM for a day.
- [ ] **Step 6: commit** `feat: choose what runs somewhere by resource.cluster!=`

### Task 3: a few places for the lists that count or search

**Files:** modify `server/budget.go` (`readBudget`, `places`), `server/server.go` (`Config`, `Rows`, the help of
`--max-requests-inflight` and of `--inflight-wait`), `rows/choice.go`, `docs/fleet-view.md` (section "How it stays
right"), `docs/design/fleet-view.md` (section 6.2); test `server/budget_test.go`, `server/server_test.go`,
`rows/choice_test.go`.

**Interfaces:**
- produces, in `rows`: `func Counts(info *genericapirequest.RequestInfo) bool`, whether a request is a list that takes
  such a place;
- produces, in `server`: `func readBudget(next http.Handler, budget, counting int64, wait time.Duration) http.Handler`
  and `func places(reads int) (waiting, counting int)`, which `Config` and `Rows` both use.

- [ ] **Step 1: write the failing tests,** those of the budget in a `synctest` bubble, where a wait costs no time

```go
func TestTheListsThatTakeAPlaceOfTheirOwn(t *testing.T) { // in rows
	for selector, takes := range map[string]bool{
		"type=a,each=b,by=b.c": true, "type=a,contains.c=x": true, "type=a,contains.c!=x": true,
		"type=a,contains.c=": false, "type=a,contains.c!=": false, "type=a,data.c=x": false, "": false,
		"type=a,contains.c": false, `type=a,contains.c=x\`: false, "type=a,contains.c=x=y": false, // can't be parsed
	} {
		info := &genericapirequest.RequestInfo{IsResourceRequest: true, Verb: "list", APIGroup: resource.Group,
			Resource: resource.Resource, FieldSelector: selector}
		require.Equal(t, takes, Counts(info), selector)
	}
	// And false for a get, a watch, another resource and another group with the first selector.
}

func TestThePlacesFollowTheReads(t *testing.T) { // in server, as those below
	for reads, want := range map[int][2]int{0: {0, 0}, 1: {1, 1}, 2: {1, 1}, 3: {1, 1}, 4: {2, 1}, 16: {8, 4}} {
		waiting, counting := places(reads)
		require.Equal(t, want, [2]int{waiting, counting}, "%d reads", reads)
	}
	for reads := 3; reads <= 64; reads++ {
		waiting, counting := places(reads)
		require.Less(t, waiting+counting, reads, "neither may take the last read of %d", reads)
	}
}

// counting returns a request for a list that counts.
func counting() *http.Request

func TestACountThatWaitsForItsPlaceHoldsNoRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, codes := newHeld(), make(chan int, 3)
		budget := readBudget(h, 2, 1, wait)
		for _, req := range []*http.Request{counting(), counting(), reading(verbList, true)} {
			go func() { codes <- serve(budget, req).Code }()
			synctest.Wait()
		}
		require.EqualValues(t, 2, h.in.Load(), "one counts, one waits, and the plain list is answered beside them")
		close(h.release)
		for range 3 {
			require.Equal(t, http.StatusOK, <-codes)
		}
	})
}

func TestACountWaitsOnceForItsPlaceAndItsRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHeld()
		budget := readBudget(h, 1, 1, wait)
		go serve(budget, reading(verbList, true)) // holds the only read
		synctest.Wait()
		go serve(budget, counting()) // holds the place, and gives it back after wait
		synctest.Wait()
		time.Sleep(wait / 2)
		began := time.Now()
		rec := serve(budget, counting())
		require.Equal(t, http.StatusTooManyRequests, rec.Code)
		require.Equal(t, "1", rec.Header().Get("Retry-After"))
		require.Equal(t, wait, time.Since(began), "half of it for the place, and half for the read")
		close(h.release)
	})
}
```

  Three more of the read budget's tests get a count: `TestAReadWhoseClientLeavesWhileItWaitsTakesNoRoom`,
  `TestAWaitOfZeroAnswers429AtOnce` and `TestAMemberOfSystemMastersPassesAFullBudgetAtOnce`.
  `TestABudgetOfZeroSetsNoBound` holds that `readBudget(h, 0, 0, wait)` is `h`.

  Over HTTP, on the pattern of `TestWaitingListsLeaveRoom` with its `hangingStore`, 4 reads and an `InflightWait` of 100
  ms: `TestCountsLeaveRoomForTheOtherReads`. Of three lists with `contains.c=x`, one waits for the rows, and two get 429
  within 2 seconds, whose message names the lists that count or search. Meanwhile a list of results answers 200, and
  `type=a,contains.c`, which can't be parsed, 400.
- [ ] **Step 2: run them.**
  `go test ./internal/apiserver/server/ ./internal/apiserver/fleet/rows/ -run 'Count|Place|Budget|Reads'` doesn't
  compile: `undefined: places`, `undefined: Counts`.
- [ ] **Step 3: implement.** `Counts` reads the selector with `fields.ParseSelector`. The place is taken by `acquire`,
  as a read is, and the read's wait is what is left of the first. The 429 says `as many lists count or search by a part
  as may; retry in 1 s`. The help of `--max-requests-inflight` says that on the hub at most three eighths of them, but
  at least one, may count or search by a part; that of `--inflight-wait`, that such a list waits as long for its place.
- [ ] **Step 4: run them again:** all pass, and `-race` with them.
- [ ] **Step 5: say it.** The guide: at most 6 such lists run at once, three eighths of `--max-requests-inflight`, and
  what the next one gets. The design's section 6.2: how the places follow that number, and that with 1 or 2 reads such
  lists can take them all for a while.
- [ ] **Step 6: commit** `feat: give the lists that count or search places of their own`, and open PR 2:
  "Lists of rows can choose by a part of a value (`contains.<path>`) and by what still runs (`resource.cluster!=`). At
  most 4 of them run at once. Upgrade: nothing."

## PR 3: `feat/count-values`

### Task 4: one spelling for one text

**Files:** modify `rows/read.go` (`rowReader.cell`); test `rows/read_test.go`.

**Interfaces:** produces the rule that two cells of a field of the form One hold the same bytes when they hold the same
text.

- [ ] **Step 1: write the failing test**

```go
func TestOneTextHasOneSpelling(t *testing.T) {
	// tb is a table with a text a and a number n.
	for want, spellings := range map[string][]string{`"a&b"`: {`"a&b"`, `"a\u0026b"`}, `"a/b"`: {`"a/b"`, `"a\/b"`},
		`"é"`: {`"é"`, `"\u00e9"`}, `"a\"b"`: {`"a\"b"`, `"a\u0022b"`}, `"\u2028"`: {"\"\u2028\"", `"\u2028"`}} {
		for _, s := range spellings {
			require.Equal(t, want, cell(t, tb, read(t, strings.NewReader(`{"a":`+s+`}`), tb)[0], "a"), s)
		}
	}
	for _, n := range []string{"12345678901234567890", "1.10"} { // as they are written: no digit gets lost
		require.Equal(t, n, cell(t, tb, read(t, strings.NewReader(`{"n":`+n+`}`), tb)[0], "n"))
	}
}
```

- [ ] **Step 2: run it.** `go test ./internal/apiserver/fleet/rows/ -run OneSpelling` fails with `"a\u0026b"`.
- [ ] **Step 3: implement** with `json.Encoder` and `SetEscapeHTML(false)`, only for a text that holds a backslash,
  U+2028 or U+2029: any other is written so already.
- [ ] **Step 4: run the package's tests:** all pass. **Commit** `fix: store one text in one spelling`

### Task 5: rows of values

**Files:** create `rows/values.go`, `rows/values_test.go`; modify `api/fleet/v1alpha1/evidencerow_types.go`,
`rows/choice.go`, `rows/list.go` (`answer`), `rows/rest.go` (`List`'s warning), `GLOSSARY.md`, `docs/collectors.md`
("A type without a schema"); test `rows/walk_test.go`, `rows/search_test.go`.

**Interfaces:**
- consumes `wanted.part` and `choice.resource.somewhere`;
- produces `choice.by []wanted`, in the order of their paths, and `const fieldBy = "by"`;
- produces `func counted(ctx context.Context, tx *sql.Tx, c choice, d *declarations, now time.Time, limit int64,
  pos position, b bounds) (*fleetv1alpha1.EvidenceRowList, error)`, which `answer` returns for a choice with `by`;
- produces `func digestOf(values []string) uint64`, the hash of a row's values as JSON texts, `""` for none, with a zero
  byte after each, so that a value counts with its place;
- produces these fields of `EvidenceRow`, after `Counts`:

```go
	// subjectCount is how many subjects hold the values in data, each once, on the row of values alone.
	// +optional
	// +k8s:validation:minimum=0
	SubjectCount *int32 `json:"subjectCount,omitempty"`
	// valueCounts is how many different values each other field of the list that holds one value has, by its path, in
	// the entries that the row counts.
	// +optional
	// +k8s:validation:maxProperties=1000
	//nolint:kubeapilinter // numbers by name, as a ResourceQuota's
	ValueCounts map[string]int32 `json:"valueCounts,omitempty"`
```

- [ ] **Step 1: teach the walk to count,** in plain loops over the entries that it finds today: for each set of the `by`
  values, the subjects and, for each other field, the different values. Its texts are what `json.Encoder` writes.
  `requireSameValues(t, want, got, msg)` compares two lists but for the rows' names, which it wants to be 16 hex digits
  and to differ within a list.
- [ ] **Step 2: write the failing tests**

```go
func TestASubjectCountsOnceForEachValueThatItHolds(t *testing.T) {
	item := func(id, label any) map[string]any { return map[string]any{"id": id, "label": label} }
	records, beats := titled(t, time.Now(), map[string][]any{
		aa11: {item("log4j", "1"), item("log4j", "2"), item("zlib", "1"), item("zlib", "")},
		cc33: {item("log4j", "2"), item("", "3"), item(nil, "4"), map[string]any{"label": "5"}}})
	// Of each row that by=items.id lists: its subjectCount, the id in its data, and valueCounts["items.label"].
	require.Equal(t, [][3]any{{int32(2), "log4j", int32(2)}, {int32(1), nil, int32(3)}, {int32(1), "zlib", int32(1)}},
		got)
	require.Nil(t, list.Items[1].Data)
	// Lists, maps and what the schema moves to -o wide aren't counted; a field that nothing has is.
	require.Equal(t, map[string]int32{"items.label": 2, "items.count": 0}, list.Items[0].ValueCounts)
}
```

  - `TestCountsAreWhatAPlainWalkCounts`: for `searched` and every built-in type, each of its lists and the record
    itself, each field that `by` takes there, alone and with the list's first one; each of them with nothing more, and
    with `resource.cluster!=`, `state=Current`, `state!=Current`, `subject.name=` aa11, `resource.namespace=team-a`, a
    `data.<path>!=` and a `contains.<path>=`. A combination that the walk refuses is a 400. Under the race detector it
    checks every 7th, as the search's sweep does.
  - `TestTwoSpellingsAreOneValue`: two images, one with `{"items":[{"id":"a&b"}]}` and one with
    `{"items":[{"id":"a\u0026b"}]}` as their raw data, are one row with `subjectCount` 2. The items `{"id":"a"}` and
    `{"label":"a"}` are two rows of `by=items.id,by=items.label`, with two names.
  - `TestAnImageThatNoLongerRunsIsntCounted`: `log4j-core` counts 3 images of the fixture's SBOMs, and 2 with
    `resource.cluster!=`.
  - `TestAChoiceOfValuesThatMakesNoSense`: each is a 400 whose message has the text beside it.

    | Selector, after its type | The error has |
    |---|---|
    | SBOM: `each=packages,by=packages.name,state=Missing` | `state=Missing` |
    | presence: `each=workloads,by=workloads.kind,resource.namespace=team-a` | `objects of their own` |
    | presence: `each=workloads.pods.containers,by=workloads.pods.containers.name,resource.cluster=cluster-a` | `objects of their own` |
    | SBOM: `each=packages,by=packages.platforms` | `holds several values` |
    | SBOM: `each=packages,by=packages.nam` | `packages.name` |
    | SBOM: `each=packages,by=platforms.platform`, and `by=packages.name` without `each` | `each=` and the field's list |
    | SBOM: `each=packages,by=packages.name,by=packages.name` | `given twice` |
    | SBOM: `each=packages,by!=packages.name` | `takes = alone` |
    | none: `by=packages.name` | `needs a type` |

    Presence with `each=workloads,by=workloads.kind,resource.cluster!=` is answered.
  - `TestAWithheldFieldIsntCounted`, with a withheld text `items.token` besides `items.id`: `by=items.token` is a 403
    that names `get on evidencerows/withheld`, `by=items.id` leaves `items.token` out of `valueCounts`, and with the
    right both answer.
  - `TestAnAnswerOfValuesIsWholeOrAnError`: three values are a 410 without a limit, with `bounds{rows: 2}` and with
    `bounds{bytes: 10}`. With a limit, each is a page with `continue`, which holds at least one row.
  - `TestACountEndsWithItsCaller`: of a record with 100,000 items, 20,000 under the race detector, a count whose context
    ends after a tenth of the time that a whole one took fails, and sooner than the slower of the whole ones before and
    after it. The one after it is answered: the interrupted query isn't taken for a broken file.
  - `TestASearchSaysWhatItCantSpeakFor` gets a list with `by`, which has the summary and the warning, and
    `TestAFieldThatDoesntExist` one that also asks for a map's key that no row has, which warns.
- [ ] **Step 3: run them.** `go test ./internal/apiserver/fleet/rows/ -run 'Count|Value|Spelling'` fails with
  `there is no field "by"`.
- [ ] **Step 4: implement,** then `make manifests generate`. `reached` gives the records, whose numbers and subjects go
  into the query as one JSON value. The rest is one query: the entries of those records, joined to those around them by
  `within`, narrowed by `wanted.sql`, grouped by the `by` columns with `nullif(<column>, '""')`, with
  `count(DISTINCT <subject>)` and `count(DISTINCT nullif(<column>, '""'))` for each other field, ordered by the count
  downwards and then by the `by` columns. A field without its right is in neither.
- [ ] **Step 5: say it where the kind is described:** the comments of `EvidenceRow`'s `each` and `data` and of
  `EvidenceRowField`, and the glossary's "Evidence row", which can now be a value and how many subjects hold it. The
  collectors' guide: a type without a table can't be chosen by `by` and `contains.<path>` either.
- [ ] **Step 6: run them again:** all pass. `TestACountEndsWithItsCaller` compares times, so repeat it beside other
  work, such as while `make test` runs:
  `go test -race -count=20 -run EndsWithItsCaller ./internal/apiserver/fleet/rows/`. In 85 runs of the trial, eight at
  once, the count that ended early took at most a quarter of a whole one's time.
- [ ] **Step 7: commit** `feat: count how many subjects hold a value`

### Task 6: pages of values

**Files:** modify `rows/values.go`, `rows/list.go` (`position`); test `rows/values_test.go`.

**Interfaces:** consumes `counted` and `digestOf`; `position` gets `Values int` (`json:"c,omitempty"`), the rows of
values before the page, and `Digest uint64` (`json:"d,omitempty"`), the sum of their hashes.

- [ ] **Step 1: write the failing tests**

```go
func TestAPageOfValuesAfterAChange(t *testing.T) {
	// a in three images, b in two and c in one: the first page of two holds a and b.
	first := map[string][]string{aa11: {"a", "b", "c"}, bb22: {"a", "b"}, cc33: {"a"}}
	for name, tc := range map[string]struct {
		then map[string][]string // what the images hold before the second page
		rest []any               // what it holds; nil: 410
	}{
		"nothing changes":           {first, []any{"c"}},
		"a and b change places":     {map[string][]string{aa11: {"a", "b", "c"}, bb22: {"b"}, cc33: {"b"}}, []any{"c"}},
		"c passes b":                {map[string][]string{aa11: {"a", "c"}, bb22: {"a", "c"}, cc33: {"a", "b"}}, nil},
		"c is gone":                 {map[string][]string{aa11: {"a", "b"}, bb22: {"a", "b"}, cc33: {"a"}}, []any{}},
		"fewer values than it held": {map[string][]string{aa11: {"a"}, bb22: {"a"}, cc33: {"a"}}, nil},
	} { … }
	// The 410 is a ResourceExpired that has "--chunk-size=10000".
}
```

  - `TestPagesOfValuesAddUpToTheWhole`: `searched`'s packages by name and type, in pages of 1, 2 and 3, have the names
    of the whole answer in its order.
  - `TestABadContinueTokenIsABadRequest` gets the token of a page of records for a list with `by`, and the reverse.
- [ ] **Step 2: run them.** `go test ./internal/apiserver/fleet/rows/ -run 'Page|Token'` fails: the second page begins
  anew.
- [ ] **Step 3: implement.** Each page runs the query again and reads over the rows before it, adding up their hashes.
- [ ] **Step 4: run them again:** all pass. **Commit** `feat: list counted values in pages`

### Task 7: kubectl's table of values

**Files:** modify `rows/rest.go` (`ConvertToTable`); test `rows/rest_test.go`, `server/server_test.go`.

**Interfaces:** consumes `choice.by`'s paths, read from the selector in `genericapirequest.RequestInfoFrom(ctx)`, so
that every page has the same columns, one without rows and one whose first row has no value among them.

- [ ] **Step 1: write the failing test**

```go
func TestTheTableOfValues(t *testing.T) {
	selector := "type=" + sdkevidence.TypeSBOM + ",each=packages,by=packages.name,by=packages.type" // of searched
	ctx := genericapirequest.WithRequestInfo(t.Context(), &genericapirequest.RequestInfo{FieldSelector: selector})
	tbl, err := st.(rest.Lister).ConvertToTable(ctx, rowsOf(t, st, selector), nil)
	require.NoError(t, err)
	// The names of tbl's columns:
	require.Equal(t, []string{nameColumn, "Subjects", "Package", "Type", "Values"}, heads)
	require.Equal(t, []any{int32(3), log4jCore, javaArchive,
		"packages.modularityLabel=0,packages.purl=0,packages.version=1"}, tbl.Rows[0].Cells[1:])
	// by=items.id,by=items.label of titled, whose titles are both Name: the columns are items.id and items.label.
}
```

  Over HTTP, `TestTheTableOfValuesOverHTTP` in `server_test.go` asks for a list with `by` as kubectl does, with
  `Accept: application/json;as=Table;v=v1;g=meta.k8s.io`, and gets these columns: the selector is there when the table
  is made.
- [ ] **Step 2: run them.** They fail with the columns of a list of records.
- [ ] **Step 3: implement,** with `cellOf` and `fieldColumns`' rule for equal titles, whose fixed columns are here Name,
  Subjects and Values. `Values` is `<path>=<number>` with commas between, in the order of the paths.
- [ ] **Step 4: run them again:** all pass. **Commit** `feat: show counted values in kubectl`

### Task 8: the number of places, measured, and the guide

**Files:** modify `docs/design/fleet-view.md` (sections 6.2 and 6.3), `docs/fleet-view.md`; `server/budget.go`,
`server.go` and `budget_test.go` if the quarter changes.

- [ ] **Step 1: measure on a kind cluster of its own,** set up as `hack/list-bound/README.md` says, with the hub of this
  branch, which has #77, at the install's limits, and with invented SBOMs of about 220 packages an image, first 1,000
  images and then 10,000. The load program is the throwaway one of the design's measurement, on the local branch
  `spike/package-search`, which is never merged or pushed. First the five requests of the table in the design's section
  6.3, one at a time. Then, for 1, 2, 4 and 6 places, each a throwaway build, all of these at once:
  - 20 counts of the dearest kind, `by=packages.name,by=packages.type,resource.cluster!=` with `limit=1000`, one every
    0.1 s;
  - 12 plain lists of rows while the load program writes, so that lists wait for the rows;
  - two readers of `hubevidences?limit=1`, as the engine reads, every 0.2 s.
- [ ] **Step 2: choose** among the numbers with which no small read gets a 429 and the server's own memory stays under
  half of its limit, counted as in the design's section 6.3, without the file cache, which can fill the rest of the
  limit by itself. Of those, take the one with which the most of the 20 counts are answered, and of several that answer
  as many, the one with the shortest median. The largest one could serve people worse: searches side by side slow each
  other down, since SQLite's driver takes one lock for each allocation of memory. If that isn't 4, `places`, its test
  and the flag's help change, and so do the numbers in the guide, in the design's section 6.2 and in this plan's table.
- [ ] **Step 3: write it down** in the design: the number, how many counts got 429, the slowest answer and the longest
  wait of a small read in section 6.2; the final build's times beside those of the prototype in section 6.3.
- [ ] **Step 4: the guide** gets a section "Counting values" after "Searching by value": the three requests of the
  design's section 3.7 with invented numbers, what `SUBJECTS` and `VALUES` count, the two refusals, that a long list is
  better read with `--chunk-size=10000`, and what the 410 between two pages means.
- [ ] **Step 5: commit** `docs: say what a count costs and how to ask for one`, and open PR 3: "`by=<path>` lists each
  different value with how many subjects hold it. Upgrade: nothing."

## PR 4: `feat/package-search-dashboards`

### Task 9: where a package is

**Files:** modify `config/grafana/package.json`, `docs/design/dashboards.md` (section 3.3); test
`hack/dashboards_test.go`.

**Interfaces:** produces the variables `package` (a dropdown that the hub fills) and `packageIs` (hidden), and in the
tests `packageRequests`, `ownExpressions` and `otherName`, which task 10 extends.

- [ ] **Step 1: write the failing tests**

```go
// otherName is what the two pages of packages say where a search finds nothing, and behind their fields' (i).
const otherName = "A product's package can have another name: OpenSSL's library is libssl3 on Alpine."

const packagesOf = "type=ch.bedag.vexplain.sbom.v1alpha1,each=packages"

// packageRequests are the requests of the two pages of packages, by file and by the panel or the variable that sends
// each: its selector, its limit and its root.
var packageRequests = map[string]map[string][3]string{"package.json": {
	"package": {packagesOf + ",by=packages.name,contains.packages.name=${__searchFilter},resource.cluster!=",
		"1000", offered},
	"The SBOMs searched": {packagesOf + ",data.packages.name${packageIs},resource.cluster!=${namespaceField}",
		"1", "summary"},
	"Images that hold it": {packagesOf + ",data.packages.name${packageIs},resource.cluster!=${namespaceField}",
		"", "items"},
}}

// ownExpressions are the hidden variables that no dropdown's rule makes: the data and the root of each.
var ownExpressions = map[string][2]string{"packageIs": {`{"chosen": "${package:percentencode}"}`,
	`($name := $decodeUrlComponent($.chosen); ` +
		`[{"value": $name in ["", "?="] ? "=?=" : "=" & $replace($name, /[\\,=]/, "\\$0")}])`}}
```

  `offered` is the dropdown's expression, on one line in the file, where a blank stands for each break here:

```text
($typed := $decodeUrlComponent("${__searchFilter:percentencode}");
$names := $append([], $.items.{"__text": data.packages.name, "__value": data.packages.name});
$count($names) = 0
? [{"__text": $contains($typed, "__search" & "Filter") ? "Type a part of a name"
: "\"" & $typed & "\": no name holds it", "__value": "*"}]
: $exists($.metadata.continue)
? $append($append([$names[0]], [{"__text": $typed & " … more names hold it, type more of it",
"__value": "?="}]), $filter($names, function($v, $i) { $i > 0 }))
: $names)
```

  - `TestThePackagePagesSendTheirRequests` finds each request of `packageRequests` on its page, by its panel or
    variable, and compares its selector, limit and root whole.
  - `TestAChoiceThatIsNoneIsAQueryTheHubRefuses` compares the hidden variables of `ownExpressions` with theirs, whole.
  - `TestNoPanelListsResultsWithoutALabelSelector`: a `limit` is `1` with the root `summary`, or `1000` with `,by=` in
    the selector.
  - `TestEveryListIsNarrowedOnItsPage`: `${__searchFilter}` is no variable of the page, and stands in the request of the
    dropdown `package` alone, which the whole fleet fills, as it does `namespace` and `image`.
  - `TestAnExpressionsNamesArentThePagesVariables`: no `$name` in any `root_selector` of a page, a function's or its
    own, is the name of a variable of that page, since Grafana would put its value there.
  - `TestAPackageIsFoundByAPartOfItsName`: `package` is a query without All, with `sort` 0, `refresh` 1; `otherName`
    stands in its description and in the `noValue` of "Images that hold it"; the tiles Images, Versions and Workloads
    have the `noValue` `–`.
- [ ] **Step 2: run them.** `go test ./hack/ -run 'Package|List|Choice|Expression'` fails: `package` is a textbox.
- [ ] **Step 3: change the page.** The variables come in the order `package`, `namespace`, then the hidden ones.
  `packageIs` is made as `namespaceField` is, with `skipUrlSync`. The texts:
  - `package`: "Start to type a part of a package's name, such as openssl or log4j, and choose one. It offers the 1,000
    names in the most images; capitals don't matter. " and `otherName`;
  - "Images that hold it", nothing listed: "No image is listed. With a red mark in the corner, that says nothing about
    the package: the hub didn't answer, more images hold it than the hub gives at once (choose or type a Namespace), or
    you chose the entry that asks for more of the name. Without one, choose a package above. If you did, no image counted
    above holds it by that name, as far as its SBOM can tell. " + `otherName`;
  - its description says "Each image that runs and whose SBOM lists the package", and no longer that the name must
    match.
- [ ] **Step 4: run them again:** all pass. In the design's section 3.3 the two entries begin with what was typed, in
  the table and where it says so.
- [ ] **Step 5: commit** `feat: offer packages by a part of their name in Grafana`

### Task 10: what is in our images

**Files:** modify `config/grafana/sbom.json`; test `hack/dashboards_test.go`.

**Interfaces:** consumes `packageRequests`, `ownExpressions` and `otherName`; produces the variables `part` (a text box,
"Package contains") and `partIs` (hidden).

- [ ] **Step 1: write the failing tests:** the page's entries of the two maps

```go
"sbom.json": {
	"Images that run, by their SBOM": {
		"type=ch.bedag.vexplain.sbom.v1alpha1,resource.cluster!=${namespaceField}", "1", "summary"},
	"Packages by type": {packagesOf +
		",by=packages.type,contains.packages.name${partIs},resource.cluster!=${namespaceField}", "", "items"},
	"Find a package: the 1,000 in the most images": {packagesOf + ",by=packages.name,by=packages.type," +
		"contains.packages.name${partIs},resource.cluster!=${typeField}${namespaceField}", "1000", "items"},
	"What is in the chosen image": {packagesOf +
		",subject.name=${image},contains.packages.name${partIs}${typeField}${namespaceField}", "",
		"$exists($.items) ? $append([], $.items)"},
}

"partIs": {`{"typed": "${part:percentencode}"}`,
	`($text := $replace($decodeUrlComponent($.typed), /^\s+|\s+$/, ""); ` +
		`[{"value": "=" & $replace($text, /[\\,=]/, "\\$0")}])`}
```

  The page's other requests stay as they are. `TestAPackageIsFoundByAPartOfItsName` also wants `part` to be a text box,
  and `otherName` in its description and in the `noValue` of "Find a package", whose link is the one that a package in
  "What is in the chosen image" has today. `TestEveryLinkKeepsTheDataSourcesAndTheDropdowns` asks for
  `&${part:queryparam}` in the page's link to itself, "What is in it?".
- [ ] **Step 2: run them.** They fail: the page has no `part`.
- [ ] **Step 3: change the page.** Its dropdowns come in the order Image, Package contains, Package type, Namespace.

  | id | Panel | Type | x, y, w, h | Shows |
  |---|---|---|---|---|
  | 1 | Images that run, by their SBOM | stat | 0, 0, 12, 9 | `current`, `partial`, `stale`, `missing` |
  | 2 | Images by Linux distribution | bar gauge | 12, 0, 12, 9 | as today, each bar named, 50 at most |
  | 6 | Different packages | stat | 0, 9, 12, 10 | the sum of panel 7's Packages, through `-- Dashboard --` |
  | 7 | Packages by type | bar gauge | 12, 9, 12, 10 | `data.packages.type` as Type, `valueCounts.packages\.name` as Packages, the most first; each bar named, 50 at most |
  | 8 | Find a package: the 1,000 in the most images | table | 0, 19, 24, 12 | `data.packages.name`, `data.packages.type`, `subjectCount` as Images, `valueCounts.packages\.version` as Versions, in the hub's order |
  | 3 | Images | table | 0, 31, 24, 12 | as today, and "What is in it?" keeps the box |
  | 4 | What is in the chosen image | table | 0, 43, 24, 12 | as today |
  | 5 | Images without an SBOM | table | 0, 55, 24, 9 | as today |

  The texts, each panel's description ending with `busy`:
  - `part`: "A part of a package's name, such as log4j or brotli; capitals don't matter. It narrows the packages of all
    images and those of the chosen one. Empty: every package. " + `otherName`;
  - `type`: "Narrows Find a package and the packages of the chosen image to one type, on the hub.", then what it says of
    `java-archive` today, and that `none` stands for packages without a type, and can't be chosen;
  - "Different packages": "How many different packages the images that run hold. A package is a name and a type: openssl
    of deb and of apk are two. Package contains and Namespace narrow it, Image and Package type don't.";
  - "Find a package", its description: "The packages that the images that run hold, those in the most images first. How
    many there are stands above, in all and of each type. Click one to see where it is, in every type that has its name.
    The dropdown Image doesn't narrow it."; nothing listed: "No package is listed. With a red mark in the corner, that
    says nothing: the hub didn't answer. Without one, no image counted above holds a package of the chosen type with
    such a name, as far as its SBOM can tell. With Package type on All, every type is searched. " + `otherName`;
  - "What is in the chosen image": its description begins "The packages of the image that you chose, narrowed by Package
    contains and Package type."; nothing listed: "No package is listed. With a red mark in
    the corner, that says nothing: the hub didn't answer, or the image has too many packages for one answer: choose a
    Package type or type a part of a name. Without one, choose an image above. If you did, it has no SBOM, no workload
    in the chosen namespace, or no package of that type or with that part of a name. " + `otherName`; wherever else it
    says to choose a Package type, it adds "or type a part of a name";
  - the page: "Every image that runs, the state of its SBOM, its Linux distribution, a search for a package by a part of
    its name, and the packages in one image."
- [ ] **Step 4: run `go test ./hack/`:** all pass. **Commit** `feat: find a package and count packages in Grafana`

### Task 11: the e2e spec, the guide and a trial

**Files:** modify `test/e2e/dashboards_test.go`, `docs/dashboards.md`, `docs/design/dashboards.md` (section 11).

**Interfaces:** consumes the variables of tasks 9 and 10. `dashboardsOnAll` gets `"__searchFilter": "libxml"`,
`"packageIs": "=libxml2"` and `"partIs": "=libxml"`, and loses `package`, which no address names any more.

- [ ] **Step 1: write the failing spec,** after the one of the owners

```go
It("finds a package by a part of its name, and tells no such name from more names and from no choice", func() {
	// ask lists the packages' entries with selector and limit, as Grafana's group: the list, or the refusal.
	ask := func(selector string, limit int) (fleetv1alpha1.EvidenceRowList, error)
	Eventually(func(g Gomega) { // the search, and the numbers above it, once the suite's image has its SBOM
		found, err := ask("by=packages.name,by=packages.type,contains.packages.name=LIBXML,resource.cluster!=", 1000)
		// one row is libxml2 of apk, with subjectCount >= 1 and valueCounts["packages.version"] >= 1
		types, err := ask("by=packages.type,contains.packages.name=,resource.cluster!=", 0)
		// the row of apk has valueCounts["packages.name"] > 1
	}).WithTimeout(collectTimeout).Should(Succeed())
	names := func(typed string) string {
		return "by=packages.name,contains.packages.name=" + typed + ",resource.cluster!="
	}
	// names("libxml") holds libxml2: the dropdown's names.
	// names("${__searchFilter}"), as before anybody types, and names("zzz-no-such-name"): no item and no continue.
	// names("") with limit 1: one item and a continue, which is the entry "more names hold it".
	// "data.packages.name=*,resource.cluster!=", the value of the first two entries: no item, and a summary.
	// "data.packages.name=?=,resource.cluster!=", an empty choice and the value of the third entry: BadRequest.
	// "data.packages.name,resource.cluster!=", a hidden variable without a value: BadRequest.
})
```

- [ ] **Step 2: run the suite** on clusters of its own, as the constraints say: it fails at the first spec's
  `a variable without a value` until the values are there, and then passes whole.
- [ ] **Step 3: try both pages** in Grafana 13.3.3 with Infinity 4.1.9 against the built hub on kind, filled as in task
  8 besides one image with the packages `libstdc++6`, `com,ma`, `equ=al`, `back\slash`, `quote"d`, `sp ace` and
  `per%cent`:

  | Typed into Package | What it offers |
  |---|---|
  | nothing | "Type a part of a name" |
  | `stdc++`, `quote"`, `per%`, `com,`, `LOG4J` | the names that hold it |
  | `zzz` | `"zzz": no name holds it` |
  | `lib`, which more than 1,000 names hold | names, and `lib … more names hold it, type more of it` |
  | `com,ma`, `equ=al`, `back\slash` | no entry; Enter takes the text, and the page shows the image |

  Each odd name, chosen or clicked in "Find a package", shows its image, and each typed into "Package contains" is found
  there. An empty choice and "more names" show red marks; "no name holds it" shows the summary and no image. Two people
  who type at once get no red mark. The design's section 11 gets the date and what the trial showed.
- [ ] **Step 4: the guide** `docs/dashboards.md` says in its table of statuses: at 400, that no package is chosen, or
  that more names hold what was typed; at 410, that a Package type or a part of a name narrows an image's packages; at
  429, that a search found no place. Where it tells how to put the dashboards in place, it says that the hub comes
  first.
- [ ] **Step 5: commit** `test: send the package search to a hub, and say what its statuses mean`, and open PR 4: "The
  pages of packages find one by a part of its name, and count them. Upgrade: the hub first."
