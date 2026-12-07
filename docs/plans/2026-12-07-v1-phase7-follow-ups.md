# V1 phase 7 follow-ups: the owner's decisions after the build

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build what the owner decided after phase 7's final review, on the branch `feat/v1-phase7-triage`, before
its pull request.

**Architecture:** A CVE case can't fetch an advisory today. Its finding, one match of an image's vulnerable packages,
holds no address, and `vexplain-mcp` sends a tool only to an address that the case's evidence holds. Grype already
names each match's source page (`dataSource`), and the vulnerabilities collector drops it. The owner decided on
2026-12-07 that the collector keeps those pages, so that the address comes from the vulnerability database and the
agent never has to guess one. Nothing in the triage plane changes: the address check already takes every string of the
finding.

Task 2: a ledger entry's name is the case's digest, the attempt and the entry's number, so `kubectl get ledgerentries`
lists `ev-10` before `ev-2`, and the name doesn't say which playbook the case is of. The owner decided on 2026-12-07 to
keep the names readable: the Assessment's name, the attempt and the entry's number, zero-padded, with no UID.

**Tech Stack:** Go, Grype's JSON output, JSON Schema 2020-12.

**Spec:** `docs/design/triage-plane.md` (sections 11, 15 and 22) and `docs/triage.md` (the advisories server), as this
plan's task amends them.

## Global Constraints

- Gate before every commit: `make manifests generate && make proto-check && make lint && make test && make test-postgres`,
  with `GOLANGCI_LINT_CACHE="$PWD/bin/golangci-cache"`.
- Branch `feat/v1-phase7-triage`. Never `main`; the implementer never pushes.
- Commits: Conventional Commits, staged by path, no AI attribution and no `Co-authored-by`.
- Tests run in the process; no test calls a model or the network.
- Go comments state their reason in their own words: no decision numbers, and no plan, phase, task or review names.
- Fixtures use neutral names and the CVE and package names the fixtures already hold.
- A record that fails its type's schema is refused whole, so the collector never writes a value that the schema refuses.

## Review Focus

- A source page that isn't `https://`, is empty or is longer than 2048 bytes: left out, never in the record.
- A match whose sources name the same page twice: the page is listed once.
- A match with more than four source pages: the match's own source's page stays.
- A match without any source page: no `references` member at all (omitempty), and the record still validates.
- The record's order is the same from one scan to the next.

---

### Task 1: each match carries the pages of its sources

**Files:**
- Modify: `collectors/vulnerabilities/internal/grype/grype.go`, `collectors/vulnerabilities/internal/match/targets.go`,
  `sdk/evidence/vulnerable_packages.go`, `sdk/evidence/schemas/ch.bedag.vexplain.vulnerable-packages.v1alpha1.json`
- Test: `collectors/vulnerabilities/internal/grype/grype_test.go`, `collectors/vulnerabilities/internal/match/targets_test.go`,
  `sdk/evidence/vulnerable_packages_test.go`
- Docs: `docs/design/triage-plane.md`, `docs/triage.md`, `config/samples/config_v1alpha1_playbook_instructions.yaml`

**Interfaces:**
- Produces: `grype.Match.References []string`: the `dataSource` of the match's vulnerability first, then each related
  vulnerability's `dataSource`, as Grype writes them, empty ones left out.
- Produces: `evidence.Match.References []string \`json:"references,omitempty"\``: the pages that the vulnerability's
  sources name as their own, each an `https://` URL of at most 2048 bytes, each once, at most 4, sorted. With more than
  4, the match's own source's page stays, with the first 3 of the others in sorted order.
- Produces: the schema's `$defs.match.properties.references`: an array, `maxItems` 4, of strings with `pattern`
  `^https://`, `minLength` 9 and `maxLength` 2048.

- [ ] **Step 1: Amend the design and the docs.**
  - The design's section 22 loses the item on the addresses of V1's findings. The decision goes where the design
    describes the advisories server (section 15), dated 2026-12-07: the vulnerabilities collector gives each match its
    sources' pages, `references`, so a CVE case holds the addresses that the advisories server reads.
  - `docs/triage.md`: "The container CVE example" says that the finding's `references` hold its sources' pages, which
    the agent may fetch when the advisories server's allowlist names their host. The item "An advisory address in a
    finding" leaves the list of what comes later.
  - The sample instructions' "Which address to fetch" names the finding's `references`.

- [ ] **Step 2: Write the failing tests.**
  - `grype_test.go`: the fixture's matches carry `References`, the match's own `dataSource` first. The Alpine match of
    CVE-2020-28928 holds `https://security.alpinelinux.org/vuln/CVE-2020-28928`, then
    `https://nvd.nist.gov/vuln/detail/CVE-2020-28928` from its related vulnerability (check the fixture's exact values).
  - `targets_test.go`, for `matchOf`: references are copied, sorted; `http://…`, an empty string and one of 2049 bytes
    are left out; a page named twice is listed once; of six pages, the own source's page and the first 3 of the others
    in sorted order stay; a match without pages has none.
  - `vulnerable_packages_test.go`: a record whose match holds references validates against the schema; one with an
    `http://` reference, or five references, doesn't; a match without references marshals no `references` member.

- [ ] **Step 3: Run them and see them fail.** `go test ./collectors/vulnerabilities/... ./sdk/evidence/...` fails on
  the missing field.

- [ ] **Step 4: Implement.** `grype.go` reads `vulnerability.dataSource` and `relatedVulnerabilities[].dataSource`, and
  its comment on what it skips no longer lists the source pages. `matchOf` sets `References` through a function of its
  own beside `aliasesOf`, which applies the rules of `evidence.Match.References`. The schema gains the property.

- [ ] **Step 5: Run the gate and see it pass.**

- [ ] **Step 6: Commit.**

```bash
git add collectors/vulnerabilities sdk/evidence docs/design/triage-plane.md docs/triage.md \
  config/samples/config_v1alpha1_playbook_instructions.yaml
git commit -m "feat: give each vulnerable package's match the pages of its sources"
```

---

### Task 2: ledger entries named by their Assessment, in the order of the run

**Files:**
- Modify: `api/fleet/v1alpha1/ledgerentry_types.go`, and what `make manifests generate` rewrites from its comments
- Test: `api/fleet/v1alpha1/types_test.go`
- Docs: `docs/design/triage-plane.md` (section 13), `docs/triage.md` (the bullet on `kubectl get ledgerentries`)

**Interfaces:**
- Produces: `LedgerEntryName(assessment string, attempt, n int32) string`, now `fmt.Sprintf("%s-%03d-%04d", assessment,
  attempt, n)`: the Assessment's whole name, the attempt in at least 3 digits and the entry's number in at least 4. The
  signature stays, so every caller and the hub's check that a name agrees with its fields follow.
- The labels stay: `fleet.vexplain.bedag.ch/assessment` keeps the case's digest, since a label value takes at most 63
  characters and an Assessment's name up to 104.
- No cap on attempts or entries: past attempt 999 or entry 9,999 only `kubectl`'s listing order is off, since every
  reader orders a run by `id`. The function says so in a `shortcut:` comment.

- [ ] **Step 1: Amend the docs.** Section 13 of the design and `docs/triage.md` say that an entry's name is its
  Assessment's name, the attempt and the entry's number, zero-padded, so `kubectl get ledgerentries` lists a run in
  order; the bullet that says `ev-10` comes before `ev-2` goes. The comment of the type `LedgerEntry` says the same.

- [ ] **Step 2: Write the failing tests** in `types_test.go`: `LedgerEntryName("container-cves-"+digest, 2, 3)` is
  `"container-cves-"+digest+"-002-0003"`, and `Identify` sets that name with the labels unchanged; the names of entries
  1 to 12 of one attempt, sorted as strings, are in the order of their numbers, and so are those of attempts 2 and 10.

- [ ] **Step 3: Run them and see them fail.** `go test ./api/fleet/v1alpha1/` fails on the old names.

- [ ] **Step 4: Implement** `LedgerEntryName`, and the comments of the function and of `LedgerEntry`.

- [ ] **Step 5: Run the gate and see it pass.** Any other test that writes an entry's name by hand follows the new form.

- [ ] **Step 6: Commit.**

```bash
git add api/fleet/v1alpha1 internal/apiserver/openapi docs/design/triage-plane.md docs/triage.md
git commit -m "feat: name ledger entries by their Assessment, in the order of the run"
```

---

### Task 3: a person's client gets no owner values either

The owner decided on 2026-12-07 that the fields a type withholds from the model (the owner labels and annotations of
presence records) stay out of the people's view too. A person's MCP client may be an assistant on a model of its own,
and the OperatorConfig's API promises that owner annotations never reach a language model. The fields stay in the hub,
where kubectl reads them with the person's own rights.

**Files:**
- Modify: `internal/agent/mcpserver/people.go`
- Test: `internal/agent/mcpserver/people_test.go` (or the file that tests the people's tools now)
- Docs: `docs/design/triage-plane.md` (section 11, the people's row), `docs/triage.md` (the people's view, and the bullet
  "The ledger shows what the model doesn't")

**Interfaces:**
- The people's `query_evidence` returns each record's data through `evidence.Withhold` with the withheld pointers of its
  type, as the catalog gives them (`s.o.Evidence.Type`), as the agent's tools do in `shown.go`.
- The people's `get_ledger` shows an `Evidence` entry's output as the agent's tools show it, through `(*Server).text`,
  then cut at `maxLedgerOutput` as now. An entry of which `text` can show nothing shows no output, with `text`'s reason.
  Other entries show their output as now.

- [ ] **Step 1: Amend the docs.** The people's view returns records and ledger entries without the fields that a type
  withholds, the same as the agent sees them; kubectl shows them whole, with the caller's own rights.

- [ ] **Step 2: Write the failing tests.** For a presence record whose workload holds `labels`, `namespaceLabels` and
  `namespaceAnnotations`: the people's `query_evidence` returns it without those three fields, and with every other
  field. `get_ledger` shows that record's entry without them. A record of a type that withholds nothing is returned
  byte for byte as the hub holds it.

- [ ] **Step 3: Run them and see them fail.**

- [ ] **Step 4: Implement,** and rewrite the comment of `peopleRecord`, which says a person gets the withheld fields.

- [ ] **Step 5: Run the gate and see it pass.**

- [ ] **Step 6: Commit.**

```bash
git add internal/agent/mcpserver docs/design/triage-plane.md docs/triage.md
git commit -m "fix: keep owner values out of the people's view, as out of the agent's"
```

---

### Task 4: the details of a record stay out of triage

The owner decided on 2026-12-07 to fix large SBOMs before V1. An image's SBOM record holds a compact list of its
packages, and the whole Syft document of each platform, which only the vulnerabilities collector's matcher reads. A
large image's record passes the ledger's 4 MiB per entry, so its cases aren't triaged at all, and each case's ledger
would keep its own copy of the record. A field that its type's schema marks `"x-vexplain-detail": true` is a detail: the
hub keeps it, rules and matchers read it and kubectl shows it, but the triage plane leaves it out of what it reads. It is
named for what a later version brings, a tool that reads one part of a detail on demand (designed now, built when a use
case asks for it).

**Files:**
- Modify: `internal/agent/evidence/hub.go`, `internal/agent/evidence/evidence.go`, `internal/agent/evidence/fake.go`,
  `sdk/evidence/schemas/ch.bedag.vexplain.sbom.v1alpha1.json`
- Test: `internal/agent/evidence/*_test.go`, `internal/agent/cases/*_test.go`, `internal/agent/mcpserver/*_test.go`,
  `sdk/evidence/sbom_test.go`
- Docs: `docs/design/triage-plane.md` (sections 11 and 13, and what comes later), `docs/triage.md` (the ledger, the
  limits as built, and what comes later), `docs/collectors.md` (where it says how a type marks the fields that an agent
  must not see)

**Interfaces:**
- `evidence.DetailKeyword = "x-vexplain-detail"`, beside `WithheldKeyword`. `evidence.Type` gains `Details []string`:
  the JSON pointers of the fields that a schema marks as details, found as the withheld marks are found, by the same
  walker, from the SDK's schema of the type and from every declaration's. A detail mark that the walker can't place
  marks nothing, and leaves the record whole: details are about size, never about secrecy. The withheld marks behave
  exactly as before.
- `(*Hub).Records` and the `Fake`'s return each record's data without its type's details (`Withhold` on `Details`).
  Everything in the triage plane reads records through them, so the case's hand-over, `query_evidence`, the people's
  `query_evidence`, the ledger's entries, `holds`, the size check of `cases.Included` and `cases.InputHash` all see the
  data without its details, alike in vexplain-mcp and in the triage controller. A change inside a detail alone doesn't
  make an Assessment Superseded.
- The SBOM schema marks each platform's `document` (`/platforms/*/document`) as a detail.

- [ ] **Step 1: Amend the docs.**
  - The design and `docs/triage.md` say what a detail is, that the ledger keeps a record without its details, and that
    the 4 MiB limit is on the record without them.
  - Both list "reading one part of a detail on demand" among what comes later: a tool that takes the type, the
    subject's key, a JSON pointer into a detail and, for a list, the value of one member that picks its elements, and
    writes that part as an entry of its own.
  - `docs/collectors.md` says when to mark a field as a detail.

- [ ] **Step 2: Write the failing tests.**
  - A schema with a detail mark, also behind a `$ref`, gives its pointer in `Type.Details`. One that the walker can't
    place gives none.
  - The withheld marks' existing tests pass unchanged.
  - `Records` returns an SBOM record without its platforms' documents, with every other field.
  - `cases.Included` hands over a record whose whole data passes 4 MiB and whose data without details fits.
  - Two records that differ only inside a detail give the same `InputHash`.
  - get_case's hand-over and `query_evidence` write the record without its details into the ledger.
  - The SBOM schema marks `/platforms/*/document`.

- [ ] **Step 3: Run them and see them fail.**

- [ ] **Step 4: Implement.**

- [ ] **Step 5: Run the gate and see it pass.**

- [ ] **Step 6: Commit.**

```bash
git add internal/agent sdk/evidence docs/design/triage-plane.md docs/triage.md docs/collectors.md
git commit -m "feat: leave the details of a record, such as an SBOM's documents, out of triage"
```
