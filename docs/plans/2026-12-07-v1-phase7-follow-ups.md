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
