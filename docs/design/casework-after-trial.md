# vexplain: casework after the analyst trial

- **Status:** approved on 2026-12-23, from the owner's design session of that day on what an analyst's trial of
  `vexplain-mcp` showed. Statements marked **[call]** were the designer's proposals. None was turned at the review, so
  they stand, and they are the first candidates to revisit. It is built by the plan in
  [docs/plans](../plans/2026-12-23-casework-after-trial.md).
- **Part of:** the [SOC's casework](soc-casework.md), whose sections 5.1 to 5.3 it changes, and one anti-goal of its
  section 2; its section 6.4 stands. It builds on the rows of the [fleet view](fleet-view.md) and on [what needs
  action](needs-action.md).
- **Covers:** what each model may read, what `vexplain-mcp`'s lookups answer, what a model reads of a rule and its
  results, the check that keeps a withheld field out of what a rule writes, what a person without a right is told, and
  the guide for analysts and admins. The quality of vexplain's own agent is a design of its own.
- **Decisions:** [0046](../decisions/0046-models-read-what-rules-write.md) and
  [0047](../decisions/0047-a-persons-agent-reads-as-the-person.md). Both change section 5.3 of the casework design, and
  0046 refines [0027](../decisions/0027-rules-are-expressions.md).

## 1. In one paragraph

An analyst tried `vexplain-mcp` on a live hub with an agent of their own, and wrote a ticket from what it found. Six
things got in the way: a group of cases couldn't be listed whole; the overview didn't say where a value's cases stand;
images checked in part read as "can't be judged"; a person without the right to decide got only a refusal; the agent
couldn't say why a case was `Immediate`; and `cannotTell`'s messages were cut where they differ. Each gets the answer
that the industry already gives: an opaque cursor that pages a group (MCP's own convention), counts in the overview,
reasons that a machine can group (Kubernetes' conditions), a refusal that names the role it lacks, and the rules' own
words for models: every message, every property, and what a rule's author says that it is for (as SARIF hands on a
rule's description). The last needs one guard: a rule may not write a field that its type withholds from models, and a
playbook with such a rule doesn't compile. All of it holds for every playbook, since an analyst's agent reads whatever
the analyst may read. Everything else is the docs: how to bind the roles, what a case is, and why a port-forward can't
reach `vexplain-mcp`.

## 2. Goals, non-goals, anti-goals

**Goals:**

- An analyst's agent may read everything in vexplain that the analyst may read, whichever playbook it belongs to.
- An analyst's agent lists every case of a group, with what a ticket needs, in a few calls.
- The overview lists what needs action in every playbook, and says where each value's cases stand, without a call for
  each value.
- A model can say why a case has its urgency, from what the rules say.
- "Withheld" means the same in rules as in evidence: no value that a type withholds reaches a model through what a rule
  writes.
- A person without a right learns which one, and whom to ask.

**Non-goals:**

- **The case key stays what each playbook says.** `container-cves` keys a case by vulnerability and package, so one
  image can hold several cases for one CVE. Playbooks of other findings, such as RBAC or ConfigMaps, choose their own.
- **No description of a vulnerability in its record.** The advisories server fetches it, and each finding names its
  sources' pages.
- **No owner for models.** A link to the dashboards, where people see owners, stands in for it.
- **No tools for new questions,** such as where a package runs, or whether every collector is up to date. They may come
  later.
- **No hint about sibling cases.** The guide explains them, and says how to see them together.
- **The agent's own judgement,** such as judging sibling cases together, is the agent quality's design.
- **A port-forward stays unsupported.**

**Anti-goals:**

- A second way to keep data from models beside `x-vexplain-withheld`, such as a list of allowed properties or a filter
  on text.
- Guessing at text: masking digits, parsing messages, cutting them where they might differ.
- Results that the hub writes again while nothing about their finding changed, as during an outage.
- A workaround where a well-known solution fits.

### 2.1 What each model may read

**An analyst's own agent may read everything that the analyst may read, whichever playbook it belongs to,** as far as
`vexplain-mcp` has a tool for it. A playbook's `triage` section stays the switch for vexplain's own agent alone. That is
the owner's decision, so that `vexplain-mcp` can serve any question about vexplain. It replaces the casework design's
anti-goal of "a model that reads more through a person than vexplain's own agent may", since the two aren't in the same
position:

| | vexplain's own agent | An analyst's agent, through `vexplain-mcp` |
|---|---|---|
| Who asks | nobody: it works a queue by itself, on a schedule too | a person who signed in |
| Who chose the model and its provider | the site's admin | the analyst, or their company |
| What it may read | the cases of playbooks with `triage`, and the evidence that the section names | every playbook's results and every type's evidence, as far as the person's rights go |
| What it may write | a proposal | Investigations and Verdicts, after the person's yes, and a proposal for a case that they took |

- **A field that its type withholds,** such as a workload's owner, stays hidden from both.
- **The person's own rights are the bound that fits.** With them, `kubectl` reads all of this too, and so does an agent
  that runs `kubectl` for the person: a narrower `vexplain-mcp` would keep little back, and send people around it. OWASP
  advises to run a model's tools in the user's own context, and GitHub's MCP server reaches no more than the user or the
  app whose credential it holds.
- **For the credentials use case,** it means that the overview gives an analyst's model the names of ConfigMaps, and of
  their keys that look like credentials, and never a value, which the collector doesn't record. The role for dashboards
  leaves that type's rows out, "since it says where credentials lie" ([fleet view](fleet-view.md), section 5.2): a
  dashboard can show the same to everybody who opens it, while `vexplain-mcp` answers one person, with that person's own
  rights.
- **Most of it holds today:** each tool asks for the person's rights first, and `get_evidence` answers for every type.
  What is missing is the playbooks without a findings line, which the overview leaves out (section 4).
- **What makes an answer readable comes with `vexplain-mcp`'s own right** **[call]**, as most of it does today: an
  image's name, the names of playbooks and rules, what a rule is for (section 5.4), and which playbooks, collectors and
  clusters can't answer. `soc-reader` doesn't cover the configuration, and without these an answer would show a bare
  digest, or read as a no.

## 3. A group, whole

`find_cases` with a value answers with each playbook's groups: the value's cases that stand alike, by their state and
what explains it, a proposal, a Verdict or the rule that settled them. A group counts its subjects, workloads and
cases, and names up to five workloads as examples. In the trial, a group named fewer images than it held, nothing said
so, and no tool listed the rest: the analyst's agent needed a `get_evidence` for each image that it knew, and couldn't
find the others.

### 3.1 The examples

- **Five stay,** as section 5.1 of the casework design has them.
- **They spread over the subjects** **[call]:** one workload of each subject in turn, then a second of each, until five
  are taken. Today `groupOf` takes each case's workloads, in the order of the cases' names, until it has five, so two
  workloads of one image take two places before a second image has one.
- **Each group says what they leave out** **[call]:** `subjectsLeft` and `resourcesLeft` count its subjects and
  workloads that no example names. Today a client has to subtract.
- **The answer's note says that a workload can stand in two groups** **[call]**, as when its image has the value in two
  packages, one settled and one open. In the trial, the groups of one value added up to more workloads than the overview
  counts, and nothing said why.

### 3.2 The rest of a group, page by page

- **Each group of a value carries a `cursor`** **[call]**, an opaque text. `find_cases` with that cursor, and nothing
  beside it, answers with the group's cases, each under its subject, and with a `nextCursor` while more are left. It is
  MCP's own convention for a list: the server makes the cursor, and a client hands it back unread.
- **A page holds as many cases as fit** the answer's 40,000 characters **[call]**, about 60 images with one case each on
  the sample's data. One image can hold many cases of one value, such as a vulnerability of Go's standard library in
  each of its programs, so a subject whose cases don't fit goes on on the next page.
- **Their order is their own** **[call]:** by the subject's cluster, group, kind, namespace and name, then by the case's
  name. It follows no count, so no case shows twice while results change. One that appears behind the cursor shows only
  in a new lookup, and the answer's note says so.
- **The cursor holds** a version, the value, the playbook, what tells the group apart (its state, and the proposal,
  outcome, Verdict or rule that explains it), and the last case shown, as JSON in base64url. It gives no right: the
  caller's rights are asked on each page, as on the first. Anybody can write one, so a page says its value, playbook
  and group only where a case of that group bears them out, the value quoted, since a collector can have written it; a
  group without a case answers with no subjects and the note alone, and no refusal repeats the cursor's words.
- **Each subject** comes with its `subject` as `get_evidence` takes it, its `name` with the registry, its
  `coveragePercent`, and its workloads: `resources`, as `cluster/namespace/kind/name`, up to 20 with `resourcesLeft`
  **[call]**.
- **Each case** comes with its Assessment's name, where it has one, and its `finding`: the fields of its key, and the
  rest as the fleet view's row holds it. A case whose entry passes an answer by itself shows its key alone, its long
  values cut, and ending in `…`, where the key is too long as well, and says `tooLarge`. A case whose row is a stale
  record's says `stale`: its entry, and a coverage taken from it, is the last known and not the current one.

```json
{
  "value": {"quoted": "CVE-2026-0002"},
  "playbook": "container-cves",
  "group": {"state": "Settled", "rule": "fix-available"},
  "subjects": [{
    "subject": {"group": "vexplain.bedag.ch", "kind": "Image", "name": "sha256:..."},
    "name": {"quoted": "artifacts.example/web:1.0"},
    "coveragePercent": 100,
    "resources": ["cluster-a/team-a/Deployment/web"],
    "cases": [{
      "finding": {"quoted": {"vulnerabilityID": "CVE-2026-0002", "packageID": "9f8e7d6c5b4a3921",
                             "packageName": "openssl", "packageVersion": "3.0.11-1",
                             "fixState": "fixed", "fixTarget": "3.0.13-1"}}
    }]
  }],
  "nextCursor": "eyJ2IjoxLCJ2YWx1ZSI6...",
  "note": "..."
}
```

### 3.3 Where a page's findings come from

- **From the fleet view's rows** **[call]**, not from the records. A record holds every finding of its subject, so a
  page would decode many times what it shows; a row is one entry of one record, with its type's columns. The subject's
  `name` and `coveragePercent` stand in the row as well.
- **One list for each page:** `evidencerows` with the field selector
  `type=<the findings type>,each=<the findings line's each>,data.<each>.<field>=<value>`, where `<field>` is the field
  of the key that holds the value; a value that stands in two of them takes two lists. The hub pages such a list as it
  pages every other.
- **Only the group's cases:** a value's rows also name subjects without a case, such as images that nothing runs any
  more, whose records stay, and images that only a CronJob or a bare Pod runs, which the playbook doesn't report on.
  The page matches each of its cases to its row by the fields of the key.
- **Where two clusters' records hold one finding,** the page shows a row that isn't stale before one that is, and then
  the newer **[call]**. A case without a row, as of a type without a schema, shows the fields of its key alone.
- **Withheld fields stay out by the hub's own rule:** a row shows a withheld field only to `get` on
  `evidencerows/withheld`, which `vexplain-mcp` never holds ([0029](../decisions/0029-evidence-as-rows.md)). Details
  stay out, as in every row, and text is quoted.
- **Rights:** `vexplain-mcp` first asks for the person what the hub asks of every reader of rows, `list` on
  `evidencerows` and `get` on the row of the findings type, by name. `vexplain-hub-soc-reader` grants both.
  `vexplain-mcp`'s own account gains `get` and `list` on `evidencerows`, for every type **[call]**: today it reads no
  rows, and the records that it reads already hold as much.

### 3.4 Why `vexplain-mcp` pages a group itself

- **A group is no label.** Its cases stand together by their Assessments and by the results of other rules, so the hub
  can't page by it, and its `continue` doesn't help. `vexplain-mcp` groups the value's results and pages the cases.
- **It keeps nothing between pages** **[call]**: each page reads the value's results, Assessments and rows again, as a
  lookup reads the first two today. So any replica answers any page, and a page costs a little more than a lookup. The
  hub's own paging bounds each of those reads.

## 4. The overview

Without a value, `find_cases` lists what needs action: for each playbook, a group for each value of the key's first
field and each urgency, with the rules that rated it. In the trial, the analyst's agent needed one more lookup for each
value, to tell what a rule settled from what was open and from what waited for a person.

**Each group counts its results by where they stand** **[call]**, in `resultsByState`, each result once, by the first
row that fits. The name differs from the `results` of a value's groups, which count by outcome:

| Count | Its results |
|---|---|
| `notJudged` | an error, also one of the playbook's triage rule |
| `waitingForEvidence` | the engine holds them open, since evidence is missing or stale (`missingEvidence`) |
| `decided` | the playbook's triage rule gave them: an agent's fail that counts, or what a Verdict says |
| `settled` | a fail from another rule |
| `awaitingVerdict` | a warn, with an agent's proposal that waits for a person (`triage.state`) |
| `open` | any other warn |

- **The words are those of the cases' states** (casework design, section 5.1). They count results, and not cases: a case
  that fails on one workload and warns on another is open as a case, and has a result in two of the counts. Only the
  counts that aren't 0 show. Of `OutOfCycle`, the list reads a playbook's first 10,000 results, as today, and says `cut`
  where there are more: then the counts, as `resources` and `cases`, are of those.
- **They come from what the list reads already.** The triage rule is the first of the playbook's rules, in their order,
  that reads the triage type, as `record_verdict` finds it today. `triage.state` is a property that this rule hands on,
  as the sample's does and as the reports need it. Where a site's rule doesn't, such a result counts as `open`.
- **Every playbook is on the list** (section 2.1), one without a findings line too. Today `find_cases` leaves such
  playbooks out, and nothing says so, though the use case of credentials in ConfigMaps rates each one that it knows
  `Immediate`. There, a group is one subject **[call]**: `subject` stands in place of `value`, and `field` and
  `evidence` are absent. A lookup by value stays with the playbooks that have a findings line, since the others have no
  value.
- **Each playbook lists its `evidenceTypes`** **[call]**, the types that its rules read, so that a client knows what
  else it can ask `get_evidence` for, such as how something outside the cluster reaches a workload.
- **The playbooks take turns** for the room of an answer **[call]**, a group each, so that one with a long list doesn't
  push the others out. Today the first by name takes all that it needs.
- **Each group has its messages and properties** (section 5.1), and each playbook the descriptions of the rules that its
  groups name (section 5.4).
- **`waitingForPeople` comes always,** 0 included: how many cases wait for a person's agent to take them, which is not
  how many proposals wait for a Verdict. Today it is absent at 0, which an agent read as a broken promise.

An answer, with a part of the properties:

```json
{
  "playbooks": [{
    "playbook": "config-secrets",
    "evidenceTypes": ["ch.bedag.vexplain.config-secrets.v1alpha1"],
    "ruleDescriptions": {"quoted": {"config-secret-known-format": "A value of the ConfigMap matches a known ..."}},
    "groups": [{
      "subject": {"cluster": "cluster-a", "kind": "ConfigMap", "namespace": "team-a", "name": "web-config"},
      "urgency": "Immediate", "rules": ["config-secret-known-format"],
      "resources": 2, "cases": 1, "resultsByState": {"settled": 2},
      "messages": {"quoted": ["a value matches a known credential format: API_TOKEN (generic-api-key)"]}
    }]
  }, {
    "playbook": "container-cves", "field": "vulnerabilityID",
    "evidence": "ch.bedag.vexplain.vulnerable-packages.v1alpha1",
    "evidenceTypes": ["ch.bedag.vexplain.exposure.v1alpha1", "ch.bedag.vexplain.triage.v1alpha1"],
    "ruleDescriptions": {"quoted": {"urgency": "For a workload that something outside the cluster reaches, or ..."}},
    "groups": [{
      "value": {"quoted": "CVE-2026-0002"},
      "urgency": "OutOfCycle", "rules": ["urgency"],
      "resources": 12, "cases": 7,
      "resultsByState": {"decided": 1, "settled": 8, "awaitingVerdict": 1, "open": 2},
      "messages": {"quoted": ["a fix exists: update openssl to 3.0.13-1", "no rule settled the finding",
                              "The image's web server runs the vulnerable code path."]},
      "properties": {"quoted": {
        "package": ["openssl 3.0.11-1", "openssl 3.3.1-r0"], "severity": ["High"], "epss-permille": ["430"],
        "known-exploited": ["false"], "vex.action": ["update openssl to 3.0.13-1"],
        "triage.state": ["AwaitingVerdict", "Decided"]
      }}
    }]
  }],
  "waitingForPeople": 0
}
```

## 5. What a model reads of a rule

### 5.1 Every message and every property

The owner decided that models read every message and every property of a result, the analyst's and vexplain's own
alike. Section 5.3 of the casework design let through only the urgency's three, `urgency`, `urgencyRule` and
`urgencyMissingEvidence`, which only the engine writes, since a rule's text could copy an owner's value. No rule that
vexplain ships does: the only withheld fields are the owner fields of `ch.bedag.vexplain.presence.v1alpha1`, and no
shipped rule writes them. Section 5.2 makes that a guarantee.

- **`find_cases`** gives each group, of a value and of the overview, its `messages` and its `properties`, each property
  with its distinct values. At most three messages and five values of a property show, the most common first;
  `messagesLeft`, and `propertiesLeft` for each property, count the rest **[call]**. The names of properties take their
  room in the texts' 4,000 bytes too, and `propertyNamesLeft` counts the properties that there was no room to name
  **[call]**.
- **The list comes before its texts** **[call].** On the sample's data, about 220 groups of the overview fit an answer
  with their counts alone, and 40 to 70 with their texts. So the groups go in first, as many as fit, and then the texts
  of the first ones, as many as fit beside them. `detailsLeft` counts the groups that show without theirs; a lookup of
  the value has them.
- **`get_case`** keeps the case's `results.propertyValues`, and shows its `messages` beside them **[call]**, with the
  same bounds and within the case file's token budget, of which they take half at most, so that the finding stays
  **[call]**. The line that deletes the values goes. `vexplain-mcp` gathers the
  messages itself, so `case.results`, which a playbook's conditions and validations read, stays as it is. Whoever works
  a case with their own agent then needs `list` on `results` as well **[call]**, which `soc-reader` grants.
- **They prove nothing.** A claim cites an entry of the ledger, and a message or a property is none. The agent's
  contract, `internal/agent/prompt/core.md`, says so **[call]**: today it says that everything the agent is given is an
  entry with an ID, which the counts of `get_case` aren't either.
- **All of it is quoted** for a person's agent, as text from others (casework design, section 10): a rule copies text
  from records, such as a package's name, and the triage rule copies a Verdict's message and properties, which people
  wrote.

### 5.2 The check

When a playbook compiles its rules with its types' schemas, `internal/rules` walks the checked tree of each expression
whose value a model can read. That holds for every playbook, with a `triage` section or without, since an analyst's
agent reads them all (section 2.1):

| Where a rule or a playbook reads a withheld field | What happens |
|---|---|
| `messageExpression`, `propertiesExpression`, and each variable that they use | refused: their values go to models |
| An input's `key` or `keys`, and the playbook's `findings.key` | refused **[call]**: a key is a name, and names show, in `meta`, in labels and in the names of cases |
| `condition`, `outcomeExpression`, `urgencyExpression`, and a variable that only they use | allowed: they choose among fixed values. Where one fails, the result's message says which, and not why **[call]**, since CEL's error can quote what it read |
| The triage section's `matchConditions`, an Investigation's too, its `validations`, and a `key` under its `evidence` | allowed: they pick cases and records. Where one fails, the message says which, and not why: so it is today for the last two, and new for the conditions **[call]**, whose error goes into the Investigation's status and into `start_investigation`'s answer |

- **Where:** in the playbook's compile, not the Rule's. A Rule compiles alone, without types, since it doesn't know
  which records it will read; the Playbook controller compiles it again with the schemas
  (`internal/playbook/compile.go`, `compileRule`). That compile already turns the playbook `Ready=False` with the
  reason `RuleInvalid` when a rule can't run, and the check reports the same way. A withheld `findings.key` gives
  `Invalid`, as every other mistake in the findings line.
- **What an expression reads,** the tree says, and not its text. `finding.match`, `finding['match']`,
  `dyn(finding).match` and `finding.?match` read one field. A computed key reads every member. `variables.x` reads what
  `x`'s own expression reads. A loop's variable, as in `map` or `exists`, stands for each member of what it loops over.
  It can take an input's name, and `.finding`, with a dot, still means the finding there.
- **A value that is read whole shows all that is in it,** so a bare `finding` with a withheld field in it is refused.
  `has(x)`, `size(x)` and a loop over `x` don't read `x` whole: they are refused at a withheld field or inside one, and
  allowed around one. So `presence.workloads.map(w, w.name)` compiles, though each workload has withheld labels. A loop
  with two variables also reads the names of a map's members, so it is refused where the members are withheld.
- **The marks are those that `vexplain-mcp` and the rows read** **[call]**: of every declaration that the hub holds,
  fresh or stale, and the SDK's own for a built-in type. The catalog types the rules from the fresh declarations alone
  while there are any. With those alone, a playbook would turn `RuleInvalid` and back with the heartbeat of the one
  cluster whose collector marks a field. A schema that the walk can't follow withholds all of its type, as today.
- **Results from before the check,** or from before a new mark, keep their text until the hub judges again, which it
  does as soon as the playbook compiles anew **[call]**.

A spike ran the walk over 41 expressions, in the hub's own CEL environment and with the shipped presence schema. None
that showed a withheld value passed. One form was refused without need: `filter` over a list whose entries hold a
withheld field, since it hands on whole entries. `map(w, <condition>, w.name)` says the same and passes, and the guide
says so. A form that the walk doesn't know reads all that it names, never less.

Trying the plan out then found three ways around the spike's walk, and closed them: a loop's variable with an input's
name, `variables` as a value, and the names of a map's members. After that, a tool made random expressions, and
evaluated the 136,380 that compiled over two sets of records, which differ in their withheld fields alone, though not in
how many there are, since `size` may show that. None told the two apart.

The code, as a sketch:

```go
// internal/playbook/types.go: the playbook's view of a type gains its withheld fields.
type Type struct {
	Subjects []schema.GroupKind
	Schema   common.Schema
	Withheld []string // JSON pointers of the fields that the type withholds from models; "" is all of it
	Conflict string
}

// internal/rules/rules.go: what compiles with the types.
type Declarations struct {
	Schemas       map[string]common.Schema
	Finding       bool
	FindingSchema common.Schema
	Withheld      map[string][]string // by input name, and "finding": the pointers that a model may not read
}
```

```go
// internal/rules/withheld.go: shows says whether reading p shows the withheld field at pointer f, both with * for any
// member. A value read whole shows what is in it; one asked only for its presence or its members doesn't.
func shows(p, f string, whole bool) bool {
	ps, fs := strings.Split(p, "/"), strings.Split(f, "/")
	for i := range min(len(ps), len(fs)) {
		if ps[i] != fs[i] && ps[i] != "*" && fs[i] != "*" {
			return false
		}
	}
	return whole || len(fs) <= len(ps)
}
```

The tests say what is refused and what is not:

```go
withheld := map[string][]string{"finding": {"/match"}, "presence": {"/workloads/*/labels"}}
cases := []struct{ name, field, expr, refused string }{
	{"a copy", "propertiesExpression", `{'match': finding.match}`, "reads finding.match"},
	{"inside a loop", "messageExpression", `presence.workloads.map(w, w.labels[0].value).join(',')`,
		"reads presence.workloads.*.labels"},
	{"through a variable", "messageExpression", `variables.m`, "reads finding.match"}, // m: finding.match
	{"a computed key", "messageExpression", `finding[variables.k]`, "reads finding.match"},
	{"the whole of it", "messageExpression", `string(finding)`, "reads finding.match"},
	{"an input's key", "inputs[team].key", `finding.match`, "reads finding.match"},
	{"a field beside it", "messageExpression", `presence.workloads.map(w, w.name).join(',')`, ""},
	{"a number", "messageExpression", `string(size(presence.workloads))`, ""},
	{"deciding on it", "condition", `finding.match.startsWith('AKIA')`, ""},
}
```

What an author sees, which names the withheld field, also where the expression reads more than that:

```yaml
kind: Playbook
metadata: {name: configmap-secrets}
status:
  conditions:
  - type: Ready
    status: "False"
    reason: RuleInvalid
    message: >-
      the rule cloud-key-in-configmap doesn't compile: spec.propertiesExpression: reads finding.match, which its type
      withholds from models (x-vexplain-withheld)
```

### 5.3 Who it touches

- **Collector authors** write nothing new. A mark now binds rules as well, so a new mark on a type that has shipped is
  a breaking change: a rule that writes the field stops compiling. Removing a mark breaks nothing. A schema that the
  walk can follow matters more than before: 2020-12, with no `$id` below its root.
- **Admins** configure nothing. What their rules write now goes to the model provider, for the analyst's model and
  vexplain's agent alike, so the RBAC on Rules and Playbooks is the first guard. A collector's upgrade can turn a
  playbook `RuleInvalid`, which its `Ready` condition and `vexplain_ready` show.
- **Playbook authors** write rules as before, and may decide on a withheld field: an urgency for one owner, say. They
  can't write one into a message, a property or a key, and the error names the expression and the field. What a rule
  says now has readers, a model and an analyst: its description, its message and its properties are worth wording for
  them.

### 5.4 What a rule is for

A model reads which rule gave the urgency, in `urgencyRule`, but not what that rule says. Its author has said it:
`spec.description` is there for that, both urgency rules of the sample have one, and the design of what needs action
counts on it, since a site's rule there "names the rule, whose description says why" (section 6). Nothing hands it on.

- **`find_cases` hands on the description of each rule that its groups name** **[call]**, in `rule`, `rules` or
  `urgencyRule`: once for each playbook, by the rule's name, as `ruleDescriptions`. SARIF does the same: a result names
  its rule by ID, and the run lists the description of each rule once. A rule without one shows by its name alone.
  `get_case` stays without them: what a case's agent has to judge, the playbook's instructions say.
- **The sample's descriptions say what the steps mean** **[call]:**

```yaml
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: Rule
metadata:
  name: urgency-not-exposed
spec:
  description: >-
    Nothing outside the cluster reaches the workload. OutOfCycle for a vulnerability that is known to be exploited,
    else Scheduled.
  # as today
---
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: Rule
metadata:
  name: urgency
spec:
  description: >-
    For a workload that something outside the cluster reaches, or may reach, as urgencyMissingEvidence then says.
    Immediate: known to be exploited, and an attack can be automated. OutOfCycle: known to be exploited, or an EPSS of
    10 % or more where an attack can be automated. Else Scheduled. An attack counts as automatable where a CVSS says
    AU:Y, or AV:N, AC:L, PR:N and UI:N, and where there is no CVSS of version 3 or 4.
  # as today
```

- **With the properties, that answers the trial's question.** `vulnerability-facts` writes `known-exploited` and
  `epss-permille`, and the description says what follows from them and what the workload's exposure has to do with it.
- **No property says whether something outside reaches the workload** **[call]**, though a note could write one. When a
  cluster's exposure collector goes away, that property would go from nearly every result there, and come back with the
  collector: the hub would write all of them twice, while hardly any urgency changes. The design of what needs action
  rules that out (section 4), and a test holds it.
- **The sample's other rules** say what they are for in a comment. It moves into their `description` **[call]**.
- **`vulnerability-facts` writes `package`** as well **[call]**, the package's name and version, such as
  `openssl 3.0.11-1`. The key's second field, the package's ID in the SBOM, means nothing to a person, and no result
  carries the name otherwise. It rests on the finding alone, so no outage changes it.

## 6. Reasons that a machine can group

`cannotTell.subjects` lists the subjects that a playbook couldn't judge, or judged in part: their own results, those
without a finding, that don't pass. It groups them by their messages with every run of digits masked, and shows the
smallest message of each group, cut at 200 characters. In the trial, that made images covered in part read as not
covered at all, and different causes that share a long start read alike.

- **The engine says why, in a word** **[call]:** each own result that doesn't pass gets the property `reason`, as a
  condition has one beside its message.

| `reason` | Outcome | When |
|---|---|---|
| `CoverageBelowMinimum` | warn | The findings source covers less of the subject than the playbook's `minCoveragePercent` |
| `CoverageUnknown` | warn | The findings source doesn't say how much of the subject it covers |
| `SourceStale` | warn | One findings source is stale beside fresh ones |
| `LabelsUnknown` | warn | The hub holds a stored pass open: only stale records list the resource, and the hub doesn't know its cluster's or namespace's labels yet |
| `FindingsStale` | error | Every record of the findings source is stale |
| `FindingsMissing` | error | No record of the findings source is about the subject |
| `FindingsMalformed` | error | The data holds no list where the findings line says, or an entry without its key |
| `PlaybookNotReady` | error | The playbook isn't `Ready` |

- **`cannotTell` groups by `reason`,** counts each one's subjects, and shows up to three of its distinct messages whole,
  each with how many subjects it has, and `messagesLeft` **[call]**. Nothing is masked or cut, and different causes are
  different reasons.
- **Each reason says what it means,** in a fixed sentence of `vexplain-mcp`'s, `means` **[call]**. For
  `CoverageBelowMinimum`: "The findings of these subjects are judged; what can't be said is that a subject holds no
  others." It comes with the range of the subjects' `coveragePercent` and the playbook's minimum.
- **A playbook without a findings line has no such list** **[call]:** all of its results are without a finding, and are
  its verdicts.
- **A result from before the change** has no `reason`. It groups by its message, whole, until the next run writes it
  again.

```json
"cannotTell": {
  "subjects": [{
    "reason": "CoverageBelowMinimum", "subjects": 12,
    "means": "The findings of these subjects are judged; what can't be said is that a subject holds no others.",
    "coveragePercent": {"min": 40, "max": 72}, "minCoveragePercent": 90,
    "messages": [{
      "message": {"quoted": "the findings source covers 61% of the subject, below the playbook's minimum of 90%"},
      "subjects": 3
    }],
    "messagesLeft": 7
  }]
}
```

## 7. A right that a person lacks

### 7.1 The roles stay

The three roles of the casework design's section 6.4 stay, and vexplain binds none: who works a case and who decides
it is the site's call. The owner decided against a manifest for a caller without the right: it would be a side door
around a role that the site keeps back, and the lead who applied it would become the author of another's decision.

- **The usual setup** binds all three roles to the SOC's analysts, who decide what they worked. Each Verdict names its
  author either way.
- **A site that wants a second person** on every pass, skip or warn binds `soc-decider` to its leads alone, together
  with `soc-reader`, and leaves them out of `soc-investigator`: a lead who holds both can decide what they worked. The
  others' proposals then wait for the leads in `list_assessments` with `awaitingVerdict`, and the ledger keeps who
  worked each case. An agent's proposed fail counts at once either way. GitHub's delegated alert dismissal has the same
  two shapes: whoever may write dismisses an alert, unless an organisation turns on reviews, and then a security manager
  approves each request.
- **The guide's example binds all three** **[call]**: today's binds the reader and the investigator, and leaves
  `vexplain-soc-decider` out, though its text names it. One line says how a site keeps a second person.
- **A sample does the same,** `config/samples/rbac_v1_soc_bindings.yaml` **[call]**, for one group that the site
  names. It stays out of `kustomization.yaml`, as the Verdict sample does, since it grants rights.
- **The guide's paragraph on the write tools** says that they answer with the manifest until `vexplain-mcp` may act for
  people. That holds for a caller with the right; one without it is refused (section 7.2).

### 7.2 The refusal names the role

The owner asked that a person who may not write learns which role they lack. Today's refusal names the right, as
Kubernetes' own "forbidden" does:

> the caller may not create verdicts.triage.vexplain.bedag.ch, which recording a Verdict needs: nobody was asked, and
> nothing was written

It keeps that, and adds the role that vexplain ships for it, and what happens meanwhile:

> You may not create verdicts.triage.vexplain.bedag.ch, which recording a Verdict needs, so nobody was asked and
> nothing was written. vexplain's role for it is soc-decider (vexplain-soc-decider as vexplain installs it): ask whoever
> grants roles at your site. Until then, somebody who may decide has to record the Verdict. The proposals that wait for
> one are in list_assessments with awaitingVerdict.

- **Every refusal for a right names its role** **[call]**, those of the reading tools as well:

| What the tool needs | vexplain's role | As the default install names it |
|---|---|---|
| To read results, Assessments, Verdicts, Investigations, the ledger, evidence and rows | `soc-reader` | `vexplain-hub-soc-reader` |
| To create or stop an Investigation, and, with `soc-reader`, to take a case | `soc-investigator` | `vexplain-soc-investigator` |
| To create or delete a Verdict | `soc-decider` | `vexplain-soc-decider` |

`soc-investigator` reads Investigations too, so a refusal names it alone for reading them when the right to write one is
lacking as well.

- **The role's name is vexplain's** **[call]**: `vexplain-mcp` can't know the roles that a site made of its own, nor a
  name prefix that an install changed, so it names the role as vexplain ships it and as the default install names it.
- **Every person still sees every tool,** and learns what they lack when they call one. Listing only the tools that a
  person may use would leave them guessing what they lack, and rights change while a client keeps its list.

### 7.3 What a client can tell from a tool

Every tool says what it does with MCP's tool annotations **[call]**, by which a client can let reads through and ask
before a write. They are hints, which a client believes of a server that it trusts, and they guard nothing: before
`vexplain-mcp` writes or deletes an Investigation or a Verdict in a person's name, it asks them for a yes, as today.

| Tools | `readOnlyHint` | `destructiveHint` | `openWorldHint` |
|---|---|---|---|
| `find_cases`, `get_assessment`, `list_assessments`, `list_verdicts`, `get_ledger`, `get_evidence`, `get_investigation`, and the case tools `get_case`, `query_evidence`, `search_evidence`, `read_evidence` | `true` | | `false` |
| `start_investigation`, `record_verdict`, `take_case`, `submit_proposal`, `submit_no_verdict` | `false` | `false` | `false` |
| `stop_investigation`, `withdraw_verdict`, `return_case` | `false` | `true` | `false` |

- **The case tools count as reading** **[call]**, though each call writes a ledger entry: that entry records what the
  agent read, and isn't a change that the person asked for.
- **A tool that `vexplain-mcp` forwards** from another MCP server, such as the advisories server's `fetch`, keeps the
  annotations that its server gives **[call]**.

## 8. The guide

- **What an analyst's agent reads, its provider gets.** That is whatever the analyst may read (section 2.1), so binding
  `soc-reader` decides both, and the guide says so to the admin who binds it. What the credentials collector finds is
  part of it: the names of ConfigMaps, of their keys and of the workloads that read them, and never a value.
- **RBAC can't keep one playbook's results back,** and the guide says that too. Whoever may list `results` gets those of
  every playbook, and whoever may list `hubevidences` the records of every type. A role for dashboards that lists
  results shows the credentials use case's as well, though it leaves the type's rows out.
- **Where a vulnerability's description comes from.** Records don't hold it: the vulnerabilities collector leaves
  Grype's description out on purpose. Each finding names its sources' own pages in `references`, and an agent that
  works a case can fetch an advisory with the advisories server's `fetch`.
- **A case is one finding.** In `container-cves`, a finding is a vulnerability in one package, so an image can hold two
  cases of one CVE, one fixed and one not, or one decided and one waiting. The guide says to read them together before
  deciding: they can stand in different groups, and `get_evidence` for the image, with the CVE as its search, shows
  every package that has it.
- **What `updateTarget` means:** the highest fix of the package's vulnerabilities in the image, so it can stand beside a
  `fixState` that isn't `fixed`. The type's schema says it too once its next change ships **[call]**: a change of a
  schema alone leaves the type untyped while a rollout is under way, which isn't worth one sentence.
- **Who owns a workload:** `vexplain-mcp` names no owner (section 2). With `--owner-link`, a URL with `{value}` in it,
  each value's answer carries `ownerLink`, one click to the dashboards' table of that value's workloads with their
  owners **[call]**. Without it, the note says that the fleet view shows owners. The values `.` and `..` get no link,
  since a path reads them as steps, escaped or not. One link serves every value, and the example's dashboard looks up
  vulnerability IDs only, so for any other value its table is empty, which says nothing about who is affected.
- **Reach `vexplain-mcp` at an address of its own.** The first paragraph after the tool list in "Reach `vexplain-mcp`
  from outside" becomes:

  > **`vexplain-mcp` must be reachable at an address of its own:** an Ingress, a Gateway route or a LoadBalancer
  > Service, with a certificate that names that host. Give `--external-url` that URL of `/mcp`. A `kubectl
  > port-forward` doesn't work, for two reasons:
  > - **The MCP library refuses it.** A request that reaches the pod on its loopback address, as a port-forward's
  >   does, must name a loopback host, such as `Host: localhost`; any other host gets 403, as a guard against DNS
  >   rebinding.
  > - **The certificate doesn't fit.** The serving certificate names only the Service and no loopback host, so the
  >   client's TLS check fails.
  >
  > A sign-in at an identity provider needs the public address as well: a client checks that the metadata's
  > `resource` is the URL that it called.

## 9. Approaches

| Question | Chosen | Considered |
|---|---|---|
| What an analyst's agent may read | What the analyst may read, in every playbook | Only playbooks with `triage`, as for vexplain's own agent: the analyst, and an agent that runs `kubectl` for them, read the rest anyway |
| How a withheld field stays out of what rules write | The check at the playbook's compile, and every property for models | Docs and RBAC on Rules alone: rests on every author's care. A list of properties that models may read: a second list beside the schemas' marks. No rule reads a withheld field at all: simpler to check, but a site could no longer rank by owner |
| Why a case is urgent | Every property, and the rule's own description | A note that writes each fact, such as whether something outside reaches the workload: an outage rewrites all results of a cluster. A text for each rule in `vexplain-mcp`: code that knows a site's rules |
| How to page a group | An opaque cursor over `vexplain-mcp`'s own grouping | The hub's `continue`: a group is no label. An `after` with a subject's name: the client builds it, where MCP's cursors are opaque. A tool of its own, `list_cases`: one more tool with the same arguments |
| Where a page's findings come from | The fleet view's rows | The records: each holds every finding of its image, many times what a page uses |
| What gives way in a long overview | The texts, then the groups | The groups first: less than a third of the list would show. A cursor for the overview too: more calls for a list that is read at a glance |
| How the overview tells what waits for a person | The result's `triage.state` | The Assessments: one more list of all of them for each call |
| How `cannotTell` groups its subjects | By a reason that the engine sets, as Kubernetes' conditions have | Masking digits and cutting messages in the middle: guesses at text |
| What a person without a right gets | A refusal that names the role; the guide binds all three | The manifest, to hand on: a side door, and the author blurs. One role for working and deciding: no second person without a site's own roles |
| Who owns a workload | A link to the dashboards | A namespace label for models: an owner fact at the model provider |
| Sibling cases | The guide, and `get_evidence` with the value as its search | A hint in `list_assessments`; a `differs` list in the value view |
| A vulnerability's description | The advisories server, and `references` | Grype's description in the record: a change of the schema, and bulk in every record |
| A case's key | Per package, as the playbook says | Per image: one decision would hide a package, and other playbooks key otherwise |

## 10. What can go wrong

- **A collector's upgrade adds a mark,** and a playbook stops compiling. Its `Ready` condition says why, with the
  rule, the expression and the field, and the alert on `vexplain_ready` fires. The fix is the rule's. The mark counts
  also while the cluster of that collector is out of reach, as long as the hub holds its heartbeat.
- **A rule or a match condition that decides on a withheld field fails,** and the message says which expression, and not
  why. The author finds the cause in the record, which `kubectl` shows whole.
- **A cursor from an older version** of `vexplain-mcp`: the cursor carries a version, and an unknown one is refused
  with "start the lookup again".
- **Rule text carries an instruction,** written by a collector's data or by a person: it is quoted, as all text from
  others is.
- **An exposure collector goes away:** nothing that this design adds changes a result, so the hub writes no more than
  today.

## 11. What changes in vexplain

- **Rules and playbooks:**
  - `internal/rules/rules.go`: `Declarations.Withheld`; `compile` keeps each checked tree, and checks the message, the
    properties, the variables that they use, and the keys of the inputs. An expression that reads a withheld field and
    fails gives no more than its field's name, also for an outcome or an urgency that is none.
  - `internal/rules/withheld.go`, new: the walk and `shows`. It compares names as the schema writes them, so
    `finding.owner__dash__team` is `owner-team`. The test that `evidenceschema` has doesn't serve here: it drops the
    `*`, and so misses a field of a map that a rule selects by name.
  - `internal/playbook/types.go`: `Type.Withheld`.
  - `internal/catalog/catalog.go`: `viewOf` fills `Withheld` by `evidenceschema.MarksIn`, from every schema that a held
    heartbeat declares for the type and from the SDK's own, and `entry.same` compares it, so that a change of marks
    alone compiles the playbooks again.
  - `internal/playbook/compile.go`: `compileRule` passes the marks, those of the findings type under its `each` as the
    finding's own; a mark at or above that list withholds the whole finding. The check of `findings.key` comes before
    the returns for a type that nothing produces or that is untyped.
- **Match conditions:** `internal/agent/cases` names the condition that fails for a case, and says why nowhere, in no
  log either, since the cause can quote the finding. One that doesn't compile still says why, since that error holds no
  data.
- **The engine:** `internal/playbook/findings.go` and `judge.go` set `reason` on each own result that doesn't pass, and
  `internal/controller/hub/results.go` on the pass that it holds open; `api/fleet/v1alpha1` names the property beside
  `PropertyUrgency`.
- **`vexplain-mcp`:**
  - `lookup.go`: the examples spread; `subjectsLeft` and `resourcesLeft`; the cursor and its pages; the overview's
    `resultsByState`, its playbooks without a findings line, and `evidenceTypes`; messages, properties and
    `ruleDescriptions` in both lists; `fitAnswer` places the groups by turns, and then their texts; `waitingForPeople`
    always; `ownerLink`; the notes.
  - `cannottell.go`: groups by `reason`, with `means`, the coverage range and whole messages.
  - `casefile.go`: `propertyValues` stay, and `counted` gathers the messages.
  - `people.go`, `investigations.go`, `verdicts.go`, `take.go`: each right that a tool asks for names its role, and
    every refusal says it; working a case asks for `list` on `results` too; each tool's annotations, and `forward.go`
    passes on a forwarded tool's.
  - `cmd/mcp`: `--owner-link`. Its role gets `get` and `list` on `evidencerows`, by a marker.
  - `internal/agent/prompt`: `core.md` says what the case's messages and properties are, and that no claim rests on
    them; `guidance.md` names them beside the counts.
- **Samples:** in `config/samples/config_v1alpha1_rule.yaml`, every rule has a `description`, those of the urgency rules
  say what the steps mean, and `vulnerability-facts` writes `package`; `rbac_v1_soc_bindings.yaml` is new, and
  `kustomization.yaml` says why it isn't listed.
- **Docs:**
  - `docs/triage.md`: what an analyst's agent reads, and so its provider; the third right that working a case takes;
    `find_cases`' cursor, pages, counts, texts and descriptions; `cannotTell`'s reasons; that the model sees a case's
    messages and properties, and that the ledger doesn't hold them; the bindings and a second person; the write tools'
    paragraph; the port-forward paragraph; the guide's lines on descriptions, cases, `updateTarget` and owners.
  - `docs/collectors.md`: a mark binds rules too, and a new mark breaks the rules that write its field; `map` with a
    condition in place of `filter`; what a rule's description is for.
  - `docs/design/soc-casework.md`: a line under its status that points here for sections 5.1 to 5.3, and for the
    anti-goal that section 2.1 replaces. `docs/design/triage-plane.md`, section 7: the model sees `propertyValues`.
    `docs/design/needs-action.md`, section 5: the sample's new descriptions.
  - Decisions 0046 and 0047.

The [plan](../plans/2026-12-23-casework-after-trial.md) cuts it in seven pull requests **[call]**: these documents; the
check; what models read, with the sample's rules; the examples and the overview; the pages; the reasons; the roles, the
annotations and the guide. The check comes first, so that no model reads a message before it holds.

## 12. Testing

All of it on kind, with a cluster and a kubeconfig of the builder's own.

- **The walk:** the table of section 5.2, and `has()`, optional selection (`.?`), a map built in the expression, a
  list's index, a name with a dash, a variable that uses another, `filter`, and a rule with two inputs.
- **The compile:** a playbook with a rule that writes a withheld field is `RuleInvalid` with the message of section
  5.2, and so is one whose input's key reads it; a `findings.key` on such a field is `Invalid`, also while the type is
  untyped; a rule that only decides on it compiles. The marks of a stale declaration count beside a fresh one without
  them, and a change of marks alone compiles again.
- **The engine:** one test for each `reason` of section 6; a condition, an outcome and an urgency that read a withheld
  field and fail leave its value out of the message, and so does a match condition, in the Investigation's status and in
  `start_investigation`'s answer; and with the samples, a cluster's exposure collector that goes away changes only what
  needs action, as `TestAnOutageOfTheExposuresChangesOnlyWhatNeedsAction` holds today.
- **`vexplain-mcp`:**
  - the examples: two workloads of one image take one place before a second image has its first;
  - `subjectsLeft` and `resourcesLeft`;
  - the cursor: three pages in a row; a version it doesn't know; an argument beside it; a case that appears behind the
    cursor; two subjects of one name in two namespaces; a subject whose cases pass one page;
  - the rows: one of an image without a case stays out; each case finds its row by its key; of two clusters' rows, the
    fresh one shows; a case without a row shows its key;
  - the overview: each count of section 4, with the triage rule found as `record_verdict` finds it; a playbook without a
    findings line and without `triage`; two playbooks that both have more groups than fit; `waitingForPeople` at 0;
  - messages and properties, their bounds and their quotes; more groups than fit with their texts; a rule with a
    description and one without;
  - `get_case`: `TestTheModelSeesNoPropertyValueOfTheResults` turns round, and the validations read what they read
    today;
  - each tool's refusal and the role that it names, and each tool's annotations;
  - `cannotTell` by reason, and a result without one.
- **End to end:** in phase 4, a playbook whose rule writes presence's workload labels into a property turns
  `RuleInvalid`. In phase 7, `find_cases` pages a group over two images with two packages of one CVE, and a caller
  without `soc-decider` gets the refusal that names it. The test that no model sees an owner's label stays as it is.
- **The trial's questions again,** on kind with the samples, by an analyst's agent: that spends a real model's tokens,
  so it waits for the owner's yes.

## 13. Left to the builder

- The names of the new fields, where one collides with a name that is there.
- The cursor's encoding, beyond what section 3.2 says.
- The bounds: workloads for each subject, messages and property values for each group, messages for each reason.
- A CEL form that section 5.2 doesn't name: the walk treats it as reading all of what it names, never less.

## 14. Sources

- [MCP: pagination](https://modelcontextprotocol.io/specification/2025-06-18/server/utilities/pagination), an opaque
  cursor and `nextCursor`.
- [MCP: tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools), what a client may make of a
  tool's annotations, and [the schema](https://modelcontextprotocol.io/specification/2025-06-18/schema), their names and
  defaults.
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), a result's `ruleId` (section 3.27.5),
  and the tool's `rules` with their descriptions (sections 3.19.23 and 3.49).
- [Kubernetes API conventions](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/api-conventions.md#typical-status-properties),
  a condition's `reason` and `message`.
- [Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/), user-facing roles that a cluster
  binds itself.
- [OWASP LLM06:2025](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/), its advice to run a model's tools in
  the user's context.
- GitHub's MCP server, [what it can
  access](https://github.com/github/github-mcp-server/blob/main/docs/policies-and-governance.md).
- [GitHub: delegated alert dismissal](https://docs.github.com/en/code-security/concepts/security-at-scale/delegated-alert-dismissal).
- [CodeQL: data flow](https://codeql.github.com/docs/writing-codeql-queries/about-data-flow-analysis/), which values a
  variable can hold and where they go, and taint tracking.
- [CEL-Go](https://github.com/google/cel-go), the checked expression tree that the walk reads.
