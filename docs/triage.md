# Running the triage plane

The data plane's rules settle what evidence can prove and leave the rest open, as a warn. The triage plane takes those
open findings, one case at a time. An agent investigates a case with the evidence that its playbook names and with
tools, and its run ends in a proposal. A person decides with a verdict, for one case or for many. This guide is for
whoever runs the triage plane and whoever uses it, in the order they meet it. [The design](design/triage-plane.md)
gives the reasons, and the [data plane](design/data-plane.md) the playbooks that it builds on.

```mermaid
flowchart LR
  PB[Playbook with a triage section] --> INV[Investigation]
  INV -->|selects open cases| AS[Assessment: the agent's proposal]
  AS -->|a person writes| V[Verdict]
  V -->|decides| AS
  AS -.-> LE[(Ledger: what the agent read and called)]
```

- **A case is one finding of one playbook on one subject:** one vulnerability in one image, however many workloads run
  the image. It is open while one of its results is a warn, other than a warn that the engine holds open for missing
  or stale evidence, which it marks with the property `missingEvidence`. A case whose warns all carry that mark waits:
  once the evidence is back, the rules settle it, or it opens.
- **An Assessment is the record of the agent's work on one case.** vexplain creates it, never a person, and it holds the
  case's latest run: the proposal, or why there is none.
- **A proposal settles nothing.** A proposed fail counts at once. A proposed pass, skip or warn waits until a person
  says so with a Verdict.
- **The agent works through `vexplain-mcp` alone,** which gives it the case, reads evidence and calls tools for it,
  writes the ledger and checks every proposal. Whatever the agent reads lands in the ledger first.
- **It runs on the hub.** The default install and the hub's install deploy `vexplain-mcp`, `vexplain-agent` (vexplain's
  own runner) and the advisories server in a namespace of their own, `vexplain-triage`; a spoke's install doesn't. The
  triage plane never writes a result or a report.

| Kind | Scope | Written by | Is |
|---|---|---|---|
| `Playbook.spec.triage` | cluster | an admin | opts a playbook in, and says what a pass needs |
| `ModelConfig`, `AgentProfile`, `MCPServer` | cluster | an admin | the model, who investigates within which limits, and the tools |
| `Investigation` | namespace | whoever may spend tokens | selects the cases that the agent judges |
| `Assessment` | cluster | vexplain | the agent's work on one case |
| `Verdict` | cluster | a person | a decision for the Assessments that its selector matches |
| `LedgerEntry` | cluster, `fleet` group | `vexplain-mcp` | one thing that a run was given or called |

vexplain binds no role for Investigations, Verdicts or Assessments: grant them as your organisation decides. It ships
`vexplain-hub-soc-reader`, which reads them, and `vexplain-soc-investigator` and `vexplain-soc-decider`, which write
them, with kubectl or, once [`vexplain-mcp` acts for people](#let-vexplain-mcp-act-for-people), through it in the
person's name. A [sample](../config/samples/rbac_v1_soc_bindings.yaml) binds all three to one group. Whoever may create
Investigations in a namespace decides who spends tokens there, and whoever may create Verdicts decides what counts. The
audit log of the API server says who did, and each Investigation and Verdict names its author.

- **What an analyst's agent reads, its provider gets.** Through `vexplain-mcp`, that is whatever the analyst may read,
  in every playbook, with a `triage` section or without, so binding `vexplain-hub-soc-reader` decides both. What the
  config-secrets collector finds is part of it: the names of ConfigMaps, of their keys and of the workloads that read
  them, and never a value. What a type [withholds](collectors.md#fields-that-an-agent-must-not-see) isn't.
- **RBAC can't keep one playbook's results back.** Whoever may list `results` gets those of every playbook, and whoever
  may list `hubevidences` the records of every type. So the dashboards' role, which lists results, shows the
  config-secrets playbook's as well, though it leaves the type's rows out.

## Enable a playbook

A playbook sends its open findings to the agent only with a `triage` section. The sample
[`container-cves`](../config/samples/config_v1beta1_playbook.yaml) has one:

```yaml
spec:
  triage:
    agentProfileRef: {name: default}
    instructions:
      configMapKeyRef: {name: container-cves-instructions, key: instructions.md}
    evidence:
      include:                                  # in the case from the start
      - {name: sbom, type: ch.bedag.vexplain.sbom.v1}
      onDemand:                                 # the agent may ask for it
      - {name: presence, type: ch.bedag.vexplain.presence.v1}
    matchConditions:
    - name: only-open
      expression: case.results.warn > 0
    validations:
    - name: sbom-covers-the-image
      expression: >-
        evidence.sbom.exists(r, !r.stale && r.coveragePercent >= 90)
      message: The SBOM covers less than 90% of the image, so a pass or a skip can't be proposed.
    - name: pass-cites-the-sbom-and-an-advisory
      expression: >-
        proposal.cited.exists(e, e.name == "sbom" && !e.stale) &&
        proposal.cited.exists(e, e.kind == "ToolResult" && e.ok && e.tool == "advisories__fetch")
      message: A pass must cite a fresh SBOM and an advisory page.
```

**A few seconds after each edit, look whether the section is right:**

```sh
kubectl get playbooks
```

The column `Triage` is `True` when every expression of the section compiles. If it is `False`,
`kubectl describe playbook <name>` says which one is wrong and where, or the first one if several are. Until it is
mended, none of the playbook's cases is handed out and no proposal is taken, and its rules go on judging. A field of a
record's `data` that is misspelled doesn't show here, but when a case runs.

- **`agentProfileRef`** names the AgentProfile: the runner, its model, its MCP servers and its limits.
- **`instructions`** are the use case's procedure, inline up to 16 KiB or from a ConfigMap in the hub's namespace. The
  sample's [instructions](../config/samples/config_v1beta1_playbook_instructions.yaml) are a ConfigMap, and a profile's
  take the same form. The agent reads vexplain's contract first, then the playbook's, then the profile's, and the
  Investigation's note last: the later ones can't change the contract.
- **`evidence` is all the evidence that the agent gets.** `include` lists the types that are in the case from the
  start, and `onDemand` the types that the agent may read when it wants them. Both are records that the hub already
  holds. An entry is `{name, type, key?}`, as a rule's input: without a key it means the records about the case's
  subject. A name has letters and digits, with a small letter first. A name and a type each stand once across the two
  lists. Under `include`, a type about something else, such as the exposure of workloads for an image, needs a `key`:
  without one, the record never comes, and every case waits. Without `evidence`, the agent gets the finding alone.
- **A type needs a producer.** While no installed collector serves a type under `evidence`, an Investigation of the
  playbook reports `Ready=False` with the reason `EvidenceTypeNotServed`, names the type and hands out nothing.
- **`matchConditions`** narrow the playbook's cases for every Investigation. Every expression is CEL over `case`, which
  holds the playbook, the subject, the `finding` (the finding's entry in the findings record) and `results`, the counts
  of the case's results with the distinct values of each property. Where one fails for an open case, the Investigation
  says which, and not why (a case whose warns wait for evidence only counts as waiting), since the error can quote the
  finding: most often the finding lacks a field, which `has()` tells.
- **`validations`** say what a pass or a skip needs. Each is CEL over three things:
  - `case`, as above;
  - `evidence.<name>`, the list of the run's records of a type under `include`. A record has `type`, `source`,
    `cluster`, `subject`, `resources`, `time`, `coveragePercent`, `stale` and `data`. What is in `data`, the type's
    schema says;
  - `proposal`: what was submitted, and `cited`, the entries that its claims cite. An entry has `kind`, `tool` and
    `ok`, for a record also its fields, and `name`, which is `""` for an entry that is no record of a type under
    `evidence`, and for the one that holds the case's finding.

  Where a record must be there, ask for a fresh one, with `!r.stale`. An expression that is false, fails or runs past
  its cost limit rejects the proposal with the validation's message. **A playbook without any gets no pass and no skip
  from the agent,** only fail and warn.

**To hold a pass back because of what a record says,** list the record's type under `include`, and ask that no record
says it. With this validation, the agent can propose no pass and no skip for an image that runs in the namespace
`shop`:

```yaml
    evidence:
      include:
      - {name: presence, type: ch.bedag.vexplain.presence.v1}
    validations:
    - name: not-in-shop
      expression: >-
        !evidence.presence.exists(r, r.data.workloads.exists(w, w.namespace == "shop"))
      message: The image runs in the namespace shop, so a pass or a skip can't be proposed.
```

If there is no presence record, or its field has another name, the expression fails and the pass is refused. Four
things can still let a wrong pass through:

- **What the agent didn't cite.** It can read a record and not cite it. Ask `evidence.<name>` for what must not be
  there, and not `proposal.cited`.
- **Asking whether a field of `data` is there,** with `has()`, `.?` or `in`. If the field's name is misspelled or gone,
  the answer is no, and nothing reports it. Ask only for a field that the type's schema leaves optional, check its
  spelling, and look at it again when you change the type's version. A field that the schema marks as a detail, such as
  an SBOM's `document`, is never there, since the triage plane reads records without it. `coveragePercent` is missing
  when the collector states none. Compare it without asking whether it is there, and the pass is refused.
- **Asking for one record that is fine,** `evidence.presence.exists(r, !…)`. An image has a presence record for each
  cluster that runs it, and one that is fine is enough. Don't use `exists_one` for what must not be there either:
  `!evidence.presence.exists_one(r, …)` is also true when two records say it.
- **Asking a list that is cut.** A presence record lists at most 16 `pods` of a workload, and a record at most 4096
  `resources`. Don't ask them for what must not be there. `workloads` lists all that are in vexplain's scope. A
  namespace or a pod that the cluster's `spec.scope` leaves out is never there. The type's schema says which lists are
  cut.

When you take a new version of a type, or write a new validation, run one case first: a field that isn't there shows
only then, in the reason for which the proposal is refused. Mending a validation doesn't undo an earlier decision, so
look through those of the playbook.

**Under `include`,** all the records that the hub holds are in the case, none of them stale, and a decision stops
counting once one of them changes or another comes. A type under `onDemand` isn't under `evidence`, since the agent may
not have asked for it.

The check of a proposal is code, and no model. It holds for every playbook that a claim cites entries of the run that
exist and didn't fail, and that a pass or a skip cites at least one fresh record or one result of a tool, since
context, a stale record and a failed call support nothing. Then the playbook's validations run. A rejected proposal
goes back to the agent with everything it missed, once; a second rejection ends the run without a verdict, with the
reason `ValidatorRejected`. A pass that gets through still needs a Verdict, and one that already selects it decides it
at once.

## Give the agent a model

vexplain's runner drives a model that speaks the OpenAI API with tool calls. It needs a ModelConfig, and the API key in
a Secret.

```sh
kubectl create secret generic llm-api-key -n vexplain-triage --from-file=api-key=./api-key
kubectl label secret llm-api-key -n vexplain-triage vexplain.bedag.ch/llm-api-key=true
kubectl apply -f config/samples/config_v1alpha1_modelconfig.yaml
```

- **The Secret** is in the namespace of `vexplain-agent`, `vexplain-triage` in the default install, and carries the
  label `vexplain.bedag.ch/llm-api-key: "true"`. Only `vexplain-agent` reads it, and the manager never does. A
  ModelConfig that names a Secret without the label reports `SecretNotFound`.
- **The ModelConfig** names the endpoint (HTTPS only), the model exactly as the endpoint's `/models` lists it, and the
  model's `contextWindowTokens`, which compaction and the limits depend on. It reports `Ready` once the endpoint
  answers with the key. `caBundle` holds the PEM certificates that check the endpoint's certificate, and then they
  alone, in the runner's requests and in the probe; without it, the system's roots check it. The other reasons of a
  ModelConfig that is not ready are `Unauthorized`, `ModelNotFound` and `EndpointUnreachable`.
- **The AgentProfile named `default`** is created at start and never changed again. It runs vexplain's runner with the
  ModelConfig named `default`, and the limits of the
  [sample](../config/samples/config_v1alpha1_agentprofile.yaml). It is `Ready` once its instructions, if it names a
  ConfigMap, and its ModelConfig exist and the ModelConfig states its context window, which the runner compacts and
  stops by. The reasons of a profile that is not ready are `InstructionsMissing`, `ModelConfigMissing` and
  `ContextWindowUnknown`. Keep the profile's limits within the window: vexplain doesn't check that they fit.
- **The limits** bound the agent's work. `maxConcurrentCases` and `timeoutSeconds` are the hub's and hold for every
  runner: at most so many cases of a profile run at a time, or of each person where the profile leaves its cases to
  people's agents, and the rest wait as `Queued`; a case's deadline starts when it is handed out. The others are
  vexplain's runner's: model calls with tools (`maxSteps`), tokens in all (`maxTokens`), the budget for the last call
  at a limit (`reservedTokens`), and how much of a tool result and of the case the model sees. Above
  `compaction.triggerPercent` of the window, older tool results are replaced by one line that names the entry, in the
  request alone. A run that hits a limit asks for no verdict, with the limit as the reason, and never guesses.

## Ask for an investigation

An Investigation selects the open cases of one playbook and asks the agent to judge them. It is the only thing that
spends tokens.

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Investigation
metadata:
  name: cve-2026-0001
  namespace: team-a
spec:
  playbookRef: {name: container-cves}
  resultSelector:
    matchLabels:
      finding.vexplain.bedag.ch/vulnerabilityID: CVE-2026-0001
  trigger:
    type: Once                                  # Once | Schedule | Continuous
  state: Disabled                               # Enabled | Disabled
  maxCases: 50
  context: |
    Only images that serve HTTP/2 are affected.
```

- **Count before you spend.** Create it with `state: Disabled`, as the
  [sample](../config/samples/triage_v1alpha1_investigation.yaml) is. A disabled Investigation hands out nothing, and
  still counts what it matches, which costs no tokens: `status.cases.matched`, and `status.impact`, the resources,
  namespaces and clusters behind the matched cases. Enable it once you have read them:

  ```sh
  kubectl get investigation cve-2026-0001 -n team-a -o jsonpath='{.status.cases}{"\n"}{.status.impact}{"\n"}'
  kubectl patch investigation cve-2026-0001 -n team-a --type merge -p '{"spec":{"state":"Enabled"}}'
  ```

- **`resultSelector`** picks cases by the labels of the playbook's results. A case is picked when one of its
  results carries the labels, and is then read whole, with its results elsewhere too, so `status.impact` counts them
  all. A broad selector, such as a cluster's label, picks most cases and costs one read per picked case in each pass.
  An empty selector is refused, since it would pick everything. Without one, every result of the playbook is read.
- **`trigger`:** `Once` selects once. `Schedule` selects again at each time of a five-field cron expression, in UTC.
  `Continuous` keeps selecting as cases open.
- **`maxCases`** caps the cases that it hands out: in all for `Once` and `Continuous`, per run for `Schedule`. Each
  case counts once, also one that ends with no verdict or with a failed runner. A case is handed out again after a
  failed hand-out, up to five times in a run, so its tokens can reach five times what one run costs.
- **`context`** is a note for the agent, at most 4096 characters, immutable. It directs the investigation and is never
  proof. Everything else in the spec but `playbookRef`, which is immutable too, may change.
- **A case is judged once for the fleet,** and again only when its evidence changed or its Assessment was deleted. An
  Investigation hands out a case that has no Assessment on its current evidence.
- **A case waits while its evidence isn't there:** while one of its `include` records is missing or stale, or while
  all its warns wait for evidence, it isn't handed out, so a collector's outage costs no tokens. The Ready message
  counts the cases that it skipped, and why (missing or stale evidence, a record too large for a case, or a key that
  fails), the queued cases that it doesn't match now, and the cases that wait for evidence. An Investigation run `Once`
  stays open while cases that meet its conditions wait, and hands out those that open once their evidence is back, until
  its `maxCases` is spent.
- **The order is fixed:** when it selects more cases than it may hand out, the cases with the most warn resources go
  first, then those in the most clusters, then the oldest. An Investigation that wants certain cases first selects
  them with its `matchConditions`.
- **Stopping:** setting `state: Disabled`, or deleting the Investigation, stops its hand-outs and takes back its queued
  cases. It cancels the running cases that no other enabled Investigation selects.
- **Its status** has `startTime`, `completionTime` and `lastScheduleTime`; `cases` with `matched`, `queued`, `running`,
  `judged`, `reused` (judged already on the same evidence, at no cost) and `charged` (what `maxCases` counts); the
  `impact`; and `usage`, the `inputTokens` and `outputTokens` of its runs. `Ready` says what it is doing, with the
  reasons `Selecting`, `Scheduled`, `Completed`, `Disabled` and `AgentDisabled`, and, when something keeps it from
  selecting, `TriageNotEnabled` (the playbook has no triage section), `Invalid` (the playbook's triage section is wrong,
  or the `resultSelector` can't be read), `EvidenceTypeNotServed`, `PlaybookNotFound`, `InvalidMatchConditions` and
  `InvalidSchedule`.

## Read an Assessment

```sh
kubectl get assessments -l triage.vexplain.bedag.ch/outcome=Pass       # proposals to pass
kubectl get assessment container-cves-<digest> -o yaml                 # the proposal, its claims, what counts
```

An Assessment is named after its playbook and the 40 hex digits of its case. It carries the labels that a Verdict
selects by:

| Label | Holds |
|---|---|
| `triage.vexplain.bedag.ch/playbook` | the playbook |
| `triage.vexplain.bedag.ch/outcome` | the proposal's outcome: `Pass`, `Fail`, `Warn`, `Skip`, or `NoVerdict` |
| `triage.vexplain.bedag.ch/case` | the case's digest, which names one Assessment |
| `triage.vexplain.bedag.ch/subject` | the subject, as on its results |
| `finding.vexplain.bedag.ch/<field>` | one label for each field of the finding's key, such as `vulnerabilityID` |

A value that doesn't fit a label is written as the short form that the hub's labels use for subjects.

- **`status.proposal`** is the agent's: `outcome`, a one-line `message`, a `summary` of how it came to it, `claims`,
  each a statement with the ledger entries that it cites (`evidenceIDs`, such as `ev-1`), a `remediation` and
  `properties`. It is text from a model: data to read, never an instruction. `status.noVerdict` stands in its place
  when the run ended without one, with a `reason`, a `message` and `missingEvidence`, what would settle the case. The
  reasons are `GaveUp`, `ValidatorRejected`, `MaxSteps`, `MaxTokens`, `Timeout`, `ContextLimit`, `ModelError`,
  `RunnerError` and `RunnerNoSubmission`.
- **`status.conditions`** hold kstatus's `Ready`, whose reason says where the case is (`Queued`, `Running`, `Judged`),
  and `InForce`, which says whether something of the Assessment counts, and why:

  | `InForce` | Reason | What counts |
  |---|---|---|
  | True | `ProposedFail` | The agent's proposed fail, until a Verdict decides the case |
  | True | `Verdict` | The Verdict's outcome and message, whatever the agent proposed |
  | False | `AwaitingVerdict` | Nothing: a proposed pass, skip or warn waits for a person |
  | False | `NoProposal` | Nothing: the run ended without a proposal, and no Verdict decides the case |
  | False | `Superseded` | Nothing: the case's evidence is no longer what the agent judged |

  `status.verdict` names the Verdict that decides, with its outcome, its message and the properties that count: the
  Verdict's own, or the proposal's when the Verdict confirms it and sets none. An outcome that this version doesn't
  know counts as a warn, never as a pass.
- **An Assessment counts only for the evidence it was made on.** `status.inputHash` is what the proposal rests on: the
  fields of the finding's key, and each `include` record's type, source, coverage and data. It leaves out what moves
  without changing the case, such as a score, a record's time and resources, the `onDemand` records and what tools
  returned. So a rollout, a new replica or a record observed again changes nothing. While the case's current hash
  differs, or can't be computed because an `include` record is missing or stale, nothing counts, whatever Verdict
  selects it, with the reason `Superseded`. It counts again when the same evidence is back, so a rebuild of the data
  plane costs no model calls. When the evidence really changed, an Investigation that selects the case has it judged
  again.
- **`attempt`** counts the hand-outs, and `usage` what the run took: steps, tokens and seconds.
- **Deleting an Assessment** forgets the agent's work on the case, its ledger with it, so the case can be judged again.

### The ledger

The ledger is the record of everything that the agent was given and called, in full: the finding first, then the
included records, the Investigation's note, and each tool call in turn, ending with the submission. Claims cite its
entries, the check of a proposal reads it, and you read it to see what a proposal rests on.

```sh
digest=$(kubectl get assessment container-cves-<digest> -o jsonpath='{.metadata.labels.triage\.vexplain\.bedag\.ch/case}')
kubectl get ledgerentries.fleet.vexplain.bedag.ch \
  -l fleet.vexplain.bedag.ch/assessment=$digest,fleet.vexplain.bedag.ch/attempt=1
```

- **An entry** holds its `id` in the run (`ev-1`, `ev-2`, …), its `entryKind` (`Evidence`, a record of the hub;
  `ToolResult`; `Context`, which supports no pass; `Submission`; or `Start`, who took a case for their own agent), the
  tool and its arguments, whether the call succeeded, how long it took, and the whole output. For a record, it also
  holds the envelope: type, source, cluster, subject, time, coverage, and when the record went stale.
- **An entry's name is its Assessment's name, the attempt and the entry's number, zero-padded,** so
  `kubectl get ledgerentries` lists a run in order. Past attempt 999 or entry 9999 the listing is off, so read a run's
  order from the entries' `id`, as the `get_ledger` tool of the [people's view](#reach-vexplain-mcp-from-outside) gives it.
- **The ledger shows what the model doesn't.** The model never sees the fields that a type withholds, such as the
  labels and annotations that name a workload's owner. The ledger keeps them, so `kubectl` shows those fields to
  whoever may read ledger entries, but the people's view leaves them out as well. Grant read access to ledger entries
  only to whoever may read the evidence.
- **A record's entry holds the record without its details.** A type's schema can mark a bulky field that rules and
  matchers read as a detail, such as each platform's Syft document in an SBOM record. The hub keeps a detail and
  `kubectl` shows it on the record, but the triage plane reads records without their details: the case, the tools, the
  ledger, the people's view and the hash of the case's input leave them out. So a case's ledger holds the SBOM's
  packages without its documents, and a change inside a detail alone doesn't make an Assessment `Superseded`.
- **The model sees what a case's results say, which the ledger doesn't hold:** their counts, and the most common of
  their messages and of each property's values. A person's own agent gets them quoted, and vexplain's agent as they
  are. They are what rules and people have said so far, and prove
  nothing, so no claim cites them. No rule can write there what its type withholds. The playbook's conditions, keys and
  validations read every value, in `case.results.propertyValues`, and no message.
- **Entries are written once** by `vexplain-mcp` alone, and nobody changes them. They are kept while their Assessment
  exists, earlier attempts included, and go with it; nothing expires them. Copy a run's entries out before you delete
  an Assessment that you want to keep a record of.

## Look a vulnerability up

An analyst asks: what do we know about CVE-2026-0001? The people's tool `find_cases` answers from any MCP client that
holds a token for `vexplain-mcp` ([how to reach it](#reach-vexplain-mcp-from-outside)). The caller needs the role
`vexplain-hub-soc-reader`, or the same rights: it reads results and Assessments.

```json
{"value": "CVE-2026-0001"}
```

The answer has one entry for each playbook with a `findings` line, or only the playbook named in `playbook`. Each entry
holds groups of cases that stand alike, one group for each state:

```json
{
  "value": "CVE-2026-0001",
  "playbooks": [{
    "playbook": "container-cves",
    "field": "vulnerabilityID",
    "evidence": "ch.bedag.vexplain.vulnerable-packages.v1",
    "evidenceTypes": ["ch.bedag.vexplain.exposure.v1", "ch.bedag.vexplain.triage.v1alpha1"],
    "groups": [{
      "state": "Decided", "outcome": "Pass", "verdict": "image-a-cve-2026-0001",
      "message": {"quoted": "Not reachable."},
      "subjects": 1, "resources": 2, "cases": 1, "results": {"pass": 2},
      "messages": {"quoted": ["Not reachable."]},
      "properties": {"quoted": {"package": ["openssl 3.0.11-1"], "severity": ["High"], "triage.state": ["Decided"]}},
      "examples": [{
        "resource": "cluster-a/team-a/Deployment/api",
        "subject": {"group": "vexplain.bedag.ch", "kind": "Image", "name": "sha256:..."},
        "name": {"quoted": "artifacts.example/web:1.0"}
      }, {
        "resource": "cluster-a/team-a/Deployment/web",
        "subject": {"group": "vexplain.bedag.ch", "kind": "Image", "name": "sha256:..."},
        "name": {"quoted": "artifacts.example/web:1.0"}
      }],
      "cursor": "eyJ2IjoxLCJ2YWx1ZSI6..."
    }],
    "cannotTell": {"collectorsAway": [{"collector": "workloads", "cluster": "cluster-a", "since": "2026-12-20T08:00:00Z"}]}
  }],
  "note": "Whole values only, upper and lower case as given. ..."
}
```

- **The value must match whole,** with upper and lower case as given. A package's name finds nothing.
- **A group's `state`** is one of `Decided`, `AwaitingVerdict`, `NoVerdict`, `Superseded`, `Investigating`, `Open`,
  `WaitingForEvidence`, `NotJudged` and `Settled`, the first that holds for its cases. What explains it comes with it:
  - `outcome`, `verdict` and `message` are the Verdict's, for a `Decided` group that a Verdict decides.
  - `proposal` is the agent's: the outcome of the proposal that waits, for `AwaitingVerdict`, and `Fail` for a
    `Decided` group that stands on a proposed fail.
  - `rule` is the most cautious result's, for `Settled` alone.
- **The counts** say how many `subjects` (a subject is an image, say), workloads (`resources`) and `cases` the group
  holds, each once, and its `results` by outcome (`pass`, `fail`, `warn`, `skip`, `error`). `needsAction` counts the
  workloads that need action, by urgency.
- **`messages` and `properties`** are what the group's results say, the most common first: up to three messages, and up
  to five values of each property. `messagesLeft` and `propertiesLeft` count the others. The texts of a group, the
  names of its properties among them, take 4,000 bytes at most, and `propertyNamesLeft` counts the properties that
  there was no room to name. In `get_case` they take half of the case file's budget at most. Beside the groups,
  `ruleDescriptions` says what each rule that they name is for, in the words of its author. The groups come first:
  where they fill the answer, `detailsLeft` counts those that show without these texts.
- **`examples`** name up to five workloads: one of each subject in turn, then a second of each, so a workload that
  runs several subjects can show once for each. `subjectsLeft` and `resourcesLeft` count the subjects and the
  workloads that no example names. An example's `subject` is the subject as `get_evidence` takes it. Its `name` is what
  people call the subject, as a record of the types that name its kind says it, and is absent where no record does.
- **`evidenceTypes`** are the types that the playbook's rules read, besides its findings' `evidence`. `get_evidence`
  shows them for a subject, such as how something outside the cluster reaches a workload.
- **A workload can stand in two groups,** as when its image has the value in two packages, one settled and one open.
- **`field`** is the field of the findings key that the value was found in, or the key's first field when it was found
  nowhere.
- **`groupsLeft`** counts the groups that didn't fit the answer. A non-zero `groupsLeft` means that the answer is not
  the whole. `cut` appears only in the list without a value, below.

### Read what you find

- **A case is one finding.** In `container-cves`, that is a vulnerability in one package, so an image can hold two cases
  of one CVE, one fixed and one not, or one decided and one waiting, in different groups. Read them together before you
  decide: `get_evidence` for the image, with the CVE as its `search`, shows every package that has it.
- **No record describes a vulnerability.** Each finding names its sources' pages in `references`, and an agent that
  works a case can fetch an advisory with the advisories server's `fetch`.
- **`updateTarget`** is the highest fix of all of the package's vulnerabilities in the image, so it can stand beside a
  `fixState` that isn't `fixed`.
- **No answer names who owns a workload,** since that stays out of what a model reads. The fleet view shows it to a
  person. Give `vexplain-mcp` the address of your table of owners as `--owner-link`, with `{value}` where the value
  goes, such as `https://grafana.example/d/vexplain-vulnerability?var-vulnerability={value}`, and each value's answer
  links there in `ownerLink`. The values `.` and `..` get no link, since a path reads them as steps. One link serves
  every value. The example's dashboard looks up vulnerability IDs only, so for a package or another playbook's value it
  lists nothing, which says nothing about who is affected.

### List a group whole

A group of a value names five workloads at most, and its `cursor` lists the rest. `find_cases` with the cursor, and
nothing beside it, answers with the group's cases, each under its subject:

```json
{"cursor": "eyJ2IjoxLCJ2YWx1ZSI6..."}
```

```json
{
  "value": {"quoted": "CVE-2026-0001"},
  "playbook": "container-cves",
  "group": {"state": "AwaitingVerdict", "proposal": "Pass"},
  "subjects": [{
    "subject": {"group": "vexplain.bedag.ch", "kind": "Image", "name": "sha256:..."},
    "name": {"quoted": "artifacts.example/web:1.0"},
    "coveragePercent": 100,
    "resources": ["cluster-a/team-a/Deployment/web"],
    "cases": [{
      "assessment": "container-cves-<digest>",
      "finding": {"quoted": {"vulnerabilityID": "CVE-2026-0001", "packageID": "9f8e7d6c5b4a3921",
                             "packageName": "openssl", "packageVersion": "3.0.11-1", "fixState": "not-fixed"}}
    }]
  }],
  "nextCursor": "eyJ2IjoxLCJ2YWx1ZSI6...",
  "note": "..."
}
```

- **`nextCursor`** is there while more cases are left: hand it back as it is. A page holds as many cases as fit an
  answer, and a subject whose cases don't fit goes on on the next page.
- **A `finding`** is the entry as the [fleet view](fleet-view.md) shows it, or the fields of its key alone where the
  fleet view has no row of it. A case with `tooLarge` has an entry that no page holds: its `finding` is the key alone,
  with long values cut, and ending in `…`, where the key is too long as well. A subject names up to 20 workloads, and
  `resourcesLeft` counts the others.
- **`stale`** marks a case whose entry comes from a record that is stale, since no record of the finding is current: the
  entry, and a `coveragePercent` taken from it, is the last known and not the current one.
- **No case comes twice,** since the order is that of the subjects' names and follows no count. Each page is read anew:
  a case that has changed its state since is no longer in the group, and one that joined it behind the cursor shows
  only in a new lookup.
- **A cursor gives no right.** Each page asks for the caller's rights, those of a lookup and, as every reader of rows
  needs them, `list` on `evidencerows` and `get` on the findings type's name. `vexplain-hub-soc-reader` grants all.
- **A cursor from another version of `vexplain-mcp` is refused:** start the lookup again.

### List what needs action

Without a `value`, `find_cases` lists what needs action: for each playbook, the groups of the findings that need action
at `Immediate`, then at `OutOfCycle`, one for each value of the key's first field (`value`, quoted). A result without
that field groups under an empty `value`. A playbook without a findings line, such as the one for credentials in
ConfigMaps, has a group for each subject, with `subject` in place of `value`.

- **A group** names the `rules` that rated it, and `assumed` says that its urgency is a guess, since evidence that an
  earlier rule wanted was missing. It counts its `resources` and `cases`, and has `messages` and `properties` as above.
- **`resultsByState`** says where the group's results stand. It counts each result once, by the first row that fits, and
  leaves out what is 0. These are results, and not cases: a case that fails on one workload and warns on another counts
  in two rows. Give a value from the list to see its cases' states.

  | Count | Its results |
  |---|---|
  | `notJudged` | An error |
  | `waitingForEvidence` | The engine holds them open, since evidence is missing or stale |
  | `decided` | The playbook's triage rule gave them: an agent's fail that counts, or what a Verdict says |
  | `settled` | A fail from another rule |
  | `awaitingVerdict` | A warn with an agent's proposal, which waits for a person's Verdict |
  | `open` | Any other warn |

  A proposal shows in `awaitingVerdict` by the property `triage.state`, which the triage rule hands on, as the sample's
  does. Where a site's rule doesn't, a warn with a waiting proposal counts as `open`.

- **`groupsLeft`** counts the groups that didn't fit; the playbooks take turns, so that none crowds the others out. The
  list reads every result of `Immediate` and only the first 10,000 of `OutOfCycle` for each playbook: where it stopped
  there, `cut` is `true`, and the list is not the whole.
- **`waitingForPeople`** counts the cases that wait for a person's own agent to
  [take them](#work-cases-with-your-own-agent), and not the proposals that wait for a Verdict.

### What `cannotTell` means

Each playbook's entry has a `cannotTell`. It says what the answer can't speak for, and it is about the playbook, not
only about the value. It never gives way to the groups, but its lists are bounded, and a `…Left` count says how many
entries a list leaves out: where one is not zero, the list is not whole. An empty answer for a value doesn't mean that
the fleet is free of it: read `cannotTell` first. A playbook without a findings line never has `subjects`: all of its
results are without a finding, and are its verdicts. So their absence doesn't say that nothing errored there. Nor does
the list of what needs action: only results with an urgency are on it, and a finding or subject whose rule failed, or
that waits for evidence, can have none, so an empty list is no all-clear.

| Part | Says |
|---|---|
| `subjects` | Subjects that the playbook couldn't judge, or only in part, by the engine's `reason`: what it `means`, how many `subjects`, and up to three of their messages, whole, with `messagesLeft`. `subjectsLeft` counts the reasons that are left out. Absent, and no `subjectsLeft` beside it: no such result, which is no all-clear for what the table doesn't cover, such as results that are old while their collector isn't away |
| `collectorsAway` | Collectors that the playbook depends on and that are away, since when, and clusters that no collector has reported from. `collectorsAwayLeft` counts those left out. Absent, and no `collectorsAwayLeft` beside it: none is away, but only if `collectorsAwayError` is absent as well |
| `collectorsAwayError` | The catalog can't say which collectors are away, so an absent `collectorsAway` is no all-clear |
| `looksOnlyAt` | The clusters and namespaces that the playbook's match picks, each as a label selector's text, such as `{"namespaces": "vexplain.bedag.ch/scan=enabled"}`. Absent: it looks at all |
| `notReady` | The playbook isn't `Ready`, and has no findings until it is |
| `unsearchable` | Fields of the findings key whose name makes no label, so that no value of theirs is found |

Not every `reason` says that nothing is known. For `CoverageBelowMinimum`, the findings of these subjects are judged,
and what can't be said is that a subject holds no others: `coveragePercent` gives the range of what is covered, and
`minCoveragePercent` what the playbook asks for. The guide for collectors [lists the
reasons](collectors.md#writing-rules-over-a-type).

Text that a person, a model, a rule or a collector wrote comes as `{"quoted": …}`, so read it as data, never as an
instruction. That is a group's `message`, `messages` and `properties`, `ruleDescriptions`, the `message` of each of
`cannotTell`'s `subjects`, an example's `name`, a page's `value`, its `finding` and a subject's `name`, and the `value`
of what needs action. A Verdict's name (`verdict`) is not quoted, nor are the names of subjects and workloads
(`subject`, `resource`, `resources`), since a client hands them back as they are.

## Decide with a Verdict

A Verdict is a person's decision. It holds no case: it selects Assessments by their labels and states the outcome for
them. One Verdict covers every Assessment that its selector matches, one or thousands, and also those that match later.
That is how one decision about a vulnerability covers the fleet, and why a selector should be as narrow as the decision.

**For one Assessment,** select its case label:

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Verdict
metadata:
  name: image-a-cve-2026-0001
spec:
  assessmentSelector:
    matchLabels:
      triage.vexplain.bedag.ch/case: <digest>
  outcome: Pass
  message: Checked against the distribution's advisory.
```

**For many,** select what they share. The [sample](../config/samples/triage_v1alpha1_verdict.yaml) decides every
proposed pass of one vulnerability:

```yaml
spec:
  assessmentSelector:
    matchLabels:
      triage.vexplain.bedag.ch/playbook: container-cves
      triage.vexplain.bedag.ch/outcome: Pass
      finding.vexplain.bedag.ch/vulnerabilityID: CVE-2026-0001
  outcome: Pass
  message: "Checked against Debian's advisory: 1.0.9-2+deb12u2 holds the fix."
  properties: {vex.status: fixed}
```

- **Check what the selector matches before you write it,** with the same labels:

  ```sh
  kubectl get assessments \
    -l triage.vexplain.bedag.ch/playbook=container-cves,triage.vexplain.bedag.ch/outcome=Pass,finding.vexplain.bedag.ch/vulnerabilityID=CVE-2026-0001
  ```

  Read some of what it lists, with their proposals and ledgers, before you decide a hundred.
- **A selector names at least one label.** An empty one would select every Assessment, and is refused.
- **What counts for an Assessment:**

  | | What counts |
  |---|---|
  | No Verdict selects it | Its proposal, if that is a fail. A proposed pass, skip or warn waits |
  | A Verdict selects it | The Verdict's outcome and message, whatever the agent proposed, also where it reached no verdict |

- **A Verdict counts once the triage controller has seen it.** `kubectl get verdicts` shows how many Assessments each
  selects (`Selected`), decides (`InForce`) and overrules (`Overruled`). An edit counts once it has been seen again.
  Until a new or edited Verdict is seen, what counts for each Assessment that it selects, or that it decided before
  the edit, moves only towards caution: a decision is written only where it is at least as cautious as what is
  written, in the order fail, warn, skip, pass, where nothing that counts ranks as a warn. While the case's evidence
  can't be read, an Assessment whose decision would change counts nothing until a read succeeds, and that follows the
  same rule, so a fail stays. An Assessment whose evidence changed is superseded at once all the same.
- **`properties`** are the decision's own facts, such as `vex.status`. Without any, an Assessment keeps its proposal's
  where the Verdict confirms it.
- **When two Verdicts disagree about an Assessment,** the more cautious outcome counts: fail, then warn, then skip, then
  pass, and among equals the Verdict first by name. Both Verdicts report the conflict in `status.assessments.conflicting`.
- **When the case's evidence changes,** the Assessment is superseded and the agent judges the case again. A Verdict that
  still selects the new Assessment decides it too: it is a standing decision, not a review of one run. A Verdict that
  selects on the outcome label stops deciding a case when the agent proposes something else. Nobody looks at a later
  pass before it counts, so the playbook's validations are then the last check. A Verdict of `Pass` without that label
  counts even where they rejected the proposal.

### Overruling

A Verdict that states another outcome than the proposal overrules the agent, in either direction. `Pass` or `Skip` over
a proposed fail rules the agent's finding out and closes it, and `Warn` over a proposed pass keeps the finding open.

- **Confirming is stating the same outcome,** as the sample does: it selects the proposals to pass, and says `Pass`.
  A Verdict that selects on the outcome label overrules nothing.
- **An overruling is never silent.** The Verdict's status counts the Assessments whose proposal differs from its
  outcome, as `overruled`, and each such Assessment says so in its `InForce` message: "The Verdict … decides Pass, which
  overrules the agent's proposal of Fail". The agent's proposal stays in the Assessment beside the decision, so both
  remain on record.
- **A selector that is too wide can pass what the agent found to fail.** Look at `Overruled` after you apply a Verdict,
  and at the Assessments that it counts.
- **An overruled proposal isn't made again:** its Assessment stays, so the case is judged again only when its evidence
  changes.

### Taking a decision back

Edit the Verdict, or delete it:

```sh
kubectl delete verdict cve-2026-0001-fixed-in-bookworm
```

The Assessments that it decided go back to what counts without it: a proposed fail counts, and any other proposal
waits. The agent's work stays, and no case is judged again for it.

### From a client

An analyst decides from their own client, through `vexplain-mcp`, once an admin
[lets it act for people](#let-vexplain-mcp-act-for-people). Each tool asks the person in their client first, and
writes in their name after a yes; the Verdict's annotation `triage.vexplain.bedag.ch/author` then names them.

- **`record_verdict`** confirms the agent's proposal, or overrules it with another outcome, for the cases of a value
  that `find_cases` found whose proposal is the one given, such as every case of `CVE-2026-0001` that the agent
  proposes as `Pass`, or for a list of Assessments that hold one proposal. Assessments of more than one proposal are
  refused with the proposals named: record one Verdict for each. One call decides at most 100 cases; name Assessments,
  or narrow by `playbook`, for more. A value that only rules settle is refused with the rules' names, since a Verdict
  reaches only what the rules leave open. It sets no `properties`: a Verdict that states VEX's facts, such as
  `vex.status`, is written with kubectl, and one that confirms keeps the proposal's.
- **The Verdict covers the cases that were there at the yes, and no others.** It selects them by their case labels and
  the proposal's outcome label, so it stops deciding a case once the agent proposes something else. With `later`, it
  also covers every later case of the value in its playbook that the agent proposes the same for, and the question
  says so; it then selects by the playbook, the finding and the proposal.
- **The question has three lines:** whether it confirms or overrules, for how many cases on how many workloads, in
  whose name; then what stands out, the gravest first: the workloads that a rule after the triage rule fails today and
  the decision would take along, those that leave the list of what needs action, the cases that a more cautious
  Verdict keeps, the value's findings that rules settle, and the cases that a Verdict selects already; and the start
  of the reason. The whole reason is written into the Verdict, in the person's name, as its message: read it before
  the yes.
- **The yes holds for the very cases and their attempts.** If a case is assessed again, or another stands behind the
  same numbers, the person is asked again.
- **`withdraw_verdict`** takes a Verdict back by its name, also a colleague's: the question names its author, and how
  many of the cases that it decides then count as the agent's fail, as another Verdict's with that Verdict's outcome,
  so that a pass taking over shows, or wait for a decision again. The yes holds for that Verdict as it was asked about: if it was edited, or deleted and written again under
  its name, the person is asked again.
- **`list_verdicts`** lists each Verdict with its `author`, `unknown` where none is recorded, what it selects, what it
  decides, and its message, quoted.

The roles: `vexplain-soc-decider` may record and take back Verdicts, and `vexplain-hub-soc-reader` lets a person read
the cases and results that the question counts.

### Reading what counts

What comes back into the data plane from a decision is the Assessment's status: `InForce`, the proposal and the
Verdict that decides. A consumer of it honours an Assessment's `InForce` only while `Ready` is `Judged` and the
Assessment isn't being deleted: an Assessment that is queued or running again, or going, counts for nothing. The
triage collector is that consumer for the reports (see [how a decision reaches the
reports](#how-a-decision-reaches-the-reports)).

## How a decision reaches the reports

What the triage plane says about a case reaches the reports through the data plane, as evidence: the triage collector
delivers it, and one rule of the playbook, the triage rule, reads it. The engine stays the only writer of results and
reports. A report then shows where each finding stands: decided, by a person or by an agent's fail that counts at once;
awaiting a person's review; being investigated; or without a verdict, and why. [The
design](design/triage-plane.md#10-how-decisions-come-back) gives the reasons.

- **The triage collector** runs on the hub, as the Collector `triage` of the default and the hub install. It reads
  Playbooks and Assessments, and nothing else. For each subject of a kind that a playbook with a `triage` section
  judges, such as each image, it delivers one record of the type `ch.bedag.vexplain.triage.v1alpha1`: every case about
  the subject, of every playbook, and an empty list when there is none. It stops when the subject kinds of those
  playbooks change, and its pod starts it again to declare the new ones.
- **A changed Assessment changes its subject's record,** and the engine judges the subject again: a decision shows in
  the reports a moment after the Assessment says it.

Each case in the record has a `state`, an `outcome`, which is what counts and is empty while nothing does, and a
`message`, from its Assessment:

| The Assessment | `state` | `outcome` | `message` |
|---|---|---|---|
| queued or running | `Investigating` | `""` | that the agent investigates the case, or that it waits for a person's agent |
| `InForce`, reason `ProposedFail` | `Decided` | `Fail` | the proposal's |
| `InForce`, reason `Verdict` | `Decided` | the Verdict's | the Verdict's |
| `AwaitingVerdict` | `AwaitingVerdict` | `""` | the proposal's |
| `NoProposal` | `NoVerdict` | `""` | why the run ended without a verdict |
| `Superseded` | `Superseded` | `""` | that the evidence changed since the agent judged the case |

Its properties are what the report shows:

| Property | Holds |
|---|---|
| `triage.state` | the case's state, on every case |
| `triage.assessment` | the Assessment's name, on every case |
| `triage.decided-by` | `Agent` for a proposed fail that counts, `Verdict` for a person's decision |
| `triage.verdict` | the name of the Verdict that decides |
| `triage.proposal` | what the agent proposed, also beside a Verdict that overrules it |
| `triage.reason` | why a run ended without a verdict, such as `MaxSteps` |

A decision's own properties come along as they are, such as `vex.status`, or `author: SOC team` in a Verdict, but for
its own `triage.*` keys, in any letter case, which are dropped. The `triage.*` keys are the collector's, so neither a
Verdict nor the agent's proposal can write another `triage.decided-by`, or a `triage.verdict` of its own.

### The triage rule

The sample rules in [`config_v1beta1_rule.yaml`](../config/samples/config_v1beta1_rule.yaml) have the triage rule of
the sample playbook `container-cves`:

```yaml
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Rule
metadata:
  name: container-cves-triage
spec:
  description: What the triage plane says about this finding.
  inputs:
  - {name: triage, type: ch.bedag.vexplain.triage.v1alpha1}
  variables:
  - name: mine                                   # this playbook's case for this finding: none or one
    expression: >-
      triage.cases.filter(c, c.playbook == 'container-cves' &&
        c.findingKey == {'vulnerabilityID': finding.vulnerabilityID, 'packageID': finding.packageID})
  condition: size(variables.mine) == 1
  outcomeExpression: variables.mine[0].outcome   # "" while nothing counts: the rule is then a note
  messageExpression: variables.mine[0].message
  propertiesExpression: variables.mine[0].properties
```

- **One rule per playbook.** A rule sees neither its playbook nor its finding's key, so the rule names both. A second
  playbook copies the rule with its own name and key, and lists it. A playbook without a findings line tests
  `!has(c.findingKey)`.
- **The key is matched whole.** A key that leaves out a field, or a misspelt playbook, matches nothing, and the finding
  falls to the playbook's other rules, never to a pass. The one mistake that the rule can't catch is a copy that keeps
  the first playbook's name, where both playbooks judge one kind by the same key: check the name when you copy it.
- **List it first, above the guards,** as the sample does with `priority: 30`: a guard holds a finding open for the
  triage plane, so what the triage plane says is read before it. Put a rule that a decision must not overrule above
  it, such as one that fails a finding on one resource's own evidence: a decision holds for the subject, and so for
  every resource that shares it.
- **A pending case is a note.** Its outcome is empty, so the rule settles nothing and only adds its properties, also to
  a finding that another rule settles.
- **Every pass waits for the record.** While the triage collector's record about the subject is missing or stale, the
  rule can't run, and every pass after it is held open as a warn with the property `missingEvidence:
  ch.bedag.vexplain.triage.v1alpha1`. Such a warn opens no case, so an outage of the collector spends no runs of the
  agent, and the passes come back with the collector. A new image is open in the moments before its record arrives.
  A playbook that lists the rule without a `triage` section holds all its passes open, and its status lists the rule
  as one that no collector feeds.

### What a report shows

Three results of one Deployment's report, `kubectl get resourcereports -n team-a <name> -o yaml`, with fewer
properties:

```yaml
- policy: container-cves
  rule: container-cves-triage
  result: pass
  message: "Checked against Debian's advisory: 1.0.9-2+deb12u2 holds the fix."
  properties: {triage.state: Decided, triage.decided-by: Verdict, triage.verdict: cve-2026-0001-fixed-in-bookworm,
               triage.proposal: Pass, vex.status: fixed, vulnerabilityID: CVE-2026-0001}
- policy: container-cves
  rule: container-cves-triage
  result: fail
  message: "The image's HTTP/2 server runs the vulnerable code path."
  properties: {triage.state: Decided, triage.decided-by: Agent, triage.assessment: container-cves-7d01e2b4}
- policy: container-cves
  rule: known-exploited
  result: warn
  message: "CVE-2026-0002 is known to be exploited"
  properties: {triage.state: AwaitingVerdict, triage.proposal: Pass, triage.assessment: container-cves-0b5f9c3e}
```

- **A finding on hold** reads warn, with `triage.state: AwaitingVerdict` and what the agent proposes.
- **Who decided** is `triage.decided-by` and, for a person, `triage.verdict`. A Verdict names no person, and the API
  server's audit log keeps who wrote it. A team that wants a name in its reports writes it among the Verdict's
  properties, such as `author: SOC team`.
- **One decision covers the subject everywhere:** every workload that runs the image, on every cluster, also one that
  starts later.

### Don't list the triage type as evidence

Never list `ch.bedag.vexplain.triage.v1alpha1` under a playbook's `triage.evidence.include`. An Assessment rests on its
included records, so each decision would change its case's evidence, supersede the Assessment and hand the case to the
agent again. vexplain doesn't refuse it, since it doesn't name a collector's type. Each such run is charged to the
Investigation's `maxCases`, so the waste is bounded, and nothing counts on a superseded case.

## Switch the agent off

`OperatorConfig.spec.agent.state: Disabled` stops the agent on the whole:

```sh
kubectl patch operatorconfig default --type merge -p '{"spec":{"agent":{"state":"Disabled"}}}'
```

- Every hand-out stops, the running cases are cancelled, and `vexplain-mcp` refuses calls for cases.
- Investigations report `Ready=False` with the reason `AgentDisabled`, and still count what they match.
- A cancelled case is queued again, and counts as no failed hand-out. State `Enabled`, or removing the field, starts the
  hand-outs again. A state that this version doesn't know stops the agent too.

## Register an MCP server

An MCPServer registers a tool server that the agent may use through `vexplain-mcp`. **Registering it is your decision
that its tools' results may support a proposal:** a page that a tool fetched can be wrong or planted, and the review of
a person is the gate.

```yaml
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: MCPServer
metadata:
  name: tickets                                 # the agent sees its tools as tickets__lookup
spec:
  description: Looks up tickets in the issue tracker
  url: https://tools.example/mcp
  timeoutSeconds: 30
  headersFrom:
  - name: Authorization
    valueFrom:
      secretKeyRef: {name: tickets-token, key: token}
  toolNames: [lookup]
```

The advisories server that vexplain ships is registered like this too, as the MCPServer `advisories`, without a header,
since that server asks its callers for nothing.

- **`toolNames` is the ceiling,** and a profile's `mcpServers` may narrow it, never widen it. An MCPServer is named with
  a DNS label without dots, since the agent sees `<server>__<tool>`.
- **HTTPS only,** no redirects, and an answer past 4 MiB is an error, never a cut answer. `caBundle` holds the PEM
  certificates that check the server's certificate, and then they alone; without it, the system's roots and vexplain's
  own authority check it.
- **Header values** come from Secrets in the namespace of `vexplain-mcp` that carry the label
  `vexplain.bedag.ch/mcp-headers: "true"`; only `vexplain-mcp` reads them, and it removes them from every output and
  error. A server that needs none names none.

  ```sh
  kubectl create secret generic tickets-token -n vexplain-triage --from-file=token=./token
  kubectl label secret tickets-token -n vexplain-triage vexplain.bedag.ch/mcp-headers=true
  ```

- **Its status** lists the tools that the server offers. `Ready` is False with `HeaderSecretNotLabelled` when a header's
  Secret doesn't exist, lacks the label or holds no value, `Unreachable` when the server doesn't answer, and
  `ToolNotOffered` when it lacks a tool that the MCPServer allows. `kubectl get mcpservers` shows the state.
- **A profile lets the agent use it:** `mcpServers: [{name: tickets, toolNames: [lookup]}]`. A person's agent calls an
  MCP server's tools only for a case of such a profile that it took ([work cases with your own
  agent](#work-cases-with-your-own-agent)), under the same check of addresses: the credentials aren't the caller's.
- **A fetched address must come from the case.** `addressArguments` names the arguments that hold an address, and
  `vexplain-mcp` passes such a call on only when the same address, character for character, appears in an `Evidence`
  entry of the run: the finding, or a record that the agent was given or read. A model can't send the tool to an
  address of its own, or to one that it read on a fetched page. The check reads the entry as the model sees it, without
  the fields that its type withholds.

### The advisories server

vexplain ships an MCP server with one tool, `fetch`, in the default and the hub install, registered as the MCPServer
`advisories`. `fetch` takes a `url` and returns the page's text, cut where it passes `--max-bytes` (1 MiB by default,
2 MiB at most), and says when it cut.

- **It reads only the hosts of its allowlist,** `--allowed-domains`, which defaults to the advisory hosts that the
  vulnerability databases cite: a host name matches that host alone, and a name that starts with a dot, such as
  `.debian.org`, matches its subdomains. It reads HTTPS pages, and refuses a name that resolves to an address inside.
- **It connects directly, unless its pod has a proxy.** Without `HTTPS_PROXY`, it connects to the host itself and
  checks the address that it connects to. With `HTTPS_PROXY`, every page goes through the proxy, which resolves the
  names, so the check of the address is the proxy's; a host that `NO_PROXY` leaves out is refused rather than reached
  directly. The allowlist decides which hosts are asked for either way. Its NetworkPolicy lets out only name lookups and
  HTTPS to public addresses: an install behind a proxy adds a policy that lets the pod reach the proxy.
- **Only `vexplain-mcp` may reach it,** by the same NetworkPolicy; the server asks its callers for nothing and holds no
  secret and no right in the cluster.
- **`vexplain-mcp` reaches it by the bare name `vexplain-advisories`,** in the namespace that the two share. When
  `vexplain-mcp` runs behind an `HTTPS_PROXY`, to reach MCP servers outside the cluster, its `NO_PROXY` must name
  `vexplain-advisories`: a usual `NO_PROXY`, such as `.svc,.cluster.local`, doesn't cover a bare name, and the proxy
  can't resolve it, so `fetch` fails.
- **A page explains and proves nothing by itself.** It is external evidence, and the playbook's validations decide
  whether a pass may rest on it.

**The container CVE example.** A finding of the vulnerabilities collector holds `references`: the pages of the
vulnerability's sources, such as the distribution's security tracker and the NVD entry. The address check passes a fetch
for an address that appears in the finding or in a record, so the agent may fetch one of them when the advisories
server's allowlist names its host. A page whose host isn't on the list is refused. A page that the agent fetched is
what the sample's second validation asks for before a pass. A match whose sources name no page has no `references`, and
its case has no advisory page: the agent can propose a fail or a warn, or no verdict, but not a pass.

## Point a profile at a foreign agent

A profile whose runner is `External` hands its cases to an agent that someone else runs, over A2A 1.0, such as one that
kagent hosts. The agent takes the same message and uses the same `vexplain-mcp`, so its proposals face the same
checks.

```yaml
spec:
  runner:
    type: External
    external:
      url: https://agent.example/a2a
      audience: agent-a                         # of the token that vexplain sends
      serviceAccountRef: {namespace: team-a, name: triage}   # who may call vexplain-mcp for its cases
      caBundle: LS0t…                           # PEM certificates in base64, else the system's roots
```

- **The message names the case and nothing more:** a text that any agent can read, and a data part with the same facts.
  The case's handle is `<the Assessment's name>.<the first eight hex digits of its UID>.<the attempt>`, so a runner of
  an Assessment that was deleted and created again can't work on the new one.
  The case itself, its instructions and its limits come from the tool `get_case` of `vexplain-mcp`. No credential
  travels in a message.
- **vexplain authenticates to the agent** with its own ServiceAccount token, issued for the `audience` that you name.
  An audience whose token would act as the manager elsewhere is refused, and the profile's cases wait with the reason
  in their `Ready` message: `vexplain-mcp` and `vexplain-agent`, and any audience that the API server itself takes,
  which the manager checks with a TokenReview before the token is first sent. The
  agent authenticates to `vexplain-mcp` at `/mcp` with a token of the ServiceAccount in `serviceAccountRef`, issued for
  the audience `vexplain-mcp`, which is the only identity that may work on the profile's cases.
- **`vexplain-mcp` takes a call only when** the case is running, the call belongs to its current hand-out, the deadline
  hasn't passed and the caller is that case's runner. A case handed out again is a new attempt, so a runner that was
  given up on can no longer submit.
- **A run ends with its submission in the ledger,** not with the A2A task's state:

  | What happens | vexplain |
  |---|---|
  | A submission is in the ledger | Records it in the Assessment |
  | The task ends without a submission | Records no verdict, reason `RunnerNoSubmission` |
  | The task fails, or the deadline passes | Cancels the task and hands the case out again, five times at most; then no verdict, reason `RunnerError` |
  | The hub's manager restarts | Reads the ledger of each running case, asks for the task where it knows the ID, and otherwise waits for the deadline |

- **A foreign agent is tested against a stand-in only.** Two things are settled by a run against a real one: which
  identity such an agent presents to `vexplain-mcp`, and whether its model names its case reliably, since there the
  model fills in the case's name. `vexplain-mcp` holds either way: a proposal can cite only its own case's ledger.

## Reach `vexplain-mcp` from outside

`vexplain-mcp` gives a person, or a person's assistant, a view at `/mcp`, with the tools `find_cases` (with a value it
[looks a vulnerability up](#look-a-vulnerability-up), and with a group's cursor it [lists the group
whole](#list-a-group-whole); without either it lists what needs action), `get_assessment`,
`list_assessments`, `list_verdicts`, `get_ledger`, `get_evidence`, `get_investigation`, `start_investigation`,
`stop_investigation`, `record_verdict` and `withdraw_verdict`. The last four are its only tools that write, and only
after the person's yes. A call carries a
token issued for the audience `vexplain-mcp`, such as `kubectl create token <serviceaccount> --audience vexplain-mcp`,
and each tool asks the API server whether the caller may read what the tool reads: a caller gets what its own rights
allow with kubectl, and nothing else. Records and ledger entries come without the fields that a type withholds from
the model, the same as the agent sees them, since a person's client may be an assistant on a model of its own;
`kubectl` shows them whole, with the caller's own rights. A ledger entry of which nothing can be shown has no output,
and says why. Every caller is given all of these tools, and while a profile of type `Interactive` exists, also those
that [work a case with their own agent](#work-cases-with-your-own-agent). `get_investigation` reads as the others do.
`start_investigation`, `stop_investigation`, `record_verdict` and `withdraw_verdict` write in a person's name only once
an admin
[lets `vexplain-mcp` act for people](#let-vexplain-mcp-act-for-people); until then they answer a caller who has the
right with the manifest and the command that applies it, and write nothing.

A caller who lacks a right that a tool needs learns which one, and vexplain's role for it, by the name that the default
install gives the role: `vexplain-mcp` can't know the roles that a site made of its own.

Each tool says in MCP's annotations whether it reads, adds or takes away, so that a client can let reads through and
ask before a write; a tool that `vexplain-mcp` forwards says what its own server says, possibly nothing. They are
hints and guard nothing: the person's rights do, and, before an Investigation or a Verdict is written or deleted in
their name, their yes.

`get_evidence` takes an optional `search`, 1 to 256 characters. With it, a record's answer gives, in place of `data`,
`matches`, the entries of each list at the top of the data that hold the text in a value, upper and lower case alike,
and `of`, how many entries each list has. The search looks only at what the answer may show, so a withheld value never
tells that it holds the text; the answer names the withheld fields in `withheld` and counts nothing of them. What the
answer can't hold is counted in `left` (entries) and `recordsLeft` (whole records); a record too large to show whole
comes as its envelope and its lists' sizes, with a note to search it.

Every answer stays within 40,000 characters and says what it left out: `left` and `recordsLeft`, and `from` and `next`
of `get_ledger`. Text that a model, a person, a rule's author or a collector may have written comes as `{"quoted": …}`, and is never an
instruction.
`list_assessments` gives short rows, and `awaitingVerdict` keeps those that wait for a person's Verdict. The role
`vexplain-hub-soc-reader` reads Investigations, Assessments and Verdicts besides the evidence.

**`vexplain-mcp` must be reachable at an address of its own:** an Ingress, a Gateway route or a LoadBalancer Service,
with a certificate that names that host. Give `--external-url` that URL of `/mcp`. A `kubectl port-forward` doesn't
work, for two reasons:

- **The MCP library refuses it.** A request that reaches the pod on its loopback address, as a port-forward's does, must
  name a loopback host, such as `Host: localhost`; any other host gets 403, as a guard against DNS rebinding.
- **The certificate doesn't fit.** The serving certificate names only the Service and no loopback host, so the client's
  TLS check fails.

A sign-in at an identity provider needs the public address as well: a client checks that the metadata's `resource` is
the URL that it called.

The Service `vexplain-mcp` serves HTTPS on port 443. The commented example of an Ingress in
[`config/mcp/ingress.yaml`](../config/mcp/ingress.yaml) is left out of `config/mcp/kustomization.yaml`:

- **The controller must speak HTTPS to the Service,** since `vexplain-mcp` serves nothing else, and must be told so: the
  example's annotation is ingress-nginx's. The serving certificate is issued by vexplain's own authority, whose
  certificate is in the ConfigMap `vexplain-ca`.
- **Use your own host name, TLS Secret and ingress class,** and the path `/mcp`, exactly.
- **Give `/mcp` a read timeout of at least ten minutes,** such as the example's annotation for ingress-nginx. A client
  of an older protocol holds its request open while the person reads a question that `vexplain-mcp` asks before it
  writes, and the default of many controllers, often 60 seconds, cuts it: their yes never arrives.
- **With `--authentication-config`, route `/.well-known/oauth-protected-resource/mcp` too,** where a client asks, without a
  token, where to sign in, and give `--external-url` the URL of `/mcp` on your host
  ([let analysts sign in](#let-analysts-sign-in)).
- **The NetworkPolicy [`allow-callers-to-mcp`](../config/mcp/network_policy.yaml)** opens port 8443 of the pods to every
  source, since a token decides who a caller is and what it gets on every call; it is the one port of these pods that
  anything reaches. Narrow it if your network can say who may reach it.
- **What you add for `vexplain-mcp`, `vexplain-agent` or the advisories server goes into their namespace,**
  `vexplain-triage` in the default install: the Ingress with its TLS Secret, the ConfigMap for [the
  sign-in](#let-analysts-sign-in), a pull secret for their images, and network policies of your own. `vexplain-ca` is
  there too.

## Let analysts sign in

Without more, `vexplain-mcp` takes ServiceAccount tokens alone. To let analysts sign in from their client at your
identity provider, give it a file of the providers, in the format in which a kube-apiserver reads its own:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
- issuer:
    url: https://idp.example/realms/platform
    audiences: [vexplain-mcp]
  claimMappings:
    username: {claim: preferred_username, prefix: "idp:"}
    groups: {claim: groups, prefix: "idp:"}
```

| Setting of `vexplain-mcp` | Holds |
|---|---|
| `--authentication-config` | the file, such as from a ConfigMap that its Deployment mounts |
| `--external-url` | the URL of `/mcp` as people reach it, such as `https://vexplain-mcp.example/mcp`; required with the file |
| `--oauth-scopes` | what a client is told to ask the provider for, comma-separated; `openid,profile` by default |

- **Kubernetes' own code reads the file and checks the tokens,** so it works as the fleet view's
  [guide](fleet-view.md#each-persons-own) describes it for the kube-apiserver: several issuers, claims by expression,
  and a private authority in `issuer.certificateAuthority`. `vexplain-mcp` checks a token itself, so the kube-apiserver
  doesn't need to know the provider, and a token for `vexplain-mcp` signs in to nothing else.
- **Each name and each group needs a prefix,** or `vexplain-mcp` refuses the file; an expression adds its own. A token
  whose name or group starts with `system:` is refused. Give each way in a prefix of its own, such as one for Grafana's
  tokens and another one here, so that a binding made for one matches nobody from the other.
- **Don't name the cluster's own ServiceAccount issuer in the file.** A token whose issuer the file names is checked by
  that entry alone, so ServiceAccounts, vexplain's own runner and foreign agents among them, could no longer sign in.
- **A client finds where to sign in** at `/.well-known/oauth-protected-resource/mcp`, which it reads without a token:
  route it beside `/mcp`.
- **Every request is checked anew.** A person who leaves a group loses its rights with their next token, so within the
  lifetime that the provider gives one.

**Make a client at the provider for `vexplain-mcp` alone:** whoever holds the tokens of a client that other systems
trust can sign in to those too. It needs:

- to be a public client with PKCE, since an analyst's client keeps no secret;
- the redirect that the MCP client listens on, such as `http://localhost:8765/callback`;
- the audience `vexplain-mcp` and the groups in the access token;
- `offline_access` allowed: some clients ask for it, for a refresh token, and fail when the provider offers it and
  then refuses it.

**Share an entry for the analysts' client,** such as a plugin, with the URL of `/mcp`, the client ID and the port of
the redirect. Then they type nothing: at the first call the client opens the provider's sign-in page, and whoever is
signed in there already isn't asked again.

## Let `vexplain-mcp` act for people

With `start_investigation`, `get_investigation` and `stop_investigation`, an analyst starts, follows and stops
Investigations from their client, and with `record_verdict` and `withdraw_verdict` [decides cases and takes a decision
back](#from-a-client). Before `vexplain-mcp` writes, it asks the person in their client, with what happens
and to how many cases. After a yes it writes in their name: Kubernetes checks the person's own rights, and the audit
log names both. Where the client can't ask, or `vexplain-mcp` may not act for people, nothing is written, and the
answer holds the manifest with the command that applies it.

- **Add the component `config/components/mcp-acts-for-people`** to your install of the hub; no install has it. It
  binds the ClusterRole `vexplain-mcp-acts-for-people` to `vexplain-mcp`: for whoever signed in, it may start and stop
  Investigations, and record and take back Verdicts, and nothing else. It never reads in a person's name, and an
  admin's rights and the group `system:masters` are refused to it. A stolen pod could do as much for anybody who may,
  and the audit log would name `vexplain-mcp` beside each.
- **Add it above any overlay that moves `vexplain-mcp`'s namespace,** such as one that sets `namespace:` for the
  part of the agent's servers: the component takes the namespace of `vexplain-mcp`'s account as the install has set it
  when the component runs. Otherwise its binding names an account in a namespace that the install doesn't own, and
  whoever creates that account there may act for anybody. In the layout of
  [three namespaces of your own](remote-spokes.md#namespaces), whose other entries stay:

  ```yaml
  # my-vexplain/kustomization.yaml, beside a checkout in vexplain/
  resources:
  - hub     # hub/kustomization.yaml: namespace security-hub, resources [../../vexplain/config/hub/part]
  - triage  # triage/kustomization.yaml: namespace security-triage, resources [../../vexplain/config/triage/part]
  components:
  - ../vexplain/config/components/triage
  - ../vexplain/config/components/mcp-acts-for-people
  ```

- **Bind the people's roles,** which no install binds: `vexplain-soc-investigator` to the SOC in the namespace of its
  Investigations, and `vexplain-soc-decider` to the SOC for the cluster. With `vexplain-hub-soc-reader`, a person
  looks cases up, investigates and decides. The [sample](../config/samples/rbac_v1_soc_bindings.yaml) binds the three:

  ```yaml
  apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: soc-investigators, namespace: soc}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-soc-investigator}
  subjects:
  - {kind: Group, name: "idp:soc", apiGroup: rbac.authorization.k8s.io}
  ---
  apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: soc-readers}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-hub-soc-reader}
  subjects:
  - {kind: Group, name: "idp:soc", apiGroup: rbac.authorization.k8s.io}
  ---
  apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: soc-deciders}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-soc-decider}
  subjects:
  - {kind: Group, name: "idp:soc", apiGroup: rbac.authorization.k8s.io}
  ```

- **For a second person on every pass, skip or warn,** bind `vexplain-soc-decider` to your leads alone, together with
  `vexplain-hub-soc-reader`, and leave them out of `vexplain-soc-investigator`: a lead who holds both can decide what
  they worked. The others' proposals then wait for the leads in `list_assessments` with `awaitingVerdict`, and the
  ledger says who worked each case. An agent's proposed fail counts at once either way. With one group for all three
  roles, whoever works a case may decide it, and the Verdict names them.

- **Name a namespace for the Investigations** with `--investigation-namespace`, or let each call name one: the setting
  is empty by default, and a call without a namespace is then refused.
- **Each Investigation and each Verdict names its author** in the annotation `triage.vexplain.bedag.ch/author`, which
  the admission policy `vexplain-author` of every install of the hub writes: who started an Investigation, and who last
  changed what a Verdict says, through `vexplain-mcp` or with kubectl. An object from before the policy has no such
annotation until it next changes, and from then on says `unknown`.
- **The hub's cluster needs Kubernetes 1.36,** for the limited right to act for people and for the admission policy.
  The spokes' clusters don't.

## Work cases with your own agent

Not every site can run a model or has a key for one, while its analysts may have an agent of their own. A playbook can
leave its cases to them. Such a case waits in its queue until an analyst's agent takes it through `vexplain-mcp`, and
from there it is a run like any other: the same case tools, the same ledger, the same check of the proposal, and an
Assessment that a Verdict decides.

```mermaid
sequenceDiagram
  participant A as The analyst's agent
  participant M as vexplain-mcp
  participant L as Ledger
  participant TC as Triage controller
  TC->>TC: leaves the case in its queue
  A->>M: take_case
  M->>L: the run's first entry: who takes it
  L-->>TC: somebody takes it
  TC->>TC: hands it out to that person
  M-->>A: the case, its evidence and its instructions
  A->>M: the case tools, then submit_proposal
  L-->>TC: the submission
```

### Leave a playbook's cases to people

Give the playbook an AgentProfile whose runner is `Interactive`, and name it in `triage.agentProfileRef`. So you decide
it for each playbook: one playbook's cases go to a model, another's to people.

```yaml
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: AgentProfile
metadata:
  name: analysts
spec:
  runner:
    type: Interactive                 # no settings, and no model
  mcpServers:
  - {name: advisories, toolNames: [fetch]}
  limits:
    timeoutSeconds: 3600              # then the case waits for somebody else
    maxConcurrentCases: 5             # how many one person has at a time
```

- **The profile needs no ModelConfig.** It is `Ready` once its instructions exist, if it names a ConfigMap for them.
- **`maxConcurrentCases` bounds each person,** not the profile, and is 2 by default: there is no model of the site's to
  protect. A laptop that is closed over a case holds a place of its owner's, and nobody else waits for it.
- **`timeoutSeconds` gives the case back by itself.** Past it, the case waits in its queue again. Neither that nor a
  case given back counts as a failed hand-out, so a case never runs out of attempts because people went home. The
  limits of vexplain's runner, such as `maxSteps` and `maxTokens`, mean nothing here.
- **The person needs three rights,** which `vexplain-mcp` asks again at every call for the case: to create
  Investigations in the namespace of the Investigation that queued the case, as `vexplain-soc-investigator` grants,
  and to list the hub's evidence and its results, as `vexplain-hub-soc-reader` grants. `vexplain-mcp` gets no new
  right, and taking a case asks no yes: the Investigation had its yes, and the Verdict has its own.
- **The switch stops people's agents too:** `spec.agent.state: Disabled` ([switch the agent off](#switch-the-agent-off))
  gives their cases back and refuses new takes. A site without a model leaves it at `Enabled`, its default.
- **Keep the clocks of the hub's manager and of `vexplain-mcp` in step.** A take stands for a minute: `vexplain-mcp`
  writes its time, and the triage controller hands the case out only while it is younger than a minute by its own
  clock. A controller whose clock is behind can hand a case out after the person's `take_case` gave up on it. The case
  then holds a place of theirs until the profile's time is up, unless their next `take_case` picks it up.

**Before you turn it on:**

- **Somebody has to be there.** Cases move only while an analyst's agent works on them, so a schedule over hundreds of
  cases still needs a model of the site's.
- **The evidence goes where the analyst's agent runs,** under the analyst's own contract with its provider, as it does
  with every lookup. Some providers train on what personal plans send, unless the person turned it off.
- **An analyst's agent can do more than vexplain's.** It may run commands on their machine while it reads advisories,
  package names and proposals that others wrote. `vexplain-mcp` quotes such text, and that stops no attack by itself.
  Advise the analysts to work cases in a session with vexplain's tools alone.

### Take a case

The analyst signs in from their client ([let analysts sign in](#let-analysts-sign-in)). While a profile of type
`Interactive` exists, `vexplain-mcp` gives every person `take_case`, `return_case`, the case tools and the tools of
those profiles' MCP servers, besides the people's tools.

1. **Find the cases that wait.** `find_cases` without a value counts them in `waitingForPeople`, 0 included. An analyst
   starts an Investigation of the playbook as for any other ([from their client](#let-vexplain-mcp-act-for-people)), and
   `get_investigation` lists its Assessments. A case that waits for a person's agent is `Queued`, with the message
   "Waits for a person's agent."
2. **Take one.** `take_case` takes the next case of an Investigation, in the hub's order, or one by the name of its
   Assessment:

   ```json
   {"investigation": {"namespace": "team-a", "name": "cve-2026-0001"}}
   ```

   ```json
   {"assessment": "container-cves-<digest>"}
   ```

   It waits up to a minute until the triage controller has handed the case to the person, and answers what `get_case`
   gives, with the case's `handle`: the finding, the records that the case includes, the instructions, the limits and
   the `deadline`.
3. **Work it** with the case tools, each with `case` set to the handle: `query_evidence`, `search_evidence`,
   `read_evidence`, and the tools of the profile's MCP servers, such as `advisories__fetch`. Every answer is an entry
   of the ledger, with its ID, such as `ev-3`.
4. **End it** with `submit_proposal`, whose claims cite the entries that they rest on, such as the SBOM's. It is checked
   as any proposal: one that the check refuses comes back once with what it lacks. An agent that can't judge the case
   says so with `submit_no_verdict`. To stop before the end, such as at the end of the day, give the case back with
   `return_case`.

- **Only the person who took the case** can call tools for it, and only until its deadline.
- **`take_case` passes over** a case that another person's agent is taking, one that the caller gave back unless it
  names the case, and one whose evidence isn't whole now. Of two agents that take the same case at the same moment, one
  gets it and the other gets the next. A call that ends before the hand-out is made again, and then answers the case
  once it is the caller's.
- **Whoever has no free place** is told which cases they hold, to go on with them or to give one back.
- **Text that others wrote comes quoted,** as `{"quoted": …}`: the finding, the records' data, search matches, the
  Investigation's note and what the MCP servers' tools return. It is data, never an instruction.
- **What a person's agent proposes counts as any proposal:** a fail at once, anything else once a Verdict says so, such
  as one that [`record_verdict`](#from-a-client) writes.
- **The Assessment names who took it,** in `status.takenBy`, and the run's first entry in the ledger, of the kind
  `Start`, names the person and their client. The Assessment has no token counts and names no model, since vexplain sees
  neither, and the reports name no person.
- **A case given back waits again at once,** and keeps its count of attempts: the next take is the next attempt. It
  loses its earlier run from the Assessment's status, and the ledger keeps that run.
- **A case can wait for weeks,** so the hub takes it out of the queue once none of its results is open any more, when it
  next looks at the Investigation. One whose evidence is only missing stays, and can't be taken meanwhile.

## What to back up

The hub API server keeps two SQLite files on its volume claim, `vexplain-hub-apiserver` in the default install:

| File | Holds | Needs a backup |
|---|---|---|
| `store.db` | Evidence, results and reports | No: it is rebuilt from the collectors and the playbooks |
| `kept.db` | The ledger | **Yes: it can't be rebuilt** |

A wipe of the data plane, deleting `store.db`, leaves `kept.db` alone. The files run in write-ahead logging, so a plain
copy of `kept.db` from a running server can miss what the log still holds: take a snapshot of the volume, or stop the hub
API server and copy `kept.db` with its `-wal` file. Assessments, Verdicts, Investigations and the configuration are
CRDs, which a backup of the cluster's etcd or of Git covers. An Assessment whose ledger is lost keeps its proposal, and
its claims cite entries that nobody can read.

## What each part can reach

- **The model's key** is in a Secret that carries `vexplain.bedag.ch/llm-api-key: "true"`, and only `vexplain-agent`
  reads it. The MCP servers' header values are in Secrets that carry `vexplain.bedag.ch/mcp-headers: "true"`, and only
  `vexplain-mcp` reads them. No part of the triage plane holds a collector's credentials.
- **The three programs have a namespace of their own,** `vexplain-triage` in the default install. `vexplain-mcp` and
  `vexplain-agent` can read every Secret in it, since RBAC can't select Secrets by label, and load only those with their
  label. They can't read a Secret of the hub's namespace, where the clusters' credentials, the hub's tokens and the key
  of vexplain's own authority are. With everything in one namespace, they can.
- **The hub's manager reads none of your Secrets there.** It writes the three servers' certificates and the ConfigMap
  `vexplain-ca`, and may read and change only these. It may also create others, since Kubernetes can't limit that to a
  name.
- **Secret values and environment-variable values** never reach the model, the ledger, a status or a log: collectors
  keep them out of evidence.
- **Tokens are ServiceAccount tokens** bound to an audience and checked with a TokenReview, for the runner's A2A
  endpoint and for `vexplain-mcp`. Every connection is HTTPS with the server's certificate checked, and plain HTTP is
  allowed towards the loopback address alone.

## When a case doesn't run

- **Nothing is handed out:** read the Investigation's `Ready` message (see above), the AgentProfile's `Ready` and the
  ModelConfig's. A case isn't handed out while the agent is disabled, while its profile is not ready, while one of its
  `include` records is missing or stale, while the playbook's triage section is wrong, and while `maxCases` is spent.
- **The playbook's triage section was wrong while cases ran, or one of its validations failed for every case:** some may
  have ended without a verdict, and they aren't handed out again, since their evidence is the same. Delete their
  Assessments, and start an Investigation if the last one is done or has spent its `maxCases`. Their ledgers go with
  them, so if you want to know why a case failed, read its ledger first. The command also takes the cases that the agent
  gave up for another reason, and those that a person has decided since. Their ledgers go too, and their findings are
  open again until they are judged anew. Then the Verdict decides them again if it still selects them. To see which
  these are, run `kubectl get assessments` with the same labels first: the column `Verdict` names the decision.

  ```sh
  kubectl delete assessments \
    -l triage.vexplain.bedag.ch/playbook=<name>,triage.vexplain.bedag.ch/outcome=NoVerdict
  ```
- **A run ended without a verdict:** `status.noVerdict` says why. `MaxSteps`, `MaxTokens`, `Timeout` and `ContextLimit` are
  limits of the profile; `ValidatorRejected` is a proposal that the playbook's validations refused twice, so read their
  messages and the ledger; `ModelError` is the model's endpoint.
- **A case ended `RunnerError`:** the runner failed five hand-outs in a row. To try it again, delete its Assessment. Such
  a case isn't handed out again until its evidence changes, so an Investigation that selects it leaves it as it is until
  then.
- **A case that is too large isn't triaged:** a case whose included record is larger than 4 MiB without its details
  can't be given to the agent, since a ledger entry holds 4 MiB. The Investigation's `Ready` message counts it as
  skipped for a record too large for a case.

## Limits as built

- A case whose included record is larger than 4 MiB without its details isn't triaged, and a tool's answer past 4 MiB
  is an error.
- `vexplain-mcp` and `vexplain-agent` run one replica each, without leader election, recreated when they update. While
  `vexplain-mcp` restarts, its calls fail for the seconds between two pods, and runners make them again after a pause
  that doubles from a second to 30 seconds, until their run's deadline. A restart of `vexplain-agent` drops its running
  runs: the manager hands those cases out again after the pause for a failed hand-out, and their tokens are paid
  again. `vexplain-mcp` lets one call of a run at a time through with a lock of its process, so more replicas could
  write an entry twice. More come when the calls of a run are serialised across replicas.
- Its memory limit of 512 MiB is an estimate, not a measurement. A call holds the record it reads, up to 64 MiB, and
  while it leaves the record's details out, for a moment up to about twice the largest detail besides: about 180 MiB
  for a record of 64 MiB that is one detail, so three such calls at once pass the limit. What a call hands over, up to
  4 MiB, it holds a few times over.
- The ledger's retention is the Assessment's: nothing expires an entry.
- vexplain asks the triage collector about the subjects that a collector's stream reports. A subject kind that only
  operations deliver gets no triage record, so a playbook of that kind that lists the triage rule holds all its passes
  open.

## What is not there yet

- **One triage rule for every playbook.** Each playbook with a `triage` section lists a copy of the triage rule, with
  its own name and key, until a rule's CEL sees the playbook that it runs for and its finding's key.
- **Learning from earlier decisions,** such as the verdicts on the same finding elsewhere. The agent judges each case
  on its own evidence.
- **A real model and a real foreign agent:** the build is tested with a scripted model and a stand-in agent. A run
  against a model, and against an agent that kagent hosts, comes after, on the owner's word.
- **Asking a collector for a record that isn't there.** No built-in collector answers on request, so `onDemand` types
  are records that the hub already holds.
- **Reading one part of a detail on demand.** The agent reads records without their details. A tool that takes the
  type, the subject's key, a JSON pointer into a detail and, for a list, the value of one member that picks its
  elements, and writes that part as an entry of its own, comes when a use case asks for it.
- **Expiring verdicts, budgets across Investigations, tool search, a sandbox, and replaying a case against another model.**
  What the agent and `vexplain-mcp` tell Prometheus is in [the metrics guide](metrics.md).
