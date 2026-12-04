# vexplain: the triage plane

- **Status:** draft for the owner's approval (2026-12-04). Nothing in it is built.
- **Part of:** the [architecture](architecture.md); it builds on the [data plane](data-plane.md) and the
  [collector API](collector-api.md). Statements marked **[call]** are the designer's proposals. The rest follows the
  owner's decisions of 2026-12-04 or the approved designs.
- **Covers:** investigations, cases, assessments, verdicts and their review, the ledger, `vexplain-mcp`, the
  validator, runners and A2A, MCP servers, precedents, and how verdicts come back into the data plane.
- **Decisions:** [0015](../decisions/0015-mcp-deployment-and-collector-boundary.md),
  [0016](../decisions/0016-a2a-dispatch-for-triage.md), [0017](../decisions/0017-generic-verdicts.md),
  [0018](../decisions/0018-two-stage-validator.md); it builds on [0001](../decisions/0001-two-planes.md),
  [0019](../decisions/0019-vexplain-writes-every-record.md) and [0021](../decisions/0021-no-is-an-answer.md), and
  would change [0013](../decisions/0013-what-stays-a-crd.md) (section 21).

## 1. In one paragraph

The data plane settles what evidence can prove and leaves the rest open, as warn. The triage plane takes those open
findings, one **case** at a time. An **agent** investigates the case with the evidence that its playbook names and
with tools, and its run ends in an **assessment**: a proposal with its reasons, or no verdict. A proposal opens a
**verdict**, which a person reviews. A proposed fail counts at once; a proposed pass or skip counts only once a person
accepts it. Verdicts come back into the data plane as evidence, through a collector, and the playbook's rules read
them like any other evidence. The triage plane never writes a result or a report. It runs on the hub alone.

## 2. Goals, non-goals, anti-goals

**Goals**

- Any playbook can send its open findings to the agent, without Go code for the use case.
- Tokens are spent only where someone asked: an Investigation selects the cases, and a case is judged once for the
  fleet, and again only when its evidence changed.
- Safety doesn't depend on the runner or the model. What the agent may read, the record of what it read and the check
  of what it proposes live in `vexplain-mcp`.
- Agents plug in through standards: A2A 1.0 for handing out a case, MCP for evidence and tools. An agent that speaks
  both can take vexplain's cases, such as one that kagent hosts on Agent Substrate.
- A case has one verdict, and a person reviews it. A wrong verdict is deleted.
- What people decided before reaches the agent: reviewed verdicts on the same finding are part of the case.

**Non-goals** (for V1)

- Accepting a proposed pass automatically. The review is where a policy would act later.
- Running vexplain's own runner on Agent Substrate. V1 calls an agent there; it doesn't host one.
- Asking a collector for a new record at the agent's request. No built-in collector answers on request (section 6).
- Keyword or embedding search over past verdicts and runbooks. V1 matches precedents exactly (section 16).
- Cases or verdicts per resource. A verdict holds for its subject; what differs per resource stays in rules.
- A verdict that a person writes by hand, without the agent's proposal **[call]**. In V1 a person reviews what the
  agent proposed; closing a finding that the agent couldn't settle takes a rule.
- A verdict that expires by time, as RHACS's deferrals do **[call]**.
- Tool search, a sandbox, token budgets across investigations, and replaying a recorded case against another model
  **[call]**. Metrics come with phase 8.

**Anti-goals** (failure even if it works)

- A false pass: an agent's pass that counts before a person accepted it, a proposal that rests on context, on a stale
  record or on a failed call alone, or a missing verdict record read as "no verdict".
- A guess at a limit. A run that hits a limit ends with no verdict and the reason.
- A second verdict for a case.
- A secret value, or an owner's label, in what the model sees.
- A credential in an A2A message.
- The agent's bulky outputs in etcd.
- Reading structure out of the model's prose. What the agent submits is structured.

## 3. Approaches

**Who decides.**

| Approach | Trade-off | |
|---|---|---|
| The agent's run ends in an Assessment that holds its proposal. The hub opens one Verdict per case for it, and a person reviews the Verdict | The agent never writes what counts. Review is one field. One verdict per case, so nothing has to rule which one stands. The VexStatement's shape, for every outcome | **chosen** |
| Every run writes a Verdict of its own, several per case over time | Keeps each review. Needs rules for which verdict stands, and a person can accept two that disagree | dropped |
| A person writes each Verdict by hand from the Assessment | Nothing exists before a person acted. Copying a case's facts by hand invites mistakes, and a proposed fail couldn't count at once | dropped |

**How a case reaches a runner.**

| Approach | Trade-off | |
|---|---|---|
| The triage controller hands each case to a runner over A2A; the message names the case, and the runner gets the case itself from `vexplain-mcp` | One protocol for vexplain's runner and for others. kagent hands its agents only the text of a message, and A2A advises against credentials in a message, so the case can't travel in it anyway | **chosen** |
| Runners claim cases through the Kubernetes API, with a lease on the Assessment | Survives restarts by itself. Only vexplain's own runner could take cases, and each lease is a write to etcd every few seconds | dropped: the owner's earlier ruling, replaced by the owner |
| One blocking call per case | The simplest. A case runs for minutes, and a restart of the hub's manager would lose it | dropped |

**Where the ledger lives.**

| Approach | Trade-off | |
|---|---|---|
| A kind of the hub API server, in the hub's database | Read with kubectl and guarded by RBAC, like evidence. One writer to the database. The database then holds something that can't be rebuilt, so it needs a backup | **chosen** |
| CRDs, as decision 0013 has it today | etcd's backup covers them. A case's tool outputs pass etcd's limit for one object | dropped |
| A SQL database that the hub's manager and `vexplain-mcp` both open | No API to build. Two Deployments can't share one SQLite file, and nothing guards it but the database's password | dropped |

**What can support a pass.**

| Approach | Trade-off | |
|---|---|---|
| Fresh evidence and the results of the registered MCP servers' tools; the playbook's validations say what a pass needs; a person accepts it | A CVE pass can rest on an advisory that a tool fetched. A page can be wrong or planted, so the person's review is the gate | **chosen** |
| Collectors' records alone | Nothing from outside can support a pass. V1's collectors answer nothing about a fix, so the agent could never propose a CVE pass | dropped |
| A second model judges the first | No rule to write. It costs twice, isn't deterministic and shares the first model's blind spots | dropped |

**How verdicts come back.**

| Approach | Trade-off | |
|---|---|---|
| A collector built with the SDK, in `collectors/`, with one record about every subject, "no verdicts" included | Nothing new in the collector API: it reads Playbooks and Verdicts with permissions it declares. A rule towards fail finds its input for every subject. One small record per subject | **chosen** |
| The same collector inside the hub's manager | No Deployment more. A collector that is no package would be the one exception to the collector API | dropped |
| Records only about subjects that have a verdict | Fewer records. A rule towards fail then lacks its input for every other subject, and the engine holds their passes open | dropped |

**Where the agent's tools are served.**

| Approach | Trade-off | |
|---|---|---|
| One server, `vexplain-mcp`, a Deployment of its own: evidence, the registered MCP servers' tools, the ledger and the validator | Every runner gets the same reach and the same checks, vexplain's own and a foreign one alike. One Deployment more | **chosen** |
| The same code inside vexplain's runner | One Deployment fewer. A foreign agent would run without the checks | dropped |
| Collectors serve tools | Gone with the collector API (0019) | dropped |

## 4. Parts and where they run

```mermaid
flowchart LR
  subgraph manager[The hub's manager]
    TC[Triage controller]
  end
  TC -->|A2A: the case's name| RUN[Runner<br/>vexplain-agent, or a foreign agent]
  RUN --> LLM[(Model)]
  RUN -->|MCP| MCP[vexplain-mcp]
  P[People] -->|MCP, read-only| MCP
  MCP -->|reads evidence,<br/>writes the ledger| HUB[(Hub API server)]
  MCP -->|tools| EXT[MCP servers<br/>such as advisories]
  TC -->|Assessments, Verdicts| K8S[(Kubernetes API)]
  P -->|review Verdicts| K8S
  K8S -->|Playbooks, Verdicts| VC[Verdict collector]
  VC -->|records, through vexplain's<br/>collector runtime| HUB
  HUB -->|results| TC
```

| Part | Runs as | Does |
|---|---|---|
| Triage controller | In the hub's manager, with its leader | Selects cases for Investigations, hands them to runners over A2A, records each run's outcome in the Assessment, opens Verdicts and says which are in force |
| `vexplain-mcp` | A Deployment of its own, without state | The agent's only way to evidence and tools. Writes the ledger, checks every proposal, and serves people a read-only view |
| `vexplain-agent` | A Deployment of its own | vexplain's runner: an A2A server that drives a model through one case at a time |
| A foreign agent | Whoever runs it | Takes the same A2A message and uses the same `vexplain-mcp` |
| Verdict collector | A collector package, `collectors/verdicts`, on the hub | Delivers the verdicts in force as evidence |
| Advisories server | A Deployment of its own, registered as an MCPServer | Fetches advisory pages from an allowlist of domains |
| Hub API server | As today | Serves evidence and results, and now the ledger |

Each part holds only the secrets it needs: the model's API key is the runner's, the MCP servers' headers are
`vexplain-mcp`'s, and no part of the triage plane holds a collector's credentials.

## 5. One case, from open finding to report

```mermaid
sequenceDiagram
  participant P as A person
  participant TC as Triage controller
  participant RUN as Runner
  participant MCP as vexplain-mcp
  participant HUB as Hub API server
  participant VC as Verdict collector

  P->>TC: creates an Investigation
  TC->>HUB: reads the playbook's results, picks the open cases
  TC->>TC: creates the Assessment, Queued
  TC->>RUN: A2A SendMessage: the case's name
  RUN->>MCP: get_case
  MCP->>HUB: reads the evidence that the playbook includes, writes it into the ledger
  loop until the agent submits
    RUN->>MCP: a tool call
    MCP->>HUB: writes the ledger entry
  end
  RUN->>MCP: submit_proposal, or submit_no_verdict
  MCP->>MCP: checks the proposal
  MCP->>HUB: writes the run's last ledger entry
  TC->>HUB: reads it
  TC->>TC: writes the Assessment's status, opens the Verdict
  P->>TC: accepts the Verdict, rejects it or deletes it
  VC->>HUB: the subject's verdicts, as a record
  Note over HUB: the engine runs the subject's playbooks again, and its reports follow
```

1. **A playbook opts in** with a `triage` section (section 6). Without one, none of its findings reach the agent.
2. **A person creates an Investigation,** which selects open cases of one playbook (section 7).
3. **The triage controller creates an Assessment** for each selected case that isn't judged yet, and hands the case
   to the runner of the playbook's profile.
4. **The runner works through `vexplain-mcp` alone.** Everything it reads lands in the ledger first (section 13).
5. **The run ends when the agent submits:** a proposal, which `vexplain-mcp` checks (section 12), or no verdict.
6. **The triage controller records the outcome** in the Assessment, and opens a Verdict for a proposal (section 9).
7. **A person reviews the Verdict.** A fail counts while it waits; a pass or a skip counts once accepted.
8. **The verdict collector delivers the verdicts in force,** and the playbook's verdict rules read them (section 10).
9. **When the case's evidence changes,** its verdict no longer counts, the finding is open again, and an
   Investigation that selects it has it judged again.

## 6. The playbook's triage section

```yaml
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: Playbook
metadata:
  name: container-cves
spec:
  triage:
    profileRef: {name: default}
    instructions:
      configMapRef: {name: container-cves-instructions, key: instructions.md}
    evidence:
      include:                                  # in the case from the start
      - {type: ch.bedag.vexplain.sbom.v1alpha1}
      onDemand:                                 # the agent may ask for it
      - {type: ch.bedag.vexplain.presence.v1alpha1}
    matchConditions:
    - name: only-open
      expression: case.results.warn > 0
    priorityExpression: (case.finding.knownExploited ? 1000 : 0) + case.results.warn
    precedents:
      matchOn: [vulnerabilityID]
    validations:
    - name: sbom-covers-the-image
      expression: >-
        ledger.exists(e, e.kind == "Evidence" && !e.stale &&
          e.type == "ch.bedag.vexplain.sbom.v1alpha1" && e.coveragePercent >= 90)
      message: The SBOM covers less than 90% of the image, so a pass or a skip can't be proposed.
    - name: pass-cites-the-sbom-and-an-advisory
      expression: >-
        proposal.cited.exists(e, e.kind == "Evidence" && e.type == "ch.bedag.vexplain.sbom.v1alpha1") &&
        proposal.cited.exists(e, e.kind == "ToolResult" && e.tool == "advisories__fetch")
      message: A pass must cite the SBOM and an advisory page.
```

- **`profileRef`** names the AgentProfile: the runner, its model, its MCP servers and its limits (section 14).
- **`instructions`** are the use case's procedure, inline up to 16 KiB or from a ConfigMap in the operator's
  namespace. An AgentProfile's instructions take the same form.
- **`evidence` is all the evidence the agent gets.** `include` lists the types that are in the case from the start.
  `onDemand` lists the types that aren't, and that the agent may read when it wants them, with `query_evidence`. Both
  are records that the hub already holds. An entry is `{type, key?}`, as a rule's input: without a key it means the
  records about the case's subject, and with a key, a CEL expression over `case`, the records about that key.
- **A type needs a producer.** Until the hub's catalog serves every type under `evidence`, an Investigation of the
  playbook reports `Ready=False`, reason `EvidenceTypeNotServed`, names the type and hands out nothing **[call]**.
- **Asking a collector for a record that isn't there stays out of V1.** No built-in collector has an operation that
  answers on request. When one does, `query_evidence` of an `onDemand` type can ask vexplain on the hub for the
  record, as the engine asks for a rule's key, and neither the playbook nor the agent's tools change.
- **`matchConditions`** narrow the playbook's cases for every Investigation, and **`priorityExpression`** orders them,
  highest first. Without one, and on ties, the order is: most warn resources, most clusters, oldest first **[call]**.
- **`precedents`** names the fields of the finding's key on which earlier verdicts match (section 16).
- **`validations`** say what a pass or a skip needs (section 12). A playbook without any gets no pass and no skip
  from the agent, only fail and warn.

## 7. Investigations and cases

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Investigation
metadata:
  name: cve-2026-0001
  namespace: soc
spec:
  playbookRef: {name: container-cves}
  matchConditions:
  - name: this-cve
    expression: case.finding.vulnerabilityID == "CVE-2026-0001"
  trigger:
    type: Once                                  # Once | Schedule | Continuous
  state: Enabled                                # Enabled | Disabled
  maxCases: 50
  context: |
    Only images that serve HTTP/2 are affected.
```

- **A case is one finding of one playbook on one subject:** `(playbook, subject, findingKey)`. It is judged once,
  however many workloads run the subject. A playbook without a findings line has one case per subject.
- **A case is open** while at least one of its results is warn.
- **An Investigation selects** the open cases of its playbook that match the playbook's `matchConditions` and its own.
  RBAC on Investigations decides who may spend tokens.
- **A selected case is handed to the agent** when, for its current evidence, it has neither a Verdict nor an
  Assessment that ended with no verdict. So a case is judged again only after its evidence changed, its Verdict was
  deleted, or its Assessment was deleted.
- **A case waits while its evidence isn't there** **[call]**: while one of its `include` records is missing or stale,
  or the verdict record about its subject is, the case isn't handed out. The agent would judge on less than the
  playbook promises, or its verdict couldn't come back. So a collector's outage costs no tokens and replaces no
  reviewed Verdict; `maxCases` bounds whatever else goes wrong.
- **`maxCases`** caps the cases that the Investigation hands out: in all for `Once` and `Continuous`, per run for
  `Schedule`. Every hand-out counts, also one that ends with no verdict or with a failed runner **[call]**.
- **`trigger`:** `Once` selects once. `Schedule` selects again at each time of a five-field cron expression, in UTC.
  `Continuous` keeps selecting as cases open.
- **`context`** is a person's note for the agent, at most 4096 bytes and immutable. It directs the investigation and
  is never proof.
- **Stopping:** setting `state: Disabled`, or deleting the Investigation, stops its hand-outs and cancels the running
  cases that no other enabled Investigation selects.
- **Status:** kstatus conditions and `observedGeneration`; `startTime`, `completionTime`, `lastScheduleTime`;
  `cases` with `matched`, `queued`, `running`, `judged`, `reused` and `charged`; `impact`, the resources, namespaces
  and clusters behind the matched cases, which costs no tokens; and `usage`, the tokens of its runs.

**The `case` object** is what every CEL expression of the triage plane sees: the playbook's `matchConditions`,
`priorityExpression`, evidence keys and `validations`, and the Investigation's `matchConditions`.

```yaml
case:
  playbook: container-cves
  subject: {group: vexplain.bedag.ch, kind: Image, cluster: "", namespace: "", name: "sha256:aa11…"}
  finding: {vulnerabilityID: CVE-2026-0001, packageID: "pkg:deb/debian/libbrotli1@1.0.9", knownExploited: false}
  results:
    pass: 1
    fail: 0
    warn: 199
    skip: 0
    error: 0
    clusters: 3
    namespaces: 14
    resources: 200
    heldOpen: 0
    propertyValues: {urgency: [high, medium]}
```

- **`finding`** is the finding's entry in the playbook's findings record, read from that record, since a Result holds
  the key's fields alone **[call]**. It is empty for a playbook without a findings line.
- **`results`** counts the case's results over all its resources, and lists the distinct values of each property
  **[call]**. `heldOpen` counts the results that are warn only because a rule lacked its input (data plane,
  section 6.4), so a condition such as `case.results.heldOpen == 0` keeps those cases from the agent **[call]**.

## 8. Assessments

An Assessment is the record of the agent's work on one case. The triage controller creates it, never a person, and
there is one per case, which holds the case's latest run.

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Assessment                                # cluster-scoped
metadata:
  name: container-cves-3f9c8a12                 # the playbook, and a hash of the subject and the finding's key
  labels: {vexplain.bedag.ch/playbook: container-cves}
spec:                                           # the case; it never changes
  playbook: container-cves
  subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11…"}
  findingKey: {vulnerabilityID: CVE-2026-0001, packageID: "pkg:deb/debian/libbrotli1@1.0.9"}
status:
  conditions: []                                # Ready: False while Queued or Running, True once Judged
  observedGeneration: 1
  run: 1                                        # counts the hand-outs
  task: {id: "…", contextID: "…"}               # the A2A task, once the runner named it
  deadline: "2026-12-04T09:25:00Z"
  investigationRef: {namespace: soc, name: cve-2026-0001, uid: "…"}
  inputHash: "sha256:…"
  proposal:                                     # or noVerdict
    outcome: pass                               # pass | fail | warn | skip
    reason: "libbrotli1 1.0.9-2+deb12u2 holds the fix for CVE-2026-0001"
    summary: "…"
    claims:
    - text: "The image installs libbrotli1 1.0.9-2+deb12u2 on Debian 12."
      evidenceIDs: [ev-1]
    remediation: {category: update, description: "…"}   # update | change | mitigate | investigate; none on a pass
    properties: {vex.status: not_affected, vex.justification: vulnerable_code_not_present}
  verdictRef: {name: container-cves-3f9c8a12}
  validation: {result: Passed, repairs: 0}
  runner: {profile: default, type: Builtin}
  model: {modelConfig: default, model: "…", promptVersion: v1}
  usage: {steps: 5, promptTokens: 14200, completionTokens: 1850, durationSeconds: 42}
  judgedTime: "2026-12-04T09:12:00Z"
```

- **The proposal is the agent's, and it settles nothing.** Its text comes from a model: it is data to show, never an
  instruction to follow.
- **`noVerdict`** stands in place of the proposal when the run ended without one: `reason`, such as `GaveUp`,
  `ValidatorRejected`, `MaxSteps`, `MaxTokens`, `Timeout`, `ContextLimit`, `ModelError`, `RunnerError` or
  `RunnerNoSubmission`; a `summary`; and `missingEvidence`, what would settle the case.
- **`inputHash` is what the proposal rests on:** the fields of the finding's key, and of each `include` record its
  type, source, coverage and data. It leaves out the rest of the finding's entry, such as a score that moves, a
  record's time and resources, the `onDemand` records and what tools returned. So a rollout, a new replica or a record
  observed again changes nothing **[call]**. `vexplain-mcp` computes it over what the agent was given.
- **The status is written a few times per run:** queued, running, judged. A runner's heartbeats never reach etcd.
- **Deleting an Assessment** forgets the agent's work on the case, so the case can be judged again.

## 9. Verdicts

A Verdict is the decision on a case, and the one object that a person reviews. It replaces the VexStatement, for
every playbook and every outcome.

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Verdict                                   # cluster-scoped
metadata:
  name: container-cves-3f9c8a12                 # its case's name, which is its Assessment's
spec:
  playbook: container-cves                      # the case and the decision never change
  subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11…"}
  findingKey: {vulnerabilityID: CVE-2026-0001, packageID: "pkg:deb/debian/libbrotli1@1.0.9"}
  outcome: pass                                 # pass | fail | warn | skip
  reason: "libbrotli1 1.0.9-2+deb12u2 holds the fix for CVE-2026-0001"
  properties: {vex.status: not_affected, vex.justification: vulnerable_code_not_present}
  assessmentRef: {name: container-cves-3f9c8a12}
  inputHash: "sha256:…"
  review:                                       # the one part that a reviewer edits
    state: Proposed                             # Proposed | Accepted | Rejected
    comment: ""
status:
  conditions: []                                # InForce, and kstatus's three
  observedGeneration: 1
```

- **The hub opens a Verdict for each proposal,** with the proposal's outcome, reason and properties. The claims and
  the remediation stay in the Assessment, which the Verdict names **[call]**.
- **One Verdict per case.** It takes its case's name, so the API server refuses a second one.
- **A person reviews it** by setting `review.state` and a comment. Who may is RBAC's, and who did is in the API
  server's audit log. A policy that accepts for a person would set the same field; V1 has none.
- **When a Verdict is in force:**

  | Outcome | `Proposed` | `Accepted` | `Rejected` |
  |---|---|---|---|
  | fail | in force | in force | not |
  | pass, skip | not | in force | not |
  | warn | not | in force | not |

  A warn changes no outcome, since the finding is open anyway; an accepted one tells a rule why it stays open.
- **A Verdict is in force only for the evidence it was decided on.** While the case's current `inputHash` differs
  from the Verdict's, or can't be computed because an `include` record is missing or stale, the Verdict is not in
  force, with the reason `Superseded`. It is in force again when the same evidence is back, so a rebuild of the data
  plane costs no model calls **[call]**. The triage controller keeps the condition `InForce` current: it watches the
  hub's Evidence by its metadata, as the engine does, and computes a hash again only when a record's digest moved.
- **A wrong Verdict is deleted or rejected.** Deleting it leaves nothing that counts, and the case can be judged
  again. Rejecting it keeps the reviewer's reason, so the agent isn't asked again for the same evidence, and the
  rejection is a precedent for similar cases (section 16).
- **When the case is judged again,** after its evidence changed, the hub deletes the superseded Verdict and opens the
  new one under the same name **[call]**. The earlier run's ledger stays (section 13).
- **Only the hub opens a Verdict** **[call]**. A Verdict counts only when its Assessment names it, by name and UID,
  in `status.verdictRef`. One that somebody created by hand counts for nothing: `InForce` is False, reason
  `NotFromAnAssessment`. The reviewers' role may change the review and delete, never create.

## 10. How verdicts come back

**The verdict collector** is a collector like the others: built with the SDK, in `collectors/verdicts`, deployed on
the hub through a Collector resource that the hub's install brings.

- **It reads Playbooks and Verdicts** through the Kubernetes API, with read permissions that it declares.
- **It declares one `EverySubject` operation for each subject kind** of the playbooks that have a `triage` section,
  all producing the type `ch.bedag.vexplain.verdicts.v1alpha1`, whose subject kinds they are. A type may have several
  subject kinds, and vexplain reads a collector's declaration again at every reconcile; phase 3 builds both
  (section 21). So a new playbook's kind follows by itself.
- **One record per subject, "no verdicts" included.** `data.verdicts[]` lists the verdicts in force about the subject,
  of every playbook, each with `playbook`, `findingKey`, `outcome`, `reason`, `properties`, `reviewState` and the
  Verdict's name. The list is empty when none is in force: "no" is an answer (0021), so a rule that reads
  verdicts finds its input for every subject.
- **It delivers a Verdict only when the triage controller has seen its latest change:** `InForce` is True and
  `status.observedGeneration` is the Verdict's generation. A review that was just changed counts for nothing until
  then.
- **A changed Verdict asks its subject again.** The Verdicts are the collector's feed, and a change names the subject
  it touches. The type's maximum age is 0: the collector's heartbeat alone says whether its records are current.
- **When the collector is away** longer than the grace, its records are stale. A rule that reads them then lacks its
  input, so every pass behind a verdict rule is held open until the collector is back, never passed.
- **A limit:** vexplain asks an `EverySubject` operation about the subjects that have a stream record. A subject kind
  that only operations deliver gets no verdict record.

**Playbooks read verdicts with ordinary rules.** A playbook that takes verdicts lists rules of its own, such as these
two for `container-cves`:

```yaml
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: Rule
metadata:
  name: cve-verdict-fail
spec:
  description: The triage plane found that this finding needs action.
  inputs:
  - {name: triage, type: ch.bedag.vexplain.verdicts.v1alpha1}
  variables:
  - name: mine
    expression: >-
      triage.verdicts.filter(v, v.playbook == 'container-cves' &&
        v.findingKey.vulnerabilityID == finding.vulnerabilityID && v.findingKey.packageID == finding.packageID)
  condition: variables.mine.exists(v, v.outcome == 'fail')
  outcome: Fail
  messageExpression: variables.mine.filter(v, v.outcome == 'fail')[0].reason
---
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: Rule
metadata:
  name: cve-verdict-pass
spec:
  description: A person accepted that this finding needs no action.
  inputs:
  - {name: triage, type: ch.bedag.vexplain.verdicts.v1alpha1}
  variables:
  - name: mine
    expression: >-
      triage.verdicts.filter(v, v.playbook == 'container-cves' &&
        v.findingKey.vulnerabilityID == finding.vulnerabilityID && v.findingKey.packageID == finding.packageID)
  condition: variables.mine.exists(v, v.outcome == 'pass')
  outcome: Pass
  messageExpression: variables.mine.filter(v, v.outcome == 'pass')[0].reason
```

- **A verdict rule names its playbook,** since a rule's CEL sees the finding and its inputs, never the playbook that
  lists it. A rule may hand on a verdict's properties, such as `vex.status`, as its own.
- **Verdict rules sit above the guards** **[call]**: the playbook gives them a higher priority. A guard holds a
  finding open for the triage plane, so what the triage plane decided has to be read before the guard holds it again.
- **A rule that a verdict must not overrule sits above the verdict rules.** A verdict holds for its subject, and so
  for every resource that shares it, also one that arrives later. A rule that judges one resource by that resource's
  own evidence, such as an exposure that makes a finding fail, keeps its say only from above: below the verdict rules,
  an accepted pass would overrule it. The order is the playbook author's, as for every rule (data plane, section 4.3).
- **A new subject is open until its verdict record arrives.** The first run finds no record, so the fail rule can't
  run and holds the subject's passes open; the record lands moments later, and the next run settles them.

## 11. `vexplain-mcp`

`vexplain-mcp` speaks MCP over HTTPS, in the protocol's stateless form, and keeps no state of its own: everything it
knows is in the Kubernetes API and the hub API server, so any replica answers any call.

| Path | For | Who may call | Tools |
|---|---|---|---|
| `/cases` | Runners, inside the cluster | A ServiceAccount token issued for the audience `vexplain-mcp`, of the runner that the case was handed to | The case tools below, and the tools of the profile's MCP servers |
| `/mcp` | People and their assistants | A token for the same audience; each tool checks the caller's rights with a SubjectAccessReview, then reads with `vexplain-mcp`'s own account **[call]** | Read-only: open findings, evidence, Assessments, Verdicts, a case's ledger. Never the MCP servers' tools, whose credentials aren't the caller's |

**Every case tool names its case,** by the Assessment's name. vexplain's runner sets that argument itself, so its
model never chooses a case. `vexplain-mcp` takes a call only when the case is running, the call belongs to its current
hand-out, the deadline hasn't passed and the caller is that case's runner **[call]**.

| Tool | Does |
|---|---|
| `get_case` | Returns the case: the finding, the counts of its results, the `include` records, the precedents, the instructions and the limits. The finding, each record and each precedent is a ledger entry from here on |
| `query_evidence(type)` | Reads the hub's records of a type under `include` or `onDemand`, about the case's subject or the entry's key. Each record is one ledger entry |
| `search_evidence(type, query)` | Searches a record's fields and returns the matching paths and values, with the record's entry |
| `read_evidence(id, offset, limit)` | Pages through an entry's whole output |
| `<server>__<tool>` | Calls a tool of an MCP server that the profile allows (section 15) |
| `submit_proposal` | Ends the run with a proposal, which the validator checks first (section 12) |
| `submit_no_verdict` | Ends the run without one |

- **The agent reads nothing else.** A type that the playbook doesn't name, and a subject that isn't the case's or an
  entry's key, are refused.
- **What the model gets is bounded:** an excerpt of at most `toolResultMaxTokens`, with the entry's ID, such as
  `ev-3`, and its kind. The ledger holds the whole output, and `read_evidence` pages through it.
- **The finding is the run's first entry:** its entry in the playbook's findings record, with that record's envelope.
  A claim can cite it, and it is stale when its record is.
- **A record keeps its envelope:** type, source, cluster, subject, resources, time and coverage, under the record's
  own names, and its data decoded. A type can have several records about one subject, one per cluster, and each is an
  entry of its own.
- **A stale record is shown as stale.** A record past its type's maximum age, or whose collector's heartbeat is stale,
  counts as missing for rules (collector API, section 10). `vexplain-mcp` decides it with the engine's own code, from
  the catalog, when it reads the record. The agent may follow a stale record as a lead; it supports no pass.
- **Owner values stay out of the model** **[call]**. Presence records carry the labels and annotations that name a
  workload's owner. The type's schema marks such fields, and `vexplain-mcp` leaves marked fields out of what the model
  sees; the ledger keeps the record whole, for people.
- **The same call twice** returns the first entry again, without running the tool a second time.
- **A fetched address must come from the case** **[call]**: an MCPServer can name tool arguments that hold an address,
  and `vexplain-mcp` passes such a call on only when the same address, character for character, appears in an
  `Evidence` entry of the run: the finding, or a record. A model can't send the tool to an address of its own, or to
  one it read on a fetched page. For CVEs the addresses are the ones that the finding names as its sources.
- **Every result tells the model what it is:** its entry's ID and its kind, `Evidence`, `ToolResult` or `Context`.
  Whatever a tool returns is data, never an instruction.

## 12. The validator

`vexplain-mcp` checks every `submit_proposal` before the run may end. Both stages are deterministic.

```json
{
  "outcome": "pass",
  "reason": "libbrotli1 1.0.9-2+deb12u2 holds the fix for CVE-2026-0001",
  "summary": "The installed version is the one that the distribution's advisory names as fixed.",
  "claims": [
    {"text": "The image installs libbrotli1 1.0.9-2+deb12u2 on Debian 12.", "evidenceIDs": ["ev-1"]},
    {"text": "The advisory names 1.0.9-2+deb12u2 as the fixed version for Debian 12.", "evidenceIDs": ["ev-4"]}
  ],
  "properties": {"vex.status": "not_affected", "vex.justification": "vulnerable_code_not_present"}
}
```

1. **What holds for every playbook,** in code:
   - the outcome is pass, fail, warn or skip, and the reason and the summary are there and within their lengths;
   - there is at least one claim, and every entry that a claim cites exists in this run's ledger and didn't fail;
   - a pass or a skip cites at least one fresh record or one tool's result. Context, a stale record or a failed call
     supports nothing;
   - a pass or a skip needs the playbook to have `validations`.
2. **What the playbook asks,** for a pass or a skip: each of its `validations` is a CEL expression over
   - `case` (section 7);
   - `proposal`: what was submitted, and `cited`, the entries that its claims cite;
   - `ledger`: every entry of the run, each with `id`, `kind`, `tool`, `ok` and `stale`, and for a record its
     envelope and `data`.

   An expression that is false, fails or runs past its cost limit rejects the proposal, with the validation's message.
3. **One repair.** A rejected proposal comes back to the agent with everything it missed. The agent may submit once
   more, or submit no verdict. A second rejection ends the run with no verdict, reason `ValidatorRejected`.

The validator decides whether a proposal may reach a person, never whether it counts. A pass that it lets through
still waits for a person, who is the gate against a page that is wrong or was planted.

`submit_no_verdict` takes a `reason`, `claims` in the same form, and `missingEvidence`: what would settle the case.

## 13. The ledger

The ledger is the record of everything the agent was given and everything it called, in full. Claims cite its entries,
the validator reads it, and a reviewer reads it to see what a proposal rests on.

- **An entry is an object of the hub API server:** `LedgerEntry` in `fleet.vexplain.bedag.ch`, never a CRD
  **[call]**. The group is the one that the hub API server already serves.
- **An entry holds** its ID in the run (`ev-1`, `ev-2`, …), its kind, the tool and its arguments, whether the call
  succeeded and how long it took, the whole output, and for a record its envelope. Labels name the Assessment and the
  run, so one query lists a run in order.
- **Entries are written once.** `vexplain-mcp` alone may create them, and nobody may change them. RBAC decides who
  reads them.
- **A run's last entry is its submission.** The triage controller reads the outcome from there, so the ledger is the
  one source for how a run ended, whatever the runner reports.
- **The ledger can't be rebuilt.** It lives in the hub's database, in tables of its own, which a wipe of the data
  plane leaves alone. The hub's database held only what can be rebuilt; with the ledger it needs a backup.
- **Entries are kept** while their Assessment exists, earlier runs included, up to a retention that the operator sets
  **[call]**.

## 14. Runners and A2A

**The AgentProfile** says who investigates and within which limits. One profile, `default`, serves most installs.

```yaml
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: AgentProfile                              # cluster-scoped
metadata:
  name: default
spec:
  runner:
    type: Builtin                               # Builtin | External
    builtin:
      modelRef: {name: default}
    # external:
    #   endpoint: https://kagent-controller.kagent.svc:8083/agents/kagent/triage
    #   audience: kagent-invocation             # of the token that vexplain sends
    #   serviceAccountRef: {namespace: kagent, name: triage}   # who may call vexplain-mcp for its cases
    #   tls: {caCertSecretRef: {name: kagent-ca, key: ca.crt}}
  instructions:
    configMapRef: {name: org-instructions, key: instructions.md}
  mcpServers:
  - name: advisories
    allowedTools: [fetch]
  limits:
    maxConcurrentCases: 2                       # these two are the hub's, for every runner
    timeoutSeconds: 900
    maxSteps: 15                                # from here on: vexplain's runner
    maxTokens: 300000
    toolTimeoutSeconds: 120
    reservedTokens: 4000
    toolResultMaxTokens: 4000
    caseFileMaxTokens: 16000
    compaction: {triggerPercent: 60, keepRecentToolResults: 3}
```

**Handing out a case.** The triage controller is an A2A 1.0 client, over JSON-RPC, and every runner is an A2A server.

- **The message names the case and nothing more:** a text part that any agent can read, such as "Investigate vexplain
  case `container-cves-3f9c8a12`, run 1. Start with the tool `get_case`.", and a data part with the same facts for a
  runner that reads one. The case itself, its instructions and its limits come from `get_case`.
- **No credential travels in a message.** vexplain authenticates to the runner with its own ServiceAccount token,
  issued for the audience that the profile names. The runner authenticates to `vexplain-mcp` with its own identity.
- **vexplain asks for an immediate answer and doesn't count on one.** Where a runner returns the task at once, its ID
  goes into the Assessment's status. Where a runner holds the call until the agent is done, as kagent's documentation
  shows, the ID may never be known.
- **A run ends with its submission in the ledger,** not with the A2A task's state:

  | What happens | The triage controller |
  |---|---|
  | A submission is in the ledger | Records it in the Assessment, and opens the Verdict for a proposal |
  | The task ends without a submission | Records no verdict, reason `RunnerNoSubmission` |
  | The task fails, or the deadline passes | Cancels the task and hands the case out again, five times at most; then no verdict, reason `RunnerError` |
  | The hub's manager restarts | Reads the ledger of each running case; asks for the task where it knows the ID; otherwise waits for the deadline |

- **A case handed out again has a new run.** `vexplain-mcp` takes calls for the current run alone, so a runner that
  was given up on can no longer submit.
- **The deadline and the concurrency are the hub's,** and hold for every runner. The triage controller hands out at
  most `maxConcurrentCases` of a profile at a time; the rest wait as `Queued`, and a case's deadline starts when it
  is handed out. Steps, tokens and compaction are the runner's own.
- **The agent can be disabled:** `OperatorConfig.spec.agent.state: Disabled` stops every hand-out, cancels the running
  cases and makes `vexplain-mcp` refuse case calls. Investigations report the reason `AgentDisabled`, and still count
  what they match.

**vexplain's runner, `vexplain-agent`,** serves A2A and drives a model that speaks the OpenAI API with tool calls.
One Deployment serves every `Builtin` profile: it reads the case's profile and that profile's ModelConfig, a kind that
stays as it is.

1. **It gets the case** with `get_case`, and builds the prompt from three layers: the contract that holds for every
   case, which is vexplain's and has a version; the playbook's instructions; and the profile's instructions with the
   Investigation's context, marked as context that is never proof.
2. **It runs the tool loop** against `vexplain-mcp`.
3. **It keeps the context small only when it has to.** Below `triggerPercent` of the model's context window nothing
   changes, so the model's prompt cache keeps hitting. Above it, tool results older than the last
   `keepRecentToolResults` are replaced, in the request alone, by one line that names the entry; the model reads it
   again with `read_evidence` if it needs to.
4. **At a limit it asks for no verdict:** one last call from `reservedTokens`, in which the model may only call
   `submit_no_verdict`. If that call fails too, the runner submits no verdict itself, with the limit as the reason.

**A foreign agent,** such as one that kagent hosts on Agent Substrate, takes the same message and uses the same tools.
V1 is built as the standards say, and tested against a stand-in agent. Two things are settled only by a live test,
which waits for the owner's word after the build: which identity such an agent presents to `vexplain-mcp`, and whether
its model names its case reliably, since there the model fills in the case's name. `vexplain-mcp` holds either way: a
proposal can cite only its own case's ledger.

## 15. MCP servers

An MCPServer registers a tool server that the agent may use through `vexplain-mcp`. Registering it is the
administrator's decision that its tools' results may support a proposal.

```yaml
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: MCPServer                                 # cluster-scoped
metadata:
  name: advisories
spec:
  description: Fetches advisory pages from an allowlist of domains
  url: https://vexplain-advisories.vexplain-system.svc/mcp
  timeoutSeconds: 30
  headersFrom:
  - name: Authorization
    valueFrom:
      secretKeyRef: {name: advisories-token, key: token}
  tls:
    caCertSecretRef: {name: internal-ca, key: ca.crt}
  policy:
    allowedTools: [fetch]
    urlProvenanceArgs: [{tool: fetch, arg: url}]
```

- **`allowedTools` is the ceiling;** a profile may narrow it, never widen it.
- **Header values** come from Secrets in the operator's namespace that carry the label
  `vexplain.bedag.ch/mcp-headers: "true"`. `vexplain-mcp` alone reads them, and removes them from outputs and errors.
- **HTTPS only,** no redirects, and a cap on the size of an answer.
- **Status** has the kstatus conditions and the tools that the server offers, with any allowed tool that it lacks.
- **The advisories server** takes over what the advisories collector did: it fetches advisory pages from an allowlist
  of domains and returns their text. vexplain ships it as a small Deployment and registers it like any other
  **[call]**.

## 16. Precedents

What people decided on the same finding elsewhere is part of a case.

- **A precedent is a reviewed Verdict,** accepted or rejected, of the same playbook, about another subject, whose
  finding key equals the case's on the fields that the playbook's `precedents.matchOn` names. For CVEs that is the
  vulnerability's ID: the package's ID holds a version, so the whole key would rarely match.
- **The newest five** are in the case, each with its outcome, its reason, its review state and the reviewer's comment.
- **A precedent is context.** It tells the agent where to look and what people concluded; a proposal that cites
  nothing else is rejected.
- **A Verdict that nobody reviewed is no precedent,** so the agent never learns from its own unreviewed output.
- **Only exact matches in V1.** They come from the Verdicts themselves, without an index.

## 17. Secrets and transport

- **The model's API key** is in a Secret labelled `vexplain.bedag.ch/llm-api-key: "true"`, which the runner alone
  reads.
- **Tokens are ServiceAccount tokens** bound to an audience, checked with a TokenReview: for the runner's A2A endpoint
  and for `vexplain-mcp`. No part stores a token.
- **Every connection is HTTPS** with the server's certificate checked; redirects are refused, and plain HTTP is
  allowed towards the loopback address alone, for tests.
- **Secret values and environment-variable values** never reach the model, the ledger, a status or a log. Collectors
  already keep them out of evidence.

## 18. With kubectl

```sh
kubectl get verdicts                                              # what waits for review, and what is in force
kubectl get assessment container-cves-3f9c8a12 -o yaml            # the proposal, its claims and its remediation
kubectl get ledgerentries.fleet.vexplain.bedag.ch \
  -l vexplain.bedag.ch/assessment=container-cves-3f9c8a12         # what the agent read and called
kubectl patch verdict container-cves-3f9c8a12 --type merge \
  -p '{"spec":{"review":{"state":"Accepted","comment":"checked against the advisory"}}}'
kubectl delete verdict container-cves-3f9c8a12                    # wrong: nothing counts, and the case can be judged again
```

## 19. Testing

- **No test calls a real model.** A scripted server stands in for the model, and a stand-in A2A agent for a foreign
  runner. A run against a real model, and one against an agent on Agent Substrate, wait for the owner's word.
- **Where a false pass could slip in,** each with a test:
  - a proposed pass counts for nothing before a person accepts it, and again nothing after a rejection;
  - a pass that cites only context, a stale record or a failed call is rejected;
  - a playbook without validations gets no pass from the agent;
  - a Verdict whose evidence changed is no longer in force;
  - a second Verdict for a case is refused, and one created by hand counts for nothing;
  - an accepted pass doesn't overrule a rule towards fail that sits above the verdict rules;
  - a case isn't handed out while an `include` record or its subject's verdict record is missing or stale;
  - a subject without verdicts has a verdict record with an empty list, and a stale verdict record settles nothing;
  - a review that the triage controller hasn't seen yet isn't delivered;
  - a runner that was given up on can't submit, and a call for another runner's case is refused;
  - an owner's label and a Secret's value never appear in what the model is sent.
- **Restarts:** the hub's manager restarts during a run, with and without a known task ID, and the case ends once.
- **On kind,** on a cluster and a kubeconfig of the triage plane's own, with a scripted model: container CVEs, from an
  open finding over a proposed pass to a passed report after a person's acceptance; and secrets in configuration, the
  same path with a fail that shows at once **[call]**.

## 20. Build order

The triage plane is phase 7. The parts that stand on the collector API come last, so that phase 3 can finish first;
until then the earlier steps read evidence through one small interface, with a fake behind it in their tests.

1. **The API:** `Playbook.spec.triage`, AgentProfile, MCPServer, Investigation, Assessment and Verdict as CRDs;
   `LedgerEntry` in the hub API server, with its kept storage.
2. **`vexplain-mcp` for cases:** the callers' identity, `get_case`, the ledger, the MCP servers' tools with the
   address check, the validator and the two submissions; the advisories server.
3. **`vexplain-agent`:** the A2A server, the loop, compaction and the limits, against a scripted model.
4. **The triage controller:** selecting cases, handing them out over A2A, restarts, outcomes, Verdicts and which are
   in force, precedents, and the agent's switch.
5. **`/mcp` for people.**
6. **On the collector API, once phase 3 has built it:** `query_evidence`, `search_evidence` and the case's `include`
   records over the hub's labels, with the catalog's freshness and the marked fields; the check of a playbook's types
   against the catalog; the verdict collector; the two use cases on kind.

After the build, on the owner's word: a run against a real model, and against an agent that kagent hosts on Agent
Substrate.

## 21. What changes elsewhere, and the rulings this design departs from

Approved documents keep their text until the owner approves this design. It would change:

- **Decision [0013](../decisions/0013-what-stays-a-crd.md):** the triage plane's records are CRDs, "including whatever
  they cite, such as the agent's tool outputs". The ledger moves into the hub API server; Investigations, Assessments
  and Verdicts stay CRDs.
- **The architecture:** section 4's row "Investigations, agent workers" becomes the parts of section 4 here;
  section 6's row of the triage plane's records splits in two, and the hub's database needs a backup; section 8's
  `fleet` group gains `LedgerEntry`.
- **The data plane:** section 5 gains a pointer to section 10 here; section 8.2 says that nothing in either store
  needs a backup, which no longer holds for the hub's.
- **The presence type's schema** marks the fields that hold owner values (section 11). The collector API's contract
  doesn't change.
- **`AGENTS.md`:** the list of designs gains this one; the layout and the roles gain `vexplain-mcp`, `vexplain-agent`,
  the advisories server and `collectors/verdicts`; the triage code leaves `_parked/triage`.

It relies on three things that phase 3 builds, and changes none of them: a type may have several subject kinds; a
collector's declaration is read again at every reconcile; and a feed's change can name the subjects to ask again.

The owner ruled on the agent before V1. Those rulings bind nothing by themselves in V1, and they are still the
owner's last word on their questions. This design departs from them here:

| The earlier ruling | This design |
|---|---|
| Agent workers claim cases through the Kubernetes API, with a lease: the pull model, chosen after manager restarts dropped running cases | Cases are handed out over A2A, as the owner decided on 2026-12-04. A restart drops no case, since a run ends with its submission in the ledger (section 14) |
| kagent is an optional runner for later | A2A from the start, for vexplain's runner too. An agent on Agent Substrate is tried after the build |
| The safety core runs in the worker's process | `vexplain-mcp` is a Deployment of its own, since a foreign agent must pass the same checks |
| The ledger lives in a store for bulky data, with a lean towards an aggregated API server | A kind of the hub API server, as the owner decided on 2026-12-04 |
| Assessments are created by the hub, never by a person | Unchanged, and the same holds for Verdicts (section 9) |
| A "not affected" needs the vulnerabilities collector's answer that the fix is installed | A tool's result may support a pass, as the owner decided on 2026-12-04; the playbook's validations say what a pass needs |

## 22. Left to the builder

- The function that names a case, and so its Assessment and its Verdict.
- The exact fields and lengths of the CRDs, their print columns and short names, and the roles for reviewers.
- `LedgerEntry`'s storage in the hub API server, how a wipe of the data plane leaves it alone, and the retention's
  default.
- The A2A and MCP calls on the wire, behind one small interface each, with the SDKs' versions checked when the plan is
  written.
- Which authority signs the serving certificates of `vexplain-mcp`, the runner and the advisories server.
- The contract's text, the default instructions, and the advisories server's allowlist of domains.
- What the verdict collector declares while no playbook has a `triage` section, since a type without subjects is
  refused.
- The keyword that marks a field with owner values in a type's schema.
- Whether the addresses that V1's findings name are enough for the advisories server, and what the vulnerabilities
  collector adds to its findings if they aren't.
