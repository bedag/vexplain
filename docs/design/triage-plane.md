# vexplain: the triage plane

- **Status:** approved by the owner on 2026-12-04. Phase 7 builds it, by the plan in [docs/plans](../plans/2026-12-04-v1-phase7-triage-plane.md).
  Its revision of 2026-12-13, from the owner's design session on the triage collector, was approved by the owner that
  day: section 10, the way back into reports, with what it changes in sections 1, 2, 7, 8, 9, 19, 20, 21 and 22. Its
  revision of 2026-12-17, from the owner's design session on [the SOC's casework](soc-casework.md), was approved by
  the owner that day: what people do through `vexplain-mcp`, in sections 3, 4, 7, 9, 10.5, 11, 13, 14, 16, 17 and 21.
  Its revision of 2027-01-01 was approved by the owner that day, and the fourth limit of section 12.2 on 2027-01-02: how
  validations read the evidence, and that the Playbook alone checks its triage section, in sections 3, 6, 7, 12, 17, 19
  and 21. It was built on 2027-01-02, by the plan in [docs/plans](../plans/2027-01-01-playbook-validations.md).
- **Part of:** the [architecture](architecture.md); it builds on the [data plane](data-plane.md) and the
  [collector API](collector-api.md). Statements marked **[call]** are the designer's proposals. The rest follows the
  owner's decisions of 2026-12-04 or the approved designs.
- **Covers:** investigations, cases, assessments, verdicts, the ledger, `vexplain-mcp` and its check of a proposal,
  runners and A2A, MCP servers, and the triage collector, which brings what counts back into reports (section 10).
  What the agent learns from earlier decisions is designed next.
- **Decisions:** [0015](../decisions/0015-mcp-deployment-and-collector-boundary.md),
  [0016](../decisions/0016-a2a-dispatch-for-triage.md), [0017](../decisions/0017-generic-verdicts.md),
  [0018](../decisions/0018-two-stage-validator.md), [0028](../decisions/0028-triage-decisions-as-evidence.md),
  [0059](../decisions/0059-validations-read-evidence-by-name.md); it builds on
  [0027](../decisions/0027-rules-are-expressions.md), [0001](../decisions/0001-two-planes.md),
  [0019](../decisions/0019-vexplain-writes-every-record.md) and [0021](../decisions/0021-no-is-an-answer.md), and
  changes [0013](../decisions/0013-what-stays-a-crd.md) (section 21).

## 1. In one paragraph

The data plane settles what evidence can prove and leaves the rest open, as warn. The triage plane takes those open
findings, one **case** at a time. An **agent** investigates the case with the evidence that its playbook names and
with tools, and its run ends in an **assessment**: a proposal with its reasons, or no verdict. A person decides with
a **verdict**, which states the outcome for the assessments it selects, one or thousands: it confirms what the agent
proposed, or overrules it. A proposed fail counts at once; a pass or a skip counts only once a verdict says so. What counts comes back into the data
plane as evidence: the triage collector delivers one record per subject, and one rule of the playbook reads it like
any other. The triage plane never writes a result or a report. It runs on the hub alone.

## 2. Goals, non-goals, anti-goals

**Goals**

- Any playbook can send its open findings to the agent, without Go code for the use case.
- Tokens are spent only where someone asked: an Investigation selects the cases, and a case is judged once for the
  fleet, and again only when its evidence changed.
- Safety doesn't depend on the runner or the model. What the agent may read, the record of what it read and the check
  of what it proposes live in `vexplain-mcp`.
- Agents plug in through standards: A2A 1.0 for handing out a case, MCP for evidence and tools. An agent that speaks
  both can take vexplain's cases, such as one that kagent hosts on Agent Substrate.
- One decision of a person can cover many cases, and stays editable. A wrong verdict is changed or deleted.
- A person has the last word: a verdict can overrule the agent, in either direction.
- Field names follow standards that Kubernetes and security people know (section 17).

**Non-goals** (for V1)

- What the agent learns from earlier decisions, such as the verdicts on the same finding elsewhere. It is designed
  next, after the way back into reports (section 10.8).
- Running vexplain's own runner on Agent Substrate. V1 calls an agent there; it doesn't host one.
- Asking a collector for a new record at the agent's request. No built-in collector answers on request (section 6).
- Reading one part of a detail on demand (section 11): a tool that takes the type, the subject's key, a JSON pointer
  into a detail and, for a list, the value of one member that picks its elements, and writes that part as an entry of
  its own. It is designed now, and built when a use case asks for it.
- An order of cases that a playbook sets. V1 has one fixed order (section 7) **[call]**.
- Cases or verdicts per resource. A verdict holds for its subject; what differs per resource stays in rules.
- A verdict that expires by time, as RHACS's deferrals do **[call]**.
- Tool search, a sandbox, token budgets across investigations, and replaying a recorded case against another model
  **[call]**. Metrics come with phase 8.

**Anti-goals** (failure even if it works)

- A false pass: an agent's pass that counts before a verdict said so, a verdict that overrules the agent without
  showing it, or a proposal that rests on context, on a stale record or on a failed call alone.
- A guess at a limit. A run that hits a limit ends with no verdict and the reason.
- A secret value, or an owner's label, in what the model sees.
- A credential in an A2A message.
- The agent's bulky outputs in etcd.
- Reading structure out of the model's prose. What the agent submits is structured.

## 3. Approaches

**Who decides.**

| Approach | Trade-off | |
|---|---|---|
| The agent's run ends in an Assessment that holds its proposal. A person writes a Verdict, which states the outcome for the Assessments it selects | One decision covers many cases, also ones that come later, and stays editable. The agent never writes what counts. A person can overrule the agent, so a selector that is too wide can pass what the agent found to fail; the Verdict's status shows each overruling | **chosen** |
| The hub opens one Verdict per proposal, and a person sets its review | Each case is reviewed alone. One decision about a vulnerability takes hundreds of reviews | dropped |
| A Verdict only accepts or rejects what the agent proposed | No selector can pass what the agent found to fail. The SOC couldn't rule out the agent's finding and close it | dropped |

**How a case reaches a runner.**

| Approach | Trade-off | |
|---|---|---|
| The triage controller hands each case to a runner over A2A; the message names the case, and the runner gets the case itself from `vexplain-mcp` | One protocol for vexplain's runner and for others. kagent hands its agents only the text of a message, and A2A advises against credentials in a message, so the case can't travel in it anyway | **chosen** |
| Runners claim cases through the Kubernetes API, with a lease on the Assessment | Survives restarts by itself. Only vexplain's own runner could take cases, and each lease is a write to etcd every few seconds | dropped: the owner's earlier ruling, replaced by the owner |
| One blocking call per case | The simplest. A case runs for minutes, and a restart of the hub's manager would lose it | dropped |

A profile can also leave its cases to people's own agents, which nobody can send a message. Such an agent takes a case
through `vexplain-mcp` ([the SOC's casework](soc-casework.md), section 9).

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

**How a validation reads the evidence.** A validation that wants something absent, such as "no record says that the
image runs in shop", is also true when nobody looked.

| Approach | Trade-off | |
|---|---|---|
| By a name that the playbook gives each type: `evidence.sbom` is the list of its records | A name that isn't under `include` doesn't compile, and a name without a record fails. Short to read. Every validation that reads the ledger is rewritten | **chosen** by the owner on 2027-01-01 |
| One fixed form for reading the ledger, `ledger.exists(e, …)` with the kind and the type in it | The ledger stays. The form has to be checked in the code, and some fair validations are refused | dropped |
| Only the guide says how to write it | No code. A misspelled type lets every pass through, and nothing reports it | dropped |

**Where the agent's tools are served.**

| Approach | Trade-off | |
|---|---|---|
| One server, `vexplain-mcp`, a Deployment of its own: evidence, the registered MCP servers' tools, the ledger and the check of a proposal | Every runner gets the same reach and the same checks, vexplain's own and a foreign one alike. One Deployment more | **chosen** |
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
  P[People] -->|MCP| MCP
  MCP -->|reads evidence,<br/>writes the ledger| HUB[(Hub API server)]
  MCP -->|tools| EXT[MCP servers<br/>such as advisories]
  TC -->|Assessments| K8S[(Kubernetes API)]
  MCP -->|in a person's name| K8S
  P -->|write Verdicts| K8S
  HUB -->|results, submissions| TC
```

| Part | Runs as | Does |
|---|---|---|
| Triage controller | In the hub's manager, with its leader | Selects cases for Investigations, hands them to runners over A2A, records each run's outcome in the Assessment, and says for each Assessment what counts, from the Verdicts |
| `vexplain-mcp` | A Deployment of its own, without state | The agent's only way to evidence and tools. Writes the ledger and checks every proposal. People look cases up through it, start Investigations and decide, each in their own name |
| `vexplain-agent` | A Deployment of its own | vexplain's runner: an A2A server that drives a model through one case at a time |
| A foreign agent | Whoever runs it | Takes the same A2A message and uses the same `vexplain-mcp` |
| A person's own agent | The person | Takes a case through `vexplain-mcp`, where the profile leaves the cases to people |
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
  HUB-->>TC: the submission, through a watch
  TC->>TC: writes the proposal into the Assessment's status
  P->>TC: writes a Verdict that selects the Assessment
  TC->>TC: writes into the Assessment's status what counts
```

1. **A playbook opts in** with a `triage` section (section 6). Without one, none of its findings reach the agent.
2. **A person creates an Investigation,** which selects open cases of one playbook (section 7).
3. **The triage controller creates an Assessment** for each selected case that isn't judged yet, and hands the case
   to the runner of the playbook's profile.
4. **The runner works through `vexplain-mcp` alone.** Everything it reads lands in the ledger first (section 13).
5. **The run ends when the agent submits:** a proposal, which `vexplain-mcp` checks (section 12), or no verdict.
6. **The triage controller records the outcome** in the Assessment (section 8).
7. **A person decides with a Verdict,** for this Assessment or for many at once (section 9). A proposed fail counts
   while it waits; a pass or a skip counts once a Verdict says so.
8. **What counts comes back into the data plane as evidence** (section 10).
9. **When the case's evidence changes,** its Assessment no longer counts, and an Investigation that selects the case
   has it judged again.

## 6. The playbook's triage section

```yaml
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Playbook
metadata:
  name: container-cves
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
        proposal.cited.exists(e, e.name == "sbom") &&
        proposal.cited.exists(e, e.kind == "ToolResult" && e.tool == "advisories__fetch")
      message: A pass must cite the SBOM and an advisory page.
```

- **`agentProfileRef`** names the AgentProfile: the runner, its model, its MCP servers and its limits (section 14).
- **`instructions`** are the use case's procedure, inline up to 16 KiB or from a ConfigMap in the operator's
  namespace. An AgentProfile's instructions take the same form.
- **`evidence` is all the evidence the agent gets.** `include` lists the types that are in the case from the start.
  `onDemand` lists the types that aren't, and that the agent may read when it wants them, with `query_evidence`. Both
  are records that the hub already holds. An entry is `{name, type, key?}`, as a rule's input: without a key it means
  the records about the case's subject, and with a key, a CEL expression over `case`, the records about that key.
- **`name` is what the validations call the type** (section 12.1). It has the form of a rule input's name, and a name
  and a type each stand once across the two lists. It is the key of each list, so the API server names an entry that
  comes twice. Everything else still goes by the type: the agent's tools, the ledger and a case's hash.
- **A type has to be about the case's subject, or have a `key`.** An image's case that includes the exposure type, which
  is about workloads, waits for a record that never comes, as every case of that playbook does.
- **A type needs a producer.** Until the hub's catalog serves every type under `evidence`, an Investigation of the
  playbook reports `Ready=False`, reason `EvidenceTypeNotServed`, names the type and hands out nothing **[call]**. This
  check stays with the Investigation, since whether a type is served depends on the collectors and not on what is in
  the Playbook.
- **Asking a collector for a record that isn't there stays out of V1.** No built-in collector has an operation that
  answers on request. When one does, `query_evidence` of an `onDemand` type can ask vexplain on the hub for the
  record, as the engine asks for a rule's key, and neither the playbook nor the agent's tools change.
- **`matchConditions`** narrow the playbook's cases for every Investigation.
- **`validations`** say what a pass or a skip needs (section 12). A playbook without any gets no pass and no skip
  from the agent, only fail and warn.

### 6.1 Only the Playbook checks its triage section

The Playbook's own controller checks the section and writes what it found. Everything else relies on that condition and
doesn't check the section again, as the owner decided on 2027-01-01. `submit_proposal` still compiles the validations,
and an Investigation the `matchConditions`, but only to run them. An AgentProfile works the same way.

```yaml
status:
  conditions:
  - type: Ready                                 # as before: the rules keep judging
    status: "True"
    reason: Valid
  - type: TriageValid                           # only where the playbook has a triage section
    status: "False"
    reason: Invalid
    message: 'validations[not-in-shop]: no type under include has the name "presense" (the names are sbom)'
    observedGeneration: 4
```

- **It covers every expression of the section:** the `matchConditions`, each `key` and the `validations`. When the
  condition turns false, the Playbook also gets one Warning event, `PlaybookTriageInvalid`.
- **It depends on the Playbook's text alone,** never on a collector or a cluster. So a condition whose
  `observedGeneration` is the Playbook's generation is current, and one that is older or missing says nothing.
- **The controller writes it before it waits for the catalog or a cluster,** so a cluster that the hub can't reach
  holds up no case of another.
- **Its message is one line,** which says where the error is and, for a name that isn't there, which names are.
- **A column and a metric show it too.** `kubectl get playbooks` has a column `Triage` with the condition's
  status. The metric `vexplain_ready` has a series for the section, with the kind `Playbook triage`
  ([metrics](metrics.md), section 4): 1 while the condition is true for the Playbook's generation, else 0, and none for
  a playbook without the section. So the alert on `vexplain_ready` fires after 15 minutes.
- **A wrong triage section never holds up the rules.** When the condition can't be written, the rules take effect all
  the same, and the write is tried again. In two rare cases they take effect later, and the results stay as they were
  until then: when the write fails while the hub's evidence or a cluster isn't read yet, since the pause before the next
  try can then grow to about 17 minutes; and when the API server doesn't answer the write, until it does or the
  connection ends.
- **The triage plane owns the check.** The manager's setup hands it to the Playbook controller, as it hands in the
  catalog, so the controller that compiles the rules doesn't import the agent's code.

| | While the condition is missing or old | While it is false |
|---|---|---|
| An Investigation | keeps its status, and looks again within 5 seconds | `Ready=False` with the condition's reason and message; it hands out nothing |
| A queued case | stays `Queued`, and its status isn't written | stays `Queued`, and says why |
| `take_case` | refuses, and says to try again in a few seconds | refuses, and says why |
| `submit_proposal` | the same, and it doesn't count as the run's one repair | refuses, and says why |
| `start_investigation` | goes on, and the Investigation waits | starts none for the playbook, and asks nobody about it. Where it starts none at all, its answer lists the playbook and why under `notStarted` |

Each of these answers names the Playbook.

What this costs:

- **One wrong expression stops every case of the playbook,** also one that would have ended in a fail or a warn. The
  results stay as the rules judged them.
- **Such a case can end without a verdict, and isn't asked again by itself.** An agent that is at work when the section
  breaks can't submit its proposal, and probably gives up. A validation that fails for every case refuses the proposal
  twice. Either run is recorded for the case's evidence, and mending the expression changes no evidence. To have these
  cases judged again, delete their Assessments, and start an Investigation if the last one is done. Their ledgers go
  with them, so whoever wants to know why a case failed reads its ledger first. The command also takes the cases that
  the agent gave up for another reason, and those that a person has decided since: their ledgers go too, and their
  findings are open again until they are judged anew. The guide says how to see them first.

  ```sh
  kubectl delete assessments \
    -l triage.vexplain.bedag.ch/playbook=container-cves,triage.vexplain.bedag.ch/outcome=NoVerdict
  ```
- **Each edit of the Playbook holds its cases for a moment,** whatever was edited. An agent that submits just then has
  to submit again.
- **`vexplain-mcp` and the triage controller now depend on the Playbook's controller.** While the hub's manager is down,
  nobody can take a case of a playbook that was just edited, and no proposal for it is accepted. Playbooks that weren't
  edited keep their condition, and nothing changes for them.
- **After an upgrade that makes the check stricter,** the old condition counts until the new manager has looked at the
  Playbook, soon after its start.

## 7. Investigations and cases

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Investigation
metadata:
  name: cve-2026-0001
  namespace: soc
spec:
  playbookRef: {name: container-cves}
  resultSelector:                               # the results that it reads; without it, all of the playbook's
    matchLabels:
      finding.vexplain.bedag.ch/vulnerabilityID: CVE-2026-0001
  matchConditions:                              # narrow the cases that these results make
  - name: in-many-places
    expression: case.results.resources > 10
  trigger:
    type: Once                                  # Once | Schedule | Continuous
  state: Enabled                                # Enabled | Disabled
  maxCases: 50
  context: |
    Only images that serve HTTP/2 are affected.
```

- **A case is one finding of one playbook on one subject:** `(playbook, subject, findingKey)`. It is judged once,
  however many workloads run the subject. A playbook without a findings line has one case per subject.
- **A case is open** while at least one of its results is warn, other than a warn that the engine holds open for
  missing or stale evidence, which says so in its property `missingEvidence` ([data plane](data-plane.md), section 6.4).
- **An Investigation selects** the open cases of its playbook that have a result which its `resultSelector` picks, where
  it has one, and that match the playbook's `matchConditions` and its own. The selector is what keeps a look fast in a
  big fleet ([the SOC's casework](soc-casework.md), section 7.1). RBAC on Investigations decides who may spend tokens.
- **A selected case is handed to the agent** when it has no Assessment for its current evidence. So a case is judged
  again only after its evidence changed or its Assessment was deleted.
- **Nothing is handed out while the playbook's `TriageValid` isn't true** for its current generation (section 6.1).
- **A case waits while its evidence isn't there** **[call]**: while one of its `include` records is missing or stale,
  the case isn't handed out, since the agent would judge on less than the playbook promises. So a collector's outage
  costs no tokens; `maxCases` bounds whatever else goes wrong.
- **The order is fixed** **[call]**: when an Investigation selects more cases than it may hand out, the cases with
  the most warn resources go first, then those in the most clusters, then the oldest. An Investigation that wants
  certain cases first selects them with its `matchConditions`.
- **`maxCases`** caps the cases that the Investigation hands out: in all for `Once` and `Continuous`, per run for
  `Schedule`. Each case counts once, also one that ends with no verdict or with a failed runner **[call]**. A case is
  handed out again after a failed hand-out, up to five times in a run, so its tokens can reach five times what one
  run costs.
- **`trigger`:** `Once` selects once. `Schedule` selects again at each time of a five-field cron expression, in UTC.
  `Continuous` keeps selecting as cases open.
- **`context`** is a person's note for the agent, at most 4096 characters and immutable. It directs the investigation and
  is never proof.
- **Stopping:** setting `state: Disabled`, or deleting the Investigation, stops its hand-outs and cancels its running
  cases. Another enabled Investigation that selects such a case hands it out anew.
- **Status:** kstatus conditions and `observedGeneration`; `startTime`, `completionTime`, `lastScheduleTime`;
  `cases` with `matched`, `queued`, `running`, `judged`, `reused` and `charged`; `impact`, the resources, namespaces
  and clusters behind the matched cases, which costs no tokens; and `usage`, the `inputTokens` and `outputTokens` of
  its runs.

**The `case` object** is what every CEL expression of the triage plane sees: the playbook's `matchConditions`,
evidence keys and `validations`, and the Investigation's `matchConditions`.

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
    propertyValues: {urgency: [Immediate, Scheduled]}
```

- **`finding`** is the finding's entry in the playbook's findings record, read from that record, since a Result holds
  the key's fields alone **[call]**. It is empty for a playbook without a findings line.
- **`results`** counts the case's results over all its resources, and lists the distinct values of each property
  **[call]**. The model sees the most common of them, and of the results' messages, quoted for a person's own agent
  ([casework after the trial](casework-after-trial.md), section 5.1): no rule can write there what its type
  withholds. The conditions, keys
  and validations read every value.

## 8. Assessments

An Assessment is the record of the agent's work on one case. The triage controller creates it, never a person, and
there is one per case, which holds the case's latest run.

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Assessment                                # cluster-scoped
metadata:
  name: container-cves-3f9c8a12                 # the playbook, and a digest of the case, shortened here
  labels:                                       # what a Verdict selects by
    triage.vexplain.bedag.ch/playbook: container-cves
    triage.vexplain.bedag.ch/outcome: Pass
    triage.vexplain.bedag.ch/case: 3f9c8a12     # the case's digest
    triage.vexplain.bedag.ch/subject: 5284d4bc  # the subject's digest, as on its Results
    finding.vexplain.bedag.ch/vulnerabilityID: CVE-2026-0001
spec:                                           # the case; it never changes
  playbookRef: {name: container-cves}
  subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11…"}
  findingKey: {vulnerabilityID: CVE-2026-0001, packageID: "pkg:deb/debian/libbrotli1@1.0.9"}
status:
  conditions: []                                # kstatus's three, and InForce
  observedGeneration: 1
  attempt: 1                                    # counts the hand-outs
  failedAttempts: 0                             # the current run's hand-outs that ended without a submission; the fifth ends it
  task: {id: "…", contextID: "…"}               # the A2A task, once the runner named it
  startTime: "2026-12-04T09:10:00Z"
  completionTime: "2026-12-04T09:12:00Z"
  investigationRef: {namespace: soc, name: cve-2026-0001, uid: "…"}
  inputHash: "sha256:…"
  proposal:                                     # or noVerdict
    outcome: Pass                               # Pass | Fail | Warn | Skip
    message: "libbrotli1 1.0.9-2+deb12u2 holds the fix for CVE-2026-0001"
    summary: "…"
    claims:
    - text: "The image installs libbrotli1 1.0.9-2+deb12u2 on Debian 12."
      evidenceIDs: [ev-1]
    remediation: "…"                            # what to do; none on a pass
    properties: {vex.status: not_affected, vex.justification: vulnerable_code_not_present}
  verdict:                                      # the Verdict that decides it, if one does, and what it says
    name: cve-2026-0001-fixed-in-bookworm
    outcome: Pass
    message: "Checked against Debian's advisory: 1.0.9-2+deb12u2 holds the fix."
    properties: {vex.status: not_affected, vex.justification: vulnerable_code_not_present}
  agentProfile: default
  # takenBy: idp:alice                          # the person whose agent took the case, under an Interactive profile
  model: "…"
  usage: {steps: 5, inputTokens: 14200, outputTokens: 1850, durationSeconds: 42}
```

- **The proposal is the agent's, and it settles nothing.** Its text comes from a model: it is data to show, never an
  instruction to follow.
- **`noVerdict`** stands in place of the proposal when the run ended without one: a `reason`, such as `GaveUp`,
  `ValidatorRejected`, `MaxSteps`, `MaxTokens`, `Timeout`, `ContextLimit`, `ModelError`, `RunnerError` or
  `RunnerNoSubmission`; a `message`; and `missingEvidence`, what would settle the case.
- **`inputHash` is what the proposal rests on:** the fields of the finding's key, and of each `include` record its
  type, source, coverage and data. It leaves out the rest of the finding's entry, such as a score that moves, a
  record's time and resources, the `onDemand` records and what tools returned. So a rollout, a new replica or a record
  observed again changes nothing **[call]**. `vexplain-mcp` computes it over what the agent was given.
- **An Assessment counts only for the evidence it was made on.** While the case's current `inputHash` differs from
  the Assessment's, or can't be computed because an `include` record is missing or stale, nothing of it counts, with
  the reason `Superseded`. It counts again when the same evidence is back, so a rebuild of the data plane costs no
  model calls **[call]**. The triage controller watches the hub's Evidence by its metadata, as the engine does. It
  computes a case's hash again when a record about its subject changed, when a Verdict that selects it or its playbook
  changed, and every judged case's when a collector is back after an outage or declares a type differently.
- **The labels are for selecting.** The triage controller sets the playbook, the proposal's outcome, or `NoVerdict`,
  the subject, and one label per field of the finding's key. A value that doesn't fit a label takes the short form
  that the hub's labels already use for subjects.
- **The status is written a few times per run:** queued, running, judged. A runner's heartbeats never reach etcd.
- **Deleting an Assessment** forgets the agent's work on the case, so the case can be judged again.

## 9. Verdicts

A Verdict is a person's decision. It replaces the VexStatement, for every playbook and every outcome. A Verdict holds
no case: it selects Assessments, and states the outcome for them.

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Verdict                                   # cluster-scoped
metadata:
  name: cve-2026-0001-fixed-in-bookworm
spec:
  assessmentSelector:                           # a Kubernetes label selector over Assessments
    matchLabels:
      triage.vexplain.bedag.ch/playbook: container-cves
      triage.vexplain.bedag.ch/outcome: Pass
      finding.vexplain.bedag.ch/vulnerabilityID: CVE-2026-0001
  outcome: Pass                                 # Pass | Fail | Warn | Skip
  message: "Checked against Debian's advisory: 1.0.9-2+deb12u2 holds the fix."
  properties: {vex.status: not_affected, vex.justification: vulnerable_code_not_present}   # optional
status:
  conditions: []
  observedGeneration: 1
  assessments: {selected: 212, inForce: 209, overruled: 0}
```

- **A person writes a Verdict; the hub never does.** Who may is RBAC's. Who did is in the API server's audit log, and
  the Verdict itself names its author ([the SOC's casework](soc-casework.md), section 6.4).
  A policy that decides for a person would write the same object; V1 has none.
- **One Verdict covers every Assessment that its selector matches,** one or thousands, and also those that match
  later. That is how one decision about a vulnerability covers the fleet, and why a selector should be as narrow as
  the decision. `kubectl get assessments -l …` shows what a selector matches before the Verdict is written, and the
  Verdict's status counts it afterwards.
- **A selector names at least one label.** An empty one would select every Assessment, and is refused.
- **A Verdict is editable.** Its selector, its outcome and its message may change, and deleting it takes the decision
  back. A change counts once the triage controller has seen it. Until then, what counts for each Assessment that the
  Verdict selects, or that it decided before the change, moves only towards caution: a decision is written only where
  it is at least as cautious as what is written, in the order fail, warn, skip, pass, where nothing that counts ranks
  as a warn. While the case's evidence can't be read, an Assessment whose decision would change counts nothing until
  a read succeeds, and that follows the same rule, so a fail stays. Deciding without the change could show the pass of
  a less cautious Verdict that the changed one outweighed, or take back the changed one's fail, while a more cautious
  decision, such as the agent's fail, shows at once, and a Verdict that the controller never sees keeps no pass. An
  Assessment whose evidence changed is superseded at once all the same, and a Verdict being deleted restricts nothing.
- **What counts for an Assessment:**

  | | What counts |
  |---|---|
  | No Verdict selects it | Its proposal, if that is a fail. A proposed pass, skip or warn waits |
  | A Verdict selects it | The Verdict's outcome and message, whatever the agent proposed, also where it reached no verdict |

- **Confirming is stating the same outcome,** as the example does: it selects the proposals to pass, and says `Pass`.
- **Overruling is stating another.** A Verdict that says `Pass` or `Skip` over a proposed fail rules the agent's
  finding out and closes it; one that says `Warn` over a proposed pass keeps the finding open. The agent's proposal
  stays in the Assessment beside the decision, so both remain on record.
- **An overruling is never silent.** The Verdict's status counts the Assessments whose proposal differs from its
  outcome, as `overruled`, and each such Assessment says so in its own status. A Verdict that is meant to confirm
  selects on the outcome label, and then overrules nothing.
- **`properties`** are the decision's, such as `vex.status`. Without any, an Assessment keeps its proposal's where the
  Verdict confirms it.
- **When two Verdicts disagree about an Assessment,** the more cautious outcome counts: fail, then warn, then skip,
  then pass. Both Verdicts report the conflict in their status.
- **The triage controller writes what counts into the Assessment:** the condition `InForce`, with the reason
  `ProposedFail`, `Verdict`, `AwaitingVerdict`, `Superseded` or, for a run that ended without a proposal that no Verdict
  decides, `NoProposal`, and `status.verdict`, the Verdict that decides with its outcome, its message and the
  properties that count: the Verdict's, or the proposal's where the Verdict confirms it and sets none. That status is
  what comes back into the data plane (section 10), so a change of a Verdict's message or properties is written into
  every Assessment it decides.
- **An overruled proposal isn't made again:** its Assessment stays, so the case is judged again only when its evidence
  changes.
- **When the case's evidence changes,** the Assessment is superseded and the agent judges the case again. A Verdict
  that still selects the new Assessment decides it too: it is a standing decision, not a review of one run **[call]**.
  A Verdict that selects on the outcome label stops deciding a case when the agent proposes something else.

## 10. How decisions come back

What the triage plane says about each case reaches the reports only through the data plane: the **triage collector**
delivers it as evidence, one record per subject, and one rule of the playbook, the **triage rule**, reads it
([decision 0028](../decisions/0028-triage-decisions-as-evidence.md)). The engine stays the only writer of results and
reports, and the triage plane writes nothing into the data plane. A report then shows where each finding stands:
decided, by a person or by an agent's fail that counts at once; awaiting a person's review; being investigated; or
without a verdict, and why.

### 10.1 Approaches

**How a decision reaches the results.**

| Approach | Done elsewhere by | Trade-off | |
|---|---|---|---|
| A collector delivers what counts as evidence, and a rule of the playbook reads it | Trivy and Grype reading VEX documents (`--vex`, Trivy's VEX repositories): the decision is an input of the evaluation | The engine stays the only writer. The playbook's author places the decision among the rules. A collector out of reach, and "no decision" as an answer, are built already. One collector more, and a decision shows one run later | **chosen** |
| The engine reads Verdicts itself | Kyverno's `PolicyException`, which its engine reads while it evaluates | No collector and no rule. The data plane would depend on the triage plane (0001) and hold a Kubernetes client, decisions would sit at one fixed place, and staleness would be built twice | dropped |
| The triage plane writes the state onto the results | DefectDojo's finding status, Dependency-Track's analysis, RHACS's deferrals, GitHub's alert dismissals | The simplest to show. Two writers of results: the engine's next run overwrites the state, or results are merged, against the data plane's section 7.2 | dropped |

**What a record is about.**

| Approach | Trade-off | |
|---|---|---|
| One record per subject, listing the cases about it | A rule reads the records about the subject it judges, so the engine finds this one with no change. VEX attestations attached to an image's digest, and the vulnerability `analysis` in an image's CycloneDX BOM, are about one subject too | **chosen** |
| One record per Verdict | A rule that judges a subject can't tell which Verdicts' records apply, and an agent's fail or a case awaiting review has no Verdict | dropped |
| One record per case | A record is one per type, subject and source, and a subject has many cases | not possible |

**How a playbook reads it.**

| Approach | Trade-off | |
|---|---|---|
| One rule per playbook, whose outcome, message and properties are expressions over the record ([0027](../decisions/0027-rules-are-expressions.md)) | One rule hands on all of what counts. A small change of the data plane, which serves any rule whose outcome comes from evidence | **chosen** |
| Four rules with a fixed outcome each, and a note | No change of the engine; five rules per playbook | dropped |
| Rules that see their playbook and their finding's key, so that one shared rule serves every playbook | No copy per playbook. It changes what every rule sees, for one playbook today | later (section 10.8) |
| A triage step built into the playbook | The engine would name a collector's type, which the data plane refuses | dropped |

### 10.2 The triage collector

- **A collector like the others,** built with the SDK, in `collectors/triage`, with the role `Hub`: the hub's manager
  deploys it through a Collector that the hub's install brings, as it deploys the scanner.
- **It reads Playbooks and Assessments** through the Kubernetes API of the hub's cluster, with list and watch. An
  Assessment's status holds all that counts (section 9), so the collector reads no Verdict.
- **It declares one `EverySubject` operation per subject kind** of the playbooks that have a `triage` section, each
  producing the type `ch.bedag.vexplain.triage.v1alpha1`, whose subject kinds they are. While no playbook has one,
  the collector declares no type.
- **A new subject kind restarts it** **[call]**. The SDK fixes what a collector declares when it starts, so the
  collector exits when the set of its playbooks' subject kinds changes, its Deployment starts it again with the new
  set, and vexplain reads the new declaration at its next reconcile. A playbook gains or loses a `triage` section
  rarely, so the SDK's public API and its conformance kit stay as they are.
- **One record per subject, "none" included.** vexplain asks it about every subject of those kinds, and it answers
  with the cases about that subject, an empty list when there are none: "no" is an answer
  ([0021](../decisions/0021-no-is-an-answer.md)), so the triage rule finds its input for every subject.
- **A changed Assessment asks its subject again.** The Assessments are the collector's feed: each change of one names
  the Assessment's subject in a change of the feed, and vexplain asks that subject again
  ([collector API](collector-api.md), section 9). The answers' maximum age is 0, current until replaced, so the
  collector's heartbeat alone says whether they are current.
- **The feed's version changes with each stream, not with each change** **[call]**. A new stream, after a restart of
  the collector or of the hub's manager, so asks every answer again once, which catches the changes that no stream
  carried. A busy run of the triage plane, whose Assessments change several times per case, asks only the subjects it
  touches, since the operations runtime asks every answer again whenever a feed's version is ahead of what an answer
  was computed with.
- **When the collector is away** longer than its grace, its records are stale, the triage rule can't run, and every
  pass after it is held open until it is back ([data plane](data-plane.md), section 6.4). Those cases wait: each such
  warn names the triage type in its property `missingEvidence`, so it opens no case (section 7), and no Investigation
  spends a run on a finding that passes again once the collector is back.
- **It needs a collector's type to outlive its heartbeat.** While the collector is away, the catalog keeps its last
  declaration, so the triage rule still compiles and its records count as stale, rather than its playbook turning not
  Ready and its results going. The triage collector is built once the catalog does so.
- **It decides nothing.** It copies what the Assessment's status says, adds the keys of section 10.3, and holds no
  state but its watch.
- **A limit:** vexplain asks an `EverySubject` operation about the subjects that have a stream record. A subject kind
  that only operations deliver gets no triage record.

### 10.3 The record

```yaml
type: ch.bedag.vexplain.triage.v1alpha1
source: triage
subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11…"}
data:
  cases:                                         # every case about this subject, of every playbook; [] when none
  - playbook: container-cves
    findingKey: {vulnerabilityID: CVE-2026-0001, packageID: "pkg:deb/debian/libbrotli1@1.0.9"}
    state: Decided                               # Decided | AwaitingVerdict | NoVerdict | Investigating | Superseded
    outcome: Pass                                # what counts: Pass | Fail | Warn | Skip; "" while nothing does
    message: "Checked against Debian's advisory: 1.0.9-2+deb12u2 holds the fix."
    properties:                                  # what the report shows, as it is
      triage.state: Decided
      triage.decided-by: Verdict
      triage.verdict: cve-2026-0001-fixed-in-bookworm
      triage.proposal: Pass
      triage.assessment: container-cves-3f9c8a12
      vex.status: not_affected                   # the decision's own, as the person wrote it
      vex.justification: vulnerable_code_not_present
```

- **A case is named by its playbook and its finding's key,** the fields of its Assessment's spec. `findingKey` is
  absent for a playbook without a findings line.
- **What each Assessment gives,** with `triage.state` and `triage.assessment` in every case's properties:

  | The Assessment | `state` | `outcome` | `message` | More properties |
  |---|---|---|---|---|
  | queued or running | `Investigating` | `""` | that the agent investigates the case, or, while its `Ready` message is "Waits for a person's agent.", that it waits for one | |
  | `InForce`, reason `ProposedFail` | `Decided` | `Fail` | the proposal's | `triage.decided-by: Agent`, and the proposal's properties |
  | `InForce`, reason `Verdict` | `Decided` | the Verdict's | the Verdict's | `triage.decided-by: Verdict`, `triage.verdict`, `triage.proposal` when there is a proposal, and the properties that count (section 9) |
  | `AwaitingVerdict` | `AwaitingVerdict` | `""` | the proposal's | `triage.proposal` |
  | `NoProposal` | `NoVerdict` | `""` | the run's no-verdict message | `triage.reason`, such as `MaxSteps` |
  | `Superseded` | `Superseded` | `""` | that the evidence changed since the agent judged the case | `triage.proposal` when there was a proposal |

- **An Assessment counts only while its `Ready` is `Judged` and it isn't being deleted** (section 9). One that is
  being deleted is left out of the list.
- **The `triage.*` keys are the collector's,** and a decision's own `triage.*` keys, in any letter case, are dropped,
  so neither a Verdict nor the agent's proposal can write another `triage.decided-by`, or a `triage.verdict` of its
  own. The decision's other properties are handed on as they are, such as VEX's words, `author: SOC team` or a
  ticket's number; vexplain knows none of them.
- **`triage.proposal` beside a Verdict's outcome** shows an overruling in the report, as the Verdict's status shows it
  (section 9).
- **When the case's evidence changes,** it reads `Superseded`, nothing of it counts, and the finding falls to the
  playbook's other rules, open until the agent judges the case again. A Verdict that still selects the new Assessment
  then decides it again.

### 10.4 The triage rule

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
---
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Playbook
metadata:
  name: container-cves
spec:
  rules:
  - rule: container-cves-triage                  # what the triage plane says, read first
    priority: 30
  - rule: known-exploited                        # Warn: a guard
    priority: 20
  - rule: fix-available
  # …
```

- **One rule per playbook.** It names its playbook and its finding's key, since a rule's CEL sees neither
  ([data plane](data-plane.md), section 3). A playbook without a findings line tests `!has(c.findingKey)`. A second
  playbook copies the rule with its own name and key, and lists it.
- **The key is matched whole.** The maps compare every field: a literal that leaves out a field, or a misspelt
  playbook, matches nothing, and the finding falls to the other rules, never to a pass. One hand error remains: a rule
  copied to another playbook that keeps the first playbook's name, where both judge one kind by the same key. The
  sample says so.
- **Above the guards** **[call]**: a guard holds a finding open for the triage plane, so what the triage plane says
  is read first.
- **Below the rules that a decision must not overrule.** A decision holds for its subject, and so for every resource
  that shares it, also one that arrives later. A rule that judges one resource by that resource's own evidence, such
  as an exposure that makes a finding fail, keeps its say only from above. The order is the playbook author's
  ([data plane](data-plane.md), section 4.3).
- **Every pass of the playbook waits for the record.** The rule's outcome reads evidence, so while the record is
  missing or stale the rule counts as one towards fail, and the passes after it are held open (data plane, section
  6.4): a new image is open in the moments before its record arrives. A playbook that lists the rule without a
  `triage` section, so that no record feeds it, holds all its passes open, and its status lists the rule that no
  collector feeds.
- **A pending case is a note.** Its `outcome` is `""`, so the rule settles nothing and adds `triage.state` and the
  rest, also to a finding that another rule settles, since a rule whose outcome reads evidence always runs.

### 10.5 What a report shows

```yaml
# kubectl get rr -n team-a deployment-shop-821af51496 -o yaml, three of its results
- policy: container-cves
  rule: container-cves-triage
  result: pass
  message: "Checked against Debian's advisory: 1.0.9-2+deb12u2 holds the fix."
  properties: {triage.state: Decided, triage.decided-by: Verdict, triage.verdict: cve-2026-0001-fixed-in-bookworm,
               triage.proposal: Pass, vex.status: not_affected, vulnerabilityID: CVE-2026-0001, …}
- policy: container-cves
  rule: container-cves-triage
  result: fail
  message: "The image's HTTP/2 server runs the vulnerable code path."
  properties: {triage.state: Decided, triage.decided-by: Agent, triage.assessment: container-cves-7d01e2b4, …}
- policy: container-cves
  rule: known-exploited
  result: warn
  message: "CVE-2026-0002 is known to be exploited"
  properties: {triage.state: AwaitingVerdict, triage.proposal: Pass, triage.assessment: container-cves-0b5f9c3e, …}
```

- **A finding on hold** reads warn, with `triage.state: AwaitingVerdict` and what the agent proposes.
- **Who decided** is `triage.decided-by` and, for a person, `triage.verdict`. A report names no person **[call]**: the
  Verdict does, where the SOC reads it (section 9). A team that wants a name in its reports writes it among the
  Verdict's properties, such as `author: SOC team`, as OpenVEX's `author` names who made a statement.

### 10.6 No loop

- **A decision that settles a finding closes its case,** since a case is open only while one of its results is warn.
- **A person's Warn keeps the case open,** but its Assessment is still current, so no Investigation hands it out again
  (section 7).
- **A superseded case goes back to the agent** only when an Investigation selects it, which is the judging again that
  section 9 wants.
- **The triage record never enters `inputHash`,** unless a playbook lists its type under `triage.evidence.include`.
  Then each decision would change its case's hash, supersede its Assessment and hand the case out again. vexplain
  doesn't refuse that, since it would have to name a collector's type: the guide says not to, each such run is charged
  to the Investigation's `maxCases`, so the waste is bounded, and nothing counts on a superseded case **[call]**.

### 10.7 Hub and spokes

- **The collector runs on the hub alone,** where Assessments live and operations run ([collector API](collector-api.md),
  section 8). Nothing new runs on a spoke.
- **An image is one subject for the fleet,** so its record names no cluster, and one decision covers the image on
  every cluster. A subject of a Kubernetes kind, such as a Role, carries its cluster in the record's subject, as in its
  Assessment's.
- **The reports reach each cluster as before:** the engine writes the results on the hub, and the report builder of
  each Spoke writes them into its cluster.

### 10.8 Later, with their triggers

- **Rules that see their context.** A rule's CEL gains the name of the playbook it runs for, its finding's key as a
  map, and the resource it judges, as a ValidatingAdmissionPolicy sees `request` and Gatekeeper `input.review`. One
  shared triage rule then serves every playbook, and a note can hand on the owner labels that the presence record
  copies for the resource of each row. Its triggers: a second playbook with a `triage` section, a second source of
  decisions about findings, or owner labels wanted on report rows.
- **What the agent learns from earlier decisions,** designed next. The owner's direction of 2026-12-13: the agent
  reads earlier Verdicts of the same playbook, above all its proposals that the SOC overruled to pass or skip and the
  reasons the SOC wrote; they steer it and never prove anything, as an Investigation's `context` does. It reads
  Verdicts and Assessments, never the triage record.

## 11. `vexplain-mcp`

`vexplain-mcp` speaks MCP over HTTPS, in the protocol's stateless form, and keeps no state of its own but the sessions
of people's clients that speak an older protocol, and for ten minutes what a person's yes led to: everything else that
it knows is in the Kubernetes API and the hub API server. V1 runs one replica, as the owner accepted on 2026-12-07: it
lets one call of a run through at a time with a lock in its process. More replicas, for availability, come once the
calls of a run are serialised across replicas, by a lease per run or by sending each run's calls to one replica.

It has one endpoint, `/mcp`, as MCP servers usually do. Every call carries a token issued for the audience
`vexplain-mcp`, and the tools a caller gets follow from who it is, which MCP allows:

| Caller | Gets |
|---|---|
| A runner | The case tools below, and the tools of its profile's MCP servers, for the cases that were handed to it |
| A person, or a person's assistant | What [the SOC's casework](soc-casework.md) describes: looking up cases, evidence, Assessments, Verdicts and a case's ledger; starting and stopping Investigations, and deciding, once the person said yes in their client; and the case tools, with the MCP servers' tools, for a case that they took. Records and ledger entries come without the fields that a type withholds, as the agent sees them; kubectl shows them whole. Each tool checks the caller's rights with a SubjectAccessReview, then reads with `vexplain-mcp`'s own account **[call]**. What it writes, it writes in the person's name |

**Every case tool names its case,** by the handle that the A2A message gave: the Assessment's name, the first eight hex
digits of its UID and the attempt, in one string, `<name>.<uid>.<attempt>`, so that an Assessment that is deleted and
created again never shares a handle with the old one. A hand-out takes an attempt above every attempt that the case's
ledger holds. vexplain's runner sets that argument itself, so its model never chooses a case. `vexplain-mcp` takes a call only when the case is running, the call belongs to its current
hand-out, the deadline hasn't passed and the caller is that case's runner **[call]**, or the person who took it.

| Tool | Does |
|---|---|
| `get_case` | Returns the case: the finding, its results, the `include` records, the instructions and the limits. The finding and each record is a ledger entry from here on |
| `query_evidence(type)` | Reads the hub's records of a type under `include` or `onDemand`, about the case's subject or the entry's key. Each record is one ledger entry |
| `search_evidence(type, query)` | Searches a record's fields and returns the matching paths and values, with the record's entry |
| `read_evidence(id, offset, limit)` | Pages through an entry's whole output |
| `<server>__<tool>` | Calls a tool of an MCP server that the profile allows (section 15) |
| `submit_proposal` | Ends the run with a proposal, which is checked first (section 12) |
| `submit_no_verdict` | Ends the run without one |

- **The agent reads nothing else.** Each tool checks its own call: a type that the playbook doesn't name, and a
  subject that isn't the case's or an entry's key, are refused. This is the tools' work, on every call, and not the
  check of section 12, which looks at a proposal once.
- **What the model gets is bounded:** an excerpt of at most `toolResultMaxTokens`, with the entry's ID, such as
  `ev-3`, and its kind. The ledger holds the whole output, and `read_evidence` pages through it.
- **The finding is the run's first entry:** its entry in the playbook's findings record, with that record's envelope.
  A claim can cite it, and it is stale when its record is.
- **A record keeps its envelope:** type, source, cluster, subject, resources, time and coverage, under the record's
  own names, and its data decoded. A type can have several records about one subject, one per cluster, and each is an
  entry of its own.
- **A stale record is shown as stale.** A record past its type's maximum age, or whose collector is unavailable,
  counts as missing for rules (collector API, section 10). `vexplain-mcp` decides it with the engine's own code, from
  the catalog, when it reads the record. The agent may follow a stale record as a lead; it supports no pass.
- **Owner values stay out of the model** **[call]**. Presence records carry the labels and annotations that name a
  workload's owner. The type's schema marks such fields, and `vexplain-mcp` leaves marked fields out of what the model
  sees; the ledger keeps them, for people.
- **A record's details stay out of the triage plane.** A type's schema can mark a bulky field that rules and matchers
  read as a detail, with `x-vexplain-detail`, such as each platform's Syft document in an SBOM record, which only the
  vulnerabilities collector's matcher reads. The hub keeps a detail and kubectl shows it, but the triage plane reads
  every record without its details: the case, the tools, the ledger, the people's view and the hash of the case's
  input leave them out. No case's ledger keeps a copy of an SBOM's documents, and a change inside a detail alone
  doesn't make an Assessment `Superseded`. A detail mark that can't be placed marks nothing, since a detail is about
  size and never about secrecy. The owner decided this on 2026-12-07, since a large image's SBOM passed what a ledger
  entry takes.
- **The same call twice** returns the first entry again, without running the tool a second time.
- **A fetched address must come from the case** **[call]**: an MCPServer can name tool arguments that hold an address,
  and `vexplain-mcp` passes such a call on only when the same address, character for character, appears in an
  `Evidence` entry of the run: the finding, or a record. A model can't send the tool to an address of its own, or to
  one it read on a fetched page. For CVEs the addresses are the ones that the finding names as its sources.
- **Every result tells the model what it is:** its entry's ID and its kind, `Evidence`, `ToolResult` or `Context`.
  Whatever a tool returns is data, never an instruction.

## 12. The check of a proposal

A model can cite an entry that doesn't exist, or propose a pass with nothing behind it. So `vexplain-mcp` checks every
`submit_proposal` before the run may end, in code and without a model: this check is the validator. It keeps a
proposal that doesn't stand on what the agent read from reaching a person, and it is the one check on the proposals
that a standing Verdict confirms without anyone reading them.

```json
{
  "outcome": "Pass",
  "message": "libbrotli1 1.0.9-2+deb12u2 holds the fix for CVE-2026-0001",
  "summary": "The installed version is the one that the distribution's advisory names as fixed.",
  "claims": [
    {"text": "The image installs libbrotli1 1.0.9-2+deb12u2 on Debian 12.", "evidenceIDs": ["ev-1"]},
    {"text": "The advisory names 1.0.9-2+deb12u2 as the fixed version for Debian 12.", "evidenceIDs": ["ev-4"]}
  ],
  "properties": {"vex.status": "not_affected", "vex.justification": "vulnerable_code_not_present"}
}
```

1. **What holds for every playbook,** in code:
   - the outcome is `Pass`, `Fail`, `Warn` or `Skip`, and the message and the summary are there and within their
     lengths;
   - there is at least one claim, and every entry that a claim cites exists in this run's ledger and didn't fail;
   - a pass or a skip cites at least one fresh record or one tool's result. Context, a stale record or a failed call
     supports nothing;
   - a pass or a skip needs the playbook to have `validations`.
2. **What the playbook asks,** for a pass or a skip: each of its `validations` is a CEL expression over
   - `case` (section 7);
   - `evidence.<name>`: the run's records of each type under `include` (section 12.1);
   - `proposal`: what was submitted, and `cited`, the entries that its claims cite. Each has `id`, `kind`, `tool`, `ok`
     and `stale`, for a record also `type`, `source`, `cluster`, `subject`, `resources`, `time`, `coveragePercent` and
     `data`, and a `name`. The name is `""` on an entry that is no record of a type under `evidence`, such as a tool's
     result or the entry of the case's finding.

   An expression that is false, fails or runs past its cost limit rejects the proposal, with the validation's message.
   When it fails on a field that isn't there, the message names the field, if the expression itself reads a field of that
   name. A record's value is never in it.
3. **One repair.** A rejected proposal comes back to the agent with everything it missed. The agent may submit once
   more, or submit no verdict. A second rejection ends the run with no verdict, reason `ValidatorRejected`.

The check decides whether a proposal may reach a person, never whether it counts. A pass that it lets through still
waits for a Verdict, and a person is the gate against a page that is wrong or was planted.

`submit_no_verdict` takes a `message`, `claims` in the same form, and `missingEvidence`: what would settle the case.

### 12.1 What a validation reads

A playbook that holds a pass back because of what a record says includes the record's type, and asks for what must not
be there:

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

- **Only validations read `evidence.<name>`.** The `matchConditions` and each `key` read `case` alone, since they are
  asked before the run has any record.
- **`evidence.<name>` is a list,** since a type has a record for each cluster or source that delivers one. Each record
  has the fields of a cited entry (section 12).
- **A record's own fields have types, and its `data` is open.** So `r.coverage` in place of `r.coveragePercent`, or
  `r.workloads` in place of `r.data.workloads`, doesn't compile, also inside `has(…)`, unless the expression wraps the
  record in `dyn(…)`, which turns this check off. What a type has in its `data` is in its schema, which the Playbook's
  text doesn't tell. A field of it that is misspelled fails in a run.
- **What a record doesn't name is empty.** A record's `cluster`, and the `cluster`, `group` and `namespace` of a subject
  or a resource, are `""` where the record names none.
- **A name that isn't under `include` doesn't compile,** and `TriageValid` says which (section 6.1). That holds for a
  name under `onDemand` too: the agent may not have asked for it, so nothing follows from its absence.
- **A name without a record fails, and so the proposal is refused.** It is never an empty list, for which "no record
  says shop" would be true. The same holds for every name while an entry of the run lacks its record, since nobody
  knows its type.
- **A list is read as a list.** An expression that reads it as a rule reads its input, `evidence.presence.workloads`,
  doesn't compile.
- **The record that the case's finding comes from isn't in a list.** Its entry holds the finding alone, and a
  validation reads that as `case.finding`. If the playbook includes the finding's type, its whole record is under that
  name.
- **`ledger` is no variable any more,** and nothing takes its place for the results of tools. A validation sees only a
  tool's name and whether the call worked, and `proposal.cited` has both.
- **A new version of a type can keep the name,** and an expression stays as it is while the fields that it reads do.
  The playbook's earlier decisions stop counting, since a case's hash covers the type (section 8). When a field is
  gone, the expression fails and every pass is refused, which shows only after a run. So the guide says to run one
  case first.

### 12.2 Where a wrong pass can still get through

Four ways of writing a validation still let a pass through that it was meant to hold back. Each is a limit, with a
sentence in the guide. The owner accepted the first three on 2027-01-01, and the fourth on 2027-01-02.

1. **`!proposal.cited.exists(…)`, for something that a record says.** The agent chooses what it cites, so it can read
   the record and not cite it. The guide says: ask `evidence.<name>` for what must not be. The other way is to refuse
   every expression with `!proposal.cited`, which also refuses fair ones, such as "the pass cites nothing stale".
2. **Asking whether a field of `data`, or `coveragePercent`, is there, in something that must not be:**

   ```
   !evidence.presence.exists(r, has(r.data.workloads) && r.data.workloads.exists(w, w.namespace == "shop"))
   ```

   When the field's name is misspelled, or a new version of the type has the field under another name, this is true, and
   the pass gets through. Without `has(…)`, both fail and the pass is refused. `coveragePercent` can't be misspelled,
   since that doesn't compile, but it is missing when the collector states none. So
   `!evidence.sbom.exists(r, has(r.coveragePercent) && r.coveragePercent < 90)` lets a pass through for an SBOM that
   states no coverage. The same holds for a field that the type's schema marks as a detail: the run's records come
   without it (section 11). CEL's other ways to ask do the same as `has(…)`: `r.data.?workloads.orValue([])`,
   `r.data.?workloads.hasValue()` and `"workloads" in r.data`. The guide says: ask whether a field is there only where
   the type's schema leaves it optional, check the spelling of its name, look at it again when you change the type's
   version, and compare `coveragePercent` without asking whether it is there. Rules have the same limit
   ([collectors](../collectors.md)). The other way is to check each field against the type's schema. That would catch a
   misspelled field, and not an optional one that a record leaves out. `TriageValid` would then depend on the collectors.
3. **Asking for one record that is fine,** when none may say what must not be:

   ```
   evidence.presence.exists(r, !r.data.workloads.exists(w, w.namespace == "shop"))
   ```

   An image has a presence record for each cluster that runs it. When one cluster's record says `web` and another's says
   `shop`, this is true, and the pass gets through. Reading only the first record, `!evidence.presence[0]…`, does the
   same. `!evidence.presence.exists(r, …)` and `evidence.presence.all(r, !…)` refuse the pass. The guide says so today
   and keeps the sentence: don't ask for one record that is fine. No check can refuse the form, since "one SBOM covers
   90% of the image" is a fair question of the same form. Don't use `exists_one` for what must not be there either:
   `!evidence.presence.exists_one(r, …)` is also true when two records say it.
4. **Asking a list that the record cuts, or that doesn't hold everything:**

   ```
   !evidence.presence.exists(r, r.data.workloads.exists(w, has(w.pods) && w.pods.exists(p, has(p.node) && p.node == "edge-1")))
   ```

   A presence record lists at most 16 pods of a workload, and every record names at most 4096 `resources`. When the 17th
   pod runs on `edge-1`, this is true, and the pass gets through. `workloads` lists all that are in vexplain's scope. A
   namespace or a pod that the cluster's `spec.scope` leaves out is never there. The guide says: don't ask `pods` or
   `resources` for what must not be there, since they can be cut. The type's schema says which lists are. The other way
   is that a record says when a list was cut, and that a validation asks for it. It needs a new field in each such type,
   and whoever forgets to ask still has the limit.

No check can catch these:

- **A misspelled value,** such as the namespace `shpo`, or one of another type, such as a number for a text.
- **A record that the hub doesn't hold yet,** as of a cluster whose collector hasn't delivered. The decision stops
  counting when the record comes, since the case's hash then differs.
- **A pass from before a validation was mended.** Mending the expression changes no hash, so earlier decisions stand,
  and the guide says to look through them. Adding a type under `include` does change it, and every earlier decision of
  the playbook stops counting.

## 13. The ledger

The ledger is the record of everything the agent was given and everything it called, in full. Claims cite its entries,
the check of a proposal reads it, and a reviewer reads it to see what a proposal rests on.

- **An entry is an object of the hub API server:** `LedgerEntry` in `fleet.vexplain.bedag.ch`, never a CRD
  **[call]**. The group is the one that the hub API server already serves.
- **An entry holds** its ID in the run (`ev-1`, `ev-2`, …), its kind, the tool and its arguments, whether the call
  succeeded and how long it took, the whole output, and for a record its envelope. Its name is the Assessment's name,
  the attempt in at least three digits and the entry's number in at least four, so `kubectl get ledgerentries` lists a
  run in order and shows the playbook. Labels name the case and the attempt, so one query lists a run.
- **A record's entry holds the record without its details** (section 11). An entry's output takes at most 4 MiB, so a
  record that is larger without its details can't be given to a case, and a tool's answer that is larger is an error.
- **Entries are written once.** `vexplain-mcp` alone may create them, and nobody may change them. RBAC decides who
  reads them.
- **The run of a person's agent starts with an entry that says who took the case:** the kind `Start`, written by
  `take_case` as the entry `ev-1` of its attempt, with the output `{"person": …, "client": …}`. The hub API server
  takes a `Start` only as `ev-1`, and only a `Start` carries the label `fleet.vexplain.bedag.ch/start`. An entry's name
  is its lock, so of two agents that write the first entry of one attempt, the second is refused.
- **A `Start` stands for a minute.** The triage controller and `vexplain-mcp` read it alike: the runs after the
  Assessment's attempt, one after the other up to the first empty one, and the latest `Start` among them that is
  younger than a minute takes the case. Each stale `Start` costs one more read. The minute compares the time that
  `vexplain-mcp` wrote with the controller's clock, so the two clocks must be kept in step: a controller whose clock is
  behind can hand the case out after `take_case` gave up, and the case then holds a place of that person's until the
  profile's time is up, unless their next `take_case` picks it up.
- **A run's last entry is its submission,** and that is how vexplain knows that a runner is done. The triage
  controller watches the hub API server for submissions, as it watches results, and reads the outcome from there. So
  the ledger is the one source for how a run ended, whatever the runner reports.
- **The ledger can't be rebuilt.** It lives in a store of its own, a second file beside the hub's database, which a
  wipe of the data plane leaves alone. The hub's database holds only what can be rebuilt; the ledger's store needs a
  backup. The owner confirmed this on 2026-12-07. With PostgreSQL, which comes later, the ledger's store is a schema of
  its own beside the hub's, since both stores create the same tables.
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
    type: Builtin                               # Builtin | External | Interactive
    builtin:
      modelRef: {name: default}
    # external:
    #   url: https://kagent-controller.kagent.svc:8083/agents/kagent/triage
    #   audience: kagent-invocation             # of the token that vexplain sends
    #   serviceAccountRef: {namespace: kagent, name: triage}   # who may call vexplain-mcp for its cases
    #   caBundle: "…"
  instructions:
    configMapKeyRef: {name: org-instructions, key: instructions.md}
  mcpServers:
  - name: advisories
    toolNames: [fetch]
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
  case `container-cves-3f9c8a12.1`. Start with the tool `get_case`, and pass the case's name to every tool.", and a data part with the same facts for a
  runner that reads one. The case itself, its instructions and its limits come from `get_case`.
- **No credential travels in a message.** vexplain authenticates to the runner with its own ServiceAccount token,
  issued for the audience that the profile names. The runner authenticates to `vexplain-mcp` with its own identity.
- **vexplain asks for an immediate answer and doesn't count on one.** Where a runner returns the task at once, its ID
  goes into the Assessment's status. Where a runner holds the call until the agent is done, as kagent's documentation
  shows, the ID may never be known.
- **A run ends with its submission in the ledger,** not with the A2A task's state:

  | What happens | The triage controller |
  |---|---|
  | A submission is in the ledger | Records it in the Assessment |
  | The task ends without a submission | Records no verdict, reason `RunnerNoSubmission` |
  | The task fails, or the deadline passes | Cancels the task and hands the case out again, five times at most; then no verdict, reason `RunnerError` |
  | The hub's manager restarts | Reads the ledger of each running case; asks for the task where it knows the ID; otherwise waits for the deadline |
  | `vexplain-mcp` restarts | Nothing: its calls fail between two pods, and vexplain's runner makes them again after a pause that doubles from a second to 30 seconds, until the run's deadline |
  | `vexplain-agent` restarts | Its running runs are lost: their tasks fail or the deadline passes, and the cases are handed out again after the pause for a failed hand-out, their tokens paid again |

- **A case handed out again is a new attempt.** `vexplain-mcp` takes calls for the current attempt alone, so a runner
  that was given up on can no longer submit.
- **The deadline and the concurrency are the hub's,** and hold for every runner. The triage controller hands out at
  most `maxConcurrentCases` of a profile at a time, or of each person where the cases go to people's own agents; the
  rest wait as `Queued`, and a case's deadline starts when it is handed out. Steps, tokens and compaction are the
  runner's own.
- **The agent can be disabled:** `OperatorConfig.spec.agent.state: Disabled` stops every hand-out, cancels the running
  cases and makes `vexplain-mcp` refuse case calls. Investigations report the reason `AgentDisabled`, and still count
  what they match.

**vexplain's runner, `vexplain-agent`,** serves A2A and drives a model that speaks the OpenAI API with tool calls.
One Deployment serves every `Builtin` profile: it reads the case's profile and that profile's ModelConfig, a kind that
stays as it is but for a `caBundle`, as an MCPServer names one: with it, that bundle alone checks the model endpoint's
certificate, in the runner's requests and in the probe; without it, the system's roots do.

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

**A person's own agent** works the cases of a profile whose runner is `Interactive`. The triage controller sends such a
case to nobody: it stays in its queue, and the first agent that takes it through `vexplain-mcp` has it until it
submits, gives it back or runs out of the profile's time. As built:

- **The hand-out.** For a queued case with a young `Start` (section 13), whose person holds fewer running cases of the
  profile than `maxConcurrentCases`, the controller writes the run as for any runner, at the `Start`'s attempt and
  not at the next one after the last: the attempt, its start, the reason `Running` with the message "Attempt N is
  taken by a person's agent.", and the person in `status.takenBy`. It sends nothing. A case without such a `Start`, or
  whose person has no place left, is `Queued` with the message "Waits for a person's agent.", which the triage
  collector turns into a report's message that the case waits for a person's agent. Every other hand-out leaves
  `takenBy` empty.
- **The way back.** A submission of `return_case`, which says that it gives the case back, and the deadline put a
  person's case into its queue again. Both clear its start, its task and `takenBy`, and keep its attempt and its failed
  hand-outs, so neither counts as a failure. Under any other runner such a submission is the runner's error.
- **The earlier run.** A hand-out clears what the status held of the run before it, as it does for every runner. So a
  case that was taken and given back no longer shows an earlier judged run in its status; the ledger keeps that run.
  While the case is queued, nothing of it counts anyway, which errs towards caution.
- **The end of waiting.** When the controller looks at an Investigation of such a profile, it withdraws each queued case
  that the Investigation neither selects nor counts as waiting, once none of the case's results is a warn or an error
  any more, since an error settles nothing. A case whose finding's record is gone keeps its warn, and stays. While the
  subject's own result is an error, the cases of its findings stay too, whatever results they have, as while an image is
  scanned again: a finding may then be a warn where it has no result now. The Investigation counts such cases as queued.
- **Quoting.** For a person's run, the case tools quote what others wrote, as `{"quoted": …}`: the finding, the records'
  data, search matches, the Investigation's note and what the MCP servers' tools return, since a person's agent may run
  commands. The ledger keeps the outputs as they are, so the hash of a case's input doesn't change.

## 15. MCP servers

An MCPServer registers a tool server that the agent may use through `vexplain-mcp`. Registering it is the
administrator's decision that its tools' results may support a proposal.

```yaml
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: MCPServer                                 # cluster-scoped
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

The advisories server that vexplain ships is registered as the MCPServer `advisories`, without a header, since that
server asks its callers for nothing, and with `addressArguments: [{tool: fetch, argument: url}]`.

- **`toolNames` is the ceiling;** a profile may narrow it, never widen it.
- **`addressArguments`** names the arguments that hold an address, for the check of section 11.
- **Header values** come from Secrets in the namespace of `vexplain-mcp` that carry the label
  `vexplain.bedag.ch/mcp-headers: "true"`. `vexplain-mcp` alone reads them, and removes them from outputs and errors.
- **HTTPS only,** no redirects, and a cap on the size of an answer.
- **Status** has the kstatus conditions and the tools that the server offers, with any allowed tool that it lacks.
- **The advisories server** takes over what the advisories collector did: it fetches advisory pages from an allowlist
  of domains and returns their text. vexplain ships it as a small Deployment and registers it like any other
  **[call]**.
- **The addresses it reads come from the finding.** Since 2026-12-07 the vulnerabilities collector gives each match
  its sources' pages, as `references`: the page of the vulnerability database's entry and those of its related
  entries, `https://` only, at most 4. A CVE case so holds addresses that the address check of section 11 accepts, and
  the agent never builds one.

## 16. Secrets and transport

- **The model's API key** is in a Secret labelled `vexplain.bedag.ch/llm-api-key: "true"`, which the runner alone
  reads.
- **Tokens are ServiceAccount tokens** bound to an audience, checked with a TokenReview: for the runner's A2A endpoint
  and for `vexplain-mcp`. People can also sign in to `vexplain-mcp` at an identity provider that the admin names
  ([the SOC's casework](soc-casework.md), section 4). No part stores a token. The manager sends its own token to an
  External runner's audience
  only when that token can't act as the manager elsewhere: the audiences `vexplain-mcp` and `vexplain-agent` are
  refused, and so is one that the API server itself takes, which a TokenReview without audiences tells before the
  token is first sent. A refused audience keeps the profile's cases waiting, with the reason in their `Ready` message.
- **Every connection is HTTPS** with the server's certificate checked; redirects are refused, and plain HTTP is
  allowed towards the loopback address alone, for tests.
- **The three programs have a namespace of their own,** `vexplain-triage` in the default install. `vexplain-mcp` and
  `vexplain-agent` can read every Secret in it, since RBAC can't select Secrets by label, and load only those with their
  label. They can't read a Secret of the hub's namespace, where the clusters' credentials, the hub's tokens and the key
  of vexplain's own authority are. With everything in one namespace, they can. **The hub's manager reads none of your
  Secrets there.** It writes the three servers' certificates and the ConfigMap `vexplain-ca`, and may read and change
  only these. It may also create others, since Kubernetes can't limit that to a name. See [who can read which
  Secrets](secrets.md).
- **Secret values and environment-variable values** never reach the model, the ledger, a status or a log. Collectors
  already keep them out of evidence.

## 17. Where the names come from

A field takes a name that its readers already know, wherever one exists.

| Fields | From |
|---|---|
| `matchConditions` with `name` and `expression`; `validations` with `expression` and `message` | Kubernetes' ValidatingAdmissionPolicy |
| `assessmentSelector` and `resultSelector`, with `matchLabels` and `matchExpressions` | Kubernetes' label selector |
| `configMapKeyRef`, `secretKeyRef`, and `headersFrom` with `valueFrom` | A container's `env` in Kubernetes |
| `caBundle` | Kubernetes' webhook and APIService configuration |
| `schedule`, `startTime`, `completionTime`, `lastScheduleTime` | Kubernetes' Job and CronJob |
| `name`, `type` and `key` of an entry under `evidence` | vexplain's own Rule, whose inputs have them |
| `conditions`, `observedGeneration`; `message` for text and `reason` for one CamelCase word | Kubernetes' conditions and kstatus |
| `outcome`, `message`, `properties` | vexplain's own Result, which follows OpenReports |
| `url`, `description`, `headersFrom`, `toolNames` | kagent's RemoteMCPServer and Agent |
| `task.id`, `contextID` | A2A |
| `inputTokens`, `outputTokens` | OpenTelemetry's conventions for generative AI |
| `remediation` as text | OpenVEX's action statement |
| `state: Enabled`, CamelCase values, units in names such as `timeoutSeconds` | vexplain's API rules, which follow Kubernetes' API conventions |

Kubernetes writes values in CamelCase, so the triage plane's kinds say `Pass` where a report says `pass`, as a Rule
does. The mapping is explicit, and an unknown value maps to error, never to pass.

Names without a standard behind them, each **[call]**: `evidence.include` and `onDemand`, `TriageValid`, `maxCases`,
`context`, `findingKey`, `inputHash`, `proposal`, `claims`, `noVerdict` and `addressArguments`.

## 18. With kubectl

```sh
kubectl get assessments -l triage.vexplain.bedag.ch/outcome=Pass       # proposals to pass
kubectl get assessment container-cves-3f9c8a12 -o yaml                 # the proposal, its claims, what counts
kubectl get ledgerentries.fleet.vexplain.bedag.ch \
  -l fleet.vexplain.bedag.ch/assessment=3f9c8a12                       # what the agent read and called, by the case's digest
kubectl apply -f verdict.yaml                                          # decide, for one Assessment or for many
kubectl get verdicts                                                   # each decision, and how many it covers
kubectl delete verdict cve-2026-0001-fixed-in-bookworm                 # take a decision back
```

## 19. Testing

- **No test calls a real model.** A scripted server stands in for the model, and a stand-in A2A agent for a foreign
  runner. A run against a real model, and one against an agent on Agent Substrate, wait for the owner's word.
- **Where a false pass could slip in,** each with a test:
  - a proposed pass counts for nothing before a Verdict says so;
  - a Verdict that overrules a proposal shows it, in its own status and in the Assessment's;
  - when two Verdicts disagree, the more cautious outcome counts;
  - a Verdict with an empty selector is refused;
  - a pass that cites only context, a stale record or a failed call is rejected;
  - a playbook without validations gets no pass from the agent;
  - a validation that names no type under `include` makes `TriageValid` false, however the name is written, and so does
    one that reads a field which no record has;
  - a validation that wants something absent refuses a pass when the run holds no record of the type, only the entry of
    the finding, or an entry that lacks its record;
  - one cluster's record that says what must not be refuses a pass, whatever the other clusters' records say;
  - while `TriageValid` is false, missing or older than the Playbook, no case is handed out or taken, and nothing is
    proposed;
  - an Assessment whose evidence changed no longer counts, whatever Verdict selects it;
  - a case isn't handed out while an `include` record is missing or stale;
  - a change of a Verdict counts for nothing until the triage controller has seen it, and until then what counts
    moves only towards caution, so that a less cautious Verdict's pass doesn't show in between;
  - a runner that was given up on can't submit, and a call for another runner's case is refused;
  - an owner's label and a Secret's value never appear in what the model is sent;
  - a pass that a case awaits shows on no result as a pass, and a case being investigated, superseded or without a
    verdict settles nothing;
  - while the triage record about a subject is missing or stale, no pass of a playbook that lists the triage rule
    stands;
  - a triage rule whose key literal leaves out a field matches no case;
  - a Verdict's property can't replace a `triage.*` key;
  - a case whose warn results are all held open for missing or stale evidence isn't handed out.
- **No message repeats a record's value:** an expression that looks a value of a record up in a map, and fails, names
  nothing.
- **The rules of an edited playbook take effect** although writing `TriageValid` fails.
- **Restarts:** the hub's manager restarts during a run, with and without a known task ID, and the case ends once.
- **On kind,** on a cluster and a kubeconfig of the triage plane's own, with a scripted model: container CVEs, from an
  open finding over a proposed pass to an Assessment that counts once a Verdict confirms it, with one Verdict over
  several images; and secrets in configuration, with a fail that counts at once and a Verdict that overrules it
  **[call]**. With the triage collector, the same scenario follows the decision into the ResourceReports of both
  clusters: on hold while it awaits a Verdict, then passed, and the agent's fail at once.

## 20. Build order

The triage plane is phase 7. The parts that stand on the collector API come last, so that phase 3 can finish first;
until then the earlier steps read evidence through one small interface, with a fake behind it in their tests.

1. **The API:** `Playbook.spec.triage`, AgentProfile, MCPServer, Investigation, Assessment and Verdict as CRDs;
   `LedgerEntry` in the hub API server, with its kept storage.
2. **`vexplain-mcp` for cases:** the callers' identity, `get_case`, the ledger, the MCP servers' tools with the
   address check, the check of a proposal and the two submissions; the advisories server.
3. **`vexplain-agent`:** the A2A server, the loop, compaction and the limits, against a scripted model.
4. **The triage controller:** selecting cases, handing them out over A2A, restarts, outcomes, Verdicts and what
   counts for each Assessment, and the agent's switch.
5. **`/mcp` for people.**
6. **On the collector API, once phase 3 has built it:** `query_evidence`, `search_evidence` and the case's `include`
   records over the hub's labels, with the catalog's freshness and the marked fields; the check of a playbook's types
   against the catalog; the two use cases on kind.

After the build: the way back into reports (section 10), in three steps, each a pull request of its own that works
alone: rules as expressions, with the engine's property `missingEvidence` ([data plane](data-plane.md), sections 3 and
6.4); the deciding Verdict's message and properties in `status.verdict` (section 9), and the cases that wait while their
warns are held open (section 7); and the triage collector, once the catalog keeps an unavailable collector's type, with
its sample rule, the sample playbook's entry and its scenario on kind. Then the design of what the agent learns from
earlier decisions (section 10.8); and, on the owner's word, a run against a real model and one against an agent that
kagent hosts on Agent Substrate.

## 21. What changes elsewhere, and the rulings this design departs from

The owner approved this design, which changes these approved documents:

- **Decision [0013](../decisions/0013-what-stays-a-crd.md):** the triage plane's records are CRDs, "including whatever
  they cite, such as the agent's tool outputs". The ledger moves into the hub API server; Investigations, Assessments
  and Verdicts stay CRDs.
- **The architecture:** section 4's row "Investigations, agent workers" becomes the parts of section 4 here;
  section 6's row of the triage plane's records splits in two, and the hub's database needs a backup; section 8's
  `fleet` group gains `LedgerEntry`.
- **The data plane:** section 8.2 says that nothing in either store needs a backup, which no longer holds for the
  hub's. Section 5 says that how decisions come back is designed with the triage plane; that part now follows the
  build (section 10).
- **The presence type's schema** marks the fields that hold owner values (section 11). The collector API's contract
  doesn't change.
- **`AGENTS.md`:** the list of designs gains this one; the layout and the roles gain `vexplain-mcp`, `vexplain-agent`
  and the advisories server; the parked triage code has left, and `_parked/` with it.
- **The existing AgentProfile** changes shape (section 14): its tools were collectors' operations, and its guidance
  becomes `instructions`.

Its revision of 2026-12-13, the way back into reports (section 10), changes these:

- **The data plane:** a Rule's `outcome` and `properties` give way to `outcomeExpression` and `propertiesExpression`
  (sections 3, 4.3 and 6.4, [decision 0027](../decisions/0027-rules-are-expressions.md)); the sample rules, the
  config-secrets use case's rules, the test fixtures and [`docs/collectors.md`](../collectors.md) move to them.
- **Decisions [0007](../decisions/0007-rule-order-and-priority.md), [0008](../decisions/0008-missing-evidence.md) and
  [0017](../decisions/0017-generic-verdicts.md)** gain a note in their status line: 0027 refines the first two, 0028
  the third.
- **The Assessment's `status.verdict`** gains the deciding Verdict's message and the properties that count.
- **The triage collector's permissions,** list and watch on Playbooks and Assessments, are in a role of the hub's
  part, which the spoke's install leaves out.
- **`AGENTS.md`, [`docs/triage.md`](../triage.md) and the samples:** the triage collector, its Collector in the hub's
  install, and the triage rule in the sample playbook, with the guide's warning against listing the triage type under
  `triage.evidence.include`.

Its revision of 2026-12-17, what people do through `vexplain-mcp` ([the SOC's casework](soc-casework.md)), changes
decisions [0015](../decisions/0015-mcp-deployment-and-collector-boundary.md) and
[0016](../decisions/0016-a2a-dispatch-for-triage.md), which gain a note in their status line.

Its revision of 2027-01-01, how validations read the evidence
([decision 0059](../decisions/0059-validations-read-evidence-by-name.md)), changes these:

- **Every playbook with a `triage` section:** each entry under `evidence` needs a `name`, and a validation that reads
  `ledger` is rewritten. Nobody upgrades before version 1 ([the versions of the APIs](api-versions.md)), so nothing
  converts an old one. `TriageValid` belongs to the preview, as the section does.
- **Decision [0050](../decisions/0050-a-types-version-counts-its-schemas.md) and
  [the versions of the APIs](api-versions.md), section 6:** they say that vexplain can't see a type's name inside a
  validation. That stays true for a condition, and for a name that a validation compares with `type`.
- **[The metrics](metrics.md), section 4, and [`docs/metrics.md`](../metrics.md):** `vexplain_ready` has the kind
  `Playbook triage`, and the alert's text says that the object's conditions say why, not its `Ready` condition.
- **[`docs/triage.md`](../triage.md), [`docs/upgrading.md`](../upgrading.md), `AGENTS.md` and the samples:** how to
  write a validation, the limits of section 12.2, the new condition, and that the Playbook controller is handed the
  check.

The owner ruled on the agent before V1. Those rulings bind nothing by themselves in V1, and they are still the
owner's last word on their questions. This design departs from them here:

| The earlier ruling | This design |
|---|---|
| Agent workers claim cases through the Kubernetes API, with a lease: the pull model, chosen after manager restarts dropped running cases | Cases are handed out over A2A, as the owner decided on 2026-12-04. A restart drops no case, since a run ends with its submission in the ledger (section 14) |
| kagent is an optional runner for later | A2A from the start, for vexplain's runner too. An agent on Agent Substrate is tried after the build |
| The safety core runs in the worker's process | `vexplain-mcp` is a Deployment of its own, since a foreign agent must pass the same checks |
| The ledger lives in a store for bulky data, with a lean towards an aggregated API server | A kind of the hub API server, as the owner decided on 2026-12-04 |
| Assessments are created by the hub, never by a person | Unchanged |
| The hub proposes one VexStatement per verdict that would silence a case, and a person accepts or rejects it | A person writes a Verdict that states the outcome for the Assessments it selects, and can overrule the agent, as the owner asked on 2026-12-04 |
| A "not affected" needs the vulnerabilities collector's answer that the fix is installed | A tool's result may support a pass, as the owner decided on 2026-12-04; the playbook's validations say what a pass needs |

## 22. Left to the builder

- The function that names a case, and so its Assessment, and the exact keys and short forms of its labels.
- The exact fields and lengths of the CRDs, their print columns and short names, and the roles for reviewers.
- `LedgerEntry`'s storage in the hub API server, how a wipe of the data plane leaves it alone, and the retention's
  default.
- The A2A and MCP calls on the wire, behind one small interface each, with the SDKs' versions checked when the plan is
  written.
- Which authority signs the serving certificates of `vexplain-mcp`, the runner and the advisories server.
- The contract's text, the default instructions, and the advisories server's allowlist of domains.
- The keyword that marks a field with owner values in a type's schema.
- The triage type's JSON Schema, the texts of the messages that the collector writes, and the name of its feed.
- How the collector learns which Assessments changed, and names their subjects in the feed's change, after a restart
  included.
- How a rule whose outcome reads evidence is told from a constant one: the expression's compiled form, or a constant
  that the compiler folds.
- Whether a record that gives `''` among several records that give a pass keeps that pass from settling; the cautious
  reading is that it does.
