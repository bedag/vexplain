# vexplain: metrics and alerts

- **Status:** built. Approved by the owner on 2026-12-17, with one change from that day's joint review, which is in
  it: when the alert about overdue findings fires (section 6). It comes from the owner's design session of the same day.
  Statements marked **[call]**, and the names of the series and alerts, were the designer's proposals. The owner
  approved them with the design, so they stand, and they are the first candidates to revisit.
- **Part of:** the [architecture](architecture.md), as phase 8 of the [data plane](data-plane.md#10-build-phases). It
  builds on two designs of the same days: what needs action now (`docs/design/needs-action.md`) and the fleet view
  (`docs/design/fleet-view.md`).
- **Covers:** what vexplain tells Prometheus, and the alerts that it ships. Dashboards are a design of their own.
- **Decisions:** [0035](../decisions/0035-counts-and-times-from-each-part.md) and
  [0036](../decisions/0036-alerts-on-the-hub.md).

## 1. In one paragraph

vexplain tells Prometheus counts and times, never lists. Its alerts have one main job: to say when vexplain's picture
of the fleet can't be trusted, because a part of it is old, because configuration isn't in effect, or because
something can't be judged. The other alerts say that a proposal has waited too long for a person, that a finding needs
action now, and that the agent can't work. Each part of vexplain reports its own numbers, and everything about the
fleet comes from the hub, so the alerts run in one place. vexplain ships them as Prometheus rules. Who is told, and
how often, is for Alertmanager to decide.

## 2. Goals, non-goals, anti-goals

**Goals**

- Somebody is told when the picture can't be trusted, and where to look.
- One problem raises one alert.
- The fleet can be followed over weeks: what is open, what has a fix, what each rule skips.
- What the agent uses, and whether it works, can be seen.
- An admin changes a limit where it stands, in the alert rule.

**Non-goals**

- Who gets an alert, by which channel and how often.
- Restarts, memory and disk of vexplain's own pods. A platform watches those for every workload.
- Lists of vulnerabilities, images or workloads, and the progress of one Investigation. The fleet view, the reports
  and an Investigation's own status have them.
- When a record counts as stale. The heartbeats stay as they are (section 3).

**Anti-goals** (failure even if it works)

- Silence while the hub sees less than it seems to.
- An alert on a plain install, or one that nobody can act on.
- A count that is only partly right.
- A label whose values grow with the findings.

## 3. Is the picture old?

Each part of the picture says when it was last up to date, and an alert fires when that is too long ago. A part that
has nothing to do is up to date all the time, so a quiet fleet raises no alert.

| What gets old | `part` | It was last up to date when | Told after |
|---|---|---|---|
| A collector | `collector` | it last gave a sign of life, as its heartbeat says | 15 minutes |
| What the hub reads of a cluster | `evidence` | the hub had heard from the cluster, and nothing of its evidence was left to copy, or waited for its collector's heartbeat | 15 minutes |
| A cluster's reports | `reports` | the hub had looked at them, and nothing was left to write | 15 minutes |
| The rows of the fleet view | `rows` | they held every record | 15 minutes |
| The results | `results` | no subject was left to judge | 1 hour |
| What triage decides | `decisions` | no Investigation, Assessment or Verdict was left to take up | 1 hour |
| The known vulnerabilities | `answers` | the oldest database was built that an answer in use rests on | 5 days |

```text
vexplain_up_to_date_timestamp_seconds{part="evidence", cluster="cluster-b"} 1797498720
vexplain_up_to_date_timestamp_seconds{part="collector", cluster="cluster-b", name="workloads"} 1797498735
vexplain_up_to_date_timestamp_seconds{part="answers", cluster="cluster-a", name="vulnerabilities"} 1797471000
```

- **What hangs or fails counts as left to do.** While a worker hangs on a record, or one record fails again and again,
  the time stands still, even when everything else goes through. What is refused for good doesn't hold it up, and has
  an alert of its own (section 5).
- **A quiet cluster is heard too.** An API server sends each watch a bookmark about once a minute: a message that says
  "you have everything up to here". A list that works and a change count as well. A read that the cluster refuses, a
  kind that it doesn't serve and a broken connection bring none of them. The hub has to hear of the cluster's evidence
  and of its namespaces alike: without a namespace's labels, a playbook that matches namespaces leaves its
  workloads waiting, and they have neither a result nor an error.
- **The heartbeats don't show that.** They reach the hub another way, through the Collectors' status. It was tried on
  kind: without the right to read one cluster's evidence, its Spoke stayed Ready, its collectors stayed available and
  every queue metric read 0, while a new workload was missing on the hub.
- **Only the alert says it.** While the hub hears nothing of a cluster whose collectors are alive, the engine goes on
  counting the cluster's records as current, so its passes stay passes, and the fleet view calls the records
  `Current`. The owner decided that the heartbeats stay as they are
  ([0022](../decisions/0022-collector-status-and-hub-heartbeats.md),
  [0026](../decisions/0026-workers-per-spoke.md)).
- **The results and the decisions have an hour,** since a changed playbook has all its subjects judged again, and a
  Verdict can wait for minutes behind a broad Investigation. While nothing takes a Verdict up, the results don't know
  what somebody decided.
- **The vulnerabilities are as old as the oldest database behind them.** So one time tells of two problems: a
  database that no longer updates, and answers that fail to be renewed after an update. An answer counts for five days
  from its last match, and then its image is an error. One that is matched again on an old database goes on counting,
  so nothing else says that. Each answer keeps when its database was built, so that the hub still knows it after a
  restart. Five days is the age at which Grype itself refuses its database. vexplain's collector goes on with an older
  one, so that it also works without internet access.
- **The times begin when the hub sees a Spoke or a Collector,** so one whose workers never start is told as well. A
  restart of the hub starts them anew: what was out of date before is told again 15 minutes later.

## 4. Is configuration in effect?

`vexplain_ready` is 1 for an object whose `Ready` condition is `True` and whose status speaks about its latest change.
For every other object it is 0. The alert fires once an object has been at 0 for 15 minutes.

```text
vexplain_ready{kind="Playbook", name="container-cves"} 1
vexplain_ready{kind="Playbook triage", name="container-cves"} 1
vexplain_ready{kind="Collector", name="workloads", cluster="cluster-b"} 0
vexplain_ready{kind="Spoke", name="cluster-b", cluster="cluster-b"} 1
```

- **The kinds:** Spoke, Rule, Playbook and Collector, and of the agent's own ModelConfig and MCPServer **[call]**.
  Where a model's key is missing, no call is made and so none fails, and the agent's alert (section 8) would stay
  quiet.
- **A playbook's triage section** has a series of its own, with the kind `Playbook triage`: 1 while the Playbook's
  condition `TriageValid` is `True` for its latest change, else 0, and none for a playbook without the section. The
  rules go on judging while it is 0, so the Playbook's own series can be 1
  ([the triage plane](triage-plane.md#61-only-the-playbook-checks-its-triage-section)).
- **Not AgentProfile** **[call]**: every hub has the profile `default`, which isn't Ready until an admin adds a model.
  An alert on it would fire on a plain install.
- **Every cluster's Collectors are in it.** The hub watches them already, for their heartbeats. While a cluster is out
  of reach, the hub can't know whether they are Ready, and says nothing about them.
- **The latest change** has been picked up once `status.observedGeneration` is the object's generation. Otherwise the
  condition still speaks about the object as it was before.

## 5. The results, and what couldn't be judged

`vexplain_results` is how many results the hub holds, by playbook, cluster, outcome and the rule that the result names.

```text
vexplain_results{playbook="container-cves", cluster="cluster-a", outcome="warn", rule=""} 120
vexplain_results{playbook="container-cves", cluster="cluster-a", outcome="fail", rule="fix-available"} 340
vexplain_results{playbook="container-cves", cluster="cluster-a", outcome="skip", rule="low-severity-no-fix"} 75
vexplain_results{playbook="container-cves", cluster="cluster-a", outcome="error", rule=""} 2
```

| To follow over weeks | Look at |
|---|---|
| what is open, for people and the agent | `outcome="warn"` |
| what has a fix that nobody installed | the rule that says so, here `fix-available` |
| whether a rule hides more than it used to | `outcome="skip"`, by rule |
| what couldn't be judged | `outcome="error"` |

- **It counts the results that the hub holds,** not findings or images. One vulnerability in an image that 200
  workloads run counts 200 times. A report's summary counts the same results, but some have no report: those of a
  namespace that is gone or ending, of a kind that the cluster can't place, or one that the cluster refused. So a
  cluster's total can be larger than what its reports add up to.
- **`rule` is the one that the result names:** the rule that decided, the one that couldn't run and so holds the finding
  open, or the one that failed. It is empty where no rule settled the finding. When a collector stops, what is open
  grows under the rule that lacks its evidence.
- **0 is told, and a missing series means "not known".** Each outcome without a rule is told even when there is none.
  After a restart, the counts of a playbook are missing until the hub has read the playbook's results once. They never
  show a part of them.

**The picture has holes** when something has been an error for a whole day. Every new image waits some minutes for its
first scan, so at some moment of most days something isn't judged yet. What stays is a hole, such as an image whose
registry asks for a login. An outage can turn every image into an error, so its time doesn't count (section 6 says how
the hub knows, and that the scanner's is an exception). A count can't tell one image that stays from many that follow
each other. Where new images come without a pause for a whole day, the limit has to be longer.

**A record that vexplain refuses is a hole too,** and one that no result shows. A record that is too large,
or that doesn't match its type's schema, is dropped, and its subject looks as if there were nothing to know about it.
`vexplain_records_refused_total` counts them by cluster and collector (`name`), from 0 on (section 8 says why). It
doesn't name a record's type, since that is the collector's own text. Records are refused where the collector runs,
and then its `status.refusals` names the type and the reason. Or the hub refuses to copy them, which only its manager's
log says. An alert tells of each for a day. The hub tries a record that it refused again every ten minutes, so for as
long as it refuses the record, the alert stays.

## 6. What needs action now

The design of what needs action now says which results these are, and the hub labels them. This one counts them, by
playbook, cluster and the label's value, which is `Immediate` or `OutOfCycle`:

```text
vexplain_results_needing_action{playbook="container-cves", cluster="cluster-a", urgency="Immediate"} 4
```

**The hub leaves this count out while it can't be trusted** **[call]**. During an outage, findings that somebody passed
count as open again, and a workload counts as exposed when nobody knows whether it is. So the list grows without any
news, and that design wants no alert then. The series is missing as long as

- the playbook isn't Ready,
- the cluster is out of reach, or
- a collector whose records the playbook reads is away. One that runs in a cluster matters for that cluster alone, and
  one that runs on the hub for all. A collector that a cluster never had isn't away.

It is back once everything has been judged again. Whoever does without such a collector for good deletes it rather than
silence its alert, since no finding is told while it is away.

**The scanner isn't such a collector** unless a rule reads its evidence. An image's vulnerabilities count for five days
without it. Then every image is an error and the count stays, so the alerts about new actions and about holes can fire.
`VexplainNotReady` has told of the scanner long before, unless its Collector was deleted.

Otherwise the count is there for every playbook, and reads 0 also for one whose rules give no urgency. The alert about
holes needs that: it takes a missing count for an outage.

Two alerts read the count, for each playbook and cluster, and both only what is `Immediate`. Each fires when there are
more than the day before, and then for a day:

- **New:** more are there than at any time of the day before **[call]**. Only what has been there for half an hour
  counts, so a short peak doesn't, neither now nor in the comparison.
- **Overdue:** more have been there for three days than the day before. A gap of up to half an hour doesn't matter,
  since a rollout takes the old image's results away before the new image is judged. Neither does an outage, such as
  that of a cluster that is shut down every night. What is new when a cluster comes back counts from that moment on.

After an outage of a day or longer, both compare with the week before it instead, so what comes back is no news.

**Nobody is reminded of an old backlog.** It is told once, three days after the rules first see it, and again only when
it grows. The owner decided so on 2026-12-17: with a backlog of weeks, an alert that fires for as long as anything is
overdue never ends, and nobody notices when more becomes overdue. How many are overdue is a series that the rules
record, which a dashboard can show. This is to be tuned once there is some experience.

**What a count can't say:**

- When one finding is fixed and another one comes on the same day, the number stays the same, and neither alert fires.
- It can't tell one finding that stayed for three days from several that followed each other.

A time on each result would tell findings apart, but every rollout would start it anew, since a new image is a new
subject. A workload that is deployed every day and never fixed would never be overdue.

## 7. A verdict is overdue

`vexplain_verdict_awaited_since_timestamp_seconds` says, for each playbook, when the oldest proposal that still needs
a person's verdict was made. The alert fires after three days, and until nothing has waited that long. Unlike a backlog
of findings, this one ends soon, since one Verdict can decide many proposals. A proposed fail isn't among them
**[call]**, since it counts without a verdict ([triage plane](triage-plane.md), section 9).

## 8. The agent

| Series | Counts | By |
|---|---|---|
| `vexplain_llm_requests_total` | requests to a model | `name`, the ModelConfig; `model`; `outcome`: `ok`, `unauthorized`, `timeout`, `error` |
| `vexplain_llm_tokens_total` | tokens, as the model's endpoint reports them | `name`; `model`; `kind`: `prompt`, `completion` |
| `vexplain_llm_request_duration_seconds` | how long a request took | `name`; `model` |
| `vexplain_tool_calls_total` | calls of a tool of `vexplain-mcp`, the registered MCP servers' included | `name`, the MCPServer, empty for `vexplain-mcp`'s own; `tool`; `outcome`: `ok`, `refused`, `error` |

- **The first three exist in the code,** but nothing records them yet. They lose their label `cluster`, since the agent
  runs on the hub alone. They gain the ModelConfig's name, since two ModelConfigs can ask one model at two endpoints.
- **Every call counts when it is made,** also in a run that ends without a submission. The `usage` in an Assessment
  has only the tokens of runs that submitted.
- **`refused`** is a call that was itself wrong, such as one with an address that the case doesn't name **[call]**. So
  an agent's mistakes never look like a broken tool.
- **The alerts:** within an hour, a tool failed at least three times, or a model ten times, and never succeeded. The
  model's number is higher since the runner makes each request up to three times, so one bad case raises no alert. The
  same within a day raises them too, for an install with a case every few hours. They end with the first
  success, or once an admin takes the model or the tool off.
- **They catch what `Ready` can't.** vexplain asks each model and each MCP server regularly whether it answers, so one
  that doesn't isn't Ready, and that alert speaks. A tool can fail on every case all the same, as when its server
  answers and every page that it should fetch is refused.
- **Each series starts at 0,** for every configured model and tool. Prometheus doesn't see the increase that a series
  begins with, so the first failures would be missed.

## 9. The alerts

| | Alert | Fires when | Look at |
|---|---|---|---|
| **The picture is old** | `VexplainOutOfDate` | something of a cluster, or the fleet view's rows, has been out of date for 15 minutes | what its text names, with `kubectl get spokes -o wide` and the log of the hub's manager |
| | `VexplainHubBehind` | something has been left to judge, or to take up from triage, for an hour | the log of the hub's manager, which names what fails |
| | `VexplainVulnerabilitiesOld` | the known vulnerabilities are five days old | the feed in the status of the Collector `vulnerabilities`; then the log of the hub's manager, for answers that fail |
| **Configuration isn't in effect** | `VexplainNotReady` | an object hasn't been Ready for 15 minutes, or its last change wasn't picked up | the message of its `Ready` condition; for the kind `Playbook triage`, of the Playbook's `TriageValid` |
| **The picture has holes** | `VexplainNotJudged` | something has been an error for a day | on that cluster, `kubectl get rr -A`, for the reports that count an error; on the hub, once the fleet view has its label, `kubectl get results -l fleet.vexplain.bedag.ch/finding=none,fleet.vexplain.bedag.ch/cluster=<cluster>` |
| | `VexplainRecordRefused` | a record was refused; for a day | `status.refusals` of the Collector that the alert names, or the log of the hub's manager |
| **A verdict is overdue** | `VexplainVerdictOverdue` | a proposal has waited for three days | `kubectl get assessments` |
| **Something needs action now** | `VexplainActionNeeded` | more results are `Immediate` than the day before; for a day | `kubectl get results -l fleet.vexplain.bedag.ch/needs-action=Immediate`; whom to contact is in the workload's row of the fleet view |
| | `VexplainActionOverdue` | more have been `Immediate` for three days than the day before; for a day | the same |
| **The agent can't work** | `VexplainModelFailing` | within an hour or a day, a model failed ten times and never answered | the ModelConfig, and the log of `vexplain-agent` |
| | `VexplainToolFailing` | within an hour or a day, a tool failed three times and never worked | the MCPServer, and the errors in the ledger |

One of them, as it ships:

```yaml
# 10 minutes and then 5 make the 15: what the hub catches up within 5 minutes after an outage isn't told.
- alert: VexplainOutOfDate
  expr: |
    max by (cluster) (
      time() - max by (part, cluster, name) (
        max_over_time(vexplain_up_to_date_timestamp_seconds{part=~"collector|evidence|reports|rows"}[5m])
      )
      unless on (cluster, name) max by (cluster, name) (max_over_time(vexplain_ready{kind="Collector"}[10m])) == 0
    ) > 10 * 60
    unless on (cluster) max by (cluster) (max_over_time(vexplain_ready{kind="Spoke"}[10m])) == 0
  for: 5m
  labels:
    severity: warning
  annotations:
    summary: "vexplain's picture{{ with $labels.cluster }} of {{ . }}{{ end }} is out of date"
    runbook_url: https://github.com/bedag/vexplain/blob/main/docs/metrics.md#vexplainoutofdate
```

- **One problem, one alert.** Whatever gets old of one cluster is one alert, and its text names the parts. Where one
  thing explains another, only the cause is told:
  - a Spoke that isn't Ready, and not what gets old on its cluster;
  - a Collector that isn't Ready, and neither its silence nor the errors that its absence causes;
  - a Playbook that isn't Ready, and not that all its results are errors;
  - a ModelConfig or an MCPServer that isn't Ready, and not its failing calls.

  A Spoke or a Collector that goes back and forth is never away for the 15 minutes of its own alert, so there the alert
  about what is old speaks.

  The rules say it themselves, with `unless` and `and`, so nobody has to set up Alertmanager for it. Two causes still
  raise several alerts: a broken Rule, whose Playbooks aren't Ready either, and a hub API server that is down, without
  which every cluster gets old. Those alerts share their name, so Alertmanager can send them as one message.
- **They fire for as long as it is true,** but for the three that the table marks with a day. Whoever knows of a
  problem silences it in Alertmanager for a limited time, and whoever shuts a cluster down every night mutes its
  alerts there for those hours.
- **A restart of the hub doesn't start the days anew,** nor does it make old findings look new. A restarted hub has
  another pod name, and so new series for Prometheus. The rules put them together by vexplain's own labels, and bridge
  the minutes without them. A scrape that fails leaves such a gap too.
- **All have the severity `warning`,** and link to their section in the document for admins,
  `docs/metrics.md`.
- **A release gets them as a second file,** `monitoring.yaml`, beside its `install.yaml`. It also holds the
  ServiceMonitors and the scraper's account, which a release lacks today. All of them need the Prometheus Operator's
  kinds, without which `install.yaml` couldn't be applied. In a checkout, the lines stay commented out as they are.
- **An admin changes a limit in an overlay.** The `test` line makes the overlay fail once a release moves the rule,
  rather than patch another one:

  ```yaml
  # my-vexplain/kustomization.yaml: a verdict is overdue after a week
  resources:
  - https://github.com/bedag/vexplain/releases/download/<version>/install.yaml
  - https://github.com/bedag/vexplain/releases/download/<version>/monitoring.yaml
  patches:
  - target: {kind: PrometheusRule, name: vexplain-hub-alerts}
    patch: |-
      - op: test
        path: /spec/groups/0/rules/7/alert
        value: VexplainVerdictOverdue
      - op: replace
        path: /spec/groups/0/rules/7/expr
        value: >-
          time() - max by (playbook) (max_over_time(vexplain_verdict_awaited_since_timestamp_seconds[5m]))
          > 7 * 24 * 60 * 60
  ```

## 10. Who reports what

```mermaid
flowchart LR
  subgraph hub[The hub's cluster]
    M[Hub's manager]
    A[vexplain-agent]
    C[vexplain-mcp]
    S[Hub API server]
  end
  M -->|"results, what needs action, up to date,<br/>ready, verdicts awaited"| P[(Prometheus)]
  A -->|model requests, tokens| P
  C -->|tool calls| P
  S -->|the rows| P
  P -->|"vexplain's rules"| AM[Alertmanager]
```

- **The hub's manager reports everything about the fleet,** from its leader alone. A scrape reads only what the manager
  has in memory: the workers note their times and counts themselves, and the objects come from its cache. What isn't
  loaded yet is left out, and what is deleted takes its series with it.
- **`vexplain-agent` and `vexplain-mcp` each get a second port,** for metrics alone. Like the manager's, it speaks
  HTTPS and asks for the scraper's token, and a network policy opens it to namespaces labelled `metrics: enabled`.
  The port on which `vexplain-agent` takes cases stays open to the hub's manager alone.
- **The hub API server** serves `/metrics` already. It adds the time of its rows, and how many records they lack
  (`vexplain_rows_missing_records`). It also has some 2,000 series that any Kubernetes API server has. Its
  ServiceMonitor leaves those out **[call]**.
- **Nothing changes on the spokes.** Their managers and collectors can be scraped as before, for whoever looks for a
  cause. No alert needs them.
- **The size:** ten clusters with four collectors each and three playbooks of ten rules make about 700 series of
  vexplain's own. No label holds a vulnerability, an image, a workload, a namespace or an Investigation.

## 11. Approaches

**Who reports the numbers.**

| Approach | Trade-off | |
|---|---|---|
| Each part its own | Every call counts when it happens. The collectors do it already. Two more pods to scrape, one of which holds the model's key | **chosen by the owner** |
| The hub's manager everything, the agent's numbers from each finished run | One place, and no new port. A run that ends without a submission leaves no token count, so the use reads too low exactly when something is wrong | dropped |
| kube-state-metrics for which objects are Ready | No code. Every admin has to configure it for vexplain's kinds, and the feature is frozen | dropped |
| Counting by listing every result every few minutes | Little code. Long lists take long, and cost the hub API server its memory | dropped |

**How a part says that it is up to date.**

| Approach | Trade-off | |
|---|---|---|
| A time for each part, which its worker notes | One formula for all, which catches what hangs, what fails and what isn't heard. A few lines in each worker | **chosen** |
| The metrics of client-go's work queues | No code. They read 0 while the hub hears nothing, and forget a worker that hangs once its set starts again | dropped |
| The hub compares its copies with the cluster's records | Finds each record that is missing. A second reader of everything | dropped |
| The records of a cluster that the hub can't hear count as stale | No pass would rest on old copies. Tried on kind, where it worked. It changes what a heartbeat means | dropped by the owner |

**How "new" and "still open" are told.**

| Approach | Trade-off | |
|---|---|---|
| From the count, in Prometheus | A rollout doesn't restart it. It can't tell one finding from another | **chosen** |
| A time on each result | Exact for one result. Every rollout starts it anew | dropped |
| A series for each finding | Exact. As many series as findings, which is what vexplain had before V1 | dropped |

**When the alert about overdue findings fires.**

| Approach | Trade-off | |
|---|---|---|
| When more are overdue than the day before | A backlog is told once, and again only when it grows. Nobody is reminded of an old one | **chosen by the owner** |
| For as long as any is overdue | It reminds until all are fixed. With a backlog of weeks it never ends, and hides that more become overdue | dropped by the owner |

**How an outage raises no alert about findings.**

| Approach | Trade-off | |
|---|---|---|
| The hub leaves the count out | It knows which collectors each playbook reads, so this holds for every playbook, and the rules stay short. The curve has a gap | **chosen** |
| The rules name the collectors | No code. They would fit one playbook and one install | dropped |
| The count tells apart what is only assumed | The curve has no gap. A cluster that never had an exposure collector has only assumed urgencies, and would never raise an alert | dropped |

**Where the limits live.**

| Approach | Trade-off | |
|---|---|---|
| In the alert rules | Where admins look for them. An overlay names a rule by its place in the list | **chosen by the owner** |
| In vexplain's configuration | A named and checked field. A second place for what Prometheus has already | dropped |

## 12. What changes in vexplain

1. **The times** (`internal/controller/hub`): a work queue that remembers when it was last empty, for the copier, the
   engine and the three triage controllers, which controller-runtime lets bring a queue of their own. It was tried: 60
   lines, and the workers' loops stay as they are. The copier and the watch of the namespaces note when they last heard
   from their cluster, and the report builder each look that found nothing to write. The runtime of the operations
   stamps each answer with the time at which its database was built, beside the version that it keeps today. The
   registry of the clusters keeps a cluster's times while its workers are stopped.
2. **The counts:** the writer of the results already reads a subject's stored results at each run, so it knows them
   after it. At a playbook's first plan, the hub reads all its results once, which gives the counts after a restart.
   This read has to come first: today it waits behind the runs of all the playbook's subjects.
3. **What needs action:** whether a collector that a playbook reads is away, the catalog (`internal/catalog`) can say.
   It holds who delivers each type, and when each was last heard.
4. **The Collectors of every cluster:** the writer of the heartbeats reads them already. It also notes whether each is
   Ready, and how many of its records were refused. The copier counts those that the hub refuses.
5. **The hub's metrics:** a Prometheus collector on the manager's leader, which reads all of this and the manager's
   cache at each scrape.
6. **`vexplain-agent` and `vexplain-mcp`:** the endpoint, the recorder that exists, to which the runner also hands the
   ModelConfig's name, and the count of tool calls.
7. **The hub API server:** the two numbers of the rows, together with the fleet view.
8. **Rights:** the hub's manager also lists and watches MCPServers. `vexplain-agent` may create SubjectAccessReviews,
   with which its metrics check who scrapes.
9. **The install and the release:** the rules, the ServiceMonitors, the network policies and `monitoring.yaml`.
10. **`docs/metrics.md`,** for admins: every series, and for each alert what it means and what to do.

## 13. Testing

- **The rules, with promtool's unit tests,** as part of `make test`. The Makefile pins promtool as it pins kustomize. A
  restart of the hub in them always changes the pod's name. All eleven alerts are written and tried already: they pass 56
  such situations, and each of 54 deliberate mistakes in the rules is caught. The plan carries both.
- **The document:** a test checks that `docs/metrics.md` names every series and every alert.
- **The times:** a worker that hangs, a record that fails again and again, a refused list of evidence and of namespaces,
  a quiet cluster, a set that stops and starts again, a database that gets old, and answers that fail after an update.
- **The counts:** equal to the stored results after a run that creates, changes and deletes, after a restart, and once a
  playbook or a Spoke is gone. What needs action is missing during each kind of outage that section 6 lists, until all
  is judged again. It isn't missing for a cluster that never had the collector, and reads 0 for a playbook without an
  urgency.
- **On kind, with a Prometheus:** a plain install raises no alert, and without the right to read one cluster's evidence,
  `VexplainOutOfDate` fires for that cluster alone. In the end-to-end suite, a cluster's counts equal the hub's own
  Results of that cluster, by outcome, and the Spoke of a stopped cluster reads 0.

## 14. Left to the builder

- The number of the new port, and whether one ServiceMonitor selects several parts.
- How a stopped set leaves its last time, and how the engine's time stands still until it has loaded the hub's records.
- How the hub knows that everything has been judged again. A returned collector's subjects are queued a moment after its
  return, so an empty queue at that moment doesn't say it.
- The wording of the alerts' texts.

## 15. Sources

- Prometheus: [how many series a metric may have, and times rather than ages](https://prometheus.io/docs/practices/instrumentation/),
  [names](https://prometheus.io/docs/practices/naming/), [what to alert on](https://prometheus.io/docs/practices/alerting/).
- Kubernetes: [watch bookmarks](https://kubernetes.io/docs/reference/using-api/api-concepts/#watch-bookmarks).
- The alerts that Kubernetes users already know: [kubernetes-mixin](https://github.com/kubernetes-monitoring/kubernetes-mixin/blob/master/alerts/apps_alerts.libsonnet)
  alerts after 15 minutes when a controller hasn't picked up a change (`KubeDeploymentGenerationMismatch`), and
  [Prometheus' own](https://github.com/prometheus/prometheus/blob/main/documentation/prometheus-mixin/alerts.libsonnet)
  compares two times to see whether remote write is behind (`PrometheusRemoteWriteBehind`).
- How others count findings: [Gatekeeper](https://open-policy-agent.github.io/gatekeeper/website/docs/metrics/) has a
  total and no list, [Trivy Operator](https://aquasecurity.github.io/trivy-operator/latest/tutorials/integrations/metrics/)
  counts by image and severity and leaves the series for each vulnerability off, and [Red Hat's
  ACS](https://github.com/stackrox/stackrox/tree/master/central/metrics/custom) counts by labels that an admin lists.
- How others speak of one finding twice: [DefectDojo](https://docs.defectdojo.com/asset_modelling/os_hierarchy/os__sla_configuration/),
  when it is new and when it passes its deadline, which importing it again doesn't move.
- A gauge for each cluster's connection: Argo CD's `argocd_cluster_connection_status`, Karmada's `cluster_ready_state`.
- [kube-state-metrics](https://github.com/kubernetes/kube-state-metrics/blob/main/docs/metrics/extend/customresourcestate-metrics.md):
  its metrics of custom resources are frozen.
