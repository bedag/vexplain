# Metrics

This guide is for the admin who lets a Prometheus scrape vexplain. The design, with the alerts and the reasons for
them, is in [metrics and alerts](design/metrics.md).

## Switching the scraping on

The install ships the objects that a Prometheus Operator needs, a ServiceMonitor for each thing to scrape, a
ServiceAccount for the scraper with its token in a Secret, and the right to read `/metrics`. They are off by default,
since their kinds come with the Prometheus Operator's CRDs. In a checkout, uncomment the lines marked `[PROMETHEUS]` in
the kustomization of each part's manager:

- the hub's, `config/hub/part/manager/kustomization.yaml`, which also scrapes `vexplain-agent` and `vexplain-mcp`;
- the spoke's, `config/spoke/part/manager/kustomization.yaml`.

Then apply the install as before.

A release does without the checkout: it carries `monitoring.yaml` beside `install.yaml`, with the same objects for every
part, and the alerts. Apply it after `install.yaml`, where the Prometheus Operator's CRDs are installed:

```sh
kubectl apply -f https://github.com/bedag/vexplain/releases/download/<version>/monitoring.yaml
```

The ClusterRoleBindings in it name the ClusterRole `vexplain-metrics-reader` of `install.yaml`. To change a limit of an
alert, see [Changing a limit](#changing-a-limit).

The pods of vexplain take scrapes from namespaces that carry the label `metrics: enabled`, and from no other. Label the
namespace of your Prometheus:

```sh
kubectl label namespace <prometheus-namespace> metrics=enabled
```

It also has to be allowed to find Services and pods in each of vexplain's namespaces, `vexplain-triage` too, and to
follow the namespaces that a ServiceMonitor names.

What the Prometheus then reaches:

| Pod | Port | How |
|---|---|---|
| the manager | `https` (8443) | HTTPS, with the token of the scraper's ServiceAccount |
| the hub API server | `https` (443) | HTTPS, with the same token; only series that begin with `vexplain_` are kept |
| `vexplain-agent` and `vexplain-mcp` | `metrics` (8444) | HTTPS, with the same token |
| a collector | 8081 | plain HTTP, without a token |

The token needs the right to `get` the non-resource URL `/metrics`, which the ClusterRole `vexplain-metrics-reader`
gives. A call without a token gets 401. The pods sign their certificates themselves, so the ServiceMonitors skip their
verification. Port 8443 of `vexplain-agent` and `vexplain-mcp`, where they take cases and calls, is not for Prometheus.

## The series

All names begin with `vexplain_`. No label holds a vulnerability, an image, a workload, a namespace, an Investigation,
or text that a model, a caller or a collector chose. A counter starts at 0 before its first event, and a series that is
missing means that its value is not known, where 0 means 0.

Add a row to this table for every series that vexplain gains: the name in backticks, what it counts, and its labels.

| Series | What it counts | Labels |
|---|---|---|
| `vexplain_llm_requests_total` | requests to a model endpoint | `name`, the ModelConfig; `model`; `outcome`: `ok`, `unauthorized` (HTTP 401 or 403), `timeout`, `error` |
| `vexplain_llm_tokens_total` | tokens that the endpoint reported | `name`; `model`; `kind`: `prompt` for the tokens read, `completion` for those written |
| `vexplain_llm_request_duration_seconds` | how long a request took, until the whole answer was read (histogram) | `name`; `model` |
| `vexplain_tool_calls_total` | calls of a tool, of `vexplain-mcp` and of the registered MCP servers | `name`, the MCPServer, empty for `vexplain-mcp`'s own; `tool`, for a forwarded tool its full name, such as `advisories__fetch`; `outcome`: `ok`, `refused` for a call that was itself wrong, `error` |
| `vexplain_collector_requests_total` | calls of a collector's API | `cluster`; `method`; `code` |
| `vexplain_scanner_scans_total` | scans of images | `cluster`; `result`: `Succeeded`, the reason of the failure, or `Error` for a scan that couldn't run |
| `vexplain_scanner_scan_duration_seconds` | how long a scan held its slot (histogram) | `cluster`; `result` |
| `vexplain_containers_without_digest` | containers in scope whose image has no digest | `cluster`; `reason`: `Unparsable`, `Pending` |
| `vexplain_cronjobs_without_image` | CronJobs in the namespaces in scope of which no image is known, so they have no findings: they never ran, or no run got as far as its images. The collector's log names them | `cluster` |
| `vexplain_up_to_date_timestamp_seconds` | when a part of the picture was last up to date: each part is in the table below | `part`: `collector`, `evidence`, `reports`, `rows`, `results`, `decisions`, `answers`; `cluster`; `name`, the collector |
| `vexplain_ready` | 1 for an object whose `Ready` condition is `True` and whose status speaks about its latest change, else 0: Spokes, Rules, Playbooks, ModelConfigs, MCPServers, and the Collectors of every cluster while the hub reads them (those of a cluster whose Spoke is not Ready have no series). A playbook's triage section has a series of its own, with the kind `Playbook triage`: 1 while its `TriageValid` is `True` for the playbook's latest change, else 0 | `kind`; `name`; `cluster`, the Spoke's name for a Spoke, the cluster of a Collector, else empty |
| `vexplain_records_refused_total` | records of a collector that its cluster's manager refused, or that the hub did not copy; a counter that only grows. The hub offers a refused record again every 10 minutes and counts it each time, so one record counts many times. What was refused before the hub knew the cluster does not show as an increase: the series appears with that sum, and an increase counts from a series' first value | `cluster`; `name`, the Collector |
| `vexplain_verdict_awaited_since_timestamp_seconds` | when the oldest proposal of a playbook that waits for a person's verdict was made; a playbook with none has no series | `playbook` |
| `vexplain_results` | the results that the hub holds, one for each finding and resource that a playbook judges; some have no report (a namespace that is gone or ending, a kind the cluster can't place, a report the cluster refused), so a cluster's total can exceed its reports' summaries. A playbook is told once the hub has read its stored results, so after a restart it is missing for a while rather than partly counted | `playbook`; `cluster`; `outcome`: `pass`, `fail`, `warn`, `error`, `skip`; `rule`, the rule that the result names, empty where none settled it |
| `vexplain_results_needing_action` | the results that carry the label `fleet.vexplain.bedag.ch/needs-action`, as `kubectl get results -l` finds them. A playbook whose rules give no urgency reads 0. A cluster has no series while its Spoke is not Ready, or while something there has yet to be judged again, as after an outage or while a collector is away | `playbook`; `cluster`; `urgency`: `Immediate`, `OutOfCycle` |
| `vexplain_rows_missing_records` | records of the hub's evidence whose rows the hub API server has yet to make. While its rows' file is not open, or not yet compared with the evidence, it is at least 1 | none |

The model's series come from `vexplain-agent`, and the tool calls from `vexplain-mcp`. A ModelConfig that has not asked
yet shows its requests at 0, and a tool that is allowed shows its calls at 0.

### Following the results

Each outcome without a rule is told for every playbook and cluster, also at 0, so a rate or a sum never meets a gap.
To follow the fleet over weeks, look at:

| To see | Look at |
|---|---|
| what is open, for people and the agent | `outcome="warn"` |
| what has a fix that nobody installed | the rule that says so, as `outcome="fail"` by `rule` |
| whether a rule hides more than it used to | `outcome="skip"`, by `rule` |
| what couldn't be judged | `outcome="error"` |
| what needs action now | `vexplain_results_needing_action`, `urgency="Immediate"` |

A missing series means that the hub can't tell, and 0 means that there is none. `vexplain_results` is missing for a
playbook that the hub hasn't read yet, and stays told while a cluster is out of reach. `vexplain_results_needing_action`
goes for that cluster, since findings that somebody passed count as open again then, and is back once everything there
has been judged. Whoever does without a collector for good deletes it, since no finding is told while it is away. A
single run of the hub that keeps failing, for any reason but a refused result, leaves something unjudged everywhere:
then `vexplain_results_needing_action` goes for every cluster until it succeeds, and so do the alerts that read it.

### When each part was last up to date

For each part, `vexplain_up_to_date_timestamp_seconds` says when it was last up to date, and somebody should look once
that is longer ago than the table says. A part that has nothing to do is up to date all the time.

| `part` | Up to date when | Look after | Labels |
|---|---|---|---|
| `collector` | the collector last gave a sign of life, as its heartbeat says. A time from before the hub's leader began is told as the start of the leader, so that a replica that waited as the standby does not tell days of age | 15 minutes | `cluster`; `name` |
| `evidence` | the hub had last heard from the cluster, of its evidence and of its Namespaces, by a list, a change or the bookmark that an API server sends every minute, and nothing of its evidence was left to copy, or waited for the heartbeat of its collector. A cluster whose list of its Namespaces is refused falls behind, though its records are copied | 15 minutes | `cluster` |
| `reports` | the hub had last written into a cluster's reports all that its results say, as of the start of that comparison, or had looked at them and found nothing to write while no change of the results waited. A report that the cluster refuses for good, as too large or invalid, or that waits for a namespace that is gone or ending, holds nothing up, while a write that fails otherwise, a list of the reports that fails and a list of the results that hangs hold the time | 15 minutes | `cluster` |
| `rows` | the hub API server's rows held every record of the hub's evidence: the time of the scrape while none waits, else when the record that has waited longest began to wait. It starts with the API server, and stands while the rows' file is not open | 15 minutes | none |
| `results` | no record was last left to index and no subject to judge. The part has no series until the hub has loaded its records | 1 hour | none |
| `decisions` | no Investigation, Assessment or Verdict was last left to take up. The part has no series until the triage controllers run | 1 hour | none |
| `answers` | the oldest database was built that an answer of the collector in use rests on, as the collector's feeds say, such as the vulnerability database. An answer about an image that runs nowhere any more is not in use. An answer from before vexplain kept this time counts from when it was given, until it is renewed. A collector without answers in use tells its current database, and one whose feeds don't say when they were built, as the triage collector's, has no series. The part has no series until the hub has loaded its records | 5 days | `cluster`, the hub's; `name`, the collector |

- **What hangs or fails holds the time.** A record, a run or a reconcile that hangs or fails again and again holds the
  time of its part, even when everything else goes through.
- **`evidence` and `reports` start when the hub first sees the Spoke,** also one that is never Ready, and stand while
  its workers are stopped, as while the Spoke is not Ready. A restart of the hub starts them anew.
- **`answers` tells two problems:** a database that no longer updates, and answers that fail to be renewed after an
  update. Five days is the age at which Grype itself refuses its database; vexplain's collector goes on with an older
  one, so that it also works without internet access. Look at the feed in the status of the Collector
  `vulnerabilities`, then at the log of the hub's manager for answers that fail.

## When an alert fires

The alerts are in the PrometheusRule `vexplain-hub-alerts`, which the hub's part ships. All have the severity
`warning`, and each links to its section here. The text of an alert names the cluster, the playbook or the object
that it is about. Where one cause explains another, only the cause is told: a Spoke or a Collector that isn't Ready
silences what gets old because of it, and a ModelConfig or an MCPServer that isn't Ready silences its failing calls.
The commands run against the hub, except where one says `--context <cluster>`: a Collector lives on its own cluster,
and its status, the refusals among it, is there. The log is that of the hub's manager:

```sh
kubectl logs -n vexplain-hub deployment/vexplain-hub-controller-manager
```

### VexplainOutOfDate

Something of a cluster, or of the fleet view's rows, has been out of date for 15 minutes: its collector, its evidence,
its reports or its rows. The text of the alert names the parts. The rows belong to no cluster: for them, look at
`vexplain_rows_missing_records` and at the log of the hub API server.

Look at the Spokes and the Collectors, then at the log of the hub's manager for what fails:

```sh
kubectl get spokes -o wide
kubectl --context <cluster> get collectors
```

A Spoke or a Collector that isn't Ready is told by [VexplainNotReady](#vexplainnotready) and not here, so a cluster
that is shut down alerts once. One that goes back and forth is told here, once something is old: look first at the
connection to the cluster, or at the collector's pod if the text names a collector. If they are fine, the part that the
text names is the one that hangs. The table above says what each part waits for.

If the evidence is out of date and the log says `Not copying a collector's records until the hub holds its heartbeat`,
the cluster holds records of the collector that the line names, and the hub has no heartbeat of it with what it
declares. Look whether that Collector exists:

```sh
kubectl --context <cluster> get collectors
kubectl get collectorheartbeats
```

- **The Collector is there:** the log says why its heartbeat isn't written, or the Collector's status why it declares
  nothing yet.
- **It is missing:** install it again, or delete the records, which are left over or were written by hand. The label
  `cluster.vexplain.bedag.ch/source` of the cluster's `spokeevidences` names their collector.

### VexplainHubBehind

The hub has left something to judge (`results`) or to take up from triage (`decisions`) for an hour. Findings may be
older than they should be.

Read the log of the hub's manager, which names the run, the record or the reconcile that fails. A fix of the cause
catches the hub up by itself.

### VexplainVulnerabilitiesOld

The vulnerabilities that vexplain knows are five days old. Either the Collector `vulnerabilities` doesn't update its
database, or its answers fail to be renewed after an update.

```sh
kubectl get collector vulnerabilities -o yaml
```

Look at `status.feeds` for the time that its database was built. If it is old, the collector's log says why its updates
fail:

```sh
kubectl logs -n vexplain-hub deployment/vexplain-collector-vulnerabilities
```

Either the collector doesn't reach its source, or the log says `database or disk is full`: an update puts the new
database next to the one in use, and the volume has no room for both. Enlarge the claim
`vexplain-collector-vulnerabilities-db` then. If its StorageClass can't, delete the claim and the collector's pod, and
apply the install again: the collector downloads its database anew.

If the database is new, the log of the hub's manager says which answers fail to be renewed.

An answer counts for five days from its last match. So some hours after the alert, each image whose match keeps failing
becomes an `error` that says why. Its known findings stay, and those that a rule or a Verdict had passed are open again.
Once a match succeeds, the image is judged by it again, though a Verdict can take some hours to count again. If only the
database is old, the images are matched on it again and keep their results, so this alert is the only sign.

### VexplainNotReady

An object hasn't been Ready for 15 minutes: a Spoke, a Rule, a Playbook, a ModelConfig, an MCPServer or a Collector. It
isn't in effect, or its last change wasn't picked up. The alert names its kind, its name and its cluster. It also fires
for a playbook's triage section that isn't valid, with the kind `Playbook triage`.

```sh
kubectl describe <kind> <name>
```

For a Collector, run it on its cluster: `kubectl --context <cluster> describe collector <name>`. A Collector whose
volume claim is `Pending` is first `Progressing`, and after 10 minutes `CollectorFailing`. For `workloads`,
`kubectl --context <cluster> describe pvc -n vexplain-system vexplain-collector-workloads-state` says why, often a
missing storage class.

The message of its `Ready` condition says why. A Playbook that isn't Ready judges nothing, and its findings are not on
the list of what needs action. A broken Rule makes the Playbooks that use it not Ready, so several alerts may come
from one Rule; fix the Rule first.

For the kind `Playbook triage`, run `kubectl describe playbook <name>` and read `TriageValid`. Its rules go on judging,
but the agent gets none of its cases.

### VexplainNotJudged

A playbook has had results that are errors for a day on one cluster, so something there can't be judged. The count in
the text is the fewest of the last half hour, so a short outage doesn't raise it.

On the cluster, the reports that count an error say why:

```sh
kubectl get resourcereports -A
kubectl get clusterresourcereports
```

On the hub, this lists the playbook's results on the cluster that are errors:

```sh
kubectl get results.fleet.vexplain.bedag.ch \
  -l fleet.vexplain.bedag.ch/playbook=<playbook>,fleet.vexplain.bedag.ch/cluster=<cluster> \
  -o jsonpath='{range .items[?(@.outcome=="error")]}{.metadata.name}{"\t"}{.message}{"\n"}{end}'
```

If the Playbook or a Rule it uses isn't Ready, that is the cause and [VexplainNotReady](#vexplainnotready) says so.

### VexplainRecordRefused

A record of a collector was refused by its cluster's manager, or the hub didn't copy it, and that happened within the
last day. Nothing about the record's subject is known until it is taken. The hub offers a refused record again every
10 minutes, so the alert goes on until the record is taken or stops being offered.

```sh
kubectl --context <cluster> get collector <name> -o jsonpath='{.status.refusals}'
```

`status.refusals` names the type and the reason. If it is empty, the log of the hub's manager does. A record that is
refused for good, as too large or invalid, is a fault of the collector that sends it.

### VexplainVerdictOverdue

A proposal of the agent has waited three days for a Verdict. It counts only once a person decides.

```sh
kubectl get assessments
kubectl get verdicts
```

The first shows which proposals wait, and the second how many Assessments each Verdict covers. Whoever triages for the
playbook gives the Verdict, or lets the alert wait. To change how long a proposal may wait, see
[Changing a limit](#changing-a-limit).

### VexplainActionNeeded

More results of a playbook on a cluster are `Immediate` than a day ago, and they have been so for half an hour. These
are the findings that can't wait for the next regular update.

```sh
kubectl get results.fleet.vexplain.bedag.ch \
  -l fleet.vexplain.bedag.ch/needs-action=Immediate,fleet.vexplain.bedag.ch/cluster=<cluster>
```

Whom to contact is in the workload's row of the fleet view. The alert fires again only when there are more than the
day before, so one that stays open does not repeat it.

### VexplainActionOverdue

More results have been `Immediate` for three days than the day before: findings that needed action and that nobody
dealt with. Look at the same list as for [VexplainActionNeeded](#vexplainactionneeded). The alert tells a backlog
once, and again when it grows.

### VexplainModelFailing

Within an hour or a day, a model failed ten times and never answered. The runner asks up to three times for each
request, so ten failures are several cases.

```sh
kubectl describe modelconfig <name>
kubectl logs -n vexplain-triage deployment/vexplain-agent
```

The metric `vexplain_llm_requests_total` says how they failed: `unauthorized` is a key that the endpoint refuses,
`timeout` an endpoint that is slow or out of reach, `error` anything else. The log of `vexplain-agent` has the detail.
While the ModelConfig isn't Ready, [VexplainNotReady](#vexplainnotready) speaks instead.

### VexplainToolFailing

Within an hour or a day, a tool failed three times and never worked. The agent goes on without it.

```sh
kubectl describe mcpserver <name>
```

Each error is in the ledger of the run that called the tool, as `kubectl get ledgerentries.fleet.vexplain.bedag.ch`
shows; [triage](triage.md) says how to find a run's entries. The alert names the MCPServer and the tool. For
`vexplain-mcp`'s own tools it has no `name`, and the errors are in the log of `vexplain-mcp`.

## Recorded series

The rules record three series for their alerts, and the alerts read them rather than the raw series. They are
there for you to chart too, and they carry the labels `playbook` and `cluster`:

- `playbook_cluster:vexplain_results:errors`: the fewest results that were errors in the last half hour, left out
  while the count of what needs action is left out, since an outage turns every image into an error.
- `playbook_cluster:vexplain_results_needing_action:immediate`: the `Immediate` results, as the fewest of half an hour
  and then the most of an hour, so that a rollout is no peak.
- `playbook_cluster:vexplain_results_needing_action:overdue`: the `Immediate` results that have been there for three
  days.

## Changing a limit

An alert's limit is in its `expr`. The rules are a list, and an overlay of Kustomize names a rule by its place in it,
so the patch first tests that the place holds the alert that you mean: after a release that moves the rule, the
overlay then fails, where it would otherwise change another rule. The example makes a verdict overdue after a week,
where the rule is at index 7:

```yaml
# my-vexplain/kustomization.yaml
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

The index counts the recording rules too. To find it for the version that you use, build the file and count from 0:

```sh
kubectl kustomize my-vexplain | grep -E '^ +(- )?(alert|record):'
```

## Silencing a known problem

Silence the alert in Alertmanager for a limited time, matching `alertname` and the label that names what is known: the
`cluster`, the `playbook` or the `name`. The alert comes back when the silence ends, so end it when the problem is
fixed, or set it as long as the fix will take.

## A cluster that is shut down every night

Its Spoke isn't Ready while it is off, and [VexplainNotReady](#vexplainnotready) fires after 15 minutes. Mute the
alerts of that `cluster` in Alertmanager for those hours, with a recurring mute timing for the route that sends them.
Only VexplainOutOfDate is held back by the Spoke that isn't Ready. VexplainNotJudged and the two Action alerts go
quiet because the hub leaves out the count of what needs action while the Spoke isn't Ready. A night refuses no
records, and the Collectors' series go with their stopped workers. So the mute only needs to cover `VexplainNotReady`.

## Where did a finding go?

A finding goes when its image is replaced. It can also go while the image still runs, since the vulnerability data
changed: it is no longer listed, or it has another ID now, with another severity. Then the hub's log has a line for
it. Search for its ID:

```sh
kubectl logs -n vexplain-hub deployment/vexplain-hub-controller-manager | grep "no longer reported" | grep CVE-2026-1234
```

- `finding` and `properties` say what it was. `newForSameKey` says what came in the same run and shares a part of its
  key: another vulnerability in the same package, or the same vulnerability under a new package ID. If it is empty,
  the hub found nothing like that.
- If a finding has several lines close together, read the first. A run that failed writes its lines again, and by then
  what was new can be stored already.
- `subject` names the image by its digest. On the workload's cluster, this shows the digests that its pods run:

  ```sh
  kubectl get pods -n <namespace> \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status..imageID}{"\n"}{end}'
  ```

- A line that starts with "More findings no longer reported" counts those that the log doesn't name: it names at most
  20 for each image and run. So where the search finds nothing, look for such a line with the image's digest.
- The log starts with the hub's pod. Look for older lines where your cluster's logs are kept.

Without the CVE's ID, the same command shows why a count fell although nobody patched.

## What the counts can't say

- **A missing series is not 0.** It means that the hub can't tell, and an alert that reads it stays quiet rather than
  guess.
- **A cluster's total can be larger than its reports' summaries,** since results without a report are counted too: a
  namespace that is gone or ending, a kind that the cluster can't place, a report that the cluster refused.
- **One run of the hub that keeps failing removes `vexplain_results_needing_action` for every cluster** until it
  succeeds, and the alerts that read it go quiet. So a quiet `VexplainActionNeeded` is not proof that nothing needs
  action: check [VexplainHubBehind](#vexplainhubbehind) too.
- **A cluster that can't be reached,** or one whose Spoke isn't Ready, has no count of what needs action. Findings
  that somebody passed count as open again after it, and the count comes back once all are judged again.
- **The count of what needs action stays while the scanner is away,** unless a rule of the playbook reads the scanner's
  evidence. After about five days without it, every image is an `error`, and what a rule or a Verdict had passed is open
  again. Where a rule rates such a finding `Immediate`, it counts, and `VexplainActionNeeded` can fire though nothing is
  new. `VexplainNotJudged` follows about a day later. It all ends by itself once the scanner is back and the images are
  matched again, though a Verdict can take some hours to count again. `VexplainNotReady` has told of the scanner long
  before, unless its Collector was deleted.
- **The alerts judge the hub's picture, not the cluster.** A cluster that is down tells nothing about its findings.
- **A restart of the hub** doesn't start the days of an alert anew, but the series of the metrics have a new pod name;
  chart them by `cluster`, `playbook` and `name`.
