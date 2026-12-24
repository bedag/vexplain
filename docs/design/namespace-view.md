# vexplain: the view for namespace users

- **Status:** approved by the owner on 2026-12-23, with its [plan](../plans/2026-12-23-namespace-view.md). It was
  re-cut on 2026-12-22 to the changes that the owner approved in that day's joint review on kind, and tried there with
  the draft's samples. It comes from a draft of the same day that gave teams the SOC's dashboards on the hub; that part
  is parked (section 8). Statements marked **[call]** were the designer's; two were settled with the plan: a report's
  name stays the first column (section 5.2), and a report that can't hold its rows keeps their step (section 5.1).
- **Part of:** the [architecture](architecture.md); it builds on the [data plane](data-plane.md), whose section 7.1
  holds a report's label and columns, and on [what needs action now](needs-action.md). The SOC's side is
  [the SOC's dashboards](dashboards.md).
- **Covers:** how a person who owns workloads in some namespaces finds what vexplain found about them and what needs
  action, the label and the columns that let a report say so, and the label on the hub's results that lets the SOC
  narrow its dashboards by namespace.
- **Decisions:** [0044](../decisions/0044-teams-read-their-reports.md) and
  [0045](../decisions/0045-results-carry-their-namespace.md).

## 1. In one paragraph

A team reads what vexplain found about its resources in their reports, with kubectl, one cluster at a time: a
`ResourceReport` lies in the namespace of each resource on its own cluster, and whoever may `view` the namespace reads
it, also while the hub is down. Two additions let a report say whether it needs action without being opened. The label
`cluster.vexplain.bedag.ch/urgency` holds the most urgent step among its findings, so that
`kubectl get resourcereports -l 'cluster.vexplain.bedag.ch/urgency in (Immediate,OutOfCycle)'` lists the reports of a
namespace that need action. The spoke's API server shows a report's resource, its step and its counts as columns, in
words that a developer knows. Teams get no new right and nothing on the hub. The hub's results carry their namespace as
a label, so that the SOC's dashboards narrow by namespace on the hub. One view of a team's namespaces across clusters,
on the hub, is parked until teams ask for it.

## 2. Goals, non-goals, anti-goals

**Goals**

- A team finds what needs action in its namespaces, and why, with the rights and the tools that it has.
- A report says, without being opened, how soon it needs somebody, and how many of its checks failed, are open or
  couldn't run.
- The SOC narrows its dashboards by namespace on the hub.

**Non-goals**

- One view of a team's namespaces on all its clusters (section 8).
- Dashboards for teams: Grafana doesn't read the reports (section 6).
- The fleet's evidence for teams, such as the packages of their images.
- Telling a team about what needs action, by alerts or messages.

**Anti-goals** (failure even if it works)

- A team that sees findings in a namespace that it may not view.
- A label that says less than its report, such as one that misses an urgent finding because the report left its row
  out.
- A report that reads as fine while vexplain couldn't check it.

## 3. What a team has today, and what it lacks

**Today** ([data plane](data-plane.md), section 7.1): the hub writes one report per resource, in the resource's
namespace on its cluster, with every result of every playbook about it, passes included. A row carries the finding's
fields and the rule's properties, `urgency` and `urgencyRule` among them, and the report's `summary` counts every
result. A ClusterRole aggregates into `view`, so whoever may view a namespace reads its reports
([0010](../decisions/0010-one-report-per-resource.md)). A report is found by its resource, with field selectors on
`scope.kind` and `scope.name`. Admins and the SOC read the `ClusterResourceReport`s of cluster-scoped resources.

**What it lacks:** `kubectl get resourcereports` shows each report's name and age, and nothing else. Whether a report
needs action lies in its rows, and a report is one object: a list selects whole objects by their labels and fields,
and no server filters the rows inside one. So a team opens every report to find out.

## 4. What a team does

A member of the team, with a kubeconfig for each cluster where the team runs (the names are invented):

```console
$ kubectl get resourcereports -n team-a
NAME                          KIND          RESOURCE   URGENCY     FAILED   OPEN   NOT CHECKED   AGE
cronjob-backup-3c9e0b1f2a     CronJob       backup     Scheduled   1        0      0             12d
deployment-shop-821af51496    Deployment    shop       Immediate   4        2      0             12d
statefulset-db-0f4c9a7d2e     StatefulSet   db                     0        0      0             12d

$ kubectl get resourcereports -n team-a -l 'cluster.vexplain.bedag.ch/urgency in (Immediate,OutOfCycle)'
NAME                         KIND         RESOURCE   URGENCY     FAILED   OPEN   NOT CHECKED   AGE
deployment-shop-821af51496   Deployment   shop       Immediate   4        2      0             12d
```

- **What needs action** is the label selector above; `-l cluster.vexplain.bedag.ch/urgency` lists every report that has
  a step, and `-l '!cluster.vexplain.bedag.ch/urgency'` those that have none.
- **An empty list alone isn't an all-clear:** a report whose checks couldn't run may have no step, as while a playbook
  isn't Ready or when an image couldn't be scanned. Look at NOT CHECKED and OPEN in the whole list too.
- **Why** lies in the report's rows: `kubectl get resourcereport -n team-a deployment-shop-821af51496 -o yaml`, or its
  rows that need action alone:

  ```console
  $ kubectl get resourcereport -n team-a deployment-shop-821af51496 \
      -o jsonpath='{range .results[?(@.properties.urgencyRule)]}{.properties.vulnerabilityID}{"\t"}{.result}{"\t"}{.message}{"\n"}{end}'
  CVE-2026-1111	warn	CVE-2026-1111 is known to be exploited
  ```

- **`-o wide`** adds the checks that passed and those that didn't apply.
- **One cluster at a time:** `kubectl --context cluster-b get resourcereports -n team-a -l …` asks the next. A team on
  three clusters asks three times.

## 5. A report says how urgent it is

The data plane's section 7.1 states the rules; this section gives their reasons.

### 5.1 The label

**`cluster.vexplain.bedag.ch/urgency` holds the most urgent step among the report's results that are neither pass nor
skip** **[call]**: `Immediate`, `OutOfCycle`, `Scheduled` or `Defer`, the steps of SSVC that a rule gives a finding
([0039](../decisions/0039-a-rule-says-how-soon-to-act.md), [0040](../decisions/0040-a-vulnerability-follows-ssvc.md)).
A report without such a step carries no label.

- **It counts every result, as the `summary` does,** also those whose rows the report leaves out past its 10,000 rows
  or 8 MiB. A report cut short keeps its most cautious rows first, so an urgent failure is left out only behind 10,000
  others; the label still names its step.
- **What needs action is `urgency in (Immediate,OutOfCycle)`:** a report carries one of these steps exactly when one of
  its results needs action by the rule of [0041](../decisions/0041-one-label-for-what-needs-action.md), the rule that
  sets the hub's `fleet.vexplain.bedag.ch/needs-action`. So a team's list and the SOC's agree for every resource that
  has a report. One that can't be placed and had no report before, or whose namespace is gone, has none.
- **Four steps, not a yes or no,** so that the label says what its name says, and a team also finds what can wait for
  its next regular update.
- **Named `urgency`,** as a row's property, the hub's results and 0039 name it; not "priority", which names the order
  of rules ([0007](../decisions/0007-rule-order-and-priority.md)).
- **In the spoke's group,** `cluster.vexplain.bedag.ch/`, as `cluster.vexplain.bedag.ch/source` on records: the label
  is part of the report's API, which the spoke serves.
- **The hub's report builder sets it** as it builds a report from the hub's results, and compares it as it compares the
  rows: a report whose step changed is written again. A step that vexplain doesn't know counts as none, as the engine
  ranks it.
- **A report that can't hold its rows keeps their step** **[call]**: one that holds one error row in place of its
  rows, since the spoke refused it or its resource can't be placed, carries the most urgent step of the results that
  it stands for, though its summary counts the error row alone. A team that lists by urgency still finds the resource,
  as the SOC finds its results on the hub, and its NOT CHECKED says that the rows couldn't be shown. Counting the error
  row alone would hide a resource that needs action behind a refusal.
- **The spoke's server doesn't check it** **[call]**: it can't recount a report whose rows were cut, and the hub is the
  reports' one writer.
- **It costs** a label for each report, in the spoke's store and its index of labels.

### 5.2 The columns

**The spoke's API server shows these columns after a report's name** **[call]**, for `ResourceReport` and
`ClusterResourceReport` alike. Each column carries a description in the table that the server answers, which kubectl
doesn't print but another client may show:

| Column | Shows | Its description |
|---|---|---|
| KIND | `scope.kind` | The kind of the resource that the report is about. |
| RESOURCE | `scope.name` | The name of the resource that the report is about. |
| URGENCY | the label; empty without it | How soon the most urgent finding that failed, is open or couldn't be checked asks somebody to act. |
| FAILED | `summary.fail` | The checks that failed. |
| OPEN | `summary.warn` | The checks that no rule settled yet, which the security team looks at. |
| NOT CHECKED | `summary.error` | The checks that couldn't run, such as without the evidence they need. |
| AGE | `metadata.creationTimestamp` | How long ago the report was first written. |
| PASSED, with `-o wide` | `summary.pass` | The checks that passed. |
| SKIPPED, with `-o wide` | `summary.skip` | The checks that didn't apply. |

- **Words that a developer knows,** as the owner asked. A report's rows keep OpenReports' words, `fail`, `warn` and
  `error`, since a report follows OpenReports' shape, and Kyverno's PolicyReports print them so in their tables: PASS,
  FAIL, WARN, ERROR, SKIP. Here `warn` is OPEN, a finding that no rule settled yet, and `error` is NOT CHECKED, a check
  that couldn't run.
- **The counts come from the summary,** so they count every result, rows cut or not.
- **PASSED and SKIPPED only with `-o wide`:** they show what was checked, and a team looks for what wasn't fine.
  kubectl leaves out a column whose priority isn't 0 unless asked for `-o wide`, as Trivy Operator's
  VulnerabilityReports leave out their counts by severity, and OpenReports' Reports the resource.
- **AGE is when the hub first wrote the report,** as every kind's AGE says; when each result last changed is its row's
  `timestamp`.
- **The report's name comes first** **[call]**, as in every table of vexplain's servers and in Kyverno's, though KIND
  and RESOURCE say the same in words. Moving it to `-o wide`, as Kubernetes' table of events does, would shorten each
  line, and needs the tables of vexplain's servers to show a name elsewhere than first, which none of them does yet.

## 6. Why the reports

The owner, in the joint review: "We should much rather use the resources already available."

- **They hold what a team needs about its resources:** every result with its properties and step, on the clusters
  where the team works, readable with the `view` that it holds. Nothing new is granted or run, and they stay readable
  while the hub is down.
- **Kyverno's and Trivy Operator's reports are read so,** with kubectl, namespace by namespace and cluster by cluster,
  with counts in their tables.
- **Grafana doesn't read them** **[call]**: it would need the API of every cluster and a token that each accepts, such
  as RoleBindings for Grafana's prefixed groups on every cluster, or Grafana holding a person's kubectl identity; a data
  source per cluster; and whole reports in a panel, up to 8 MiB each, under the same bound on lists as the hub's.
- **What it costs:** a team asks each of its clusters; it gets the reports by their step, and no list of findings across
  its reports; and it can't look up the fleet's evidence, such as which of its images hold a package.

## 7. The SOC's namespace dropdown: every result carries its namespace

**`fleet.vexplain.bedag.ch/namespace` is a label of every Result whose resource has a namespace**
([0045](../decisions/0045-results-carry-their-namespace.md)), derived from the result's fields like the labels of
[0031](../decisions/0031-labels-that-find-results.md), and refused when it disagrees with them. The SOC's dashboards
narrow a page by it ([the SOC's dashboards](dashboards.md), section 3): the hub narrows a list before its bound counts,
so a namespace's page answers where the fleet's list would be refused. Teams don't read the hub's results; the label
is the SOC's.

- **A namespace's name is always a label value;** a resource whose namespace isn't one gets no label, rather than a
  result that can't be written.
- **One value of a label drives the store's read,** so a namespace's results come from the store's index.
- **A result about a cluster-scoped resource has none,** so the dropdown's All shows it, and a namespace doesn't.
- **It costs** a label row for each result, about 470 bytes with its index: about 47 MB per 100,000 results. Before v1
  an install starts fresh, so the label costs no rewrite of its own.

## 8. Parked: one view of a team's namespaces across clusters

The draft of 2026-12-22 built such a view and tried it on kind; the owner parked it until teams ask for one view across
clusters. A design that takes it up again starts from what the draft found:

- **The shape:** a read-only, cluster-scoped `FleetNamespace` for each namespace name of the fleet, stored nowhere, with
  addresses below it for the namespace's results and rows, such as `fleetnamespaces/team-a/results`, as Kueue's
  visibility API serves a queue's pending workloads below the queue.
- **The right:** `get` on those addresses narrowed to the namespace's name, in a ClusterRole of the team's, which the
  kube-apiserver checks before the hub sees the request, as it checks `pods/log` by name. RBAC can't grant one namespace
  on a list of a cluster-scoped kind: it doesn't read a list's selectors, which reach the authorizer since Kubernetes
  1.34 but only for webhook, CEL and node authorizers.
- **What it assumes:** namespace sameness, a name being one namespace with one owner on every cluster, as SIG
  Multicluster's position statement and GKE's fleets have it.
- **What it must not do:** let `list results` mean a person's namespaces, since `vexplain-mcp` asks whether a person may
  `list results` and then reads with its own account.
- **What it needs besides:** a type's own row taking `list evidencerows`, since it counts the whole fleet; rows at a
  namespace's address that don't count the workloads of other namespaces; Grafana asking a person's own rules with a
  `SelfSubjectRulesReview` for their namespaces, about 1 ms, where a list filtered by rights took 13 s at 3,000
  namespaces on a test API server; and in Grafana OSS an organization for the teams, since any Viewer may query every
  data source of their organization.
- **A limit that it would bring:** a presence record names every reference to an image's digest on a cluster, so two
  teams that run one digest under two names would see each other's name and tag.

The draft's code and samples stay in its branch's history.

## 9. Approaches

| Approach | For | Against | Decision |
|---|---|---|---|
| **Teams read their reports with kubectl, which say their step in a label and their counts in columns** | no new right, kind or door; readable while the hub is down; as Kyverno's and Trivy Operator's reports are read | a cluster at a time; no fleet evidence for teams | **taken** |
| The SOC's dashboards cut to a team's namespaces on the hub, `FleetNamespace` | one view of all clusters, the SOC's panels | a kind, rights on the hub, namespace sameness, a Grafana organization for teams | parked (section 8) |
| Grafana reads the reports | dashboards for teams | the API and a token on every cluster, a data source per cluster, whole reports in each panel | out |
| A label that says yes or no, such as `needs-action: "true"` | the list by one value | says less than its name; nothing for what can wait | out |
| The label named `priority` | a common word | vexplain's priority is the order of rules | out |
| Rows filtered by the spoke's server | only the urgent rows | no Kubernetes list filters inside an object | out |
| Counts as labels, such as `fail: "4"` | selectable | a label per count; a selector can't compare numbers | out |
| Columns in OpenReports' words, as Kyverno's | the rows' words | words that teams don't know, as the owner said | out |

## 10. What changes in vexplain

- **`api/cluster/v1alpha1`:** the label's key, `LabelUrgency`.
- **The report builder:** the step over all of a report's results, the label on every report that it writes, the step
  of the results on a report that holds an error row in their place, and the label in what it compares.
- **The spoke API server:** the columns of `resourcereports` and `clusterresourcereports`.
- **`api/fleet/v1alpha1`:** the label `fleet.vexplain.bedag.ch/namespace` in `Result.DerivedLabels` (0045).
- **The data plane's design:** the label and the columns in section 7.1, the namespace among a Result's labels in
  section 6.2.
- **The README:** its lines on reading reports get the label and the columns, and its lines on reading results the
  namespace label.
- **Nothing on the hub's API, and no role,** for teams.

## 11. Testing

- **The label:** the step over all results, also those whose rows the report leaves out; a pass and a skip count
  nothing; a step that vexplain doesn't know counts as none; no label without a step; the label written with a new
  report, written again when it is missing or stale, and removed when the last urgent result goes; on a report that
  the spoke refuses, or whose resource can't be placed, the step of the results that it stands for; the report's other
  labels kept.
- **The columns:** their names, order and priorities, and their cells with and without the label.
- **The namespace label:** derived for a namespaced resource, absent for a cluster-scoped one, refused when it disagrees.

**Tried on kind** (the draft's samples, with a mock fleet shaped like a real one): the cluster runs a spoke API server
beside the hub's, and the hub's report builder wrote one cluster's reports into it from the mock fleet's results, as
the hub's manager would through that cluster's Spoke. Two people of two teams signed in at the identity provider and
read their namespaces' reports with kubectl and their own tokens, through the `view` that a RoleBinding in each
namespace gives their group:

- Each read their own namespaces, and was refused the other team's, every namespace at once, the
  `ClusterResourceReport`s and the hub's results.
- The columns, and PASSED and SKIPPED with `-o wide`, show as section 4 has them; a namespace's reports list in 0.1 s,
  with the selector or without.
- Every report's label was the most urgent step of its rows that aren't pass or skip, and the reports that
  `urgency in (Immediate,OutOfCycle)` lists were exactly the resources with a result that the hub labels
  `needs-action`.
- The most urgent rows were open ones, `warn`: the guard for a vulnerability that is known to be exploited holds it
  open for the triage plane, with the step `Immediate`.

## 12. Left open

- One view across clusters for teams, once they ask for it (section 8).
- How a team learns what needs action without looking, such as by alerts for teams.
- A helper that asks all of a team's clusters at once, such as a kubectl plugin; nobody has asked for one.

## 13. Sources

- Kyverno's PolicyReport, its columns:
  https://github.com/kyverno/kyverno/blob/main/config/crds/policyreport/wgpolicyk8s.io_policyreports.yaml
- OpenReports' Report, its columns: https://github.com/openreports/reports-api/blob/main/config/crd/openreports.io_reports.yaml
- Trivy Operator's VulnerabilityReport, its columns:
  https://github.com/aquasecurity/trivy-operator/blob/main/deploy/helm/crds/aquasecurity.github.io_vulnerabilityreports.yaml
- kubectl's table printer, which leaves out a column whose priority isn't 0 without `-o wide`:
  https://github.com/kubernetes/cli-runtime/blob/master/pkg/printers/tableprinter.go
- Set-based label selectors: https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/
- SSVC's steps for whoever applies patches: https://certcc.github.io/SSVC/howto/deployer_tree/#deployer-decision-outcomes
- For the parked view: SIG Multicluster's namespace sameness,
  https://github.com/kubernetes/community/blob/master/sig-multicluster/namespace-sameness-position-statement.md ;
  GKE's fleet team management, https://docs.cloud.google.com/kubernetes-engine/fleet-management/docs/team-management ;
  Kueue's visibility API,
  https://kueue.sigs.k8s.io/docs/tasks/manage/monitor_pending_workloads/pending_workloads_on_demand/ ; KEP-4601,
  https://github.com/kubernetes/enhancements/tree/master/keps/sig-auth/4601-authorize-with-selectors ;
  SelfSubjectRulesReview, https://kubernetes.io/docs/reference/access-authn-authz/authorization/ ; Grafana's data
  source permissions, https://grafana.com/docs/grafana/latest/administration/data-source-management/
