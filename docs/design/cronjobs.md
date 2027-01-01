# vexplain: CronJobs are judged

- **Status:** approved by the owner on 2026-12-30. Statements marked **[call]** were the designer's proposals. The owner
  approved them with the design, so they stand, and they are the first candidates to revisit. Three corrections that came
  up while the build was planned, in sections 4 and 5, were approved the same day.
- **Part of:** the [architecture](architecture.md). It builds on the [data plane](data-plane.md) and the [collector
  API](collector-api.md), and changes neither's contract.
- **Covers:** how a CronJob gets results that stay between two runs, and what a collector may keep on a volume.
- **Decision:** [0053](../decisions/0053-a-collector-may-keep-a-file.md).
- **Names:** the samples use the names that come with the versions of the APIs, `v1beta1`, since that is built first.

## 1. In one paragraph

The sample playbook reports on Deployments, StatefulSets and DaemonSets, so nobody learns of a vulnerable image that
only a CronJob runs. One more line in the playbook changes that while a pod of the CronJob exists. Its pods go soon
after a run, though, and the image and its results would go with them. So the `workloads` collector keeps the last pod
of each CronJob in a small file on a volume, and makes its records from the cluster and that file. The `network-reach`
collector judges a CronJob by its pod template, and needs no file.

## 2. Goals and non-goals

**Goals**

- A CronJob has its results and its report from its first run until it is deleted.
- An update of vexplain, or a node that goes, changes nothing about that.
- The collector API and the hub stay as they are.

**Non-goals**

- A CronJob that never ran: nothing says which image its tag would give (section 7).
- Jobs without a CronJob, and bare Pods, in the sample playbook. The rule for them is the same: a workload counts for as
  long as its object exists.
- A mark in the report that a CronJob isn't running now.

## 3. The playbook

```yaml
report:
- {group: apps, kind: Deployment}
- {group: apps, kind: StatefulSet}
- {group: apps, kind: DaemonSet}
- {group: batch, kind: CronJob}        # new
```

The rules, the engine and the reports don't change. Presence and exposure know the kind already, and the pods of a
CronJob's Jobs count for the CronJob.

## 4. What the workloads collector keeps

A CronJob's object names its images by tag. Only a pod says which digest ran. So the collector keeps one pod for each
CronJob, cut down to the fields that it reads of any pod, in `/state/cronjobs.json`:

```json
{
  "version": 1,
  "runs": [{
    "cronJob": {"namespace": "team-a", "name": "backup", "uid": "6f1c..."},
    "platform": "linux/amd64",
    "pod": {
      "metadata": {"namespace": "team-a", "name": "backup-29384-x7k2p", "uid": "a41e...",
        "creationTimestamp": "2026-12-01T02:00:03Z", "labels": {"app": "backup", "job-name": "backup-29384"}},
      "spec": {"nodeName": "node-7", "containers": [{"name": "app", "image": "registry.example/team-a/backup:2.3"}]},
      "status": {"containerStatuses": [{"name": "app", "imageID": "registry.example/team-a/backup@sha256:9b2e..."}]}
    }
  }]
}
```

- **Which pod:** the newest whose every container has an image ID, whether its run succeeded or failed. A run that never
  gets that far replaces nothing.
- **Which pods count:** of a CronJob, this one and every other pod, but not those that ended and are older than it.
  Today every pod counts, and Kubernetes keeps the pods of the last three successful runs and of the last failed one by
  default. So an old image would keep its findings for three more runs after it was replaced, and for a monthly CronJob
  that is three months. For any other workload every pod counts, as today.
- **How it is used:** once the pod is gone from the cluster, or its status no longer has all its image IDs, as after a
  crash of its node, what was kept counts in its place. The collector builds presence from all of them as today. The
  scope, the owner attribution and the labels apply to it as to any pod. So the record is the same with the pod and
  without it, and no result and no date changes when it goes.
- **How long:** until a newer pod replaces it, or its CronJob is deleted. One of the same name with another UID is
  another CronJob. A suspended CronJob stays. The file has at most one pod for each CronJob, about 1 KiB each, so it
  needs no time limit.
- **The records never wait for the file.** It is written beside the stream, always with the newest state, and only when
  that differs. If they waited, a volume that hangs would stop presence for every workload of the cluster, while the
  stream's heartbeat went on and old passes stood. The collector writes a new file and renames it over the old one, so a
  crash never leaves half a file. A crash just before a write loses at most the newest run, whose pod is usually still
  there.
- **It is read once, when the collector starts** and before it serves. If that hangs, the collector doesn't become Ready,
  which shows.
- **The file is for CronJobs alone.** Another use gets a file of its own beside it, and another collector its own volume.
- **The file holds** names, labels, image references and digests. The labels are all of the pod's, since the scope can
  select by any of them. It holds no environment variables and no commands.

**The file is lost, empty or unreadable,** or has a `version` that the collector doesn't know, as after going back to an
older release: the collector says so in its log, starts with an empty one, and fills it from the pods in the cluster at
once and from every later run. A CronJob without a pod then has no results until its next run. Nothing else is lost, so
the volume needs no backup.

**The file can't be written,** or a write hasn't finished after a minute: the collector goes on from its memory, says so
in its log, and tries again at the next change.

**No volume is mounted** **[call]**: the same, and it says so once when it starts. A site without storage can leave the
volume out, and CronJobs without a pod then go at each restart of the collector.

## 5. The volume

```yaml
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: CollectorRuntimeConfig
metadata:
  name: workloads
spec:
  deploymentTemplate:
    spec:
      strategy: {type: Recreate}          # one pod can mount the claim, as for the vulnerabilities collector
      template:
        spec:
          securityContext: {fsGroup: 65532, fsGroupChangePolicy: OnRootMismatch}
          containers:
          - name: collector
            volumeMounts:
            - {name: state, mountPath: /state}
          volumes:
          - name: state
            persistentVolumeClaim: {claimName: vexplain-collector-workloads-state}
```

- **Every cluster gets one more claim,** `vexplain-collector-workloads-state`, of 1 GiB **[call]**. The file is far
  smaller, and many storage classes give no less. The spoke API server has a claim in the same namespace already, so a
  cluster needs nothing that it doesn't have.
- **A cluster without a default storage class has to name one for this claim too,** or leave the volume out. Otherwise
  the claim stays `Pending`, and `Recreate` has stopped the old pod by then. `workloads` doesn't come back, and past the
  grace nothing in that cluster that rests on presence can pass, of any workload.
- **Such a collector shows** in `kubectl get collectors` as not Ready, first `Progressing` and then `CollectorFailing`,
  and the claim's own events say why. After 15 minutes, the hub's alert `VexplainNotReady` names it.
- **The collector no longer uses the runtime config `default`,** since it names its own. A site that sets its node pool
  or a proxy in `default` sets it in `workloads` too.
- **An update of the collector has a gap** of the seconds that its pod takes to start, since the old pod stops first.
  The records stay during a gap, and count as out of date only after the Collector's grace, 5 minutes by default.
- **When a node dies,** its volume stays attached to it until the node is back, its Node object is deleted, or someone
  sets the taint `node.kubernetes.io/out-of-service`. Until then the collector doesn't start on another node, and past
  the grace what rests on presence can't pass. The spoke API server has the same problem today. The guide says so, and
  names the way out: take `runtimeConfigRef` out of the Collector `workloads`. It then uses the runtime config
  `default`, and starts on another node without its file. Taking only the volume out isn't enough: tried on kind, a
  Deployment that is still `Recreate` waits for the pod on the dead node to end, and starts none.
- **With volumes that are local to a node,** as on kind, the claim ties the collector to its node, and a drain keeps it
  away until the node takes pods again. The same way out helps.

## 6. Reachability: the pod template

`network-reach` builds a workload's exposure from its pods. Without a pod, a CronJob would have none, would count as
reached from outside ([0040](../decisions/0040-a-vulnerability-follows-ssvc.md)), and its known exploited findings whose
attack can be automated would read `Immediate` for that reason alone.

All that it reads of a pod is also in the CronJob's pod template: labels, service account, host network and host ports.
So it judges the template as one more pod, always, beside those that exist. Nothing is kept, and a changed template
counts at once.

- It reads CronJobs in the whole cluster, which needs `list` and `watch` on `cronjobs`. The operator's ceiling for
  collectors holds both already.
- Its cache keeps those fields of a CronJob and drops the rest, such as the environment variables of the template.
- A host port of a CronJob without a pod has no node yet, so its address is unknown. It counts as exposed all the same.
- A Service or a policy that selects a pod by a label that the Job controller adds, such as `job-name`, matches only
  while a pod exists.

## 7. Limits

- **A CronJob that never ran** has no results. Neither has one whose last pod was gone before this version came, until
  its next run.
- **They are counted,** since a missing finding reads as clean: the collector's new gauge
  `vexplain_cronjobs_without_image` says how many CronJobs in the scope have no known image, and its log names them. It
  goes by the namespaces of the scope: the collector doesn't read the template's labels, which the scope can also ask
  for **[call]**. The SDK's scope gets a method for that.
- **After the image of a CronJob changes,** the old image stays until a pod of the new one ran. Dropping it at once
  would leave the CronJob without findings, which reads as clean. An earlier run that is still going keeps its image
  until it ends.
- **A run that never gets all its images,** such as one whose sidecar can't be pulled, counts only while its pod
  exists. The run before it stays kept.
- **One pod is kept,** so a CronJob that runs on several platforms at once keeps the platform of the last pod.
- **A run that starts and is deleted within about a second,** or while the collector or its stream is down, can be
  missed. The run before it stays.
- **A first scan after the pod is gone** can't use the pod's pull secret. The logins that the admin gives the scanner
  still work. An image that was scanned stays scanned until something has every image scanned again, as the new names of
  the evidence types do in the same release. An image that needs the pod's pull secret then fails while no pod exists,
  and reads as not judged until the next run. Whether the scanner goes on using the pods' pull secrets is a decision of
  its own, which the plan of this build looks at again.

## 8. What people see

- **Teams** get a report for each CronJob in their namespace.
- **The start page** says in the description of "Immediate: vulnerabilities": "A fixed version (for a CronJob, after its
  next run), a Verdict (pass or skip) or a lower urgency removes it."
- **The guide says how to finish after a fix** without waiting for the next run:
  `kubectl create job --from=cronjob/<name> <name>-now`. It also says that this really runs the job, such as a backup, a
  cleanup or a mailing, with all its effects, and that waiting for the next run is fine.
- **The guide says how a suspended CronJob loses its findings:** by one run with a newer image, or when it is deleted.
- **The release note:** "CronJobs are judged from this release on. Their findings are new on the day of the update, the
  counts go up once, and each CronJob gets a report in its namespace. An enabled Investigation that repeats can pick up
  the new cases too, up to its `maxCases`. `VexplainActionNeeded` can tell of findings that were there before, and
  `VexplainNotJudged` of a CronJob whose image can't be scanned." The first steps of section 9 stand in it as well.
- **No alert's rule changes.**

## 9. The order of an update

These steps stand on `docs/upgrading.md`, which comes with the versions of the APIs. That page has an admin apply the
release's playbooks with the hub's update, so it says that the CronJob line waits for step 3.

1. In every cluster, before the update: name the storage class for the new claim where there is no default, or leave the
   volume out, and carry what the site sets in the runtime config `default` over to `workloads`.
2. The new collectors, in every cluster. Each `workloads` collector is Ready and its claim `Bound` before the next step.
   That holds for `network-reach` too: without it, a CronJob without a pod has no exposure (section 6).
3. Then the playbook's line on the hub, as a step of its own and not with the hub's update: the hub is updated first, and
   other clusters may follow at any time. The release note and the sample playbook say so. A cluster whose collector is
   older loses and regains the results of its CronJobs with their pods, each time with a new date.

## 10. Approaches

| Way | For | Against | |
|---|---|---|---|
| **A file on a volume** | the collector makes every record from the cluster and its file; no contract changes | one more claim in each cluster; `Recreate` | chosen |
| vexplain hands the collector its last records when a stream opens | no volume | what vexplain stored becomes the source of what it stores; two more fields in the collector API for good, and changes in the SDK, the conformance kit and the stream runtime | the owner turned it down |
| Memory alone | smallest | every update loses the CronJobs without a pod, a monthly one for up to a month | what is left without a volume |
| A ConfigMap | no volume | collectors only read today, and would get a right to write | dropped |
| Look up the template's tag in the registry, as [Trivy Operator](https://github.com/aquasecurity/trivy-operator) scans it | covers one that never ran; keeps nothing | says what the tag means now and not what ran, so an image that never ran could pass; the collector would need the registries and their secrets | dropped |
| The hub keeps the results | nothing in the collector | the image has no scan and no matching once no record names it, so the results would stand still | dropped |

**Precedents.** [Snyk's monitor](https://github.com/snyk/kubernetes-monitor) takes the digest from the pod and, as
its code reads, drops a CronJob only when the CronJob is deleted. The guide of Crossplane's Terraform provider recommends
a claim for its working directory, which a `DeploymentRuntimeConfig` mounts
([its guide](https://github.com/crossplane-contrib/provider-terraform/blob/main/docs/monolith/Troubleshooting.md)).

## 11. What was tried, and what the build tests

**Tried** on 2026-12-30, in a throwaway copy of the `workloads` collector with a fake cluster: the record is the same
with the pod, without the pod and its Job, and after a restart with the node gone too; a new image replaces the old one
once its pod is complete, and not before, also while the pods of older runs, a failed one among them, are still there; an
old pod that still runs counts; an unreadable file starts empty and fills again; a deleted CronJob goes.
What happens after a crash of the node, and with a newer run that never got all its images, was reasoned from the code
and not tried.

**Not tried:** a real cluster, the volume, and everything about `network-reach`.

**The build tests, on kind:**

- A CronJob with `ttlSecondsAfterFinished: 0`, and one with 60: results and dates stay over several runs.
- The default history limits and a new image: after one run, the results of the old image are gone, also with an older
  failed Job still there.
- A write of the file that never returns: the records go on.
- The node of the last pod is drained and removed. On kind the claim is local to its node, so the collector runs on
  another node than that pod.
- The collector restarts between two runs, with its volume and with an empty one.
- An update with a claim that can't be bound: what the Collector's status and the alerts say, and how it recovers once
  the class is named.
- `kubectl create job --from=cronjob/<name>`: its pods count for the CronJob.
- A CronJob with a known exploited finding and no pod isn't `Immediate`.
- A CronJob with a host port, or behind a Service, is exposed with a pod and without.

## 12. Size, and the documents that change

Two small pull requests: `workloads` with its volume, and `network-reach`. The playbook's line and the guide come with
the second.

- `docs/collectors.md`: both collectors, and in Packaging what a collector may keep:

  > **A collector may keep a small file of its own** on a volume that its runtime config mounts, for what the cluster no
  > longer shows. It makes all its records from the cluster and that file, and sends them all when a stream opens, as
  > any collector does. The records never wait for the file. The collector also starts with an empty volume, and fills it
  > again from the cluster: what is lost is only what the cluster no longer shows. Beside the pod's labels, which the
  > scope selects by, the file holds nothing that a record may not hold, so never the value of a Secret or of an
  > environment variable.

- `docs/design/architecture.md`, section 6: a row for the file, rebuilt from the cluster's pods as they run.
- `docs/design/data-plane.md`: the sample playbook in section 4, a workload without a pod in 6.5, and in 8.2 that this
  volume needs no backup either.
- The schema of presence says under `pods`, in the text that comes with the versions of the APIs, that finished pods
  count too. It gets: of a CronJob, a finished pod that is older than the last one with all its images doesn't count.
- `docs/upgrading.md`: section 9.
- `docs/metrics.md`: the gauge. `README.md`: the claim, under Development.
- `docs/design/casework-after-trial.md` says that the playbook doesn't report on CronJobs.
- `config/hub/part` and `config/spoke/part` list the collectors' parts by name: a hub without the `workloads` collector
  leaves out its runtime config and its claim.
