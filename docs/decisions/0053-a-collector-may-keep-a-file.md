# 0053 A collector may keep a small file, and makes its records from the cluster and that file

- **Status:** Proposed on 2026-12-30. The owner chose the file on a volume that day, and hasn't approved the design yet.
- **Design:** [CronJobs are judged](../design/cronjobs.md).

## Context

A CronJob's object names its images by tag, and only a pod says which digest ran. The pods go soon after a run. A
collector sends its whole state whenever a stream opens, and vexplain deletes what it leaves out, so a CronJob without a
pod would lose its results: at once, or at the collector's next restart if it only remembered the pod.

The spoke's store holds the last record. Handing it back to the collector would make what vexplain stored the source of
what it stores, while the [architecture](../design/architecture.md) has the store rebuilt from the collectors.

## Decision

- **The `workloads` collector keeps the last pod of each CronJob in a small file on a volume.** It makes its records
  from the cluster and that file.
- **Of a CronJob's pods, the newest that has its images counts, and those that haven't ended.** Its other ended pods,
  which Kubernetes keeps for some runs, no longer do, so a replaced image goes with the first run of the new one.
- **Any collector may do so,** for what the cluster no longer shows. It sends all its records when a stream opens, as
  every collector does, and it also starts with an empty volume and fills it again from the cluster.
- **The records never wait for the file.** A volume that hangs must not stop a stream whose heartbeat goes on.
- **The file holds nothing that a record may not hold,** so never the value of a Secret or of an environment variable.
- **The volume comes from the `CollectorRuntimeConfig`,** as the vulnerability database's does. The collector API and
  vexplain don't know of it.
- **A workload counts for as long as its object exists.** For a CronJob that is from its first run until it is deleted.

## Consequences

- Every cluster has one more volume claim. It needs no backup.
- A claim that can't be bound keeps the `workloads` collector away, and with it everything in that cluster that rests on
  presence. So a cluster without a default storage class names one before the update.
- If the volume is lost, a CronJob without a pod has no results until its next run. Everything else comes back at once.
- The `workloads` collector is replaced by stopping the old pod first. When its node dies, it waits until the volume is
  free, which can take until someone removes the node, or takes the volume out of its runtime config. Past the
  Collector's grace, what rests on presence can't pass until it is back. The spoke API server stands on the same.
- A CronJob that never ran has no results. The collector counts such CronJobs.

**Considered:** vexplain handing the collector its last records; memory alone; a ConfigMap; looking up the tag in the
registry; the hub keeping the results. The design says why not, in section 10.

**Precedents:** the guide of Crossplane's Terraform provider recommends a claim for its working directory, which its
runtime config mounts. Snyk's monitor, as its code reads, drops a CronJob only when the CronJob is deleted.
