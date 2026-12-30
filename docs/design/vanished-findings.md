# vexplain: a finding that vanishes leaves a line in the log

- **Status:** draft of 2026-12-30, waits for the owner's approval. The owner chose the log line that day, and saw a
  sample of it. Statements marked **[call]** are the designer's proposals.
- **Part of:** the [data plane](data-plane.md); it adds to section 6.5, and changes no result and no report.
- **Covers:** what the hub says when a finding goes although the image that had it still runs.
- **Decision:** [0054](../decisions/0054-a-vanished-finding-is-logged.md).

## 1. In one paragraph

The hub holds what is true now: when a run no longer finds something, its results are deleted, and nothing says so. That
is right when an image was replaced. But a finding can also go while the image stays, since the vulnerability data
changed: an advisory is withdrawn, its versions are narrowed, or it comes back under another ID with another urgency.
The counts then fall as if somebody had patched. The hub now writes a line in its log for each such finding, with what
it was and what came in its place.

## 2. Goals and non-goals

**Goals**

- Whoever asks where a finding went gets an answer from the log.
- The hub needs no new setting, metric, field or stored data for it, and knows no evidence type.

**Non-goals**

- Saying whether the new data is right, or why the finding went.
- A number on a page, an alert, or a history of findings.
- Keeping the date of a finding that comes back under another ID.

## 3. The line

One line for each finding and subject, at the level info:

```
2026-12-30T13:02:11Z  INFO  engine  Finding no longer reported, though its subject is still judged  {"playbook": "container-cves", "subject": "Image.vexplain.bedag.ch/sha256:0123…", "finding": {"vulnerabilityID": "CVE-2026-1234", "packageID": "83fc53488fa93633"}, "outcome": "fail", "properties": {"package": "example.com/brotli v1.2.0", "severity": "Critical", "urgency": "Immediate", …}, "workloads": 3, "newForSameKey": ["GHSA-xxxx-xxxx-xxxx"]}
```

| Field | What it says |
|---|---|
| `playbook`, `subject`, `finding` | Which finding of what. The subject is written as in a report |
| `outcome`, `properties` | Those of the result that goes. Where several workloads had the finding, those of the most urgent one |
| `workloads` | How many resources lost the finding and are still judged |
| `newForSameKey` | What is new at the same subject and shares a value with the finding's key, such as another vulnerability in the same package: the values that differ, sorted, 10 at most **[call]** |

- **The properties come whole** **[call]**. The package's name and the urgency are among them, but the hub can't pick
  the name out: only the sample rules know that a finding has a package. A property holds at most 1,024 characters.
- **Nothing withheld gets into the log,** since no rule may write it into a result
  ([0046](../decisions/0046-models-read-what-rules-write.md)).

## 4. When it is written

A run compares the results that it stored last time with its new ones. It writes the line just before it deletes a
result that has a finding, for the resources that the same run still judges.

| What happened | Line |
|---|---|
| The vulnerability data no longer lists the finding, or lists it under another ID | yes |
| A new scan of the same image no longer finds the package | yes |
| Somebody changed the `findings` section of the playbook | yes, and possibly very many |
| The workload is gone, or runs another image | no: no record of this image names it |
| The namespace lost its label, or the playbook was deleted | no: nothing judges the workload any more |
| The findings can't be read, as when their record is missing | no: the subject's own result is an error, so the finding isn't known to be gone |
| The findings are out of date | no: they stay listed, held open |
| The cluster is out of reach | no: that alone deletes nothing |

A run that fails after its line comes again, and can write the line twice **[call]**. The other order could delete a
result and never say so.

## 5. Limits

- **The line says what went, not why.** `newForSameKey` tells a new ID from a finding that is gone altogether.
- **What goes while the findings can't be read** isn't told once they can be again.
- **With several sources of findings,** one that is removed takes its findings along, and each gets a line.
- **The log is as old as its pod,** unless a log platform keeps it.

## 6. The guide

`docs/metrics.md` gets a section, "When a count falls and nobody patched":

> A count can fall because the vulnerability data changed: a finding is no longer listed, or it has another ID now, with
> another severity. The hub's log has a line for each finding that went while its image still runs:
>
> ```sh
> kubectl logs -n vexplain-hub deployment/vexplain-hub-controller-manager | grep "no longer reported"
> ```
>
> `finding` and `properties` say what it was, and `newForSameKey` what is new in the same package. An empty
> `newForSameKey` means that nothing took its place. The log starts with the pod, so look for older lines where your
> cluster's logs are kept.

## 7. Approaches

| Way | For | Against | |
|---|---|---|---|
| **A line in the log** | the hub knows everything at the delete; nothing to store or to show | only who looks for it finds it, for as long as the log is kept | chosen |
| The line, and a number on the start page | seen without looking | nobody can act on it; one more metric, and rules for what counts | the owner left it out; it can follow |
| Keep the result, marked as gone | a history, and the old date | every list, count, report and alert has to leave these out, and the hub's store holds more than what is true now | dropped |
| A Kubernetes Event | `kubectl events` shows it | an image is no object in the cluster, and Events go after an hour by default | dropped |
| Nothing | nothing to build | the question takes a comparison of two exports, if somebody made the first in time | dropped |

**Precedents.** [Clair](https://quay.github.io/clair/concepts/notifications.html) can notify when new vulnerability data
changes what affects an image, and gives `added`, `removed` or `changed` as the reason. Dependency-Track marks such a
finding inactive and can notify that it was retracted. DefectDojo closes it, and opens it again if it returns.

## 8. Size, and the documents that change

One small pull request: the comparison in `internal/controller/hub/results.go` with its unit tests, and the documents.

- **The tests:** each row of the table in section 4; two workloads that had different urgencies; a finding with a
  successor, one without, and one with more than 10; a failed delete, whose retry writes the line again.
- `docs/design/data-plane.md`, section 6.5: a bullet that says it. `docs/metrics.md`: the section above.
- `docs/design/architecture.md`: this design in its list.
