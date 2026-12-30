# vexplain: a finding that vanishes leaves a line in the log

- **Status:** built. Approved by the owner on 2026-12-30. Statements marked **[call]** were the designer's proposals.
  The owner approved them with the design, so they stand, and they are the first candidates to revisit. The plan's
  review corrected when the line is written, what counts as new, and which result is the most urgent, the same day.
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

One line for each finding and subject, at the level info, for at most 20 findings of a subject in one run **[call]**:

```
2026-12-30T13:02:11Z  INFO  engine  Finding no longer reported, though its subject is still judged  {"playbook": "container-cves", "subject": "Image.vexplain.bedag.ch/sha256:0123…", "finding": {"vulnerabilityID": "CVE-2026-1234", "packageID": "83fc53488fa93633"}, "outcome": "fail", "properties": {"package": "example.com/brotli v1.2.0", "severity": "Critical", "urgency": "Immediate", …}, "resources": 3, "newForSameKey": ["GHSA-xxxx-xxxx-xxxx"]}
```

| Field | What it says |
|---|---|
| `playbook`, `subject`, `finding` | Which finding of what. The subject is written as in a report |
| `outcome`, `properties` | Those of the result that goes. Where several resources had the finding, those of the most urgent one. A result that passes or is skipped counts as not urgent |
| `resources` | How many resources lost the finding and are still judged |
| `newForSameKey` | What the resources that lost the finding got in the same run, with the same value in a field of its key, such as another vulnerability in the same package: the values that differ, sorted, 10 at most **[call]** |

Where more than 20 findings of a subject went, the lines name the 20 most urgent, and one more line says how many others
there were:

```
2026-12-30T13:02:11Z  INFO  engine  More findings no longer reported, though their subject is still judged  {"playbook": "container-cves", "subject": "Image.vexplain.bedag.ch/sha256:0123…", "more": 212}
```

- **The bound is for the log platform,** which somebody pays for. A change of the playbook's `findings` section or a new
  version of the scanner can take nearly every finding of every image at once. An ordinary update of the vulnerability
  data takes a few from an image.
- **The properties come whole** **[call]**. The package's name and the urgency are among them, but the hub can't pick
  the name out: only the sample rules know that a finding has a package. A property holds at most 1,024 characters.
- **Nothing withheld gets into the log,** since no rule may write it into a result
  ([0046](../decisions/0046-models-read-what-rules-write.md)).

## 4. When it is written

A run compares the stored results with its new ones. It writes the lines before it changes anything, for each finding
whose results it is about to delete at resources that it still judges.

| What happened | Line |
|---|---|
| The vulnerability data no longer lists the finding, or lists it under another ID | yes |
| A new scan of the same image no longer finds the package | yes |
| Somebody changed the `findings` section of the playbook | yes, up to the bound for each subject |
| The workload is gone, or runs another image | no: no record of this image names it |
| The namespace lost its label, or the playbook was deleted | no: nothing judges the workload any more |
| The findings can't be read, as when their record is missing | no: the subject's own result is an error, so the finding isn't known to be gone |
| The findings are out of date | no: they stay listed, held open |
| The cluster is out of reach | no: that alone deletes nothing |

A run that fails comes again, and writes its lines again each time until one succeeds **[call]**. In the other order,
the retry would find the new results stored already, and say that nothing took the finding's place.

## 5. Limits

- **The line says what went, not why.** `newForSameKey` tells a new ID from a finding that is gone altogether.
- **What goes while the findings can't be read** isn't told once they can be again.
- **Past the bound,** only the number is told, not which findings went.
- **With several sources of findings,** one that is removed takes its findings along, and each gets a line.
- **With a key of a single field,** such as the vulnerability's ID alone, a new ID shares nothing with the old one, so
  `newForSameKey` is always empty.
- **The subject is written without its cluster,** as in a report. An image has none. Two clusters' lines look alike only
  for a playbook with findings about the clusters' own objects.
- **With `--zap-devel=false` the logger drops lines:** of those with the same message in one second, it keeps the first
  100 and then every 100th. The manifests don't set it.
- **The log is as old as its pod,** unless a log platform keeps it.

## 6. The guide

`docs/metrics.md` gets a section, "Where did a finding go?":

> A finding goes when its image is replaced. It can also go while the image still runs, since the vulnerability data
> changed: it is no longer listed, or it has another ID now, with another severity. Then the hub's log has a line for
> it. Search for its ID:
>
> ```sh
> kubectl logs -n vexplain-hub deployment/vexplain-hub-controller-manager | grep "no longer reported" | grep CVE-2026-1234
> ```
>
> - `finding` and `properties` say what it was. `newForSameKey` says what came in the same run and shares a part of its
>   key: another vulnerability in the same package, or the same vulnerability under a new package ID. If it is empty,
>   the hub found nothing like that.
> - If a finding has several lines close together, read the first. A run that failed writes its lines again, and by then
>   what was new can be stored already.
> - `subject` names the image by its digest. On the workload's cluster, this shows the digests that its pods run:
>
>   ```sh
>   kubectl get pods -n <namespace> \
>     -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status..imageID}{"\n"}{end}'
>   ```
>
> - A line that starts with "More findings no longer reported" counts those that the log doesn't name: it names at most
>   20 for each image and run. So where the search finds nothing, look for such a line with the image's digest.
> - The log starts with the hub's pod. Look for older lines where your cluster's logs are kept.
>
> Without the CVE's ID, the same command shows why a count fell although nobody patched.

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

- **The tests:** each row of the table in section 4; two resources that had different urgencies; a finding with a
  successor, one without, and one with more than 10; 20 findings of a subject that go, and 21, of which the least urgent
  is only counted; a run that fails, whose retry writes the line again; a resource that waited; a pass with an urgency.
- `docs/design/data-plane.md`, section 6.5: a bullet that says it. `docs/metrics.md`: the section above.
- `docs/design/architecture.md`: this design in its list.
