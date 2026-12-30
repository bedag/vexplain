# Upgrading vexplain

This page is for the admins who move an install to a newer release. The [remote spokes](remote-spokes.md) guide says how
the hub and the other clusters are installed, and [the versions of the APIs](design/api-versions.md) what you may rely
on.

## From a release before `v1beta1`

Six evidence types have new names, and some checks got stricter. The hub goes first, and each other cluster follows
when it suits you.

1. **Before:**
   - Back up the ledger ([what to back up](triage.md#what-to-back-up)), and look at the free space of the hub's volume:
     until point 5 it holds every SBOM twice.
   - Build collectors of your own with the SDK of this release and roll them out. They answer the old and the new
     vexplain. One that takes or delivers a type of [the table below](#the-new-names) goes together with the hub, and on
     another cluster after it.
   - The [conformance kit](collectors.md#the-conformance-kit) shows what is refused now: evidence that is dated more
     than 5 minutes ahead where its type has a maximum age, and an operation that may take longer than two thirds of
     the maximum age of what it returns.
   - A Collector whose `spec.produces` sets a longer maximum age than its collector declares won't be Ready: shorten it.
   - Where Jobs get their owner from a label, set it on the Job, and not on its pod template alone. This holds where a
     Job has labels of its own: Kubernetes copies those of the pod template to a Job that has none.
   - A script that reads a list from vexplain's API servers as raw JSON, by `kubectl get --raw` or `curl`, finds
     `apiVersion` and `kind` on the list alone, and no longer on each item. `kubectl get -o json` still gives both.
   - List what can't be judged already, by [the command below](#what-cant-be-judged). After the scans, the same list
     shows what the upgrade added.
   - If you use the agent, [switch it off](triage.md#switch-the-agent-off), and in your manifests too where they set its
     state. Otherwise it takes cases whose findings are gone in point 2, and they can end without a verdict. Every case
     keeps its place. Until its findings are back, its Investigation counts it as `queued, but not matched now`.
2. **The hub:**
   - Write the new names into your manifests. [The command below](#the-former-names-in-your-manifests) finds the former
     ones: in rules, in a playbook's findings, evidence, conditions and validations, in the conditions of
     Investigations, in a Collector's `spec.produces` and in roles. vexplain can't tell a former name inside a condition
     or a validation, which then decides wrongly.
   - Where your overlay names `config.vexplain.bedag.ch/v1alpha1` for one of vexplain's own objects, it has to say
     `v1beta1`. A patch that is written as an object fails otherwise, with `no matches for Id`. A patch or a replacement
     that names the version in its `target` or `select` is left out without an error, and with it, for example, the name
     of your cluster. So look for your changes in what `kubectl kustomize <overlay>` prints.
   - If a GitOps tool applies your manifests, pause it, or it starts the hub's manager again.
   - Stop that manager, or it judges your new rules with the old program. If your hub has another namespace, name that
     one:

     ```sh
     kubectl scale -n vexplain-hub deployment/vexplain-hub-controller-manager --replicas=0
     ```

   - Apply the release's CRDs alone, and wait until the cluster serves `v1beta1`. The commands are
     [below](#the-crds-alone).
   - Apply your manifests, and the rules and playbooks that you take from the release.
   - Apply the release as you installed it, with your overlay if you have one. The manager starts again with it.
   - Import the release's [dashboards](dashboards.md). The earlier ones ask for the former names.
   - Your rules, playbooks, Investigations, Assessments, Verdicts and the ledger stay. Every image is scanned again,
     which takes hours where there are hundreds. Until then its findings are gone, and a report counts it under
     `NOT CHECKED`. What needs action is counted too low until then, and what is overdue for three days more. The
     findings come back as new results, so how long each has been there starts over.
   - An image that its registry no longer has can't be scanned again. Its workload runs on, and has no findings until it
     gets an image that can be pulled.
   - The list of what can't be judged first fills with `hasn't answered yet`. The scans are done once none of these is
     left. What failed says why. Then switch the agent on again.
3. **Each other cluster:** apply the CRDs and then the release there, in the same way. An overlay needs the same change
   as the hub's.
4. **When it suits you:** write `v1beta1` in your own manifests of these kinds: Rule, Playbook, Collector,
   CollectorRuntimeConfig, OperatorConfig and Spoke.
5. **At the end:** delete what was scanned under the former names, which nothing reads any more, by
   [the command below](#what-was-scanned-under-the-former-names). For an image that couldn't be scanned again, it is the
   last scan there is.

### The new names

| Before | Now |
|---|---|
| `ch.bedag.vexplain.config-secrets.v1alpha1` | `ch.bedag.vexplain.config-secrets.v1` |
| `ch.bedag.vexplain.exposure.v1alpha1` | `ch.bedag.vexplain.exposure.v1` |
| `ch.bedag.vexplain.presence.v1alpha1` | `ch.bedag.vexplain.presence.v1` |
| `ch.bedag.vexplain.sbom.v1alpha1` | `ch.bedag.vexplain.sbom.v1` |
| `ch.bedag.vexplain.scanner.image-contents.v1alpha1` | `ch.bedag.vexplain.scanner.image-contents.v1` |
| `ch.bedag.vexplain.vulnerable-packages.v1alpha1` | `ch.bedag.vexplain.vulnerable-packages.v1` |

`ch.bedag.vexplain.triage.v1alpha1` keeps its name.

### The former names in your manifests

This prints each line that has a former name, with its file:

```sh
grep -rnE 'ch\.bedag\.vexplain\.(config-secrets|exposure|presence|sbom|scanner\.image-contents|vulnerable-packages)\.v1alpha1' <folder>
```

### The CRDs alone

This applies the CRDs, and then waits until the cluster serves `v1beta1`. From a checkout it is `-k config/crd`. If you
install with `--server-side`, add it here too:

```sh
kubectl apply -k 'https://github.com/bedag/vexplain//config/crd?ref=<version>'
until kubectl get --raw /apis/config.vexplain.bedag.ch/v1beta1 >/dev/null 2>&1; do sleep 1; done
```

`kubectl wait --for=condition=Established` doesn't do: a CRD that was there before is established already.

### What can't be judged

This lists what can't be judged, or only in part, and why. `error` means that the check couldn't run:

```sh
kubectl get results.fleet.vexplain.bedag.ch -l fleet.vexplain.bedag.ch/finding=none |
  awk 'NR == 1 || $4 == "error" || $4 == "warn"'
```

Without `awk`, the list also has a `pass` for each image that was checked in full. A playbook without `findings` has all
its results in this list, so there a `warn` is an open one.

### What was scanned under the former names

This deletes the former SBOMs, vulnerable packages and image contents, a hundred at a time:

```sh
kubectl get hubevidences.fleet.vexplain.bedag.ch -o name \
  -l 'fleet.vexplain.bedag.ch/type in (aa10ba8c0f5a2772ad9f17f568b5abef5de1d910,7ea06d1a0212f0a79f9e628db2bf913da170f5c6,0f4ec9a8c8c6329d8eaeb779d10c6e7d5343258b)' |
  xargs -n 100 kubectl delete
```

`kubectl delete -l` asks for all of them in one answer, which the hub refuses above 4 MiB.

### The way back

The way back is the release of before with its dashboards, and your own manifests as they were: with the former names,
and in `v1alpha1` where you did point 4. The other clusters that you upgraded go first, since the earlier hub doesn't
know the new names, and then the hub as in point 2, without the wait: the earlier CRDs don't serve `v1beta1`. As long as
point 5 waits, nothing is scanned again.

Then delete what was scanned under the new names, by the command of point 5 with the labels
`0107eab22f44f76c041ad99bcb153ca66145a05c`, `6bc9f5ce4e890928678df559a2f225f420822c27` and
`10999163db67a5a80dea59e188d27b1a0bbb7ac1`.

Delete the two entries too that the earlier release doesn't serve, on each cluster that has them, or Kubernetes counts
them as broken and holds up the deletion of any namespace:

```sh
kubectl delete apiservices --ignore-not-found v1beta1.cluster.vexplain.bedag.ch v1beta1.fleet.vexplain.bedag.ch
```

An object that `kubectl apply --server-side`, or a tool that applies so, wrote as `v1beta1` refuses the next such apply
under the earlier CRDs, vexplain's own objects too: "request to convert CR to an invalid group/version". Clear what they
remember of that version, and apply again with `--force-conflicts`, since nobody owns their fields any more:

```sh
for kind in collectors collectorruntimeconfigs operatorconfigs playbooks rules spokes; do
  kubectl patch $kind.v1alpha1.config.vexplain.bedag.ch --type=merge -p '{"metadata":{"managedFields":[{}]}}' \
    $(kubectl get $kind.v1alpha1.config.vexplain.bedag.ch -o jsonpath='{.items[*].metadata.name}')
done
```

The version stands in each command, since `kubectl` goes on asking for `v1beta1` for a while. A kind without an object
gives an error that doesn't matter.
