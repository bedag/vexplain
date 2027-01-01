# Upgrading vexplain

This page is for the admins who move an install to a newer release. The [remote spokes](remote-spokes.md) guide says how
the hub and the other clusters are installed, and [the versions of the APIs](design/api-versions.md) what you may rely
on.

## From a release before `v1beta1`

Six evidence types have new names, and some checks got stricter. The hub goes first, and each other cluster follows
when it suits you. The commands on this page run on the hub's cluster, unless a point says otherwise.

1. **Before:**
   - Back up the ledger ([what to back up](triage.md#what-to-back-up)), and look at the free space of the hub's volume:
     until point 5 it holds every SBOM twice.
   - Build collectors of your own with the SDK of this release and roll them out. They answer the old and the new
     vexplain. One that takes or delivers a type of [the table below](#the-new-names) goes together with the hub, and on
     another cluster after it.
   - The [conformance kit](collectors.md#the-conformance-kit) shows what is refused now: evidence that is dated more
     than 5 minutes ahead where its type has a maximum age, and an operation that may take longer than two thirds of
     the maximum age of what it returns.
   - Every cluster that runs the collector `workloads` gets one more volume claim,
     `vexplain-collector-workloads-state`, of 1 GiB. Decide for each such cluster
     ([the volume](#the-volume-of-the-collector-workloads)):
     - which storage class the claim takes, where the cluster has no default one, or to do without the volume. A claim
       without a class stays `Pending`: the collector `workloads` doesn't start again, and nothing in that cluster
       passes.
     - what you carry from the runtime config `default` into `workloads`, which this collector now uses. If you skip it
       where `default` holds something that the pod needs to start, such as a pull secret or a node pool, the collector
       doesn't start again either, and nothing in that cluster passes.
   - A Collector whose `spec.produces` sets a longer maximum age than its collector declares won't be Ready: shorten it.
   - Where Jobs get their owner from a label, set it on the Job, and not on its pod template alone. This holds where a
     Job has labels of its own: Kubernetes copies those of the pod template to a Job that has none.
   - A script that reads a list from vexplain's API servers as raw JSON, by `kubectl get --raw` or `curl`, finds
     `apiVersion` and `kind` on the list alone, and no longer on each item. `kubectl get -o json` still gives both.
   - List what can't be judged already, by [the command below](#what-cant-be-judged). After the scans, the same list
     shows what the upgrade added.
   - If you use vexplain's agent or your analysts' own, [switch the agent off](triage.md#switch-the-agent-off), and in
     your manifests too where they set its state. The switch stops both. Otherwise a case that an agent works on while
     its findings are gone in point 2 can end without a verdict. A case that runs goes back to its queue, and every case
     keeps its place. Until its findings are back, its Investigation counts it as `queued, but not matched now`.
   - If a GitOps tool applies vexplain or your manifests, let it apply the changes of this point. Then pause it, before
     the first change of point 2 is in Git, or it gives the earlier manager your new rules, and starts that manager
     again after you stopped it. If the other clusters' tools read the same files, pause them too.
2. **The hub:**
   - Write the new names into your manifests. [The command below](#the-former-names-in-your-manifests) finds the former
     ones: in rules, in a playbook's findings, evidence, conditions and validations, in the conditions of
     Investigations, in a Collector's `spec.produces` and in roles. vexplain can't tell a former name inside a condition
     or a validation, which then decides wrongly.
   - Take the rules and playbooks that you use from the release. They are at its tag, in `config/samples`:
     `config_v1beta1_rule.yaml`, `config_v1beta1_playbook.yaml` and the ConfigMap that this playbook names,
     `config_v1beta1_playbook_instructions.yaml`. Those of config-secrets are in `collectors/config-secrets/use-case`.
     Carry over what you changed in yours, since applying these replaces it, and in the ConfigMap the namespace of your
     hub if it isn't `vexplain-hub`. Don't apply `config/samples` as a whole: it also has an OperatorConfig, which names
     your cluster `local`.
   - If you have an overlay, point it at the new release: the URL or the checkout in its `resources`, and the images
     where it names them. Then look in it for `v1alpha1` at the kinds of point 4:
     - Take the version out of a `target` or a `select`: without one it fits both releases. With `v1alpha1`, the patch
       or the replacement is left out without an error, and the cluster's name, for example, is `local` again.
     - A patch that is written as an object has to say `config.vexplain.bedag.ch/v1beta1`. If it fails with
       `no matches for Id`, either this version or the release in `resources` is still the earlier one.

     Where this cluster runs the collector `workloads`, add
     [what its volume takes](#the-volume-of-the-collector-workloads).

     Look for your changes and for the images of the new release in what `kubectl kustomize <overlay>` prints.
   - If you use a GitOps tool, put all of this into Git now, with the new release where the tool applies it. The tool
     stays paused.
   - Stop the hub's manager, or it judges your new rules with the old program. If your hub has another namespace, name
     that one:

     ```sh
     kubectl scale -n vexplain-hub deployment/vexplain-hub-controller-manager --replicas=0
     ```

   - Apply the release's CRDs alone, and wait until the cluster serves `v1beta1`. The commands are
     [below](#the-crds-alone).
   - Apply your manifests by hand, with the rules and playbooks.
   - Apply the new release in the way you installed the earlier one: its `install.yaml`, or your overlay. The manager
     starts again with it. If a GitOps tool applies the release, starting the tool again is this step. If the tool
     applies only your manifests, start it after this step. If you installed the release's `monitoring.yaml` too, apply
     the new one now.
   - Import the release's [dashboards](dashboards.md). The earlier ones ask for the former names.
   - Your rules, playbooks, Investigations, Assessments, Verdicts and the ledger stay. Every image is scanned again,
     which takes hours where there are hundreds. Until then its findings are gone, and a report counts it under
     `NOT CHECKED`. What needs action is counted too low until then, and what is overdue for three days more. The
     findings come back as new results, so how long each has been there starts over. A decision about an image counts
     again once that image is scanned.
   - An image that its registry no longer has can't be scanned again. Its workload runs on, and has no findings until it
     gets an image that can be pulled.
   - The list of what can't be judged first fills with `hasn't answered yet`. In the first minute or two, `kubectl` may
     not know `results`, and then the list may not hold any of these: wait until the first ones appear. The scans are
     done once none is left. What failed says why. Then switch the agent on again, in your manifests too.
3. **Each other cluster,** with `kubectl` on that cluster. Its manager keeps running:
   - If a GitOps tool applies the release there, pause it, unless it is paused already.
   - Point the cluster's overlay at the new release, change it as the hub's and add
     [what the volume takes](#the-volume-of-the-collector-workloads). Look for the cluster's name in what
     `kubectl kustomize` prints: nothing tells you later that the name is `local` again. Put it into Git if you use a
     GitOps tool.
   - The cluster's own manifests need the new names only where the `spec.produces` of a collector of your own has one.
     The built-in collectors that run there take none.
   - Apply [the CRDs alone](#the-crds-alone), and then the new release. Start the tool again as on the hub.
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

### The volume of the collector `workloads`

What follows goes into the overlay together with the new release: in point 2 for the hub's cluster, where it runs the
collector, and in point 3 for each other cluster. With the earlier release in `resources`, the patches for the class and
the proxy are skipped without an error, and the others fail. A site that applies the release's `install.yaml` has no
overlay: make one that has that file under `resources`.

Where the cluster has no default storage class, name one:

```yaml
patches:
- target: {kind: PersistentVolumeClaim, name: vexplain-collector-workloads-state}
  patch: |-
    - op: add
      path: /spec/storageClassName
      value: <class>
```

A claim that is `Pending` without a class takes this one. One that names a wrong class is deleted first, since its class
can't be changed:

```sh
kubectl delete pvc -n vexplain-system vexplain-collector-workloads-state
```

To do without the volume, take `runtimeConfigRef` out of the Collector and leave the claim out:

```yaml
patches:
- target: {kind: Collector, name: workloads}
  patch: |-
    - op: remove
      path: /spec/runtimeConfigRef
- patch: |-
    $patch: delete
    apiVersion: v1
    kind: PersistentVolumeClaim
    metadata:
      name: vexplain-collector-workloads-state
```

A CronJob without a pod then loses its findings at each restart of the collector, until its next run. A claim that is
already in the cluster stays until you delete it by hand, with the command above.

With the volume, set in the runtime config `workloads` what the collector needs from `default`. kustomize replaces a
list in this object: a patch that lists `containers` has to repeat the mount of `/state`, or the collector keeps nothing
across a restart, which only its log says. A JSON patch adds to the container instead, here for a proxy:

```yaml
patches:
- target: {kind: CollectorRuntimeConfig, name: workloads}
  patch: |-
    - op: add
      path: /spec/deploymentTemplate/spec/template/spec/containers/0/env
      value:
      - {name: HTTPS_PROXY, value: <proxy>}
```

### The CRDs alone

This applies the CRDs, and then waits until the cluster serves `v1beta1`. From a checkout it is `-k config/crd`. If you
install with `--server-side`, add it here too. Don't change to it in this upgrade, or your rules can fail with a
conflict:

```sh
kubectl apply -k 'https://github.com/bedag/vexplain//config/crd?ref=<version>'
until kubectl get --raw /apis/config.vexplain.bedag.ch/v1beta1 >/dev/null; do sleep 1; done
```

The wait can print `NotFound` for some seconds. If that goes on, or another error comes, stop it and check which cluster
`kubectl` reaches.

Beside a GitOps tool, apply by hand in the way that the tool does, your manifests too: with plain `kubectl apply` if it
applies client-side, and with `--server-side --field-manager=<tool>` if it applies server-side.

An object that the tool applied shows its name and its way: `Apply` beside the name is server-side, and `Update` is
client-side. This looks at a CRD. If the tool applies only your manifests, look at one of your rules, with
`rules.config.vexplain.bedag.ch <rule>` in place of `crd rules.config.vexplain.bedag.ch`:

```sh
kubectl get crd rules.config.vexplain.bedag.ch --show-managed-fields \
  -o jsonpath='{range .metadata.managedFields[*]}{.manager}{" "}{.operation}{"\n"}{end}'
```

### What can't be judged

This lists what can't be judged, or only in part, and why. `error` means that the check couldn't run:

```sh
kubectl get results.fleet.vexplain.bedag.ch -l fleet.vexplain.bedag.ch/finding=none |
  awk 'NR == 1 || $4 == "error" || $4 == "warn"'
```

Without `awk`, the list also has a `pass` for each workload whose image was checked in full. A playbook without
`findings` has all its results in this list, so there a `warn` is an open one.

### What was scanned under the former names

This deletes the former SBOMs, vulnerable packages and image contents, a hundred at a time:

```sh
kubectl get hubevidences.fleet.vexplain.bedag.ch -o name \
  -l 'fleet.vexplain.bedag.ch/type in (aa10ba8c0f5a2772ad9f17f568b5abef5de1d910,7ea06d1a0212f0a79f9e628db2bf913da170f5c6,0f4ec9a8c8c6329d8eaeb779d10c6e7d5343258b)' |
  xargs -n 100 kubectl delete
```

### The way back

As long as point 5 of the upgrade waits, nothing is scanned again on the way back.

1. If the agent is on, switch it off as in point 1 of the upgrade: findings can be gone for a moment on the way back
   too. If you use a GitOps tool, pause it then, on each cluster that goes back.
2. Take your own manifests as they were, but with the agent still off: with the former names, and in `v1alpha1` where
   you did point 4 of the upgrade. Point your overlays at the earlier release. A patch that is written as an object says
   `v1alpha1` again. If you use a GitOps tool, Git has to hold all of this, with the earlier release, before the tool
   starts again. Otherwise it starts the new manager on your earlier rules.
3. The other clusters that you upgraded go first, since the earlier hub doesn't know the new names. Apply
   [the CRDs alone](#the-crds-alone) there, those of the earlier release, without the wait, since they don't serve
   `v1beta1`. If you or a tool apply with `--server-side`, [clear the new version](#clear-the-new-version) next. Then
   apply the earlier release, and start the tool again, as in point 2 of the upgrade. Once it runs,
   [delete the volume of `workloads`](#delete-the-volume-of-workloads), where the cluster has it.
4. On the hub, stop the manager as in point 2 of the upgrade. Apply the earlier CRDs in the same way, clear the new
   version if you need to, and apply your manifests by hand. Then apply the earlier release and start the tool again, as
   in that point too, and import the earlier dashboards. Once it runs,
   [delete the volume of `workloads`](#delete-the-volume-of-workloads), where the cluster has it.
5. Delete what was scanned under the new names, by [the command above](#what-was-scanned-under-the-former-names) with
   the labels `0107eab22f44f76c041ad99bcb153ca66145a05c`, `6bc9f5ce4e890928678df559a2f225f420822c27` and
   `10999163db67a5a80dea59e188d27b1a0bbb7ac1`.
6. Delete the two entries that the earlier release doesn't serve, on each cluster that has them, or Kubernetes counts
   them as broken, and can hold up the deletion of a namespace:

   ```sh
   kubectl delete apiservices --ignore-not-found v1beta1.cluster.vexplain.bedag.ch v1beta1.fleet.vexplain.bedag.ch
   ```

7. Repeat this on the hub until it prints nothing. It lists the collectors that still use the new names, and can take a
   minute or two, longer than the findings need to be back:

   ```sh
   kubectl get collectorheartbeats.fleet.vexplain.bedag.ch --no-headers \
     -o custom-columns='NAME:.metadata.name,TYPES:.declaration.produces[*].type' |
     grep -w 'ch.bedag.vexplain.[^,]*v1'
   ```

   Then restart the manager. It may have looked at your decisions before that, and such a decision counts again only at
   the next look, up to 10 hours later:

   ```sh
   kubectl rollout restart -n vexplain-hub deployment/vexplain-hub-controller-manager
   ```

8. Switch the agent on again, in your manifests too. Applying the earlier release leaves it off.

For up to 6 hours, `kubectl` remembers that the cluster served `v1beta1`. Until then, a command without the group, such
as `kubectl patch operatorconfig`, can fail with "the server could not find the requested resource".
`kubectl api-resources` makes it look again.

#### Delete the volume of `workloads`

The earlier release uses neither the claim nor the runtime config `workloads`:

```sh
kubectl delete pvc --ignore-not-found -n vexplain-system vexplain-collector-workloads-state
kubectl delete collectorruntimeconfigs.v1alpha1.config.vexplain.bedag.ch --ignore-not-found workloads
```

#### Clear the new version

An object that was applied with `--server-side` as `v1beta1` refuses the next such apply under the earlier CRDs,
vexplain's own objects too: "request to convert CR to an invalid group/version". Each object keeps a list of who set
which of its fields, and in which version. This writes the earlier version into it, and changes nothing else:

```sh
for kind in collectors collectorruntimeconfigs operatorconfigs playbooks rules spokes; do
  kind=$kind.v1alpha1.config.vexplain.bedag.ch
  for name in $(kubectl get $kind -o jsonpath='{.items[*].metadata.name}'); do
    fields=$(kubectl get $kind $name --show-managed-fields -o jsonpath='{.metadata.managedFields}' |
      sed 's#vexplain.bedag.ch/v1beta1#vexplain.bedag.ch/v1alpha1#g')
    kubectl patch $kind $name --type=merge -p '{"metadata":{"managedFields":'"$fields"'}}'
  done
done
```

The version stands in each command, since `kubectl` goes on asking for `v1beta1` for a while.
