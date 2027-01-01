# Moving to a newer release

This page is for the admins of an install. Until version 1, vexplain isn't upgraded: you remove it and install the newer
release, on the hub and on every other cluster. What changes with version 1 is in
[the versions of the APIs](design/api-versions.md#4-what-vexplain-promises).

**Don't apply a newer release over an older one.** That isn't supported. What the newer release no longer has, such as a
role or an APIService, stays behind, and where a kind's version keeps its name, nothing tells you that a field is gone.

## What comes back

| What | In the new install |
|---|---|
| Evidence, results and reports | They come back by themselves. The scanner looks at every image again, which takes hours where there are hundreds. How long a finding has been there starts over |
| What you made: rules, playbooks, Spokes, the OperatorConfig, Investigations, agent profiles, models, Secrets and so on | You apply it again from your files. Tokens have to be new: each cluster's for the hub and, if you use it, [the dashboards' fallback token](dashboards.md#the-token). An Ingress controller that checks `vexplain-mcp`'s certificate needs the new authority, from the ConfigMap `vexplain-ca` |
| Assessments, Verdicts and the ledger | They don't come back. Keep a backup if you need them as a record |

An image that its registry no longer has can't be scanned again. Its workload counts as not checked until it gets an
image that can be pulled.

## The steps

1. **Before:**
   - Read the release's notes. A kind, a field, a setting or an evidence type may have another name, or may be gone.
   - Check that you have all that you made as files.
   - If a GitOps tool applies vexplain or your files, pause it on every cluster, or it puts back what you remove.
2. **Back up what doesn't come back,** if you need it: the ledger, as [what to back up](triage.md#what-to-back-up) says,
   and the Assessments and Verdicts:

   ```sh
   kubectl get assessments,verdicts -o yaml > vexplain-backup.yaml
   ```

   Keep the backup outside vexplain's namespaces: a VolumeSnapshot in the hub's namespace is deleted with it.
3. **Remove vexplain,** first on the hub and then on every other cluster. Follow the guide of the release that runs:
   "Uninstalling" in `docs/remote-spokes.md` at that release's tag. This release's guide doesn't name what only the
   older one installed, and an APIService that stays behind keeps every namespace of the cluster from being deleted. If
   the older guide doesn't start with these two commands, run them on the hub before its first one, while the hub's
   manager and API server run. The second deletes the ledger's entries too:

   ```sh
   kubectl delete investigations --all --all-namespaces
   kubectl delete assessments --all
   ```

4. **Change your files:**
   - Write the names and fields of the new release into them. Search their conditions and validations for names that are
     gone, since vexplain can't report one there:
     `!ledger.exists(e, e.kind == "Evidence" && e.type == "<old name>")` is always true, so it no longer holds back a
     pass that the agent proposes.
   - Point your overlays at the new release: its URL and its images, or the checkout that they name, which moves to the
     release's tag.
   - In an overlay, take the version out of each `target` and `select`. One that names a version which the kind no
     longer has leaves its patch or its replacement out without an error, and the cluster's name, for example, is
     `local` again. A patch that is written as an object needs the new `apiVersion`.
   - Look for all of your changes in what `kubectl kustomize <overlay>` prints.
   - If you use a GitOps tool, put the changed files and the new release into Git, with `state: Disabled` in the `spec`
     of each Investigation. The tool stays paused.
5. **Install the new release** as you did the first time, on [the hub](remote-spokes.md#installing-on-one-cluster) and
   then on [each other cluster](remote-spokes.md#adding-a-cluster), which needs a new token for the hub. The first
   `kubectl apply` on a cluster can end with an error such as `no matches for kind`, since the same file brings the
   CRDs: run it again. If a GitOps tool applies the release, start the tool again instead of `kubectl apply`; the new
   tokens are needed all the same. Where you had applied `monitoring.yaml`, apply the new one too, or there are no
   alerts.
6. **Apply your files** without the Investigations, or start the GitOps tool that applies them.
7. **Import the release's [dashboards](dashboards.md).** The earlier ones may ask for names that are gone. If they read
   with the fallback token, apply its account again and request a new token.
8. **Look at what can't be judged,** with the command below. In the first minutes the list can be empty. It then fills
   with `hasn't answered yet`, and the scans are done once none of these is left. What failed says why.
9. **Apply the Investigations that you still need,** or enable them in Git, once the scans are done. Before that, one
   with the trigger `Once`, the default, can complete without a case. Each judges its cases again, which costs tokens,
   since the Assessments are gone.

## What can't be judged

This lists what can't be judged, or only in part, and why. `error` means that the check couldn't run:

```sh
kubectl get results.fleet.vexplain.bedag.ch -l fleet.vexplain.bedag.ch/finding=none |
  awk 'NR == 1 || $4 == "error" || $4 == "warn"'
```

Without `awk`, the list also has a `pass` for each workload whose image was checked in full. A playbook without
`findings` has all its results in this list, so there a `warn` is an open one.
