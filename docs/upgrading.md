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
| What you made: rules, playbooks, Spokes, the OperatorConfig, Investigations, agent profiles, models, Secrets and so on | You apply it again from your files. Only a cluster's token for the hub has to be new |
| Assessments, Verdicts and the ledger | They don't come back. Keep a backup if you need them as a record |

An image that its registry no longer has can't be scanned again. Its workload counts as not checked until it gets an
image that can be pulled.

## The steps

1. **Before:**
   - Read the release's notes. A kind, a field, a setting or an evidence type may have another name, or may be gone.
   - Check that you have all that you made as files.
   - If a GitOps tool applies vexplain or your files, pause it on every cluster, or it puts back what you remove.
2. **Back up and remove vexplain,** first on the hub and then on every other cluster. Follow the guide of the release
   that runs: "Uninstalling" in `docs/remote-spokes.md` at that release's tag. It starts with what to back up. This
   release's guide doesn't name what only the older one installed, and an APIService that stays behind keeps every
   namespace of the cluster from being deleted.
3. **Change your files:**
   - Write the names and fields of the new release into them, and its URL and its images into your overlays.
   - In an overlay, take the version out of each `target` and `select`. One that names a version which the kind no
     longer has leaves its patch or its replacement out without an error, and the cluster's name, for example, is
     `local` again.
   - Look for all of your changes in what `kubectl kustomize <overlay>` prints.
   - If you use a GitOps tool, put the changed files and the new release into Git. The tool stays paused.
4. **Install the new release** as you did the first time, on [the hub](remote-spokes.md#installing-on-one-cluster) and
   then on [each other cluster](remote-spokes.md#adding-a-cluster), which needs a new token for the hub. The first
   `kubectl apply` on a cluster ends with `no matches for kind`, since the same file brings the CRDs: run it again. If a
   GitOps tool applies the release, start the tool again instead.
5. **Apply your files,** or start the GitOps tool that applies them.
6. **Import the release's [dashboards](dashboards.md).** The earlier ones may ask for names that are gone.
7. **Look at what can't be judged,** with the command below. In the first minutes the list can be empty. It then fills
   with `hasn't answered yet`, and the scans are done once none of these is left. What failed says why.

## What can't be judged

This lists what can't be judged, or only in part, and why. `error` means that the check couldn't run:

```sh
kubectl get results.fleet.vexplain.bedag.ch -l fleet.vexplain.bedag.ch/finding=none |
  awk 'NR == 1 || $4 == "error" || $4 == "warn"'
```

Without `awk`, the list also has a `pass` for each workload whose image was checked in full. A playbook without
`findings` has all its results in this list, so there a `warn` is an open one.
