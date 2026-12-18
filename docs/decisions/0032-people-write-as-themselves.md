# 0032 People sign in to `vexplain-mcp`, and write through it as themselves

- **Status:** Accepted on 2026-12-17, from the owner's design session on the SOC's casework. It changes
  [0015](0015-mcp-deployment-and-collector-boundary.md): a person's view is no longer read-only.
- **Design:** [the SOC's casework](../design/soc-casework.md), sections 4 and 6.

## Context

An analyst can look cases up through `vexplain-mcp` with an agent of their own, and then has to write an Investigation
or a Verdict with kubectl, which not every analyst knows well. To sign in, they fetch a ServiceAccount's token with
kubectl too. Most companies have an identity provider that knows their people and groups already.

## Decision

- **People sign in at the company's identity provider,** through the browser, as an optional setting in the format of
  the kube-apiserver's own. `vexplain-mcp` checks the token itself. ServiceAccounts' tokens work as before, beside it
  and without it.
- **`vexplain-mcp` writes in the person's name,** through Kubernetes' impersonation. The person's own rights decide, and
  the audit log names both.
- **Its right to do so covers four requests** and their dry runs: create and stop an Investigation, create and delete a
  Verdict. No install binds it, so it stays off until an admin adds it. `vexplain-mcp` never gets a right of its own to
  write these kinds.
- **Each Investigation and Verdict says who wrote it.** The kube-apiserver writes that in, so nobody can forge it.
- **The hub's cluster needs Kubernetes 1.36** from the release on that brings this.

## Consequences

- Who may investigate and who may decide follows from groups that the company keeps anyway.
- An analyst needs no kubectl, and no account in the cluster.
- Who takes over `vexplain-mcp` can start Investigations and write Verdicts as anybody who may, and nothing else.
- The identity provider's admins have to register `vexplain-mcp`, and people reach it through an address of its own.

**Considered:**

- Rights of its own for `vexplain-mcp`: the cluster would see one account for everybody, and a mistake in its check
  would let everybody decide.
- Preparing manifests alone, for kubectl: no new right, and no help for who doesn't know kubectl.
- The kube-apiserver checking the provider's tokens: its configuration is often not the site's to change, and the same
  token would sign in to the cluster.
- Plain impersonation, for clusters before 1.36: it can't be limited to these requests, so it would cover everything
  that the person may do.

**Precedents:** Rancher, Teleport and Tailscale's operator act for the signed-in person through impersonation.
