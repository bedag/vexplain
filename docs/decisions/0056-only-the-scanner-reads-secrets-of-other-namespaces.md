# 0056 Only the scanner reads Secrets of other namespaces

- **Status:** Accepted on 2026-12-30, from the owner's review of the design.
- **Design:** [who can read which Secrets](../design/secrets.md), section 7.

## Context

The scanner pulls a team's private image with the pull secret of the pod that runs it, so it reads Secrets of other
namespaces by their names. Until now it declared that permission, and the hub's manager granted it. Kubernetes lets a
manager grant only what it holds, so the hub's manager held it too. The spoke's manager did as well, since both managers
and every collector share one ceiling.

## Decision

- **A manager reads no Secret of another namespace,** but for the three certificates of
  [0055](0055-the-agents-servers-have-a-namespace-of-their-own.md).
- **The install binds the permission to the scanner's account** where the hub watches its own cluster, and ships that
  account, so that the binding follows the hub into any namespace.
- **The scanner also works without it.** It only reads while it scans an image. A scan that fails because a read was
  refused is an error, never a pass, and its message says so.

## Consequences

- Teams' private images are scanned as before, and nobody adds a login.
- An admin can leave the binding out, or bind the role in single namespaces.
- A scanner with another name or another account needs a binding of its own, and whoever removes the scanner removes the
  binding.
- Whoever takes over the hub's manager can still use the permission, through a pod or a token of the scanner's account.
  What is gained there is that a mistake in the manager's own code can't read a Secret of another namespace.

**Considered:** both managers keep the permission; a scanner that uses only the admin's logins. The design says why
not, in section 10.

**Precedents:** Trivy Operator reads teams' pull secrets by default, and has a value that turns it off. Kyverno 1.18
reads a pod's pull secrets where an admin bound the permission in that namespace.
