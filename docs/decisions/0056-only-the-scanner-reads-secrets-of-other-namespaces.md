# 0056 Only the scanner reads Secrets of other namespaces

- **Status:** Accepted on 2026-12-30, from the owner's review of the design.
- **Design:** [who can read which Secrets](../design/secrets.md), section 6.

## Context

The scanner pulls a team's private image with the pull secret of the pod that runs it, so it reads Secrets of other
namespaces by their names. Until now it declared that right, and the hub's manager granted it. Kubernetes lets a manager
grant only what it holds, so the hub's manager held it too. The spoke's manager did as well, since both managers and
every collector share one ceiling.

## Decision

- **A manager reads no Secret of another namespace,** but for the three certificates of
  [0055](0055-the-agents-servers-have-a-namespace-of-their-own.md).
- **A collector that needs such a right gets it through a binding,** from the install or from an admin. It doesn't
  declare the right, and it also works without it.
- **The install binds the right to the scanner's account** where the hub watches its own cluster, and ships that
  account, so that the binding follows the hub into any namespace.
- **The scanner's message says when it may not read a pod.** A scan that fails for that is an error, never a pass.

## Consequences

- Teams' private images are scanned as before, and nobody adds a login.
- An admin can leave the binding out, or bind the right in single namespaces.
- A scanner with another name or another account needs a binding of its own, and whoever removes the scanner removes the
  binding.
- A collector of an admin's own that declares the right is `PermissionsNotAllowed`.
- The admin's deny list for collectors' rights doesn't reach the scanner's, since a binding of the install gives it.
- The hub's manager can still reach the right through a pod or a token of the scanner's account. What is gained there is
  that a mistake in its own code can't read a Secret of another namespace.

**Considered:** both managers keep the right; a scanner that uses only the admin's logins. The design says why not, in
section 9.

**Precedents:** Trivy Operator reads teams' pull secrets by default, and has a value that turns it off. Kyverno 1.18
reads a pod's pull secrets where an admin bound the right in that namespace.
