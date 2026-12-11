# 0027 The hub scans every image of the fleet, with the logins its admin gives it

- **Status:** Accepted on 2026-12-11, from the owner's remote-spokes design session.
- **Design:** [architecture](../design/architecture.md), section 5; [collectors](../collectors.md), the scanner.

## Decision

- **The scanner runs with the hub,** and scans each image of the fleet once, for every platform that any cluster runs
  it on, from the repositories that any cluster pulled it from.
- **It pulls with the logins its admin gives it on the hub,** the scanner's `adminPullSecrets`. A pod's own pull
  secrets serve only for pods of the hub's own cluster: a remote cluster's Secrets never leave it, and the hub's
  credential can't read them.
- **An image the hub can't pull fails visibly:** its scan ends with a status such as `PERMISSION_DENIED` or
  `UNAVAILABLE`, and the findings that rest on it are errors, never passes.
- **Spokes don't scan.**

## Consequences

- One scan per image for the fleet, and no spoke can change what an image contains for any cluster.
- The hub's cluster reaches every registry of the fleet, holds a login for each, and carries the whole scan load.
- The hub's scan Jobs parse images that anyone who deploys on any cluster chooses, so their isolation matters on the
  hub.
- Spokes stay light: no scanner, no scan Jobs and no reads of pull secrets.

**Considered:**

- The hub reading each cluster's pull secrets: its credential would read Secrets on every cluster.
- Each cluster scanning its own images, as standalone installs do: the same image scanned in every cluster, and a
  spoke that is broken into could forge what an image contains.
- Scanning on a spoke for a registry that only that cluster reaches, as RHACS's delegated scanning does: later, if a
  fleet needs it, with each answer bound to the image's index.

**Precedents:** RHACS's Central holds the registry integrations and scans centrally, with delegated scanning on a
secured cluster as an option; Harbor and Trivy's server mode scan in one place for many clients.
