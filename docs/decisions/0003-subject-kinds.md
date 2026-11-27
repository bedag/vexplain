# 0003 Subjects are Kubernetes kinds, or kinds a collector introduces

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [data plane](../design/data-plane.md), section 2.2.

## Decision

- **Kubernetes kinds are subjects as they are,** and reports always sit on Kubernetes kinds.
- **A collector may introduce a kind** for what isn't a Kubernetes object, such as an image by its digest. It names
  the kind as group and kind, like a CRD's, says what its key is, and whether the kind is the same on every cluster,
  the default, or local to one.
- **Collectors that use the same kind mean the same thing,** so their evidence about one key meets in one run.

## Consequences

- An image, a certificate outside cert-manager or a group from an identity provider can be judged once and reported
  on every object that holds it.
- A playbook whose subject is neither a Kubernetes kind nor a kind that a ready collector introduces isn't Ready.
