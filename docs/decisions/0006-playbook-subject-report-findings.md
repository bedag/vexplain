# 0006 A playbook names its subject, its report kinds and its findings

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [data plane](../design/data-plane.md), section 4.

## Context

The playbook listed the evidence it gathered, while its rules already named their inputs; and what a case was about
was fixed in code to images.

## Decision

- **`subject`** is the kind of thing a case is about and judged once for the fleet: an image for CVEs, a role for the
  role review. It is immutable: to change it, delete the playbook and create it again.
- **`report`** lists the Kubernetes kinds that get the results, found through the subject's evidence's `resources`.
- **`findings`,** when present, names a list in one type's data whose entries are the findings, and the fields that
  identify one. Without it, the subject itself is the one finding.
- **The evidence a playbook needs follows from its rules' inputs.** It lists no evidence of its own.

## Consequences

- One CVE in one image is judged once, and shown on every workload that runs the image.
- Rules never raise findings; they settle them or add notes.
