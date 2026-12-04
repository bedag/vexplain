# 0017 Generic Verdicts replace VexStatement

- **Status:** Proposed on 2026-12-03, with the triage plane's draft. It is accepted once the owner approves that design.
- **Design:** [triage plane](../design/triage-plane.md) and [API & CRDs](../design/triage-plane/api-and-crds.md).

## Context

The V1 data plane is use-case agnostic: every playbook uses OpenReports outcomes (`pass`, `fail`, `warn`, `skip`, `error`) and expresses domain-specific vocabulary such as OpenVEX as result properties (0005). Keeping a CVE-specific `VexStatement` CRD in the triage plane would block non-CVE playbooks like RBAC role reviews or certificate checks.

## Decision

- **`Verdict` replaces `VexStatement`** as the durable, human-reviewable triage CRD.
- A `Verdict` carries a generic `outcome` (`pass`, `fail`, `warn`, `skip`), human-owned `spec.review.state` (`Proposed`, `Accepted`, `Rejected`), controller-owned `status.superseded`, `reason`, `remediation`, and free-form `properties` (for CVEs: `vex.status`, `vex.justification`, etc.). Per-resource `conditions` are omitted in V1; per-resource mitigations remain deterministic data-plane `Rule`s.
- Active `Verdict`s flow back into the data plane solely as `Evidence` (0001), through the verdict collector: a part of the hub's manager that answers as an `EverySubject` operation, with one record about every subject, "no verdicts" included (0021). It is no package, since its subject kinds follow the playbooks that have a triage section, which a package can't declare.

## Consequences

- One review workflow and one CRD serve CVEs, RBAC reviews, certificates, VMs, and any future playbook.
- A rule that reads verdicts finds its input for every subject, so a rule towards fail can sit above a playbook's guards without holding other subjects' passes open (0008).
- OpenVEX export becomes a read-only view or adapter over `Verdict`s carrying `vex.*` properties.
