# 0017 Generic Verdicts replace VexStatement

- **Status:** Accepted on 2026-12-03, during the V1 triage plane design.
- **Design:** [triage plane](../design/triage-plane.md) and [API & CRDs](../design/triage-plane/api-and-crds.md).

## Context

The V1 data plane is use-case agnostic: every playbook uses OpenReports outcomes (`pass`, `fail`, `warn`, `skip`, `error`) and expresses domain-specific vocabulary such as OpenVEX as result properties (0005). Keeping a CVE-specific `VexStatement` CRD in the triage plane would block non-CVE playbooks like RBAC role reviews or certificate checks.

## Decision

- **`Verdict` replaces `VexStatement`** as the durable, human-reviewable triage CRD.
- A `Verdict` carries a generic `outcome` (`pass`, `fail`, `warn`, `skip`), human-owned `spec.review.state` (`Proposed`, `Accepted`, `Rejected`), controller-owned `status.superseded`, `reason`, `remediation`, and free-form `properties` (for CVEs: `vex.status`, `vex.justification`, etc.). Per-resource `conditions` are omitted in V1; per-resource mitigations remain deterministic data-plane `Rule`s.
- Accepted `Verdict`s flow back into the data plane solely as `Evidence` produced by a built-in triage collector (0001).

## Consequences

- One review workflow and one CRD serve CVEs, RBAC reviews, certificates, VMs, and any future playbook.
- OpenVEX export becomes a read-only view or adapter over `Verdict`s carrying `vex.*` properties.
