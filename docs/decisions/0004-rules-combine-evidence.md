# 0004 Rules combine evidence; a collector only for I/O or heavy work

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [data plane](../design/data-plane.md), section 2.3.

## Decision

- **Evidence is combined by rules,** not by new collectors that republish it.
- **A new collector is for work that needs I/O or heavy compute,** such as pulling an image to build its SBOM, or
  checking an SBOM against a vulnerability database. Such a collector may read other collectors' evidence.

## Consequences

- Less evidence, and one place, the rules, where it is combined.
- Matching vulnerabilities stays a collector, since it needs the vulnerability database. It takes an SBOM about any
  subject, so a virtual machine's packages need no new vulnerability collector.

**Precedents:** scanners such as Grype and Trivy match an SBOM from any source; policy engines such as Kyverno and OPA
read their results.
