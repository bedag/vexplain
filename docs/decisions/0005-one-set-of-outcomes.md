# 0005 One set of outcomes for every playbook; a use case's words are properties

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [data plane](../design/data-plane.md), sections 3 and 5.

## Context

A rule's outcome was typed as VEX: status, justification, exposure. That ties every playbook to CVEs.

## Decision

- **Every playbook speaks five outcomes:** pass, fail, warn (open), skip and error (can't be shown). Rules set pass,
  fail, skip and warn, a guard that holds a finding open; the engine sets warn when no rule settles, and error.
- **Rules add properties** to their results: a key and a CEL value each, like the audit annotations of Kubernetes'
  ValidatingAdmissionPolicy. VEX is a set of properties that the CVE rules add.
- **The triage plane's outcomes move towards caution on their own only:** an agent's proposed fail shows at once, a
  proposed pass only once a person accepts it.

## Consequences

- The core knows nothing of VEX. The CVE playbook exports OpenVEX from its results' properties.
- Reports use OpenReports' result values.
