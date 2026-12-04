# 0018 Two-stage deterministic validator with fail-closed pass default

- **Status:** Proposed on 2026-12-03, with the triage plane's draft. It is accepted once the owner approves that design.
- **Design:** [triage plane](../design/triage-plane.md) and [`vexplain-mcp`, validator & runner](../design/triage-plane/mcp-validator-runner.md).

## Context

In the pre-V1 design, the validator was a hardcoded Go table specific to container CVEs (`vulnerabilities__describe` with `fixedForInstalled: Yes`). The V1 framework supports arbitrary playbooks (CVEs, RBAC role reviews, certificates) without core code changes. Relying solely on human review without playbook-level checks would flood the SOC with weak `Proposed pass` verdicts.

## Decision

- **`vexplain-mcp` validates every `submit_verdict` in two deterministic stages:**
  1. **Core invariants (non-editable, in code):** every claim cites existing `ev-N` ledger entries; any `pass` or `skip` verdict cites at least one `Trusted` ledger entry (`External` and `Context` outputs alone are never sufficient, nor is a `Stale` record: one past its maximum age, or whose collector's heartbeat is stale).
  2. **Playbook validation rules (declarative CEL):** a `Playbook` may declare `spec.triage.validations` (`{name, expression, message}`) over `(case, verdict, ledger)` gating `pass` and `skip` verdicts—including coverage/completeness checks (no `holdAgainst` field is added to data-plane `Rule`s).
- **Fail-closed default:** a `Playbook` without an explicit `pass` validation rule rejects agent `pass` proposals (allowing `fail` and `warn` analysis only).
- **Human review remains mandatory:** every accepted `pass` proposal still starts as `Proposed` and waits for human acceptance before entering the data plane as `Evidence`.
- **One repair attempt:** a first rejection returns the validation errors as the tool result; a second rejection ends the `Assessment` with `NoVerdict` (`ValidatorRejected`).

## Considered Options

- **Core invariants + mandatory human review only (no playbook CEL):** simpler, but risks spamming the SOC with weakly grounded `Proposed pass` verdicts when a model over-interprets external text alongside an SBOM.
- **LLM-as-a-Judge:** non-deterministic, doubles token cost/latency, and can share blind spots with the primary model.
- **External webhook/gRPC validator plugins:** unnecessary operational overhead for V1; remains a future extension path alongside CEL.

## Consequences

- New playbooks get safe `fail`/`warn` triage out of the box with zero Go code changes, and unlock validated `pass` proposals via declarative CEL.
- Every `Proposed pass` reaching the SOC is pre-filtered against deterministic evidence requirements.
