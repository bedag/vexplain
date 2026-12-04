# 0016 Async A2A push dispatch replaces the CRD lease-claim queue

- **Status:** Proposed on 2026-12-03, with the triage plane's draft. It is accepted once the owner approves that design.
- **Design:** [triage plane](../design/triage-plane.md) and [`vexplain-mcp`, validator & runner](../design/triage-plane/mcp-validator-runner.md).

## Context

The pre-V1 triage plane coordinated agent workers through a pull-based claim/lease queue in `Assessment.status` (renewed every 20 s with a 30 s sweep). That created constant etcd write churn and was incompatible with `kagent`, which receives work over the Agent2Agent (A2A) protocol.

## Decision

- **The hub's triage controller dispatches cases asynchronously over A2A** (`tasks/send`, `tasks/get`, `tasks/cancel`) to the runner endpoint configured in the `AgentProfile`, passing a short-lived case session token for `vexplain-mcp`.
- **Both runners speak the same contract:** the built-in `vexplain-agent` exposes a minimal A2A endpoint, and `kagent` plugs in natively over A2A without a bespoke adapter.
- **In-flight task tracking** (`assessmentId`, `taskId`, `runnerURL`, retries) lives in `vexplain_triage` (0013), not in CRD leases. The triage controller runs with leader election and resumes tracking active A2A tasks after a restart.

## Considered Options

- **Keep pull-based CRD lease/claim workers:** rejected due to etcd write amplification and friction with `kagent`'s A2A model.
- **Synchronous HTTP dispatch per case:** rejected because investigations run up to 15 minutes and would break across proxies or hub restarts.

## Consequences

- Zero etcd lease churn and one central place enforcing concurrency and caps.
- A narrow internal `RunnerClient` interface isolates the controller from minor A2A protocol changes.
- If a stateless `vexplain-agent` pod crashes, `tasks/get` returns not-found, the controller revokes the case token in `vexplain-mcp`, and re-queues the case up to its retry limit.
