# 0015 One standalone MCP server for agents and humans; collectors stay pure data plane

- **Status:** Proposed on 2026-12-03, with the triage plane's draft. It is accepted once the owner approves that design.
- **Design:** [triage plane](../design/triage-plane.md) and [`vexplain-mcp`, validator & runner](../design/triage-plane/mcp-validator-runner.md).

## Context

In the pre-V1 design, collectors exposed operations directly as agent tools over gRPC and external MCP servers were modelled as `Collector` resources (`spec.mcp`), blurring the boundary between the data plane and the triage plane (0001) and requiring agent workers to hold collector mTLS credentials.

## Decision

- **Collectors belong strictly to the data plane:** they deliver records over gRPC, which vexplain writes as `Evidence` into `cluster.*` / `fleet.*` (0019), and expose no agent tools.
- **`vexplain-mcp` is its own Deployment** in the triage plane, serving both internal agent runners and external clients (such as SOC analysts using `agy`, Claude, or `kagent`) over MCP Streamable HTTP on two distinct endpoints:
  - `/mcp/cases/{assessmentId}` (cluster-internal, authenticated by a short-lived case session token): enforces the `AgentProfile` tool allowlist, records every call into the `Ledger`, proxies allowlisted external `MCPServer`s, and validates `submit_verdict`.
  - `/mcp` (authenticated by user Kubernetes `TokenReview` + `SubjectAccessReview`): provides fleet and triage read/management tools without proxying shared external `MCPServer` service-account credentials.
- **All agent data access goes through `vexplain-mcp`:** reading `fleet.*` evidence and results, triggering on-demand data-plane enrichment (`request_evidence`, which asks vexplain on the hub rather than calling collectors directly), recording the `Ledger`, running the validator, and proxying allowlisted external `MCPServer` resources.
- **`vexplain-mcp` reaches the hub's operations through `vexplain_triage`:** it records an evidence request there, and the triage controller, which runs beside the hub's operations runtime, asks. `vexplain-mcp` holds no way into the hub's manager and no collector credential.
- **External interactive tools** that do not produce data-plane evidence (such as advisory page fetchers, wikis, CMDBs, or Jira) are configured as `MCPServer` resources in the triage plane, never as `Collector`s.

## Consequences

- Agent runners hold only the LLM API key and a case session token for `vexplain-mcp`; they never speak gRPC to collectors or hold collector CA access.
- Internal agents and human SOC assistants share one tool surface and one set of safety rules.
- On-demand evidence requested by an agent lands in `fleet.*` as reusable, typed `Evidence` that deterministic rules and future cases can also consume.
