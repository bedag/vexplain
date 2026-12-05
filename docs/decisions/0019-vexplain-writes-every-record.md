# 0019 vexplain writes every record; collectors deliver over gRPC and offer no tools

- **Status:** Accepted on 2026-12-04, from the owner's design session.
- **Design:** [collector API](../design/collector-api.md), sections 3, 4 and 10.

## Context

The aggregated API servers (0011) would let any Kubernetes client write Evidence, as Kyverno and the Trivy Operator
write their reports. Before V1, collectors also served the agent's tools, and external MCP servers were Collectors
(`spec.mcp`), so one resource mixed trusted evidence with tools that the agent calls.

## Decision

- **Collectors deliver over gRPC, and vexplain writes every record.** vexplain calls each collector, checks what it
  delivers against what the collector declared, names each record and sets its `source` to the Collector's name. No
  collector holds write access to the API servers.
- **Collectors belong to the data plane alone.** They offer no tools to the agent, and `Collector.spec.mcp` goes. The
  triage plane serves the agent's tools itself.

## Consequences

- A rule author can rely on who delivered a record, and that it has the shape its collector declared.
- Provenance, names, checks and limits live in one place, vexplain's collector runtime.
- A collector can't be just any Kubernetes client: it serves the gRPC contract, with the Go SDK or from the proto in
  any language.

**Precedents:** CSI's drivers serve a gRPC contract that Kubernetes calls, and Kubernetes records what they return.
