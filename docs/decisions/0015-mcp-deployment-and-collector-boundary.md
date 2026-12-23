# 0015 One MCP server, `vexplain-mcp`, is the agent's only way to evidence and tools

- **Status:** Accepted on 2026-12-04, with the triage plane's design. [0032](0032-people-write-as-themselves.md) and
  [0042](0042-a-persons-agent-works-a-case.md), accepted on 2026-12-17, change its last point: a person also writes, in
  their own name, and gets the case tools and the MCP servers' tools for a case that they took.
- **Design:** [triage plane](../design/triage-plane.md), sections 3, 11 and 15.

## Context

Before V1, collectors served the agent's tools, and the checks on what the agent read ran inside vexplain's own
worker. Collectors now belong to the data plane alone (0019), and agents that vexplain doesn't run are to take cases
too (0016).

## Decision

- **`vexplain-mcp` is a Deployment of its own, without state.** Every runner, vexplain's and a foreign one, reaches
  evidence and tools through it alone.
- **The agent has two channels:** the hub's evidence, limited to the types that the case's playbook names, and the
  tools of registered MCP servers, such as the advisories server. Data that needs no collector comes through a tool.
- **`vexplain-mcp` writes the ledger and checks every proposal** (0018), so safety doesn't depend on the runner.
- **An MCPServer resource registers a tool server.** It is never a Collector, and a collector offers no tools.
- **One endpoint, `/mcp`.** A runner gets the case tools; a person gets a read-only view, checked against their own
  rights, and never the MCP servers' tools.

## Consequences

- A runner holds the model's key and its own identity, and no credential of a collector or an MCP server.
- Asking a collector for a new record at the agent's request stays out of V1; no built-in collector answers on
  request.

**Precedents:** kagent's agents reach their tools through registered MCP servers; an API gateway holds the upstream
credentials that its callers never see.
