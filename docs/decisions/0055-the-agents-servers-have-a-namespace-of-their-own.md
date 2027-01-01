# 0055 The agent's servers have a namespace of their own, with their Secrets

- **Status:** Accepted on 2026-12-30. It adds a namespace to those of [0012](0012-hub-and-spoke.md).
- **Design:** [who can read which Secrets](../design/secrets.md), sections 4 and 5.

## Context

`vexplain-mcp` and `vexplain-agent` handle text from outside: a model's answers, other MCP servers' results, advisories.
Both read their Secrets in the hub's namespace, under any name that an admin gives them. RBAC can't select Secrets by a
label, so their Roles let them list every Secret there, among them the hub's token for each cluster and the key of its
certificate authority.

## Decision

- **`vexplain-mcp`, `vexplain-agent` and the advisories server run in `vexplain-triage`,** and the Secrets that an admin
  writes for them lie there. An admin can choose another name, or one namespace for everything, as for hub and spoke.
- **Neither holds a right on a Secret of the hub's namespace.** `vexplain-mcp` reads the ConfigMaps of the instructions
  there, which stay the hub's.
- **The hub's manager writes the three servers' certificates and its authority's certificate into that namespace.** It
  reads and changes those by name, and no other Secret there.
- **A hub runs without this part.** What people need to write Investigations and Verdicts belongs to the hub.

## Consequences

- Both programs can read each other's Secrets, and the keys of the three certificates.
- With everything in one namespace, both can read the clusters' tokens and the authority's key, as before.
- Whoever composes an install of the parts names a third one.

**Considered:** the Secrets named in the Roles; a namespace for the Secrets alone; a namespace for each program. The
design says why not, in section 10.

**Precedents:** Tekton runs its resolvers, which fetch from outside, in a namespace of their own. Cilium's agent reads
Secrets only in a namespace made for them.
