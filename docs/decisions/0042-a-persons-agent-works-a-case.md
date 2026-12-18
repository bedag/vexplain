# 0042 A person's own agent can work a case

- **Status:** Accepted on 2026-12-17, from the owner's design session on the SOC's casework. It changes
  [0016](0016-a2a-dispatch-for-triage.md): not every case is handed out over A2A.
- **Design:** [the SOC's casework](../design/soc-casework.md), section 9.

## Context

vexplain's runner needs a model and a key for it, and a foreign agent needs somebody who runs it. Some sites have
neither, while their analysts have an agent of their own, for which they or their company pay. Such an agent speaks MCP,
and nobody can send it a case.

## Decision

- **An AgentProfile can leave its cases to people's agents:** the runner type `Interactive`, without a model. The
  playbook names the profile, so an admin decides it for each playbook.
- **The triage controller leaves such a case in its queue, and a person's agent takes it** through `vexplain-mcp`. The
  first entry of the run's ledger says who, and only one agent can write it. The controller then hands the case out to
  that person.
- **The person needs the right to read the evidence as well,** beside the one to investigate.
- **From there it is a run like any other:** the same tools, the same ledger, the same check of the proposal, and an
  Assessment that a Verdict decides.
- **A case goes back into its queue** when the person gives it back, and when the profile's time is up. Neither counts
  as a failure.
- **`maxConcurrentCases` bounds each person,** and not the profile, since there is no model of the site's to protect.

## Consequences

- A site without a model can have its open findings assessed.
- Cases move only while somebody's agent works on them. A schedule over many still needs a model of the site's.
- vexplain sees neither the model nor its tokens, and the evidence goes where the analyst's agent runs.
- `vexplain-mcp` gets no new right, and the triage controller still hands out every case.
- A case can wait for weeks, so the hub has to take it out of the queue once its finding is settled.

**Considered:**

- MCP's sampling, in which the server asks the client's model: few clients offer it, and MCP has deprecated it.
- vexplain's runner with a person's own subscription: some providers forbid a service to use a person's sign-in.
- A Lease for each case: one more object for each, where the ledger's first entry says the same.

**Precedents:** a self-hosted CI runner, which fetches its jobs; a ticket that somebody assigns to themselves.
