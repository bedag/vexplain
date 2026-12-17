# 0033 A person says yes in their own client before `vexplain-mcp` writes

- **Status:** Proposed on 2026-12-17, from the owner's design session on the SOC's casework. It builds on
  [0032](0032-people-write-as-themselves.md).
- **Design:** [the SOC's casework](../design/soc-casework.md), sections 6.2, 6.3 and 10.

## Context

It is an agent that calls `vexplain-mcp`, not the person. It can misunderstand, and what it reads can hold an
instruction that somebody planted. An Investigation costs tokens, and a Verdict that passes a finding takes it out of
everybody's sight. A client's own permission prompt shows what the model typed, and some clients approve such calls by
themselves.

## Decision

- **Every write asks first:** starting and stopping an Investigation, recording a Verdict and taking one back.
- **The server asks, in the person's client,** in three lines of its own, with numbers that it counted itself.
- **The yes is bound** to the person, the call and what the question was about: its numbers, and the very cases of a
  Verdict. It holds for ten minutes. If something has changed, it asks again. One yes never writes twice.
- **A client that can't ask writes nothing.** The tool returns the manifest and the command that applies it.

## Consequences

- The numbers are right even where the model misunderstood.
- It can't prove that a person read the question: a client can be set up to answer by itself. So whatever is written can
  be taken back, through the same tools.
- An agent without a person looks up, and starts and decides nothing.
- `vexplain-mcp` keeps a session for clients of an older protocol, since it can't ask them otherwise.

**Considered:**

- A second tool that confirms: the model can call it without asking anybody.
- A page of vexplain's own for the yes: it works in every client, and is a user interface to build and to run.
- Asking for Verdicts alone: an Investigation spends money, also one that a planted text asked for.

**Precedents:** Supabase's MCP server asks in the client before it spends money, with a signed state that is bound to
the user, the arguments and the price.
