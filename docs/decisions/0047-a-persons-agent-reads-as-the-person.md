# 0047 A person's own agent reads what the person may read

- **Status:** Accepted on 2026-12-23, from the owner's decision on the design that follows an analyst's trial of
  `vexplain-mcp`. It replaces an anti-goal in section 2 of the [SOC's casework](../design/soc-casework.md), and changes
  its section 5.3.
- **Design:** [casework after the analyst trial](../design/casework-after-trial.md), section 2.1.

## Context

Two kinds of models read vexplain. vexplain's own agent works a queue by itself, with a model that an admin chose, and
gets only the playbooks with a triage section. A person's own agent reads through `vexplain-mcp`, for somebody who
signed in. The casework design held it to what vexplain's own agent may see. The owner wants `vexplain-mcp` to serve any
question about vexplain, and held to that, it would have to leave out every playbook without a triage section.

## Decision

- **A person's agent may read what the person may read,** whichever playbook it belongs to, as far as `vexplain-mcp` has
  a tool for it. `vexplain-mcp` asks for the person's rights before each answer.
- **A field that its type withholds stays hidden from every model,** also where the person may read it.
- **`spec.triage` stays the switch for vexplain's own agent alone,** since it runs with nobody asking.
- **What a person's agent may write stays as it is:** Investigations and Verdicts, after the person's yes, and a
  proposal for a case that they took.

## Consequences

- Whoever binds the role to read decides what a person's model provider gets. Kubernetes' rights don't tell playbooks
  apart there: whoever may list results reads every playbook's, also where a ConfigMap holds a credential, though never
  its value.
- No playbook's rules may write a withheld field, with a triage section or without
  ([0046](0046-models-read-what-rules-write.md)).

**Considered:**

- The triage section as the switch for a person's agent too: the person reads the rest with kubectl, and so does an
  agent that runs it for them, so it would keep little back and send people around `vexplain-mcp`.

**Precedents:** OWASP's advice to run a model's tools in the user's context (LLM06:2025); GitHub's MCP server, which
reaches no more than the user or the app whose credential it holds.
