# 0046 A model reads what rules write, and a rule may not write what its type withholds

- **Status:** Accepted on 2026-12-23, from the owner's design session on what an analyst's trial of `vexplain-mcp`
  showed. It refines [0027](0027-rules-are-expressions.md) and changes section 5.3 of the
  [SOC's casework](../design/soc-casework.md).
- **Design:** [casework after the analyst trial](../design/casework-after-trial.md), section 5.

## Context

A result's message and properties are what its rules say about a finding: what to do, and the facts they decided on.
Models saw none of them but the three properties of the urgency, which only the engine writes, since a rule's text could
copy a field that its type withholds from models, such as a workload's owner. So an analyst's agent couldn't say why a
case was `Immediate`, though the rules knew. No rule that vexplain ships writes a withheld field, but nothing kept one
from doing so.

## Decision

- **Models read every message and every property of a result,** through `vexplain-mcp`'s lookups and the case file,
  quoted as text from others. The lookups also hand on the description of each rule that they name.
- **A rule may not write a withheld field.** When a playbook compiles its rules with its types' schemas, it refuses a
  message, a map of properties, or a variable that either uses, that reads a field marked `x-vexplain-withheld`. The
  playbook is then not `Ready`, with the reason `RuleInvalid`. That holds for every playbook, since a person's own
  agent reads them all ([0047](0047-a-persons-agent-reads-as-the-person.md)).
- **Nor may a key be one,** an input's or the playbook's findings key: a key is a name, and names show in labels and in
  the names of cases. A findings key on such a field gives the reason `Invalid`.
- **A decision may read it:** a condition, an outcome and an urgency choose among fixed values. When one of them fails,
  the result says which expression failed, and not why, since the error can quote what it read. The same holds for a
  match condition, which picks the cases that an agent works.
- **The marks are those of every declaration that the hub holds,** fresh or stale, and the SDK's own for a built-in
  type, as for evidence. So a cluster that is out of reach lifts no mark.

## Consequences

- "Withheld" means the same in rules as in evidence, and one mark in a schema says it.
- A new mark on a type that has shipped is a breaking change: a rule that writes the field stops compiling, and its
  playbook stops judging until the rule changes. Removing a mark breaks nothing.
- A schema that the check can't follow withholds all of its type, as it does from models today, and no rule may then
  write any of its fields.
- One bit of a withheld field can pass through a decision, as when a rule warns only for one owner. That is accepted.
- A result that was written before the check, or before a new mark, keeps its text until the hub judges it again.
- What a site's rules write goes to a model's provider, the site's or an analyst's. Who may write Rules and Playbooks
  guards that, as before.

**Considered:**

- Docs and RBAC on Rules alone: "withheld" would rest on every author's care.
- An allowlist of properties for models: a second list beside the schemas' marks, which every site would keep.
- No rule reads a withheld field at all: the simplest check, but no site could then rank by owner.
- A note that writes each fact behind an urgency, such as the workload's exposure: an outage of that collector would
  rewrite every result of its cluster.

**Precedents:** static taint tracking, as CodeQL and Semgrep follow data from a source to a sink; Kubernetes'
ValidatingAdmissionPolicy, whose CEL is checked against the types that it reads when it is compiled; SARIF, whose
results name a rule that the tool describes once.
