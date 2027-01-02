# 0050 The number in an evidence type's name counts its schemas

- **Status:** Accepted on 2026-12-30, from the owner's review of the design. Changed on 2027-01-01: no former name is
  known any more, since no install is upgraded before version 1
  ([0049](0049-beta-is-what-works-without-the-agent.md)).
- **Design:** [the versions of the APIs](../design/api-versions.md), section 6.

## Context

The built-in evidence types had names like `ch.bedag.vexplain.sbom.v1alpha1`. Every rule, playbook, role and dashboard
that reads a type names it. Once the type is promised, "alpha" in its name is wrong, and to take it out later would
change all of them.

## Decision

- **The six types of the data plane are `.v1`:** config-secrets, exposure, presence, sbom, scanner.image-contents and
  vulnerable-packages.
- **The number goes up when a rule that reads the type would break.** It says nothing of how mature the type is: what
  vexplain promises is written in one place, for the kinds and the types alike.
- **`ch.bedag.vexplain.triage.v1alpha1` says alpha,** since it belongs to the preview.
- **A type keeps its fields for the rules while clusters declare different schemas of it:** the schema counts that holds
  all that the others do ([0022](0022-collector-status-and-hub-heartbeats.md)). Without this, a rule could stop
  compiling while a collector's new version rolls out.
- **Rules, playbooks, roles and conditions name a type in full.** One whose input, findings or `evidence` name a
  type that nothing delivers passes nothing new. vexplain can't see a name inside a `matchConditions` expression,
  or one that a validation compares with `type`.

## Consequences

- A type with the next number is a type of its own. Whoever reads it changes the name in their rules, playbooks, roles
  and dashboards.
- A collector of one's own that takes or delivers one of the six types names it as vexplain does.

**Considered:**

- The names as they were, with a sentence that "alpha" doesn't count: nothing to change, and every rule would say alpha
  for good.
- The former names known for some time, in what a cluster delivers and in the ledger: built, and taken out before the
  first release, since only an older install has them.
- Both names in a rule: it works for a rule's inputs and not in roles, conditions and dashboards.

**Precedents:** CloudEvents' primer, by which a type's name changes only when its data changes in a way that breaks who
reads it; RFC 6648, which advises against names that say experimental, since they stay when the thing no longer is.
