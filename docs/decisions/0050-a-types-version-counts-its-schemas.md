# 0050 The number in an evidence type's name counts its schemas

- **Status:** Accepted on 2026-12-30, from the owner's review of the design.
- **Design:** [the versions of the APIs](../design/api-versions.md), section 6.

## Context

The built-in evidence types are named like `ch.bedag.vexplain.sbom.v1alpha1`. Every rule, playbook, role and dashboard
that reads a type names it. Once the type is promised ([0049](0049-beta-is-what-works-without-the-agent.md)), "alpha" in
its name is wrong, and to take it out later would change all of them.

## Decision

- **The six types of the data plane are `.v1` now:** config-secrets, exposure, presence, sbom, scanner.image-contents
  and vulnerable-packages.
- **The number goes up when a rule that reads the type would break.** It says nothing of how mature the type is: what
  vexplain promises is written in one place, for the kinds and the types alike.
- **`ch.bedag.vexplain.triage.v1alpha1` keeps its name,** since it belongs to the preview.
- **The hub knows the former names of what a cluster delivers,** in a record and in what a collector declares, and keeps
  both under the name of now. It is a list of the six names, so nobody else's type is ever renamed.
- **A type keeps its fields for the rules while clusters declare different schemas of it:** the schema counts that holds
  all that the others do. Until now such a type was read without one, and a rule could stop compiling
  ([0022](0022-collector-status-and-hub-heartbeats.md)).
- **What was kept before stays valid:** the ledger's entries under a former name are shown, and what a decision was
  based on has the same hash as before.
- **Rules, playbooks, roles and conditions name the new types.** One that names a former one finds no evidence, which
  never passes anything.

## Consequences

- Whoever wrote a rule, a playbook or a role for one of the six types changes its name once, at the hub's upgrade.
- The scanner looks at every image again after the hub's upgrade, since the hub's own answers go by the type's name.
  Until it has, a report shows an error for the image in place of its findings. They come back as new results, so how
  long each has been there starts over. So does the alert about overdue findings, which goes by the fewest of three
  days.
- An image that its registry no longer has can't be scanned again. Its workload runs on, and has no findings until it
  gets another image.
- What the hub's collectors stored under the former names stays until an admin deletes it, and makes the way back quick.
- A collector of one's own that takes or delivers one of the six types is changed together with the hub.
- The list for what clusters deliver goes when no cluster delivers a former name any more. The one for the ledger and
  the hash stays.

**Considered:**

- The names as they are, with a sentence that "alpha" doesn't count: nothing to change, and every rule would say alpha
  for good.
- Both names in a rule: it works for a rule's inputs and not in roles, conditions and dashboards.
- Collectors that deliver both names for some time: twice the evidence in every cluster, and twice the scans.
- No translation, with every cluster upgraded on the same day: many platforms can't.
- The SBOMs carried over to the new names: it would save one round of scans, and the findings of an image that its
  registry no longer has, with code that runs once.

**Precedents:** CloudEvents' primer, by which a type's name changes only when its data changes in a way that breaks who
reads it; RFC 6648, which advises against names that say experimental, since they stay when the thing no longer is.
