# 0059 Validations read evidence by name, and the Playbook alone checks them

- **Status:** Accepted on 2027-01-01, by the owner, and the fourth limit below on 2027-01-02.
- **Design:** [triage plane](../design/triage-plane.md), sections 6.1, 12.1 and 12.2. It refines
  [0018](0018-two-stage-validator.md).

## Context

A playbook's validations say what a pass needs. One that wants something absent, such as "no record says that the image
runs in shop", read the run's ledger, which holds only what the agent was given or read. So it was also true when the
record wasn't there or the type's name was misspelled. A standing Verdict can make such a pass count without anyone
reading it.

## Decision

- **Each type under a playbook's `triage.evidence` has a `name`,** and a validation reads the records of an included type
  as `evidence.<name>`. The ledger is no variable any more.
- **A name that isn't under `include` doesn't compile, and a name without a record fails.** Both refuse the pass. So does
  a field that no record has, outside the record's `data`.
- **The Playbook's controller alone checks the triage section,** and writes the condition `TriageValid` and an event.
  Investigations, queued cases, `take_case` and `submit_proposal` rely on the condition, and wait while it is older than
  the Playbook.
- **The SOC is told.** `vexplain_ready` has a series for the triage section, and the alert on it fires.
- **The condition depends on the Playbook's text alone.** Whether a type is served depends on the collectors, and stays
  with the Investigation.
- **A wrong triage section never holds up the rules,** and the controller that compiles them doesn't import the agent's
  code.

## Consequences

- One wrong expression in the section stops every case of its playbook. The rules keep judging.
- A type that a validation reads is in every case, which then waits while the record is missing or stale.
- Each edit of a Playbook holds its cases until the controller has checked it.
- While the hub's manager is down, no case of a playbook that was just edited can be taken, and no proposal for it is
  accepted.
- A case whose run ended without a verdict because of a wrong expression isn't asked again by itself. Deleting its
  Assessment has it judged again.
- A wrong pass can still get through in four ways: a validation wants something absent of `proposal.cited`; it asks, as
  with `has(…)`, whether a field of a record's `data` or its `coveragePercent` is there, and the field's name is
  misspelled, gone or a detail, or the record states no coverage; it asks for one record that is fine; or it asks a list
  that the record cuts, or that leaves out what is outside vexplain's scope. The owner accepted all four.

**Considered:** one fixed form for reading the ledger, checked in the code; the names inside the ledger's entries; the
guide alone; the same check in each place that relies on the Playbook; a list for the results of tools.

**Precedents:** the inputs of vexplain's own rules, which have a name and a type; the variables of Kubernetes'
ValidatingAdmissionPolicy, which an expression reads as `variables.<name>` and which don't compile when they aren't
declared; Gateway API, where an object's controller writes what it found as a condition with `observedGeneration`.
