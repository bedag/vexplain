# 0028 The triage collector brings what counts back as one record per subject

- **Status:** Proposed on 2026-12-13, from the owner's design session on the triage collector. It refines
  [0017](0017-generic-verdicts.md), and builds on [0001](0001-two-planes.md),
  [0019](0019-vexplain-writes-every-record.md), [0021](0021-no-is-an-answer.md) and
  [0027](0027-rules-are-expressions.md).
- **Design:** [triage plane](../design/triage-plane.md), section 10.

## Context

A decision of the triage plane showed on its Assessment, and in no report. The owner ruled on 2026-11-29 that the
triage plane's outcomes come back only through a collector that produces evidence, never as results, and on
2026-12-10 that a collector reads the triage plane's assessments and writes evidence, while the triage plane itself
writes nothing into the data plane. A report reader needs to see where each finding stands: decided and by whom, on
hold for a person, or without a verdict.

## Decision

- **A collector of the hub, the triage collector,** reads Playbooks and Assessments and copies what each Assessment's
  status says counts. It decides nothing.
- **One record per subject,** of the type `ch.bedag.vexplain.triage.v1alpha1`, lists every case about that subject:
  its playbook, its finding's key, its state (`Decided`, `AwaitingVerdict`, `NoVerdict`, `Investigating` or
  `Superseded`), the outcome that counts or `""`, a message, and the properties a report shows. A subject with no case
  gets a record with an empty list.
- **It answers through `EverySubject` operations,** one per subject kind of the playbooks with a `triage` section, and
  a changed Assessment asks its subject again through the collector's feed.
- **One rule per playbook reads it,** the triage rule, which matches its playbook's case by the whole finding key and
  hands on the case's outcome, message and properties.
- **The decision's properties pass through as they are;** the collector's own `triage.*` keys win over them. A Verdict
  names no person: `triage.decided-by` and `triage.verdict` say who decided, and the audit log who wrote the Verdict.
- **A warn held open for missing or stale evidence opens no case.** The engine marks it with the property
  `missingEvidence`, so while the triage collector is away its held-open findings wait instead of going to the agent.
- **vexplain doesn't refuse the triage type in a case's evidence;** the guide warns against it, and `maxCases` bounds
  the runs it would cost.

## Consequences

- Every report shows the triage plane's state of each finding that has a case, pending states included, without a
  second writer of results.
- Every pass of a playbook that lists the triage rule waits for the subject's triage record, and the triage collector
  joins the parts whose outage holds passes open.
- A second playbook copies the triage rule with its own name and key, until rules see their context.
- A decision shows one engine run after the Assessment changed.

**Precedents:** Trivy and Grype consuming VEX, from documents, repositories and attestations attached to an image;
the vulnerability `analysis` of CycloneDX, kept per component in a product's BOM; OpenVEX's statements, whose status
and justification travel as the decision's properties.
