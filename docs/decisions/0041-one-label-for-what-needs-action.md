# 0041 The hub labels what needs action, by step, and only a changed fact or a decision takes it off

- **Status:** Accepted on 2026-12-17, from the owner's design session on what needs action. It builds on
  [0039](0039-a-rule-says-how-soon-to-act.md).
- **Design:** [what needs action now](../design/needs-action.md), sections 8 to 11.

## Context

Dashboards, alerts and the analyst's agent would each work out from a result's properties whether it needs action, and
read every result for it. They would soon disagree.

## Decision

- **The hub labels a result** `fleet.vexplain.bedag.ch/needs-action`, with its step as the value, when the step is
  `Immediate` or `OutOfCycle` and the outcome is neither pass nor skip. The label derives from the result's fields,
  and the hub API server refuses one that disagrees with them.
- **An error is on the list too,** so that a rule that fails on a finding doesn't hide it.
- **Only a changed fact or a decision takes a finding off:** the fix runs, a person's Verdict says pass or skip, or a
  rule, which can be the site's own, passes or skips it or gives a lower step. That its owner was told doesn't.
- **Only `Immediate` raises an alert,** and only when there are more such findings than the day before: more in all,
  or more that have been `Immediate` for over three days. None is raised while a collector whose records the playbook
  reads is away. `OutOfCycle` stays on the list without one.
- **vexplain keeps no due dates.** How long is too long is a limit in the alert rule.

## Consequences

- Every reader lists the same findings, with one selector.
- The urgent ones can be listed alone, however many there are below them.
- While a playbook isn't Ready, as when one of its rules no longer compiles, its findings leave the list. Whoever
  shows the list shows that too.
- A finding that rests on missing evidence alone leaves it until the evidence is back. Its result names what is
  missing.
- Nobody is alerted when a newly exploited vulnerability only runs where nothing outside reaches it.
- A backlog that stays is a number on a dashboard, and nobody is reminded of it.
- A Verdict reaches only what the rules leave open, and its pass holds for its image. A rule of the site's own reaches
  the rest, and has no end date.
- The SOC sees what it has told until it is fixed. An acknowledgement, as monitoring systems have it, can follow
  without a change to the label.

**Considered:**

- One value for both steps: the many `OutOfCycle` would bury the few `Immediate`.
- CISA's due date for each vulnerability: it follows the exposure at US agencies, and has long passed for most of the
  catalog.
- A finding that moves aside once its owner was told: most are settled by a rule, so nothing exists yet to write it
  on.
- An alert for as long as any finding is older than three days: with a backlog it never ends, and tells nobody when
  more become overdue.
- A finding that is accepted until a date, as Red Hat's ACS and DefectDojo have it: a feature of its own, for later.

**Precedents:** the label `severity` that Prometheus alerts are routed by; CISA's three days for a vulnerability that
is exploited, public and can be automated.
