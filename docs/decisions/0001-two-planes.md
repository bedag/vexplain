# 0001 Two planes, joined by the playbook

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [architecture](../design/architecture.md), section 3.

## Context

vexplain started as a CVE triage operator. Its rules, its verdict sheets and the agent's cases depended on each
other in a loop, so the rules couldn't run without the agent's code.

## Decision

- **The data plane** gathers evidence and judges it with rules, continuously: collectors, evidence, rules,
  playbooks, the engine, results and reports.
- **The triage plane** takes what no rule settled to the agent and keeps what people accept: Investigations, the
  agent, Assessments and accepted verdicts. Its name is the SOC's word for the first analyst's work on a case.
- **The playbook joins them:** it decides which findings are open, and reports what the triage plane decided.
- **The way back is evidence.** The triage plane's outcomes enter the data plane only as evidence that a collector
  produces, which a playbook's rules read, never as Results.

## Consequences

- The data plane runs without the triage plane, and can be rebuilt without touching it.
- vexplain is a framework: CVEs and role reviews are both collectors, rules and playbooks.

**Precedents:** SOAR platforms and TheHive split detection data from case work the same way.
