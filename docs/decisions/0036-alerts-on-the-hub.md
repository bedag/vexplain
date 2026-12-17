# 0036 vexplain ships its alerts for the hub, and their main job is to say when the picture can't be trusted

- **Status:** Accepted on 2026-12-17, from the owner's design session on metrics.
  It builds on [0035](0035-counts-and-times-from-each-part.md).
- **Design:** [metrics](../design/metrics.md), sections 3 to 9.

## Context

A security tool that has gone blind looks like a clean fleet. Nobody looks at a dashboard all day, so somebody has to
be told. Who that is differs from install to install, and each admin routes alerts in their own way.

## Decision

- **The alerts' main job is to say when the picture can't be trusted:** a part of it is old, configuration isn't in
  effect, or something can't be judged.
- **The others say that somebody has to act, or that the agent can't work:** a proposal waits for a verdict for three
  days, more findings need action now than the day before or have done so for three days, a model or a tool only fails.
- **vexplain ships rules, and no more.** They run where the hub is scraped, and a release carries them in a file of
  their own, since they need the Prometheus Operator's kinds. Who is told, and how often, is Alertmanager's.
- **The limits stand in the rules,** where an admin changes them in an overlay.
- **One problem raises one alert:** whatever gets old of one cluster is one alert, and a rule stays quiet while another
  one tells of its cause.
- **An alert fires for as long as it is true.** Only three speak for a day: when findings are new, when more of them
  become overdue, and when a record is refused. A backlog that stays is a number on a dashboard.
- **While the hub hears nothing of a cluster whose collectors are alive, only an alert says so.** The heartbeats stay
  as [0022](0022-collector-status-and-hub-heartbeats.md) and [0026](0026-workers-per-spoke.md) have them, so the
  cluster's records go on counting as current.
- **vexplain doesn't watch its own pods,** their restarts, memory and disk. The platform does.

## Consequences

- Until somebody acts on the alert, the passes of such a cluster rest on old copies.
- Where the hub isn't scraped, nobody is told anything.
- While a collector that a playbook reads is away, nobody is told of the playbook's new findings, only of the collector.
- Nobody is reminded of findings that stay overdue.
- The rules are tested with promtool, since a rule that never fires looks like a healthy fleet.

**Considered:**

- Alerts for each group of readers, such as the SOC and the platform's admins: vexplain would have to know who they
  are.
- Letting the records of a cluster that the hub can't hear go stale: tried, and it works. The owner keeps what a
  heartbeat means.
- Limits in vexplain's own configuration: a second place for what the rules hold.
- A due date on each finding: every rollout would start it anew.
- An alert for as long as any finding is overdue: with a backlog of weeks it never ends, and hides that more become
  overdue.

**Precedents:** kubernetes-mixin alerts after 15 minutes when a controller hasn't picked up a change; the community's
alerts for Argo CD and cert-manager say when an application is out of sync or a certificate isn't ready; DefectDojo
speaks again when a finding passes its deadline.
