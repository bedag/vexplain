# vexplain

A framework that turns security data about a fleet's Kubernetes resources into short, explained verdicts: collectors
deliver evidence, rules judge it, and playbooks report it.

## Collectors and evidence

**Collector**:
A package that brings evidence from one kind of source into vexplain through the collector API. It never writes
evidence itself and offers no tools to the agent.
_Avoid_: Scanner (one kind of collector), tool server, MCP collector

**Record**:
The current state of one fact of one **Evidence type** about one **Subject**, from one **Collector**: replaced when
the fact changes, deleted when it is gone.
_Avoid_: Event, scan result, finding

**Evidence type**:
The reverse-DNS, versioned name of a kind of fact, with its data's schema, such as
`ch.bedag.vexplain.presence.v1alpha1`.
_Avoid_: Event type, schema name

**Subject**:
What a **Record** is about: a Kubernetes object, or a thing that a **Collector** introduces, such as an image by its
digest.
_Avoid_: Target, asset

**Introduced kind**:
A **Subject** kind that isn't a Kubernetes kind, declared by a **Collector**, such as `vexplain.bedag.ch/Image`.
_Avoid_: Virtual kind, custom kind

**Source**:
The **Collector** that delivered a **Record**, as vexplain recorded it.
_Avoid_: Producer (for one record's origin), feed

**Stream**:
A **Collector**'s records as a watch: their current state, then each change.
_Avoid_: Feed, subscription, event stream

**Operation**:
What vexplain asks a **Collector** to do for one **Subject**. Its answer is a **Record**, "no" included.
_Avoid_: Tool, job, scan (one operation)

**Feed**:
Data that a **Collector** keeps of its own and updates, such as a vulnerability database. A new version makes the
answers built on it stale.
_Avoid_: Source, database (one kind of feed)

**Catalog**:
Everything that the fleet's **Collectors** declare: the kinds they introduce and, for each **Evidence type**, its
subject kinds, resource kinds, schema and maximum age.
_Avoid_: Registry, capabilities (one collector's part)

**Coverage**:
The share of its **Subject** that a **Record**'s **Collector** could look at, in percent, as the **Evidence type**
defines it.
_Avoid_: Completeness, confidence

## Data plane

**Evidence**:
**Records** as vexplain stores and serves them: one `Evidence` object per **Record**, a cluster's in its spoke API
server and the fleet's in the hub API server.
_Avoid_: Scan output, raw data

**Rule**:
A deterministic check over **Evidence** that settles a finding with an outcome, holds it open as a guard, or attaches properties as a note.
_Avoid_: Policy check, filter

**Playbook**:
A use-case definition naming a **Subject** kind, report kinds, optional findings, and its **Rules**, which run in list order unless a priority says otherwise; it joins the data plane and the triage plane.
_Avoid_: Pipeline, composition

**Result**:
The deterministic outcome (`pass`, `fail`, `warn`, `skip`, or `error`) of evaluating one **Playbook** on one finding of a **Subject** for one Kubernetes resource.
_Avoid_: Finding status, sheet entry

**Report**:
The aggregated view of all **Results** for a single Kubernetes resource, stored on that resource's cluster.
_Avoid_: WorkloadReport, summary object

## Triage plane

**Investigation**:
A user-created request targeting one **Playbook** that selects open **Cases** via CEL conditions, sets caps and triggers (`Once`, `Schedule`, `Continuous`), and summarizes impact and outcomes.
_Avoid_: Scan job, query, alert rule

**Case**:
A single open finding identified by `(playbook, subject, findingKey)` that the triage plane can investigate once across all resources sharing that **Subject**.
_Avoid_: Alert, ticket, workload finding

**Assessment**:
A lean record of a single agent run on a **Case**, storing model metadata, token usage, validation outcome, and a reference to its **Ledger**.
_Avoid_: Agent run, job

**Verdict**:
A durable, human-reviewable, subject-wide judgment (`pass`, `fail`, `warn`, or `skip`) with review state, reason, optional remediation, and use-case properties that re-enters the data plane only as **Evidence** once active.
_Avoid_: VexStatement, exception, suppression

**Verdict collector**:
The part of the hub's manager that delivers the active **Verdicts** about each **Subject** as one **Record**, "no
verdicts" included. The one **Collector** that is no package, since its subject kinds follow the **Playbooks**.
_Avoid_: Triage collector, verdict writer

**Ledger**:
The immutable audit log of every tool call and full output recorded during an **Assessment**, keyed by evidence IDs (`ev-1`, `ev-2`, …).
_Avoid_: Chat history, trace

**MCPServer**:
An external interactive tool endpoint used exclusively by the triage plane behind the safety core, separate from data-plane **Collectors**.
_Avoid_: ToolServer, MCP collector
