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
`ch.bedag.vexplain.presence.v1`. The number counts its schemas: it changes when a **Rule** that reads the type would
break.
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
Everything that the fleet's available **Collectors** declare, gathered on the hub from their **Heartbeats**: the kinds
they introduce and, for each **Evidence type**, its subject kinds, resource kinds, schema and maximum age.
_Avoid_: Registry, capabilities (one collector's part)

**Heartbeat**:
What a cluster's **Collector** declares and when each of its **Streams** was last renewed: the Collector's status on its
cluster, which the hub keeps as a `CollectorHeartbeat`. A collector not renewed within its grace is unavailable, and
its **Records** from that cluster are stale.
_Avoid_: Lease, health check

**Coverage**:
The share of its **Subject** that a **Record**'s **Collector** could look at, in percent, as the **Evidence type**
defines it.
_Avoid_: Completeness, confidence

## Data plane

**Evidence**:
**Records** as vexplain stores and serves them: one object per **Record**, a `SpokeEvidence` in its cluster's spoke API
server and a `HubEvidence` in the hub API server for the fleet's.
_Avoid_: Scan output, raw data

**Evidence row**:
A **Record**, or one entry of a list in it, as the hub shows it in a table: an `EvidenceRow`. It can also be a value,
such as a package's name, and how many subjects hold it. The hub makes it from the records, and nobody writes it.
_Avoid_: Fleet row, entry, view

**Rule**:
A deterministic check over **Evidence** that settles a finding with an outcome, holds it open as a guard, or attaches properties as a note.
_Avoid_: Policy check, filter

**Playbook**:
A use-case definition naming a **Subject** kind, report kinds, optional findings, and its **Rules**, which run in list order unless a priority says otherwise; it joins the data plane and the triage plane.
_Avoid_: Pipeline, composition

**Result**:
The deterministic outcome (`pass`, `fail`, `warn`, `skip`, or `error`) of evaluating one **Playbook** on one finding of a **Subject** for one Kubernetes resource.
_Avoid_: Finding status, sheet entry

**Urgency**:
How soon somebody has to act on a finding: `Immediate`, `OutOfCycle`, `Scheduled` or `Defer`, in the words of SSVC. A **Rule** gives it, whatever the outcome.
_Avoid_: Severity (how bad it is), priority (the order of rules), criticality

**Needs action**:
Said of a **Result** that isn't settled as pass or skip and whose **Urgency** is `Immediate` or `OutOfCycle`. The hub labels it.
_Avoid_: Open (it can be open and not urgent), alert

**Report**:
The aggregated view of all **Results** for a single Kubernetes resource, stored on that resource's cluster: a `ResourceReport` in the resource's namespace, or a `ClusterResourceReport` for a cluster-scoped resource.
_Avoid_: WorkloadReport, summary object

## Triage plane

**Investigation**:
A person's request to have the open **Cases** of one **Playbook** investigated: which cases, how many, and when.
_Avoid_: Scan job, query, alert rule

**Case**:
One finding of one **Playbook** on one **Subject**, judged once for every resource that shares the subject. It is open
while one of its **Results** is warn.
_Avoid_: Alert, ticket, workload finding

**Agent**:
A model that a **Runner** drives through one **Case**, with the evidence its playbook names and with tools.
_Avoid_: Bot, worker

**Runner**:
The program that takes a **Case** over A2A and drives a model through it: vexplain's own, or a foreign one.
_Avoid_: Worker, agent (the runner drives it)

**Person's agent**:
An agent that a person runs in a client of their own and that reaches vexplain through `vexplain-mcp`. It looks up,
investigates and decides in that person's name, and works a **Case** where no **Runner** does.
_Avoid_: Assistant, runner (nobody sends it a case)

**Author**:
The person whose decision a **Verdict** is as it stands now, or who started an **Investigation**.
_Avoid_: Decided-by (whether a person or the agent decided), creator

**Assessment**:
The record of the **Agent**'s work on one **Case**: its **Proposal** with its claims, or why there is none. One per
case, holding the latest run.
_Avoid_: Agent run, job, verdict

**Proposal**:
What the **Agent** concluded about a **Case**: an outcome with a message and the claims it rests on. It settles
nothing.
_Avoid_: Verdict, decision

**Verdict**:
A person's decision: it selects **Assessments**, one or many, and states the outcome for them, confirming what the
**Agent** proposed or overruling it. It replaces the VexStatement, and what it decides comes back into the data plane
only as **Evidence**.
_Avoid_: VexStatement, exception, suppression, review

**Standing Verdict**:
A **Verdict** that also decides **Assessments** that come later, since it selects them by what they share and not by
their names.
_Avoid_: Policy, rule, global verdict

**In force**:
Said of an **Assessment** that counts: made on the case's current evidence, and decided by a **Verdict**, or
proposing a fail that no Verdict overruled.
_Avoid_: Active, valid

**Ledger**:
Everything the **Agent** was given and everything it called during a run, in full, as entries (`ev-1`, `ev-2`, …)
that are written once. Claims cite its entries.
_Avoid_: Chat history, trace

**MCPServer**:
A tool server that the **Agent** may use through `vexplain-mcp`, registered by an administrator. Never a **Collector**.
_Avoid_: ToolServer, MCP collector
