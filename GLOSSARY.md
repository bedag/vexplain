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

**Assessment**:
The record of the **Agent**'s work on one **Case**: its **Proposal** with its claims, or why there is none. One per
case, holding the latest run.
_Avoid_: Agent run, job, verdict

**Proposal**:
What the **Agent** concluded about a **Case**: an outcome with a reason and the claims it rests on. It settles nothing.
_Avoid_: Verdict, decision

**Verdict**:
The decision on a **Case**, which a person reviews: one per case, opened by the hub for a **Proposal** or written by
a person. It counts in the data plane only while it is in force, and comes back there only as **Evidence**.
_Avoid_: VexStatement, exception, suppression

**In force**:
Said of a **Verdict** that counts: decided on the case's current evidence, and a fail not rejected, or any other
outcome accepted.
_Avoid_: Active, valid

**Verdict collector**:
The **Collector** that delivers the **Verdicts** in force about each **Subject** as one **Record**, "no verdicts"
included.
_Avoid_: Triage collector, verdict writer

**Ledger**:
Everything the **Agent** was given and everything it called during a run, in full, as entries (`ev-1`, `ev-2`, …)
that are written once. Claims cite its entries.
_Avoid_: Chat history, trace

**Precedent**:
A reviewed **Verdict** on the same finding about another **Subject**, given to the **Agent** as context.
_Avoid_: Memory, similar case

**MCPServer**:
A tool server that the **Agent** may use through `vexplain-mcp`, registered by an administrator. Never a **Collector**.
_Avoid_: ToolServer, MCP collector
