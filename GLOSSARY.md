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
