# 0002 Evidence names its subject and the Kubernetes resources it concerns

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [data plane](../design/data-plane.md), section 2.

## Context

Joins between kinds of evidence, such as from an image to the workloads that run it, were written in Go code, once
for each use case. A design in which collectors declared paths into their data that point at other subjects was
judged too complex to follow.

## Decision

- **Every evidence record has a `subject`,** what it is about, and **`resources`,** the Kubernetes objects it
  concerns. vexplain reads these two; rules read the record's data.
- **A collector declares,** for each type it produces, its subject kinds, one or more when its records take one shape
  about each, and the Kubernetes kinds its records name.
- **vexplain doesn't check** that a collector may read the resources it names.

## Consequences

- An image's evidence reaches its workloads through `resources`, with no join in code.
- The Collector's status shows which kinds each collector touches.

**Precedents:** OCSF findings carry `resources`; OpenReports' results carry `resources`; Kubernetes Events name the
object they are `regarding` and a `related` one.
