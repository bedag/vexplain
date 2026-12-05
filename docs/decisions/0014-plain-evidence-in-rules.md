# 0014 Rules read plain evidence, and reach other kinds by key

- **Status:** Accepted on 2026-11-27, from the owner's design session; its amendments of 2026-11-28 await the owner's
  confirmation.
- **Design:** [data plane](../design/data-plane.md), sections 3 and 6.2.

## Context

A rule's `finding` was compiled into the engine as the vulnerability scanner's Go type, the hub took only one
findings type, and the join from a workload to the answers about its entry points was written in Go. vexplain may one
day ship no collectors of its own, so nothing in it may depend on one.

## Decision

- **A rule's CEL sees** its inputs by name, each record's envelope under `meta`, the `finding` that the playbook picks,
  the rule's own `variables`, standard CEL and Kubernetes' CEL libraries. Nothing in vexplain names a collector's type,
  and vexplain adds no functions of its own.
- **What is specific to one ecosystem is the collector's work,** and arrives as a field of its evidence.
- **An input's record follows from its type's subject kinds:** the subject's, the resource's, or its namespace's. For
  evidence about any other kind, the input names its key with `key` or `keys`, from the finding and the inputs before
  it, such as the ID of the vulnerability being judged or the host names that a workload's exposure lists. A type read
  by key has one subject kind, since a key is a name that two kinds could each hold.

## Consequences

- Rules are type-checked against the schemas that collectors declare.
- The engine keeps which records a run read by key, and asks a type's collectors about a key with no record yet.
- Records that point at a resource, such as a Role's bindings, are not a way to pick records in V1. They can be added
  when a use case needs them.

**Precedents:** Kyverno's `context` entries load data by a reference before a rule runs; ValidatingAdmissionPolicy
binds a parameter object through `paramRef`.
