# 0058 Whoever installs a collector binds its rights

- **Status:** Accepted on 2027-01-01, the owner's pick of three ways.
- **Design:** [who can read which Secrets](../design/secrets.md), section 6.

## Context

A collector declares what it needs from the Kubernetes API. Until now vexplain granted it, within two ceilings and
outside a deny list. Kubernetes lets a manager grant only what it holds. So both managers held the rights of every
collector, and any collector got what a built-in one has, by asking: `get` on every Secret by its name, and `list` on
every ConfigMap.

## Decision

- **vexplain grants a collector nothing.** It checks every 30 seconds whether the collector's account holds what the
  collector declares, and uses nothing of a collector that lacks a right.
- **The install binds the rights of the built-in collectors.** A collector from elsewhere comes with its role and its
  binding in one file.
- **A collector declares every right that it uses, and its role gives exactly these.** A test compares the two for each
  built-in collector, and the conformance kit does it for others. The one exception is the scanner's right on teams'
  pull secrets ([0056](0056-only-the-scanner-reads-secrets-of-other-namespaces.md)).

## Consequences

- Both managers lose every right that they held only to grant it, and their writes on roles and bindings.
- `spec.collectors` of the OperatorConfig, both ceilings with their labels, and `PermissionsNotAllowed` go.
- An admin can read in one file what a collector may do. An update that needs more rights needs that file again. Until
  it is applied, the collector is `MissingPermissions`.
- Deleting a `Collector` leaves its role and its binding.
- The names of the accounts and the roles, and the managers' namespaces, can't change after version 1, since others
  write them into files of their own.
- vexplain doesn't notice when a collector loses a right that it uses and doesn't declare. Its old records go on
  counting, and a pass that rests on them stands until the collector starts again.

**Considered:** vexplain goes on granting, without the deny list; vexplain binds roles that the install brings. The
design says why not, in section 10. A check in vexplain for rights that a collector holds and doesn't declare was left
out, since both managers would have to read every role and binding of the cluster for it.

**Precedents:** the Prometheus Operator, where an admin binds the role of the Prometheus pods; Crossplane, which granted
what a provider asked for and took that out in version 2; the OpenTelemetry Operator's chart, which by default doesn't
let it grant its collectors anything.
