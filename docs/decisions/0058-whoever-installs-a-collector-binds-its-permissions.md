# 0058 Whoever installs a collector binds its permissions

- **Status:** Accepted on 2027-01-01, the owner's pick of three ways. The health check came with the owner's review of
  the design on the same day.
- **Design:** [who can read which Secrets](../design/secrets.md), section 6.

## Context

A collector declares what it needs from the Kubernetes API. Until now vexplain granted it, within two ceilings and
outside a deny list. Kubernetes lets a manager grant only what it holds. So both managers held the permissions of every
collector, and any collector got what a built-in one has, by asking: `get` on every Secret by its name, and `list` on
every ConfigMap.

When a collector's network was cut or its token refused, nothing noticed. Its old records went on counting, and a pass
that rested on them stood.

## Decision

- **vexplain grants a collector nothing, and a collector declares nothing.** Whoever installs it binds a role to its
  account.
- **The install binds the permissions of the built-in collectors.** A collector from elsewhere comes with its role and
  its binding in one file.
- **A collector's health check fails while it can't read its source.** For a collector that watches Kubernetes objects,
  the SDK reads one object of each kind at every check. The author adds one line for it. vexplain checks every 30
  seconds. While the check fails, it opens no stream from the collector and asks it for nothing, and the collector's
  records are stale once its grace is over. After a failure the check passes again only once the collector's watches
  have started again, since until then it holds its old records.

## Consequences

- Both managers lose every permission that they held only to grant it, and their writes on roles and bindings.
- `spec.collectors` of the OperatorConfig, both ceilings with their labels, the declared permissions in the collector
  API, and the reasons `PermissionsNotAllowed` and `MissingPermissions` go.
- An admin can read in one file what a collector may do. An update that needs more permissions needs that file again.
  Until it is applied, the collector is `CollectorFailing`.
- Deleting a `Collector` leaves its role and its binding.
- vexplain doesn't notice when an author leaves the health check out. The old records of such a collector go on counting
  while it can't read.
- A collector's health depends on its cluster's API server, and the SDK's check on the way in which client-go's
  informers ask. Nobody promises that way, so a test guards it.

**Considered:** vexplain goes on granting, without the deny list; vexplain binds roles that the install brings; the
manager compares what a collector declares with what its account holds; a check at the collector's start alone. The
design says why not, in section 10.

**Precedents:** the Prometheus Operator, where an admin binds the role of the Prometheus pods; Crossplane, which granted
what a provider asked for, took that out in version 2, and doesn't check a provider's permissions; the OpenTelemetry
Operator's chart, which by default doesn't let it grant its collectors anything.
