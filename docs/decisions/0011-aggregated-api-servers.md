# 0011 Evidence, results and reports live in vexplain's own aggregated API servers

- **Status:** Accepted on 2026-11-27, from the owner's design session.
- **Design:** [architecture](../design/architecture.md), section 10; [data plane](../design/data-plane.md), section 8.

## Context

etcd refuses objects above about 1.5 MiB. Verdict sheets grew past it, and the evidence of large images couldn't be
stored at any setting. Policy reports on large clusters press on etcd too.

## Decision

- **Every cluster runs a spoke API server** for its evidence and reports; **the hub runs a hub API server** for the
  fleet's evidence, the results and the fleet view. They are one binary in two modes.
- **Both build on `k8s.io/apiserver`** with vexplain's own storage in SQL: SQLite embedded first, PostgreSQL later
  through the same SQL, tested against both from the first day.
- **Evidence refuses server-side apply** with a clear error, since apply would track every field of a record that
  can be tens of MiB. Writers create or update it.
- **Nothing in them needs a backup or a migration:** a store that is lost or replaced is filled again from its sources.

## Consequences

- kubectl, RBAC and watch work as for any resource, with the data outside etcd.
- With SQLite, a server runs one replica; while it is down, deleting a namespace in its cluster waits.
- Watch and resource versions are vexplain's to implement in its storage.

**Precedents:** metrics-server, Kyverno's reports-server and Kubescape's storage build aggregated API servers on
`k8s.io/apiserver`; k3s and Grafana start on SQLite and take an external database by configuration.
