# 0020 A record keeps CloudEvents' names, and a collector's stream works like a Kubernetes watch

- **Status:** Accepted on 2026-12-04, from the owner's design session.
- **Design:** [collector API](../design/collector-api.md), sections 6 and 7.

## Context

Collectors delivered CloudEvents. A CloudEvent reports something that happened, once, and its `subject` is a string;
an extension attribute holds one value, so the resources that a fact concerns could only travel as a JSON string.
Evidence is current state: a record is replaced when its fact changes and deleted when the fact is gone, as a
Kubernetes object is.

## Decision

- **A record has fields of its own, each named after the standard that owns it:** CloudEvents' `type`, `source`,
  `subject`, `time` and `data`; Gateway API's references for the shape of `subject` and `resources`; OCSF's and
  OpenReports' `resources`; HTTP's `Content-Encoding` as `dataContentEncoding`.
- **A collector's stream works like a Kubernetes watch:** `ADDED`, `MODIFIED` and `DELETED` events, and a `BOOKMARK`
  that ends the initial events, as Kubernetes' watch-list marks it.
- **Only `data` is ever compressed,** with gzip, above a size threshold, per record, as HTTP compresses a response.

## Consequences

- Kubernetes users read a collector's stream as they read `kubectl get --watch`, and CloudEvents users recognise the
  record's fields.
- vexplain gives up CloudEvents' tooling on the wire; nothing used it.
- A record is no in-toto Statement, but for an image it maps onto one: the digest as the subject, `type` as the
  predicate type and `data` as the predicate, so signed evidence stays possible.

**Precedents:** Kubernetes' watch and its watch-list; HTTP's `Content-Encoding`; a ConfigMap's `binaryData`.
