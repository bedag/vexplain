# 0021 An operation answers "no" with a record; a failure is a gRPC status

- **Status:** Accepted on 2026-12-04, from the owner's design session.
- **Design:** [collector API](../design/collector-api.md), sections 8 and 10.

## Context

A guard keyed by a finding, such as known exploitation by the vulnerability's ID, holds the finding open while its
evidence is missing (data plane, section 6.4). An operation that found nothing returned a `NotFound` failure, and
vexplain stored nothing, so such a guard never ran.

## Decision

- **An operation that could look returns a record,** also when it found nothing, such as `exploited: false`. A missing
  record never means "no".
- **An operation that couldn't look fails with a gRPC status,** such as `UNAVAILABLE` or `DEADLINE_EXCEEDED`, and a
  message. Nothing is stored, the finding stays open and names the message, and vexplain asks again with backoff.
- **An answer counts only when it is complete.**

## Consequences

- Guards keyed by a finding can settle. A collector of such facts answers every key that it is asked about.
- The failure vocabulary is gRPC's, which every gRPC library knows; vexplain defines no reasons of its own.

**Precedents:** Google's API error model; DNS, where `NXDOMAIN` is an answer and `SERVFAIL` is not.
