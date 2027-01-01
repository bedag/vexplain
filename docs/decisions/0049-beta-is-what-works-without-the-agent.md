# 0049 What works without the agent is beta, and is served beside the version before

- **Status:** Accepted on 2026-12-30, from the owner's review of the design.
- **Design:** [the versions of the APIs](../design/api-versions.md).

## Context

Every kind says `v1alpha1` and the collector API `v1alpha2`, so nobody can tell what they may rely on. With the first
release candidate others build on vexplain: their rules, their playbooks, their collectors. The agent and its casework
are younger, and still change with what people learn from using them. Platforms upgrade their clusters one after the
other, and some only in a window of their own.

## Decision

- **Beta is what works without the agent,** kind by kind: in `config` Rule, Playbook, Collector, CollectorRuntimeConfig,
  OperatorConfig and Spoke, in `cluster` every kind, in `fleet` HubEvidence, EvidenceRow and Result, and the collector
  API. All of them are `v1beta1`.
- **What exists only for the agent and for decisions stays `v1alpha1`,** as a preview: AgentProfile, ModelConfig,
  MCPServer, LedgerEntry and the kinds of `triage`, also `spec.triage` of a Playbook and `spec.agent` of the
  OperatorConfig. So does CollectorHeartbeat, which only vexplain reads.
- **Beta promises what Kubernetes' beta does:** within a version nothing goes, changes its meaning or gets stricter, and
  a version that is replaced is served for 9 more months or 3 more releases, whichever is longer. The promise starts
  with the first release candidate.
- **Both versions are served,** with the same fields over the same objects. People read and write `v1beta1`; what is
  stored, and what vexplain's programs ask for, stays `v1alpha1` for one more release.
- **The hub goes first,** and a cluster may follow at any time while the hub serves both versions.

## Consequences

- A manifest, a script or a client that names `v1alpha1` goes on working, and there is a way back.
- A group holds kinds of two versions, so `kubectl api-resources` shows both beside each other. The kinds' versions
  change no role, since RBAC names groups and not versions.
- Whatever a check should refuse has to be refused before the promise starts, so three checks get stricter now.
- A later release moves the programs and the stored objects to `v1beta1`. It needs every cluster on the first release
  candidate or a later version.
- A collector that is built with the SDK answers under both versions of its API, so it can be rolled out before
  vexplain. One that isn't rebuilt stops counting when its cluster is upgraded.

**Considered:**

- `v1beta1` in place of `v1alpha1`: the CRDs refuse it while objects are stored in the old version, the hub would have
  to go last, and nothing would lead back.
- A whole group at a time: `config` and `fleet` hold kinds for the agent, which would be promised with them.
- A group of its own for the preview: a cleaner line, and everybody's profiles and roles would move.
- A conversion webhook: both versions have the same fields, so there is nothing to convert, and it would stand between a
  cluster and its own configuration.
- `v1` at once: nobody outside has built on it yet, and a version 1 is hard to take back.

**Precedents:** Gateway API's kinds reach `v1` one by one within one group; Kubernetes upgrades the API server first and
lets nodes follow; grpc-go serves its reflection service as `v1` and `v1alpha` from one implementation.
