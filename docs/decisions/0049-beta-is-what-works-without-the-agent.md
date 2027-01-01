# 0049 What works without the agent is beta, and every kind has one version

- **Status:** Accepted on 2026-12-30, from the owner's review of the design. Changed by the owner on 2027-01-01: one
  version of each kind, and a promise that starts with version 1.
- **Design:** [the versions of the APIs](../design/api-versions.md).

## Context

As long as every kind says `v1alpha1`, nobody can tell what they may rely on. Others build on vexplain: their rules,
their playbooks, their collectors. The agent and its casework are younger, and still change with what people learn from
using them. Until version 1, whoever runs vexplain is trying it, and every install can be removed and made again.

## Decision

- **Beta is what works without the agent,** kind by kind: in `config` Rule, Playbook, Collector, CollectorRuntimeConfig,
  OperatorConfig and Spoke, in `cluster` every kind, in `fleet` HubEvidence, EvidenceRow and Result, and the collector
  API. All of them are `v1beta1`.
- **What exists only for the agent and for decisions is `v1alpha1`,** as a preview: AgentProfile, ModelConfig,
  MCPServer, LedgerEntry and the kinds of `triage`, also `spec.triage` of a Playbook and `spec.agent` of the
  OperatorConfig. So is CollectorHeartbeat, which only vexplain reads.
- **Every kind has one version,** in which it is served and stored and which vexplain's programs use.
- **Beta promises what Kubernetes' beta does:** within a version nothing goes, changes its meaning or gets stricter, and
  a version that is replaced is served for 9 more months or 3 more releases, whichever is longer.
- **The promise starts with version 1.** Until then nothing is built for an upgrade, and no former version or name is
  kept: vexplain is removed, and the newer release is installed.

## Consequences

- A group holds kinds of two versions, so `kubectl api-resources` shows both beside each other. The kinds' versions
  change no role, since RBAC names groups and not versions.
- Whoever moves to a newer release before version 1 applies their own objects again, and loses the Assessments, the
  Verdicts and the ledger. Evidence, results and reports come back by themselves.
- From version 1 on an upgrade has to work, so nothing that is built before may stand in its way. Section 10 of the
  design says how one goes and what is still missing.
- Nobody may count on a release that is applied over an older one until then. Over an install that stored the beta
  kinds as `v1alpha1` it fails and says so, and passes nothing.
- Whatever a check should refuse has to be refused before the promise starts, so three checks get stricter now.
- The first change after version 1 that would break a beta kind brings a second version of it beside the first.

**Considered:**

- Both versions of each beta kind, served over the same objects: it gives a way back and lets one cluster follow after
  the other. It was built and tried, and taken out before the first release, since only an older install needs it.
- Everything alpha until version 1: a rule would say no more than an Investigation does, and everyone would change their
  rules at version 1.
- A whole group at a time: `config` and `fleet` hold kinds for the agent, which would be promised with them.
- A group of its own for the preview: a cleaner line, and everybody's profiles and roles would move.
- `v1` at once: nobody outside has built on it yet, and a version 1 is hard to take back.

**Precedents:** Gateway API's kinds reach `v1` one by one within one group; Semantic Versioning, by which anything may
change before version 1.0.0.
