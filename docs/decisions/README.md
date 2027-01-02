# Decision records

One short file per decision, numbered in order.

- **Until V1,** the records hold only the final decisions that go into V1. A decision the owner changes before V1 is
  rewritten in place.
- **From V1 on,** a changed decision gets a note in its status line, or a new record that refines or supersedes it.

| # | Decision |
|---|---|
| [0001](0001-two-planes.md) | Two planes, joined by the playbook |
| [0002](0002-evidence-subject-and-resources.md) | Evidence names its subject and the Kubernetes resources it concerns |
| [0003](0003-subject-kinds.md) | Subjects are Kubernetes kinds, or kinds a collector introduces |
| [0004](0004-rules-combine-evidence.md) | Rules combine evidence; a collector only for I/O or heavy work |
| [0005](0005-one-set-of-outcomes.md) | One set of outcomes for every playbook; a use case's words are properties |
| [0006](0006-playbook-subject-report-findings.md) | A playbook names its subject, its report kinds and its findings |
| [0007](0007-rule-order-and-priority.md) | Rules run in list order, unless a priority says otherwise; the first that settles wins |
| [0008](0008-missing-evidence.md) | Missing evidence never settles; only the findings source is required |
| [0009](0009-runs-on-the-hub.md) | The hub runs every playbook, once per subject, and rebuilds reports from the stored results |
| [0010](0010-one-report-per-resource.md) | One report per resource, in OpenReports' shape, on the resource's cluster |
| [0011](0011-aggregated-api-servers.md) | Evidence, results and reports live in vexplain's own aggregated API servers |
| [0012](0012-hub-and-spoke.md) | Hub and spoke are separate everywhere; the hub connects to each spoke |
| [0013](0013-what-stays-a-crd.md) | CRDs hold configuration and what can't be rebuilt |
| [0014](0014-plain-evidence-in-rules.md) | Rules read plain evidence, and reach other kinds by key |
| [0015](0015-mcp-deployment-and-collector-boundary.md) | One MCP server, `vexplain-mcp`, is the agent's only way to evidence and tools |
| [0016](0016-a2a-dispatch-for-triage.md) | Cases are handed to runners over A2A |
| [0017](0017-generic-verdicts.md) | The agent proposes in an Assessment; a person's Verdict decides, for one Assessment or for many |
| [0018](0018-two-stage-validator.md) | A deterministic validator checks every proposal; a playbook says what a pass needs |
| [0019](0019-vexplain-writes-every-record.md) | vexplain writes every record; collectors deliver over gRPC and offer no tools |
| [0020](0020-records-keep-cloudevents-names.md) | A record keeps CloudEvents' names, and a collector's stream works like a Kubernetes watch |
| [0021](0021-no-is-an-answer.md) | An operation answers "no" with a record; a failure is a gRPC status |
| [0022](0022-collector-status-and-hub-heartbeats.md) | Each cluster's Collectors answer in their status; the hub alone keeps CollectorHeartbeats |
| [0023](0023-names-say-whose-server.md) | Each kind of vexplain's API servers has a name of its own |
| [0024](0024-reach-through-kube-apiserver.md) | The hub reaches each cluster through its Kubernetes API, behind one seam |
| [0025](0025-a-spoke-for-every-cluster.md) | A Spoke on the hub stands for every cluster, the hub's own included |
| [0026](0026-workers-per-spoke.md) | The hub runs a set of workers per Spoke, while the Spoke is Ready |
| [0027](0027-rules-are-expressions.md) | A rule states its outcome, message and properties in CEL |
| [0028](0028-triage-decisions-as-evidence.md) | The triage collector brings what counts back as one record per subject |
| [0029](0029-evidence-as-rows.md) | The fleet's evidence is one read-only kind of rows, whose columns come from the collectors' schemas |
| [0030](0030-rows-in-a-file-of-their-own.md) | The rows live in a file of their own, which follows the evidence and can be thrown away |
| [0031](0031-labels-that-find-results.md) | A result carries a label for each field of its finding |
| [0032](0032-people-write-as-themselves.md) | People sign in to `vexplain-mcp`, and write through it as themselves |
| [0033](0033-a-person-says-yes-first.md) | A person says yes in their own client before `vexplain-mcp` writes |
| [0034](0034-investigations-pick-by-labels.md) | An Investigation picks its results by labels, and narrows them with CEL |
| [0035](0035-counts-and-times-from-each-part.md) | vexplain tells Prometheus counts and times, each from the part that knows them |
| [0036](0036-alerts-on-the-hub.md) | vexplain ships its alerts for the hub, and their main job is to say when the picture can't be trusted |
| [0037](0037-dashboards-read-with-each-persons-token.md) | Dashboards read the hub with each person's own token, which the hub's cluster prefixes |
| [0038](0038-dashboards-say-what-they-cant-speak-for.md) | vexplain ships six dashboards that ask the hub little, and say what they can't speak for |
| [0039](0039-a-rule-says-how-soon-to-act.md) | A rule says how soon to act on a finding, in SSVC's four steps |
| [0040](0040-a-vulnerability-follows-ssvc.md) | A vulnerability's urgency follows SSVC's table, and an unknown exposure counts as reached |
| [0041](0041-one-label-for-what-needs-action.md) | The hub labels what needs action, by step, and only a changed fact or a decision takes it off |
| [0042](0042-a-persons-agent-works-a-case.md) | A person's own agent can work a case |
| [0043](0043-an-answer-holds-one-page.md) | An answer to a list holds one page, 4 MiB by default, and a list without a limit that needs more is refused |
| [0044](0044-teams-read-their-reports.md) | Teams read their reports, and a report carries its urgency |
| [0045](0045-results-carry-their-namespace.md) | Every result carries its namespace as a label |
| [0046](0046-models-read-what-rules-write.md) | A model reads what rules write, and a rule may not write what its type withholds |
| [0047](0047-a-persons-agent-reads-as-the-person.md) | A person's own agent reads what the person may read |
| [0048](0048-find-by-a-part-and-count.md) | The hub finds a value by a part of it, and counts who holds it |
| [0049](0049-beta-is-what-works-without-the-agent.md) | What works without the agent is beta, and every kind has one version |
| [0050](0050-a-types-version-counts-its-schemas.md) | The number in an evidence type's name counts its schemas |
| [0053](0053-a-collector-may-keep-a-file.md) | A collector may keep a small file, and makes its records from the cluster and that file |
| [0054](0054-a-vanished-finding-is-logged.md) | A finding that vanishes leaves a line in the hub's log |
| [0055](0055-the-agents-servers-have-a-namespace-of-their-own.md) | The agent's servers have a namespace of their own, with their Secrets |
| [0056](0056-only-the-scanner-reads-secrets-of-other-namespaces.md) | Only the scanner reads Secrets of other namespaces |
| [0058](0058-whoever-installs-a-collector-binds-its-permissions.md) | Whoever installs a collector binds its permissions, and a collector's health check fails while it can't read its source |
| [0059](0059-validations-read-evidence-by-name.md) | Validations read evidence by name, and the Playbook alone checks them |
