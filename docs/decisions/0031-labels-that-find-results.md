# 0031 A result carries a label for each field of its finding

- **Status:** Accepted on 2026-12-17, from the owner's design session on the fleet view.
- **Design:** [fleet view](../design/fleet-view.md), section 7.

## Context

Rows say where a vulnerability was found, and results what was decided about it. A result's labels name its playbook,
subject, resource and cluster, and not its finding. So whoever asks about one vulnerability reads every result: an
analyst's agent, a dashboard, and the hub itself for an Investigation about it.

## Decision

- **Each field of a result's finding is a label,** `finding.vexplain.bedag.ch/<field>`, with the form that an
  Assessment's labels have already.
- **A subject's own result, which has no finding, says so:** `fleet.vexplain.bedag.ch/finding: none`. Those that
  aren't a pass name what a playbook with a findings line couldn't judge.
- **The labels derive from the fields,** and the hub's API server refuses a result whose labels disagree. The engine
  derives them anew for every result that it writes or keeps, so that a stored pass can always be taken back.
- **`kubectl get results` prints columns,** the urgency among them.
- **Results keep no managed fields,** as evidence, heartbeats and the ledger keep none. They have one writer, which
  creates and updates them.

## Consequences

- One request with one selector finds a vulnerability's results, in kubectl, in a dashboard and for the hub's own
  controllers.
- A result takes less room than before: about 0.9 KB more for two labels, and 2.2 KB less without managed fields.
- The engine writes every result once more when the labels come, and leaves its time.
- A value that can't be a label's value is found by its digest alone.
- Who changed a result by hand no longer shows in it. The audit log of the kube-apiserver still says so.

**Considered:**

- Rows made from results: every result would be kept twice, and the hub's controllers would rest on a view that can be
  behind.
- A label for the outcome: one more entry for every result, for lists that are still too long to read. Whoever needs it
  can show which list it makes short enough.

**Precedents:** an Assessment's finding labels; the labels that Prometheus alerts are found by; kubectl, which leaves
managed fields out of what it prints.
