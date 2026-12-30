# 0054 A finding that vanishes leaves a line in the hub's log

- **Status:** Proposed on 2026-12-30. The owner chose the log line that day, and hasn't approved the design yet.
- **Design:** [a finding that vanishes leaves a line in the log](../design/vanished-findings.md).

## Context

The hub holds the results that are true now, and deletes the others without a word. A finding can go while its image
still runs, since the vulnerability data changed: it is withdrawn, narrowed, or listed under another ID. The counts then
fall as if somebody had patched, and nothing says where the finding went.

## Decision

- **The hub logs each finding that goes while its subject is still judged,** once for each finding and subject: what it
  was, how many workloads lost it, and what is new that shares a value of its key.
- **It logs nothing when the findings can't be read,** since the finding isn't known to be gone then.
- **Results stay what is true now.** The hub keeps no result that is gone, and shows no number of them.

## Consequences

- The line says what went, not why, and not whether the new data is right.
- It lasts as long as the log does.
- A change of a playbook's `findings` section can write very many lines at once.

**Considered:** a number on the start page beside it; keeping the result, marked as gone; a Kubernetes Event; nothing.
The design says why not, in section 7.

**Precedents:** Clair can notify that new data removed a vulnerability from an image; Dependency-Track marks the finding
inactive and can notify that it was retracted.
