# vexplain: what needs action now

- **Status:** approved by the owner on 2026-12-17, with the changes of that day's joint review, which are in it. It
  comes from the owner's design session of the same day. Statements marked **[call]** were the designer's proposals.
  The owner approved them with the design, so they stand, and they are the first candidates to revisit.
- **Part of:** the [architecture](architecture.md); it builds on the [data plane](data-plane.md).
- **Covers:** how soon somebody has to act on a finding, how a rule says so, and how the answer gets onto a `Result`,
  so that dashboards, alerts, the analyst's agent and the reports all read the same thing. What each of them makes of
  it is its own design.
- **Decisions:** [0039](../decisions/0039-a-rule-says-how-soon-to-act.md),
  [0040](../decisions/0040-a-vulnerability-follows-ssvc.md) and
  [0041](../decisions/0041-one-label-for-what-needs-action.md). It refines
  [0027](../decisions/0027-rules-are-expressions.md).

## 1. In one paragraph

A finding can have an **urgency:** one of the four steps of SSVC, CERT/CC's method for deciding when to patch, which
are `Immediate`, `OutOfCycle`, `Scheduled` and `Defer`. A rule gives it with a CEL expression of its own,
`urgencyExpression`, and the playbook lists the rule, so every use case says for itself what is urgent. The first rule
that gives one decides. The engine writes the step into the result. The hub labels each result that is `Immediate` or
`OutOfCycle`, unless it is a pass or a skip, and such a result also names the rule that rated it. The results with
that label are the list of what needs action: whoever asks for it reads the label, and nobody works it out again.

## 2. Goals, non-goals, anti-goals

**Goals**

- One definition, which the dashboards, the alerts, the analyst's agent and the reports share.
- Any use case marks its own findings, without Go code.
- A short list of what is urgent, and a longer one below it that stays visible.
- An admin changes the definition in a rule.

**Non-goals**

- Due dates, and a note that a finding's owner was told (section 9).
- Accepting a finding until a date. For now a rule of the site's own does it, without an end (section 6).
- How much a workload matters. Every workload counts the same; a site that wants a difference adds a rule (section 6).
- How much control an attack gives. SSVC's table doesn't ask, and a rule can (section 5).
- Facts that no collector delivers yet, such as whether a public exploit exists.
- Whom to contact, and how the list is shown.

**Anti-goals** (failure even if it works)

- An exploited vulnerability that leaves the list because evidence is missing, because another rule fails on it, or
  because an agent says so.
- An empty list that reads as good news while its playbook isn't running.
- A word about vulnerabilities, or about one site's network, in vexplain's core.

## 3. The four steps

| Step | Asks for | On the list |
|---|---|---|
| `Immediate` | act now, ahead of other work | yes |
| `OutOfCycle` | act sooner than usual, without waiting for the next regular update | yes, below `Immediate` |
| `Scheduled` | act with the next regular update | no |
| `Defer` | nothing for now | no |

The steps are SSVC's, from its table for whoever applies patches. SSVC has other sets of steps too. This one has the
ID `ssvc:DSOI:1.0.0`, for Defer, Scheduled, Out-of-Cycle and Immediate, and
[SSVC defines each of them](https://certcc.github.io/SSVC/howto/deployer_tree/#deployer-decision-outcomes). They say
when to act, where high, medium and low say how bad something is. A use case about something else, such as roles or
Secrets, gives them its own meaning in its rules.

## 4. How a rule gives the urgency

A rule that settles a finding says in one more line how soon somebody has to act on it. The use case of ConfigMaps
that hold credentials, for example:

```yaml
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Rule
metadata:
  name: config-secret-known-format
spec:
  description: A value of the ConfigMap matches a known credential format.
  inputs:
  - {name: secrets, type: ch.bedag.vexplain.config-secrets.v1}
  condition: secrets.keys.exists(k, size(k.detectors) > 0)
  outcomeExpression: "'Fail'"
  messageExpression: "'a value matches a known credential format'"
  urgencyExpression: "'Immediate'"         # this puts it on the list
```

- **`urgencyExpression`** gives `Immediate`, `OutOfCycle`, `Scheduled` or `Defer`, or `''` when the rule can't say for
  this finding. Any other value fails the rule, and so the finding is an error, as with a wrong outcome. A literal
  that is none of them doesn't compile, so the playbook says so before it runs **[call]**. The field's documentation
  names SSVC's set by its ID, so `kubectl explain` says where the steps come from.
- **Any rule can have one:** a rule that settles the finding, or a note beside it. A finding for which no rule gives
  one has no urgency and isn't on the list.
- **The first rule that gives one decides,** in the order in which the rules run: by priority, then by the list. A
  later rule changes nothing, even with a more urgent step. That is what lets a rule lower the urgency of what would
  be urgent otherwise (sections 5 and 6).
- **A rule that comes too late gives none.** Once a finding is settled, the later rules with a constant outcome are
  skipped, and one that gives an outcome all the same counts for nothing. A note always runs, so what must always
  count belongs in a note.
- **A rule that passes or skips the finding gives none,** since there is nothing to act on. So a pass that is held
  open for missing evidence never brings the urgency of the rule that passed. A note still rates such a finding, and
  the label leaves it out (section 8).
- **A rule that fails doesn't end the search for it.** The finding is an error, and the rules go on as if that one
  weren't there, for the urgency alone. One that was given before stays. So a mistake in another rule, or in a site's
  own urgency rule in front, hides no urgent finding. Only one in the last urgency rule does.
- **When several records deliver one finding,** the most urgent step of its entries stands, with the rule that gave
  it, whichever outcome stands ([data plane](data-plane.md), section 4.2). So a record that knows that a vulnerability
  is exploited isn't overruled by one that doesn't.
- **From several records of an input,** a note gives an urgency as soon as it holds for one of them, as it gives its
  properties ([data plane](data-plane.md), section 3). Of the records for which a rule holds, the most urgent step
  counts. So a rule that lowers the urgency reads a type of which a resource has one record. Exposure is such a type:
  a type has one producer, and a workload's record comes from its own cluster.
- **Two playbooks don't disagree:** each has results of its own.

**What the engine writes.** Three properties of the result, which are the engine's as `missingEvidence` is:

| Property | Holds |
|---|---|
| `urgency` | the step, on every finding that a rule rated |
| `urgencyRule` | the rule that gave it, so that a reader can look up why; on the list alone |
| `urgencyMissingEvidence` | the type of evidence that was missing, when the urgency is only assumed (section 7); on the list alone |

**The names are the owner's decision.** SSVC calls its outcome a priority, which a playbook's rules have already, for
their order. CVSS 4.0 has a Provider Urgency, which is the vendor's view and not the site's.

**A rule's own property of one of these names gives way.** The triage rule hands on the properties that an agent wrote
into its proposal, and a proposed fail counts at once. If `urgency` were an ordinary property, an agent could take an
exploited vulnerability off the list, and nobody would have approved it.

**Only results on the list name the rule and the missing evidence,** those with the label of section 8. When a
cluster's exposure collector goes away, both change for nearly every finding there. On every result, they would have
the hub rewrite all results of that cluster, and again when the collector is back, though most of the findings stay
`Scheduled` all along. So a finding that isn't on the list doesn't say which rule rated it.

## 5. The urgency of a vulnerability

Two notes give it. They replace the sample `exposed-to-internet`, which set the property `urgency` to `high`.

```yaml
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Rule
metadata:
  name: urgency-not-exposed
spec:
  description: >-
    Nothing outside the cluster reaches the workload. OutOfCycle for a vulnerability that is known to be exploited,
    else Scheduled.
  inputs:
  - {name: exposure, type: ch.bedag.vexplain.exposure.v1}
  condition: "!exposure.external.exposed"
  urgencyExpression: "finding.knownExploited ? 'OutOfCycle' : 'Scheduled'"
---
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Rule
metadata:
  name: urgency
spec:
  description: >-
    For a workload that something outside the cluster reaches, or may reach, as urgencyMissingEvidence then says.
    Immediate: known to be exploited, and an attack can be automated. OutOfCycle: known to be exploited, or an EPSS of
    10 % or more where an attack can be automated. Else Scheduled. An attack counts as automatable where a CVSS says
    AU:Y, or AV:N, AC:L, PR:N and UI:N, and where there is no CVSS of version 3 or 4.
  variables:
  - name: likely                           # an EPSS of 10 % or more
    expression: has(finding.epssPermille) && finding.epssPermille >= 100
  - name: automatable                      # CVSS 4 says so, or network, easy, no account, no click; unknown is yes
    expression: >-
      !has(finding.cvss) || finding.cvss.all(c, c.version.startsWith('2')) ||
      finding.cvss.exists(c, 'AU:Y' in c.vector.split('/') ||
        ['AV:N', 'AC:L', 'PR:N', 'UI:N'].all(m, m in c.vector.split('/')))
  condition: "true"
  urgencyExpression: >-
    finding.knownExploited && variables.automatable ? 'Immediate' :
    finding.knownExploited || (variables.likely && variables.automatable) ? 'OutOfCycle' :
    'Scheduled'
```

The playbook lists them as it lists any note. Their place among the other rules doesn't matter, only their order among
themselves:

```yaml
  rules:
  - {rule: container-cves-triage, priority: 30}
  - {rule: known-exploited, priority: 20}
  - rule: fix-available
  - rule: low-severity-no-fix
  - rule: vulnerability-facts
  - rule: urgency-not-exposed
  - rule: urgency
```

**What comes out:**

| The vulnerability | Something outside reaches the workload, or it isn't known | Nothing outside reaches it |
|---|---|---|
| exploited, and the attack can be automated | `Immediate` | `OutOfCycle` |
| exploited, and it can't | `OutOfCycle` | `OutOfCycle` |
| likely to be exploited, and the attack can be automated | `OutOfCycle` | `Scheduled` |
| everything else | `Scheduled` | `Scheduled` |

**Where the facts come from:**

| Question | Answered by | When it isn't known |
|---|---|---|
| Is it exploited? | `knownExploited`: CISA's catalog lists it | no; SSVC takes no evidence as none |
| Is it likely to be, soon? | `epssPermille`: an EPSS of 10 % or more, its chance of being exploited within 30 days | no |
| Can the attack be automated? | the vector of CVSS 3 or 4: over the network, of low complexity, without privileges and without a user; or CVSS 4.0's own word, `AU:Y` | yes, as SSVC says |
| Does something outside reach the workload? | the workload's exposure | yes, as SSVC says, and the result says that it is assumed |
| How much does the workload matter? | nothing: `high` for all | |

- **This is SSVC's table,** with an EPSS of 10 % or more in place of "a public exploit exists", which no evidence
  says, and `high` for the impact. For this design, vexplain's engine judged all 36 combinations of these facts, the
  unknown ones included, and gave the table's step for each.
- **An exploited vulnerability counts even where nothing outside reaches the workload,** since an attacker who is
  inside already can use it. It ranks below one that can be reached, and stays visible.
- **10 % is a choice.** FIRST, who publish EPSS, name no threshold for everyone, and call 10 % commonly cited. It is
  one number in the rule.
- **CISA is stricter in two cases,** which stay `OutOfCycle` here, and so without an alert, by the owner's decision.
  It gives 3 days to an exploited vulnerability whose attack gives full control also where it is public and can't be
  automated, and where it isn't public and can. SSVC's table doesn't ask how much control an attack gives, and this
  one leaves it out too. A rule could add it from the CVSS vector: a high impact on both confidentiality and integrity
  is one of CISA's sample heuristics for full control, and the one that VulnCheck goes by.
- **CVSS 4.0 can say by itself that an attack can be automated.** Its metric Automatable asks SSVC's question, and a
  yes counts whatever else the vector says. A no lowers nothing where the four conditions hold, so that no source's
  word makes a vulnerability look less urgent than its vector does.
- **CVSS 2 alone counts as not known,** since it doesn't say whether an attack needs a user.
- **The condition needs no look at `external.unchecked`:** the exposure collector reports a workload as exposed
  whenever it reports a way in that it couldn't check.

## 6. Where a site knows more than the cluster

"Outside the cluster" isn't always the internet. A company's own network is outside too. Two things narrow it, and
neither changes vexplain:

- **The exposure collector's settings** say which ingress classes, Gateways and load balancers count as a way in.
- **A rule of the site's own, in front of the two,** where only the site knows what it publishes. It asks a collector
  of the site about each address of the workload, and lowers the urgency when none of them is reached from the
  internet:

```yaml
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Rule
metadata:
  name: urgency-not-published
spec:
  description: The site's reverse proxy publishes none of the workload's addresses to the internet.
  inputs:
  - {name: exposure, type: ch.bedag.vexplain.exposure.v1}
  - name: answers                          # one for each address of the workload
    type: example.reverse-proxy.answer.v1alpha1
    keys: exposure.external.entryPoints.map(e, e.addresses).flatten()
  condition: size(exposure.external.unchecked) == 0 && answers.all(a, !a.internet)
  urgencyExpression: "finding.knownExploited ? 'OutOfCycle' : 'Scheduled'"
```

The playbook lists it right before the two. An address without an answer yet leaves the rule without its evidence, so
the workload keeps the urgency of one that is reached. `unchecked` names the ways in that no collector can be asked
about.

**What this needs:** a rule can read `unchecked` only once the hub gives the field a type. Today it drops every field
of a schema that lists its allowed values without a `type`, and a rule that names one doesn't compile. Such a list of
texts then reads as text, for the collectors of other repositories as well.

A rule in front ranks by anything else it can read in the same way. One with the condition
`meta.exposure.subject.cluster.endsWith('-dev')`, for example, lowers what runs in a site's dev clusters.

**One vulnerability on one workload** takes a rule in front as well, where somebody has looked at it and knows what no
collector says:

```yaml
apiVersion: config.vexplain.bedag.ch/v1beta1
kind: Rule
metadata:
  name: urgency-shop-cve-2026-0001
spec:
  description: The shop doesn't use the vulnerable function. Look at it again by March 2027.
  inputs:
  - {name: exposure, type: ch.bedag.vexplain.exposure.v1}    # its record says which workload it is
  variables:
  - {name: workload, expression: meta.exposure.subject}
  condition: >-
    finding.vulnerabilityID == 'CVE-2026-0001' && variables.workload.cluster == 'cluster-a' &&
    variables.workload.namespace == 'team-a' && variables.workload.kind == 'Deployment' &&
    variables.workload.name == 'shop'
  urgencyExpression: "'OutOfCycle'"
```

- **The finding stays on the list, without an alert,** and names the rule, whose description says why. Whatever else
  runs the image keeps its urgency.
- **The rule has no end date.** It counts until an admin takes it out, also for the next image of this workload, which
  nobody has looked at yet.
- **It runs only while the workload's exposure is known.** Otherwise the finding is as urgent as without the rule. On
  a cluster that has no exposure collector, such a rule never runs.

## 7. When evidence is missing

A rule whose evidence is missing or stale doesn't run ([data plane](data-plane.md), section 6.4), so it gives no
urgency and the next one decides. The last of the two rules needs no evidence but the finding, and assumes the worst:
a workload counts as reached from outside unless evidence says otherwise.

- **A result on the list says when its urgency is only assumed:** when a rule that could have given one before
  couldn't run, the result has the property `urgencyMissingEvidence` with the type that this rule lacked.
- **During an outage the urgent list grows.** While a cluster or its exposure collector is out of reach for longer
  than the collector's grace, every exploited vulnerability there whose attack can be automated reads as `Immediate`,
  reached or not, and goes back afterwards. Assumed the other way round, a workload that the internet reaches would
  look less urgent only because the hub lost sight of it. The property tells the assumed ones apart.
- **A person's decision can go missing too.** What a person passed is back on the list until the collector returns, in
  three outages. While the triage collector is away, no fresh record says that somebody passed it. Where another rule
  then settles it as fail or warn, as `known-exploited` does, nothing tells it apart. While the vulnerabilities
  collector is away, every pass is held open, and `missingEvidence` says so. The same happens once the scanner has been
  away for five days, since the vulnerabilities can't be matched again without it. A pass that the hub holds open since
  it restarted while the cluster is out of reach ([data plane](data-plane.md), section 6.3) stays off the list: of its
  properties it keeps none, the urgency included.
- **So the alerts stay quiet during an outage:** as long as a collector whose records the playbook reads is away, for
  its cluster if it runs in one, and for all of them if it runs on the hub. The scanner's outage is the exception: no
  rule of the sample reads its evidence, so the alerts can fire after the five days. They don't leave out what is
  assumed for good: a cluster that never had an exposure collector has only assumed urgencies, and would never raise an
  alert.
- **A use case whose urgency rests on evidence ends with a rule that needs none, where it can.** The ConfigMap's
  can't: without evidence, nothing says that a ConfigMap holds a credential. Its finding is then held open, names the
  type in `missingEvidence`, and is off the list until the collector is back.

## 8. The label

```yaml
metadata:
  labels:
    fleet.vexplain.bedag.ch/needs-action: Immediate    # or OutOfCycle
outcome: warn
properties:
  urgency: Immediate
  urgencyRule: urgency
```

- **A result carries it** when its urgency is `Immediate` or `OutOfCycle` and its outcome is anything but pass or
  skip.
- **It is fixed code in the hub,** so that it means the same in every playbook. It derives from the result's fields,
  as the labels of its playbook, subject, resource and cluster do. The hub API server refuses a result whose label
  disagrees with its fields, and one that carries the label without cause.
- **Its value is the step,** so that the few urgent results can be listed alone and the many others can't bury them:

  ```console
  $ kubectl get results -l fleet.vexplain.bedag.ch/needs-action=Immediate
  ```

  Both steps at once, or the label without a value, work as well and take a little longer.

## 9. On the list, and off it

**An error is on it too.** A finding is an error when a rule of its playbook fails on it. It keeps its urgency
(section 4), and an exploited vulnerability doesn't leave the list because another rule has a mistake.

**What takes a finding off:**

- The fix runs: the finding goes with its image.
- A person decides pass or skip in a Verdict, which comes back through the triage rule. A Verdict of fail or warn
  leaves the finding on the list.
- A rule passes or skips it, or gives it a lower step. That can be a rule of the site's own (section 6).
- A vulnerability that is only likely to be exploited also leaves when its EPSS falls below 10 %, or when nothing
  outside reaches the workload any more. An exploited one then drops to `OutOfCycle`.

**A Verdict reaches only what the rules leave open.** It selects Assessments, and only a case with an open result gets
one ([triage plane](triage-plane.md), sections 7 and 9). So nobody can decide a finding that a rule fails first, as
`fix-available` does. The sample playbook runs the guard `known-exploited` before that rule, so an exploited
vulnerability is open to a decision there. One that is only likely to be exploited isn't, once it has a fix. In a
playbook that runs `fix-available` first, neither is. A rule of the site's own reaches these too: in front of the
urgency rules it lowers the step, and with a priority above the rule that fails the finding it skips it.

**A rule that opens such a finding with `Warn` for one workload lets a Verdict decide for the others too.** One open
result opens the case of the image, and a Verdict holds for the image ([triage plane](triage-plane.md), sections 7 and
10.4). So a pass that was meant for one workload takes the finding off the list for every workload that runs the
image. If the playbook lists the rule above the triage rule, it does so for every workload but that one. For one
workload alone, a rule lowers the step or skips the finding.

**A pass holds for its image,** and for the evidence that was judged. A new build that still has the vulnerability is
a new case, and back on the list until it is judged again. A Verdict that selects its new Assessment as well then
decides it at once.

**That its owner was told doesn't take it off.** A list that hides what was told hides what is still vulnerable, and a
site's ticket system knows who was told and when. If a list of what was handled is missed later, it can be added
without changing the rest.

**An empty list isn't always good news.** While a playbook isn't Ready, the hub replaces its findings by one error for
each resource (data plane, section 6.3), and the list loses them. Whoever shows the list says beside it which
playbooks aren't Ready.

**A subject that can't be judged,** such as an image without an SBOM, isn't on it. No rule judges a subject's own
result, so it has no urgency. It needs a list of its own, since it can hide an exploited vulnerability.

**What can slip through, and where it shows:**

| What happens | Where it shows |
|---|---|
| A vulnerability is exploited, and CISA's catalog doesn't list it | On the list if its EPSS is 10 % or more, something outside reaches the workload and the attack can be automated. Otherwise only in the reports, as `Scheduled`. A second catalog would be one more type of evidence, and one more rule |
| The evidence says that nothing outside reaches a workload, and it is wrong | An exploited vulnerability is on the list, as `OutOfCycle`, without an alert. One that is only likely to be exploited is only in the reports, as `Scheduled` |
| A vulnerability becomes exploited while a collector is away | On the list at once, unless it is the vulnerabilities collector that is away. The alert follows once the collector is back |
| An image can't be judged, or its playbook isn't Ready | Beside the list, as above |
| A rule of the site's own lowers a finding, and its reason no longer holds | On the list, with that rule's name, if it gives `OutOfCycle`. Otherwise only in the reports. Nothing ends such a rule by itself |

## 10. Since when, and what raises an alert

- **An exploited vulnerability says since when it is known to be.** The type
  `ch.bedag.vexplain.vulnerable-packages.v1` gets one more optional field, `knownExploitedSince`: the day on
  which CISA's catalog listed the vulnerability, the earliest of several. Grype's output has it as `dateAdded`, and
  the vulnerabilities collector drops it today. The note `vulnerability-facts` hands it on as the property
  `known-exploited-since`, on exploited vulnerabilities alone. No rollout restarts that day, so a long list can be
  sorted by it.
- **vexplain keeps no due dates.** How long is too long is a limit in the alert rule, where an admin changes it.
  CISA's own due date follows how exposed the vulnerability is at US agencies, and not at the site. A rule can work
  out a deadline from the day, should a site want one.
- **Only `Immediate` raises an alert,** and only when there are more such findings than the day before: more in all,
  or more that are overdue, so `Immediate` for over three days. That is CISA's time for a vulnerability that is
  exploited, public and can be automated. None is raised while the evidence behind it is out of reach (section 7), and
  none for `OutOfCycle`: a vulnerability that is newly exploited, and only runs where nothing outside reaches it,
  shows on the list and in its owners' reports.
- **A backlog that stays is a number on a dashboard,** and raises no alert. One that went on for as long as anything
  is overdue would never end, and so would tell nobody when more becomes overdue. In return, nobody is reminded of
  what has been overdue for long.

## 11. What the others build on

| Reader | Builds on |
|---|---|
| Dashboards | The results with the label, each step apart; `OutOfCycle` by vulnerability, since many workloads share a few; what is assumed, marked; beside the list, the playbooks that aren't Ready |
| Metrics and alerts | The number of results with the label, by playbook, cluster and step; the alerts of section 10, quiet during an outage (section 7). How "more than the day before" and "overdue" are measured is theirs |
| The analyst's agent | A search without a value starts at the label. It may read the three properties of section 4, which hold fixed words, a rule's name and a type's name, and never an owner's data |
| Reports | The properties, in each row, as every other |
| An Investigation | `case.results.propertyValues.urgency`, as before, with the new words (section 13) |

## 12. Approaches

**How a rule says it.**

| Approach | Trade-off | |
|---|---|---|
| A field of its own, `urgencyExpression` | `kubectl explain` shows it, its value is checked, and no evidence can set it. One more expression for authors to know | **chosen** |
| An ordinary property, `urgency` | No new field. Nothing says that this one word is special, and an agent's proposal could set it, unless every playbook runs its urgency rules before the triage rule | dropped |
| An expression in the playbook, as `triage.matchConditions` | One place per use case. It would see the finding and its results but no evidence, such as exposure, so a rule would be needed all the same | dropped |
| A plain word, `urgency: Immediate`, beside the expression | Simple rules read more easily. Two ways to write one thing, where decision 0027 has expressions alone | dropped by the owner |

**What an unknown exposure counts as.**

| Approach | Trade-off | |
|---|---|---|
| Reached, and marked as assumed | SSVC's answer, and missing evidence never makes a finding look better. An outage fills the urgent list while it lasts | **chosen** |
| Not reached | CISA's last resort. The urgent list stays short, and a workload that the internet reaches drops while its cluster is out of sight | dropped |

**What the label holds.**

| Approach | Trade-off | |
|---|---|---|
| The step | The urgent ones can be listed alone. Two values to know | **chosen** |
| `now` for both steps | One value. The many `OutOfCycle` bury the few `Immediate` | dropped |
| No label | Nothing to build. Every reader works it out again from the properties, and reads every result for it | dropped |

## 13. What changes in vexplain

1. **A fix that can go first:** a field whose schema lists texts without a `type` reads as text in a rule
   (`internal/catalog`).
2. **The rule and the judgement:** `urgencyExpression` on Rule; compiled and evaluated in `internal/rules`; the
   urgency of a finding in `internal/playbook`, which also writes the three properties, since it counts a result's
   properties against their limit.
3. **The label:** in `Result.DerivedLabels`, and the hub API server's check of a result.
4. **The samples:** the two rules in place of `exposed-to-internet`; the ConfigMap use case marks a known credential
   format as `Immediate` **[call]**.
5. **The day:** `knownExploitedSince` in the type's schema, the vulnerabilities collector and the sample note.
6. **The documents:** this design's changes in the [data plane](data-plane.md); the example values of `urgency` in the
   [triage plane](triage-plane.md), section 7; in [`docs/collectors.md`](../collectors.md), how to give an urgency, to
   end with a rule that needs no evidence, and that a rule's own `urgency` property is dropped.

**What stops working at an upgrade, without an error:**

- **A rule from before that gives `urgency` as a property** still compiles. The property is dropped, so its findings
  have no urgency until the rule is rewritten.
- **A condition that asks for the old words,** such as `'high' in case.results.propertyValues.urgency` in an
  Investigation or in a playbook's `triage.matchConditions`, selects nothing once the new rules run. It is still a
  valid condition, so nothing says that it has to change.

The pull request that brings the field says both.

## 14. Testing

- **Rules:** each step and `''`; another value, as a literal and from evidence; a rule with an urgency and neither an
  outcome nor properties.
- **The judgement:** the order by priority and by list; a note after a settled finding; a skipped rule, and one whose
  outcome comes too late; a pass with an urgency, settled and held open; a rule that fails before, after and as an
  urgency rule; two records that deliver one finding, of which one says that it is exploited; an agent's `urgency`
  among a proposal's properties; a missing input, for one resource and not for the next.
- **The sample playbook** over every row of section 5's table, with the schemas that the collectors ship; and with
  each rule of section 6 in front, where the one about one workload leaves the image's other workloads as they are.
- **The label:** both steps, each outcome, and a result that the hub API server refuses; the rule and the missing
  evidence with it alone; an outage of the exposure collector that leaves the results off the list as they were.
- **End to end on kind:** an exploited vulnerability on an exposed workload is listed as `Immediate`; a Verdict of
  pass takes it off; with the exposure collector gone, it is marked as assumed.

## 15. Left to the builder

- Where the steps and the property names live as constants, and the wording of the field's documentation. It links to
  SSVC's definitions and doesn't copy them, since SSVC's texts are under
  [CC BY-NC 4.0](https://certcc.github.io/SSVC/about/copyright/).
- Whether the hub API server's check of the label shares code with the ledger's `submission` label.

## 16. Sources

- SSVC, by CERT/CC: the [table for whoever applies patches](https://certcc.github.io/SSVC/howto/deployer_tree/), the
  [sets of steps and their IDs](https://certcc.github.io/SSVC/reference/decision_points/outcomes/), what an unknown
  [exposure](https://certcc.github.io/SSVC/reference/decision_points/system_exposure/) and an unknown
  [automatable](https://certcc.github.io/SSVC/reference/decision_points/automatable/) count as, and
  [how to use EPSS with it](https://certcc.github.io/SSVC/howto/using_epss/epss_probability/), where a vulnerability
  in CISA's catalog is exploited whatever its EPSS.
- CISA's directive of June 2026,
  [BOD 26-04](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk): 3 days
  for an exploited vulnerability that is public and can be automated, and 14, or 3, for every other exploited one
  (section 5). It doesn't ask how much a system matters. Its
  [guidance](https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk)
  has the heuristics for full control.
- FIRST on [EPSS thresholds](https://www.first.org/epss/faq), and on the metric Automatable of
  [CVSS 4.0](https://www.first.org/cvss/v4-0/specification-document).
- VulnCheck's [conditions](https://www.vulncheck.com/blog/automating-ssvc), from the CVSS vector, for an attack that
  can be automated and for one that gives full control. From the first it leaves out memory corruption besides: Grype
  names a vulnerability's weakness, and the evidence doesn't carry it.
