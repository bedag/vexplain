# vexplain: the SOC's casework

- **Status:** approved by the owner on 2026-12-17, from the owner's design session of that day and the review that
  followed. Statements marked **[call]** were the designer's proposals. The owner approved them with the design, so they
  stand, and they are the first candidates to revisit. It is built by the plan in
  [docs/plans](../plans/2026-12-18-soc-casework.md).
- **Changed since:** [casework after the analyst trial](casework-after-trial.md) changes sections 5.1 to 5.3, and
  replaces the anti-goal that a model reads more through a person than vexplain's own agent may (its section 2.1).
- **Part of:** the [architecture](architecture.md); it builds on the [triage plane](triage-plane.md), and on the labels
  of the [fleet view](fleet-view.md) and of [what needs action](needs-action.md).
- **Covers:** how an analyst works on the fleet's findings through `vexplain-mcp`, with an agent of their own: signing
  in, looking a vulnerability up, starting and stopping Investigations, deciding, and working cases without a model of
  the site's. Dashboards, metrics and the quality of vexplain's own agent are designs of their own.
- **Decisions:** [0032](../decisions/0032-people-write-as-themselves.md),
  [0033](../decisions/0033-a-person-says-yes-first.md), [0034](../decisions/0034-investigations-pick-by-labels.md) and
  [0042](../decisions/0042-a-persons-agent-works-a-case.md). They change
  [0015](../decisions/0015-mcp-deployment-and-collector-boundary.md) and
  [0016](../decisions/0016-a2a-dispatch-for-triage.md).

## 1. In one paragraph

An analyst asks their own agent, in whatever MCP client they use, and the agent works through `vexplain-mcp`. They sign
in at their company's identity provider, in the browser, and what they may do follows from their groups. They look a
vulnerability up over the fleet, start an Investigation, and decide what its Assessments propose. Before anything is
written, `vexplain-mcp` asks the analyst in their client, with numbers that it counted itself. It then writes in their
name, so that Kubernetes checks their rights and the audit log and the object both say who it was. Where a site has no
model, the analyst's own agent can assess the cases too, through the same tools and the same checks as vexplain's.

## 2. Goals, non-goals, anti-goals

**Goals**

- An analyst needs no kubectl for their daily work.
- A lookup says where a vulnerability is, what was decided about it, and where vexplain can't tell.
- Every write is a person's: they said yes to it, and it carries their name.
- Any MCP client works, and any OpenID Connect provider.
- It stays off until an admin turns it on: without the right to act for people, `vexplain-mcp` reads, as today.

**Non-goals**

- A view for namespace users.
- A second person's yes, decisions that expire, messages to the SOC, and prices.
- Schedules. An Investigation that runs on one is made with kubectl or from Git, as today.
- Searching by a package's name or a part of one. That is the fleet view's.
- A card or another view of vexplain's own in the client. The answers are text and numbers, and the client words them.

**Anti-goals** (failure even if it works)

- A decision or a cost through `vexplain-mcp` that no person said yes to.
- An answer that reads as "not affected" while vexplain couldn't tell.
- A write under `vexplain-mcp`'s own name.
- A model that reads more through a person than vexplain's own agent may.
- A word of one client, one identity provider or one vulnerability scheme in vexplain's names.

## 3. What it looks like

**For an analyst,** with invented numbers. How the answers are worded is the client's:

```text
> Where do we run CVE-2026-0001?

  Open                   12 images, 29 workloads, 2 need action now
  Waits for a decision    4 images: the agent proposes Pass for 3 and Skip for 1
  Decided                 6 images: Pass, by keycloak:alice on 12 December, "The module is off."
  Settled by rules      129 images: 101 fail, a fix exists; 28 pass, the vendor says not affected
  Can't tell              8 images: no SBOM 3, SBOM covers too little 5
                          cluster-c: what is new there since 09:12, as its collector workloads is away
  Not looked at           namespaces without the label vexplain.bedag.ch/scan=enabled

> Investigate the open ones.

  vexplain asks:
    Start an Investigation of CVE-2026-0001: 14 open cases on 12 images go to the model.
    155 more are settled or assessed already. Earlier runs took about 40,000 tokens per case.
    Note for the agent: none.
  > Accept    Decline

> The three Pass look right, decide them.

  vexplain asks:
    Confirm the agent's Pass for 3 cases of CVE-2026-0001 on 5 workloads, in the name of keycloak:alice.
    A rule fails 1 of these workloads today, and it would pass too. 1 leaves the list of what needs action.
    Reason: the affected module is not enabled in these images.
  > Accept    Decline
```

**For an admin,** once: a file that says where people sign in (section 4), a group that gets the SOC's roles (section
6.4), and the component that lets `vexplain-mcp` act for people (section 6.1). Each works without the others: without
the first, people sign in with a Kubernetes token, and without the last, nothing is written.

## 4. Signing in

### 4.1 At the company's identity provider

```mermaid
sequenceDiagram
  participant C as The analyst's client
  participant M as vexplain-mcp
  participant I as Identity provider
  participant K as kube-apiserver
  C->>M: a call without a token
  M-->>C: 401, and where to sign in
  C->>I: opens the browser, where the person signs in
  I-->>C: a token for vexplain-mcp, with the name and the groups
  C->>M: the call again, with the token
  M->>M: checks issuer, signature, audience and expiry
  M->>K: may this person read that?
  M-->>C: the answer
```

**One file turns it on,** in the format in which a kube-apiserver takes its own:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
- issuer:
    url: https://keycloak.example/realms/platform
    audiences: [vexplain-mcp]
  claimMappings:
    username: {claim: preferred_username, prefix: "keycloak:"}
    groups: {claim: groups, prefix: "keycloak:"}
```

| Setting of `vexplain-mcp` | Holds |
|---|---|
| `--authentication-config` | the file above; without it, only ServiceAccounts sign in (section 4.2) |
| `--external-url` | the address of `/mcp` as people reach it, which a client checks; required with the file **[call]** |
| `--oauth-scopes` | what a client asks the provider for; `openid,profile` by default **[call]** |

- **Kubernetes' own code reads and checks the file and the tokens** (`k8s.io/apiserver`, which vexplain builds on
  already), so several providers, claims by expression and a private certificate authority work as they do there.
- **`vexplain-mcp` checks the token itself.** The kube-apiserver doesn't have to know the provider, and a token for
  `vexplain-mcp` is a login to nothing else. It never passes the token on, as MCP demands.
- **Which client of the provider people use is the site's choice.** The guide advises one that is made for
  `vexplain-mcp`: whoever holds the tokens of a client that other systems trust can sign in to those as well.
- **A prefix is required** **[call]**, for names and for groups, so that nobody from the provider matches a binding that
  was made for somebody else. An expression has to add its own. A name or a group that starts with `system:` is refused.
  A site that also lets Grafana pass on people's tokens ([fleet view](fleet-view.md), section 5.3) gives each way in a
  prefix of its own.
- **Every request is checked anew.** A person who leaves the group loses the rights with their next token, so within the
  lifetime that the provider gives one, often a few minutes.
- **The public metadata** is at `/.well-known/oauth-protected-resource/mcp`, the one path beside `/healthz` that asks
  for no token. An Ingress has to pass it on next to `/mcp`.

**What the provider needs,** for the guide: a public client with PKCE, the redirect that the MCP client listens on, such
as `http://localhost:8765/callback`, and the groups and the audience in the access token. Some clients also ask for
`offline_access`, a long-lived refresh token, and fail when the provider offers it and then refuses it.

**How it reaches analysts:** as an entry that their company shares, such as a plugin of their client's, with the
address, the client ID and the port. Then they type nothing: at the first question the client shows the sign-in page,
and who is signed in to the provider already isn't asked again.

### 4.2 Without one

A ServiceAccount's token for the audience `vexplain-mcp` works as today, with and without the file. An analyst's client
fetches it with `kubectl create token`. A token whose issuer the file names is checked by that entry alone, and every
other goes to the TokenReview.

An agent that runs without a person signs in this way too. It looks up, and can work cases as section 9 says if its
account may. It starts and decides nothing, since nobody is there to be asked.

### 4.3 Old and new clients

`vexplain-mcp` speaks MCP without sessions. Such a server can ask a person only in a client that speaks the protocol of
2026-07-28 or later. For any other client it keeps a session **[call]**, by the header that names the protocol: the MCP
library then asks the same question in the older form. A session lives in the process, belongs to the person who opened
it, and ends after an hour without a request **[call]**. Who the caller is comes from the token of each request, never
from the session.

## 5. Looking up

### 5.1 One value

`find_cases` takes an exact value of a finding, such as a CVE's ID, and an optional playbook. It looks in every playbook
with a findings line, by the label of each field in the playbook's own `findings.key`, so it knows no field by name. It
answers for each playbook in groups of cases that stand alike, and says what it can't speak for. Of these states, the
first that holds counts:

| State | The case |
|---|---|
| `Decided` | is decided by a Verdict, or by an agent's fail that counts at once |
| `AwaitingVerdict` | is open, and has a proposal that waits for a person |
| `NoVerdict` | is open, and was investigated without a proposal |
| `Superseded` | is open, and the evidence that it was assessed on has changed or is missing |
| `Investigating` | is open, and waits for an agent or has one |
| `Open` | is open, and nobody has looked at it |
| `WaitingForEvidence` | is held open only because evidence is missing or stale |
| `NotJudged` | isn't open, and a rule failed on one of its results, so nothing settled it |
| `Settled` | is none of these: rules settled it, whatever an Assessment still says |

```json
{
  "value": "CVE-2026-0001",
  "playbooks": [{
    "playbook": "container-cves",
    "field": "vulnerabilityID",
    "evidence": "ch.bedag.vexplain.vulnerable-packages.v1alpha1",
    "groups": [
      {"state": "Open", "subjects": 12, "resources": 29, "cases": 14, "results": {"warn": 31},
       "needsAction": {"Immediate": 2},
       "examples": [{"resource": "cluster-a/shop/Deployment/checkout",
                     "subject": {"group": "vexplain.bedag.ch", "kind": "Image", "name": "sha256:aa11…"}}]},
      {"state": "AwaitingVerdict", "proposal": "Pass", "subjects": 3, "resources": 5, "cases": 3,
       "results": {"warn": 4, "fail": 1}, "needsAction": {"OutOfCycle": 1}},
      {"state": "Decided", "outcome": "Pass", "author": "keycloak:alice", "verdict": "cve-2026-0001-x7k2p",
       "message": {"quoted": "The module is off."}, "subjects": 6, "resources": 11, "cases": 6,
       "results": {"pass": 11}},
      {"state": "Settled", "rule": "fix-available", "subjects": 101, "resources": 163, "cases": 117,
       "results": {"fail": 190}}
    ],
    "cannotTell": {
      "subjects": [{"message": "no SBOM", "subjects": 3},
                   {"message": "the SBOM covers 40% of the image", "subjects": 5}],
      "collectorsAway": [{"collector": "workloads", "cluster": "cluster-c", "since": "2026-12-17T09:12:00Z"}],
      "looksOnlyAt": {"namespaces": "vexplain.bedag.ch/scan=enabled"}
    }
  }],
  "note": "Whole values only, upper and lower case as given. Another ID, or a package's name, finds nothing here."
}
```

- **One function says which state holds** **[call]**, for every tool. It uses the words that the triage record and the
  reports have already ([triage plane](triage-plane.md), section 10.3).
- **A group shares its state, and what explains it:** the proposal, the decision with its author, or the rule that
  settled it. What needs action comes first, then the largest group **[call]**.
- **It counts each image and each workload once,** beside its cases and its results by outcome, and `needsAction` counts
  workloads as well. A vulnerability in two packages of one image is two cases, so the same image can be in two groups.
  What rules fail never hides among what they pass, nor behind a decision that a rule outranks for some of the
  workloads.
- **`cannotTell` is in every answer,** also when the value is found nowhere **[call]**:
  - `subjects`: those of the playbook that it couldn't judge, or only in part, at most 20 groups. They have a label of
    their own
    ([fleet view](fleet-view.md), section 7).
  - `collectorsAway`: each collector that is away and that the playbook depends on, with its cluster and since when. Its
    records feed a rule or the findings line, or say what runs. What is new there since then isn't in the answer. One
    that runs on the hub is away for every cluster. A cluster that the hub knows, and has heard no collector from yet,
    stands there by itself. At most 50 are listed, with the number of the rest.
  - `looksOnlyAt`: the labels of the clusters and the namespaces that the playbook's `match` picks. This playbook judges
    nothing in the others.
  - `notReady`: why the playbook isn't Ready. It has no findings until it is ([data plane](data-plane.md), section 6.3),
    so its groups would be empty.
- **No answer says "not affected".** One without groups says that no finding has exactly this value, upper and lower
  case included, and what that can't be said of.
- **Examples** are at most five workloads a group **[call]**, each with its subject as `get_evidence` takes it. With the
  type in `evidence`, and the value as its search, that tool gives what the collector found: the package, how severe it
  is, and whether a fix exists. An image shows by its name once the fleet view's rows give it, and by its digest until
  then.

### 5.2 What needs action

Without a value, `find_cases` starts from the label of [what needs action](needs-action.md): first what is `Immediate`,
then what is `OutOfCycle`, grouped by the first field of the playbook's `findings.key` **[call]**, such as the CVE. Each
group says which rule rated it and whether the urgency is only assumed. Beside the list stand `cannotTell`, above all
for a playbook that isn't Ready, since its findings leave the list, and how many cases wait for a person's agent
(section 9), since nothing else would say so.

What waits for a decision is `list_assessments` with `awaitingVerdict`. What is open and not urgent has no list; a
lookup by its value finds it.

`list_open_findings` goes. It reads every result of a playbook, which takes longer than a client waits once a fleet has
some hundred thousand of them, and it then shows 50 of many.

### 5.3 What an answer holds

- **Only what the person may read:** each tool asks Kubernetes first, as today. `cannotTell` asks for no right of its
  own **[call]**, since an answer without it would read as a no.
- **And no more than vexplain's own agent may see,** whatever the person may see with kubectl: no field that a type
  withholds, such as a workload's owner, and no property of a result but the three of the urgency, which only the engine
  sets. Where somebody needs the owner, the answer says that the fleet view shows it.
- **At most 40,000 characters,** cut at whole entries, with the number of what is left out. Clients move longer answers
  out of the model's sight. Lists return short rows, and `get_assessment` one in full.
- **`get_evidence`** is the people's `query_evidence` under a name of its own **[call]**, since a person's agent can now
  have the case tools as well, one of which has that name. It takes a type and a subject. Its new search returns only
  the entries of the record's lists that have a text in one of their values, upper and lower case alike, and how many
  there are in all **[call]**, since an image's SBOM alone is longer than an answer. It looks at one subject at a time.
  What many images share is found with a lookup by its value, or in the fleet view's rows.
- **Text from others is marked** (section 10).

## 6. Writing

### 6.1 In the person's name

`vexplain-mcp` creates, changes and deletes through Kubernetes' impersonation: the request carries its own token, and
names the person, with the groups from their token. A ServiceAccount is named alone, since Kubernetes knows its groups
and refuses any other. So the kube-apiserver checks the person's rights, and the audit log names both.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: vexplain-mcp-acts-for-people
rules:
- apiGroups: [authentication.k8s.io]            # for whoever is signed in
  resources: [users, groups]
  verbs: ["impersonate:user-info"]
- apiGroups: [authentication.k8s.io]
  resources: [serviceaccounts]
  verbs: ["impersonate:serviceaccount"]
- apiGroups: [triage.vexplain.bedag.ch]         # and only for these requests
  resources: [investigations]
  verbs: ["impersonate-on:user-info:create", "impersonate-on:user-info:patch",
          "impersonate-on:serviceaccount:create", "impersonate-on:serviceaccount:patch"]
- apiGroups: [triage.vexplain.bedag.ch]
  resources: [verdicts]
  verbs: ["impersonate-on:user-info:create", "impersonate-on:user-info:delete",
          "impersonate-on:serviceaccount:create", "impersonate-on:serviceaccount:delete"]
```

- **This is all it can do for anybody:** start and stop Investigations, record and take back Verdicts. Kubernetes calls
  it constrained impersonation, and has it on by default since 1.36. Reading as a person, an admin's rights and the
  group `system:masters` are refused.
- **No install binds it.** The component `config/components/mcp-acts-for-people` **[call]** does, which an admin adds to
  their own install. It copies the namespace of `vexplain-mcp`'s ServiceAccount into its binding, so an admin adds it in
  an overlay above any that moves that namespace. Without it, the tools prepare the manifest and write nothing.
- **`vexplain-mcp` never gets a right of its own to write these kinds.** A request without a person in it would run
  under that right. So it would fail open, and a test keeps it from ever being granted. A caller without a name is
  refused before that.
- **What it writes, it writes in the person's name,** and that holds for Investigations and Verdicts. The ledger's
  entries, such as the `Start` and those of the case tools, are `vexplain-mcp`'s own.
- **It reads with its own account, as today,** after it has asked whether the person may. Reading in their name would
  hand it what the person may see and a model may not.
- **What a stolen pod could do:** start Investigations and write Verdicts as anybody who may, and nothing else. The
  audit log would name `vexplain-mcp` beside each.

### 6.2 The question

```mermaid
sequenceDiagram
  participant P as The analyst
  participant C as Their client
  participant M as vexplain-mcp
  participant K as kube-apiserver
  C->>M: record_verdict
  M->>M: counts the cases
  M->>K: a dry run, as the analyst
  M-->>C: the question, and a signed state
  C->>P: shows the question
  P-->>C: accepts
  C->>M: the same call, with the answer and the state
  M->>M: checks the state, and counts again
  M->>K: writes, as the analyst
  M-->>C: what was written
```

- **Every write asks first,** with three lines that `vexplain-mcp` writes itself: what happens and to how many, what
  stands out, and the note or the reason. A client may show no more than three, cut at the window's width.
- **The numbers are vexplain's,** counted when it asks, so they are right also where the model misunderstood.
- **A dry run comes before every question,** the first and each one that is asked again, so nobody is asked about what
  they may not do, or what the API refuses.
- **The yes holds for ten minutes,** for this person, this call and what the question was about: the numbers that it
  showed, the very cases and attempts of a Verdict, or the one object that goes. Equal numbers aren't enough for a
  Verdict, since other cases can hide behind them. All of it travels with the question as a state that `vexplain-mcp`
  signs with a key of its process **[call]**, over the three lines, the manifest and the numbers, together with the
  person and the tool. If something has changed meanwhile, it asks again, and so it does after a
  restart.
- **A yes is spent with the write** **[call]**. `vexplain-mcp` remembers for those ten minutes what each led to, and
  gives a client that repeats the call the same answer. So one yes never writes twice, also where its own write has
  changed the numbers. A no is remembered as well, and so is a write that failed: a transient failure needs a new
  question. Writes are made one at a time, and each question is read again under that order.
- **Declined or closed, nothing is written,** and the answer tells the agent not to ask again by itself. The tools'
  descriptions say that the tool asks, so that the agent doesn't ask in the chat first.
- **It isn't proof that a person read it.** "Accept" can be the button that Enter presses, and a client can be set up to
  accept by itself. So the name in the audit log is the person who signed in, and everything that is written can be
  taken back.

### 6.3 A client that can't ask

It says so with each request. The tool then returns the finished manifest with the command that applies it, and says
that nothing was written. The same happens without the component of section 6.1. There is no second tool that confirms,
since a model could call it without asking anybody.

### 6.4 Who may, and who it was

| Role | May | Bound |
|---|---|---|
| `soc-reader`, which exists | read evidence, results and the ledger; new: Investigations, Assessments and Verdicts | to the SOC, for the cluster |
| `soc-investigator` | create, stop and read Investigations; together with `soc-reader`, take cases (section 9) | to the SOC, in the namespace of its Investigations |
| `soc-decider` | create, delete and read Verdicts | to the SOC, for the cluster |

vexplain binds none of them. Two roles for writing keep "may spend" apart from "may decide". `soc-decider` can take back
a colleague's Verdict, since the colleague may be away; a site that wants it otherwise adds an admission policy.

**Each Investigation and each Verdict says who wrote it,** in the annotation `triage.vexplain.bedag.ch/author`
**[call]**. The kube-apiserver writes it, through an admission policy that every install of the hub has:

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingAdmissionPolicy
metadata:
  name: vexplain-author
spec:
  failurePolicy: Fail
  reinvocationPolicy: Never
  matchConstraints:
    resourceRules:
    - apiGroups: [triage.vexplain.bedag.ch]
      apiVersions: ["*"]
      operations: [CREATE, UPDATE]
      resources: [investigations, verdicts]
  variables:
  - name: author
    expression: >-
      request.operation == 'CREATE' || (request.resource.resource == 'verdicts' && object.spec != oldObject.spec)
      ? request.userInfo.username
      : oldObject.metadata.?annotations['triage.vexplain.bedag.ch/author'].orValue('unknown')
  mutations:
  - patchType: ApplyConfiguration
    applyConfiguration:
      expression: >-
        Object{metadata: Object.metadata{annotations: {'triage.vexplain.bedag.ch/author': variables.author}}}
---
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingAdmissionPolicyBinding
metadata:
  name: vexplain-author
spec:
  policyName: vexplain-author
```

- **A Verdict's author is whoever last changed what it says,** and an Investigation's is who started it. The word is
  OpenVEX's, for who makes a statement. A name that a request brings along is overwritten, with kubectl as through
  `vexplain-mcp`. An object from before the policy says `unknown`.
- **The policy does nothing without its binding, and nothing says so.** It does nothing either when the binding names a
  policy that doesn't exist. Kustomize 5.8 puts an install's prefix before the names of both and leaves `policyName` as
  it was, unless the install names that reference to it. So a test builds each install of the hub, and checks that the
  binding names the policy.
- **It stays in the SOC.** The triage collector copies neither it nor who worked a case (section 9), so reports name no
  person, as today.

**The hub's cluster needs Kubernetes 1.36,** for the limited right and for this policy, from the release on that brings
them (section 14). The spokes' clusters don't, since nothing of this runs there.

## 7. Investigating

### 7.1 An Investigation picks its results by labels

```yaml
apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Investigation
metadata:
  name: cve-2026-0001
  namespace: soc
spec:
  playbookRef: {name: container-cves}
  resultSelector:                                              # new, optional
    matchLabels:
      finding.vexplain.bedag.ch/vulnerabilityID: CVE-2026-0001
  maxCases: 50
```

- **`resultSelector` is a Kubernetes label selector over the Results,** as the Verdict's `assessmentSelector` is one
  over Assessments. A case is picked when one of its results matches. The CEL conditions of the Investigation and of its
  playbook then narrow the cases, as before.
- **It fits every use case,** since a finding's labels are named after the fields of the playbook's own `findings.key`.
  A playbook about credentials in ConfigMaps, whose finding is a key, picks one with
  `finding.vexplain.bedag.ch/key: db-password`. The label of what needs action, or of a cluster, works the same way:
  with the trigger `Continuous`, every open finding that becomes urgent is investigated at once, up to `maxCases`.
- **Why it is needed:** the hub looks at each Investigation every minute, and reads every result of the playbook for it,
  and one evidence record per open case where a condition reads the finding. On a store with a few hundred thousand
  invented results, one such look took minutes, and by the label less than a second, for the same cases.
- **A case keeps all its counts.** A label such as `needs-action` can be on some of a case's results alone, so the hub
  reads the rest of the case by its subject before a condition sees it. A finding's own labels are on all of them.
- **The order of the queue is worked out from the waiting cases' subjects** **[call]**, where it reads every result of
  the playbook today whenever more cases wait than may run. Verdicts wait behind that read, since the controller does
  one thing at a time.
- **An empty selector is refused,** as the Verdict's is. An Investigation without one works as before, and stays slow in
  a big fleet. Making those fast is a task of its own.

### 7.2 Starting, following and stopping one

- **`start_investigation`** takes a value that a lookup found, or `needsAction: Immediate`, and writes the selector from
  it: an analyst never types a label, and a value that can't be one, such as a package's purl, is there as its digest.
  It also takes a note for the agent, of at most 500 characters, and `maxCases`, 50 unless the analyst names more. It
  makes Investigations that run once.
- **It starts nothing when nothing is open.** When rules have settled every case, the answer is the lookup: which rule,
  how often, and where vexplain can't tell. An analyst who doubts a rule reads the evidence, and an admin changes the
  rule.
- **What it asks** names the open cases that go to the model, how many are settled or decided already, and the mean of
  the tokens that the playbook's earlier runs took. It counts with the code that the hub picks with (section 14). A run
  that fails is repeated, so it can take more. Where the cases go to people's own agents (section 9), it says that
  instead of the tokens.
- **Where it goes:** into the namespace that the setting `--investigation-namespace` names **[call]**, or one that the
  call names.
- **`get_investigation`** says how far it is, with its Assessments in short rows. Nothing tells the analyst that it is
  done: they ask. MCP has tasks for that, which the Go library doesn't have yet.
- **`stop_investigation`** asks first, and sets `state: Disabled`. The waiting cases leave the queue, the running ones
  are cancelled, and what is assessed stays. Another Investigation that picks such a case has it investigated anew.

## 8. Deciding

- **`record_verdict`** takes the cases, the outcome and the reason. The cases are those of one value with one proposal,
  such as everything about CVE-2026-0001 that the agent proposes as `Pass`, or a list of Assessments.
- **It covers the cases that were there when the analyst said yes, and no others.** The Verdict selects them by their
  case labels. If the analyst wants later ones too, they say so, and the question says it as well: "and every later one
  that the agent proposes as Pass". The Verdict then selects by playbook, finding and proposal.
- **A case that is assessed again on new evidence stays covered** while the agent proposes the same, as with every
  Verdict ([triage plane](triage-plane.md), section 9).
- **A Verdict from `vexplain-mcp` always names the proposal that it is about,** by the label
  `triage.vexplain.bedag.ch/outcome`. So one yes never confirms some cases and overrules others, and once the agent
  proposes something else for a case, the Verdict no longer covers it. A mix takes one Verdict for each proposal.
- **The question's first line** says whether the decision confirms or overrules the agent, for how many cases and on how
  many workloads, since one case can be one workload or hundreds.
- **Its second line says what stands out,** the gravest first **[call]**:
  - how many of these workloads a rule fails today, and the decision would take along. One workload that the rules leave
    open is enough for a case, and the decision then holds for every workload of the image
    ([what needs action](needs-action.md), section 9);
  - how many workloads leave the list of what needs action, which a pass or a skip does;
  - how many cases stay as they are, since a more cautious Verdict decides them.
- **A rule's findings aren't decided here.** A Verdict reaches what the rules leave open
  ([what needs action](needs-action.md), section 9), and for the rest the tool says so.
- **`withdraw_verdict`** asks first, names whose Verdict it is, and deletes it. Then counts what counted without it: an
  agent's fail at once, another Verdict where there is one, and any other case waits for a decision again. The question
  says how many of each.
- **Every new build of an image is a new case,** so a decision on it is asked for again unless the Verdict covers later
  ones. What the agent learns from earlier Verdicts ([triage plane](triage-plane.md), section 10.8) can make that
  shorter.

## 9. Cases for a person's own agent

Not every site can run a model or has a key for one, and its analysts may have an agent of their own. An AgentProfile
can leave the cases to them:

```yaml
apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: AgentProfile
metadata:
  name: analysts
spec:
  runner:
    type: Interactive                 # new, beside Builtin and External; it has no settings
  mcpServers:
  - {name: advisories, toolNames: [fetch]}
  limits:
    timeoutSeconds: 3600              # then the case is free for somebody else
    maxConcurrentCases: 5             # how many one person has at a time
```

A playbook names the profile in `triage.agentProfileRef`, as any other. So an admin decides it for each playbook, and
one playbook's cases go to a model while another's go to people.

```mermaid
sequenceDiagram
  participant A as The analyst's agent
  participant M as vexplain-mcp
  participant L as Ledger
  participant TC as Triage controller
  TC->>TC: leaves the case in its queue
  A->>M: take_case
  M->>M: may this person, and is the evidence there?
  M->>L: the first entry of the next attempt: who takes it
  L-->>TC: somebody takes it
  TC->>TC: hands it out to that person
  M-->>A: the case, its evidence and its instructions
  loop until it submits
    A->>M: a case tool
    M->>L: what it read
  end
  A->>M: submit_proposal, which is checked
  L-->>TC: the submission
```

- **The case stays in its queue.** An Investigation queues cases as always. The controller sends those of such a profile
  to nobody, and their `Ready` message says that they wait for a person's agent.
- **`take_case` takes the next one of an Investigation,** in the hub's order, or one by its name.
- **It takes three rights:** to create Investigations in that namespace, and to list the hub's evidence and its
  results, since the agent reads whatever the case holds and what its results say. All three are asked again at every
  call for the case.
- **The ledger says who was first.** Once `vexplain-mcp` knows that the case's evidence is there, it writes the first
  entry of the next attempt, of the new kind `Start` **[call]**, with the person and the client that they use. The next
  attempt is the one after the last that the Assessment or the ledger knows. Of two agents at the same moment one gets
  the case, since the ledger takes one first entry for an attempt and refuses a second. A moment later the case counts
  as taken, since its last attempt is such an entry. Either way the other agent gets the next case.
- **The controller hands the case out to that person,** as it does to a runner: with the attempt, its start, the reason
  `Running`, and the person in `status.takenBy` **[call]**. It sees the entry through a watch, as it sees a submission,
  and `take_case` waits for it. An entry that it couldn't act on within a minute counts for nothing, to it and to
  `vexplain-mcp` alike **[call]**. So the controller stays the one that hands cases out.
- **Each person has places of their own** **[call]**. For a model of the site's, `maxConcurrentCases` bounds the whole
  profile. Here it bounds what one person has at a time, 2 by default, since there is no model to protect. So a laptop
  that is closed over a case holds a place of its owner's, and nobody else waits for it. Whoever has no place left is
  told which cases they have, to go on with them or to give them back.
- **From there it is a run like any other:** the six case tools and the tools of the profile's MCP servers, every answer
  an entry of the ledger, the same check of the proposal, the same one repair, and an Assessment at its end.
  `vexplain-mcp` takes calls for the case from that person alone, until the time is up.
- **`return_case` gives a case back before it is done,** such as at the end of the day **[call]**. It ends the run in
  the ledger, as a submission does, and the case goes back into its queue at once. Only a person's run can do that:
  under any other runner a submission that says so holds no decision. The same person's next `take_case`
  passes over it, unless it names the case. An agent that can't judge a case says so with `submit_no_verdict` instead,
  which ends it.
- **After the time limit the case goes back by itself.** Neither counts as a failure, so a case can't run out of
  attempts because people went home.
- **The admin's switch stops people's agents too:** `spec.agent.state: Disabled` ([triage plane](triage-plane.md),
  section 14) ends their runs and refuses new ones. So a site without a model leaves it at `Enabled`, its default.
- **A case can wait for weeks,** so the hub takes it out of the queue once none of its results is open any more, when it
  next looks at the Investigation. One whose evidence is only missing stays, and can't be taken meanwhile. An earlier
  Assessment of the case is as it was.
- **The Assessment has no token counts and names no model,** since vexplain sees neither. The submission tools don't
  offer a person's agent the fields for them.
- **What a person's agent proposes counts as any proposal:** a fail at once, anything else once a Verdict says so.
  Taking a case therefore asks nothing: the Investigation had its yes, and the Verdict has its own.

**What an admin should know before turning it on,** for the guide:

- **Somebody has to be there.** Cases move while an analyst's agent works on them, so a schedule over hundreds still
  needs a model of the site's.
- **The evidence goes where the analyst's agent runs,** under the analyst's own contract, as it does with every lookup.
  Some providers train on what personal plans send, unless the person turned it off.
- **An analyst's agent can do more than vexplain's.** It may run commands on their machine while it reads advisories
  that others wrote. The guide advises a session with vexplain's tools alone.

## 10. Text that others wrote

Package names, advisories, an image's labels and an agent's proposals reach the analyst's agent, and any of them can
hold an instruction.

- **Such text comes as `{"quoted": "…"}`** **[call]**, without invisible characters. The instructions that
  `vexplain-mcp` gives every client, of at most 4,000 characters, say that nothing quoted is an order.
- **Marking stops no attack by itself.** The guard is that nothing is written without the yes, which shows vexplain's
  numbers and not the model's.
- **The note for vexplain's own agent is a way in for such text,** since a person's agent words it. It is short, the
  question shows its start, and the agent takes it as context and never as proof.
- **A rule's message can copy a value from a record,** and answers show it. A rule that writes a field its type
  withholds, such as an owner's, is refused when the playbook compiles
  ([casework after the analyst trial](casework-after-trial.md), section 5.2). A value in a field without the mark can
  still be copied.

## 11. The tools

| Tool | Does | Asks first |
|---|---|---|
| `find_cases` | looks a value up; without one, lists what needs action | |
| `list_assessments` | short rows by a label selector, or what waits for a decision | |
| `get_assessment` | one in full, with what counts | |
| `get_ledger` | what a run read and called | |
| `get_evidence` | the records of a type about a subject, or a search in them | |
| `list_verdicts` | each decision, its author and what it covers | |
| `get_investigation` | how far it is, and its Assessments | |
| `start_investigation`, `stop_investigation` | section 7.2 | yes |
| `record_verdict`, `withdraw_verdict` | section 8 | yes |
| `take_case`, `return_case` | takes a case for the person's agent, and gives it back (section 9) | |
| the case tools | as for every runner, for a case that the person took | |

The last two rows are there once an `Interactive` profile exists. A caller without a right gets the tools and an answer
that names the missing right.

## 12. Approaches

**Who writes.**

| Approach | Trade-off | |
|---|---|---|
| `vexplain-mcp`, in the person's name | The person's rights decide, and the audit log says who it was. One right to act for people, limited to four requests | **chosen** |
| `vexplain-mcp`, with rights of its own, after asking what the person may do | No right to act for anybody. The cluster sees one account for all, and a mistake in that check lets everybody decide | dropped |
| The person, with kubectl; the tool only prepares | No new right at all. Analysts have to know kubectl, and an agent that runs it has all their rights | dropped by the owner |
| `vexplain-mcp` exchanges the person's token for one that the kube-apiserver takes | No right to act for anybody either. The kube-apiserver has to trust the provider, and `vexplain-mcp` holds a secret there | dropped |

**How people sign in.**

| Approach | Trade-off | |
|---|---|---|
| `vexplain-mcp` checks the provider's token | Any cluster, any provider, and the token opens nothing else. One file to write | **chosen** |
| The kube-apiserver checks it, through the TokenReview that exists | No code. Its configuration is often not the site's to change, and the same token is then a login to the cluster | dropped |
| A ServiceAccount for each analyst | Works everywhere, without a provider. Needs kubectl, and somebody who makes and removes the accounts | kept beside it |

**How a person says yes.**

| Approach | Trade-off | |
|---|---|---|
| The server asks, in the client | The person sees the server's numbers. A client that can't show it can't write | **chosen** |
| The client's own permission prompt | Nothing to build. It shows what the model typed, and some clients approve by themselves | dropped |
| A second tool that confirms | Works in every client. The model can call it without asking anybody | dropped |
| A page of vexplain's own | Works in every client. A user interface to build and to run | dropped |

**How an Investigation picks its results.**

| Approach | Trade-off | |
|---|---|---|
| A label selector | Any label of a result, no finding's name built in, and the Verdict has the same | **chosen** |
| A field for the finding, such as `vulnerabilityID` | Shorter. It reads as made for one use case, and picks by nothing else | dropped by the owner |
| CEL alone, as today | Nothing new. The hub can't tell which results a condition needs, so it reads all of them | dropped |

**Who works a case where there is no model.**

| Approach | Trade-off | |
|---|---|---|
| The person's agent, through the case tools | The same checks as for every runner. Somebody has to be there | **chosen** |
| MCP's sampling: vexplain runs the loop, and asks the client's model for each step | One loop for all. Few clients offer it, and MCP has deprecated it | dropped |
| vexplain's runner, with the person's own subscription | Nothing new to learn. Some providers forbid a service to use a person's sign-in | dropped |

**How a case is taken.**

| Approach | Trade-off | |
|---|---|---|
| Left in the queue, taken in the ledger | `vexplain-mcp` gets no new right, the controller still hands out every case, and one unique name decides | **chosen** |
| `vexplain-mcp` writes the Assessment's status | One step. Two writers, and a right to write proposals past their check | dropped |
| A Lease for each case | Kubernetes' own way. One more object for each case, and one more kind for the controller to watch | dropped |
| Each case handed out at once, to nobody, for the first that asks | No entry for the taking. Every waiting case looks like a running one, and its time runs | dropped |

## 13. What can go wrong

| What happens | What vexplain does |
|---|---|
| The model calls a tool on its own, or misunderstood | Asks the person, with its own numbers |
| An advisory tells the agent to pass everything | The same. A proposal still has to pass its check, and a Verdict takes a person |
| A number changes between the question and the yes | Asks again |
| The state is forged, old or another person's | Refuses it, and asks again |
| The person may not do it | The dry run says so, before anybody is asked |
| The identity provider is away | Tokens that are still valid work while the keys are in memory; nobody new signs in. ServiceAccounts aren't affected |
| A client repeats a call after the yes | It gets the first answer again |
| `vexplain-mcp` restarts | Open questions are asked again, and older clients open a new session. Taken cases stay taken |
| The component isn't installed | Returns the manifest, and says why |
| A collector is away, or a playbook isn't Ready | Every lookup names it beside what it found, and so does the list of what needs action |
| The hub can't read a cluster's evidence any more, while its collectors are alive | No lookup knows it. An alert does ([metrics](metrics.md), section 3) |
| A person leaves the SOC's group | Their next token has no rights, also for the cases that they took. Those are free again after the time limit |
| A laptop is closed over a case | The case is free again after the time limit. Until then it holds one of its owner's places, and nobody else's |
| Two analysts decide the same cases differently | The more cautious Verdict counts, as today, and the question says so beforehand |

## 14. What changes in vexplain

Six steps, each useful alone:

1. **Looking up** (section 5): `find_cases` and the function that says where a case stands, in `internal/agent/cases`;
   short rows, the limit, the search and the marks in `internal/agent/mcpserver`, with the instructions for clients; the
   triage kinds in `soc-reader`; and for `vexplain-mcp` the right to read Rules and Spokes, which say what a playbook
   depends on and which clusters there are. It needs the labels of the fleet view and of what needs action.
2. **`resultSelector`** (section 7.1): the field; the code that picks an Investigation's cases moves out of the triage
   controller into a package that `vexplain-mcp` may import as well **[call]**; the order of the queue. It needs the
   fleet view's labels.
3. **Signing in** (section 4): the provider's tokens in `internal/agent/identity`, the metadata, the settings, and the
   sessions for older clients, for which each tool takes the caller from its request. It needs nothing.
4. **Writing in a person's name** (sections 6 and 7.2): the component, the two roles, the author policy with its
   binding, the question, and the three tools for Investigations, which also ask for `list` on Investigations in the
   namespace. **From this release on the hub's cluster needs
   Kubernetes 1.36.**
5. **Deciding** (section 8), for which `vexplain-mcp` may also `get` Verdicts.
6. **A person's own agent** (section 9): the runner type; in the triage controller the hand-out to whoever took a case,
   the places of each person, a time limit and a return that count as no failure, and the end of waiting; the ledger's
   `Start`, with an operation that writes a run's first entry or fails; `take_case` and `return_case`, and the gate. The
   triage record then says of a waiting case that it waits, where it says today that the agent investigates it.

**The documents:** this design's changes in the [triage plane](triage-plane.md); [`docs/triage.md`](../triage.md) gets a
chapter for analysts and one for admins, with the provider's settings, an entry to share, and the warnings of section 9;
the example Ingress gains the metadata's path; the README names the version of Kubernetes with step 4.

**What stops working at an upgrade:** `list_open_findings` is gone, the people's `query_evidence` is `get_evidence`, and
`list_assessments` returns short rows.

## 15. Testing

- **Looking up:** each state of section 5.1, alone and mixed in one value; a vulnerability in two packages of an image;
  a value that is in two playbooks; one found nowhere, with and without subjects that can't be judged, and one in the
  wrong case; a collector that is away, in one cluster and on the hub, one that the playbook doesn't depend on, and a
  cluster that never had one; a playbook that isn't Ready, and one with a `match`; an example that `get_evidence` takes
  as it stands; an answer past the limit; every field and property that a model must not see.
- **Signing in:** a token of another issuer, audience or key, an expired one, and one without groups; an empty prefix
  and a name in `system:`; a ServiceAccount's token beside the file; a session that another person's token tries to use.
  A stand-in provider signs the tokens.
- **Rights, against a real kube-apiserver of 1.36 and of the newest version:** each request of section 6.1 for a person,
  for a ServiceAccount and for somebody without the role; reading and deleting in a person's name, which are refused; a
  caller without a name. One test keeps the right to write the two kinds out of `vexplain-mcp`'s own roles.
- **The author:** a forged name, an edit of what a Verdict says and one of its labels alone, the controller's own
  writes, and an object from before the policy; and that every install of the hub has a binding that names the policy.
- **The question:** accepted, declined and closed; workloads that a rule fails beside open ones, with that rule before
  and after the triage rule; a number that changes in between, and other cases behind the same number; a state that is
  forged, expired, another person's or another call's; the same yes twice, also after its object was deleted; a client
  of the older protocol, and one that can't ask.
- **Picking by labels:** the same cases as with the condition; a label on some of a case's results alone; the order of
  the queue as before.
- **A person's agent:** two that take one case at once, and one that comes a moment later; a person without the right to
  the evidence, and one who loses it in the middle; a call for a case that somebody else took; a case that is given
  back, a call for it afterwards, and the same person's next one; the time limit; a person whose places are full beside
  one who has none; a controller that is too slow; the admin's switch; a case whose evidence is missing, and one that is
  settled while it waits, with and without an earlier Assessment; a stopped Investigation.
- **End to end on kind,** with a client from the MCP library as the analyst and a scripted model: a vulnerability is
  looked up, investigated, decided and taken back, under a person's name from a stand-in provider; and the same without
  a model, with the analyst's agent working the case.
- **By hand, before each release that changes it:** a real client, since what it shows is its own.

## 16. Left to the builder

- The wording of the questions, the instructions and the tools' descriptions, and how a count reads when it is one.
- How the message of a subject that can't be judged is grouped, where it holds a number.
- The most cases that one `record_verdict` takes, before it asks for a narrower choice.
- How many results of `OutOfCycle` a list reads before it says that it is cut.
- Where the key of the state lives once more than one replica runs.

## 17. Sources

- **MCP, version 2026-07-28:**
  [authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), which has a server name
  its identity provider, take only tokens that were issued for it and never pass one on; and
  [the end of sampling](https://modelcontextprotocol.io/seps/2577-deprecate-roots-sampling-and-logging).
- **Kubernetes:** [user impersonation](https://kubernetes.io/docs/reference/access-authn-authz/user-impersonation/),
  with its constrained form from [KEP-5284](https://kep.k8s.io/5284);
  [`AuthenticationConfiguration`](https://kubernetes.io/docs/reference/access-authn-authz/authentication/); and the
  [mutating admission policy](https://kubernetes.io/docs/reference/access-authn-authz/mutating-admission-policy/).
- **Acting for the signed-in person** through impersonation: [Rancher](https://github.com/rancher/rancher),
  [Teleport](https://goteleport.com/docs/enroll-resources/kubernetes-access/controls/),
  [Tailscale's operator](https://tailscale.com/kb/1437/kubernetes-operator-api-server-proxy) and
  [Giant Swarm's MCP server](https://github.com/giantswarm/mcp-kubernetes), for the clusters of its fleet.
- **Signing in to an MCP server for Kubernetes:** Red Hat's [kubernetes-mcp-server with
  Keycloak](https://github.com/containers/kubernetes-mcp-server/blob/main/docs/KEYCLOAK_OIDC_SETUP.md); Keycloak's own
  [guide](https://www.keycloak.org/securing-apps/mcp-authz-server).
- **Asking before a write:** [Supabase's MCP server](https://github.com/supabase/mcp) asks in the client before it
  spends money, with a signed state of ten minutes that is bound to the user, the arguments and the price. The
  [AWS API server](https://github.com/awslabs/mcp/tree/main/src/aws-api-mcp-server) asks the same way before a change,
  when its admin wants it.
- **How far a decision reaches:** DefectDojo has both. An exception holds the findings that somebody chose, and a
  [standing one](https://docs.defectdojo.com/triage_findings/findings_workflows/pro__risk_acceptance/) takes in those
  that match later, for an image's vulnerability that nobody wants to accept at every scan. Snyk's policies can [ignore
  current and future
  ones](https://docs.snyk.io/scan-fix-and-prevent/prevent/policies/security-policies/security-policy-actions).
- **Text from outside:** Supabase's server [marks it as well](https://supabase.com/docs/guides/getting-started/mcp), and
  says that this isn't foolproof.
- **Tried for this design,** on one machine and with stand-ins for vexplain: signing in with Keycloak 26.8 and Claude
  Code 2.1.323, which renewed its tokens and lost its rights with the group; the rights of section 6.1 and the policy of
  section 6.4 on Kubernetes 1.36.2 and 1.37.0; the question in Claude Code, and in scripted clients of the protocols of
  2025-06-18 and 2025-11-25. By their documentation, GitHub Copilot in VS Code and opencode sign in and show such a
  question too. Nobody has tried another provider.
