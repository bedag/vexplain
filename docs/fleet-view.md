# The fleet view

This guide is for the SOC and for the admin who gives people the right to read the fleet's evidence. The design, with
the reasons, is in [the fleet view](design/fleet-view.md).

The hub serves its evidence as rows, the kind `EvidenceRow` of `fleet.vexplain.bedag.ch`, with the short name `er`.
Nobody writes a row: the hub makes them from the records that it holds, and serves them with get and list alone.

## What the overview says

Without a type, the list is an overview: a row for each evidence type that you may read.

```console
$ kubectl get evidencerows
NAME                                  EACH         SUBJECTS   CURRENT   PARTIAL   STALE   MISSING
ch.bedag.vexplain.presence.v1alpha1   workloads    1000       1000      0         0       0
ch.bedag.vexplain.sbom.v1alpha1       packages     1000       969       11        0       20
```

`EACH` names the lists of the type's entries that you can ask for as rows (see below), and is `-` for a type without a
schema.

Each subject, such as an image, counts once, by its worst record:

| Column | Counts the subjects |
|---|---|
| `CURRENT` | whose records the engine relies on: the collector's heartbeat is fresh, and each record is within its maximum age |
| `PARTIAL` | whose worst record is current but covers less than all of its subject, or whose data can't be read as the schema says |
| `STALE` | with a record that settles nothing: its collector or its cluster is out of reach, it is past its maximum age, or its type has a maximum age and it is dated more than 5 minutes ahead of the hub's clock |
| `MISSING` | without a record of the type, though a streamed record, such as an image's presence, names them |

One cluster's record is enough for a subject. A type that is only asked for on request shows `-` under `MISSING`: its
records exist where a rule wanted one. What no record names can't be missing; whether every cluster's collectors
deliver shows in `kubectl get spokes`.

`kubectl get evidencerow <type> -o yaml` gives one type's row, with its counts under `summary`.

## Choosing records, and finding the gaps

With `type`, the list is a row for each record, and one for each subject that has none. Select with `--field-selector`:
`type`, `each`, `state`, `subject.name`, `resource.cluster`, `resource.namespace`, `resource.kind` and `resource.name`.
`data.<path>` and `contains.<path>` [search by value](#searching-by-value), and `by` [counts values](#counting-values).
`state` also takes `!=`, and so does `resource.cluster`, without a value. The table shows a row's subject, as what
people call it where a type names it (an image's first reference) and the first 12 digits of its digest, such as
`artifacts.example/shop:1.0@sha256:0123456789ab`; `subject.name` still takes the whole digest. It also shows the row's
first resource, with `+N` for all the others. `-o yaml` shows the first 10 resources and `resourceCount`.

`resource.cluster!=` chooses what runs somewhere: a subject without any resource is left out, of the rows and of the
counts. An image that nothing runs keeps its SBOM for a day, so ask with it to see only the images that run. Beside
other `resource.*` selectors, one and the same resource has to fit them all.

The `STATE` of a row is that of its record: `Current`, `Partial`, `Stale` or `Missing`, as the overview counts them
above.

## Choosing the entries of a record's list

A record's lists, such as the packages of an SBOM or the workloads that run an image, are rows too. Select a list with
`each`, which needs a `type`. A row is then one entry of the list, with the record's name and the entry's number, and
the other selectors apply to the record the entry lies in:

```console
$ kubectl get evidencerows --field-selector type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,resource.namespace=team-a
```

`-o yaml` shows the entry in `data`, with the single values around it, and `counts` says how long the record's other
lists are:

```yaml
each: packages
counts: {platforms: 1}
data:
  packages: {name: log4j-core, version: 2.14.1, type: java-archive}
```

A list inside another one has a dotted name, such as `workloads.pods`. The columns of the table are the entry's fields,
by their titles where the schema gives one. `kubectl get evidencerow <type> -o yaml` lists the type's lists and fields
under `lists`, which are what `each` and the columns take; one without a table, because its schema has none or can't be
read, has no lists and no `data`.

To find what nobody looked at, ask for the gaps of a type, such as the images that have no SBOM:

```console
$ kubectl get evidencerows --field-selector type=ch.bedag.vexplain.sbom.v1alpha1,state=Missing
```

To see what the hub knows about one namespace, select it without a type:

```console
$ kubectl get evidencerows --field-selector resource.namespace=team-a
```

## Searching by value

`data.<path>` finds the entries that hold a value, where `<path>` is a field of the list, as `kubectl get evidencerow
<type> -o yaml` names it. It takes `=` and `!=`. A field of a list needs `each`; a field of the record itself, such as
`data.internalReach`, does not:

```console
$ kubectl get evidencerows --field-selector \
    type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,data.packages.name=log4j-core,data.packages.version=2.14.1
Warning: this search can't speak for all 1000 Images: 20 have no such record (state=Missing lists them), 11 are covered only in part (state=Partial)
```

`contains.<path>` finds the entries whose value holds a part, such as every package with `log4j` in its name:

```console
$ kubectl get evidencerows --field-selector \
    type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,contains.packages.name=log4j
```

It takes the fields that `data.<path>` takes, with `=` and `!=`, and several parts narrow together. Case doesn't matter
for the letters a to z. Every other character means itself, so `*` and `%` are no patterns. An empty part narrows
nothing. No index helps such a search, so its pages are often short or empty.

A search can only find what a record holds. The warning above the answer, on its first page, says for how many subjects
it can't speak: those with no record of the type, which `state=Missing` lists, those whose records are only partly
there (`Partial`), and those whose records are stale. A record whose data can't be read as the type's table says counts
as `Partial` too, and no search finds it: that its data is unknown does not mean that it holds no such value. The
summary under the answer, or in `-o yaml`, has the same counts.

A row names where its subject runs: `-o yaml` shows the first 10 resources under `resources`, and the image's digest
under `subject.name`. The workloads, pods and containers that run an image are the entries of its presence, which that
digest selects:

```console
$ kubectl get evidencerows --field-selector \
    type=ch.bedag.vexplain.presence.v1alpha1,each=workloads,subject.name=sha256:<digest>
```

A comma, an equals sign and a backslash in a value take a backslash before them, as the selector's syntax asks. A
package URL has an equals sign of its own:

```console
$ kubectl get evidencerows --field-selector \
    'type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,data.packages.purl=pkg:deb/debian/openssl@3.0.13?arch\=amd64'
```

Without the backslash, the hub answers that the selector doesn't parse, and says so. A key of a map, such as a label's,
follows the path after a dot; where a key could also be read as a field's name, the field is taken. A key that holds a
comma or an equals sign can't be searched, since a selector doesn't unescape keys.

A key that no row has, such as a misspelt one, gets a warning on an empty first page: `no row of <type> has the key
"<k>" in <path>`. With `!=` or an empty value, a misspelt key answers without a warning.

## Counting values

`by=<path>` makes a row of each value of a field, and says how many subjects hold it. To see which packages have
`log4j` in their name, and how many running images hold each:

```console
$ kubectl get evidencerows --field-selector \
    type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,resource.cluster!=,by=packages.name,by=packages.type,contains.packages.name=log4j
Warning: this search can't speak for all 1000 Images: 20 have no such record (state=Missing lists them), 11 are covered only in part (state=Partial)
NAME               SUBJECTS   PACKAGE          TYPE           VALUES
fd63a57d7f8db4eb   41         log4j-api        java-archive   packages.modularityLabel=0,packages.purl=4,packages.version=4
34267c3b78b9df2a   38         log4j-core       java-archive   packages.modularityLabel=0,packages.purl=4,packages.version=4
2606ac437a660e70   2          liblog4j2-java   deb            packages.modularityLabel=0,packages.purl=1,packages.version=1
```

- `SUBJECTS` is how many subjects, here images, hold the value. An image with two versions of `log4j-core` counts once.
  Don't add it up over the rows: one image holds many values.
- `VALUES` says, for each other field of the list that holds one value, how many different ones it has there: the 38
  images have 4 versions of `log4j-core`. Fields that the schema shows only with `-o wide`, such as a package's ID, and
  fields that you may not read are left out.
- `NAME` is made from the values. The values that most subjects hold come first.
- Entries without a value of a field that you count by are counted together, in a row whose cell is empty.
- `resource.cluster!=` counts only what runs somewhere. Leave it out to count every image with an SBOM.

To get each name once, whatever its type, count by the name alone:

```console
$ kubectl get evidencerows --field-selector \
    type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,resource.cluster!=,by=packages.name,contains.packages.name=log4j
NAME               SUBJECTS   PACKAGE          VALUES
1bb8b4192c9e9290   41         log4j-api        packages.modularityLabel=0,packages.purl=4,packages.type=1,packages.version=4
24984110db5f6f73   38         log4j-core       packages.modularityLabel=0,packages.purl=4,packages.type=1,packages.version=4
ae739ac763b6e54f   2          liblog4j2-java   packages.modularityLabel=0,packages.purl=1,packages.type=1,packages.version=1
```

To see how many different packages there are, count by the type. `packages.name` under `VALUES` is the number of names of
each type, and their sum is the number in all, where a name of two types counts as two packages:

```console
$ kubectl get evidencerows --field-selector \
    type=ch.bedag.vexplain.sbom.v1alpha1,each=packages,resource.cluster!=,by=packages.type
NAME               SUBJECTS   TYPE           VALUES
ed89fd8db12d7332   702        deb            packages.modularityLabel=0,packages.name=912,packages.purl=1480,packages.version=1103
add139d32b327ff4   214        java-archive   packages.modularityLabel=0,packages.name=655,packages.purl=890,packages.version=410
```

A count can't speak for every image, and kubectl warns of that above each of these answers, shown once here. An image
without an SBOM is in no count, and one with a partial SBOM counts only for the packages that the SBOM holds. So a
package that is not listed may still run somewhere. An image whose SBOM is stale counts with what that SBOM last said;
`state!=Stale` leaves those out.

`by` takes a field that holds one value, of the list that `each` names or of one around it, or, without `each`, of the
record itself. A field that the type withholds needs the right to
[withheld fields](#who-may-read-which-type). The other selectors choose what is counted, but two choices are refused:

- `state=Missing` with `by`: an image without a record holds no value.
- A value for `resource.cluster`, `resource.namespace`, `resource.kind` or `resource.name` on a list whose entries name
  objects of their own, such as `each=workloads` of presence: the hub counts by records, so it would count a workload for
  the namespace of another one with the same image.

The hub counts anew for every page, and `kubectl` asks for 500 rows at a time. Read a long list in large pages, with
`--chunk-size=10000`: it is faster. If the records change between two pages, so that the values already read are no
longer the ones before the next page, the hub answers 410, `the values before this page are others by now`, rather than
leave a value out without a word. Run the command again, with large pages. One new image can be enough for that, also
with large pages: they help because there are fewer of them.

## Pages

`kubectl` reads 500 rows at a time, which it prints as one table. A page can be short, or empty, and still go on: only
the end of the token tells the end of the answer. Without a limit, an answer is whole, up to 10,000 rows or
`--max-list-bytes` of them (4 MiB by default), which the scanner's packages reach near 3,200 rows (its libraries near
3,900); more is an error, 410, that says how to narrow it. The warnings come on the first page alone.

## How it stays right

The rows live in a SQLite file of their own on the hub API server's volume, `--rows-sqlite-path`, at most
`--rows-max-bytes` (2 GiB) large. The file needs no backup: the hub makes it again from its evidence whenever it is
missing, broken, or made by another version of vexplain. The hub also makes the rows of one type again when the
fields of its lists change, and lists of that type fail meanwhile, as they do after a fill, until the rows' indexes are
made: the Timeout then says that the rows' indexes are being made, and asks to try again.

A list holds everything that was written before it. While the rows are behind, it waits up to 3 seconds, and then fails
with a request to try again in a second, which kubectl follows by itself. When the file can't be opened, or is full,
every list says so, and evidence and results go on as before. Prometheus learns how far the rows are behind from
`vexplain_rows_missing_records` and `vexplain_up_to_date_timestamp_seconds{part="rows"}` ([metrics](metrics.md)).

Any number of lists may wait for 1 second, and at most 8 for longer: one more is refused with 429 and Retry-After of 1
second. While the rows are being made, as after a start or a change of a type's fields, at most 8 wait at all.
kubectl retries a 429 by itself; another client, such as a Grafana data source, must do so itself.

The hub API server's `--rows-wait` sets another time than the 1 second, above 0 and at most 3 seconds. With a longer
one, fewer lists are refused, but those that wait can hold all 16 reads of the server for longer, and the engine's reads
wait meanwhile. Set it in your overlay:

```yaml
# my-vexplain/kustomization.yaml
resources:
- https://github.com/bedag/vexplain/releases/download/<version>/install.yaml
patches:
- target: {kind: Deployment, name: vexplain-hub-apiserver}
  patch: |-
    - op: add
      path: /spec/template/spec/containers/0/args/-
      value: --rows-wait=2s
```

At most 6 lists that search by a part of a value, with `contains.<path>`, or count, with `by`, run at once, since each
may read for seconds on a large fleet: three eighths of the hub API server's `--max-requests-inflight`, which is 16. The
next one waits for its place for up to 5 seconds (`--inflight-wait`), and holds none of the server's reads meanwhile.
Then it is refused with 429 and Retry-After of 1 second.

## Who may read which type

The right to a type is `get` on its row, with the type's name as the resource name. `list` lets one ask, and shows the
types that one may get:

```yaml
rules:
- apiGroups: [fleet.vexplain.bedag.ch]
  resources: [evidencerows]
  verbs: [list]
- apiGroups: [fleet.vexplain.bedag.ch]
  resources: [evidencerows]
  verbs: [get]
  resourceNames: [ch.bedag.vexplain.presence.v1alpha1, ch.bedag.vexplain.sbom.v1alpha1]
```

A type's schema can mark fields `x-vexplain-withheld`, the labels of a workload for one. Rows, columns and the lists of
fields leave them out, and a list inside one, with its count, unless the caller may also `get`
`evidencerows/withheld`, again named by the type:

```yaml
- apiGroups: [fleet.vexplain.bedag.ch]
  resources: [evidencerows/withheld]
  verbs: [get]
  resourceNames: [ch.bedag.vexplain.presence.v1alpha1]
```

`get` and `list` without names read every type. The hub asks the cluster about each type for whoever lists, by their
name and their groups, so the same works for a ServiceAccount and for a group of an identity provider. It keeps each
answer for 10 seconds, so a right that you grant or take away counts for lists within 10 seconds.
`kubectl auth can-i get evidencerows/<type>` answers who may read a type.

- A type that you may not read is forbidden, whether it exists or not.
- With `list` and no type to read, the overview is empty, and kubectl warns of the missing right.
- The ClusterRole `vexplain-hub-soc-reader` gets and lists every type, withheld fields included. vexplain binds it to
  nobody: bind it to your SOC, as the [sample](../config/samples/rbac_v1_soc_bindings.yaml) does.
- The ClusterRole `vexplain-hub-dashboard-reader` lists the rows, and gets the built-in types with their withheld
  fields, such as the labels that name a workload's owner, but not config-secrets, which says where credentials lie. It
  lists the results too, which a panel asks by a label selector: a list without a limit of more than 4 MiB by
  default is refused. vexplain binds it to nobody either: bind it to your dashboards, as the next section says.

## Dashboards

vexplain ships dashboards for Grafana, and [the SOC's dashboards](dashboards.md) says how to connect a Grafana to them,
step by step. This section says what holds for any dashboard.

A dashboard reads the rows as kubectl does, with a token for the hub's cluster: its kube-apiserver passes the request on
to the hub. The platform team chooses whose token that is. vexplain and the dashboards stay the same either way, and
moving from one way to the other changes a binding alone.

Grafana shows no warning line above an answer, so a panel that searches shows the list's `summary` beside it: how many
subjects are current, partial, stale and missing. A panel "images with log4j-core" that shows 0 while 20 images have no
SBOM would look clean and be wrong.

| | One token for everybody | Each person's own |
|---|---|---|
| A request carries | the token of a ServiceAccount | the token that the person signed in to Grafana with |
| The role is bound to | that ServiceAccount | a group of the identity provider, with a prefix |
| A dashboard shows | the same to everybody who can open it | what that person's groups may see |
| The audit log names | that account | the person |
| The hub's cluster needs | nothing more | a kube-apiserver that trusts the identity provider |
| With nobody signed in, as in an alert | works | has no token; alerts come from Prometheus |

Both bind `vexplain-hub-dashboard-reader`, and one binding can hold both subjects:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: vexplain-dashboards}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-hub-dashboard-reader}
subjects:
- {kind: ServiceAccount, name: fleet-reader, namespace: monitoring}         # one token for everybody
- {kind: Group, name: "grafana:soc", apiGroup: rbac.authorization.k8s.io}   # or each person's own
```

### One token for everybody

This way serves scripts, and tools that nobody signs in to. For Grafana it is only the admins' fallback, which
[the dashboards' guide](dashboards.md#the-fallback-one-token-for-admins-alone) sets up: in Grafana OSS, every member of
an organization can send any request with the token of its data sources.

Make the ServiceAccount in the hub's cluster, such as with `kubectl -n monitoring create serviceaccount fleet-reader`,
and bind it as above. The script needs a token of it, such as one from
`kubectl -n monitoring create token fleet-reader --duration=24h`, or one that a Secret of the type
`kubernetes.io/service-account-token`, with the annotation `kubernetes.io/service-account.name: fleet-reader`, holds.
The first stops working after its duration (which the kube-apiserver's `--service-account-max-token-expiration` may
cap), so use it where something renews it for the script. The Secret's token never expires, and whoever may read Secrets
in `monitoring` holds the role: keep it in a namespace that only the platform reads, and rotate it by deleting the
Secret. The script sends it as `Authorization: Bearer <token>` to the hub's cluster, at
`/apis/fleet.vexplain.bedag.ch/v1beta1/evidencerows`.

Check what the account may read before the script does:

```console
$ kubectl auth can-i get evidencerows/ch.bedag.vexplain.sbom.v1alpha1 \
    --as=system:serviceaccount:monitoring:fleet-reader
yes
$ kubectl get evidencerows --as=system:serviceaccount:monitoring:fleet-reader
```

### Each person's own

Grafana passes on the token that the person signed in with, such as with the OAuth passthrough of its Infinity data
source, and the kube-apiserver of the hub's cluster checks it against the identity provider, by an
`AuthenticationConfiguration` (stable since Kubernetes 1.34). The role is bound to a group of the identity provider, so
a dashboard shows each person what their groups may read, and the audit log names them.

**These tokens need a prefix.** Grafana sends the person's token with every request that a dashboard makes, and whoever
may edit a dashboard chooses those requests. Without a prefix, the token holds every right of the person who opens the
dashboard in the cluster: an editor's dashboard could create a ClusterRoleBinding as the cluster's admin who looks at
it. So the kube-apiserver puts a prefix, such as `grafana:`, before every name and group of these tokens, and they
match the bindings made for them, such as the group `grafana:soc` above:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
- issuer:
    url: https://sso.example/realms/platform
    audiences: [grafana]
  claimMappings:
    username: {claim: preferred_username, prefix: "grafana:"}
    groups: {claim: groups, prefix: "grafana:"}
```

The kube-apiserver reads this file with `--authentication-config`, which can't be combined with the `--oidc-*` flags:
move the settings of any `--oidc-*` flag into the file. The file holds one `jwt` entry for each issuer, and the
kube-apiserver refuses two entries with the same `issuer.url`. So if the platform already signs kubectl in through the
same issuer, the entry above can't simply be added. Adding `grafana` to the audiences of kubectl's entry is no way out:
Grafana's tokens would then get kubectl's prefix, or none, and the prefix is what keeps them apart. Two ways keep it:

- **An issuer of Grafana's own.** If Grafana signs in through a realm of its own (a second client in the same realm
  keeps the same issuer, and its entry would be refused), its issuer differs, and the entry above stands next to
  kubectl's. This is the plainer way, and the one to prefer: the two kinds
  of token can't be mistaken for each other. Keep Grafana's audience to itself.
- **One entry with a mapping by claim.** Keep one entry for the issuer, and let `claimMappings.username.expression`
  and `groups.expression` (CEL) tell the tokens apart by `azp`, the client that the token was issued to. Grafana needs a
  client of its own for this. The prefix must be the default: only kubectl's client, named in the expression, gets
  bare names, and a token of any other client, or one without `azp`, gets `grafana:`. The mapping is only as safe as
  the expression, and the claim must not be one that the person or an editor of a dashboard can choose, so check it
  with care.

The second way, as it was tried on kind:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
- issuer:
    url: https://sso.example/realms/platform
    audiences: [kubectl, grafana]
    audienceMatchPolicy: MatchAny
  claimMappings:
    username:
      expression: >-
        ((has(claims.azp) && claims.azp == 'kubectl') ? 'https://sso.example/realms/platform#' : 'grafana:')
        + claims.preferred_username
    groups:
      expression: >-
        !has(claims.groups) ? [] :
        (has(claims.azp) && claims.azp == 'kubectl')
        ? dyn(claims.groups).filter(g, !g.startsWith('grafana:'))
        : dyn(claims.groups).map(g, 'grafana:' + g)
  userValidationRules:
  - expression: "!user.username.startsWith('system:')"
    message: "names that start with system: are not for tokens of the identity provider"
  - expression: "user.groups.all(g, !g.startsWith('system:'))"
    message: "groups that start with system: are not for tokens of the identity provider"
```

The kube-apiserver types each claim as `any`, which a list's `filter` and `map` refuse, so `dyn()` comes first, and a
token without groups gets none rather than failing the expression. Kubectl's branch keeps what its `--oidc-*` flags
gave: with no username prefix set, the flags put the issuer's URL and `#` before a name taken from a claim other than
`email`, and no prefix before groups. Use the prefixes of your flags, so that the existing bindings to users go on
working. It drops groups that start with `grafana:`, so a kubectl token can't claim Grafana's group, and the rules
refuse any `system:` name or group from the identity provider.

Either way, [check a token of Grafana's client](dashboards.md#checking-the-token-at-the-kube-apiserver) with
`kubectl auth whoami`: the name and the groups must start with `grafana:`. Check the other way too: a token of kubectl's
client must carry no `grafana:` name or group.

A prefix keeps a token's names apart; it doesn't make the group a secret. Prefixed users still belong to
`system:authenticated`, so keep that group bare of bindings that matter. Choose a prefix that no other authenticator of
the cluster produces: a client certificate with `O=grafana:soc`, kubectl's entry with an empty groups prefix and an
identity-provider group named `grafana:soc`, and anyone who may impersonate groups would each claim the group.
`preferred_username` can be changed by people at many identity providers, and `sub` keeps the audit log's names stable;
rights go by group, so they don't depend on it.

Whoever edits a dashboard also chooses where the token goes: a panel's URL can point to a host of the editor's own. In
Grafana, limit the allowed hosts of the Infinity data source to the hub's kube-apiserver, and give Grafana's client its
own audience.

The settings of the identity provider, of the kube-apiserver and of Grafana depend on the site, and vexplain has yet to
be run this way beyond kind. The rights themselves can be checked without an identity provider, by impersonation: a
member of the group gets the same types as that account, and a member of another group is refused.

```console
$ kubectl get evidencerows --as=grafana:someone --as-group=grafana:soc
$ kubectl get evidencerows --as=grafana:someone --as-group=grafana:other
```

Own tokens tell people apart by evidence type, never by namespace: the rows have no right for a namespace. A team
reads what vexplain found in its namespaces in their reports, on each cluster: see
[the view for namespace users](design/namespace-view.md).

### A type that comes later

`vexplain-hub-dashboard-reader` names the built-in types, so the type of a collector that comes later stays off the
dashboards until you add it. `kubectl get evidencerows` shows its name once the collector has declared it. Give it a
ClusterRole of its own, bound to the same subjects as the dashboard role. Add `evidencerows/withheld` to its resources
only if the dashboards may also see the fields that the type's schema withholds:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: dashboards-certificates}
rules:
- apiGroups: [fleet.vexplain.bedag.ch]
  resources: [evidencerows]
  verbs: [get]
  resourceNames: [com.example.certificates.v1alpha1]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: dashboards-certificates}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: dashboards-certificates}
subjects:
- {kind: Group, name: "grafana:soc", apiGroup: rbac.authorization.k8s.io}
- {kind: ServiceAccount, name: fleet-reader, namespace: monitoring}           # a script's account
- {kind: ServiceAccount, name: vexplain-dashboards, namespace: vexplain-hub}  # the dashboards' fallback
```

`list` still comes from `vexplain-hub-dashboard-reader`, whose binding must stay: a subject bound only to the role
below sees nothing.

Leave `vexplain-hub-dashboard-reader` as it is: an upgrade of vexplain puts it back.
