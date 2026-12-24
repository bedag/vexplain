# 0037 Dashboards read the hub with each person's own token, which the hub's cluster prefixes

- **Status:** Accepted on 2026-12-23, from the owner's joint review of the drafts on kind on 2026-12-22. It rests on
  the owner's decision of 2026-12-21 that dashboards always reuse the signed-in person's OIDC token. It replaces, for
  dashboards, the token for everybody of [0029](0029-evidence-as-rows.md). On 2026-12-23 the owner asked for a fallback
  where the hub's kube-apiserver can't take Grafana's tokens, and for a setup that any OIDC provider fits; both are in
  it.
- **Design:** [the SOC's dashboards](../design/dashboards.md), section 5.

## Context

The SOC looks up the fleet in Grafana. A token that Grafana holds for everybody shows everybody the same, names Grafana
in the audit log, and outlives the people who use it. Grafana can instead pass on the token that a person signed in
with. Whoever may edit a dashboard chooses the requests that a viewer's token is sent with, though: without more, the
token of a platform admin who opens an editor's dashboard can do what the admin can. And not every hub's kube-apiserver
can take Grafana's tokens: a platform may not add the identity provider, a managed cluster may take none of the site's,
people may reach the cluster only through an access proxy, and a provider's access token may not be a JWT.

## Decision

- **Grafana passes on the person's access token,** with the OAuth passthrough of its Infinity data source, and holds
  no token for the hub but the fallback's below.
- **Any OIDC provider fits whose access token is a JWT** that names Grafana's client as its audience and carries the
  person's name and groups, and that Grafana renews with a refresh token. Keycloak is the samples' example.
- **The kube-apiserver of the hub's cluster trusts the identity provider for these tokens** with an
  `AuthenticationConfiguration`, and puts a prefix of their own, `grafana:`, before every name and group. Only bindings
  made for the prefixed group match them.
- **Grafana signs in through an issuer of its own** where kubectl signs in through the same identity provider, so the
  two kinds of token can't be mistaken for each other. One issuer whose entry tells them apart by `azp` stays possible,
  with expressions that the guide gives. Where the kube-apiserver trusts no provider for people, as behind an access
  proxy that impersonates them, the file holds Grafana's entry alone.
- **The role `vexplain-hub-dashboard-reader` is bound to the SOC's prefixed group.** It reads the rows of every
  built-in type but config-secrets', and lists results without `get`, under the bound on a list
  ([0043](0043-an-answer-holds-one-page.md)).
- **Grafana's data source may reach the hub's kube-apiserver alone,** and its query cache stays off for it.
- **Where the hub's kube-apiserver can't take Grafana's tokens, the admins read with one ServiceAccount's token:** the
  same dashboards, in an organization of Grafana's whose members are the admins alone, by their group at the identity
  provider, or behind data source permissions where Grafana has them. The account is bound to
  `vexplain-hub-dashboard-reader` alone and is no member of `system:masters`, so the bound holds for it. Its token
  comes from the TokenRequest API for 30 days and is renewed before it ends; making the account anew revokes every
  token of it.

## Consequences

- Each person sees what their groups may read, and the audit log names them.
- Leaving the group takes the rights away within the lifetime of a token.
- A dashboard's requests hold the dashboard role at most, whoever opens it: on kind, a platform admin's token through
  Grafana could not create a ClusterRoleBinding, and could not read ConfigMaps by a path that climbs out of the hub's.
- The hub's cluster needs a kube-apiserver that reaches the identity provider, and a file that the platform team keeps.
- Nothing without a person can read the hub through Grafana: Grafana's own alerting, reports and the image renderer.
  Alerts come from Prometheus.
- An editor can send any list that the role allows with a viewer's token; the bound refuses an answer above it.
- A site plugs in any OIDC provider whose access token is a JWT for Grafana's client; one whose access tokens are
  opaque, as Google's, takes the fallback.
- Where the fallback runs, everybody in the admins' organization sees the same, the audit log names the account, and
  somebody renews the token. In Grafana OSS, any member of an organization can send any request with a data source's
  token, so the organization, not a folder, keeps it to admins: on kind, a Viewer in no group read the fleet's rows
  through such a data source of his organization.

**Considered:**

- A ServiceAccount's token in the data source, as [0029](0029-evidence-as-rows.md) offered: the same for everybody,
  Grafana's name in the audit log, and a token to rotate. The owner chose each person's own; it stays as the admins'
  fallback.
- The fallback's data source beside the SOC's, behind a folder's permissions: in Grafana OSS every member of the
  organization can query it.
- A Secret's token for the fallback: it never ends, and Kubernetes advises clients outside the cluster against it.
- A proxy that checks each person's token and impersonates them, as Pinniped's or kube-oidc-proxy, where the
  kube-apiserver can't trust the provider: one more thing to run, which holds the right to be anybody.
- The person's token without a prefix: the token of an admin who opens a dashboard holds every right of the admin.
- A proxy beside Grafana that swaps the person's token for one of its own: one more component, and a second door
  beside the hub.
- Impersonation by a token of Grafana's: Grafana would hold the right to be anybody.

**Precedents:** Kubernetes' structured authentication configuration, whose prefixes keep the names of two
authenticators apart; Grafana's OAuth passthrough, as data sources such as Elasticsearch and Prometheus behind an OAuth
proxy use it; Headlamp, which sends the person's token to a kube-apiserver that trusts the same provider; Kueue's guide,
which reads the Kubernetes API in Grafana with one ServiceAccount's token; Grafana's organizations, which keep their
data sources apart.
