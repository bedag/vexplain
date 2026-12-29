# The SOC's dashboards

vexplain ships six Grafana dashboards for the SOC: what needs action now, where a vulnerability is, where a package is,
which images run where, what is in the images, and vexplain's own health. This guide is for the admin who connects a
Grafana to them. The design, with the reasons, is in [the SOC's dashboards](design/dashboards.md).

The dashboards read the hub's API at the kube-apiserver of the hub's cluster, as kubectl does. Grafana sends each
request with the token of the person who looks, so everybody sees what their groups may read, and the audit log names
them. Counts and health come from the Prometheus that scrapes vexplain.

You set up four things, in this order, and check each before the next:

1. [the identity provider](#the-identity-provider), which gives Grafana's client a token with a name and groups;
2. [the kube-apiserver](#the-kube-apiserver), which checks that token and puts `grafana:` before the name and groups;
3. [the binding](#the-binding) of the SOC's group to the role `vexplain-hub-dashboard-reader`;
4. [Grafana](#grafana): the sign-in, the data source and [the dashboards](#the-dashboards).

If your kube-apiserver can't take Grafana's tokens, [the fallback](#the-fallback-one-token-for-admins-alone) gives the
dashboards to your admins alone.

## What you need

- **Grafana with the Infinity data source** (`yesoreyeram-infinity-datasource`). Tried with Grafana 13.3 and Infinity
  4.1.9.
- **An OIDC provider whose access token is a JWT.** The examples use Keycloak, tried with 26.8;
  [other providers](#other-providers) differ in how they give the same.
- **A kube-apiserver of the hub's cluster whose `--authentication-config` you, or your platform team, may change.** The
  setting is stable since Kubernetes 1.34; the hub itself needs 1.36.
- **Two network paths:** from Grafana to that kube-apiserver, directly and not through an access proxy that takes only
  its own credentials, and from that kube-apiserver to the identity provider.
- **A Prometheus that scrapes vexplain** ([metrics](metrics.md)).

The examples use these names. Put your own in their place:

| Example | Stands for |
|---|---|
| `https://idp.example/realms/grafana` | the issuer that Grafana signs people in at |
| `https://grafana.example` | Grafana's address |
| `https://hub.example:6443` | the kube-apiserver of the hub's cluster, as Grafana reaches it |
| `soc`, `platform-admins` | groups of the identity provider: the SOC, and the admins |
| `alice` | somebody in `soc` |

`kubectl` runs on the hub's cluster, as an admin.

## The identity provider

| The provider gives | Why | In Keycloak |
|---|---|---|
| An issuer with OIDC discovery | the kube-apiserver fetches the issuer's keys from there | the realm `grafana` |
| A client of Grafana's own, with a refresh token | Grafana renews a person's token by itself, so an access token can end after a few minutes | the client `grafana` |
| An access token that is a signed JWT | the kube-apiserver checks its signature, issuer and expiry | always |
| An audience in it that names Grafana's client | the kube-apiserver takes only tokens meant for this client | an audience mapper |
| The person's name and groups as claims, groups by name | a binding names the group: `soc` becomes `grafana:soc` | `preferred_username`, and a group mapper without the full path |

**Does kubectl sign in through the same provider?** Then give Grafana an issuer of its own, in Keycloak a second realm.
A second client in kubectl's realm has the same issuer, which the kube-apiserver can't tell apart without
[an expression](#where-kubectl-signs-in-through-the-same-issuer).

### The client in Keycloak

Save this as `grafana-client.json`, with your Grafana's address, and import it in the realm `grafana` under **Clients**,
**Import client**. Keycloak makes the client's secret, which its tab **Credentials** shows:

```json
{
  "clientId": "grafana",
  "protocol": "openid-connect",
  "name": "Grafana",
  "enabled": true,
  "publicClient": false,
  "standardFlowEnabled": true,
  "implicitFlowEnabled": false,
  "directAccessGrantsEnabled": false,
  "redirectUris": ["https://grafana.example/login/generic_oauth"],
  "webOrigins": ["https://grafana.example"],
  "attributes": {
    "pkce.code.challenge.method": "S256",
    "post.logout.redirect.uris": "https://grafana.example/*"
  },
  "protocolMappers": [
    {
      "name": "groups",
      "protocol": "openid-connect",
      "protocolMapper": "oidc-group-membership-mapper",
      "config": {
        "claim.name": "groups",
        "full.path": "false",
        "access.token.claim": "true",
        "id.token.claim": "true",
        "userinfo.token.claim": "true"
      }
    },
    {
      "name": "audience",
      "protocol": "openid-connect",
      "protocolMapper": "oidc-audience-mapper",
      "config": {
        "included.client.audience": "grafana",
        "access.token.claim": "true",
        "id.token.claim": "false"
      }
    }
  ]
}
```

- **Both mappers matter.** Keycloak names the client as the access token's audience only with the audience mapper, and
  the groups have to be in the access token. A client set up by Grafana's own guide for Keycloak alone has neither, and
  the kube-apiserver refuses its tokens.
- **Keep the groups' names unique.** Without the path, `/soc` and `/team-a/soc` are both `soc`, so whoever is in either
  gets the SOC's rights.
- **Keep `implicitFlowEnabled` in the file.** Without it, the import allows a flow that puts tokens into addresses.
- **Don't add the scope `offline_access`,** which Grafana's guide names. Keycloak gives a refresh token without it, and
  with it an offline token, which stays valid after the person signs out.

### Other providers

| Provider | Its access token |
|---|---|
| Microsoft Entra ID | A JWT for an API that you register yourself, so Grafana has to ask for a scope of that API, and the audience is the API's. The issuer depends on the token's version. `groups` holds the groups' object IDs, so you bind `grafana:<object ID>`, and it is left out for a person in more than 200 groups |
| Okta | A JWT from a custom authorization server |
| Auth0 | A JWT for the audience of an API |
| Dex | A JWT with the client as its audience |
| Google | Opaque: no kube-apiserver can check it. Take [the fallback](#the-fallback-one-token-for-admins-alone) |

Whatever the provider, look into a token of Grafana's client first, and use the issuer, the audience and the claims that
you find there.

### Checking a token

In Keycloak, the client's tab **Client scopes**, sub-tab **Evaluate**, shows the access token that a person would get,
without signing in. For alice, **Generated access token** holds at least:

```json
{
  "iss": "https://idp.example/realms/grafana",
  "aud": "grafana",
  "azp": "grafana",
  "preferred_username": "alice",
  "groups": ["soc"]
}
```

`aud` may be a list, as long as `grafana` is in it. The next step checks a real token, which you get now. Switch on
**Direct access grants** of the client for the check alone, and use a test person in the group `soc` with an email
address, a first and a last name, and a password that isn't temporary. This reads the secret and the password without
showing them, and keeps them off the command line:

```sh
mkdir -p -m 700 token-check && cd token-check
{ printf 'client secret: ';    read -rs value; printf %s "$value" > client-secret; echo
  printf "alice's password: "; read -rs value; printf %s "$value" > password; echo; unset value; }
```

Once you have typed both, get the token:

```sh
curl -sS https://idp.example/realms/grafana/protocol/openid-connect/token \
  -d grant_type=password -d client_id=grafana -d scope=openid -d username=alice \
  --data-urlencode client_secret@client-secret --data-urlencode password@password |
  jq -j .access_token > token
```

With an authority of your own behind the provider, add `--cacert idp-ca.crt` to curl. For another provider, get a token
of Grafana's client with its own tooling, and save it as `token`. If `token` holds only `null`, the provider refused:
run the curl without the pipe and jq to see why. If it is empty, curl failed, and kubectl would ask for a user name.

A token ends after a few minutes: run the curl again when the kube-apiserver has its file.

## The kube-apiserver

The kube-apiserver checks Grafana's tokens with an `AuthenticationConfiguration`, a file on each control plane node.

> **The prefix `grafana:` is what keeps the cluster safe.** Grafana sends a person's token with every request that a
> dashboard makes, and whoever edits a dashboard chooses the requests. Without a prefix, the token holds all that the
> person may do in the cluster, and a dashboard could act as the cluster's admin who opens it. With it, the token holds
> only what you bind to a `grafana:` name, and what `system:authenticated` holds. Never leave either prefix empty, and
> never add `grafana` to the audiences of an entry without it.

### Where the kube-apiserver trusts no provider yet

This is so where people reach the cluster with certificates, or through an access proxy that impersonates them. The file
holds Grafana's entry alone, and nothing changes for kubectl:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
- issuer:
    url: https://idp.example/realms/grafana
    audiences: [grafana]
  claimMappings:
    username: {claim: preferred_username, prefix: "grafana:"}
    groups: {claim: groups, prefix: "grafana:"}
```

### Where kubectl signs in with OIDC too

With an issuer of Grafana's own, the file holds an entry for each issuer. Here kubectl's is the realm `platform`, with
the client `kubectl`:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
# kubectl's entry: what your --oidc-* flags say today.
- issuer:
    url: https://idp.example/realms/platform
    audiences: [kubectl]
  claimMappings:
    username: {claim: preferred_username, prefix: "https://idp.example/realms/platform#"}
    groups: {claim: groups, prefix: ""}
  userValidationRules:
  - expression: "user.groups.all(g, !g.startsWith('system:') && !g.startsWith('grafana:'))"
    message: "groups that start with system: or grafana: are not for kubectl's tokens"
# Grafana's entry.
- issuer:
    url: https://idp.example/realms/grafana
    audiences: [grafana]
  claimMappings:
    username: {claim: preferred_username, prefix: "grafana:"}
    groups: {claim: groups, prefix: "grafana:"}
```

The kube-apiserver doesn't start with both `--authentication-config` and an `--oidc-*` flag, so move the flags into
kubectl's entry and remove them. The rule above keeps a group named `grafana:soc` at the provider from becoming the
SOC's through kubectl.

- **Keep the prefixes that the flags gave,** or existing bindings stop matching. Without `--oidc-username-prefix`, a
  name gets the issuer's URL and `#`, as above. With the claim `email`, or `--oidc-username-prefix=-`, it gets none:
  write `prefix: ""`. Without `--oidc-groups-prefix`, a group gets none.
- **Take over each `--oidc-required-claim`,** or more people get in than before: `claimValidationRules` beside `issuer`,
  with `- {claim: <name>, requiredValue: <value>}` for each.
- The content of `--oidc-ca-file` goes into `issuer.certificateAuthority`, as
  [below](#if-the-kube-apiserver-needs-help-to-reach-the-provider).

### Where kubectl signs in through the same issuer

If Grafana can't have an issuer of its own, one entry has to tell the tokens apart by `azp`, the client that each was
issued to. The whole file is in [the fleet view's guide](fleet-view.md#each-persons-own), with what to watch for.
Prefer the two issuers: here a mistake in one expression gives Grafana's tokens kubectl's names.

### If the kube-apiserver needs help to reach the provider

By default the kube-apiserver reads `<url>/.well-known/openid-configuration` and trusts the authorities of its host. For
a provider with an authority of your own, or one that it reaches at another address, add to the entry's `issuer`:

```yaml
issuer:
  url: https://idp.example/realms/grafana   # as in the token's iss, always
  discoveryURL: https://idp.internal.example:8443/realms/grafana/.well-known/openid-configuration
  certificateAuthority: |
    -----BEGIN CERTIFICATE-----
    <the authority of the provider's certificate>
    -----END CERTIFICATE-----
  audiences: [grafana]
```

The keys' address, `jwks_uri` in the answer of `discoveryURL`, has to be one that the kube-apiserver reaches as well.

### Loading the file

Put the file on every control plane node, such as at `/etc/kubernetes/oidc/authentication.yaml`, and point the
kube-apiserver to it. With kubeadm:

```yaml
apiVersion: kubeadm.k8s.io/v1beta4
kind: ClusterConfiguration
apiServer:
  extraArgs:
  - {name: authentication-config, value: /etc/kubernetes/oidc/authentication.yaml}
  extraVolumes:
  - {name: oidc, hostPath: /etc/kubernetes/oidc, mountPath: /etc/kubernetes/oidc, readOnly: true, pathType: Directory}
```

On a cluster that runs already, the same flag and mount go into the kube-apiserver's manifest on each node. Do one node
after another, with a client certificate at hand that needs no OIDC: a kube-apiserver whose file is wrong at the start
doesn't come up. Mount the directory, not the file, so that the kube-apiserver sees a file that you replace.

From then on it reads the file again when it changes, within about a minute. Write the new file beside the old one and
rename it into place. **A new file that is wrong changes nothing:** the kube-apiserver keeps the old one, and says so in
its log. Its metrics tell too: after a change, the latest time should be the one of `success`:

```sh
kubectl get --raw /metrics | grep '^apiserver_authentication_config_controller_automatic_reload'
```

Each kube-apiserver answers for itself alone, so with several, look at each.

### Checking the token at the kube-apiserver

Use a kubeconfig of its own, which holds nothing but the token: with your admin's kubeconfig, your client certificate
could answer in the token's place. In `token-check`, save this as `kubeconfig`, and the authority of the kube-apiserver
beside it as `hub-ca.crt`:

```yaml
apiVersion: v1
kind: Config
current-context: check
contexts:
- {name: check, context: {cluster: hub, user: check}}
clusters:
- {name: hub, cluster: {server: "https://hub.example:6443", certificate-authority: hub-ca.crt}}
users:
- {name: check, user: {tokenFile: token}}
```

```console
$ kubectl -n vexplain-hub get configmap kube-root-ca.crt -o jsonpath='{.data.ca\.crt}' > hub-ca.crt
$ kubectl --kubeconfig kubeconfig auth whoami
ATTRIBUTE   VALUE
Username    grafana:alice
Groups      [grafana:soc system:authenticated]
```

Behind a load balancer with a certificate of its own, `hub-ca.crt` is that one's authority. kubectl prints `Extra` too.

- **The name and every group but `system:authenticated` have to start with `grafana:`.** If one doesn't, stop, and
  correct the entry before you go on.
- `Unauthorized` means that no entry took the token: get a fresh one, then compare its `iss` and `aud` with the entry.
  The kube-apiserver's log names a wrong audience, but for an unknown issuer it says only `invalid bearer token`.
- Where kubectl signs in with OIDC too, run `kubectl auth whoami` as yourself: no name or group may start with
  `grafana:`.

Afterwards, switch **Direct access grants** off again. Keep `kubeconfig` and `hub-ca.crt`, and remove the rest:

```sh
rm client-secret password token && cd ..
```

## The binding

The ClusterRole `vexplain-hub-dashboard-reader` comes with the hub. It lists the rows of evidence and the results, and
reads the built-in evidence types with the fields that name a workload's owner, but not config-secrets, which says where
credentials lie. vexplain binds it to nobody. Bind it to the SOC's group, with the prefix:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: vexplain-dashboards}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-hub-dashboard-reader}
subjects:
- {kind: Group, name: "grafana:soc", apiGroup: rbac.authorization.k8s.io}
```

**Never bind it to `system:authenticated`.** Every token that the kube-apiserver takes is in that group, so everybody
who can sign in to Grafana, and every ServiceAccount of the cluster, would read the fleet's vulnerabilities.

Check it by impersonation, which needs no token:

```console
$ kubectl auth can-i list results.fleet.vexplain.bedag.ch --as=grafana:someone --as-group=grafana:soc
yes
$ kubectl auth can-i get evidencerows/ch.bedag.vexplain.config-secrets.v1alpha1 --as=grafana:someone \
    --as-group=grafana:soc
no
$ kubectl auth can-i list results.fleet.vexplain.bedag.ch --as=grafana:someone --as-group=grafana:other
no
```

`kubectl auth can-i --list --as=grafana:someone --as-group=grafana:soc` shows what a dashboard can do with such a token
cluster-wide and in one namespace, that of your context or of `-n`. What goes beyond this role comes from a binding of
`system:authenticated`: [this command](#the-token) finds those of every namespace.

A person who leaves `soc` loses the rights with their next token, within minutes. The type of a collector that comes
later stays off the dashboards until you [add it](fleet-view.md#a-type-that-comes-later).

## The dashboards

**Upgrade the hub before the dashboards.** A release's dashboards ask for what its hub answers. An older hub refuses
what it doesn't know, and those panels show a red mark with 400.

A release carries the six files beside `install.yaml`. From a checkout, copy `config/grafana/` to `vexplain` instead:

```sh
mkdir vexplain
for name in needs-action vulnerability package images sbom health; do
  curl -fsSL -o "vexplain/$name.json" "https://github.com/bedag/vexplain/releases/download/<version>/$name.json"
done
```

### The owner's key

The column **Owner** says whom to inform. It shows the value of one label or annotation, whose key is the constant
`owner` in the files: `team` as shipped. If your workloads or namespaces name their owner with another key, set it
before you provision the files, here `example.org/team`:

```sh
for f in vexplain/*.json; do
  jq --indent 1 --arg key example.org/team '(.templating.list[] | select(.name == "owner")
    | .query, .current.text, .current.value, .options[].text, .options[].value) = $key' "$f" > "$f.new" &&
    mv "$f.new" "$f"
done
```

It changes `needs-action.json`, `vulnerability.json` and `images.json`; the other three name no owner. Run it again on
the files of each new release.

vexplain copies only the keys that a cluster's OperatorConfig allows in `spec.ownerAttribution`: `workloadLabels`,
`namespaceLabels` and `namespaceAnnotations`. The key has to be in at least one of them, in every cluster. The
workload's label wins over its namespace's label, and that over the namespace's annotation. Owner reads – where none
has the key.

### Provisioning them

Put the files where Grafana can read them, here `/var/lib/grafana/dashboards/vexplain`, and this provider into
`/etc/grafana/provisioning/dashboards/vexplain.yaml`:

```yaml
apiVersion: 1
providers:
- name: vexplain
  orgId: 1
  folder: vexplain
  type: file
  disableDeletion: true
  allowUiUpdates: false
  options: {path: /var/lib/grafana/dashboards/vexplain}
```

In Kubernetes, mount a ConfigMap there, which this makes, and renews for a new release. Grafana's sidecar, the Grafana
operator or an import take the files too.

```sh
kubectl -n <grafana's namespace> create configmap vexplain-dashboards --from-file=vexplain --dry-run=client -o yaml |
  kubectl apply --server-side -f -
```

**Keep `allowUiUpdates: false`, and `editable: false` in the files.** Whoever changes a dashboard chooses what is sent
with the token of each person who opens it.

Each dashboard has two dropdowns for its data sources, **Hub**, an Infinity one, and **Prometheus**. With one of each,
there is nothing to choose. With more, choose the right one; the page's address and the links between the pages keep
the choice.

## Grafana

The files below are a Grafana's that you run yourself. A managed one takes the same settings in its own pages, if its
admins may install Infinity and it reaches the kube-apiserver. Import the dashboards there, and let nobody edit their
folder.

### The sign-in

In `grafana.ini`, with the plugin and the settings that the dashboards need:

```ini
[server]
root_url = https://grafana.example/

[plugins]
preinstall_sync = yesoreyeram-infinity-datasource@4.1.9

[auth]
disable_login_form = true

[auth.generic_oauth]
enabled = true
name = Keycloak
auto_login = true
client_id = grafana
client_secret = $__file{/etc/grafana/vexplain/client-secret}
scopes = openid profile email
use_pkce = true
use_refresh_token = true
auth_url = https://idp.example/realms/grafana/protocol/openid-connect/auth
token_url = https://idp.example/realms/grafana/protocol/openid-connect/token
api_url = https://idp.example/realms/grafana/protocol/openid-connect/userinfo
signout_redirect_url = https://idp.example/realms/grafana/protocol/openid-connect/logout?client_id=grafana&post_logout_redirect_uri=https%3A%2F%2Fgrafana.example%2Flogin
# Only for a provider with an authority of your own:
# tls_client_ca = /etc/grafana/vexplain/idp-ca.crt
login_attribute_path = preferred_username
groups_attribute_path = groups
role_attribute_path = contains(groups[*], 'platform-admins') && 'Admin' || 'Viewer'

[snapshots]
enabled = false
external_enabled = false

[public_dashboards]
enabled = false
```

Each key is also an environment variable, such as `GF_AUTH_GENERIC_OAUTH_USE_REFRESH_TOKEN` for `use_refresh_token` in
`[auth.generic_oauth]`.

- **The client's secret stays out of the configuration.** `$__file{…}` reads it from a file, which a Secret mounted into
  Grafana's pod can give. Grafana's container image also takes `GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET__FILE` with the
  file's path. Don't commit the secret to git.
- **`use_refresh_token`** lets Grafana renew the access token. Without it, the dashboards stop answering after the
  token's few minutes. A provider other than Keycloak may want a scope for it, often `offline_access`.
- **The SOC are Viewers.** An Editor makes dashboards whose requests go out with the tokens of those who open them. An
  Admin can add a data source that passes the tokens on to any address: give that role only to people whom you trust
  with everybody's token. To have no Admin by group, use `role_attribute_path = "'Viewer'"`.
- **Everybody whom the provider signs in becomes a Viewer.** Without the SOC's group they get 403 from the hub, but they
  see the counts from Prometheus. To keep them out, add `allowed_groups = soc platform-admins`, or give the folder
  `vexplain` permissions of its own.
- **Snapshots and public dashboards** keep what one person saw and show it to others, past the hub's rights. The two
  switches turn them off for the whole Grafana. If other teams need them there, tell the SOC never to use them for these
  dashboards.

- **Give Grafana's own account `admin` a password of its own.** It reaches every organization, and Grafana's API takes
  it even with the login form off. On a new Grafana, also set `secret_key` in `[security]`, from a file: it encrypts the
  secrets of the data sources, and the value that Grafana ships is public.

Grafana's integrations for Keycloak, Okta, Entra ID and others work as well: the data source passes on the token of
whichever signed the person in.

### The data source

In `/etc/grafana/provisioning/datasources/vexplain.yaml`, with the authority of the kube-apiserver, the `hub-ca.crt` of
before, as a file beside the client's secret:

```yaml
apiVersion: 1
datasources:
- name: vexplain hub
  uid: vexplain-hub
  type: yesoreyeram-infinity-datasource
  orgId: 1
  access: proxy
  editable: false
  url: https://hub.example:6443
  jsonData:
    auth_method: oauthPassThru
    oauthPassThru: true
    allowedHosts: ["https://hub.example:6443"]
    tlsAuthWithCACert: true
    serverName: hub.example
    timeoutInSeconds: 60
  secureJsonData:
    tlsCACert: $__file{/etc/grafana/vexplain/hub-ca.crt}
# Leave this one out if the organization already has the Prometheus that scrapes vexplain.
- name: Prometheus
  uid: prometheus
  type: prometheus
  orgId: 1
  access: proxy
  editable: false
  url: https://prometheus.example
```

- **`allowedHosts` holds the hub's kube-apiserver and nothing else.** It keeps a dashboard's requests, and with them the
  person's token, on that host. It is the second lock: from 4.1.8 on, Infinity also refuses an address off the origin of
  `url`. Infinity doesn't ask for the list while `url` is set, so check that it is there. A path in it is no boundary:
  the prefix and the binding are.
- **If Grafana runs in the hub's cluster,** use `https://kubernetes.default.svc` as `url` and in `allowedHosts`, and
  `kubernetes.default.svc` as `serverName`.
- **Never put a token of its own into this data source.** Every member of the organization could send it, whatever their
  groups say.
- **Leave the query cache off** for this data source, in Grafana Enterprise and Cloud: its tab **Cache** stays disabled,
  as it is by default. The cache doesn't tell people apart, so one person's answer could reach another.

### Checking Grafana

1. Sign in as somebody in `soc` and open **vexplain: which images run where**. The overview lists the evidence types.
   **Save & test** of the data source is no check: Infinity doesn't ask the address there unless told how.
2. Leave the page open for longer than the access token lives, and refresh it. It still answers.
3. Sign in as somebody outside the group. Each panel from the hub has a red mark, which says `403 Forbidden`.
4. If the kube-apiserver writes an audit log, the requests in it come from `grafana:<name>`.

A panel whose request failed looks empty but for the red mark in its corner. What the mark says:

| The mark says | It means |
|---|---|
| 400 | A dropdown has no choice: **Playbook** while Prometheus doesn't answer or knows of none, **Package** while the hub refuses to list the names. Or **Package** is on the entry that says that more names hold what you typed: type more of it. Or the hub is older than the dashboards. Or it doesn't know a type of evidence yet, as right after the install: `kubectl get evidencerows` lists the types it knows |
| 401 | The kube-apiserver refused the token: [check it there](#checking-the-token-at-the-kube-apiserver) |
| 403 | The person's groups may not read this, or they signed in with an account of Grafana's own, which has no token |
| 410 | The answer is larger than the hub gives at once: choose a cluster or a namespace. For the packages of one image, choose a **Package type**, or type a part of a name into **Package contains** |
| 429 | The hub was busy, or a search or a count of packages found no place among those that [run at once](fleet-view.md#how-it-stays-right), or too many lists waited for rows that are behind: refresh, or type on in **Package** |
| 504 | The hub's rows stayed behind for too long, as while the hub is still making them, for some minutes after an upgrade of a large fleet's hub: wait, then refresh |
| `requested URL not allowed` | The address isn't one of `allowedHosts` |
| `at least one field expected for variable` | A dropdown's own mark, which doesn't say why: the hub gave it no list. A panel's mark may say more. If no panel has one, the hub was busy, the list is larger than the hub gives at once, or the person's groups may not read what it lists |

A search refused while you type in **Package** gets no mark: the circle beside it keeps turning, and the list may still
show the earlier names. Type on. Grafana's refresh doesn't ask for a dropdown's list again: load the page again in the
browser.

Grafana's admins get 403 too, unless [the binding](#the-binding) names their group: Grafana's roles give no right at the
hub.

## The fallback: one token, for admins alone

Use it where the kube-apiserver can't take Grafana's tokens:

- your platform doesn't add the entry, or the control plane is shared and its file isn't yours to change;
- a managed cluster's kube-apiserver takes no `AuthenticationConfiguration` of yours;
- the provider's access token is opaque, as Google's is.

It too needs a direct path from Grafana to the kube-apiserver: an access proxy that takes its own credentials alone
refuses this token as it does a person's.

The same dashboards then read with the token of one ServiceAccount. Everybody who can use it sees the same, and the
audit log names the account and not the person, so it is for admins alone, until each person's own token is possible.

You need [the dashboards](#the-dashboards) with your owner's key, [Grafana's sign-in](#the-sign-in) with the admins'
group in `groups`, and `hub-ca.crt`. Leave out the SOC's data source `vexplain hub` and the dashboards' provider for
organization 1, which can't answer without each person's token. With an authority of your own behind Grafana, add
`--cacert` to each curl below.

### The account

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: {name: vexplain-dashboards, namespace: vexplain-hub}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: vexplain-dashboards-fallback}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vexplain-hub-dashboard-reader}
subjects:
- {kind: ServiceAccount, name: vexplain-dashboards, namespace: vexplain-hub}
```

Save it as `fallback.yaml` and apply it. Whoever may request tokens or run pods in `vexplain-hub` can act as the
account, so only the platform's admins should.

### The token

Request a token for 30 days, and see when it ends. The kube-apiserver may give less than you ask for
(`--service-account-max-token-expiration`):

```sh
mkdir -p -m 700 token-check && cd token-check
kubectl -n vexplain-hub create token vexplain-dashboards --duration=720h -o yaml > token.yaml
grep expirationTimestamp token.yaml
awk '$1 == "token:" {printf "%s", $2}' token.yaml > token
```

Save `kubeconfig` and `hub-ca.crt` beside it, if they aren't there yet, as
[the check of a person's token](#checking-the-token-at-the-kube-apiserver) says. Then check the token:

```console
$ kubectl --kubeconfig kubeconfig auth whoami
ATTRIBUTE   VALUE
Username    system:serviceaccount:vexplain-hub:vexplain-dashboards
Groups      [system:serviceaccounts system:serviceaccounts:vexplain-hub system:authenticated]
```

Rows `UID` and `Extra` come too. The account holds the role, and whatever your cluster binds to these three groups, in
any namespace. This lists those bindings:

```sh
kubectl get clusterrolebindings,rolebindings -A -o wide |
  grep -E 'system:(authenticated|serviceaccounts(:vexplain-hub)?)(,| |$)'
```

A kubeadm or kind cluster lists by itself `system:basic-user`, `system:discovery`, `system:public-info-viewer`,
`system:service-account-issuer-discovery` and, where that feature is on, `system:cluster-trust-bundle-discovery`. Any
other opens its role to everybody who can use the token: take the group out of it before Grafana gets the token.

Give the token to Grafana as a file, here `/etc/grafana/vexplain-token/token`. In Kubernetes, a Secret does it, which
the same command renews:

```sh
kubectl -n <grafana's namespace> create secret generic vexplain-dashboards-token --from-file=token \
  --dry-run=client -o yaml | kubectl apply -f -
rm token token.yaml && cd ..
```

Mount the Secret as a directory, not with `subPath`, or a renewed token never reaches the pod.

- **Renew it before it ends,** by the same steps. When the mounted file has the new token, restart Grafana, or have it
  read its data sources again; curl asks for the password of Grafana's own admin:

  ```sh
  curl -u admin -X POST https://grafana.example/api/admin/provisioning/datasources/reload
  ```

  Grafana uses the new token some seconds later, and the old one runs out by itself. If nobody renews it, every panel
  from the hub shows 401.
- **To revoke it at once,** delete the account and make it anew: every token of the old one stops working within
  seconds, and the binding holds for the new one. Then request a new token.

  ```sh
  kubectl -n vexplain-hub delete serviceaccount vexplain-dashboards
  kubectl apply -f fallback.yaml
  ```

- **Don't take a token that never ends,** from a Secret of the type `kubernetes.io/service-account-token`: whoever reads
  that Secret holds the role for good. Where nothing can renew a token, it is the last resort
  ([how to rotate it](fleet-view.md#one-token-for-everybody)).

### An organization for the admins

> **The token's data source must not be in the SOC's organization.** In Grafana OSS every member of an organization, a
> Viewer too, can send any request through every data source of it. Permissions on a folder hide the dashboards and not
> the data source. So the token gets an organization of its own, whose members are the admins alone.

1. Make the organization, with Grafana's own admin account, before any file names it: Grafana doesn't start with a file
   that names a missing one (`org.notFound`). The answer holds its ID, here 2:

   ```console
   $ curl -u admin -H 'Content-Type: application/json' -d '{"name": "vexplain admins"}' \
       https://grafana.example/api/orgs
   {"message":"Organization created","orgId":2}
   ```

2. Map the admins' group into it at sign-in, by adding to `[auth.generic_oauth]`:

   ```ini
   org_attribute_path = groups
   org_mapping = platform-admins:2:Viewer
   ```

   As environment variables, these are `GF_AUTH_GENERIC_OAUTH_ORG_ATTRIBUTE_PATH` and
   `GF_AUTH_GENERIC_OAUTH_ORG_MAPPING`.

3. Give it the data sources and the dashboards. In a file of its own in `provisioning/datasources/`:

   ```yaml
   apiVersion: 1
   datasources:
   - name: vexplain hub, one token
     uid: vexplain-hub-token
     type: yesoreyeram-infinity-datasource
     orgId: 2
     access: proxy
     editable: false
     url: https://hub.example:6443
     jsonData:
       auth_method: bearerToken
       allowedHosts: ["https://hub.example:6443"]
       tlsAuthWithCACert: true
       serverName: hub.example
       timeoutInSeconds: 60
     secureJsonData:
       bearerToken: $__file{/etc/grafana/vexplain-token/token}
       tlsCACert: $__file{/etc/grafana/vexplain/hub-ca.crt}
   - name: Prometheus
     uid: prometheus
     type: prometheus
     orgId: 2
     access: proxy
     editable: false
     url: https://prometheus.example
   ```

   And in `provisioning/dashboards/`, with the same six files:

   ```yaml
   apiVersion: 1
   providers:
   - name: vexplain admins
     orgId: 2
     folder: vexplain
     type: file
     disableDeletion: true
     allowUiUpdates: false
     options: {path: /var/lib/grafana/dashboards/vexplain}
   ```

4. Restart Grafana, and sign in again as an admin.

What to watch for in the mapping:

- **`orgId: 2` in both files and in the mapping.** Without `orgId`, Grafana puts the data source into organization 1,
  the SOC's. It stays there after you correct the file, until you add
  `deleteDatasources: [{name: "vexplain hub, one token", orgId: 1}]` to it and restart Grafana.
- **Never use `*` in `org_mapping`,** which stands for everybody or for every organization, and leave
  `auto_assign_org_id` at the SOC's organization: people whom no mapping names go there.
- **A person whom a mapping names is a member of the mapped organizations alone.** To keep the admins in the SOC's
  organization as well, write `org_mapping = platform-admins:1:Viewer,platform-admins:2:Viewer`.
- **The higher role wins.** With the `role_attribute_path` of above, `platform-admins` are Admins in the mapped
  organizations, whatever the mapping says.
- **Grafana syncs the members at each sign-in.** A member added by hand is dropped at their next one. Somebody who
  leaves the admins' group stays a member until they sign in again, so end their sessions. The first answer holds the
  `id` for the second call:

  ```sh
  curl -u admin 'https://grafana.example/api/users/lookup?loginOrEmail=<name>'
  curl -u admin -X POST https://grafana.example/api/admin/users/<id>/logout
  ```

- **Keep anonymous access off** (`[auth.anonymous]`, off by default), above all for this organization.

Check it: an admin opens the dashboards in the organization `vexplain admins` and gets answers. Somebody in `soc` alone
doesn't see that organization, nor, if the SOC has dashboards of its own, `vexplain hub, one token` in their **Hub**.

**With data source permissions,** in Grafana Enterprise and Cloud, one organization does, and in Grafana Cloud, where
`org_mapping` isn't supported, it is the way. On the data source's tab **Permissions**, give `Query` to the admins' team
alone and remove it from the basic roles, and put a copy of the dashboards into a folder that only that team views.
Check as somebody outside the team that the data source refuses them.

### What a member can do with it

Every member of the admins' organization can send any request that the account may, not only those of the dashboards:
from Explore or a dashboard of their own as an Editor, or by Grafana's API even as a Viewer. That is every row of the
built-in evidence types but config-secrets, with the withheld fields, such as the owners' contact data, and every
result, and what the cluster gives the account's [groups](#the-token). It goes nowhere but to the allowed host.

## What runs without a person

Each person's token exists only while they are signed in. Grafana's own alerting, its reports and the image renderer
have none, so they can't read the hub: don't build an alert on these dashboards' panels. vexplain's alerts come from
Prometheus ([metrics](metrics.md)).
