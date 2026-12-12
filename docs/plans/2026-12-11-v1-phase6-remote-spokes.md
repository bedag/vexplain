# V1 phase 6: remote spokes — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One hub serves many clusters and treats its own like any other. Every cluster has a `Spoke`, reached through its kube-apiserver with a renewed token, and the hub runs a set of workers for each Ready Spoke. The hub and spoke managers run as two Deployments in namespaces the admin chooses.

**Architecture:**
- `internal/remote` turns a Spoke into two clients of its cluster: one for the Kubernetes kinds and one for the `cluster` group.
- The Spoke controller keeps the credential working. For a remote cluster that is the admin's first token. For the hub's own cluster, it requests a token for `vexplain-hub` at the pod's in-cluster address.
- A new workers controller, `internal/controller/hub/workers`, starts a set for each Ready Spoke and stops it otherwise. A set runs the copier, the report builder, the Spoke-role heartbeat writer and a Namespace watch. Its finalizer cleans up after a deleted Spoke.
- `clusters.Registry` keeps each cluster's last namespace labels and discovery for the engine.
- The Collector deployer and the heartbeat writer become generic over a role.
- The installs split into a hub part and a spoke part, which `config/default` composes with the hub's own Spoke.

**Tech Stack:**
- Go 1.26.8, and controller-runtime v0.24.1 (`apiutil.NewDynamicRESTMapper`);
- client-go informers, named work queues (`workqueue.TypedRateLimitingQueueConfig.Name`) and `restmapper` discovery snapshots;
- TokenRequest;
- kustomize v5 (components, replacements, `namePrefix`, labels);
- testify, Ginkgo/Gomega and envtest;
- kind with a local registry, two clusters.

**Spec:** [docs/design/remote-spokes.md](../design/remote-spokes.md), the whole design, approved on 2026-12-11. The details are in:
- decisions [0024](../decisions/0024-reach-through-kube-apiserver.md), [0025](../decisions/0025-a-spoke-for-every-cluster.md) and [0026](../decisions/0026-workers-per-spoke.md);
- the rewritten [0010](../decisions/0010-one-report-per-resource.md), [0012](../decisions/0012-hub-and-spoke.md) and [0022](../decisions/0022-collector-status-and-hub-heartbeats.md);
- [architecture](../design/architecture.md) §4, 5, 6 and 11;
- [data plane](../design/data-plane.md) §4.1, 6.4, 6.6, 6.7, 7.2, 8.3, 9, 10 and 11 (§11 lists the builder's calls);
- [collector API](../design/collector-api.md) §4 and 5.

The plan builds on `main` with V1 phases 1 to 5 and 7. The phase 3 and phase 7 plans are the contracts of the copier, the heartbeats and the triage controller.

## The owner's decision on this plan

The plan's review found that the design's §10 quickstart couldn't work. It patched only the OperatorConfig's `clusterName`, and relied on a kustomize replacement in `config/default` to name the hub's own Spoke from it. Replacements run while `config/default` is built, before an adopter's overlay patches anything. The Spoke would have kept the name `local` while the cluster called itself `cluster-a`, and stayed at `ClusterNameMismatch` for good.

On 2026-12-11 the owner chose option A over the alternatives: the adopter copying the replacement into their own kustomization, or the hub naming its own Spoke at runtime.

- `config/default` ships `OperatorConfig default` with `clusterName: local` and the Spoke `local`.
- An adopter who keeps `local` patches nothing. One who names the cluster patches both.
- A mismatch shows on the Spoke as `ClusterNameMismatch`.

The design's §10 and §5, decision 0025, the architecture's §11 and the data plane's §11 say so, in this plan's commit.

## Scope and seams

- Phase 6 builds what the remote-spokes design's §13 lists. Each item of §12 waits for its trigger, in the main session's `.superpowers/todo.md`.
- **Kept as built:**
  - `remote.Config` for a remote Spoke, and the `Renewer` (half the token's lifetime);
  - the identity checks `IdentityChanged`, `IdentityInUse` and `ClusterNameMismatch`;
  - the copier's sweep against its informer's store;
  - the report builder's comparison, batching, two-look delete and whole `Update`;
  - the catalog, which maps a Hub-role stream to cluster `""`;
  - the copies' names, which carry the record's cluster (`HubEvidence.Identify` → `EvidenceName`).
- **What goes:**
  - `HubAndSpoke`;
  - the Spoke reasons `NameInUse` and `OwnCluster`;
  - `clusters.Local` and the `clusters.Clusters` interface;
  - the hub's watch of its own Namespaces through the manager's cache;
  - `spokes.go`'s own-cluster branches;
  - the copier's rename handling;
  - the controller-runtime heartbeat `Reconciler`.
- **Scanning stays on the hub.** A remote cluster's private registry needs a login in the scanner's `adminPullSecrets` on the hub (docs, Task 13).
- Nothing calls a model.

## Packages and their contracts

| Package | Responsibility | Contract after phase 6 |
|---|---|---|
| `api/config/v1alpha1` | Collector, Spoke | `CollectorSpec.Role` and `(*Collector).Role()`; `SpokeSpec.InCluster`; the Spoke's status `CollectorsAvailable`, `availableCollectors` and `collectors` |
| `api/fleet/v1alpha1` | heartbeats | `LabelRole` |
| `internal/remote` | the seam | `Clients`, `NewClients`, `InClusterConfig`, `(*Renewer).RenewInCluster` |
| `internal/remote/owntoken` | markers only | role `hub-own-token`, in `config/rbac/own-token` |
| `internal/controller/config` | the deployer, in every mode | `CollectorReconciler.Role`; controller `config-collector-<role>` |
| `internal/setup` | wiring | `Mode` is `Hub` or `Spoke` and required; `(Mode).Role()`; `APIServersOf(Mode)` |
| `internal/collector/certs` | authority | `NewAuthority(…, secretName)`; serving names include the bare Service name |
| `internal/controller/hub/config` | Spoke controller | the in-cluster credential; the Spoke view |
| `internal/controller/hub/workers` | new: the workers controller | `Reconciler`, `Finalizer`; one set per Ready Spoke |
| `internal/controller/hub/copier` | one cluster's copies | `Options.Cluster string`; queue `copier-<cluster>` |
| `internal/controller/hub/reports` | one cluster's reports | `Options{Results, Cluster, Client}`; queue `reports-<cluster>`; `DeleteManaged` |
| `internal/controller/hub/heartbeats` | one writer, any role | `Writer`, `New(Options)`, `DeleteCluster` |
| `internal/controller/hub/clusters` | last-known clusters | `Registry`, `Kinds(*Registry)`, `NewClient` |
| `internal/playbook`, `internal/engine`, `internal/controller/hub` | the engine | `ResourcesOf` returns `(covered, waiting)`; `Results.Replace(…, keep)`; `NamespaceChanged(cluster)`; `(*Hub).NamespacesChanged` |

## The builder's calls (data plane §11), as chosen here

- **A renewed token:** a set starts again when the Spoke's credential changes: its `spec.credentialsSecretRef` or `spec.inCluster`, its `status.tokenExpirationTime`, or its `status.clusterID`. A change of its labels alone restarts nothing.
- **Failed probes:** one failed check turns `Ready` False, as now. Revisit only if the live run shows flapping.
- **Last labels and discovery:** kept in memory in `clusters.Registry` in the hub manager, from a set's first sync until its Spoke is deleted, and lost on restart.
  - Discovery is kept as a snapshot. The set reads it whole at its start and every five minutes, so `Kinds` never calls a cluster.
  - A resource whose cluster or namespace labels `Places` doesn't know **waits**: `ResourcesOf` returns it apart, and the run leaves its stored results.
  - A resource that no record names is **gone**, and its results go as before.
- **Installs:** `config/hub/part` and `config/spoke/part` each set their namespace and their names. `config/default` composes them with the component `config/components/own-cluster`.

## Global Constraints

- Gate before every commit: `make manifests generate && make proto-check && make lint && make test && make test-postgres`.
- Focused runs: once `make setup-envtest kustomize` has run, plain tests with `go test ./<pkg>/ -run <TestName> -v`. A Ginkgo suite with `go test ./<pkg>/ -run <its suite's TestX> -v -ginkgo.focus '<text>'`. Both `internal/controller/config` and `internal/controller/hub/config` name their suite `TestControllers`.
- Branch `feat/v1-phase6-remote-spokes`, cut from `docs/v1-remote-spokes` (which holds the design and this plan). Never commit to `main`. The implementer pushes nothing and opens no pull request unless the owner asks.
- Commits: Conventional Commits, staged by path. No AI attribution and no `Co-authored-by`.
- Tests that need a cluster run on local kind clusters with their own kubeconfigs (`make test-e2e`), and only when the owner asks. Never on another cluster. No test calls a model.
- The repository is public:
  - fixtures use neutral names: `cluster-a` for the hub's own cluster, `cluster-b` for a remote one, `team-a`, `artifacts.example`;
  - no cluster names or figures from a real platform;
  - Go comments state their reason and cite no decision number (`make lint`).
- No token in a log, an event, a status, an error or a process argument. Calls to a spoke and reads of the hub's Secrets run under `remote.Quiet`, and messages pass through `remote.Withhold`. The e2e suite writes tokens to files, never to arguments.
- Values pinned by the design:
  - token lifetime 24 hours (`setup.DefaultSpokeTokenLifetime`), renewed at half;
  - a Spoke check every minute;
  - default namespaces `vexplain-hub` and `vexplain-system`;
  - the hub's account on a spoke is `vexplain-hub`;
  - queue names `<worker>-<cluster>` for `copier`, `reports` and `heartbeats`, and `hub-heartbeats` for the hub's own writer.
- Names chosen here:
  - Deployments and ServiceAccounts: `vexplain-hub-controller-manager` for the hub; `vexplain-controller-manager` stays the spoke's;
  - pod and selector label `app.kubernetes.io/component: hub` or `spoke`;
  - leader-election IDs `hub.vexplain.bedag.ch` and `spoke.vexplain.bedag.ch`;
  - authority Secrets `vexplain-hub-collector-ca` for the hub, `vexplain-collector-ca` for the spoke;
  - finalizer `vexplain.bedag.ch/spoke-workers`;
  - label `fleet.vexplain.bedag.ch/role`;
  - the installs' `OperatorConfig default` with `clusterName: local` (`settings.DefaultClusterName`).

## Review Focus

1. **Both managers in one namespace:** Deployments, ServiceAccounts, leader-election Leases, metrics Services, network policies and the authorities' Secrets must not collide, or one manager silently never leads, or both rotate one CA. Pinned in Tasks 4 and 5: the one-namespace render test, the leader-election ID per mode, and the authority's Secret per mode.
2. **A Spoke whose credential starts reaching another cluster:** no set may start on it. The Spoke's `IdentityChanged` stops a running set, and a set checks the cluster's identity before it starts, since its Secrets are read anew. Pinned in Task 8.
3. **A Spoke deleted while its cluster is out of reach, or while its spoke API server fails:** the finalizer still finishes. It deletes the copies and heartbeats, leaves the labelled reports, and never retries the cluster for ever. Pinned in Task 8.
4. **The hub restarting while a cluster is out of reach:** nothing is known of its namespaces yet, so its resources wait and keep their results; no run deletes them. Pinned in Tasks 2 and 10.
5. **Two clusters whose records are about one image:** their copies sit side by side, and deleting one Spoke leaves the other's. Pinned in Task 8.

---

### Task 1: The API: a Collector's role, the in-cluster credential, the Spoke view

**Files:**
- Modify:
  - `api/config/v1alpha1/collector_types.go`, `api/config/v1alpha1/spoke_types.go`, `api/fleet/v1alpha1/collectorheartbeat_types.go`;
  - `internal/remote/connect.go`: a Spoke without `credentialsSecretRef` fails with `the Spoke has no credentialsSecretRef` until Task 7.
- Generated: `zz_generated.deepcopy.go`, `zz_generated.model_name.go`, `config/crd/bases/config.vexplain.bedag.ch_{collectors,spokes}.yaml`
- Test: `internal/controller/config/collector_api_test.go`, `internal/controller/config/spoke_api_test.go` (envtest)

**Interfaces:**
- Produces:

```go
// CollectorSpec
// role is the role that the Collector runs as on its cluster, and so which manager deploys it.
// +optional
// +kubebuilder:default=Spoke
// +kubebuilder:validation:Enum=Spoke;Hub
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="role is immutable: delete the Collector and create it again"
Role CollectorRole `json:"role,omitempty"`

// Role returns spec.role, Spoke where it is empty.
func (c *Collector) Role() CollectorRole

// SpokeSpec: exactly one credential.
// +kubebuilder:validation:XValidation:rule="has(self.credentialsSecretRef) != has(self.inCluster)",message="a Spoke holds exactly one credential: credentialsSecretRef or inCluster"
CredentialsSecretRef SecretReference `json:"credentialsSecretRef,omitzero"` // now +optional
InCluster            SpokeInCluster  `json:"inCluster,omitzero"`            // +optional
type SpokeInCluster struct {
	ServiceAccountRef ServiceAccountReference `json:"serviceAccountRef,omitzero"` // +required
}
type ServiceAccountReference struct {
	Namespace string `json:"namespace,omitempty"` // +required, a DNS label, 1–63
	Name      string `json:"name,omitempty"`      // +required, a DNS subdomain, 1–253
}

// SpokeStatus additions
AvailableCollectors *string          `json:"availableCollectors,omitempty"` // "3/4"; MaxLength 16
Collectors          []SpokeCollector `json:"collectors,omitempty"`          // listType=map, key name, MaxItems 64
type SpokeCollector struct {
	Name    string               `json:"name,omitempty"`    // +required, 1–253
	Version *string              `json:"version,omitempty"` // MaxLength 64
	Roles   []SpokeCollectorRole `json:"roles,omitempty"`   // listType=map, key role, MaxItems 2
}
type SpokeCollectorRole struct {
	Role      CollectorRole          `json:"role,omitempty"`
	State     CollectorStreamState   `json:"state,omitempty"`
	RenewTime *metav1.Time           `json:"renewTime,omitempty"`
	Available metav1.ConditionStatus `json:"available,omitempty"` // True | False | Unknown: an open enum, not the design example's boolean
}

const (
	ConditionCollectorsAvailable = "CollectorsAvailable"
	ReasonCollectorsAvailable    = "Available"
	ReasonCollectorsUnavailable  = "Unavailable"
	ReasonCollectorsUnknown      = "Unknown"
	ReasonNoCollectors           = "None"
)

// api/fleet/v1alpha1: the role of the Collector whose heartbeat it is, set by its writer.
const LabelRole = "fleet.vexplain.bedag.ch/role"
```

- The Spoke's print columns:
  - `Ready` and `Reason`, as now;
  - `Collectors`: `.status.conditions[?(@.type=="CollectorsAvailable")].reason`;
  - `Available`: `.status.availableCollectors`;
  - `Message`, at `priority=1`: `.status.conditions[?(@.type=="CollectorsAvailable")].message`;
  - `Age`.
- `NameInUse` and `OwnCluster` stay until Task 7 deletes their last use.

- [ ] **Step 1: Write the failing API tests**

```go
It("defaults a Collector's role to Spoke and keeps it", func() {
	c := newCollector("hello") // no spec.role
	Expect(k8sClient.Create(ctx, c)).To(Succeed())
	Expect(c.Spec.Role).To(Equal(configv1alpha1.CollectorRoleSpoke))
	c.Spec.Role = configv1alpha1.CollectorRoleHub
	Expect(k8sClient.Update(ctx, c)).To(MatchError(ContainSubstring("role is immutable")))
})
It("refuses a role that is neither Spoke nor Hub", func() { /* Role "Edge" → Invalid */ })
It("takes a Spoke with inCluster alone, and refuses none or both credentials", func() {
	// inCluster {vexplain-system, vexplain-hub} → Succeed; neither → "exactly one credential"; both → "exactly one credential"
})
It("refuses an inCluster account whose namespace is no DNS label", func() { /* "Team_A" → Invalid */ })
It("prints the Spoke's collectors", func() {
	// the CRD's additionalPrinterColumns: Ready, Reason, Collectors, Available, Message (priority 1), Age, with the JSONPaths above
})
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/controller/config/ -run TestControllers -v -ginkgo.focus "role|inCluster|Spoke's collectors"`
Expected: FAIL: unknown fields `role` and `inCluster`, no `Collectors` column.

- [ ] **Step 3: Add the fields and markers, and run `make manifests generate`**

- [ ] **Step 4: Run them to see them pass**

- [ ] **Step 5: Commit**

```bash
git add api/ config/crd/ internal/remote/connect.go internal/controller/config/*_api_test.go
git commit -m "feat: give Collectors a role, Spokes an in-cluster credential and a view of their collectors"
```

### Task 2: A waiting resource keeps its results

**Files:**
- Modify: `internal/playbook/compile.go` (`ResourcesOf`, `covers`), `internal/engine/engine.go` (`Results`), `internal/engine/run.go`, `internal/controller/hub/results.go`
- Test: `internal/playbook/compile_test.go`, `internal/engine/run_test.go`, `internal/controller/hub/results_test.go`

**Interfaces:**
- Produces:

```go
// ResourcesOf returns the resources that subject is reported on within match (covered), and those whose cluster or
// namespace labels places doesn't know yet (waiting), each sorted and once. A resource outside match is in neither.
func (p *Plan) ResourcesOf(subject Ref, records []Record, places Places) (covered, waiting []Ref)

// engine.Results: keep names the resources whose stored results Replace leaves as they are.
Replace(ctx context.Context, name string, subject playbook.Ref, results []fleetv1alpha1.Result, keep []playbook.Ref) error
```

- `Replace` matches a stored result to `keep` by its `fleetv1alpha1.LabelResource` label against `ref.ObjectRef().LabelValue()`. It neither updates nor deletes such a result.
- `Run` passes `covered` as `Input.Resources` and `waiting` as `keep`. With no record, `keep` is nil, so a subject's last record still takes every result with it.
- `covers` tells its `!ok` (unknown) apart from its `!Matches` (outside).

- [ ] **Step 1: Write the failing tests**

```go
func TestResourcesOfLetsAResourceWhoseNamespaceIsUnknownWait(t *testing.T) {
	// plan: report Deployment, match.namespaces env=prod
	// places: cluster-b known (no labels); team-a {env: prod}; team-c {env: dev}; team-b unknown
	covered, waiting := plan.ResourcesOf(subject, records /* naming team-a, team-b, team-c Deployments */, places)
	require.Equal(t, []playbook.Ref{deployment("cluster-b", "team-a", "shop")}, covered)
	require.Equal(t, []playbook.Ref{deployment("cluster-b", "team-b", "shop")}, waiting)
}
func TestResourcesOfLetsAResourceOfAClusterWithoutLabelsYetWait(t *testing.T) { /* match.clusters, ClusterLabels false → waiting */ }
func TestARunLeavesTheResultsOfAWaitingResource(t *testing.T) {
	// fake Results records Replace's keep; a run with one covered and one waiting resource
	require.Equal(t, []playbook.Ref{waitingRef}, fake.keep)
}
func TestReplaceKeepsTheResultsOfTheResourcesItKeeps(t *testing.T) {
	// stored: results on resource A and B; Replace(want=nil, keep=[B]) → A deleted, B unchanged (same resourceVersion)
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/playbook/ ./internal/engine/ ./internal/controller/hub/ -run 'Wait|Keep' -v`
Expected: FAIL to compile: `ResourcesOf` returns one value.

- [ ] **Step 3: Implement the split and `keep`, and fix every caller** (`grep -rn 'ResourcesOf\|\.Replace(' internal/`)

- [ ] **Step 4: Run the tests, then `make test`, to see them pass**

- [ ] **Step 5: Commit**

```bash
git add internal/playbook/ internal/engine/ internal/controller/hub/results.go internal/controller/hub/results_test.go
git commit -m "fix: leave a waiting resource's results as they are"
```

### Task 3: The deployer runs the Collectors of its role

**Files:**
- Modify:
  - `internal/controller/config/collector_controller.go`: a role predicate on `For`, a role check at the top of `Reconcile`, and `wrongRole` by `spec.role`;
  - `internal/collector/streams/`: one stream per Collector, of its `spec.role`;
  - `internal/controller/hub/operations/runtime.go`: `Sync` ignores a Collector whose role isn't Hub;
  - `config/collectors/{scanner,vulnerabilities}.yaml` (`role: Hub`), `config/collectors/{workloads,network-reach,config-secrets}.yaml` (`role: Spoke`);
  - the Collectors in `config/samples/`.
- Test: `internal/controller/config/collector_controller_test.go`, `internal/collector/streams/*_test.go`, `internal/controller/hub/operations/runtime_test.go`

**Interfaces:**
- Consumes: Task 1's `(*Collector).Role()`.
- Produces:
  - a manager touches a Collector only when its mode runs `c.Role()`: no finalizer, Deployment, grant, status or stream for the other role's Collectors;
  - `WrongRole` when the package's declared roles don't include `c.Role()`, with the message `The collector's package doesn't declare the role %s that the Collector names; it declares %v.`;
  - `HubAndSpoke` still exists here and runs both roles; Task 5 removes it.

- [ ] **Step 1: Write the failing tests**

```go
func TestTheDeployerTakesOnlyTheCollectorsOfTheRolesItRuns(t *testing.T) {
	// the For predicate with Runs = Hub only: a Hub-role Collector passes, a Spoke-role one doesn't, one without role (Spoke) doesn't
}
It("marks a Collector WrongRole when its package doesn't declare the role that spec.role names", func() {
	// a stand-in package that declares [Spoke]; Collector role Hub → Ready False, WrongRole, Stalled; no stream
})
It("runs no stream of a role that the Collector doesn't name", func() {
	// package declares [Spoke, Hub], Collector role Hub, manager runs both: streams lists only Hub
})
func TestOperationsAskOnlyHubRoleCollectors(t *testing.T) { /* Sync of a Spoke-role Collector adds no operation */ }
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/controller/config/ -run 'TestTheDeployerTakes|TestControllers' -v -ginkgo.focus 'WrongRole|stream of a role'`, then `go test ./internal/collector/streams/ ./internal/controller/hub/operations/ -run Role -v`
Expected: FAIL.

- [ ] **Step 3: Implement the predicate, the role check, `wrongRole`, and the stream and operation filters, and set the roles in the shipped Collectors**

- [ ] **Step 4: Run the tests, then `make test`, to see them pass**

- [ ] **Step 5: Commit**

```bash
git add internal/controller/config/ internal/collector/streams/ internal/controller/hub/operations/ config/collectors/ config/samples/
git commit -m "feat: deploy each Collector by the manager of its spec.role"
```

### Task 4: The installs: a hub part, a spoke part, and the hub's own Spoke

YAML and its render tests. The managers still accept every mode, so the code is unchanged but for the names that an install binds.

**Files:**
- Modify:
  - `config/` (the layout below);
  - `Makefile`: `OWN_TOKEN_PACKAGES = ./internal/remote/owntoken`, excluded from `MANAGER_PACKAGES` and given its controller-gen line into `config/rbac/own-token`, as `HUB_ACCESS_PACKAGES` has; and `undeploy` (below);
  - `internal/setup/setup.go` (`managerServiceAccount = "vexplain-hub-controller-manager"`);
  - `internal/controller/hub/triage/assessment.go`: the token marker names `vexplain-hub-controller-manager`;
  - `cmd/agent/main.go`: the `--manager` default;
  - every marker in `internal/controller/hub/...` and `internal/agent/...` that says `namespace=vexplain-system`, which now says `namespace=vexplain-hub` (`grep -rn 'namespace=vexplain-system' internal/controller/hub internal/agent`);
  - `internal/collector/certs/authority.go`: `EnsureAPIServer` adds the bare Service name to the certificate's names;
  - `config/advisories/registration/mcpserver.yaml`: url `https://vexplain-advisories/mcp`, the same in every namespace;
  - `test/e2e/config/`: its `scope` component patches the shipped `OperatorConfig default` and the Spoke's name to `cluster-a` instead of adding its own; it renders on the new layout.
- Create: `internal/remote/owntoken/rbac.go`, `config/rbac/own-token/`, `config/components/own-cluster/`, `config/shared/`, `config/hub/part/`, `config/spoke/part/`, `internal/setup/testdata/{one-namespace,named-cluster}/kustomization.yaml`
- Test: `internal/setup/install_test.go`, `internal/collector/certs/authority_test.go`

**Interfaces:**
- Produces the layout. The implementer may not change it without the owner.

| Directory | Holds |
|---|---|
| `config/crd` | the CRDs, as now |
| `config/shared` | the cluster-scoped objects that both sides need, once: `manager-role`, the collectors' ceilings `collector` and `collector-namespaced`, the admin, editor and viewer roles, and `OperatorConfig default` with `clusterName: local`, added after the prefix as `defaults` adds the Collectors |
| a manager base, used by both parts | the Deployment and ServiceAccount `controller-manager`; its ClusterRoleBindings to `manager-role`, the ceilings and metrics; its RoleBinding to the namespaced `manager-role` Role; and its leader-election Role and RoleBinding |
| `config/hub/part` | namespace `vexplain-hub`; the base with `namePrefix: vexplain-hub-` and `app.kubernetes.io/component: hub` on objects and selectors; `--mode=Hub`; the `manager-hub` binding; the hub API server; triage, with `manager-urls` targeting `vexplain-hub-controller-manager`; the scanner's ceilings; the Hub-role Collectors, their runtime config and PVC; a network policy selecting `component: hub`; metrics |
| `config/spoke/part` | namespace `vexplain-system`; the base with `namePrefix: vexplain-` and `component: spoke`; `--mode=Spoke`; the spoke API server; `hub-access` (ServiceAccount `vexplain-hub`, role `hub-reader`); the Spoke-role Collectors; its network policy; metrics |
| `config/hub`, `config/spoke` | `../crd`, `../shared` and their `part` |
| `config/default` | `../crd`, `../shared`, `../hub/part`, `../spoke/part`, and the component `../components/own-cluster` |
| `config/components/own-cluster` | the Spoke `local` (inCluster `{vexplain-system, vexplain-hub}`, `labels: {}`), `../../rbac/own-token`, and replacements: the Spoke's `spec.inCluster.serviceAccountRef.namespace` and the own-token Role and RoleBinding's `metadata.namespace` from the ServiceAccount `vexplain-hub`'s namespace, and the RoleBinding's `subjects[0].namespace` from the ServiceAccount `vexplain-hub-controller-manager`'s namespace |

```go
// internal/remote/owntoken/rbac.go, a marker package like hubaccess:
// +kubebuilder:rbac:groups="",resources=serviceaccounts/token,resourceNames=vexplain-hub,verbs=create,namespace=vexplain-system
```

- The network policy in `config/agent`, which admits the manager, selects `component: hub`.
- `undeploy` deletes the Spokes first, since their finalizer needs the hub manager and both API servers:

```make
undeploy: kustomize
	-"$(KUBECTL)" delete spokes.config.vexplain.bedag.ch --all --ignore-not-found --timeout=2m
	-"$(KUBECTL)" delete apiservices.apiregistration.k8s.io v1alpha1.cluster.vexplain.bedag.ch v1alpha1.fleet.vexplain.bedag.ch --ignore-not-found
	-"$(KUBECTL)" delete collectors.config.vexplain.bedag.ch --all --ignore-not-found --timeout=2m
	"$(KUSTOMIZE)" build $(DEPLOY_CONFIG) | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -
```

- [ ] **Step 1: Write the failing tests.** `render()` keys objects by namespace, kind and name. The existing install tests change to the new names.

```go
func TestEveryRoleRefOfAnInstallResolves(t *testing.T) {
	// default, hub, spoke, testdata/one-namespace: each (Cluster)RoleBinding's roleRef names a rendered role, or a built-in one
}
func TestNoTwoObjectsOfAnInstallShareANamespaceKindAndName(t *testing.T) { /* default and one-namespace */ }
func TestEachInstallRunsItsMode(t *testing.T) {
	// default: vexplain-hub-controller-manager --mode=Hub in vexplain-hub, vexplain-controller-manager --mode=Spoke in vexplain-system
	// hub: the hub manager alone; spoke: the spoke manager alone
}
func TestEachManagerHoldsWhatItsInstallGivesIt(t *testing.T) {
	// each manager's ServiceAccount is bound to manager-role (cluster and its namespace's Role), the ceilings, leader election
	// and metrics; the hub's also to manager-hub and the scanner's ceilings
}
func TestTheDefaultInstallPutsEachSideInItsNamespace(t *testing.T) { /* every namespaced object of each part in its namespace */ }
func TestTheDefaultInstallDeclaresTheHubsOwnSpoke(t *testing.T) {
	// config/default: one Spoke named as OperatorConfig default's clusterName (local); inCluster {vexplain-system, vexplain-hub}
	// testdata/named-cluster (the guide's two patches): Spoke cluster-a and clusterName cluster-a
	// config/hub and config/spoke: no Spoke
}
func TestOnlyTheDefaultInstallGrantsTheHubItsOwnSpokesToken(t *testing.T) {
	// a Role in vexplain-system: create on serviceaccounts/token, resourceNames [vexplain-hub], nothing else;
	// bound to vexplain-hub-controller-manager in vexplain-hub; absent from config/hub and config/spoke; absent from manager-role
}
func TestOneSharedNamespaceRendersAConsistentInstall(t *testing.T) {
	// testdata/one-namespace, the overlay the guide shows (namespace: vexplain over config/default, plus whatever kustomize
	// needs for the Spoke's serviceAccountRef.namespace): every namespaced object in vexplain; the Spoke's serviceAccountRef
	// and the grant's subject in vexplain; two Deployments whose selectors differ; each network policy selecting its own manager
}
func TestEachInstallShipsTheCollectorsOfItsRole(t *testing.T) {
	// hub: scanner, vulnerabilities (role Hub); spoke: workloads, network-reach, config-secrets (role Spoke); default: all five
}
func TestTheAdvisoriesURLHoldsNoNamespace(t *testing.T) { /* MCPServer url https://vexplain-advisories/mcp (was l.732) */ }
func TestAnAPIServersCertificateNamesItsBareServiceName(t *testing.T) { /* certs: DNSNames include "vexplain-advisories" */ }
```

- [ ] **Step 2: Run them to see them fail**

Run: `make kustomize && go test ./internal/setup/ ./internal/collector/certs/ -v`
Expected: FAIL.

- [ ] **Step 3: Build the layout, the marker package, the names and the Makefile lines**

- [ ] **Step 4: Run the tests, the gate and the e2e render, to see them pass**

Run: `make manifests generate && make lint && make test && bin/kustomize build test/e2e/config >/dev/null`
Expected: PASS, exit 0.

- [ ] **Step 5: Commit**

```bash
git add config/ Makefile internal/remote/owntoken/ internal/setup/ internal/controller/ internal/agent/ internal/collector/certs/ cmd/agent/ test/e2e/config/
git commit -m "feat: install the hub and the spoke as two parts, with the hub's own Spoke"
```

### Task 5: One role per manager

**Files:**
- Modify:
  - `internal/setup/mode.go`: `HubAndSpoke` goes, and `(Mode).Role()` replaces `Runs`;
  - `internal/setup/setup.go`: the mode is required; the OperatorConfig controller runs in Spoke mode only; the deployer takes `Role`; each mode ensures only its own API server, and `EnsureServing` runs in Hub mode alone; the authority's Secret goes by mode;
  - `internal/setup/apiservers.go`: `APIServersOf`, with its marker naming `v1alpha1.cluster.vexplain.bedag.ch` alone;
  - `internal/controller/hub/doc.go`: the marker for `v1alpha1.fleet.vexplain.bedag.ch`, so that it lands in `manager-hub`, with a comment that `internal/setup` sets the hub's caBundle;
  - `internal/controller/config/collector_controller.go`: the controller is named `config-collector-<lower role>`, since two deployers can share a process;
  - `internal/collector/certs/authority.go`: `NewAuthority` takes the Secret's name;
  - `cmd/main.go` (`optionsFromEnvironment`; `--mode` without a default; the leader-election ID by mode);
  - every `setup.Options` without a mode (`grep -rn 'testenv.Start(\|setup.Options{' --include='*_test.go' .`).
- Test: `internal/setup/mode_test.go`, `internal/setup/apiservers_test.go`, `internal/setup/install_test.go`, `cmd/main_test.go`, `internal/controller/config/collector_controller_test.go`

**Interfaces:**
- Produces:

```go
type Mode string // ModeHub "Hub", ModeSpoke "Spoke"
func ParseMode(s string) (Mode, error)   // "" and anything else: error "the mode is required: Hub or Spoke"
func (m Mode) Role() configv1alpha1.CollectorRole
func APIServersOf(m Mode) []APIServer    // Hub: [HubAPIServer]; Spoke: [SpokeAPIServer]
func LeaderElectionID(m Mode) string     // in cmd: "hub.vexplain.bedag.ch" or "spoke.vexplain.bedag.ch"
// certs.NewAuthority(c, reader, namespace, secretName string, now) — setup passes "vexplain-hub-collector-ca" in Hub mode
// configcontroller.CollectorReconciler: Role configv1alpha1.CollectorRole replaces Runs.
```

- The deployer suite runs `ModeSpoke`. A spec for the hub's deployer starts a second manager on the same API server:

  ```go
  env.StartManager(setup.CacheOptions("vexplain-hub"), func(mgr ctrl.Manager) error {
  	return setup.Register(mgr, setup.Options{Mode: setup.ModeHub, OperatorNamespace: "vexplain-hub"})
  })
  ```

- [ ] **Step 1: Write the failing tests**

```go
func TestParseModeRequiresHubOrSpoke(t *testing.T) { /* "" and "HubAndSpoke" → error; "Hub", "Spoke" → ok */ }
func TestEachModeEnsuresOnlyItsOwnAPIServer(t *testing.T) {
	require.Equal(t, []setup.APIServer{setup.HubAPIServer}, setup.APIServersOf(setup.ModeHub))
	require.Equal(t, []setup.APIServer{setup.SpokeAPIServer}, setup.APIServersOf(setup.ModeSpoke))
}
func TestEachModeLeadsWithALeaseOfItsOwn(t *testing.T)   { /* LeaderElectionID differs by mode */ }
func TestTheSpokesRoleHoldsNoRightOnTheHubsAPIService(t *testing.T) {
	// manager-role names v1alpha1.cluster.… alone; manager-hub names v1alpha1.fleet.…
}
It("leaves the other role's Collectors alone when two managers share a cluster", func() {
	// the suite's Spoke manager plus a Hub manager (above): a Hub-role Collector carries the hub deployer's finalizer and
	// status only; a Spoke-role one the spoke deployer's only
})
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/setup/ ./cmd/ -v`, then `go test ./internal/controller/config/ -run TestControllers -v -ginkgo.focus "two managers"`
Expected: FAIL.

- [ ] **Step 3: Implement the mode, the wiring, the markers and the flags; update the tests that used `ModeHubAndSpoke` or no mode to name the role they test**

- [ ] **Step 4: Run the gate to see it pass**

Run: `make manifests generate && make lint && make test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/ cmd/ config/rbac/
git commit -m "feat: run one role per manager, each setting only its own API server's bundle"
```

### Task 6: The transport seam, and what the hub's credential allows

**Files:**
- Create: `internal/remote/clients.go`, `internal/apiserver/server/delegation_test.go`
- Modify: `internal/remote/hubaccess/rbac.go`
- Generated: `config/rbac/hub-access/role.yaml`
- Test: `internal/remote/clients_test.go`, `internal/setup/install_test.go`

**Interfaces:**
- Produces:

```go
// Clients are the hub's clients of one cluster: Kube for the Kubernetes kinds (Namespaces, Collectors, the token's
// renewal) and Cluster for the cluster group. Through kube-apiserver both reach one server; going direct to the spoke
// API server later changes Cluster alone.
type Clients struct {
	Kube    client.WithWatch // scheme: client-go's kinds and config.vexplain.bedag.ch
	Cluster client.WithWatch // scheme: cluster.vexplain.bedag.ch v1alpha1 alone
	// Discovery reads the cluster's discovery, on the same connection, for the snapshot of Task 10.
	Discovery discovery.DiscoveryInterface
}
// NewClients returns the clients of the cluster that cfg reaches. They share one http.Client (rest.HTTPClientFor)
// and one apiutil.NewDynamicRESTMapper.
func NewClients(cfg *rest.Config) (Clients, error)
```

- The `hub-reader` markers (data plane §8.3), added to the existing three:

```go
// +kubebuilder:rbac:groups=cluster.vexplain.bedag.ch,resources=spokeevidences,verbs=get;list;watch
// +kubebuilder:rbac:groups=cluster.vexplain.bedag.ch,resources=resourcereports;clusterresourcereports,verbs=get;list;watch;create;update;delete
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=collectors,verbs=get;list;watch
```

- [ ] **Step 1: Write the failing tests**

```go
func TestNewClientsShareOneConnectionAndOneDiscovery(t *testing.T) {
	// against an envtest API server: both clients list; Kube.RESTMapper() == Cluster.RESTMapper()
}
// internal/apiserver/server/delegation_test.go, with sigs.k8s.io/controller-runtime/pkg/envtest (not internal/testenv):
func TestTheSpokeServerTakesABearerTokenDirectly(t *testing.T) {
	// a spoke server in process whose authentication and authorization delegate to envtest's API server;
	// a ServiceAccount vexplain-hub bound to a ClusterRole that lists spokeevidences; a TokenRequest token;
	// GET https://127.0.0.1:<port>/apis/cluster.vexplain.bedag.ch/v1alpha1/spokeevidences
	//   with "Authorization: Bearer <token>"            → 200
	//   with a random token                              → 401
	//   with the token of an account without the binding → 403
}
func TestTheHubsAccessOnASpokeIsWhatTheDataPlaneLists(t *testing.T) {
	// replaces TestTheHubsAccessOnASpokeOnlyReads: hub-reader's rules are exactly its six marker lines
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/remote/ ./internal/apiserver/server/ ./internal/setup/ -run 'Clients|Bearer|HubsAccess' -v`
Expected: FAIL.

- [ ] **Step 3: Implement `NewClients`, add the markers, and run `make manifests`**

- [ ] **Step 4: Run them to see them pass**

- [ ] **Step 5: Commit**

```bash
git add internal/remote/ internal/apiserver/server/delegation_test.go config/rbac/hub-access/ internal/setup/install_test.go
git commit -m "feat: build a cluster's two clients behind one seam, and let the hub's token reach its records"
```

### Task 7: The Spoke of the hub's own cluster

**Files:**
- Modify:
  - `internal/remote/connect.go`, `internal/remote/token.go`;
  - `internal/controller/hub/config/spoke_controller.go`;
  - `api/config/v1alpha1/spoke_types.go` (`NameInUse` and `OwnCluster` go);
  - `internal/setup/setup.go` (`SpokeReconciler.Local`).
- Test: `internal/remote/connect_test.go`, `internal/remote/token_test.go`, `internal/controller/hub/config/spoke_controller_test.go`

**Interfaces:**
- Consumes: Task 1's `SpokeSpec.InCluster`.
- Produces:

```go
// InClusterConfig returns the config of the hub's own cluster for spoke, whose spec names inCluster: local's address
// and CA bundle, and the hub's own token from its own Secret while it is valid and was issued for that address and
// bundle; ErrTokenExpired otherwise. local's CA comes from its CAData, or from its CAFile (rest.LoadTLSFiles).
func InClusterConfig(ctx context.Context, c client.Reader, namespace string, spoke *configv1alpha1.Spoke,
	local *rest.Config) (*rest.Config, error)

// RenewInCluster asks the cluster, through local and so with the hub manager's own credentials, for a token of
// spoke.Spec.InCluster.ServiceAccountRef, when cfg is nil, its token is due at half its lifetime, or atOnce. It writes
// the token into the hub's own Secret of the spoke, pinned to local's address and CA bundle and owned by the Spoke, and
// returns when the token expires.
func (r *Renewer) RenewInCluster(ctx context.Context, spoke *configv1alpha1.Spoke, local, cfg *rest.Config,
	atOnce bool) (time.Time, error)

// SpokeReconciler: Local func() (*rest.Config, error) // nil: rest.InClusterConfig; envtest passes its own config
```

- In `connect`, an inCluster Spoke takes `InClusterConfig`. On `ErrTokenExpired`, or on a 401 from the identity check, it calls `RenewInCluster(…, atOnce: true)` and builds the config again, once. The identity, `IdentityInUse` and `ClusterNameMismatch` checks then run as for any Spoke, and `RenewInCluster(…, cfg, false)` renews when the token is due.
- A refusal of the TokenRequest is `CredentialsInvalid` and Stalled. Its message names the account and says that the hub may request tokens of `vexplain-hub` alone.
- These go: `ownCluster`, `ownID`, the `OwnCluster` and `NameInUse` branches, `everySpoke` and the `OperatorConfig` watch. Remove the reason constants from the API.
- `remote.Tokens` reads only the hub's own Secret when the Spoke has no `credentialsSecretRef`.

- [ ] **Step 1: Write the failing tests**

```go
func TestInClusterConfigTakesTheLocalAddressAndCA(t *testing.T)             { /* own Secret pinned to local → its token */ }
func TestInClusterConfigIsExpiredWithoutAValidOwnToken(t *testing.T)         { /* no Secret, an expired one, or one pinned elsewhere → ErrTokenExpired */ }
func TestRenewInClusterAsksForTheNamedAccountThroughTheHubsCredentials(t *testing.T) {
	// fake Request gets cfg == local, namespace vexplain-system, account vexplain-hub; Secret written, owned, pinned
}
It("connects the hub's own cluster with a token that it requests for vexplain-hub", func() {
	// testenv.GrantHub; OperatorConfig clusterName cluster-a; Spoke cluster-a inCluster{operatorNamespace, vexplain-hub}
	// → Ready True Connected; Secret spoke-cluster-a-token owned by the Spoke, ca.sha256 = remote.CAHash(local CA);
	//   status.clusterID = kube-system's UID; status.tokenExpirationTime set
})
It("refuses an inCluster Spoke whose account the hub may not request a token of", func() {
	// Renewer.Request returns a Forbidden for any account but vexplain-hub; Spoke names vexplain-other
	// → Ready False CredentialsInvalid, Stalled; no Secret
})
It("renews the hub's own cluster's token at half its lifetime", func() { /* Renewer.Now past half → new token, tokenExpirationTime moves */ })
It("connects a Spoke whose Secret reaches the hub's own cluster", func() { /* was OwnCluster: now Ready True */ })
It("connects a Spoke that has the hub's own cluster's name", func() { /* was NameInUse: now Ready True */ })
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/remote/ -run InCluster -v`, then `go test ./internal/controller/hub/config/ -run TestControllers -v -ginkgo.focus "own cluster|may not request|half its lifetime|own cluster's name"`
Expected: FAIL.

- [ ] **Step 3: Implement them, and delete the own-cluster guards and their tests**

- [ ] **Step 4: Run the tests, then `make test`, to see them pass**

- [ ] **Step 5: Commit**

```bash
git add internal/remote/ internal/controller/hub/config/ api/config/v1alpha1/ config/crd/ internal/setup/setup.go
git commit -m "feat: reach the hub's own cluster through its Spoke, with a token the hub requests"
```

### Task 8: A set of workers per Ready Spoke: copies and reports

**Files:**
- Create: `internal/controller/hub/workers/{doc.go,workers.go,set.go,cleanup.go,sweep.go}`
- Modify:
  - `internal/controller/hub/copier/copier.go`: `Cluster string`; the queue named; the heartbeat informer by `LabelCluster`; the rename logic goes;
  - `internal/controller/hub/reports/{builder.go,run.go,compare.go}`: one cluster; the queue named; results watched by `LabelCluster`; `DeleteManaged`;
  - `internal/setup/setup.go`: the workers controller replaces the hub's own copier and report builder.
- Test:
  - `internal/controller/hub/workers/workers_test.go`: envtest, with spoke and hub API servers in the process, as `internal/controller/hub/reports/servers_test.go` runs them;
  - the copier's and the report builder's own tests, adapted;
  - `internal/setup/install_test.go`.

**Interfaces:**
- Consumes: Task 6's `remote.Clients`; Task 7's `InClusterConfig`.
- Produces:

```go
// copier.Options: Cluster string replaces the func; the queue is "copier-"+Cluster.
// reports.Options
type Options struct {
	Results client.WithWatch // the hub's results; the builder lists and watches only LabelCluster=Cluster
	Cluster string
	Client  client.Client    // the cluster's cluster-group client, whose RESTMapper answers from its discovery
	Quiet, MaxWait, Drift, APIPoll time.Duration
}
// DeleteManaged deletes every ResourceReport and ClusterResourceReport that c holds labelled
// app.kubernetes.io/managed-by: vexplain, listing them by their metadata.
func DeleteManaged(ctx context.Context, c client.Client) error

// workers
const Finalizer = "vexplain.bedag.ch/spoke-workers"
type Reconciler struct {
	client.Client                            // the hub's cluster: Spokes, from the cache
	APIReader         client.Reader          // the hub's Secrets
	OperatorNamespace string
	Hub               client.WithWatch       // the hub API server: one client, so one rate limit, for every set
	Local             func() (*rest.Config, error)
	// Connect builds a Spoke's clients; nil: remote.Config or remote.InClusterConfig, then remote.NewClients.
	Connect func(ctx context.Context, spoke *configv1alpha1.Spoke) (remote.Clients, error)
}
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error // MaxConcurrentReconciles 4
```

- **RBAC markers** in `workers`: get, list, watch, update and patch on `spokes`; update on `spokes/finalizers`; get, list and delete on `hubevidences` and `collectorheartbeats`; get on the hub's Secrets.
- **The context of the sets.** The Reconciler is also a leader-election runnable. Its `Start` keeps the manager's context as the parent of every set, and stops every set when it ends. A reconcile before `Start` requeues after one second.
- **`Reconcile(spoke)`** adds `Finalizer` when it is missing. Then:
  - **While the Spoke is deleted,** it stops the set, then:
    1. it deletes the reports it wrote into the cluster with `DeleteManaged`, under `configcontroller.Within`. **Every** error of the cluster is logged and skipped: the labelled reports stay for the cluster's admin;
    2. it deletes the hub's copies of the cluster: `HubEvidence` with `LabelCluster=<name>`, listed by metadata in pages and deleted one by one;
    3. it removes the finalizer.

    Only a hub API server error returns, so that the reconcile retries.
  - **While `Ready` is True,** it starts a set unless one runs for the same credential (§ builder's calls), and otherwise stops the set and starts it again.
  - **Otherwise,** it stops the set.
- **A set's start.**
  - `Connect` builds the clients. The set then reads the cluster's `kube-system` UID through `clients.Kube`. Unless it equals `status.clusterID`, the set doesn't start and the reconcile requeues after a minute; the Spoke controller then records `IdentityChanged`.
  - The set runs `copier.New(…)` and `reports.New(…)` with the Spoke's clients and `r.Hub`, under its own context, made quiet with `remote.Quiet`.
  - A worker whose `Start` returns an error ends its set. The set logs the error and requeues its Spoke with back-off; no error reaches the manager.
- **A set's stop** cancels its context and waits for its goroutines for at most `stopWait = 30 * time.Second`, then logs the ones left and goes on.
- **The sweep** runs after the cache syncs, then every `sweepEvery = 10 * time.Minute`. It deletes every `HubEvidence` whose `LabelCluster` is set and names no Spoke in the cache; a Spoke being deleted still counts. The hub's own records carry no `LabelCluster` and stay.

- [ ] **Step 1: Write the failing tests**

```go
It("copies a Ready Spoke's records into the hub, and writes its results as reports into its cluster", func() {
	// Spoke cluster-b Ready (status written by the test), Connect → in-process servers
	// a SpokeEvidence on the spoke → a HubEvidence labelled cluster-b; a Result for cluster-b → a ResourceReport on the spoke
})
It("stops the set when the Spoke isn't Ready, and copies nothing of its cluster meanwhile", func() {
	// Ready False Unreachable → a new SpokeEvidence: Consistently(3s) no copy
})
It("starts no set on a cluster whose identity isn't the recorded one", func() {
	// Connect reaches a server whose kube-system UID differs from status.clusterID → no copy, Connect retried   (Review Focus 2)
})
It("starts the set again when the token is renewed, and not when the labels change", func() {
	// tokenExpirationTime moves → Connect called again; spec.labels change → not
})
It("on deletion, deletes the cluster's reports, then its copies, then lets the Spoke go", func() {})
It("on deletion of a Spoke whose cluster fails, deletes the copies, leaves the reports and lets the Spoke go", func() {
	// Connect fails with a dial error; and, separately, the spoke server answers 503: the finalizer is gone within 30s
	// both times, and the managed report is still on the spoke   (Review Focus 3)
})
It("keeps two clusters' copies of one image apart, and deleting one Spoke leaves the other's", func() { /* Review Focus 5 */ })
It("sweeps the copies of a cluster that no Spoke names, and leaves the hub's own records", func() {})
It("writes every set through the one hub client", func() { /* a counting Hub wrapper sees both Spokes' copies */ })
It("names each set's queues after its cluster", func() {
	// controller-runtime's metrics.Registry gathers workqueue_adds_total{name="copier-cluster-b"} and {name="reports-cluster-b"}
})
func TestTheHubsRoleMayHoldASpokeWithItsFinalizer(t *testing.T) { /* install_test: manager-hub has update on spokes */ }
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/controller/hub/workers/ ./internal/controller/hub/copier/ ./internal/controller/hub/reports/ -v`
Expected: FAIL: the package `workers` doesn't exist.

- [ ] **Step 3: Implement the per-cluster options, the workers package and the wiring**

- [ ] **Step 4: Run the tests, then `make manifests lint test`, to see them pass**

The depguard rules `hub-imports-no-spoke-code` and `the-report-builder-shares-only-the-results` must still hold. `workers` imports `remote`, `copier` and `reports`, and in Tasks 9 and 10 `heartbeats` and `clusters`, never the engine.

- [ ] **Step 5: Commit**

```bash
git add internal/controller/hub/ internal/setup/ config/rbac/hub/
git commit -m "feat: run a set of workers for each Ready Spoke, which copies its records and writes its reports"
```

### Task 9: One heartbeat writer, given a client and a role

**Files:**
- Modify:
  - `internal/controller/hub/heartbeats/heartbeats.go`: the `Reconciler` becomes `Writer`;
  - `internal/controller/hub/workers/{set.go,cleanup.go}`;
  - `internal/setup/setup.go`.
- Test: `internal/controller/hub/heartbeats/heartbeats_test.go`, `internal/controller/hub/workers/workers_test.go`

**Interfaces:**
- Consumes: Task 1's `LabelRole` and `(*Collector).Role()`; Task 8's set.
- Produces:

```go
type Options struct {
	Collectors client.WithWatch                          // the cluster's Collectors, listed and watched
	Hub        client.Client                             // writes the hub API server
	HubReader  client.Reader                             // reads it, uncached
	Cluster    func(ctx context.Context) (string, error) // the cluster's name
	Role       configv1alpha1.CollectorRole              // the Collectors whose heartbeats it writes
	Queue      string                                    // the work queue's name
}
func New(opts Options) *Writer
func (w *Writer) Start(ctx context.Context) error  // informer and queue; Sweep once synced; until ctx ends
func (w *Writer) NeedLeaderElection() bool         // true
func (w *Writer) Sweep(ctx context.Context) error  // deletes the heartbeats of cluster and Role whose Collector is gone
// DeleteCluster deletes the heartbeats that the hub wrote for cluster's Collectors of role.
func DeleteCluster(ctx context.Context, hub client.Client, hubReader client.Reader, cluster string, role configv1alpha1.CollectorRole) error
```

- A heartbeat's labels are the existing managed-by, `LabelCluster` and `LabelSource`, plus `LabelRole`.
- `heartbeatOf` and its version hold-back stay. A Collector of another role is neither written nor deleted.
- The set adds `heartbeats.New(Options{Collectors: clients.Kube, Role: Spoke, Queue: "heartbeats-"+cluster, …})`. The finalizer calls `DeleteCluster(…, Spoke)` after the copies.
- Hub mode adds, in setup, `heartbeats.New(Options{Collectors: <an uncached client of the hub's cluster>, Role: Hub, Queue: "hub-heartbeats", Cluster: <the OperatorConfig's clusterName, as settings.Load gives it>})`. The hub's Hub-role heartbeats therefore never depend on a Spoke.

- [ ] **Step 1: Write the failing tests**

```go
func TestTheWriterWritesTheHeartbeatsOfItsRoleAlone(t *testing.T) {
	// Collectors: scanner (Hub), workloads (Spoke); Role Spoke → only cluster-a.workloads, labelled role Spoke
}
func TestTwoWritersOfOneClusterSweepOnlyTheirOwnRole(t *testing.T)  { /* the Hub writer's sweep leaves cluster-a.workloads */ }
func TestDeleteClusterDeletesOnlyThatRolesHeartbeats(t *testing.T)   { /* the Hub-role heartbeats of cluster-a stay */ }
func TestTheWritersQueueCarriesItsName(t *testing.T)                 { /* workqueue_adds_total{name="heartbeats-cluster-b"} */ }
It("keeps a heartbeat of each Spoke-role Collector of a Ready Spoke's cluster, and none while it isn't Ready", func() {
	// a renewal in the Collector's status → the heartbeat's streams follow; Ready False → a new renewal isn't written
})
It("deletes the cluster's Spoke-role heartbeats with its Spoke", func() {})
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/controller/hub/heartbeats/ ./internal/controller/hub/workers/ -v`
Expected: FAIL.

- [ ] **Step 3: Implement the `Writer`, and delete the old `Reconciler` and its wiring**

- [ ] **Step 4: Run the tests, then `make test`, to see them pass**

- [ ] **Step 5: Commit**

```bash
git add internal/controller/hub/heartbeats/ internal/controller/hub/workers/ internal/setup/setup.go
git commit -m "feat: write each Collector's heartbeat with one writer, by its role"
```

### Task 10: Each cluster's namespaces and discovery, kept while it is out of reach

**Files:**
- Create: `internal/controller/hub/clusters/registry.go`, `internal/controller/hub/workers/{namespaces.go,discovery.go}`
- Modify:
  - `internal/controller/hub/clusters/clusters.go`: `Local` and `Clusters` go, and `Kinds(*Registry)`;
  - `internal/controller/hub/spokes.go` (Places);
  - `internal/controller/hub/hub.go`: `Options.Registry`; no Namespace watch through the cache; `NamespacesChanged`; drop the Namespace marker if nothing else in `internal/controller/hub` reads Namespaces through the manager;
  - `internal/engine/engine.go` (`NamespaceChanged(cluster)`);
  - `internal/controller/hub/workers/{workers.go,set.go,cleanup.go}`;
  - `internal/setup/setup.go`.
- Test: `internal/controller/hub/clusters/clusters_test.go`, `internal/controller/hub/spokes_test.go`, `internal/engine/engine_test.go`, `internal/controller/hub/workers/workers_test.go`

**Interfaces:**
- Consumes: Task 2's waiting resources; Task 6's `Clients.Discovery`; Task 8's sets.
- Produces:

```go
// Registry holds what the hub last read of each cluster: its namespaces' labels and a snapshot of its discovery. A
// cluster's entry stays while its Spoke isn't Ready, and goes with the Spoke. Safe for concurrent use.
type Registry struct{ /* … */ }
func NewRegistry() *Registry
func (r *Registry) SetMapper(cluster string, m meta.RESTMapper)                      // a snapshot, never a live mapper
func (r *Registry) SetNamespaces(cluster string, all map[string]map[string]string)   // replaces the cluster's whole set
func (r *Registry) SetNamespace(cluster, namespace string, labels map[string]string)
func (r *Registry) DeleteNamespace(cluster, namespace string)
func (r *Registry) Forget(cluster string)
func (r *Registry) NamespaceLabels(cluster, namespace string) (labels.Set, bool)
func (r *Registry) Mappers() map[string]meta.RESTMapper
func Kinds(r *Registry) playbook.Kinds // as now: true when one mapper maps gk; an error with no cluster, or when none maps and one failed

// engine: the subjects of the plans that match namespaces, with a record from cluster or naming a resource in it.
func (e *Engine) NamespaceChanged(cluster string) []Key
func (h *Hub) NamespacesChanged(cluster string) // queues them
```

- `hub.Options.Registry` builds the default Places:
  - `ClusterLabels(c)` returns the labels of the Spoke named `c`, for the hub's own cluster too, and false without a Spoke;
  - `NamespaceLabels` comes from the registry.
- The workers Reconciler gets `Registry *clusters.Registry` and `NamespacesChanged func(cluster string)`.
- **A set's discovery.** At its start and every `discoveryRefresh = 5 * time.Minute`, under `configcontroller.Within`, it reads `restmapper.GetAPIGroupResources(clients.Discovery)` and calls `SetMapper(cluster, restmapper.NewDiscoveryRESTMapper(…))`. The report builder keeps the live mapper of its clients.
- **A set's Namespace watch** is a metadata-only informer over `clients.Kube`, as the copier lists its records' metadata.
  - Once synced, it calls `SetNamespaces` with the whole list, so that namespaces deleted during an outage drop out, and `NamespacesChanged(cluster)` once.
  - It calls `SetNamespace` or `DeleteNamespace`, and `NamespacesChanged`, for each later add, delete or label change.
- The finalizer calls `Forget(cluster)` last.
- The Playbook controller's `Kinds` is `clusters.Kinds(registry)`.

- [ ] **Step 1: Write the failing tests**

```go
func TestTheRegistryKeepsAClusterUntilItIsForgotten(t *testing.T) { /* labels and mapper survive; Forget drops both */ }
func TestSetNamespacesDropsTheNamespacesThatAreGone(t *testing.T)  {}
func TestKindsAsksTheLastKnownDiscoveryOfEveryCluster(t *testing.T) {
	// a snapshot mapper for cluster-b (its set stopped) serves Deployment → true without any call; an empty registry → error
}
func TestNamespaceChangedQueuesOnlyTheSubjectsWithResourcesInThatCluster(t *testing.T) {
	// records naming Deployments in cluster-a and cluster-b; NamespaceChanged("cluster-b") → only cluster-b's subjects
}
func TestTheHubsOwnClusterTakesItsSpokesLabels(t *testing.T) { /* Spoke cluster-a {env: prod} → ClusterLabels(cluster-a) = {env: prod}; no Spoke → false */ }
It("keeps a cluster's namespace labels and discovery while its Spoke isn't Ready, and forgets them with the Spoke", func() {})
It("queues only the cluster's subjects when one of its Namespaces changes its labels", func() { /* NamespacesChanged sees cluster-b once per change */ })
It("after a restart, leaves the results of a cluster with no Ready Spoke as they are", func() {
	// a fresh Registry; Spoke cluster-b not Ready; a run of a namespace-matching playbook → cluster-b's results unchanged   (Review Focus 4)
})
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/controller/hub/clusters/ ./internal/controller/hub/ ./internal/engine/ ./internal/controller/hub/workers/ -v`
Expected: FAIL.

- [ ] **Step 3: Implement the registry, the watch, the discovery snapshot, the places and the engine change; delete `clusters.Local`, `clusters.Clusters` and the hub's own Namespace watch**

- [ ] **Step 4: Run the tests and the gate to see them pass, then check that no special path for the hub's own cluster is left**

Run: `make lint && make test && grep -rn 'own cluster\|Local{' internal/controller/hub`
Expected: PASS, and the grep finds no special path.

- [ ] **Step 5: Commit**

```bash
git add internal/controller/hub/ internal/engine/ internal/setup/setup.go
git commit -m "feat: judge each cluster by its last-known namespaces and discovery while it is out of reach"
```

### Task 11: The Spoke view of its collectors

**Files:**
- Create: `internal/controller/hub/config/spoke_view.go`
- Modify: `internal/controller/hub/config/spoke_controller.go`: summarise at each check, in the same status write
- Test: `internal/controller/hub/config/spoke_view_test.go`, `internal/controller/hub/config/spoke_controller_test.go`

**Interfaces:**
- Consumes: Task 1's status fields; the heartbeats of `LabelCluster=<spoke>`, of every role, from the manager's cache.
- Produces:

```go
// summarize returns the CollectorsAvailable condition, availableCollectors and collectors of a Spoke from its cluster's
// heartbeats, at now, given whether the Spoke is Ready.
func summarize(heartbeats []fleetv1alpha1.CollectorHeartbeat, ready bool, now time.Time) (metav1.Condition, string, []configv1alpha1.SpokeCollector)
```

| Case | Status | Reason | `availableCollectors` | Message |
|---|---|---|---|---|
| not Ready | Unknown | `Unknown` | `0/N` | `The hub can't reach the cluster, so it can't know its collectors; Ready says why.` |
| N = 0 | False | `None` | `0/0` | `The cluster runs no Collector.` |
| all available | True | `Available` | `N/N` | empty |
| some not | False | `Unavailable` | `k/N` | the unavailable ones by name, `; `-joined, each `<name>: no heartbeat for <whole minutes>m (grace <grace>), stream was <state of its oldest stream>`, cut by `configcontroller.Truncate` |

- A collector is available when `CollectorHeartbeat.Available(now) == StreamsAvailable`.
- `collectors` is sorted by name and holds at most 64. Each role's `available` is True when its `renewTime` plus the grace is after `now`.

- [ ] **Step 1: Write the failing tests**

```go
func TestSummarize(t *testing.T) {
	// table: two fresh → True Available "2/2"; workloads 19m old, grace 5m, Live → False Unavailable "1/2",
	//   message "workloads: no heartbeat for 19m (grace 5m), stream was Live"; not ready, 3 → Unknown "0/3"; none → None "0/0"
}
It("shows its cluster's collectors on a Spoke", func() { /* two heartbeats labelled cluster-b → status as the table says */ })
```

- [ ] **Step 2: Run them to see them fail**

Run: `go test ./internal/controller/hub/config/ -run 'TestSummarize|TestControllers' -v -ginkgo.focus "cluster's collectors"`
Expected: FAIL.

- [ ] **Step 3: Implement `summarize`, and write its result with the Spoke's other status in `record`**

- [ ] **Step 4: Run them to see them pass**

- [ ] **Step 5: Commit**

```bash
git add internal/controller/hub/config/
git commit -m "feat: show each cluster's collectors on its Spoke"
```

### Task 12: End to end on two kind clusters

**Files:**
- Modify:
  - `Makefile`:
    - the `e2e-cluster` macro from `git show 1619923:Makefile`, lines 139–153;
    - `KIND_REMOTE_CLUSTER ?= $(KIND_CLUSTER)-b` and `E2E_REMOTE_KUBECONFIG ?= $(LOCALBIN)/kind-e2e-b.kubeconfig`;
    - setup, test and cleanup of both clusters, the registry removed after both;
    - `-timeout 120m`;
  - `test/utils/utils.go`: `LoadImageToNamedKindCluster(name, cluster string) error`, from `git show 1619923:test/utils/utils.go`. The one-argument loader stays;
  - `test/e2e/e2e_suite_test.go`, and every spec that names a namespace, a Deployment, a pod label or a manager's token: `grep -rn 'vexplain-system\|controller-manager\|tokenOf' test/e2e`. `reports_test.go` scales the hub's manager down to stop the hub, which is now `vexplain-hub-controller-manager` in `vexplain-hub`;
  - `test/e2e/config/`: the hub's cluster, rendered on `config/default` with `clusterName` and the Spoke both `cluster-a`, and `--spoke-token-lifetime=20m` on the hub manager.
- Create:
  - `test/e2e/config-b/`: `config/spoke` plus `../offline`, an OperatorConfig patch to `clusterName: cluster-b`, `graceSeconds: 120` on `workloads`, and the e2e image tags;
  - `test/e2e/remote_test.go`.
- Reuse from `1619923` (`feat/phase6-remote-spokes`, already in `main`'s history) the harness of `remote_test.go`: its `BeforeAll` and `AfterAll`, the failure dump, `onSpoke`, `requireSpokeCluster`, and the credentials Secret built from `kind get kubeconfig --internal` with the token written to a file. Its specs use pre-V1 kinds; take only the harness.

**Interfaces:**
- Consumes: everything above.
- The suite's constants: `hubNamespace = "vexplain-hub"`, `spokeNamespace = "vexplain-system"`, `hubCluster = "cluster-a"`, `remoteCluster = "cluster-b"`.
- The hub's pods reach the remote cluster at `https://<KIND_REMOTE_CLUSTER>-control-plane:6443`, both clusters being on docker's `kind` network. Host-side clients use `E2E_REMOTE_KUBECONFIG` through `localcluster.ConnectTo`.
- **Tokens:**
  - the admin's token for cluster-b lives 10 minutes (`--duration=10m`), so the hub renews it into its own at 5 minutes;
  - the hub's own tokens live 20 minutes, so they outlast the pause scenario's five minutes with room to spare.

- [ ] **Step 1: Write the scenarios** (`Describe("Phase 6: remote spokes", Ordered)`)

```go
// BeforeAll: load the manager, API server and Spoke-role collector images into cluster-b; apply config/crd and config-b there;
//   on cluster-b `kubectl create token vexplain-hub -n vexplain-system --duration=10m` into a file; on the hub a Secret
//   cluster-b-credentials in vexplain-hub {server, ca.crt, token}; Spoke cluster-b {labels: {env: test}, credentialsSecretRef}.
It("reaches the hub's own cluster through the Spoke that the install declares", func() {
	// spoke cluster-a: Ready True Connected, spec.inCluster set; Secret spoke-cluster-a-token in vexplain-hub; COLLECTORS Available
})
It("copies a remote cluster's records into the hub, and writes its reports there", func() {
	// Deployment shop in team-a on cluster-b with the planted image → HubEvidence labelled cluster-b; a Result on cluster-b's
	// Deployment; `kubectl --kubeconfig <b> get rr -n team-a --field-selector scope.kind=Deployment,scope.name=shop` holds
	// the planted CVE's row, labelled app.kubernetes.io/managed-by: vexplain
})
It("matches the hub's own cluster by its Spoke's labels", func() {
	// label Spoke cluster-a env=hub; a Playbook with match.clusters env=hub → results on cluster-a's resources only
})
It("shows each cluster's collectors with kubectl get spokes -o wide", func() { /* AVAILABLE n/n for both; MESSAGE column present */ })
It("starts a remote cluster's set again when its token is renewed", func() {
	// within 7m: status.tokenExpirationTime moves; a SpokeEvidence change on cluster-b after it still reaches the hub
})
It("holds a remote cluster's findings open while its API server is down, and recovers once it is back", func() {
	// docker pause <b>-control-plane (DeferCleanup unpause) → Spoke Unreachable within 2m, COLLECTORS Unknown;
	// after the 120s grace, shop's Result isn't Pass and its message names cluster-b; its ResourceReport isn't rewritten meanwhile;
	// unpause → Ready True within 3m, and the Result is back to its outcome before the pause
})
It("deletes a Spoke's copies, heartbeats and reports with it", func() {
	// delete Spoke cluster-b → gone within 2m; no HubEvidence or CollectorHeartbeat labelled cluster-b; no managed rr on cluster-b
})
// AfterAll: delete the Spoke if left; `make undeploy DEPLOY_CONFIG=test/e2e/config-b KUBECONFIG=<b>`.
```

- [ ] **Step 2: Check that the suite builds and renders without a cluster**

Run: `go vet -tags=e2e ./test/e2e/ && bin/kustomize build test/e2e/config >/dev/null && bin/kustomize build test/e2e/config-b >/dev/null`
Expected: no output, exit 0.

- [ ] **Step 3: Run end to end, only when the owner asks**

Run: `make test-e2e`
Expected: every spec passes, the earlier phases' included. Afterwards both kind clusters, both kubeconfigs and the registry are gone.

- [ ] **Step 4: Commit**

```bash
git add Makefile test/
git commit -m "test: run remote spokes end to end on two kind clusters"
```

### Task 13: The docs

**Files:**
- Modify:
  - `AGENTS.md`: the layout, the roles, the commands and the "Older material" line;
  - `README.md`: the status;
  - `docs/design/data-plane.md` §10: phase 6 built;
  - `docs/design/remote-spokes.md`: the status line;
  - `docs/remote-spokes.md`, rewritten;
  - `config/samples/config_v1alpha1_spoke.yaml`, with both credential forms.
- Hand-over: append to `v1-remote-spokes-todo-additions.md` in the shared notes folder.

The docs say what is built, for human readers, with no private names.

- `AGENTS.md`:
  - the layout bullet: `workers`, `heartbeats.Writer`, `clusters.Registry`, and the copier and report builder per cluster;
  - the roles bullet: `manager-role` holds the `cluster` APIService only, `manager-hub` the `fleet` one; `hub-reader` is as data plane §8.3 lists; `hub-own-token` is in `config/rbac/own-token`;
  - `make test-e2e`'s two clusters and their variables;
  - every "until phase 6" text goes.
- `docs/remote-spokes.md`, the admins' guide:
  1. installing on one cluster: `config/default`, and naming the cluster with its two patches (`kubectl get spokes` shown);
  2. the namespaces: two by default; one shared, through the overlay that Task 4's `testdata/one-namespace` tests, and what that costs; two of the admin's own, by composing the parts with `config/components/own-cluster`;
  3. adding a cluster: `config/spoke` there, a one-hour token for `vexplain-hub`, the Secret `{server, ca.crt, token}` in the hub's namespace, and the Spoke;
  4. **private registries:** the hub's scanner pulls every cluster's images itself, so a remote cluster's private registry needs a login in the scanner's `adminPullSecrets` on the hub. The cluster's own pull secrets stay on it;
  5. a cluster out of reach: what stays, what goes stale, and `TokenExpired`;
  6. revoking (delete the ServiceAccount or its binding), renaming (apply again, delete the old Spoke), and uninstalling (Spokes first);
  7. a Spoke that won't go because the hub manager is gone: remove its finalizer with `kubectl patch spoke <name> --type=merge -p '{"metadata":{"finalizers":null}}'`;
  8. upgrading from before phase 6: uninstall, then install again, since a Collector's role is immutable and the old scanner defaulted to `Spoke`.

- [ ] **Step 1: Rewrite the docs**

- [ ] **Step 2: Check the links and the hygiene**

Run: `grep -rn 'until phase 6\|HubAndSpoke\|NameInUse\|OwnCluster\|clusters.Local' AGENTS.md README.md docs/ internal/ cmd/ config/`
Expected: no hits outside `docs/plans/` and history.

- [ ] **Step 3: Commit**

```bash
git add AGENTS.md README.md docs/ config/samples/
git commit -m "docs: describe remote spokes as built"
```

---

## Self-review

- **Spec coverage**, by the remote-spokes design's sections:

| Section | Tasks |
|---|---|
| §4, reaching a cluster | 6 |
| §5, the Spoke and its credential | 1, 7 |
| §6, the sets | 8, 9, 10 |
| §7, out of reach | 2, 8, 10, 12 |
| §8, collectors and heartbeats | 1, 3, 9, 11 |
| §9, reports | 8 |
| §10, installs and uninstall | 4, 5 |
| §13, testing and docs | 12, 13 |

  The builder's calls are settled above, and §10's naming by the owner's decision.
- **The brief's twelve items:**

| Item | Tasks |
|---|---|
| API | 1 |
| deployer | 3 |
| two Deployments and installs | 4, 5 |
| seam | 6 |
| in-cluster credential | 7 |
| workers | 8 |
| heartbeat writer | 9 |
| engine | 2, 10 |
| own-cluster paths | 7, 8, 9, 10 |
| undeploy | 4 |
| end to end | 12 |
| docs | 13 |

- **Names across tasks:**
  - `remote.Clients` with `Kube`, `Cluster` and `Discovery`;
  - `(*Collector).Role()`, `setup.Mode.Role()` and `CollectorReconciler.Role`;
  - `heartbeats.Options.Queue`;
  - `clusters.Registry` with `SetMapper`, `SetNamespaces`, `SetNamespace`, `DeleteNamespace`, `Forget`, `NamespaceLabels` and `Mappers`;
  - `(*Engine).NamespaceChanged(cluster)` and `(*Hub).NamespacesChanged(cluster)`;
  - `workers.Finalizer`;
  - `vexplain-hub-controller-manager`.
- **Order:** each task builds and passes `make test` on its own. Task 4 ships the installs while the code still takes every mode, and Task 5 then narrows the code. The end-to-end suite passes only from Task 12 on: Task 8 stops copying the hub's own cluster until its Spoke is Ready.
- **Reviewed** by a fresh reader against the code on 2026-12-11. Its findings are folded in, and the naming of the hub's own Spoke went to the owner. The owner approved the plan on 2026-12-11.
