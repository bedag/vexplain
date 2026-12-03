# V1 phase 4: rules, playbooks and the engine — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Judge the evidence that the hub API server holds: compile each Rule's CEL, compile each Playbook into a plan with kstatus conditions, and run each playbook once per subject in the hub controller, storing one fleet Result per playbook, subject, finding and resource, so that the role review and a mitigation in one workload show their outcomes on kind.

**Architecture:** Three packages without a Kubernetes client hold the semantics: `internal/rules` compiles and evaluates one Rule's CEL in Kubernetes' CEL environment; `internal/playbook` compiles a Playbook with its Rules into a plan and judges one subject's evidence into verdicts; `internal/engine` keeps the envelope of every record in the hub and what each run read, and makes each run behind interfaces for reading records, storing results and knowing clusters and namespaces. The Rule and Playbook controllers in `internal/controller/config` write kstatus conditions and hand each compiled plan to the engine. `internal/controller/hub` runs the engine in the manager's hub role: it watches fleet Evidence metadata-only, reads each record with Get, and stores fleet Results in the hub API server.

**Tech Stack:** Go 1.26.8; cel-go v0.29.2 through the CEL packages of `k8s.io/apiserver` v0.37.0 (`pkg/cel/environment`, `pkg/cel/common`, `pkg/cel/lazy`, `pkg/cel/openapi`, `pkg/apis/cel`); controller-runtime v0.24.1 (metadata-only informers, the fake client); client-go v0.37.0 workqueues; kstatus (`sigs.k8s.io/cli-utils`); testify, Ginkgo/Gomega, envtest; kind.

**Spec:** docs/design/data-plane.md (sections 3–6, 9, 10 phase 4, 11), docs/design/architecture.md (sections 4, 5 and 9), docs/decisions/0004–0009, 0012 and 0014, as the commit before this plan amended them with the controller's rulings (sections 3, 4.1–4.3, 5, 6.3, 6.4; decisions 0008 and 0014); the controller's scope for phase 4; phase 1's carry-forwards. Builds on phase 2's plan (docs/plans/2026-11-28-v1-phase2-apiservers.md), whose Interfaces blocks are the contract.

## Scope and seams

The controller's rulings for phase 4, and what each seam does until its phase builds it:

- Phase 4 builds sections 3–5 and steps 1–5 of a run (6.2), with 6.1, 6.3, 6.4 and 6.5 as far as they concern results, and the controllers and kstatus conditions of Rule and Playbook.
- **Phase 5's contract is the fleet Result.** Step 6 and section 7 are phase 5's. A report builder reads results alone, with no hook in the engine: every result carries `fleet.vexplain.bedag.ch/resource`, one value for all results of a resource, and holds what a report's row needs; a run writes its results together at its end, creations and updates before deletions.
- **Phase 6's seams:** section 6.6; the spokes' Namespace labels, without which a playbook with `match.namespaces` covers no namespaced resource, each waiting as section 4.1 says; and the spokes' kinds, so that "the kinds it names exist" asks the hub cluster's discovery meanwhile.
- **Phase 3's seams.** A key with no record leaves the input missing; the run's read set holds the lookup, so the record's arrival runs the subject again, whoever delivers it. A collector's own source changing queues nothing; what it delivers again queues as any change.
- **Producers.** Phase 1's Collector status lists produced types, but neither their subject kinds nor their schemas, and no collector runs in the end-to-end suite. The engine depends on `playbook.Catalog`; phase 4's stand-in derives it from the records in the hub: a type is produced once the hub holds a record of it, its subject kind is its records', it has no schema, so rules read it untyped, and its maximum age is 0. The collector API implements `Catalog`, through `hub.Options.Catalog`, without touching the engine. The owner may choose another source later; nothing here waits on it.
- The engine watches Evidence metadata-only and reads each record with Get.
- **Carry-forwards.** Inputs bind in list order: a key reads the finding and only the inputs listed before it, as a ValidatingAdmissionPolicy's variables read only those before them, though both lists are `listType=map`. A playbook names each report kind once (CEL). An absent `minCoveragePercent` is 100.
- **The controller's rulings,** written into the design by the commit before this plan: a rule towards Fail or Warn whose input is missing or stale holds the finding open, so that missing evidence never moves an outcome towards pass, and the first later rule that settles ends the walk (Task 4); `key` and `keys` read the finding (Task 2); a failing note turns the finding to error; `match.namespaces` never leaves out a cluster-scoped resource (Task 3); the coverage defaults and the required `each` list (Task 5); a playbook that isn't Ready gives one error per resource (Task 4). The split of hub and spoke into separate Deployments is phase 6's.
- Nothing in phase 4 calls a model.

## Packages and their contracts

| Package | Responsibility | Contract |
|---|---|---|
| `internal/rules` | one Rule's CEL | `Compile(spec, Declarations)`, `Rule.Keys`, `Rule.Evaluate`; no Kubernetes client |
| `internal/playbook` | a Playbook's semantics | `Compile(playbook, rules, Catalog, Kinds)`, `Plan.ResourcesOf`, `Plan.Judge` over an `Evidence` accessor; no Kubernetes client |
| `internal/playbook/playbooktest` | what the tests of four packages share | the design's role review and `cves`, a settable `Catalog`, `Kinds`, `Places`, an `Evidence`; only tests import it |
| `internal/engine` | which runs to make, and each run | an index of envelopes and read sets; `Engine.Run` over `Bodies`, `Results`, `Places`, `Catalog`; no Kubernetes client |
| `internal/controller/config` | Rule and Playbook status | thin reconcilers: compile, write kstatus conditions, hand each plan to a `PlanSink` |
| `internal/controller/hub` | the engine in the hub controller | a leader-elected runnable: waits for the hub API server, watches Evidence metadata-only, reads with Get, writes Results |

```mermaid
flowchart LR
  PC[Playbook controller] -->|plan| E[internal/engine]
  E -->|types changed| PC
  EV[(fleet Evidence)] -->|metadata watch, Get| H[internal/controller/hub]
  H -->|Put, Delete| E
  E -->|keys| H
  H -->|Run| E
  E -->|Replace| R[(fleet Results)]
```

## Global Constraints

- Gate before every commit: `make manifests generate && make proto-check && make lint && make test && make test-postgres`.
- Focused runs: once `make setup-envtest kustomize` has run, `go test ./<pkg>/ -run … -v` works.
- Branch `feat/v1-phase4-engine`, cut from the branch that holds phase 2 and this plan; never `main`, never pushed by the implementer.
- Commits: Conventional Commits, staged by path, no AI attribution and no `Co-authored-by`.
- Tests that need a cluster run on kind with `bin/kind-e2e.kubeconfig` (`make test-e2e`); never another cluster. No test calls a model.
- Tests write Evidence with Create and Update, never server-side apply: it keeps no managed fields.
- Evidence and results go only through the hub API server. The manager watches Evidence as `metav1.PartialObjectMetadata`, and reads records and results through `mgr.GetAPIReader()`: no fleet object enters its cache whole.
- `internal/rules`, `internal/playbook` and `internal/engine` import no Kubernetes client (depguard `the-engine-holds-no-kubernetes-client`). Hub code never imports spoke code.
- CEL: `environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())`, its `StoredExpressions` environment; vexplain adds no function. The cost limit of one expression is 1000000 (`k8s.io/apiserver/pkg/apis/cel.PerCallLimit`).
- Limits: at most 256 combinations of records per evaluation of a rule; messages, property values and finding values are cut to 1024 characters, the last three `...`. A Result takes at most 512 properties and 8 finding fields, keys of at most 63 characters and values of at most 1024 (Task 1).
- The design, as amended by the commit before this plan: an absent `minCoveragePercent` is 100; a findings record without `coveragePercent` counts as 0; a rule towards Fail or Warn that can't run holds the finding open; `key` and `keys` read the finding.
- Text that the engine writes into a Result, from rules over evidence, goes through `text.Printable` (`internal/text`) and is cut with `text.CutChars`.
- Results: name `<playbook>-<the first 40 hex digits of the SHA-256 of {"subject": …, "finding": …, "resource": …}>`, the JSON of the two `ObjectRef`s and the finding's map, the finding left out when absent; labels `fleet.vexplain.bedag.ch/playbook`, `/subject`, `/resource`; one ownerReference, to the Playbook. Playbook and Rule names are DNS-1123 labels of at most 63 characters (phase 1's CEL on `metadata.name`), so a playbook's name is a label value and a result's name, at most 104 characters, a DNS subdomain.
- The engine logs names, keys and errors, never a record's data.
- Fixtures use neutral names: `cluster-a`, `cluster-b`, `team-a`, `shop`, `shop-canary`, `admin`, `example.com`; evidence types `example.<name>.v1alpha1`; the image `sha256:aa11`.
- Go comments state their reason and cite no decision number (`make lint`).

## Review Focus

The inputs most likely to bite that the scope's own tests don't reach. Each has its test in the task named.

1. **A record that the engine hasn't loaded yet when it starts:** a run over a partial index shows as warn a finding that a rule fails on that record, or drops a resource whose record names it. No run starts before the index holds every record of the first list. Task 7, `TestARunBeforeTheIndexIsLoadedWritesNothing`; Task 10, `TestNoRunStartsBeforeTheEvidenceIsLoaded`.
2. **A findings entry without one of its key fields, or data without the list that `each` names:** never a silent clean. The subject's own result is error and names the entry and the field; an empty list is 0 findings. Task 5, `TestAnEntryWithoutItsKeyIsAnErrorNeverASilentPass`.
3. **A message or a property value longer than a Result takes,** as a message built from evidence text: the API server would refuse the result, and the run retry for ever. Both are cut to 1024 characters. Task 7, `TestWhatTheAPITakesIsCut`; Task 9, `TestTheServerAcceptsWhatTheEngineWrites`.
4. **A hub API server that isn't available yet when the manager starts,** as on a fresh install, where the manager issues the server's certificate: the manager must not exit. The engine waits and starts once the server answers. Task 10, `TestTheEngineWaitsForTheHubAPIServer`; Task 11, the suite's `AfterSuite` (`requireNoRestarts` of the manager and both API servers, after every spec).
5. **A run over unchanged evidence, as after every restart:** rewriting every result would churn the store and every watcher. Nothing is written, and each result keeps its time. Task 9, `TestReplaceWritesNothingForUnchangedResults`.

---

### Task 1: The contracts in the API

**Files:**
- Modify: `api/config/v1alpha1/playbook_types.go`, `api/config/v1alpha1/rule_types.go`, `api/config/v1alpha1/common_types.go`, `api/fleet/v1alpha1/evidence_types.go` (`LabelValue`, beside `ObjectRef`), `api/fleet/v1alpha1/result_types.go`, `api/fleet/v1alpha1/types_test.go`, `api/cluster/v1alpha1/report_types.go`, `internal/apiserver/fleet/kinds.go`, `internal/apiserver/fleet/kinds_test.go`, `internal/apiserver/openapi/openapi_test.go`, `internal/controller/config/playbook_api_test.go`, `.golangci.yml`
- Generated: `api/config/v1alpha1/zz_generated.deepcopy.go`, `config/crd/bases/config.vexplain.bedag.ch_playbooks.yaml`, `config/crd/bases/config.vexplain.bedag.ch_rules.yaml`, `internal/apiserver/openapi/zz_generated.openapi.go`
- Test: `api/fleet/v1alpha1/types_test.go`, `internal/apiserver/fleet/kinds_test.go`, `internal/apiserver/openapi/openapi_test.go`, `internal/controller/config/playbook_api_test.go`

**Interfaces:**
- Consumes: phase 1's types.
- Produces, in `api/config/v1alpha1`:

```go
// PlaybookSpec.Report gains: +kubebuilder:validation:XValidation:rule="self.all(x, self.exists_one(y, y.kind == x.kind && (has(y.group) ? y.group : '') == (has(x.group) ? x.group : '')))",message="a playbook names each report kind once"
// PlaybookFindings.MinCoveragePercent's doc gains: "Absent, it is 100: the subject reads as checked only when its findings source covers all of it."
type PlaybookStatus struct {
	// conditions, observedGeneration as they are
	// unfedRules are the rules that no installed collector feeds: a type of their inputs has no producer, so they never
	// settle a finding. The playbook stays Ready.
	UnfedRules []string `json:"unfedRules,omitempty"` // +optional, +listType=set, ≤32, items 1–63, ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$
}
// The reasons of a Playbook's Ready that isn't True; True has ReasonValid. Invalid serves a bad selector or findings line.
const (
	ReasonRuleNotFound        = "RuleNotFound"
	ReasonRuleInvalid         = "RuleInvalid"
	ReasonKindNotFound        = "KindNotFound"
	ReasonFindingsNotProduced = "FindingsNotProduced"
)
```

  In `api/fleet/v1alpha1`:

```go
// The labels of every Result, by which a reader lists the results of a playbook, a subject or a resource.
const (
	LabelPlaybook = "fleet.vexplain.bedag.ch/playbook" // the playbook's name
	LabelSubject  = "fleet.vexplain.bedag.ch/subject"  // the subject's LabelValue
	LabelResource = "fleet.vexplain.bedag.ch/resource" // the resource's LabelValue
)
// LabelValue is the value of LabelSubject and LabelResource for r: the first 40 hex digits of the SHA-256 of r's JSON.
func (r ObjectRef) LabelValue() string
// Result.Properties gains +k8s:validation:maxProperties=512 and +k8s:validation:additionalProperties:maxLength=1024;
// Result.Finding gains +k8s:validation:maxProperties=8 and +k8s:validation:additionalProperties:maxLength=1024.
```

  The bounds are what the engine writes: 32 rules of 16 properties, 8 fields of a findings key, values cut at 1024 characters. openapi-gen writes `maxProperties` and the values' `maxLength` (the latter in an `allOf`, as it writes nested markers), and no `propertyNames`, so the keys' bound of 63 characters, the Rule's and the Playbook's own, is an invariant of the hub's Result in `internal/apiserver/fleet/kinds.go`: a key of `properties` or `finding` above 63 characters is `field.TooLong`.

  The docs of `RuleInput.Key` and `.Keys` say that their CEL reads the finding, when the playbook has a findings line, and the inputs bound before this one. The comment in `.golangci.yml` that names phase 2's bounds test names its new name.

  Docs, the contract that phase 5 reads: `OutcomeWarn` and the cluster group's `ResultWarn` each say in one sentence that warn is open, for the triage plane, not settled; `Outcome` is what a playbook decided. `Result` says: one per playbook, subject, finding and resource; its name; its three labels; one ownerReference, to its Playbook, so that it goes with it; `time` is when it last changed, since a run that changes nothing writes nothing.

- [ ] **Step 1: Write the failing tests**

`api/fleet/v1alpha1/types_test.go`, `TestLabelValueIsAStableDigestOfTheRef`:
- `{cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}` gives `00cbd79fcd9f0b70a5d3c88fe7726eb6dbe0af10`;
- `{group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11"}` gives `5284d4bcb9029d3664c1c7977a51496609b8725a`;
- the first with `cluster: cluster-b` gives another value; each value passes `validation.IsValidLabelValue`.

`internal/apiserver/fleet/kinds_test.go`, `TestAResultTakesWhatTheEngineWritesAndNoMore`, through `registry.Validate`: phase 1's result with 512 properties and 8 finding fields, each value of 1024 characters, passes; a 513th property is TooMany and a ninth finding field TooMany; a value of 1025 characters is TooLong; a key of 64 characters is TooLong at `properties` or `finding`. The test pins no form of a map key in the path.

`internal/apiserver/openapi/openapi_test.go`: `TestEveryStringAndListOfTheGroupsHasABound` becomes `TestEveryStringListAndMapOfTheGroupsHasABound`: a property of type `object` with `additionalProperties` needs `MaxProperties`, and its values' `MaxLength`, in `additionalProperties` or in an `allOf` entry's. The one exception is the cluster group's `ReportResult.properties`, with the reason that the report builder bounds a row itself.

`playbook_api_test.go`:
- `It("refuses a playbook that names a report kind twice")`: `{group: rbac.authorization.k8s.io, kind: Role}` twice gives `refusedWith("a playbook names each report kind once")`.
- `It("accepts one kind in two groups")`: `{group: apps, kind: Deployment}` and `{group: example.com, kind: Deployment}` are created.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./api/fleet/... ./internal/apiserver/fleet/ ./internal/apiserver/openapi/ -v`
Expected: FAIL: the build finds no `LabelValue`; once it does, the map bounds are missing.

- [ ] **Step 3: Write the types, the markers, the invariant, the rule and the docs**

As above; `make manifests generate`.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests generate && go test ./api/... ./internal/apiserver/... -v && go test ./internal/controller/config/ -run TestControllers -ginkgo.focus='Playbook API' -v`
Expected: PASS, phase 1's Playbook API specs and phase 2's strategy tests included.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add api/config api/fleet api/cluster config/crd/bases internal/apiserver/openapi internal/apiserver/fleet internal/controller/config/playbook_api_test.go .golangci.yml
git commit -m "feat: state what the engine writes into the API"
```

---

### Task 2: One rule's CEL

`internal/rules` compiles a Rule and evaluates it over values that it is given. It knows no playbook, no evidence store and no Kubernetes client.

**Files:**
- Create: `internal/rules/rules.go`, `internal/rules/env.go`, `internal/rules/rules_test.go`
- Modify: `.golangci.yml`, `go.mod`, `go.sum`
- Test: `internal/rules/rules_test.go`

**Interfaces:**
- Consumes: `configv1alpha1.RuleSpec`.
- Produces:

```go
package rules // internal/rules

// CostLimit is the most that one evaluation of an expression may cost: the Kubernetes environment's per-call limit.
const CostLimit = celconfig.PerCallLimit // 1000000
// ErrCostLimit is wrapped by the error of an evaluation that CostLimit stopped.
var ErrCostLimit = errors.New("an expression hit the cost limit")

// Declarations are what a rule's expressions may name besides its inputs, meta and variables.
type Declarations struct {
	Schemas       map[string]common.Schema // the schema of each input's data, by input name; without one, untyped
	Finding       bool                     // declares finding, for a playbook with a findings line
	FindingSchema common.Schema            // types finding; nil: untyped
}
// Value is what an input binds in one evaluation: one record, or the records of a keys input.
type Value struct {
	Data any            // the record's data, decoded from JSON
	Meta map[string]any // its envelope: source, time (a time.Time), coveragePercent (absent when unset), subject, resources;
	                    // a ref is a map of cluster, group, kind, namespace and name, without the empty ones
	List []Value        // a keys input: one record per key, in the keys' order; Data and Meta are unset
}
type Evaluation struct {
	Held       bool
	Message    string            // when held and the rule has a messageExpression
	Properties map[string]string // when held
}
type Rule struct{ /* … */ }
func Compile(spec configv1alpha1.RuleSpec, decls Declarations) (*Rule, error)
// Keys returns the key, or the keys, that the input names, over the finding and the inputs bound before it.
func (r *Rule) Keys(ctx context.Context, input string, finding any, bound map[string]Value) ([]string, error)
// Evaluate evaluates the condition, and, when it holds, the message and the properties. finding is nil without one.
func (r *Rule) Evaluate(ctx context.Context, finding any, bound map[string]Value) (Evaluation, error)
```

What the CEL sees, and how:
- Each input by its name, as its data; `meta.<input>` as its envelope, typed by a fixed schema: `source` string, `time` timestamp, `coveragePercent` integer, `subject` and `resources[]` objects of five strings. A keys input is a list, and so is its `meta`.
- `finding` when `Finding` is set; `variables.<name>` as in a ValidatingAdmissionPolicy: in list order, each sees the inputs, `meta`, `finding` and the variables before it, evaluated only when read and at most once per evaluation (`k8s.io/apiserver/pkg/cel/lazy`).
- A key or keys sees `finding`, when `Finding` is set, and the inputs listed before its input with their `meta`; nothing else. A key gives a string, keys a list of strings.
- An input with a schema is typed by `common.SchemaDeclType` and bound by `common.UnstructuredToVal`; one without is `dyn`.
- The condition gives a bool, the message and every property a string; `dyn` passes the check and is checked when it runs.
- Errors start with the field: `spec.condition`, `spec.messageExpression`, `spec.inputs[<name>].key` or `.keys`, `spec.variables[<name>].expression`, `spec.properties[<key>].valueExpression`. A type that doesn't fit reads `<field>: gives <type>, not <type>`.

- [ ] **Step 1: Write the failing tests**

`rules_test.go`; data are `map[string]any` as JSON decodes them:
- `TestCompileAcceptsTheDesignsRules`: `package-removed`, `exposed-to-internet` and `read-only` of data-plane section 3 compile with `Declarations{Finding: true}`.
- `TestCompileRefusesWhatCannotRun`, a table of one change each, with the error's parts:

| change | error holds |
|---|---|
| condition `missing == 1` | `spec.condition`, `undeclared reference to 'missing'` |
| condition `'yes'` | `spec.condition: gives string, not bool` |
| messageExpression `1` | `spec.messageExpression: gives int, not string` |
| property `urgency` `true` | `spec.properties[urgency].valueExpression: gives bool, not string` |
| variable `a` reads `variables.b`, listed before `b` | `spec.variables[a].expression`, `undefined field 'b'` |
| input `answers` with keys `hosts.items`, `hosts` listed after it | `spec.inputs[answers].keys`, `undeclared reference to 'hosts'` |
| input `answers` with key `finding.id`, without `Finding` | `spec.inputs[answers].key`, `undeclared reference to 'finding'` |
| input `answers` with key `variables.host` | `spec.inputs[answers].key`, `undeclared reference to 'variables'` |
| key `1` | `spec.inputs[answers].key: gives int, not string` |
| keys `'a'` | `spec.inputs[answers].keys: gives string, not list(string)` |
| condition `finding.id == 'x'` without `Finding` | `undeclared reference to 'finding'` |
| `exposure` typed `{external: {exposed: boolean}}`, condition `exposure.external.exposd` | `undefined field 'exposd'` |
| condition `meta.exposure.sourc == 'x'` | `undefined field 'sourc'` |
| condition `vexplain.compare('1', '2')` | `undeclared reference` |

- `TestTheKubernetesLibrariesAreThere`: each of `isCIDR('10.0.0.0/8')`, `url('https://shop.example.com/a').getHost() == 'shop.example.com'`, `quantity('1Gi').isGreaterThan(quantity('1Mi'))`, `ip('10.0.0.1').family() == 4`, `'v1.2.3'.matches('^v[0-9]')`, `['a', 'b'].isSorted()`, `'a,b'.split(',').size() == 2` compiles and holds.
- `TestEvaluate`: `read-only` over `{rules: [{verbs: [get, list]}]}` holds, with the message `only get, list and watch`; over `{rules: [{verbs: ['*']}]}` it doesn't, and a property `string(role.missing)` isn't evaluated: no error.
- `TestARecordWithoutTheFieldFailsTheRule`: an untyped `role.noSuchField == 'x'` gives an error holding `no such key: noSuchField`, not an evaluation that doesn't hold.
- `TestVariablesAreEvaluatedOnlyWhenRead`: a variable `broken: role.noSuchField` with the condition `true` holds without error; with `variables.broken == 'x'` it is an error.
- `TestTheCostLimitStopsAnExpression`: over `{items: [0 … 999]}`, `role.items.all(a, role.items.all(b, role.items.all(c, a + b + c >= 0)))` gives an error that `errors.Is` `ErrCostLimit`.
- `TestKeysReadTheFindingAndTheInputsBefore`: inputs `exposure` and `answers`; with `exposure` bound to `{hosts: [a.example, b.example]}`, keys `exposure.hosts` give `[a.example b.example]`, and key `exposure.hosts[0]` gives `[a.example]`; with `Finding` set, an input `exploitation` with key `finding.vulnerabilityID` gives `[CVE-2026-1111]` for the finding `{vulnerabilityID: CVE-2026-1111}`.
- `TestMetaHoldsTheEnvelope`: with `source: grants`, `time: 2026-11-27T10:00:00Z`, `coveragePercent: 100` and the subject `{cluster: cluster-a, group: rbac.authorization.k8s.io, kind: Role, namespace: team-a, name: admin}`, `meta.role.source == 'grants' && meta.role.coveragePercent == 100 && meta.role.subject.kind == 'Role' && meta.role.time < timestamp('2027-01-01T00:00:00Z')` holds; without `coveragePercent`, `has(meta.role.coveragePercent)` is false.
- `TestAKeysInputIsAList`: `answers` bound to a list of `{internet: false}` and `{internet: true}`: `answers.exists(a, a.internet)` holds, and `meta.answers[1].source` reads the second envelope.
- `TestFindingIsTheEntry`: `package-removed` with `finding` `{packageName: openssl}` and `contents` `{removedPackages: [openssl]}` holds, with the message `the vulnerable package openssl is removed in a later layer` and the properties `vex.status: not_affected`, `vex.justification: component_not_present`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/rules/ -v`
Expected: FAIL: the build finds no `rules.Compile`.

- [ ] **Step 3: Write the package and the depguard rule**

- `env.go`: the environment and the `meta` schema; `rules.go`: the rest. A cost-limit error is cel-go's `interpreter.EvalCancelledError` with `Cause` `interpreter.CostLimitExceeded`.
- `.golangci.yml`, a depguard rule under a comment that the engine reaches Kubernetes only through its interfaces, and evidence and results only through the API servers:

```yaml
the-engine-holds-no-kubernetes-client:
  files: ["**/internal/rules/**", "**/internal/playbook/**", "**/internal/engine/**"]
  deny:
    - {pkg: sigs.k8s.io/controller-runtime, desc: the engine reaches Kubernetes only through its interfaces}
    - {pkg: k8s.io/client-go, desc: the engine reaches Kubernetes only through its interfaces}
    - {pkg: github.com/bedag/vexplain/internal/controller, desc: controllers call the engine, never the reverse}
    - {pkg: github.com/bedag/vexplain/internal/apiserver, desc: evidence and results go only through the API servers}
```

- `go mod tidy` makes `github.com/google/cel-go` a direct requirement.

- [ ] **Step 4: Run them and see them pass, and check the rule**

Run: `go test ./internal/rules/ -v && make lint`
Expected: PASS. Then add `import _ "sigs.k8s.io/controller-runtime/pkg/client"` to `rules.go`, run `make lint`, see depguard name it, and remove it.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/rules .golangci.yml go.mod go.sum
git commit -m "feat: compile and evaluate a rule's CEL"
```

---

### Task 3: A playbook compiled into a plan

**Files:**
- Create: `internal/playbook/types.go`, `internal/playbook/compile.go`, `internal/playbook/compile_test.go`, `internal/playbook/playbooktest/playbooktest.go`
- Test: `internal/playbook/compile_test.go`

**Interfaces:**
- Consumes: Task 1's reasons; Task 2's `rules.Compile` and `Declarations`.
- Produces; Tasks 4 and 5 use the types below `Plan` too, and Tasks 4 to 8 and 10 the package `playbooktest`:

```go
package playbook // internal/playbook

// Ref names a subject or a resource as the hub does; it is comparable, and empty strings are absent fields.
type Ref struct{ Cluster, Group, Kind, Namespace, Name string }
func RefOf(r fleetv1alpha1.ObjectRef) Ref
func (r Ref) ObjectRef() fleetv1alpha1.ObjectRef
func (r Ref) GroupKind() schema.GroupKind

type Type struct {
	Subject schema.GroupKind // the kind its records are about
	Schema  common.Schema    // nil: read untyped
}
// Catalog is what the collectors declare.
type Catalog interface {
	Synced() bool                                     // false until it can answer for every type
	Type(evidenceType string) (Type, bool)            // false: nothing produces it
	Introduced(gk schema.GroupKind) bool              // a collector introduces the kind
	MaxAge(evidenceType, source string) time.Duration // 0: a record stays current until it is replaced
}
// Kinds says whether a kind is one that the cluster's API serves.
type Kinds interface{ Kubernetes(gk schema.GroupKind) (bool, error) }
// Places knows the labels of clusters and namespaces; false: not known yet.
type Places interface {
	ClusterLabels(cluster string) (labels.Set, bool)
	NamespaceLabels(cluster, namespace string) (labels.Set, bool)
}
type Readiness struct {
	Ready   bool
	Reason  string   // configv1alpha1.Reason…
	Message string
	Unfed   []string // sorted rule names
}

type Plan struct{ /* … */ }
// Compile compiles pb with the rules it names, found in byName. Its error is only Kinds'.
func Compile(pb *configv1alpha1.Playbook, byName map[string]*configv1alpha1.Rule, catalog Catalog, kinds Kinds) (*Plan, error)
func (p *Plan) Name() string
func (p *Plan) Owner() metav1.OwnerReference // the Playbook: config.vexplain.bedag.ch/v1alpha1, Playbook, name, uid
func (p *Plan) Subject() schema.GroupKind
func (p *Plan) Readiness() Readiness
func (p *Plan) Order() []string        // the rules, in the order they run
func (p *Plan) Reads() []string        // the types of the inputs and the findings line, sorted
func (p *Plan) MatchesClusters() bool  // match.clusters is set
// ResourcesOf returns the resources that subject is reported on: those of its records' resources, and the subject
// itself, that are of a report kind, name a cluster and are within match; sorted, each once. A plan that isn't Ready
// because of its match ignores it, so that no resource falls silent.
func (p *Plan) ResourcesOf(subject Ref, records []Record, places Places) []Ref

// Record is one evidence record, as the judgement reads it.
type Record struct {
	Name, Source, ResourceVersion string
	Cluster         string // the cluster that the record came from; "" for what the hub produces
	Time            time.Time
	CoveragePercent *int32
	Subject         Ref
	Resources       []Ref
	Data            any // decoded JSON; nil where only the envelope is held
}
// Evidence gives a judgement the records it asks for.
type Evidence interface {
	About(ctx context.Context, evidenceType string, about Ref) ([]Record, error)                      // records about exactly about
	Keyed(ctx context.Context, evidenceType string, kind schema.GroupKind, name string) ([]Record, error) // records about name, in any cluster or namespace
}
type Input struct {
	Subject   Ref
	Resources []Ref // ResourcesOf's
	Evidence  Evidence
	Now       time.Time
	MaxAge    func(evidenceType, source string) time.Duration
}
type Verdict struct {
	Finding    map[string]string // the findings key's fields; nil for the subject's own result and the subject as its one finding
	Resource   Ref
	Outcome    fleetv1alpha1.Outcome
	Rule       string // "" when no rule decided
	Message    string
	Properties map[string]string
}
type Judgement struct {
	Verdicts   []Verdict // sorted by the finding's JSON, then the resource
	NextExpiry time.Time // the earliest time a record it read stops being current; zero: none
}
```

How a plan compiles:
- **Order:** by priority, higher first, a stable sort over the list.
- **Each input's binding,** by its type's subject kind in `catalog`: the playbook's subject kind binds the subject's records; a report kind the resource's; core `Namespace` the resource's namespace's; any other kind needs `key` or `keys`. A key on one of the first three, or none on the last, keeps the rule from compiling. A type that the catalog doesn't know leaves its rule unfed.
- **Each rule** compiles with `Declarations` from the catalog's schemas, `Finding` set by the findings line, and `FindingSchema` the items of `each` in the findings type's schema.
- **A rule runs once per finding** when every input binds the subject's records; else once per finding and resource.
- **Readiness,** the first that applies, each with Stalled in the controller:

| reason | message |
|---|---|
| `KindNotFound` | `the subject kind <kind> is neither a Kubernetes kind nor one that a collector introduces`; `the report kind <kind> is not a Kubernetes kind` |
| `Invalid` | `spec.match.namespaces: <the selector's error>`; `spec.findings.type: <type> is about <kind>, not the subject kind <kind>`; with a schema, `spec.findings.each: <each> is not a list in the schema of <type>` and `spec.findings.key: <field> is not a field of an entry of <each>` |
| `RuleNotFound` | `the Rule <name> doesn't exist` |
| `RuleInvalid` | `the rule <name> doesn't compile: <error>`; a binding error reads `spec.inputs[<name>].key: its type <type> is about <kind>, whose record follows from the subject, so it takes no key` or `spec.inputs[<name>]: its type <type> is about <kind>, so it needs key or keys` |
| `FindingsNotProduced` | `nothing produces the findings type <type>` |
| `Valid` (Ready) | `The playbook is ready to run.` |

  A kind reads `<group>/<Kind>`, or `<Kind>` in the core group.
- **match:** a cluster is covered when `match.clusters` is absent, or its labels are known and selected. A namespaced resource is covered when `match.namespaces` is absent, or its namespace's labels are known and selected. A cluster-scoped resource is never left out by `match.namespaces`, as an admission webhook's `namespaceSelector` never skips one; a Namespace is matched on its own labels.

`playbooktest`, a package that only tests import, as `storetest` and `apitest` are, holds what the tests of Tasks 3 to 8 and 10 share: a settable `Catalog` that knows `example.grants.v1alpha1` and `example.attest.v1alpha1` (Role), `example.presence.v1alpha1` and `example.vulnerable-packages.v1alpha1` (Image), `example.workload-config.v1alpha1` (apps/Deployment), `example.namespace-policy.v1alpha1` (Namespace), `example.host-answers.v1alpha1` (example.com/Host) and `example.known-exploited.v1alpha1` (example.com/Vulnerability); `Kinds` that know Role, Deployment, ClusterRole and Namespace; `Places` from maps; an `Evidence` over a slice of records that counts its calls; and, as Playbook and Rule objects, the design's role review (`platform-default` reading `role.platformDefault`, Skip; `read-only`) and a `cves` playbook with the subject Image, the report kind Deployment and the findings line of section 4. Grants data has the shape `{platformDefault: <bool>, rules: [{verbs: [...], resources: [...]}]}`, every field present. It falls under the depguard rule of the engine's packages.

- [ ] **Step 1: Write the failing tests**

`compile_test.go`:
- `TestRulesRunInPriorityOrder`: rules `a`, `b` (10), `c` (20), `d`, `e` (10) give `Order()` `c b e a d`.
- `TestReadiness`, a table of one change each, with `Ready`, `Reason` and a part of `Message`: the role review as the design has it (Valid); `read-only` missing; `read-only` reading `finding` in the role review (RuleInvalid, `spec.condition`); the subject `example.com/Unknown`; the report kind `vexplain.bedag.ch/Image`; `cves` whose findings type nothing produces; `cves` whose findings type is about apps/Deployment; `match.namespaces` with the operator `Near`; an input with a key whose type is about Role; an input about `example.com/Host` without key or keys; a missing rule and an unknown subject kind together (KindNotFound). A Kinds that fails makes `Compile` return its error.
- `TestUnfedRulesAreListedAndThePlaybookStaysReady`: `read-only` reading `example.unknown.v1alpha1` gives Ready, Valid, `Unfed` `[read-only]`.
- `TestSchemasTypeTheInputsAndTheFinding`: with a schema of grants `{rules: [{verbs: [string]}]}`, `role.rulez.size() > 0` is RuleInvalid with `undefined field 'rulez'`; with a findings schema `{vulnerabilities: [{vulnerabilityID: string, packageID: string}]}`, `finding.packageNmae` is RuleInvalid; `each` naming a string property, and a key field `severity` that the entry lacks, are Invalid.
- `TestReadsNamesTheTypesItReads`.
- `TestResourcesOfFollowTheRecordsAndMatch`, a table: a presence record of the image names `shop`, `shop-canary` and a Pod of `cluster-a`, a second record names `shop` again: `[shop shop-canary]`; a Role subject of a report kind: itself; a resource without a cluster: left out; `match.clusters` `{env: prod}` with `cluster-a` `{env: prod}`, `{env: dev}`, unknown; `match.namespaces` `{scan: enabled}` with `team-a` known and selected, unknown; a ClusterRole under `match.namespaces`: covered; a Namespace `team-a`: by its own labels; a plan that isn't Ready because its `match.namespaces` doesn't parse: every resource of a report kind with a cluster, `match` ignored.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/playbook/ -v`
Expected: FAIL: the build finds no `playbook.Compile`.

- [ ] **Step 3: Write the types and the compiler**

As above. `Judge` is Task 4's: until then it is absent.

- [ ] **Step 4: Run them and see them pass**

Run: `go test ./internal/playbook/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/playbook
git commit -m "feat: compile a playbook with its rules into a plan"
```

---

### Task 4: The judgement of one subject

`Plan.Judge` evaluates the rules for each finding on each resource. This task brings it for the subject as its one finding; Task 5 adds the findings line, and until then a Ready plan with one gives no verdict.

**Files:**
- Create: `internal/playbook/judge.go`, `internal/playbook/judge_test.go`
- Test: `internal/playbook/judge_test.go`

**Interfaces:**
- Consumes: Task 3's types; Task 2's `Rule.Keys`, `Rule.Evaluate`, `ErrCostLimit`.
- Produces: `func (p *Plan) Judge(ctx context.Context, in Input) (Judgement, error)`, whose error is only `in.Evidence`'s; `const MaxCombinations = 256`.

How a judgement runs:
- **Binding.** The subject's records: `About(type, subject)`; a resource's: `About(type, resource)`; a namespace's: `About(type, {cluster, "", "Namespace", "", namespace})`, missing for a cluster-scoped resource; a key's: `Keyed(type, kind, key)`, the keys computed by `Rule.Keys` over the finding and the inputs before, keeping the records about the key that name no cluster or the resource's, and no namespace or the resource's. Duplicate keys bind once; an empty list of keys binds an empty list. A record older than `MaxAge(type, source)`, when that isn't 0, is stale. No record, a stale one or a key with none leaves the input missing. Inputs bind in list order, and only when their rule is evaluated.
- **Several records.** Combinations grow input by input, in list order: each record of an input extends each combination of the inputs before it, and a keyed input's keys are computed in each, its records being the product over its keys; a combination in which an input is missing stays one that lacks it. More than `MaxCombinations` complete combinations is an error. Every complete combination is evaluated, and an error in any fails the rule. A rule towards Pass or Skip holds when it holds for every combination and none lacks an input; one that lacks an input leaves the rule missing. A rule towards Fail or Warn, or a note, holds when it holds for any complete combination, whatever the others lack; a rule towards Fail or Warn that holds for none, while a combination lacks an input, is **blind**. The message and properties come from the first combination that held, in the order of the records: the record's cluster (`Record.Cluster`), source, name.
- **The walk,** per finding and resource, in `Order()`: a missing input or a condition that doesn't hold settles nothing; a note that holds adds its properties; the first rule with an outcome that holds settles, and after it only notes run; a failing rule, note or not, ends the walk as error. A blind rule settles nothing, but holds the finding open, and the first later rule that settles still ends the walk: a pass or skip that it gives turns into warn, with the first blind rule as its rule, the message below, and the properties of that Pass or Skip rule left out; a fail or warn that it gives stands. No rule settling after a blind rule gives the same warn. A missing input of a rule towards Pass or Skip holds nothing open. No rule settled and none blind: warn. A property's key keeps the value of the first rule that sets it. A rule that runs once per finding is evaluated at most once per finding, when the walk first reaches it.
- **A plan that isn't Ready** gives each resource one error, without a finding.
- `NextExpiry` is the earliest `time + MaxAge` after `Now` among the records bound.

The messages, exactly:

| when | message |
|---|---|
| no rule settled | `no rule settled the finding` |
| held open by a blind rule | `held open: <rule> couldn't run: no fresh record of <type>`, the type of the first input that its first lacking combination misses |
| a rule failed | `the rule <rule> failed: <error>` |
| the cost limit | `the rule <rule> hit the limit of 1000000 on the cost of one expression` |
| the combinations | `the rule <rule> hit the limit of 256 combinations of records` |
| not Ready | `the playbook isn't Ready: <Readiness().Message>` |

A rule's outcome maps to `pass`, `fail`, `skip` and `warn`, and its message is its `messageExpression`'s.

- [ ] **Step 1: Write the failing tests**

`judge_test.go`, over `playbooktest`'s fixtures; the grants are `viewer` `{platformDefault: false, rules: [{verbs: [get, list], resources: [pods, secrets]}]}`, `platform-view` `{platformDefault: true, rules: []}` and `broad` `{platformDefault: false, rules: [{verbs: ['*'], resources: ['*']}]}`, each Role in `team-a` of `cluster-a`:
- `TestTheFirstRuleThatSettlesDecides`: the role review over the three grants, each subject its one resource: pass by `read-only` with `only get, list and watch`; skip by `platform-default`; warn, no rule, `no rule settled the finding`.
- `TestAPriorityChangesWhichRuleDecides`: `read-only` (Pass) and `reads-secrets` (Fail) both hold for `viewer`: pass in list order, fail with `reads-secrets` at priority 10.
- `TestARuleThatFailsSettlesAsErrorAndNoLaterRuleDecides`: `broken` (`role.noSuchField == 'x'`, Pass) first: error, rule `broken`, a message starting `the rule broken failed: `; the properties of a note before it stay, a note after it adds none.
- `TestAMissingOrStaleInputDoesntSettle`: `attested` (Pass, reads `example.attest.v1alpha1`) before `affected` (Fail, condition `true`): no record gives fail; with `MaxAge` 1h, a record of `Now`−2h gives fail and one of `Now`−30m pass by `attested`, with `NextExpiry` that record's time + 1h.
- `TestNotesAlwaysRunAndTheFirstToSetAKeyKeepsIt`: a note `urgency: high`, `read-only`, a note `urgency: low` and `team: a`: pass with `{urgency: high, team: a}`; a note that doesn't hold adds nothing.
- `TestAGuardHoldsTheFindingOpen`: `known-exploited` (Warn) holding before `read-only`: warn by `known-exploited`.
- `TestMissingEvidenceNeverMovesAnOutcomeTowardsPass`, a table over the role review's `viewer`, whose grants `read-only` passes:

| rules, in order | verdict |
|---|---|
| `under-review` (Warn, reads `example.attest.v1alpha1`, no record), `read-only` (the container-cves case) | warn, rule `under-review`, `held open: under-review couldn't run: no fresh record of example.attest.v1alpha1`, without `read-only`'s properties |
| the same, the record stale | the same |
| `attested-bad` (Fail, reads `example.attest.v1alpha1`, no record), `reads-secrets` (Fail, holds) | fail by `reads-secrets` |
| `attested-bad` (blind), a Skip rule that holds | warn, held open by `attested-bad` |
| `attested-bad` (blind), `read-only` (Pass, holds), `reads-secrets` (Fail, holds) | warn, held open by `attested-bad`: the first later rule that settles ends the walk, so `reads-secrets` doesn't run |
| `attested-bad` (blind), no rule that settles, a note that holds | warn, held open by `attested-bad`, with the note's properties |
| `attested` (Pass, reads `example.attest.v1alpha1`, no record), `read-only` | pass by `read-only` |

- `TestAFailOrWarnCombinationThatHoldsSettlesBesideAMissingOne`: grants from sources `a` and `b` give the keys of a keyed input; `a`'s key has a record on which a Warn rule holds, `b`'s has none: warn by that rule, not held open.
- `TestEveryRecordForPassOrSkipAnyRecordForFailOrWarn`: grants from sources `a` and `b`: a Pass rule that holds for `a` alone settles nothing; a Fail rule that holds for `b` alone settles, with `b`'s message.
- `TestTooManyCombinationsIsAnErrorThatNamesTheLimit`: 257 records of one input.
- `TestTheCostLimitIsAnErrorThatNamesIt`: the expression of Task 2's cost test.
- `TestRulesOnTheSubjectsEvidenceRunOncePerFinding`: an image with three resources: `About` for a type about the image is called once; for a type about Deployments once per resource.
- `TestResourceAndNamespaceInputsBindTheirOwnRecords`: the image runs in `shop` and `shop-canary`; `mitigated-by-config` (Pass, `config.featureDisabled`) before `affected` (Fail): pass by `mitigated-by-config` on `shop`, whose config disables the feature, and fail by `affected` on `shop-canary`; a Pass rule on `example.namespace-policy.v1alpha1` binds the record of `team-a`, and is missing for a ClusterRole resource.
- `TestKeysBindTheRecordsTheyName`: exposure of `shop` (cluster-a) names `a.example` and `b.example`; answers about `a.example` with no cluster and `b.example` in `cluster-a` and in `cluster-b`; `answers.exists(a, a.internet)` binds two records, the `cluster-b` one left out; a key with no record leaves the input missing; `hosts: []` binds an empty list.
- `TestANotReadyPlaybookGivesEachResourceOneError`: a plan with a missing rule, two resources: two errors without a finding, `the playbook isn't Ready: the Rule read-only doesn't exist`.
- `TestNoResourceNoVerdict` and `TestAnEvidenceErrorFailsTheJudgement`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/playbook/ -v`
Expected: FAIL: the build finds no `Plan.Judge`.

- [ ] **Step 3: Write `judge.go`**

As above.

- [ ] **Step 4: Run them and see them pass**

Run: `go test -race ./internal/playbook/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/playbook
git commit -m "feat: judge a subject's evidence with a playbook's rules"
```

---

### Task 5: Findings and the subject's own result

**Files:**
- Create: `internal/playbook/findings.go`, `internal/playbook/findings_test.go`
- Modify: `internal/playbook/judge.go`
- Test: `internal/playbook/findings_test.go`

**Interfaces:**
- Consumes: Task 4's `Judge`.
- Produces: `Judge` for a playbook with a findings line.

How findings work:
- The findings records are the subject's fresh records of the findings type. Each entry of the list `each` in their data is a finding; its key fields, text, numbers and booleans as their JSON text, make `Verdict.Finding`. The findings are the union by key.
- A finding that several entries deliver is judged once per entry, with `finding` that entry, and the most cautious verdict stands, in the order fail, warn, error, pass, skip; on a tie, the first in record order.
- **The subject's own result,** one per resource, without a finding, the first that applies:

| when | outcome | message |
|---|---|---|
| no record of the findings type | error | `no record of <type> is about the subject: the findings source is missing` |
| only stale ones | error | `the findings source <type> is stale: its newest record is from <RFC 3339>, past its maximum age of <duration>` |
| a record's data has no list `each` | error | `the data of <type> holds no list <each>` |
| an entry lacks a key field's value | error | `<each>[<i>] in <type> lacks a value for the key field <field>` |
| coverage below the minimum, the coverage unset | warn | `the findings source doesn't say how much of the subject it covers` |
| coverage below the minimum | warn | `the findings source covers <c>% of the subject, below the playbook's minimum of <m>%` |
| else | pass | `<n> finding(s); the findings source covers <c>% of the subject`, as `1 finding; …` and `2 findings; …` |

  Its properties: `findings`, the count of the union, and `coveragePercent`, when known. The coverage is the highest of the fresh records; a record without one counts as 0; the minimum is `minCoveragePercent`, or 100. A missing or stale source gives no finding verdicts; a bad entry leaves the other entries judged.

- [ ] **Step 1: Write the failing tests**

`findings_test.go`, over `playbooktest`'s `cves`:
- `TestEachEntryIsAFindingIdentifiedByItsKey`: two entries, two resources: four finding verdicts with `Finding` `{vulnerabilityID, packageID}`, and two own results: pass, `2 findings; the findings source covers 100% of the subject`, `{findings: "2", coveragePercent: "100"}`.
- `TestTheSubjectsOwnResult`, a table over the rows above: coverage 100 and no minimum (pass); 80 under 90 (warn); no coverage and no minimum (warn); `vulnerabilities: []` with coverage 0 and minimum 0 (pass, `0 findings; …`); no record (error, no finding verdicts); stale only (error).
- `TestFindingsOfSeveralSourcesAddUp`: source `a` with CVE-1 and CVE-2, source `b` with CVE-2 and CVE-3: three findings, the coverage the higher; CVE-2 failing for `a`'s entry and passing for `b`'s is fail; a table of pairs pins the order fail, warn, error, pass, skip.
- `TestAnEntryWithoutItsKeyIsAnErrorNeverASilentPass` (Review Focus 2): an entry without `packageID` gives the own result `vulnerabilities[1] in example.vulnerable-packages.v1alpha1 lacks a value for the key field packageID` and the other entry its verdicts; data without `vulnerabilities` gives `the data of example.vulnerable-packages.v1alpha1 holds no list vulnerabilities`; an object as a key value is an entry without a value.
- `TestKeyValuesAreText`: `{id: 7, fixed: true}` gives `{id: "7", fixed: "true"}`.
- `TestAMitigationInOneWorkloadPassesThereAndFailsInTheOther`: the scenario in small: one finding, `mitigated-by-config` then `affected`: pass on `shop`, fail on `shop-canary`, own results pass on both.
- `TestAGuardKeyedByTheFindingHoldsOpenWhatItCantCheck`: the findings CVE-1 and CVE-2; `known-exploited` (Warn, input `exploitation` of `example.known-exploited.v1alpha1` with key `finding.vulnerabilityID`, `exploitation.exploited`) before `package-removed` (Pass, holding for both): with a record about `example.com/Vulnerability` `CVE-1` `{exploited: true}` and none about CVE-2, CVE-1 is warn by `known-exploited` and CVE-2 warn, `held open: known-exploited couldn't run: no fresh record of example.known-exploited.v1alpha1`; with a record about CVE-2 `{exploited: false}`, CVE-2 is pass by `package-removed`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/playbook/ -run 'Finding|Entry|Subjects|Mitigation|KeyValues' -v`
Expected: FAIL: a Ready plan with a findings line gives no verdict yet.

- [ ] **Step 3: Write `findings.go`, and call it from `Judge`**

- [ ] **Step 4: Run them and see them pass**

Run: `go test -race ./internal/playbook/ -v`
Expected: PASS, Tasks 3 and 4 included.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/playbook
git commit -m "feat: list a playbook's findings and judge the subject itself"
```

---

### Task 6: The engine's index, plans and catalog

**Files:**
- Create: `internal/engine/engine.go`, `internal/engine/index.go`, `internal/engine/catalog.go`, `internal/engine/index_test.go`, `internal/engine/export_test.go`, `internal/engine/fakes_test.go`
- Test: `internal/engine/index_test.go`

**Interfaces:**
- Consumes: Task 3's `Plan`, `Record`, `Ref`, `Catalog`, `Places`.
- Produces:

```go
package engine // internal/engine

// Key names a run: a playbook and a subject. A workqueue keys on it.
type Key struct {
	Playbook string
	Subject  playbook.Ref
}
// Bodies reads a record from the hub.
type Bodies interface {
	// Record reads a record whole, its data decoded: a run's read, for the types that a rule reads.
	Record(ctx context.Context, name string) (playbook.Record, bool, error) // false: it no longer exists
	// Envelope reads a record without decoding its data (Data is nil): what the index holds. A record can be tens of
	// MiB of JSON, which decodes to several times that.
	Envelope(ctx context.Context, name string) (playbook.Record, bool, error)
}
// Results holds what the runs store.
type Results interface {
	// Replace makes the stored results of the playbook and subject exactly results: it creates the missing, updates the
	// changed, keeping nothing of theirs but their version, deletes the rest, and writes nothing for an unchanged one,
	// which keeps its time.
	Replace(ctx context.Context, name string, subject playbook.Ref, results []fleetv1alpha1.Result) error // name: the playbook's
}
type Options struct {
	Bodies  Bodies
	Results Results
	Places  playbook.Places
	Catalog playbook.Catalog // nil: the stand-in, derived from the records that the engine indexes
}
// Change is what a record's change asks for.
type Change struct {
	Keys  []Key    // the runs to make again
	Types []string // the types whose entry in the stand-in catalog changed
}
var ErrNotSynced = errors.New("the engine hasn't loaded the hub's evidence yet")

func New(opts Options) *Engine
func (e *Engine) Catalog() playbook.Catalog
func (e *Engine) Put(r playbook.Record) Change // r's envelope; Data is dropped
func (e *Engine) Delete(name string) Change
func (e *Engine) Version(name string) (string, bool) // the ResourceVersion that the index holds
func (e *Engine) MarkSynced() []Key                  // every subject of every plan; the stand-in turns Synced
func (e *Engine) SetPlan(p *playbook.Plan) []Key     // the subjects of its kind, and of the kind its last plan had
func (e *Engine) DeletePlan(name string)
func (e *Engine) PlaybooksReading(types []string) []string
func (e *Engine) ClusterChanged(cluster string) []Key // every subject of every plan that MatchesClusters
```

How the index routes, under one lock:
- **A record about X** queues `(P, X)` for every plan whose subject kind is X's: X's records give its resources and its own inputs.
- **A record of type T about a name N of kind K** queues every key whose run read `(T, K, N)`, by `About` or by `Keyed`: the resources', the namespaces' and the keys' records, read or found missing. A run's reads replace its last run's.
- A record that moves to another subject queues both; `Delete` queues what the record queued.
- **The stand-in catalog:** `Type(T)` is known while the index holds a record of T, with the subject kind of its records, unknown when they disagree; `Introduced(K)` while a record is about K; `MaxAge` is 0; `Synced` after `MarkSynced`. `Change.Types` names a type whose entry appeared, went or changed kind. The stand-in's type comment carries `shortcut: the catalog is derived from the records in the hub, so a type has no schema and no maximum age; the collector API declares them, and its catalog replaces this one through Options.Catalog`.

`export_test.go`: `func (e *Engine) Read(k Key, evidenceType string, kind schema.GroupKind, name string)`, a run's read as the run records it. `fakes_test.go`'s `Bodies` implements `Envelope` as `Record` with `Data` nil, and counts the calls of each, so that a test can tell which one a path used.

- [ ] **Step 1: Write the failing tests**

`index_test.go`, with the plans `role-review` (Role) and `cves` (Image), compiled from `playbooktest`, set:
- `TestARecordQueuesItsSubjectForEveryPlaybookOfItsKind`: grants of the Role `admin` queue `{role-review, admin}`; presence of the image `{cves, image}`; a record about a Deployment that no run read queues nothing.
- `TestARecordThatARunReadQueuesThatRun`: after `Read(k, workload-config, apps/Deployment, shop)`, a workload-config record about `shop` in either cluster queues `k`; after `Read(k, host-answers, example.com/Host, a.example)`, an answer about it queues `k`.
- `TestAMovedRecordQueuesBothSubjects` and `TestADeletedRecordQueuesWhatItsPutQueued`.
- `TestTheStandInCatalogFollowsTheRecords`: before a record, `Type` is unknown and `Synced` false; after one, `Type` is `{Subject: Role}`, `Introduced(vexplain.bedag.ch/Image)` holds after an image's record, and `MaxAge` is 0; after the last record goes, unknown again; records of one type about two kinds: unknown. `Change.Types` names the type at its first record, its last and a change of kind, not at another.
- `TestSetPlanQueuesItsSubjectsAndThoseOfTheKindItHad`: `cves` queues every image; `cves` set again with the subject Role queues the images and the roles.
- `TestMarkSyncedQueuesEverySubjectOfEveryPlan`, `TestAChangedSpokeQueuesThePlaybooksThatMatchClusters`, `TestPlaybooksReadingNamesThePlansThatReadATypes` and `TestVersionIsTheIndexedResourceVersion`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/engine/ -v`
Expected: FAIL: the build finds no `engine.New`.

- [ ] **Step 3: Write the index, the plans and the stand-in**

- [ ] **Step 4: Run them and see them pass**

Run: `go test -race ./internal/engine/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/engine
git commit -m "feat: index the hub's evidence for the engine"
```

---

### Task 7: The run

**Files:**
- Create: `internal/engine/run.go`, `internal/engine/run_test.go`
- Modify: `internal/engine/fakes_test.go`
- Test: `internal/engine/run_test.go`

**Interfaces:**
- Consumes: Task 6's `Engine`; Tasks 3 to 5's `Plan.ResourcesOf` and `Judge`; Task 1's labels and `LabelValue`; `text.Printable` and `text.CutChars` of `internal/text`.
- Produces: `func (e *Engine) Run(ctx context.Context, k Key, now time.Time) (requeueAfter time.Duration, err error)`.

How a run works:
1. Before `MarkSynced`: `ErrNotSynced`. No plan: nothing, and nil.
2. No record about the subject, or a subject of another kind than the plan's: `Replace` with none, and the key's reads go.
3. The resources: `ResourcesOf` over the envelopes of every record about the subject.
4. `Judge`, with the catalog's `MaxAge` and an `Evidence` over the index and `Bodies.Record` (never `Envelope`): a lookup registers its read before it reads the index, so a record that lands during the run is read by it or queues it again. A record that `Bodies` no longer finds is left out; an error of `Bodies` fails the run, which writes nothing.
5. Each verdict becomes a Result: the name of Global Constraints; `LabelPlaybook` the plan's name, `LabelSubject` and `LabelResource` the `LabelValue` of the subject and of the resource; `ownerReferences: [plan.Owner()]`; the subject, resource and finding as `ObjectRef`s and a map; the outcome, the rule (absent for ""), the message, the properties; `time` `now`. One unexported helper makes the message, each property value and each finding value fit: `text.Printable`, then, above 1024 characters, `text.CutChars(s, 1021) + "..."`. An empty message is absent, since the API takes at least one character. The name hashes the finding as the rule gave it, neither made printable nor cut.
6. `Replace`; then `requeueAfter` is `NextExpiry − now`, or 0.

- [ ] **Step 1: Write the failing tests**

`run_test.go`, with fakes of `Bodies` and `Results` (records each `Replace`), and `playbooktest`'s `Places`, plans and catalog, whose `MaxAge` a test sets:
- `TestARunStoresOneResultPerPlaybookSubjectFindingAndResource`: the role review over grants of `admin` in `team-a` of `cluster-a`: one Result named `role-review-803b912b6a3f03da0daf783fd35cf6c4ea1c2419`, `LabelSubject` and `LabelResource` `ba39e4dba806ea1ad72cd15494adb4c8ab294d92`, an ownerReference to `role-review` with its UID, outcome pass, rule `read-only`, `time` `now`; the fake `Bodies`' counts show that the run called `Record` and never `Envelope`.
- `TestResultNamesAreStableDNSSubdomains`: the same run twice gives the same names; another finding or resource another name; every name passes `validation.IsDNS1123Subdomain`, that of a playbook named with 63 characters included, whose name is also a valid `LabelPlaybook` value.
- `TestWhatTheAPITakesIsCut` (Review Focus 3): a message of 2000 characters and a property value of 5000 are 1024 characters ending `...`; a finding value of 2000 is cut, and two findings that differ after it keep two names; a message `''` leaves `message` absent; a message holding a line break and an escape character holds U+FFFD in their place.
- `TestTheLastRecordGoneRemovesTheResults`: deleting the subject's records: `Replace` with none.
- `TestARunWithoutAPlanWritesNothing` and `TestASubjectOfAnotherKindHasItsResultsRemoved`.
- `TestARunBeforeTheIndexIsLoadedWritesNothing` (Review Focus 1): `ErrNotSynced`, no `Replace`.
- `TestARunRequeuesAtTheEarliestExpiry`: `MaxAge` 1h, the record read 20 minutes old: 40 minutes.
- `TestABodyThatIsGoneCountsAsMissing` and `TestABodyErrorFailsTheRun`.
- `TestARecordThatLandsDuringARunQueuesIt`: a `Bodies` that puts the missing workload-config record into the index while the run reads another: the run's key is in the `Change`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/engine/ -run 'Run|Result|Cut|Body|Record' -v`
Expected: FAIL: the build finds no `Engine.Run`.

- [ ] **Step 3: Write `run.go`**

- [ ] **Step 4: Run them and see them pass**

Run: `go test -race ./internal/engine/ -v`
Expected: PASS.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/engine
git commit -m "feat: run a playbook for a subject and store its results"
```

---

### Task 8: The Rule and Playbook controllers

**Files:**
- Create: `internal/controller/config/rule_controller.go`, `internal/controller/config/rule_controller_test.go`, `internal/controller/config/playbook_controller.go`, `internal/controller/config/playbook_controller_test.go`, `internal/controller/config/status.go`
- Modify: `internal/controller/config/export_test.go`, `internal/conditions/crds_test.go`, and the OperatorConfig controller only if it moves onto `writeReady` as a straight swap
- Generated: `config/rbac/role.yaml`
- Test: `internal/controller/config/rule_controller_test.go`, `internal/controller/config/playbook_controller_test.go`

**Interfaces:**
- Consumes: Task 2's `rules.Compile`; Task 3's `playbook.Compile`, `Catalog`, `Kinds` and `playbooktest`; Task 1's reasons and `UnfedRules`; `conditions.SetReady`, `conditions.Observe`.
- Produces:

```go
package config
type RuleReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}
// PlanSink takes each playbook's plan as the Playbook controller compiles it.
type PlanSink interface {
	SetPlan(p *playbook.Plan)
	DeletePlan(name string)
}
type PlaybookReconciler struct {
	client.Client
	Scheme  *runtime.Scheme
	Catalog playbook.Catalog
	Kinds   playbook.Kinds
	Plans   PlanSink
	Changes <-chan event.GenericEvent // playbooks to compile again, since the catalog changed; nil: none
}
// NewKinds answers from the RESTMapper: a kind it maps is a Kubernetes kind.
func NewKinds(mapper meta.RESTMapper) playbook.Kinds

// status.go: what both controllers do with a status. writeReady sets ready, with progress, and generation as observed,
// and writes obj's status when that, or changed, changed it; a NotFound means the object went since it was read.
func writeReady(ctx context.Context, c client.Client, obj client.Object, conds *[]metav1.Condition, observed **int64,
	generation int64, ready metav1.Condition, progress conditions.Progress, changed bool) error
```

  The OperatorConfig controller moves onto `writeReady` only if that is a straight swap, its tests unchanged; otherwise it stays as it is. `export_test.go` exports the Rule watch's map function and the registration of the field index `spec.rules.rule`.

How they work:
- **Rule:** compiles alone, with `Declarations{Finding: true}` and untyped inputs, since a rule's types and finding are its playbook's. Ready True, `Valid`, `The rule compiles.`; else False, `Invalid`, the error cut as the package cuts messages, and Stalled. It writes only a change, as the OperatorConfig controller does, and watches Rules with `GenerationChangedPredicate`. Named `config-rule`.
- **Playbook:** while `Catalog.Synced()` is false it writes nothing and returns `RequeueAfter: 5 * time.Second`. Then it reads the Rules it names from the cache and compiles; an error of `Kinds` is returned, to be retried. It writes Ready from `Readiness()` (False is Stalled), `unfedRules` and `observedGeneration`, writes only a change, and calls `Plans.SetPlan` with the plan, Ready or not. A Playbook that is gone: `Plans.DeletePlan`. It watches Playbooks and Rules with `GenerationChangedPredicate`, a Rule mapping to the playbooks that name it through the field index `spec.rules.rule`, and `Changes` through `source.Channel`. Named `config-playbook`.
- `NewKinds`: `meta.IsNoMatchError` is false; another error is the error.
- Markers: `rules` and `playbooks` `get;list;watch`, their `/status` `get;update;patch`.
- `crds_test.go`: the comment of `held` says that a controller of vexplain reconciles each kind.

- [ ] **Step 1: Write the failing tests**

Plain tests over controller-runtime's fake client, with the status subresource and the field index, and the rules and playbooks of `playbooktest`; kstatus by `status.Compute`:
- `TestARuleThatCompilesIsReady`: Ready True, `Valid`, `observedGeneration` 1, kstatus Current.
- `TestARuleThatDoesntCompileIsStalled`: `condition: missing == 1`: Ready False, `Invalid`, the message holds `spec.condition`; Stalled True; kstatus Failed.
- `TestAnUnchangedRuleIsNotWrittenAgain`: a second reconcile keeps the resource version. `TestADeletedRuleNeedsNoWork`.
- `TestAReadyPlaybookIsCurrentAndPublishesItsPlan`: the role review with both rules: Ready True, `Valid`; the sink holds a plan named `role-review` whose readiness is Ready.
- `TestAPlaybookThatIsntReadyIsStalledAndPublishesItsPlan`, a table over `RuleNotFound`, `RuleInvalid`, `KindNotFound`, `FindingsNotProduced` and `Invalid`: Ready False with the reason, Stalled, kstatus Failed, and the sink's plan carries the same readiness.
- `TestUnfedRulesShowInTheStatus`.
- `TestADeletedPlaybookWithdrawsItsPlan`.
- `TestNothingIsWrittenBeforeTheCatalogIsLoaded`: `RequeueAfter` 5s, no status, no plan.
- `TestARuleReachesThePlaybooksThatNameIt`: the map function gives the two playbooks of three that name `read-only`.
- `TestKindsAskTheRESTMapper`: a `meta.DefaultRESTMapper` that knows Role: Role true, `example.com/Unknown` false; a mapper that fails: its error.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/config/ -run 'Rule|Playbook|Kinds' -v`
Expected: FAIL: the build finds no `RuleReconciler`.

- [ ] **Step 3: Write the two controllers**

As above; `make manifests`.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests && go test ./internal/controller/config/ -run 'Rule|Playbook|Kinds' -v && go test ./internal/conditions/ -v`
Expected: PASS; `config/rbac/role.yaml` gains the rules on `rules` and `playbooks`.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/controller/config internal/conditions/crds_test.go config/rbac/role.yaml
git commit -m "feat: report whether rules and playbooks are ready"
```

---

### Task 9: The hub's adapters to its API server

**Files:**
- Create: `internal/apiserver/server/servertest/servertest.go`, `internal/controller/hub/doc.go`, `internal/controller/hub/results.go`, `internal/controller/hub/bodies.go`, `internal/controller/hub/spokes.go`, `internal/controller/hub/results_test.go`, `internal/controller/hub/bodies_test.go`, `internal/controller/hub/spokes_test.go`
- Modify: `internal/apiserver/server/server_test.go`, `.golangci.yml`
- Test: the three test files of `internal/controller/hub`

**Interfaces:**
- Consumes: phase 2's `server.New`, `server.NewOptions`, `store.NewMemory`, and the helpers `start` and `options` of `internal/apiserver/server/server_test.go`; Task 6's `Bodies` and `Results`; Task 3's `Places`; Task 1's labels.
- Produces:

```go
package servertest // internal/apiserver/server/servertest; only tests import it
// Options returns the options of a server in a test: on a port and a certificate of its own, without the cluster that
// delegated authentication, delegated authorization and admission read. It is server_test.go's options, moved.
func Options(t *testing.T) *server.Options
// Start runs an API server of mode over s in the process until the test ends, with Options once configure has changed
// them, and returns its loopback client's config once /readyz answers.
func Start(t *testing.T, mode server.Mode, s store.Store, configure ...func(*server.Options)) *rest.Config
```

```go
package hub // internal/controller/hub
func newResults(reader client.Reader, writer client.Writer) engine.Results
func newBodies(reader client.Reader) engine.Bodies
func newSpokes(reader client.Reader) playbook.Places
```

How they work:
- **results:** lists the playbook's and subject's results by `LabelPlaybook` and `LabelSubject`, in pages of 500 through the reader. A result is unchanged when its playbook, subject, finding, resource, outcome, rule, message, properties, labels and ownerReferences are; a changed one is updated at the version listed. Creations and updates go first, in name order, then the deletions; the first error ends it. Writes go one at a time, so the 2 run workers hold at most 2 of the hub's 4 mutating requests in flight; client-go retries a 429 on its `Retry-After` up to 10 times, and after that the run fails and is requeued with the rate limiter. A paged list is not a snapshot on this server (a page can read newer data than the first): NotFound on an update or a delete is not an error, and AlreadyExists on a create fails the run, which lists again when it retries. The type's comment carries `shortcut: the SQL store filters labels in Go, so a list reads every result of the hub; index the labels when a live run shows it`.
- **bodies:** a Get of the fleet Evidence through the reader; NotFound is false. `Record` decodes `data` into `any` and the envelope into a `playbook.Record`; `Envelope` fills the same record without decoding `data` (`Data` nil), since the index drops it.
- **spokes:** `ClusterLabels` reads the Spoke of that name, its `spec.labels`; none: false. `NamespaceLabels` is always false, until the hub watches each spoke's Namespaces.
- `server_test.go`'s `options` moves into `servertest` as `Options`, which its other callers, `TestTheLimitsComeFromTheirFlags` among them, call; its `start` keeps its signature, `(client.WithWatch, *rest.Config)`, as `config := servertest.Start(...)` plus a client over `scheme`, and drops its own readiness loop, since `Start` waits for `/readyz`; its `get` stays for its other tests, so `servertest` has its own small GET for the probe (`get` is in an external test package and can't be imported).
- The hub's tests build their clients over a scheme of `fleetv1alpha1.AddToScheme` alone (with `configv1alpha1` where a test needs Spokes), not over the server's `Scheme`, which also registers the internal versions.
- `.golangci.yml`: `hub-imports-no-spoke-code` gains the files `**/internal/controller/hub/**`, and its comment names the hub's controller package.

- [ ] **Step 1: Write the failing tests**

`results_test.go` and `bodies_test.go`, over `servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100}))`:
- `TestReplaceCreatesUpdatesAndDeletes`: three results; then one changed, one gone, one new: the server holds the three of the second call.
- `TestReplaceWritesNothingForUnchangedResults` (Review Focus 5): the same results with a later `time`: every resource version and `time` stays.
- `TestReplaceLeavesOtherSubjectsAlone`: another subject's results, and another playbook's, stay.
- `TestTheServerAcceptsWhatTheEngineWrites` (Review Focus 3): a result named `<a playbook of 63 characters>-<40 hex digits>` with the three labels, an ownerReference to a Playbook, a message of 1024 characters, 512 properties with values of 1024, and a finding of eight fields of 1024: created.

`bodies_test.go`: `TestRecordReadsTheRecordWhole` (an Evidence whose `data` passes `5 << 20` bytes comes back with its data and its envelope); `TestEnvelopeReadsNoData` (the same record: the envelope is the same, `Data` is nil); `TestTheRecordOfAGoneEvidenceIsNotFound`, for both methods.

`TestReplaceCreatesUpdatesAndDeletes` gains two rows: an update or a delete that answers NotFound is not an error; a create that answers AlreadyExists fails the run.

`spokes_test.go`, over the fake client: `TestClusterLabelsComeFromTheSpokes` (`cluster-a` with `env: prod`; no Spoke: false).

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/hub/ -v`
Expected: FAIL: the build finds no `servertest.Start`.

- [ ] **Step 3: Write the helper, the adapters and the rule**

`doc.go`: the package runs the engine in the hub controller: it watches the hub's evidence metadata-only, reads each record with Get, and stores results, all through the hub API server.

- [ ] **Step 4: Run them and see them pass, and check the rule**

Run: `go test ./internal/controller/hub/ ./internal/apiserver/server/ -v && make lint`
Expected: PASS. Then add `import _ "github.com/bedag/vexplain/internal/apiserver/cluster"` to `results.go`, run `make lint`, see depguard name it, and remove it.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/apiserver/server internal/controller/hub .golangci.yml
git commit -m "feat: read records and store results in the hub API server"
```

---

### Task 10: The engine in the hub controller

**Files:**
- Create: `internal/controller/hub/hub.go`, `internal/controller/hub/hub_test.go`, `internal/controller/hub/export_test.go`
- Modify: `internal/setup/setup.go`, `internal/setup/setup_test.go`, `internal/setup/install_test.go`
- Generated: `config/rbac/role.yaml`
- Test: `internal/controller/hub/hub_test.go`, `internal/setup/setup_test.go`, `internal/setup/install_test.go`

**Interfaces:**
- Consumes: Tasks 6 and 7's `Engine`; Task 9's adapters and `servertest.Start`; Task 8's reconcilers and `NewKinds`; Task 3's `playbooktest`.
- Produces:

```go
package hub
type Options struct {
	Catalog playbook.Catalog              // nil: the engine's stand-in; the collector API's catalog comes in here
	Places  playbook.Places               // nil: the Spokes' labels, and a changed Spoke queues its playbooks
	Bodies  engine.Bodies                 // nil: the hub API server; a test passes its own
	Probe   func(context.Context) error   // nil: a list of one Evidence, metadata only, through the API reader
	APIPoll time.Duration                 // how often it probes before it starts; 0: 10 seconds
}
// Hub runs the engine, on the leader only. It satisfies config.PlanSink.
type Hub struct{ /* … */ }
func New(mgr ctrl.Manager, opts Options) *Hub
func (h *Hub) Start(ctx context.Context) error
func (h *Hub) NeedLeaderElection() bool // true
func (h *Hub) Catalog() playbook.Catalog
func (h *Hub) SetPlan(p *playbook.Plan)  // and queues what the engine returns, once it runs
func (h *Hub) DeletePlan(name string)
func (h *Hub) PlaybookChanges() <-chan event.GenericEvent
```

  `New` passes `Catalog` to `engine.Options`, and `Hub.Catalog()` returns the engine's. `export_test.go`: `func (h *Hub) RunsStarted() int`, an unexported counter that a run worker raises before each `Run`.

How `Start` works:
1. It probes every `APIPoll` until the probe succeeds, logging once while it waits; it returns nil when `ctx` ends first. The manager never exits for a missing hub API server.
2. It takes an informer of `metav1.PartialObjectMetadata` of `fleet.vexplain.bedag.ch/v1alpha1` Evidence from `mgr.GetCache()`, whose events add names to a client-go workqueue with `workqueue.DefaultTypedControllerRateLimiter`, worked by 2 goroutines: a name gone from the cache is `Delete`d; one whose resource version `Version` already holds is done; else `Bodies.Envelope`, then `Put` (never `Record`: the index drops the data, and decoded it is several times the JSON). The workers' comment carries `shortcut: a worker holds a record's JSON while it reads its envelope, so memory peaks at the workers times the largest record, up to the hub's request limit of 50 MiB; a metadata-only informer also lists again, decoding every body on the hub, after each 410; stream the envelope, or lower the workers, when a live run shows it`. The record workers are 2, or 1 if Task 11's measured peak asks for it. Each `Change` adds its keys to the run queue and sends a `GenericEvent` for each playbook of `PlaybooksReading(Types)` on `PlaybookChanges()`, a buffered channel whose send waits or ends with `ctx`.
3. **The load:** once the informer has synced, it lists the Evidence metadata through the API reader (as the probe does, in pages) and waits until `Version` holds each listed name at that resource version or newer, or the name is gone, then `MarkSynced` and queues the keys it returns. The informer's sync alone is not enough: on a watch-list, an object that changed while the state was sent is left out of it and arrives as MODIFIED after the bookmark.
4. Only then do the run queue's 2 goroutines start: `Run(ctx, key, time.Now())`; an error requeues rate-limited and is logged; else `Forget`, and `AddAfter` when `requeueAfter` is above 0.
5. With `Places` nil, the Spoke informer's adds, deletes and changes of generation queue `ClusterChanged(name)`.

`setup.Register`, with the hub role: `hub.New(mgr, hub.Options{})` added to the manager; the `RuleReconciler`; the `PlaybookReconciler` with `Catalog: h.Catalog()`, `Kinds: config.NewKinds(mgr.GetRESTMapper())`, `Plans: h`, `Changes: h.PlaybookChanges()`. `AddToScheme` gains `fleetv1alpha1.AddToScheme`. `Register`'s comment names the engine. Markers in `hub.go`: `fleet.vexplain.bedag.ch` `evidences` `get;list;watch`, `results` `get;list;watch;create;update;delete`.

- [ ] **Step 1: Write the failing tests**

`hub_test.go`: a manager on the config of `servertest.Start` in hub mode over a memory store, with client-go's, the config group's and the fleet group's kinds, no leader election, no metrics or probes, and a `Hub` with `playbooktest`'s places. Plans are `playbooktest`'s, compiled with its kinds and its catalog, so that the order of the load can't change a plan; `TestRecordsInTheHubBecomeResults` compiles with `h.Catalog()` once it is synced. The grants are Task 4's, every Evidence and every ref with `cluster: cluster-a`. Records are created and changed with Create and Update, never server-side apply, since Evidence keeps no managed fields and an apply that changes a record would need `force`. `TestTheIndexTakesEnvelopesOnly`: a record of `5 << 20` bytes of data reaches the index through `Bodies.Envelope`, and `Record` is called for it only when a plan reads its type.
- `TestTheEngineWaitsForTheHubAPIServer` (Review Focus 4): a probe that fails three times, with `APIPoll` 10ms: `Start` returns no error, and grants written afterwards become results.
- `TestNoRunStartsBeforeTheEvidenceIsLoaded` (Review Focus 1): grants of `viewer` and a guard's record `example.attest.v1alpha1` that holds `viewer` open; a `Bodies` that holds back the guard's record until released; `SetPlan` before the release; at the release, once the other record is indexed, `RunsStarted()` is 0; after it, `viewer` is warn by the guard with the guard's own message, not held open.
- `TestRecordsInTheHubBecomeResults`: the role review over grants of `viewer`, `platform-view` and `broad`: pass, skip and warn within 10 seconds; `broad`'s grants changed to read-only: pass; `broad`'s grants deleted: its result goes.

`setup_test.go`: `TestTheSchemeKnowsTheFleetGroup`: `fleet.vexplain.bedag.ch` is registered, `cluster.vexplain.bedag.ch` isn't.

`install_test.go`:
- `TestTheManagerReadsEvidenceAndWritesResultsOfTheFleetGroupAlone`: in `manager-role`, `evidences` of `fleet.vexplain.bedag.ch` has `[get list watch]`, `results` `[create delete get list update watch]`, `playbooks` and `rules` `[get list watch]`, their `/status` `[get patch update]`; no rule names `cluster.vexplain.bedag.ch`.
- Phase 2's `TestEvidenceAndResultsAreForAdminsAndTheSOC` works on rendered objects, in `installDefault`, `installHub` and `installSpoke` alike, where the role is `ClusterRole/vexplain-manager-role` (name prefix; one `role.yaml` for all three, so a spoke's manager carries the same grants). It skips that role in its loop, as it skips the two soc-readers, and asserts for each install that its rules on the two groups are exactly the grants that the test above pins and nothing of the cluster group; no other ClusterRole grants a verb on them. As amended, it passes with Task 10's role. The test above reads the unrendered `ClusterRole/manager-role` through `rolesIn`.

- [ ] **Step 2: Run them and see them fail**

Run: `go test ./internal/controller/hub/ ./internal/setup/ -v`
Expected: FAIL: the build finds no `hub.New`.

- [ ] **Step 3: Write the runnable and the wiring**

As above; `make manifests`.

- [ ] **Step 4: Run them and see them pass**

Run: `make manifests && go test -race ./internal/controller/hub/ && go test ./internal/setup/ -v && go test ./internal/controller/config/ -run TestControllers -v`
Expected: PASS. The config suite runs with the engine registered: it waits for a hub API server that envtest doesn't serve, and the Playbook controller writes nothing.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add internal/controller/hub internal/setup config/rbac/role.yaml
git commit -m "feat: run the engine in the hub controller"
```

---

### Task 11: End-to-end on kind

**Files:**
- Create: `test/e2e/engine_test.go`
- Modify: `test/e2e/scenarios_test.go`, `config/manager/manager.yaml` (Step 4: the measured memory limit and `GOMEMLIMIT`), `internal/controller/hub/hub.go` (Step 4, only if the peak asks for one record worker)
- Test: `test/e2e/engine_test.go`

**Interfaces:**
- Consumes: Task 10's install; phase 2's harness, with both API servers and the fleet group in the suite's scheme.
- Produces: phase 4's four scenarios turned on, and three specs that later phases keep.

The fixtures, written by the suite through `k8s`:
- Rules: `e2e-platform-default` (input `role` `example.grants.v1alpha1`, `role.platformDefault`, Skip, `'a role that the platform puts into every namespace'`); `e2e-read-only` (the design's `read-only`); `e2e-reads-secrets` (`role.rules.exists(r, 'secrets' in r.resources)`, Fail, `'reads secrets'`); `e2e-broken` (`role.noSuchField == 'x'`, Pass, `'never'`); `e2e-mitigated-by-config` (input `config` `example.workload-config.v1alpha1`, `config.featureDisabled`, Pass, `'the vulnerable feature is turned off in this workload'`); `e2e-affected` (`true`, Fail, `'the image holds ' + finding.packageID`).
- Playbooks: `e2e-role-review` (subject and report Role; rules `e2e-platform-default`, `e2e-read-only`); `e2e-container-cves` (subject `vexplain.bedag.ch/Image`, report `apps/Deployment`, findings `example.vulnerable-packages.v1alpha1`, `vulnerabilities`, `[vulnerabilityID, packageID]`; rules `e2e-mitigated-by-config`, `e2e-affected`).
- Evidence, created and changed with Create and Update, never server-side apply (Evidence keeps no managed fields), every record with `source: e2e` and `cluster: cluster-a`, and every ref of a Kubernetes object with `cluster: cluster-a`, as the record's invariant asks and as resources without a cluster are left out:
  - grants of the Roles `{group: rbac.authorization.k8s.io, kind: Role, namespace: team-a}` `viewer` `{platformDefault: false, rules: [{verbs: [get, list], resources: [pods, secrets]}]}`, `platform-view` `{platformDefault: true, rules: []}` and `broad` `{platformDefault: false, rules: [{verbs: ['*'], resources: ['*']}]}`: every field present, since a field that untyped data lacks fails a rule;
  - presence of the image `{group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11"}`, naming the Deployments `{group: apps, kind: Deployment, namespace: team-a}` `shop` and `shop-canary`;
  - the findings about the image, `coveragePercent: 100`, `{vulnerabilities: [{vulnerabilityID: CVE-2026-1111, packageID: "pkg:deb/debian/openssl@3.0.13"}]}`;
  - workload-config about the Deployment `shop` `{featureDisabled: true}` and `shop-canary` `{featureDisabled: false}`, each subject with `group: apps`.

- [ ] **Step 1: Write the failing specs**

`engine_test.go` (`//go:build e2e`), `Describe("Phase 4: rules, playbooks and the engine", Ordered, …)`; `AfterEach` adds the manager's last 200 log lines to the report when a spec failed. A helper lists the results of a playbook by `LabelPlaybook`, and each assertion is an `Eventually` of 2 minutes.
- `It("in the role review, a read-only role passes, a platform default is skipped and a broad role stays open")`: `kubectl wait --for=condition=Ready playbook/e2e-role-review --timeout=120s`; `viewer` pass by `e2e-read-only` with `only get, list and watch`; `platform-view` skip by `e2e-platform-default`; `broad` warn without a rule, `no rule settled the finding`. Each result reaches its Role in `cluster-a`, carries the three labels, and an ownerReference to the playbook.
- `It("a priority changes which rule decides")`: `e2e-reads-secrets` joins the playbook after `e2e-read-only`: `viewer` stays pass; with priority 10: fail by `e2e-reads-secrets`.
- `It("a rule that fails while it runs shows error, and no later rule settles the finding")`: `e2e-broken` at priority 100: every role is error by `e2e-broken`, the message starting `the rule e2e-broken failed: `. The spec takes `e2e-broken` out again.
- `It("a mitigation in one workload passes there and fails in the other workload of the same image")`: on `shop` the finding is pass by `e2e-mitigated-by-config`; on `shop-canary` fail by `e2e-affected` with `the image holds pkg:deb/debian/openssl@3.0.13`; the own result of each is pass with `1 finding; the findings source covers 100% of the subject`.
- `It("turns the results of a playbook whose Rule is gone to error, until the Rule is back")`: deleting `e2e-affected` makes `e2e-container-cves` Ready False, `RuleNotFound`, and its results one error per Deployment, `the playbook isn't Ready: the Rule e2e-affected doesn't exist`; created again, the results of the mitigation come back.
- `It("removes the results of a subject whose last record goes")`: deleting `broad`'s grants removes its result.
- `It("deletes a playbook's results with the playbook")`: deleting `e2e-role-review` leaves no result with its label, within 3 minutes.

`scenarios_test.go`: the four phase 4 entries go, and the comment names phase 5 alone.

- [ ] **Step 2: Run them and see them fail**

Run: `make test-e2e`
Expected: FAIL on the first spec, if Task 10 isn't in the image; with it, the specs drive out what the earlier tasks missed.

- [ ] **Step 3: Write the specs**

- [ ] **Step 4: Run them and see them pass**

Run: `make test-e2e`
Expected: PASS: every spec of phase 1, of the aggregation layer and of phase 2, and phase 4's 7: 20 passed (13 and 7), 5 skipped scenarios (9 less the 4 that phase 4 turns on), and `AfterSuite` finds no restart of the manager or either API server, with phase 2's `sbom-48mib` (hub, 48 MiB) stored while the engine runs. That run also gives the numbers that this task commits with the code:
- the manager's peak memory with `sbom-48mib` present (`kubectl top` or the container's memory watermark during the phase 2 spec "reports the largest Evidence each server admits..."), from which `config/manager/manager.yaml` sets the memory limit and `GOMEMLIMIT` (about 78% of the limit, as its comment explains) and records the measurement beside it, as phase 2 did for its servers; with one record worker (Task 10) if the peak asks for it;
- the hub API server's peak with the engine's second metadata-only watch and its Gets running, which must stay below its 1Gi (phase 2 measured 929 MiB without the engine); if it doesn't, one record worker, and `--max-request-bytes` of the hub is the owner's call, not this task's.
`make cleanup-test-e2e` has removed the cluster.

- [ ] **Step 5: Gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add test/e2e config/manager/manager.yaml internal/controller/hub
git commit -m "test: judge a role review and a mitigation in one workload on kind"
```

---

### Task 12: AGENTS.md and the README describe the engine

**Files:**
- Modify: `AGENTS.md`, `README.md`, `internal/setup/install_test.go`
- Test: the link check of phase 1's Task 8

**Interfaces:**
- Consumes: the names of Tasks 1 to 11.
- Produces: nothing that code uses.

- [ ] **Step 1: Run the link check**

```bash
grep -oE '\]\([^)#]+' README.md | cut -c3- | grep -v '://' | while read -r p; do test -e "$p" || echo "missing: $p"; done
```

Expected: no output, before and after.

- [ ] **Step 2: Rewrite the two files and a comment**

`AGENTS.md`, Code conventions:
- **Layout:** the bullet gains its exceptions: `internal/controller/hub`, the hub controller's package, belongs to no API group, and `internal/rules`, `internal/playbook` and `internal/engine` are no controllers.
- **The engine:** `internal/rules` (one Rule's CEL), `internal/playbook` (a playbook's plan and the judgement of a subject) and `internal/engine` (the index of the hub's evidence and the runs) hold no Kubernetes client, and the depguard rule `the-engine-holds-no-kubernetes-client` checks it; `internal/controller/hub` runs the engine in the hub controller; the Rule and Playbook controllers are in `internal/controller/config`. The engine watches Evidence metadata-only and reads records and results through the API reader, never the cache.
- Hub and spoke: `internal/controller/hub` joins the depguard rule `hub-imports-no-spoke-code`.

`README.md`, for a human reader (two sentences go: the bullet "`Rule` and `Playbook` validate, and nothing runs them before phase 4", and the sentence quoted below, which wraps over two lines, so the edit spans the line break): phase 4 added rules, playbooks and the engine. The hub runs each playbook once per subject over the evidence in the hub API server and stores its results there, readable with `kubectl get results.fleet.vexplain.bedag.ch -l fleet.vexplain.bedag.ch/playbook=<name>`; Rules and Playbooks report Ready. Phase 2's sentence "Nothing writes evidence or reports yet but a person" becomes: the engine writes results; evidence is still written by hand until collectors move to the new contract, and nothing writes reports yet.

`install_test.go`: the comment of `TestTheInstallShipsOnlyTheConfigGroup` says that rules and playbooks belong to use cases, which no install ships yet.

- [ ] **Step 3: Run the link check again, then gate and commit**

```bash
make manifests generate && make proto-check && make lint && make test && make test-postgres
git add AGENTS.md README.md internal/setup/install_test.go
git commit -m "docs: describe the engine after phase 4"
```

---

## Self-review

**Coverage of the scope:**
1. Rules (section 3): Task 2 brings the CEL that a rule sees, the Kubernetes libraries and no function of vexplain's, outcome, note and guard, the required message, properties, typed and untyped inputs, `meta`, `finding`, `variables`, and `key`/`keys` from the finding and the inputs before; Task 4 the binding by subject kind, missing and stale inputs, blind rules towards Fail or Warn, failing rules, and the rule per record; Task 5 a guard keyed by the finding.
2. Playbooks (section 4): Task 3 brings subject and report kinds, `match`, the order and priority, and the unique report kinds with Task 1; Task 5 the findings line, the subject's own result, several producers and the most cautious outcome; Task 4 the subject as its one finding, and notes.
3. Outcomes (section 5): Task 4's walk and messages; Task 1's docs.
4. The engine: the queue keyed by playbook and subject and the index (6, 6.1 bullets 1–5) in Tasks 6 and 10, the bullet on a collector's source being phase 3's; a run's steps 1–5 (6.2) in Tasks 3 to 7, one run per key at a time by the workqueue; results that rules don't set (6.3) in Tasks 4, 5 and 7; missing evidence and Ready (6.4) in Tasks 3, 4 and 8; removal of results (6.5) in Task 7, and of a deleted playbook's by its ownerReference.
5. Rule and Playbook controllers with kstatus: Task 8.
6. The scenarios of section 9 for phase 4: Task 11, with three specs for 6.3, 6.5 and the ownerReference.
7. The carry-forwards: list order (Task 2), report uniqueness (Task 1), the absent minimum (Tasks 1 and 5).
8. Boundaries: the depguard rules of Tasks 2 and 9; the binary test of phase 2 keeps the manager free of the API servers' code.

**Decisions this plan makes,** beyond the amended design: the stand-in catalog from the hub's records; inputs in list order; key and keys reading the finding; a blind rule towards Fail or Warn holding the finding open; the Kubernetes base environment and its cost limit; 256 combinations; a failing note ends the walk as error; a playbook that isn't Ready gives one error per resource; resources from every record of the subject, of any type; a record without coverage counts as 0; the `each` list must be present; a cluster-scoped resource is never left out by `match.namespaces`; result names, labels, ownerReferences and the kept time; the cut at 1024 characters and the Result's map bounds; the Playbook controller beside the Rule controller in `internal/controller/config`, and the engine's Kubernetes side in `internal/controller/hub`; client-go workqueues with 2 workers each.

**Names used across tasks:**
- Task 1: `UnfedRules`, `ReasonRuleNotFound`, `ReasonRuleInvalid`, `ReasonKindNotFound`, `ReasonFindingsNotProduced`, `LabelPlaybook`, `LabelSubject`, `LabelResource`, `ObjectRef.LabelValue`.
- Task 2: `rules.Compile`, `Declarations`, `Value`, `Evaluation`, `Rule.Keys`, `Rule.Evaluate`, `CostLimit`, `ErrCostLimit`.
- Tasks 3 to 5: `playbook.Ref`, `RefOf`, `Type`, `Catalog`, `Kinds`, `Places`, `Readiness`, `Plan` with `Name`, `Owner`, `Subject`, `Readiness`, `Order`, `Reads`, `MatchesClusters`, `ResourcesOf`, `Judge`; `Record` (with `Cluster`), `Evidence` with `About` and `Keyed`, `Input`, `Verdict`, `Judgement`; `Compile(pb, byName, catalog, kinds)`; `MaxCombinations`; the package `playbooktest`.
- Tasks 6 and 7: `engine.Key`, `Bodies`, `Results` with `Replace(ctx, name, subject, results)`, `Options`, `Change`, `ErrNotSynced`, `New`, `Catalog`, `Put`, `Delete`, `Version`, `MarkSynced`, `SetPlan`, `DeletePlan`, `PlaybooksReading`, `ClusterChanged`, `Run`.
- Task 8: `RuleReconciler`, `PlaybookReconciler`, `PlanSink`, `NewKinds`, `writeReady`.
- Tasks 9 and 10: `servertest.Options` and `servertest.Start`; `newResults`, `newBodies`, `newSpokes`; `hub.Options` (with `Catalog`), `Hub` with `New`, `Start`, `Catalog`, `SetPlan`, `DeletePlan`, `PlaybookChanges`, and `RunsStarted` in `export_test.go`.

**Skipped:**
- Reports, the report builder and the fleet view (phase 5); a cluster out of reach (phase 6).
- Asking a collector about a key with no record, and a collector's source changing (phase 3).
- Metrics of the engine (phase 8).
- Caching results between runs beyond writing nothing that is unchanged (section 11): a rerun evaluates again.
- A limit on the results of one run; the live run measures it.
