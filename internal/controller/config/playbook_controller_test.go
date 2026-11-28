/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package config_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/cli-utils/pkg/kstatus/status"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configcontroller "github.com/bedag/vexplain/internal/controller/config"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
)

// plans is a PlanSink that holds the plans that it is given, by name, as the engine does, with a catalog generation
// that a test moves.
type plans struct {
	held       map[string]*playbook.Plan
	generation uint64
}

func (p *plans) SetPlan(plan *playbook.Plan) { p.held[plan.Name()] = plan }
func (p *plans) DeletePlan(name string)      { delete(p.held, name) }
func (p *plans) CatalogGeneration() uint64   { return p.generation }

// movingCatalog moves the generation of plans with each type that it answers, as a type's first record that lands in
// the hub while a playbook compiles moves the engine's.
type movingCatalog struct {
	*playbooktest.Catalog
	plans *plans
}

func (c movingCatalog) Type(evidenceType string) (playbook.Type, bool) {
	c.plans.generation++
	return c.Catalog.Type(evidenceType)
}

// fixtures are what a test starts from: a playbook, the Rules in the cluster by name, and the catalog.
type fixtures struct {
	pb      *configv1alpha1.Playbook
	rules   map[string]*configv1alpha1.Rule
	catalog *playbooktest.Catalog
}

// newFixtures returns pb, every Rule of playbooktest and its catalog.
func newFixtures(pb *configv1alpha1.Playbook) fixtures {
	return fixtures{pb: pb, rules: playbooktest.Rules(), catalog: playbooktest.NewCatalog()}
}

// playbookEnv is a Playbook controller over a fake client, with the catalog of its fixtures and playbooktest's kinds.
type playbookEnv struct {
	client client.Client
	plans  *plans
	r      *configcontroller.PlaybookReconciler
}

// newPlaybookEnv returns the environment of a test whose cluster holds the fixtures' playbook at generation 1, as the
// API server holds a new object, their Rules, and others.
func newPlaybookEnv(t *testing.T, f fixtures, others ...client.Object) *playbookEnv {
	t.Helper()
	f.pb.Generation = 1
	objs := append([]client.Object{f.pb}, others...)
	for _, rule := range f.rules {
		objs = append(objs, rule)
	}
	c := newFakeClient(t, objs...)
	e := &playbookEnv{client: c, plans: &plans{held: map[string]*playbook.Plan{}}}
	e.r = &configcontroller.PlaybookReconciler{
		Client: c, Scheme: c.Scheme(), Catalog: f.catalog, Kinds: playbooktest.NewKinds(), Plans: e.plans,
	}
	return e
}

// reconcile reconciles the playbook name, and returns the result and the playbook as the client holds it then.
func (e *playbookEnv) reconcile(t *testing.T, name string) (ctrl.Result, *configv1alpha1.Playbook) {
	t.Helper()
	result, err := e.r.Reconcile(t.Context(), requestFor(name))
	require.NoError(t, err)
	var got configv1alpha1.Playbook
	require.NoError(t, e.client.Get(t.Context(), client.ObjectKey{Name: name}, &got))
	return result, &got
}

func TestAReadyPlaybookIsCurrentAndPublishesItsPlan(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	e := newPlaybookEnv(t, f)

	result, got := e.reconcile(t, f.pb.Name)

	require.Zero(t, result)
	ready := readyIn(t, got.Status.Conditions)
	require.Equal(t, metav1.ConditionTrue, ready.Status)
	require.Equal(t, configv1alpha1.ReasonValid, ready.Reason)
	require.Equal(t, int64(1), ready.ObservedGeneration)
	require.Equal(t, ptr.To[int64](1), got.Status.ObservedGeneration)
	require.Empty(t, got.Status.UnfedRules)
	require.Equal(t, status.CurrentStatus, kstatus(t, got))
	plan := e.plans.held["role-review"]
	require.NotNil(t, plan)
	require.True(t, plan.Readiness().Ready)

	_, again := e.reconcile(t, f.pb.Name)
	require.Equal(t, got.ResourceVersion, again.ResourceVersion, "an unchanged playbook isn't written again")
}

// The plan of a playbook that isn't Ready is set too, so that its subjects' results say why in place of what they last
// said.
func TestAPlaybookThatIsntReadyIsStalledAndPublishesItsPlan(t *testing.T) {
	tests := []struct {
		name     string
		playbook func() *configv1alpha1.Playbook
		change   func(fixtures)
		reason   string
	}{
		{"a Rule that doesn't exist", playbooktest.RoleReview,
			func(f fixtures) { delete(f.rules, playbooktest.ReadOnly) }, configv1alpha1.ReasonRuleNotFound},
		{"a Rule that compiles alone, and reads the finding of a playbook without findings", playbooktest.RoleReview,
			func(f fixtures) { f.rules[playbooktest.ReadOnly].Spec.Condition = "finding.verbs.size() > 0" },
			configv1alpha1.ReasonRuleInvalid},
		{"a subject kind that is neither a Kubernetes kind nor introduced", playbooktest.RoleReview,
			func(f fixtures) {
				f.pb.Spec.Subject = configv1alpha1.GroupKind{Group: ptr.To("example.com"), Kind: "Unknown"}
			},
			configv1alpha1.ReasonKindNotFound},
		{"a findings type that nothing produces", playbooktest.CVEs,
			func(f fixtures) { f.catalog.RemoveType(playbooktest.VulnerablePackages) },
			configv1alpha1.ReasonFindingsNotProduced},
		{"a namespace selector that doesn't parse", playbooktest.RoleReview,
			func(f fixtures) { f.pb.Spec.Match = &configv1alpha1.PlaybookMatch{Namespaces: badSelector()} },
			configv1alpha1.ReasonInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixtures(tc.playbook())
			tc.change(f)
			e := newPlaybookEnv(t, f)

			result, got := e.reconcile(t, f.pb.Name)

			require.Zero(t, result)
			ready := readyIn(t, got.Status.Conditions)
			require.Equal(t, metav1.ConditionFalse, ready.Status)
			require.Equal(t, tc.reason, ready.Reason)
			require.True(t, meta.IsStatusConditionTrue(got.Status.Conditions, configv1alpha1.ConditionStalled))
			require.Equal(t, status.FailedStatus, kstatus(t, got))
			plan := e.plans.held[f.pb.Name]
			require.NotNil(t, plan)
			readiness := plan.Readiness()
			require.False(t, readiness.Ready)
			require.Equal(t, ready.Reason, readiness.Reason)
			require.Equal(t, ready.Message, readiness.Message)
		})
	}
}

// CEL shows each error with the expression, so a rule that fails all along a long condition gives a message longer
// than a condition takes. It is cut, as the package's other messages are.
func TestAPlaybookCutsALongMessage(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	f.rules[playbooktest.ReadOnly].Spec.Condition = strings.Repeat("finding.read || ", 100) + "finding.read"
	e := newPlaybookEnv(t, f)

	_, got := e.reconcile(t, f.pb.Name)

	ready := readyIn(t, got.Status.Conditions)
	require.Equal(t, configv1alpha1.ReasonRuleInvalid, ready.Reason)
	full := e.plans.held[f.pb.Name].Readiness().Message
	require.Greater(t, len(full), messageLimit, "the fixture must be too long")
	require.LessOrEqual(t, len(ready.Message), messageLimit)
	require.True(t, strings.HasSuffix(ready.Message, "..."), ready.Message)
	require.True(t, strings.HasPrefix(full, strings.TrimSuffix(ready.Message, "...")))
}

func TestUnfedRulesShowInTheStatus(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	f.catalog.RemoveType(playbooktest.Grants)
	e := newPlaybookEnv(t, f)

	_, got := e.reconcile(t, f.pb.Name)

	require.Equal(t, []string{playbooktest.PlatformDefault, playbooktest.ReadOnly}, got.Status.UnfedRules)
	require.True(t, meta.IsStatusConditionTrue(got.Status.Conditions, configv1alpha1.ConditionReady),
		"rules that nothing feeds leave the playbook Ready")
	require.Equal(t, status.CurrentStatus, kstatus(t, got))

	// A collector comes to produce the type: only the list changes, while Ready and the generation stay.
	f.catalog.SetType(playbooktest.Grants, playbook.Type{Subject: playbooktest.Role})
	_, got = e.reconcile(t, f.pb.Name)
	require.Empty(t, got.Status.UnfedRules)
}

func TestADeletedPlaybookWithdrawsItsPlan(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	e := newPlaybookEnv(t, f)
	e.reconcile(t, f.pb.Name)
	require.Contains(t, e.plans.held, f.pb.Name)

	require.NoError(t, e.client.Delete(t.Context(), f.pb))
	result, err := e.r.Reconcile(t.Context(), requestFor(f.pb.Name))

	require.NoError(t, err)
	require.Zero(t, result)
	require.NotContains(t, e.plans.held, f.pb.Name)
}

// Until the catalog has loaded, a type that it doesn't know yet would read as one that nothing produces.
func TestNothingIsWrittenBeforeTheCatalogIsLoaded(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	f.catalog.SetSynced(false)
	e := newPlaybookEnv(t, f)

	result, got := e.reconcile(t, f.pb.Name)

	require.Equal(t, ctrl.Result{RequeueAfter: 5 * time.Second}, result)
	require.Empty(t, got.Status.Conditions)
	require.Nil(t, got.Status.ObservedGeneration)
	require.Empty(t, e.plans.held)
}

// A type's first record can land in the hub while a playbook compiles, after the compile asked for the type: the plan
// may have missed it, and the hub tells only the playbooks whose plans it holds of a type that changed.
func TestAPlaybookIsCompiledAgainWhenTheCatalogMovedMeanwhile(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	e := newPlaybookEnv(t, f)
	e.r.Catalog = movingCatalog{Catalog: f.catalog, plans: e.plans}

	result, _ := e.reconcile(t, f.pb.Name)

	require.NotZero(t, result.RequeueAfter)
	require.Contains(t, e.plans.held, f.pb.Name, "the plan is set all the same")
}

func TestARuleReachesThePlaybooksThatNameIt(t *testing.T) {
	readOnlyRoles := playbooktest.RoleReview()
	readOnlyRoles.Name = "read-only-roles"
	readOnlyRoles.Spec.Rules = []configv1alpha1.PlaybookRule{{Rule: playbooktest.ReadOnly}}
	e := newPlaybookEnv(t, newFixtures(playbooktest.RoleReview()), readOnlyRoles, playbooktest.CVEs())

	got := e.r.PlaybooksNaming(t.Context(), playbooktest.Rules()[playbooktest.ReadOnly])

	require.ElementsMatch(t, []reconcile.Request{requestFor("role-review"), requestFor("read-only-roles")}, got)
}

// errDiscovery is the error of a RESTMapper whose discovery of the API fails.
var errDiscovery = errors.New("the discovery of the API failed")

// failingMapper is a RESTMapper whose discovery of the API fails.
type failingMapper struct{ meta.RESTMapper }

func (failingMapper) RESTMapping(schema.GroupKind, ...string) (*meta.RESTMapping, error) {
	return nil, errDiscovery
}

func TestKindsAskTheRESTMapper(t *testing.T) {
	mapper := meta.NewDefaultRESTMapper([]schema.GroupVersion{rbacv1.SchemeGroupVersion})
	mapper.Add(rbacv1.SchemeGroupVersion.WithKind("Role"), meta.RESTScopeNamespace)
	kinds := configcontroller.NewKinds(mapper)

	ok, err := kinds.Kubernetes(playbooktest.Role)
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = kinds.Kubernetes(schema.GroupKind{Group: "example.com", Kind: "Unknown"})
	require.NoError(t, err)
	require.False(t, ok)

	_, err = configcontroller.NewKinds(failingMapper{mapper}).Kubernetes(playbooktest.Role)
	require.ErrorIs(t, err, errDiscovery, "a failed discovery says nothing of the kind")
}
