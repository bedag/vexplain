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
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	eventsv1 "k8s.io/api/events/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/cli-utils/pkg/kstatus/status"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	hubconfig "github.com/bedag/vexplain/internal/controller/hub/config"
	"github.com/bedag/vexplain/internal/engine"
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

// movingCatalog moves the generation of plans with each type that it answers, as a heartbeat that declares a type and
// lands in the hub while a playbook compiles moves the catalog's.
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
	pb      *configv1beta1.Playbook
	rules   map[string]*configv1beta1.Rule
	catalog *playbooktest.Catalog
}

// newFixtures returns pb, every Rule of playbooktest and its catalog.
func newFixtures(pb *configv1beta1.Playbook) fixtures {
	return fixtures{pb: pb, rules: playbooktest.Rules(), catalog: playbooktest.NewCatalog()}
}

// playbookEnv is a Playbook controller over a fake client, with the catalog of its fixtures and playbooktest's kinds.
type playbookEnv struct {
	client client.Client
	plans  *plans
	events chan string
	r      *hubconfig.PlaybookReconciler
}

// errTriage is what checkTriage finds wrong with a triage section.
var errTriage = errors.New("validations[wrong]: it doesn't compile")

// checkTriage stands for the triage plane's check of a playbook's triage section: one with a validation named wrong is
// wrong.
func checkTriage(triage *configv1beta1.PlaybookTriage) error {
	for _, v := range triage.Validations {
		if v.Name == "wrong" {
			return errTriage
		}
	}
	return nil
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
	recorder := events.NewFakeRecorder(10)
	e := &playbookEnv{client: c, plans: &plans{held: map[string]*playbook.Plan{}}, events: recorder.Events}
	e.r = &hubconfig.PlaybookReconciler{
		Client: c, Scheme: c.Scheme(), Catalog: f.catalog, Kinds: playbooktest.NewKinds(), Plans: e.plans,
		Triage: checkTriage, Recorder: recorder,
	}
	return e
}

// reconcile reconciles the playbook name, and returns the result and the playbook as the client holds it then.
func (e *playbookEnv) reconcile(t *testing.T, name string) (ctrl.Result, *configv1beta1.Playbook) {
	t.Helper()
	result, err := e.r.Reconcile(t.Context(), requestFor(name))
	require.NoError(t, err)
	var got configv1beta1.Playbook
	require.NoError(t, e.client.Get(t.Context(), client.ObjectKey{Name: name}, &got))
	return result, &got
}

// edit changes the playbook name as change says, and gives it the next generation, as the API server does.
func (e *playbookEnv) edit(t *testing.T, name string, change func(*configv1beta1.PlaybookSpec)) {
	t.Helper()
	var pb configv1beta1.Playbook
	require.NoError(t, e.client.Get(t.Context(), client.ObjectKey{Name: name}, &pb))
	change(&pb.Spec)
	pb.Generation++
	require.NoError(t, e.client.Update(t.Context(), &pb))
}

// failWrites lets the controller's next n writes of a status fail with errWrite.
func (e *playbookEnv) failWrites(n int) {
	e.r.Client = interceptor.NewClient(e.client.(client.WithWatch), interceptor.Funcs{
		SubResourceUpdate: func(ctx context.Context, c client.Client, subresource string, obj client.Object,
			opts ...client.SubResourceUpdateOption) error {
			if n > 0 {
				n--
				return errWrite
			}
			return c.SubResource(subresource).Update(ctx, obj, opts...)
		},
	})
}

// told returns the events since it was last called.
func (e *playbookEnv) told() []string {
	var out []string
	for len(e.events) > 0 {
		out = append(out, <-e.events)
	}
	return out
}

func TestAReadyPlaybookIsCurrentAndPublishesItsPlan(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	e := newPlaybookEnv(t, f)

	result, got := e.reconcile(t, f.pb.Name)

	require.Zero(t, result)
	ready := readyIn(t, got.Status.Conditions)
	require.Equal(t, metav1.ConditionTrue, ready.Status)
	require.Equal(t, configv1beta1.ReasonValid, ready.Reason)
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

// unknownKind is a kind that the platform doesn't serve and no collector introduces.
var unknownKind = schema.GroupKind{Group: "example.com", Kind: "Unknown"}

// The plan of a playbook that isn't Ready is set too, so that its subjects' results say why in place of what they last
// said. A kind that isn't found yet is looked for again a minute later, since nothing else would compile the playbook
// again once a CRD that serves it is installed.
func TestAPlaybookThatIsntReadyIsStalledAndPublishesItsPlan(t *testing.T) {
	tests := []struct {
		name         string
		playbook     func() *configv1beta1.Playbook
		change       func(fixtures)
		reason       string
		requeueAfter time.Duration
	}{
		{"a Rule that doesn't exist", playbooktest.RoleReview,
			func(f fixtures) { delete(f.rules, playbooktest.ReadOnly) }, configv1beta1.ReasonRuleNotFound, 0},
		{"a Rule that compiles alone, and reads the finding of a playbook without findings", playbooktest.RoleReview,
			func(f fixtures) { f.rules[playbooktest.ReadOnly].Spec.Condition = "finding.verbs.size() > 0" },
			configv1beta1.ReasonRuleInvalid, 0},
		{"a subject kind that is neither a Kubernetes kind nor introduced", playbooktest.RoleReview,
			func(f fixtures) { f.pb.Spec.Subject = playbooktest.APIKind(unknownKind) },
			configv1beta1.ReasonKindNotFound, time.Minute},
		{"a findings type that nothing produces", playbooktest.CVEs,
			func(f fixtures) { f.catalog.RemoveType(playbooktest.VulnerablePackages) },
			configv1beta1.ReasonFindingsNotProduced, 0},
		{"a namespace selector that doesn't parse", playbooktest.RoleReview,
			func(f fixtures) { f.pb.Spec.Match = &configv1beta1.PlaybookMatch{Namespaces: badSelector()} },
			configv1beta1.ReasonInvalid, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixtures(tc.playbook())
			tc.change(f)
			e := newPlaybookEnv(t, f)

			result, got := e.reconcile(t, f.pb.Name)

			require.Equal(t, ctrl.Result{RequeueAfter: tc.requeueAfter}, result)
			ready := readyIn(t, got.Status.Conditions)
			require.Equal(t, metav1.ConditionFalse, ready.Status)
			require.Equal(t, tc.reason, ready.Reason)
			require.True(t, meta.IsStatusConditionTrue(got.Status.Conditions, configv1beta1.ConditionStalled))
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
// than a condition takes. It is cut in characters, as the engine cuts the results that repeat it: the fixture's
// two-byte characters make the cut message longer in bytes than in characters.
func TestAPlaybookCutsALongMessage(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	f.rules[playbooktest.ReadOnly].Spec.Condition =
		strings.Repeat("finding.read == 'éé' || ", 60) + "finding.read == 'éé'"
	e := newPlaybookEnv(t, f)

	_, got := e.reconcile(t, f.pb.Name)

	ready := readyIn(t, got.Status.Conditions)
	require.Equal(t, configv1beta1.ReasonRuleInvalid, ready.Reason)
	full := e.plans.held[f.pb.Name].Readiness().Message
	require.Greater(t, utf8.RuneCountInString(full), messageLimit, "the fixture must be too long")
	require.Equal(t, messageLimit, utf8.RuneCountInString(ready.Message))
	require.Greater(t, len(ready.Message), messageLimit, "the cut counts characters, not bytes")
	require.True(t, utf8.ValidString(ready.Message))
	require.True(t, strings.HasSuffix(ready.Message, "..."), ready.Message)
	require.True(t, strings.HasPrefix(full, strings.TrimSuffix(ready.Message, "...")))
}

func TestUnfedRulesShowInTheStatus(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	f.catalog.RemoveType(playbooktest.Grants)
	e := newPlaybookEnv(t, f)

	_, got := e.reconcile(t, f.pb.Name)

	require.Equal(t, []string{playbooktest.PlatformDefault, playbooktest.ReadOnly}, got.Status.UnfedRules)
	require.True(t, meta.IsStatusConditionTrue(got.Status.Conditions, configv1beta1.ConditionReady),
		"rules that nothing feeds leave the playbook Ready")
	require.Equal(t, status.CurrentStatus, kstatus(t, got))

	// A collector comes to produce the type: only the list changes, while Ready and the generation stay, and the status
	// is written for the list alone.
	f.catalog.SetType(playbooktest.Grants, playbook.Type{Subjects: []schema.GroupKind{playbooktest.Role}})
	_, fed := e.reconcile(t, f.pb.Name)
	require.Empty(t, fed.Status.UnfedRules)
	require.Equal(t, readyIn(t, got.Status.Conditions), readyIn(t, fed.Status.Conditions))
	require.Equal(t, ptr.To[int64](1), fed.Status.ObservedGeneration)
	require.NotEqual(t, got.ResourceVersion, fed.ResourceVersion)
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

// Until the catalog has loaded, a type that it doesn't know yet would read as one that nothing produces. A playbook
// that has a status keeps it meanwhile, so that a start of the manager changes no status.
func TestNothingIsWrittenBeforeTheCatalogIsLoaded(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	e := newPlaybookEnv(t, f)
	_, before := e.reconcile(t, f.pb.Name)
	// The manager starts again: its engine holds no plan, and its catalog hasn't loaded.
	e.plans.held = map[string]*playbook.Plan{}
	f.catalog.SetSynced(false)

	result, got := e.reconcile(t, f.pb.Name)

	require.Equal(t, ctrl.Result{RequeueAfter: 5 * time.Second}, result)
	require.Equal(t, before.ResourceVersion, got.ResourceVersion, "the status isn't written")
	require.Empty(t, e.plans.held)
}

// kstatus reads an object without a status as current, so a playbook that the controller never checked says, while
// the catalog loads, that it is in progress.
func TestANewPlaybookIsReconcilingWhileTheCatalogLoads(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	f.catalog.SetSynced(false)
	e := newPlaybookEnv(t, f)

	result, got := e.reconcile(t, f.pb.Name)

	require.Equal(t, ctrl.Result{RequeueAfter: 5 * time.Second}, result)
	ready := readyIn(t, got.Status.Conditions)
	require.Equal(t, metav1.ConditionUnknown, ready.Status)
	require.Equal(t, configv1beta1.ReasonCatalogLoading, ready.Reason)
	require.Equal(t, "the engine hasn't loaded the hub's evidence yet", ready.Message)
	require.True(t, meta.IsStatusConditionTrue(got.Status.Conditions, configv1beta1.ConditionReconciling))
	require.Equal(t, status.InProgressStatus, kstatus(t, got))
	require.Empty(t, e.plans.held)

	// Once the catalog has loaded, the playbook is compiled.
	f.catalog.SetSynced(true)
	_, got = e.reconcile(t, f.pb.Name)
	require.Equal(t, configv1beta1.ReasonValid, readyIn(t, got.Status.Conditions).Reason)
	require.Equal(t, status.CurrentStatus, kstatus(t, got))
	require.Contains(t, e.plans.held, f.pb.Name)
}

// A heartbeat that declares a type can land in the hub while a playbook compiles, after the compile asked for the type:
// the plan may have missed it, and the hub tells only the playbooks whose plans it holds of a type that changed.
func TestAPlaybookIsCompiledAgainWhenTheCatalogMovedMeanwhile(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	e := newPlaybookEnv(t, f)
	e.r.Catalog = movingCatalog{Catalog: f.catalog, plans: e.plans}

	result, _ := e.reconcile(t, f.pb.Name)

	require.Equal(t, ctrl.Result{RequeueAfter: 5 * time.Second}, result)
	require.Contains(t, e.plans.held, f.pb.Name, "the plan is set all the same")

	t.Run("whose subject kind isn't found either: the shorter wait wins", func(t *testing.T) {
		f := newFixtures(playbooktest.RoleReview())
		f.pb.Spec.Subject = playbooktest.APIKind(unknownKind)
		e := newPlaybookEnv(t, f)
		e.r.Catalog = movingCatalog{Catalog: f.catalog, plans: e.plans}

		result, got := e.reconcile(t, f.pb.Name)

		require.Equal(t, configv1beta1.ReasonKindNotFound, readyIn(t, got.Status.Conditions).Reason)
		require.Equal(t, ctrl.Result{RequeueAfter: 5 * time.Second}, result)
	})
}

// queuing is a PlanSink over an engine, which keeps the runs that each plan queued, with a catalog generation that a
// test moves.
type queuing struct {
	*engine.Engine
	generation uint64
	queued     [][]engine.Key
}

func (q *queuing) SetPlan(p *playbook.Plan)  { q.queued = append(q.queued, q.Engine.SetPlan(p)) }
func (q *queuing) CatalogGeneration() uint64 { return q.generation }

// The controller compiles a playbook again after a while, as one that names a kind which isn't found: from the same
// Playbook, Rules and catalog, its plan queues no run. A change of the catalog moves its generation, after which the
// plan queues them again.
func TestARequeueThatCompilesTheSamePlanQueuesNoRun(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	e := newPlaybookEnv(t, f)
	sink := &queuing{Engine: engine.New(engine.Options{Catalog: f.catalog})}
	e.r.Plans = sink
	admin := playbook.Ref{Group: playbooktest.Role.Group, Kind: playbooktest.Role.Kind, Name: "admin"}
	sink.Put(playbook.Record{Name: "grants-admin", Type: playbooktest.Grants, Subject: admin})

	e.reconcile(t, f.pb.Name)
	e.reconcile(t, f.pb.Name)
	sink.generation++ // as when a collector comes to declare a type
	e.reconcile(t, f.pb.Name)

	adminReview := []engine.Key{{Playbook: f.pb.Name, Subject: admin}}
	require.Equal(t, [][]engine.Key{adminReview, nil, adminReview}, sink.queued)
}

// failingKinds is a playbook.Kinds whose discovery of the API fails.
type failingKinds struct{}

func (failingKinds) Kubernetes(schema.GroupKind) (bool, error) { return false, errDiscovery }

// A failed discovery says nothing of the kinds: the error goes back to controller-runtime, which tries again with a
// back-off, and nothing is set or written meanwhile.
func TestAPlaybookIsCompiledAgainWhenKindsFail(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	e := newPlaybookEnv(t, f)
	e.r.Kinds = failingKinds{}

	_, err := e.r.Reconcile(t.Context(), requestFor(f.pb.Name))

	require.ErrorIs(t, err, errDiscovery)
	require.Empty(t, e.plans.held)
	var got configv1beta1.Playbook
	require.NoError(t, e.client.Get(t.Context(), client.ObjectKey{Name: f.pb.Name}, &got))
	require.Empty(t, got.Status.Conditions)
	require.Nil(t, got.Status.ObservedGeneration)
}

func TestARuleReachesThePlaybooksThatNameIt(t *testing.T) {
	readOnlyRoles := playbooktest.RoleReview()
	readOnlyRoles.Name = "read-only-roles"
	readOnlyRoles.Spec.Rules = []configv1beta1.PlaybookRule{{Rule: playbooktest.ReadOnly}}
	e := newPlaybookEnv(t, newFixtures(playbooktest.RoleReview()), readOnlyRoles, playbooktest.CVEs())

	got := e.r.PlaybooksNaming(t.Context(), playbooktest.Rules()[playbooktest.ReadOnly])

	require.ElementsMatch(t, []reconcile.Request{requestFor("role-review"), requestFor("read-only-roles")}, got)
}

// errWrite is the error of an API server that takes no status.
var errWrite = errors.New("the status can't be written")

// triageEvent is the event of a section in which checkTriage finds something wrong.
const triageEvent = "Warning PlaybookTriageInvalid validations[wrong]: it doesn't compile"

// triageWith returns a triage section with one validation, of the name given.
func triageWith(validation string) *configv1beta1.PlaybookTriage {
	return &configv1beta1.PlaybookTriage{
		AgentProfileRef: configv1beta1.AgentProfileReference{Name: "default"},
		Validations:     []configv1beta1.TriageValidation{{Name: validation, Expression: "true", Message: "No."}},
	}
}

// requireTriage requires that got says of its triage section what checkTriage found at the generation.
func requireTriage(t *testing.T, got *configv1beta1.Playbook, valid bool, generation int64) {
	t.Helper()
	c := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionTriageValid)
	require.NotNil(t, c, "a TriageValid condition")
	want := metav1.Condition{Type: configv1beta1.ConditionTriageValid, Status: metav1.ConditionFalse,
		Reason: configv1beta1.ReasonInvalid, Message: errTriage.Error(), ObservedGeneration: generation,
		LastTransitionTime: c.LastTransitionTime}
	if valid {
		want.Status, want.Reason = metav1.ConditionTrue, configv1beta1.ReasonValid
		want.Message = "The triage section's expressions compile."
	}
	require.Equal(t, want, *c)
}

func TestTheTriageConditionSaysWhatIsWrong(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	f.pb.Spec.Triage = triageWith("wrong")
	e := newPlaybookEnv(t, f)

	_, got := e.reconcile(t, f.pb.Name)

	requireTriage(t, got, false, 1)
	require.Equal(t, metav1.ConditionTrue, readyIn(t, got.Status.Conditions).Status, "the rules keep judging")
	require.Equal(t, status.CurrentStatus, kstatus(t, got))
	require.Contains(t, e.plans.held, f.pb.Name)
	require.Equal(t, []string{triageEvent}, e.told())

	_, again := e.reconcile(t, f.pb.Name)
	require.Equal(t, got.ResourceVersion, again.ResourceVersion, "a second look writes nothing")
	require.Empty(t, e.told())

	// An edit that leaves it wrong isn't told again: the condition was false already.
	e.edit(t, f.pb.Name, func(s *configv1beta1.PlaybookSpec) { s.Rules = s.Rules[:1] })
	_, got = e.reconcile(t, f.pb.Name)
	requireTriage(t, got, false, 2)
	require.Empty(t, e.told())

	e.edit(t, f.pb.Name, func(s *configv1beta1.PlaybookSpec) { s.Triage = triageWith("mended") })
	_, got = e.reconcile(t, f.pb.Name)
	requireTriage(t, got, true, 3)
	require.Empty(t, e.told())

	e.edit(t, f.pb.Name, func(s *configv1beta1.PlaybookSpec) { s.Triage = triageWith("wrong") })
	_, got = e.reconcile(t, f.pb.Name)
	requireTriage(t, got, false, 4)
	require.Equal(t, []string{triageEvent}, e.told(), "it turned false again")
}

func TestALongMessageOfTheTriageConditionIsCut(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	f.pb.Spec.Triage = triageWith("any")
	e := newPlaybookEnv(t, f)
	e.r.Triage = func(*configv1beta1.PlaybookTriage) error { return errors.New(strings.Repeat("é", 2*messageLimit)) }

	_, got := e.reconcile(t, f.pb.Name)

	c := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionTriageValid)
	require.NotNil(t, c)
	require.Equal(t, messageLimit, utf8.RuneCountInString(c.Message))
	// The events API counts the bytes of a note, and refuses the event of a longer one.
	told := e.told()
	require.Len(t, told, 1)
	note, found := strings.CutPrefix(told[0], "Warning PlaybookTriageInvalid ")
	require.True(t, found, told[0])
	require.LessOrEqual(t, len(note), messageLimit)
	require.True(t, utf8.ValidString(note))
}

// The check needs the playbook's text alone. A catalog that hasn't loaded, or a cluster that the hub can't reach, holds
// it up neither for a new playbook nor for one that was edited.
func TestTheTriageSectionIsCheckedBeforeTheCatalogIsRead(t *testing.T) {
	for name, hold := range map[string]func(fixtures, *playbookEnv){
		"the catalog isn't synced": func(f fixtures, _ *playbookEnv) { f.catalog.SetSynced(false) },
		"no cluster is read": func(_ fixtures, e *playbookEnv) {
			e.r.Kinds = clusters.Kinds(clusters.NewRegistry(), e.client)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixtures(playbooktest.CVEs())
			f.pb.Spec.Triage = triageWith("wrong")
			e := newPlaybookEnv(t, f, spokeOf("cluster-a"))
			hold(f, e)

			_, got := e.reconcile(t, f.pb.Name)

			require.Equal(t, metav1.ConditionUnknown, readyIn(t, got.Status.Conditions).Status)
			require.Equal(t, status.InProgressStatus, kstatus(t, got))
			requireTriage(t, got, false, 1)

			e.edit(t, f.pb.Name, func(s *configv1beta1.PlaybookSpec) { s.Triage = triageWith("mended") })
			_, got = e.reconcile(t, f.pb.Name)
			requireTriage(t, got, true, 2)
			require.Equal(t, status.InProgressStatus, kstatus(t, got), "the rules aren't compiled yet")
			require.Empty(t, e.plans.held)
		})
	}
}

func TestTheRulesTakeEffectWhenTheTriageConditionCantBeWritten(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	f.pb.Spec.Triage = triageWith("right")
	e := newPlaybookEnv(t, f)
	e.reconcile(t, f.pb.Name)
	require.Equal(t, []string{playbooktest.PlatformDefault, playbooktest.ReadOnly}, e.plans.held[f.pb.Name].Order())

	e.edit(t, f.pb.Name, func(s *configv1beta1.PlaybookSpec) { s.Rules, s.Triage = s.Rules[:1], triageWith("wrong") })
	e.failWrites(2)
	result, err := e.r.Reconcile(t.Context(), requestFor(f.pb.Name))

	require.ErrorIs(t, err, errWrite)
	require.Zero(t, result)
	require.Equal(t, []string{playbooktest.PlatformDefault}, e.plans.held[f.pb.Name].Order())
	require.Empty(t, e.told(), "nothing is told that the status doesn't say")
}

// The write of Ready comes after that of the triage condition, on the same object. Where only the first fails, the
// second must not store the condition on the side: it would be false without its event, and no retry would tell it.
func TestTheEventComesOnceTheTriageConditionIsWritten(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	f.pb.Spec.Triage = triageWith("right")
	e := newPlaybookEnv(t, f)
	e.reconcile(t, f.pb.Name)
	e.edit(t, f.pb.Name, func(s *configv1beta1.PlaybookSpec) { s.Triage = triageWith("wrong") })

	e.failWrites(1)
	_, err := e.r.Reconcile(t.Context(), requestFor(f.pb.Name))

	require.ErrorIs(t, err, errWrite)
	require.Empty(t, e.told())
	var got configv1beta1.Playbook
	require.NoError(t, e.client.Get(t.Context(), client.ObjectKey{Name: f.pb.Name}, &got))
	require.Equal(t, int64(2), readyIn(t, got.Status.Conditions).ObservedGeneration)
	requireTriage(t, &got, true, 1)

	_, after := e.reconcile(t, f.pb.Name)
	requireTriage(t, after, false, 2)
	require.Equal(t, []string{triageEvent}, e.told())
}

func TestTheTriageConditionGoesWithTheSection(t *testing.T) {
	f := newFixtures(playbooktest.RoleReview())
	f.pb.Spec.Triage = triageWith("wrong")
	e := newPlaybookEnv(t, f)
	_, got := e.reconcile(t, f.pb.Name)
	requireTriage(t, got, false, 1)

	e.edit(t, f.pb.Name, func(s *configv1beta1.PlaybookSpec) { s.Triage = nil })
	_, got = e.reconcile(t, f.pb.Name)

	require.Nil(t, meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionTriageValid))
	require.Equal(t, int64(2), readyIn(t, got.Status.Conditions).ObservedGeneration)
}

// The suite's manager is wired as a hub's, so this is the triage plane's own check, and a real API server's events.
var _ = Describe("A playbook's triage section", func() {
	It("is checked where it is written, and told in an event", func() {
		pb := playbooktest.RoleReview()
		pb.ObjectMeta = metav1.ObjectMeta{Name: apiName("triage")}
		pb.Spec.Triage = triageWith("wrong")
		pb.Spec.Triage.Validations[0].Expression = "evidence.sbon.exists(r, true)"
		createObject(pb)

		const message = `validations[wrong]: no type under include has the name "sbon" (there are none)`
		Eventually(func(g Gomega) {
			var got configv1beta1.Playbook
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pb), &got)).To(Succeed())
			c := meta.FindStatusCondition(got.Status.Conditions, configv1beta1.ConditionTriageValid)
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(c.Message).To(Equal(message))
			var list eventsv1.EventList
			g.Expect(k8sClient.List(ctx, &list, client.MatchingFields{"reason": "PlaybookTriageInvalid"})).To(Succeed())
			g.Expect(list.Items).To(ContainElement(And(
				HaveField("Regarding.Name", pb.Name), HaveField("Note", message))))
		}, waitTimeout, waitPoll).Should(Succeed())
	})
})

// errDiscovery is the error of a RESTMapper whose discovery of the API fails.
var errDiscovery = errors.New("the discovery of the API failed")

// serving returns the snapshot of a cluster's discovery that maps kinds, as namespaced kinds, and no other.
func serving(kinds ...schema.GroupVersionKind) meta.RESTMapper {
	versions := make([]schema.GroupVersion, len(kinds))
	for i, kind := range kinds {
		versions[i] = kind.GroupVersion()
	}
	m := meta.NewDefaultRESTMapper(versions)
	for _, kind := range kinds {
		m.Add(kind, meta.RESTScopeNamespace)
	}
	return m
}

// The reports of a playbook go into the hub's clusters, so its report kinds are the kinds of all of them: one that the
// hub's own cluster doesn't serve, but another of its clusters does, leaves the playbook Ready. A Spoke whose discovery
// the hub hasn't read yet says nothing: the playbook waits for it, and is KindNotFound only once every cluster has said
// that it doesn't serve the kind.
func TestAReportKindThatAnotherClusterServesLeavesThePlaybookReady(t *testing.T) {
	f := newFixtures(playbooktest.CVEs()) // of Images, which a collector introduces, reported on Deployments
	e := newPlaybookEnv(t, f, spokeOf("cluster-a"), spokeOf("cluster-b"))
	registry := clusters.NewRegistry()
	registry.SetMapper("cluster-a", serving(rbacv1.SchemeGroupVersion.WithKind("Role")))
	e.r.Kinds = clusters.Kinds(registry, e.client)

	requireWaiting(t, e, f.pb.Name, "cluster-b")

	registry.SetMapper("cluster-b", serving(rbacv1.SchemeGroupVersion.WithKind("Role")))
	_, got := e.reconcile(t, f.pb.Name)
	require.Equal(t, configv1beta1.ReasonKindNotFound, readyIn(t, got.Status.Conditions).Reason,
		"no cluster serves Deployments")

	registry.SetMapper("cluster-b", serving(appsv1.SchemeGroupVersion.WithKind("Deployment")))
	_, got = e.reconcile(t, f.pb.Name)
	ready := readyIn(t, got.Status.Conditions)
	require.Equal(t, metav1.ConditionTrue, ready.Status)
	require.Equal(t, configv1beta1.ReasonValid, ready.Reason)
	require.Equal(t, status.CurrentStatus, kstatus(t, got))
}

// The kinds of the hub are those of the clusters whose discovery it knows. After a restart it knows none yet: a
// playbook waits, with no plan, and a cluster's first snapshot compiles it again at once. A
// hub with no Spoke has no playbook Ready, and says why, while the engine holds the plan as it holds any that isn't
// Ready; the last Spoke's going compiles every playbook again at once.
func TestThePlaybooksFollowTheClustersWhoseDiscoveryTheHubKnows(t *testing.T) {
	f := newFixtures(playbooktest.CVEs())
	spoke := spokeOf("cluster-a")
	e := newPlaybookEnv(t, f, spoke)
	registry := clusters.NewRegistry() // as after a restart
	e.r.Kinds, e.r.Clusters = clusters.Kinds(registry, e.client), registry.Changed()
	queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]())
	t.Cleanup(queue.ShutDown)
	require.NoError(t, e.r.WatchClusters(t.Context(), queue))

	requireWaiting(t, e, f.pb.Name, "cluster-a")

	registry.SetMapper("cluster-a", serving(appsv1.SchemeGroupVersion.WithKind("Deployment")))
	require.Equal(t, requestFor(f.pb.Name), next(t, queue), "the first snapshot queues the playbook")
	_, got := e.reconcile(t, f.pb.Name)
	require.Equal(t, metav1.ConditionTrue, readyIn(t, got.Status.Conditions).Status)

	require.NoError(t, e.client.Delete(t.Context(), spoke))
	registry.Forget("cluster-a")
	require.Equal(t, requestFor(f.pb.Name), next(t, queue), "the last Spoke's going queues the playbook")
	_, got = e.reconcile(t, f.pb.Name)
	ready := readyIn(t, got.Status.Conditions)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, configv1beta1.ReasonKindNotFound, ready.Reason)
	require.Contains(t, ready.Message, "no cluster serves the report kind apps/Deployment")
	require.False(t, e.plans.held[f.pb.Name].Readiness().Ready, "the engine holds the plan, which isn't Ready")
}

// requireWaiting requires that a reconcile of the new playbook name, whose kinds a cluster that the hub hasn't read yet
// may serve, sets no plan, and gives the playbook Ready Unknown, with reason ClustersLoading and a message that names
// the clusters unread, and Reconciling, since kstatus reads an object without a status as current. The playbook is
// compiled again after a minute, unless a cluster's first snapshot compiles it again before.
func requireWaiting(t *testing.T, e *playbookEnv, name, unread string) {
	t.Helper()
	result, got := e.reconcile(t, name)
	require.Equal(t, ctrl.Result{RequeueAfter: time.Minute}, result)
	require.Empty(t, e.plans.held)
	ready := readyIn(t, got.Status.Conditions)
	require.Equal(t, metav1.ConditionUnknown, ready.Status)
	require.Equal(t, configv1beta1.ReasonClustersLoading, ready.Reason)
	require.Equal(t, "the hub hasn't read yet what these clusters serve: "+unread+", which may serve the kind "+
		"Deployment.apps", ready.Message)
	require.True(t, meta.IsStatusConditionTrue(got.Status.Conditions, configv1beta1.ConditionReconciling))
	require.Equal(t, status.InProgressStatus, kstatus(t, got))
}

// A Spoke that is never Ready leaves its cluster unread for as long, so a new playbook whose kinds no read cluster
// serves says why it waits, and names the clusters unread alone. One that has a status keeps it, as while the catalog
// loads, so that a start of the manager changes no status, and it waits with no plan too.
func TestAPlaybookWaitsForTheClustersThatTheHubHasntRead(t *testing.T) {
	f := newFixtures(playbooktest.CVEs()) // of Images, which a collector introduces, reported on Deployments
	e := newPlaybookEnv(t, f, spokeOf("cluster-a"), spokeOf("cluster-b"), spokeOf("cluster-c"))
	registry := clusters.NewRegistry()
	registry.SetMapper("cluster-a", serving(rbacv1.SchemeGroupVersion.WithKind("Role")))
	e.r.Kinds = clusters.Kinds(registry, e.client)

	requireWaiting(t, e, f.pb.Name, "cluster-b, cluster-c")

	for _, cluster := range []string{"cluster-b", "cluster-c"} {
		registry.SetMapper(cluster, serving(appsv1.SchemeGroupVersion.WithKind("Deployment")))
	}
	_, before := e.reconcile(t, f.pb.Name)
	require.Equal(t, metav1.ConditionTrue, readyIn(t, before.Status.Conditions).Status)
	// The manager starts again: its engine holds no plan, and its registry nothing of the clusters.
	e.plans.held = map[string]*playbook.Plan{}
	e.r.Kinds = clusters.Kinds(clusters.NewRegistry(), e.client)

	result, got := e.reconcile(t, f.pb.Name)

	require.Equal(t, ctrl.Result{RequeueAfter: time.Minute}, result)
	require.Equal(t, before.ResourceVersion, got.ResourceVersion, "the status isn't written")
	require.Empty(t, e.plans.held)
}

// spokeOf returns the Spoke of the cluster named.
func spokeOf(name string) *configv1beta1.Spoke {
	return &configv1beta1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

// next returns the next request of q, which it waits for.
func next(t *testing.T, q workqueue.TypedInterface[reconcile.Request]) reconcile.Request {
	t.Helper()
	got := make(chan reconcile.Request, 1)
	go func() {
		r, _ := q.Get()
		q.Done(r)
		got <- r
	}()
	select {
	case r := <-got:
		return r
	case <-time.After(10 * time.Second):
		require.FailNow(t, "no playbook was queued")
		return reconcile.Request{}
	}
}
