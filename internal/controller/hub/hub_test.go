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

package hub

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"
	"k8s.io/utils/clock"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllertest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	"github.com/bedag/vexplain/internal/controller/hub/operations"
	"github.com/bedag/vexplain/internal/ctrlutil"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	sdkcollector "github.com/bedag/vexplain/sdk/collector"
)

// The grants of the role review's Roles, every field present, since a field that untyped data lacks fails a rule.
const (
	viewerGrants       = `{"platformDefault": false, "rules": [{"verbs": ["get", "list"], "resources": ["pods", "secrets"]}]}`
	platformViewGrants = `{"platformDefault": true, "rules": []}`
	broadGrants        = `{"platformDefault": false, "rules": [{"verbs": ["*"], "resources": ["*"]}]}`
	readOnlyGrants     = `{"platformDefault": false, "rules": [{"verbs": ["get"], "resources": ["pods"]}]}`
)

// The Roles of the role review, in team-a of cluster-a.
const viewer, platformView, broad, retired = "viewer", "platform-view", "broad", "retired"

// rbac is the collector of the role review's records.
const rbac = "rbac"

// The namespaces of cluster-a.
const teamA, teamB = "team-a", "team-b"

// underReview is the guard of guarded: it holds a Role open while its attestation says that it is under review.
const underReview = "under-review"

// verdict is what a result says: its outcome, the rule that decided it, and its message.
type verdict struct {
	outcome       fleetv1alpha1.Outcome
	rule, message string
}

// The verdicts of the role review.
var (
	readOnly        = verdict{pass, playbooktest.ReadOnly, "only get, list and watch"}
	platformDefault = verdict{fleetv1alpha1.OutcomeSkip, playbooktest.PlatformDefault, "a role that the platform puts into every namespace"}
	unsettled       = verdict{warn, "", "no rule settled the finding"}
	reviewed        = verdict{warn, underReview, "under review"}
)

// errUnavailable is what a probe of a hub API server that doesn't serve yet fails with.
var errUnavailable = errors.New("the hub API server doesn't serve yet")

// The manager issues the hub API server's certificate on a fresh install, so the server can come after the manager:
// the engine waits for it, and the manager never exits for it.
func TestTheEngineWaitsForTheHubAPIServer(t *testing.T) {
	config, c := serveBeating(t)
	t.Run("a context that ends while it waits ends it without an error", func(t *testing.T) {
		h := New(newManager(t, config), Options{APIPoll: 10 * time.Millisecond,
			Probe: func(context.Context) error { return errUnavailable }})
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		require.NoError(t, h.Start(ctx))
	})

	from := len(logs.String())
	var probes atomic.Int32
	h, _ := startHub(t, config, Options{APIPoll: 10 * time.Millisecond, Probe: func(context.Context) error {
		if probes.Add(1) <= 3 {
			return errUnavailable
		}
		return nil
	}})
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	require.NoError(t, c.Create(t.Context(), grantsOf(viewer, viewerGrants)))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
	require.EqualValues(t, 4, probes.Load(), "three probes that fail, and one that answers")
	require.Equal(t, 1, strings.Count(logs.String()[from:], "Waiting for the hub API server"), "it logs once while it waits")
}

// A run over part of the hub's evidence would miss a record that settles a finding, here the guard's, without which the
// guard holds the viewer open. No run starts before the index holds every record that the hub lists.
func TestNoRunStartsBeforeTheEvidenceIsLoaded(t *testing.T) {
	config, c := serveBeating(t)
	// The guard's record sorts after the grants, so that a single record worker would index the grants before it waits.
	attestation := recordOf(playbooktest.Attest, role(viewer), `{"verdict": "pending"}`)
	grants := grantsOf(viewer, viewerGrants)
	for _, e := range []*fleetv1alpha1.HubEvidence{grants, attestation} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	bodies := &tapped{Bodies: NewBodies(c)}
	release := bodies.holdBack(attestation.Name)
	h, _ := startHub(t, config, Options{Bodies: bodies})
	h.SetPlan(compile(t, guarded(), playbooktest.NewCatalog()))

	require.Eventually(t, func() bool {
		_, indexed := h.engine.Version(grants.Name)
		return indexed
	}, 10*time.Second, 10*time.Millisecond)
	require.Never(t, func() bool { return h.RunsStarted() > 0 }, 300*time.Millisecond, 10*time.Millisecond,
		"a run starts while the guard's record isn't indexed")
	release()
	requireVerdicts(t, c, map[string]verdict{viewer: reviewed})
}

func TestRecordsInTheHubBecomeResults(t *testing.T) {
	config, c := serveBeating(t)
	broadRecord := grantsOf(broad, broadGrants)
	for _, e := range []*fleetv1alpha1.HubEvidence{grantsOf(viewer, viewerGrants), grantsOf(platformView, platformViewGrants), broadRecord} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	h, _ := startHub(t, config, Options{})
	require.Eventually(t, h.Catalog().Synced, 10*time.Second, 10*time.Millisecond)
	h.SetPlan(compile(t, playbooktest.RoleReview(), h.Catalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly, platformView: platformDefault, broad: unsettled})

	broadRecord.Data.Raw = []byte(readOnlyGrants)
	require.NoError(t, c.Update(t.Context(), broadRecord))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly, platformView: platformDefault, broad: readOnly})

	require.NoError(t, c.Delete(t.Context(), broadRecord))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly, platformView: platformDefault})
}

// A pass that rests on a record doesn't outlive it: the run that read it runs again when the record stops being current,
// with nothing changed in the hub.
func TestAPassExpiresWithItsRecord(t *testing.T) {
	config, c := serveHub(t)
	// The record keeps whole seconds, so it can be a second older.
	expiring := declared(playbooktest.Grants, playbooktest.Role)
	expiring.MaxAgeSeconds = ptr.To[int64](5)
	require.NoError(t, c.Create(t.Context(), heartbeatOf(rbac, 3600,
		configv1alpha1.CollectorCapabilities{Produces: []configv1alpha1.ProducedType{expiring}})))
	grants := grantsOf(viewer, viewerGrants)
	grants.Time = metav1.Now()
	require.NoError(t, c.Create(t.Context(), grants))
	h, _ := startHub(t, config, Options{})
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
	requireVerdicts(t, c, map[string]verdict{viewer: unsettled})
}

// The index drops a record's data, which decoded is several times its JSON: a record reaches it through an envelope,
// and only a run whose plan reads the record's type reads it whole.
func TestTheIndexTakesEnvelopesOnly(t *testing.T) {
	config, c := serveBeating(t)
	attestation := recordOf(playbooktest.Attest, role(viewer),
		`{"verdict": "pending", "statement": "`+strings.Repeat("a", 5<<20)+`"}`)
	for _, e := range []*fleetv1alpha1.HubEvidence{grantsOf(viewer, viewerGrants), attestation} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	bodies := &tapped{Bodies: NewBodies(c)}
	h, _ := startHub(t, config, Options{Bodies: bodies})
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
	version, indexed := h.engine.Version(attestation.Name)
	require.True(t, indexed)
	require.Equal(t, attestation.ResourceVersion, version)
	require.Positive(t, bodies.calls("Envelope", attestation.Name))
	require.Zero(t, bodies.calls("Record", attestation.Name), "the role review reads no attestation")

	h.SetPlan(compile(t, guarded(), playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: reviewed})
	require.Positive(t, bodies.calls("Record", attestation.Name), "the guard reads it")
}

// A subject whose records go while no hub runs, as during a restart, keeps results that no record queues any more: the
// first plan of their playbook queues their subjects, whose runs remove them. A list of the results that fails is tried
// again.
func TestAResultLeftFromBeforeARestartGoes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fails int // the lists of results that fail first
	}{
		{"the results are listed", 0},
		{"the first list of the results fails", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, c := serveBeating(t)
			retiredRecord := grantsOf(retired, readOnlyGrants)
			for _, e := range []*fleetv1alpha1.HubEvidence{grantsOf(viewer, viewerGrants), retiredRecord} {
				require.NoError(t, c.Create(t.Context(), e))
			}
			first, stop := startHub(t, config, Options{})
			first.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
			requireVerdicts(t, c, map[string]verdict{viewer: readOnly, retired: readOnly})
			stop()

			require.NoError(t, c.Delete(t.Context(), retiredRecord))
			lists := &failingLists{fails: tc.fails}
			second, _ := startHub(t, config, Options{}, func(h *Hub) {
				lists.Reader = h.reader
				h.reader = lists
			})
			second.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
			requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
			require.Zero(t, lists.left(), "a list of the results that was to fail didn't run")
		})
	}
}

// The results in the hub of a playbook deleted and created again under its name can name subjects that no record queues,
// as those that a delete which orphans the dependents leaves: the first plan of the new playbook queues them again, as a
// start of the manager does, and a later plan doesn't. The new Playbook has a UID of its own, which tells its first plan
// also when one reconcile merges the delete and the create, and no DeletePlan comes between the two plans.
func TestAPlaybookCreatedAgainHasItsStoredResultsQueuedAgain(t *testing.T) {
	config, _ := serveHub(t)
	h := idleHub(t, config, Options{})
	first, again := playbooktest.RoleReview().UID, types.UID("role-review-uid-2")
	for _, step := range []struct {
		name            string
		uid             types.UID // the Playbook's
		deleted, queued bool      // deleted: the playbook is deleted before the plan
	}{
		{"its first plan", first, false, true},
		{"a later plan", first, false, false},
		{"its first plan once deleted and created again", first, true, true},
		{"the first plan of a Playbook created again in one reconcile", again, false, true},
		{"a later plan of that Playbook", again, false, false},
	} {
		if step.deleted {
			h.DeletePlan(roleReview)
		}
		pb := playbooktest.RoleReview()
		pb.UID = step.uid
		h.SetPlan(compile(t, pb, playbooktest.NewCatalog()))
		if !step.queued {
			require.Zero(t, h.stored.Len(), step.name)
			continue
		}
		require.Equal(t, 1, h.stored.Len(), step.name)
		s, _ := h.stored.Get()
		h.stored.Done(s)
		require.Equal(t, stored{playbook: roleReview, uid: step.uid}, s, step.name)
	}
}

// A playbook deleted and created again under its name runs while the garbage collector still removes the results of the
// one before, which its runs list and update to their new owner. A result that the collector removes after the list
// answers its update with NotFound, and is created again, so every subject's results come back.
func TestAPlaybookCreatedAgainGetsItsResultsBack(t *testing.T) {
	config, c := serveBeating(t)
	for _, e := range []*fleetv1alpha1.HubEvidence{grantsOf(viewer, viewerGrants), grantsOf(platformView, platformViewGrants)} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	var collecting atomic.Bool
	collector := interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if collecting.Load() {
				assert.NoError(t, c.Delete(ctx, obj), "the garbage collector removes the result first")
			}
			return c.Update(ctx, obj, opts...)
		},
	}
	h, _ := startOn(t, newManager(t, config, collector), Options{})
	want := map[string]verdict{viewer: readOnly, platformView: platformDefault}
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	requireVerdicts(t, c, want)

	h.DeletePlan(roleReview)
	again := playbooktest.RoleReview()
	again.UID = "role-review-uid-2"
	collecting.Store(true)
	h.SetPlan(compile(t, again, playbooktest.NewCatalog()))
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		var list fleetv1alpha1.ResultList
		if !assert.NoError(collect, c.List(t.Context(), &list, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: roleReview})) {
			return
		}
		got := make(map[string]verdict, len(list.Items))
		for _, r := range list.Items {
			got[r.Subject.Name] = verdict{r.Outcome, ptr.Deref(r.Rule, ""), ptr.Deref(r.Message, "")}
			assert.Equal(collect, again.UID, r.OwnerReferences[0].UID, "the owner of %s", r.Name)
		}
		assert.Equal(collect, want, got)
	}, 10*time.Second, 20*time.Millisecond)
}

// The catalog follows the heartbeats in the hub: a type that a collector comes to declare can make a playbook Ready,
// and one whose collector's heartbeat goes past its grace leaves it. The playbooks that read the type compile again.
func TestTheCatalogFollowsTheHeartbeatsInTheHub(t *testing.T) {
	config, c := serveHub(t)
	require.NoError(t, c.Create(t.Context(), heartbeatOf("workloads", 3600, configv1alpha1.CollectorCapabilities{
		Kinds:    []configv1alpha1.IntroducedKind{imageKind},
		Produces: []configv1alpha1.ProducedType{declared(playbooktest.Presence, playbooktest.Image)}})))
	h, _ := startHub(t, config, Options{Tick: 50 * time.Millisecond})
	require.Eventually(t, h.Catalog().Synced, 10*time.Second, 10*time.Millisecond)
	readiness := func() playbook.Readiness {
		plan, err := playbook.Compile(playbooktest.CVEs(), playbooktest.Rules(), h.Catalog(), h.CatalogGeneration(),
			playbooktest.NewKinds())
		require.NoError(t, err)
		h.SetPlan(plan)
		return plan.Readiness()
	}
	require.Equal(t, configv1alpha1.ReasonFindingsNotProduced, readiness().Reason)

	// The renewal keeps whole seconds, so the heartbeat is four seconds fresh at least.
	require.NoError(t, c.Create(t.Context(), heartbeatOf("scanner", 5, configv1alpha1.CollectorCapabilities{
		Produces: []configv1alpha1.ProducedType{declared(playbooktest.VulnerablePackages, playbooktest.Image)}})))
	requireChange(t, h, cves, "a heartbeat that declares the findings type")
	require.True(t, readiness().Ready)

	// The scanner stopped: its heartbeat keeps the time of its last renewal, two hours ago. It still produces the
	// findings type, whose records are stale.
	var beat fleetv1alpha1.CollectorHeartbeat
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: fleetv1alpha1.HeartbeatName(clusterA, "scanner")}, &beat))
	beat.Streams[0].RenewTime = metav1.NewTime(time.Now().Add(-2 * time.Hour))
	require.NoError(t, c.Update(t.Context(), &beat))
	require.Eventually(t, func() bool { return !h.Catalog().Fresh("scanner", clusterA, time.Now()) }, 10*time.Second,
		10*time.Millisecond)
	require.Never(t, func() bool { return len(h.changes) > 0 }, 300*time.Millisecond, 10*time.Millisecond,
		"the hub asks to compile a playbook again for a heartbeat past its grace")
	require.True(t, readiness().Ready, "a stale heartbeat keeps its declaration")

	require.NoError(t, c.Delete(t.Context(), &beat))
	requireChange(t, h, cves, "the deleted heartbeat")
	require.Equal(t, configv1alpha1.ReasonFindingsNotProduced, readiness().Reason)
}

// A findings collector that goes out of reach keeps its type in the catalog, so the playbook stays Ready: the image's
// findings keep their results, held open, and its own result says which collector is unavailable, on which cluster and
// since when. No finding moves towards pass, and no result is deleted, while the collector is away or once it is back.
// The hub's changes recompile the plan, as the Playbook controller does.
func TestAFindingsCollectorGoingStaleHoldsItsFindingsOpen(t *testing.T) {
	config, c := serveHub(t)
	for _, b := range []*fleetv1alpha1.CollectorHeartbeat{
		heartbeatOf(workloads, 3600, configv1alpha1.CollectorCapabilities{
			Kinds: []configv1alpha1.IntroducedKind{imageKind},
			Produces: []configv1alpha1.ProducedType{declared(playbooktest.Presence, playbooktest.Image),
				declared(playbooktest.WorkloadConfig, playbooktest.Deployment)}}),
		heartbeatOf("vulnerabilities", 3600, configv1alpha1.CollectorCapabilities{
			Produces: []configv1alpha1.ProducedType{declared(playbooktest.VulnerablePackages, playbooktest.Image)}}),
	} {
		require.NoError(t, c.Create(t.Context(), b))
	}
	cart := shop
	cart.Name = "cart"
	presence := recordOf(playbooktest.Presence, image, `{}`)
	presence.Resources = []fleetv1alpha1.ObjectRef{shop.ObjectRef(), cart.ObjectRef()}
	mitigated := recordOf(playbooktest.WorkloadConfig, shop, `{"featureDisabled": true}`)
	findings := recordOf(playbooktest.VulnerablePackages, image, `{"vulnerabilities": [`+
		`{"vulnerabilityID": "`+cve1+`", "packageID": "pkg-a"}, {"vulnerabilityID": "`+cve2+`", "packageID": "pkg-b"}]}`)
	findings.CoveragePercent = ptr.To[int32](100)
	for source, e := range map[string]*fleetv1alpha1.HubEvidence{
		workloads: presence, "vulnerabilities": findings,
	} {
		e.Source = source
		e.Identify()
	}
	mitigated.Source = workloads
	mitigated.Identify()
	for _, e := range []*fleetv1alpha1.HubEvidence{presence, mitigated, findings} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	var deletes atomic.Int32
	h, _ := startOn(t, newManager(t, config, interceptor.Funcs{
		Delete: func(ctx context.Context, w client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if _, result := obj.(*fleetv1alpha1.Result); result {
				deletes.Add(1)
			}
			return w.Delete(ctx, obj, opts...)
		},
	}), Options{Tick: 50 * time.Millisecond})
	require.Eventually(t, h.Catalog().Synced, 10*time.Second, 10*time.Millisecond)
	recompile := func() {
		plan, err := playbook.Compile(playbooktest.CVEs(), playbooktest.Rules(), h.Catalog(), h.CatalogGeneration(),
			playbooktest.NewKinds())
		if err != nil {
			t.Error(err)
			return
		}
		h.SetPlan(plan)
	}
	recompile()
	go func() {
		for {
			select {
			case <-h.PlaybookChanges():
				recompile()
			case <-t.Context().Done():
				return
			}
		}
	}()

	listed := "2 findings; the findings source covers 100% of the subject"
	affected := func(pkg string) verdict { return verdict{fail, playbooktest.Affected, "the image holds " + pkg} }
	judged := map[[2]string]verdict{
		{"", shop.Name}: {pass, "", listed}, {"", cart.Name}: {pass, "", listed},
		{cve1, shop.Name}: {pass, playbooktest.MitigatedByConfig, mitigatedMessage}, {cve1, cart.Name}: affected("pkg-a"),
		{cve2, shop.Name}: {pass, playbooktest.MitigatedByConfig, mitigatedMessage}, {cve2, cart.Name}: affected("pkg-b"),
	}
	requireImageVerdicts(t, c, judged)

	// The collector stopped: its heartbeat keeps the time of its last renewal, two hours ago, and went stale an hour
	// after it.
	renewed := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	var beat fleetv1alpha1.CollectorHeartbeat
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: fleetv1alpha1.HeartbeatName(clusterA, "vulnerabilities")},
		&beat))
	beat.Streams[0].RenewTime = metav1.NewTime(renewed)
	require.NoError(t, c.Update(t.Context(), &beat))
	unavailable := verdict{fleetv1alpha1.OutcomeError, "", "the findings source " + playbooktest.VulnerablePackages +
		" is stale: collector vulnerabilities on cluster " + clusterA + " unavailable since " +
		renewed.Add(time.Hour).UTC().Format(time.RFC3339)}
	heldOpen := verdict{warn, "", "held open: the finding comes only from stale records of " + playbooktest.VulnerablePackages}
	requireImageVerdicts(t, c, map[[2]string]verdict{
		{"", shop.Name}: unavailable, {"", cart.Name}: unavailable,
		{cve1, shop.Name}: heldOpen, {cve1, cart.Name}: affected("pkg-a"),
		{cve2, shop.Name}: heldOpen, {cve2, cart.Name}: affected("pkg-b"),
	})
	settledRuns(t, h)
	require.Zero(t, deletes.Load(), "the stale collector's findings keep their results")

	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: beat.Name}, &beat))
	beat.Streams[0].RenewTime = metav1.Now()
	require.NoError(t, c.Update(t.Context(), &beat))
	requireImageVerdicts(t, c, judged)
	settledRuns(t, h)
	require.Zero(t, deletes.Load(), "the collector back rewrites its findings' results")
}

// A collector that goes out of reach makes its records stale: every subject of its records runs again, and none of
// them settles.
func TestACollectorGoingStaleQueuesItsSubjects(t *testing.T) {
	config, c := serveBeating(t)
	for _, e := range []*fleetv1alpha1.HubEvidence{
		grantsOf(viewer, viewerGrants), grantsOf(platformView, platformViewGrants), grantsOf(broad, broadGrants),
	} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	h, _ := startHub(t, config, Options{Tick: 50 * time.Millisecond})
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly, platformView: platformDefault, broad: unsettled})
	runs := settledRuns(t, h)

	// The stream went down, and the heartbeat keeps the time of its last renewal, two hours ago.
	var beat fleetv1alpha1.CollectorHeartbeat
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: rbacHeartbeat().Name}, &beat))
	beat.Streams[0].RenewTime = metav1.NewTime(time.Now().Add(-2 * time.Hour))
	require.NoError(t, c.Update(t.Context(), &beat))
	require.Eventually(t, func() bool { return h.RunsStarted() >= runs+3 }, 10*time.Second, 10*time.Millisecond)
	require.Equal(t, runs+3, settledRuns(t, h), "the runs of the three Roles, and no other")
	requireVerdicts(t, c, map[string]verdict{viewer: unsettled, platformView: unsettled, broad: unsettled})
}

// In an outage, a heartbeat comes that is fresh for some seconds, as when a connection comes back with the last renewal
// of a collector that died meanwhile, and a run in those seconds passes the finding. Once the collector is stale again,
// the pass has to go, also when no tick fell into those seconds. The test ticks by itself, so that none does.
func TestAPassFromAMomentOfFreshnessDoesntStand(t *testing.T) {
	config, c := serveBeating(t)
	require.NoError(t, c.Create(t.Context(), grantsOf(viewer, viewerGrants)))
	h, _ := startHub(t, config, Options{Tick: time.Hour})
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})

	grace := time.Duration(rbacHeartbeat().GraceSeconds) * time.Second
	renewed := func(at time.Time) {
		var beat fleetv1alpha1.CollectorHeartbeat
		require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: rbacHeartbeat().Name}, &beat))
		beat.Streams[0].RenewTime = metav1.NewTime(at)
		require.NoError(t, c.Update(t.Context(), &beat))
		require.Eventually(t, func() bool {
			expiry, _ := h.Catalog().Expiry(rbac, clusterA)
			return expiry.Equal(at.Truncate(time.Second).Add(grace))
		}, 10*time.Second, time.Millisecond, "the catalog holds the renewal")
	}
	renewed(time.Now().Add(-2 * time.Hour))
	h.tick(t.Context())
	requireVerdicts(t, c, map[string]verdict{viewer: unsettled})

	renewed(time.Now().Add(-grace + 3*time.Second))
	h.Queue(h.engine.SourceChanged(rbac, clusterA)) // any run in these seconds
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
	require.Eventually(t, func() bool { return !h.Catalog().Fresh(rbac, clusterA, time.Now()) }, 5*time.Second,
		time.Millisecond)
	t.Log("the collector is away again; two ticks pass")
	h.tick(t.Context())
	h.tick(t.Context())
	requireVerdicts(t, c, map[string]verdict{viewer: unsettled})
}

// A collector that goes away holds open what its records passed, so that more needs action, with no news. No scrape
// sees that count as judged: not while the collector is away, not once it is back while its subjects aren't queued
// yet, and not while they wait or run.
func TestNoScrapeSeesTheCountOfAnOutage(t *testing.T) {
	config, c := serveBeating(t)
	for _, name := range []string{viewer, platformView, broad, retired} {
		require.NoError(t, c.Create(t.Context(), grantsOf(name, readOnlyGrants)))
	}
	h, _ := startHub(t, config, Options{Tick: 10 * time.Millisecond}, func(h *Hub) {
		h.engine = engine.New(engine.Options{Bodies: h.opts.Bodies, Results: outageCounts{h.counts},
			Places: h.opts.Places, Catalog: h.catalog})
	})
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	urgent := Counted{Cluster: clusterA, Outcome: warn, Urgency: immediate}
	reaches := func(n int) func() bool { return func() bool { return sums(h.counts)[roleReview][urgent] == n } }
	require.Eventually(t, reaches(4), 10*time.Second, time.Millisecond)

	var seenJudged, unjudged atomic.Int32
	done, scraped := make(chan struct{}), make(chan struct{})
	defer func() { close(done); <-scraped }() // also when the test fails, so that nothing reports after it ended
	go func() {
		defer close(scraped)
		for {
			select {
			case <-done:
				return
			default:
			}
			for _, p := range h.Counts([]string{clusterA}) {
				if !p.Judged[clusterA] {
					unjudged.Add(1)
					continue
				}
				seenJudged.Add(1)
				if n := p.Results[urgent]; n != 4 {
					t.Errorf("a scrape sees %d that need action at once, of an outage, as judged", n)
					return
				}
			}
		}
	}()
	renewed := func(at time.Time) {
		var beat fleetv1alpha1.CollectorHeartbeat
		require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: rbacHeartbeat().Name}, &beat))
		beat.Streams[0].RenewTime = metav1.NewTime(at)
		require.NoError(t, c.Update(t.Context(), &beat))
	}
	for range 50 {
		renewed(time.Now().Add(-2 * time.Hour))
		require.Eventually(t, reaches(40), 10*time.Second, time.Millisecond, "the outage holds every pass open")
		renewed(time.Now())
		require.Eventually(t, reaches(4), 10*time.Second, time.Millisecond, "the collector is back")
	}
	require.Positive(t, seenJudged.Load())
	require.Positive(t, unjudged.Load())
}

// outageCounts stands for the hub's results: it counts one result that needs action at once for a subject whose run
// passes it, and ten for one whose run doesn't, as when an outage holds open what a collector's records passed.
type outageCounts struct{ counts *counts }

func (o outageCounts) Replace(_ context.Context, name string, subject playbook.Ref, results []fleetv1alpha1.Result,
	_ []engine.Kept, _ time.Time) error {
	n := 10
	if len(results) == 1 && results[0].Outcome == pass {
		n = 1
	}
	o.counts.hold(name, subject, needingAction(n))
	return nil
}

// needingAction returns n results on cluster-a that need action at once.
func needingAction(n int) []fleetv1alpha1.Result {
	urgent := fleetv1alpha1.Result{Outcome: warn, Resource: fleetv1alpha1.ObjectRef{Cluster: ptr.To(clusterA)},
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{fleetv1alpha1.LabelNeedsAction: immediate}}}
	return slices.Repeat([]fleetv1alpha1.Result{urgent}, n)
}

// A scrape asks about freshness after it copies the counts. A heartbeat can expire while it goes on, and a run, which
// a record queued, then find the collector stale and hold its findings open: the copy must not hold that run unless
// the scrape finds the collector away.
func TestAScrapeAsksAboutFreshnessAfterItCopies(t *testing.T) {
	config, _ := serveBeating(t)
	h := idleHub(t, config, Options{Places: playbooktest.Places{}})
	renewed := time.Now().Truncate(time.Second)
	beat := rbacHeartbeat()
	beat.Streams[0].RenewTime = metav1.NewTime(renewed)
	h.beat(t.Context(), beat)
	h.catalog.Tick(time.Now())
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	_, err := h.readStored(t.Context(), take(t, h))
	require.NoError(t, err)
	h.over.clusters[""] = time.Now().Add(-time.Minute) // as the start notes it
	h.counts.hold(roleReview, role(viewer), needingAction(1))

	expiry := renewed.Add(time.Duration(beat.GraceSeconds) * time.Second)
	h.now = func() time.Time {
		// The clock is read just before the expiry, and right after it a run finds the collector stale.
		h.counts.hold(roleReview, role(viewer), needingAction(10))
		return expiry.Add(-time.Millisecond)
	}
	got := h.Counts([]string{clusterA})
	require.Len(t, got, 1)
	require.True(t, got[0].Judged[clusterA], "fresh at the time asked about")
	require.Equal(t, 1, got[0].Results[Counted{Cluster: clusterA, Outcome: warn, Urgency: immediate}],
		"the counts from before the run, which the time asked about can't see")
}

// What needs action is told for a cluster once everything there has been judged with what its collectors say now.
func TestWhatIsJudged(t *testing.T) {
	const clusterB = "cluster-b"
	both := []string{clusterA, clusterB}
	stale := func(source, cluster string, produces ...configv1alpha1.ProducedType) *fleetv1alpha1.CollectorHeartbeat {
		b := heartbeatOf(source, 3600, configv1alpha1.CollectorCapabilities{Produces: produces})
		b.Name, b.Cluster = fleetv1alpha1.HeartbeatName(cluster, source), cluster
		b.Streams[0].RenewTime = metav1.NewTime(time.Now().Add(-2 * time.Hour))
		return b
	}
	held := func(t *testing.T, h *Hub, source, cluster string) {
		require.Eventually(t, func() bool { _, ok := h.Catalog().Expiry(source, cluster); return ok }, 10*time.Second,
			time.Millisecond, "the catalog holds the heartbeat")
	}
	renewed := func(t *testing.T, c client.Client, at time.Time) {
		var beat fleetv1alpha1.CollectorHeartbeat
		require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: rbacHeartbeat().Name}, &beat))
		beat.Streams[0].RenewTime = metav1.NewTime(at)
		require.NoError(t, c.Update(t.Context(), &beat))
	}
	for _, tc := range []struct {
		name string
		// do changes the hub, and returns what lets the runs go on, if it holds them.
		do   func(t *testing.T, h *Hub, c client.Client, bodies *stalling) (release func())
		want map[string]bool // by cluster, until released
	}{{
		name: "a playbook that isn't Ready",
		do: func(t *testing.T, h *Hub, _ client.Client, _ *stalling) func() {
			plan, err := playbook.Compile(playbooktest.RoleReview(), nil, playbooktest.NewCatalog(), 0,
				playbooktest.NewKinds())
			require.NoError(t, err)
			require.False(t, plan.Readiness().Ready)
			h.SetPlan(plan)
			return nil
		},
		want: map[string]bool{clusterA: false, clusterB: false},
	}, {
		name: "a plan that just changed",
		do: func(t *testing.T, h *Hub, _ client.Client, bodies *stalling) func() {
			release := bodies.records.hold()
			h.SetPlan(compile(t, guarded(), playbooktest.NewCatalog()))
			return release
		},
		want: map[string]bool{clusterA: false, clusterB: false},
	}, {
		name: "a collector that it doesn't read",
		do: func(t *testing.T, h *Hub, c client.Client, _ *stalling) func() {
			require.NoError(t, c.Create(t.Context(), stale("other", clusterA,
				declared("example.other.v1alpha1", playbooktest.Role))))
			held(t, h, "other", clusterA)
			return nil
		},
		want: map[string]bool{clusterA: true, clusterB: true},
	}, {
		name: "its own on another cluster",
		do: func(t *testing.T, h *Hub, c client.Client, _ *stalling) func() {
			require.NoError(t, c.Create(t.Context(), stale(rbac, clusterB, rbacTypes...)))
			held(t, h, rbac, clusterB)
			return nil
		},
		want: map[string]bool{clusterA: true, clusterB: false},
	}, {
		// cluster-b never had rbac: this row asks that it stays judged over several ticks.
		name: "one that the cluster never had",
		do:   func(*testing.T, *Hub, client.Client, *stalling) func() { return nil },
		want: map[string]bool{clusterA: true, clusterB: true},
	}, {
		name: "a run that hangs after a return",
		do: func(t *testing.T, h *Hub, c client.Client, bodies *stalling) func() {
			renewed(t, c, time.Now().Add(-2*time.Hour))
			require.Eventually(t, func() bool { return !h.Catalog().Fresh(rbac, clusterA, time.Now()) },
				10*time.Second, time.Millisecond)
			release := bodies.records.hold()
			renewed(t, c, time.Now())
			require.Eventually(t, func() bool { return h.Catalog().Fresh(rbac, clusterA, time.Now()) },
				10*time.Second, time.Millisecond)
			require.Eventually(t, func() bool { return bodies.records.waiting.Load() > 0 }, 10*time.Second,
				time.Millisecond, "the run of the return waits")
			return release
		},
		want: map[string]bool{clusterA: false, clusterB: true},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			config, c := serveBeating(t)
			require.NoError(t, c.Create(t.Context(), grantsOf(viewer, viewerGrants)))
			bodies := &stalling{Bodies: NewBodies(c)}
			h, _ := startHub(t, config, Options{Bodies: bodies, Tick: 50 * time.Millisecond})
			h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
			judgedNow := func() map[string]bool {
				for _, p := range h.Counts(both) {
					if p.Playbook == roleReview {
						return p.Judged
					}
				}
				return nil
			}
			everywhere := map[string]bool{clusterA: true, clusterB: true}
			require.Eventually(t, func() bool { return maps.Equal(everywhere, judgedNow()) }, 10*time.Second,
				time.Millisecond, "judged at first")

			release := tc.do(t, h, c, bodies)
			require.Eventually(t, func() bool { return maps.Equal(tc.want, judgedNow()) }, 10*time.Second,
				time.Millisecond)
			require.Never(t, func() bool { return !maps.Equal(tc.want, judgedNow()) }, 500*time.Millisecond,
				10*time.Millisecond, "over several ticks")
			if release != nil {
				release()
				require.Eventually(t, func() bool { return maps.Equal(everywhere, judgedNow()) }, 10*time.Second,
					time.Millisecond, "judged once the runs are made")
			}
		})
	}
	t.Run("before the start", func(t *testing.T) {
		config, _ := serveBeating(t)
		h := idleHub(t, config, Options{Places: playbooktest.Places{}})
		h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
		_, err := h.readStored(t.Context(), take(t, h))
		require.NoError(t, err)
		require.Equal(t, []PlaybookCounts{{Playbook: roleReview, Results: map[Counted]int{},
			Judged: map[string]bool{clusterA: false}}}, h.Counts([]string{clusterA}),
			"told, but nothing is judged before the hub has loaded its records")
	})
}

// A playbook whose rules give no urgency is judged as any other, so that its count of what needs action is 0.
func TestAPlaybookWithoutAnUrgencyIsJudgedToo(t *testing.T) {
	config, c := serveBeating(t)
	require.NoError(t, c.Create(t.Context(), grantsOf(viewer, viewerGrants)))
	h, _ := startHub(t, config, Options{})
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	want := []PlaybookCounts{{Playbook: roleReview, Results: map[Counted]int{
		{Cluster: clusterA, Outcome: pass, Rule: playbooktest.ReadOnly}: 1,
	}, Judged: map[string]bool{clusterA: true}}}
	require.Eventually(t, func() bool { return assert.ObjectsAreEqual(want, h.Counts([]string{clusterA})) },
		10*time.Second, 10*time.Millisecond)
}

// A record whose collector has no fresh heartbeat from its cluster settles nothing: the collector, or its cluster's
// vexplain, could have stopped long ago while the record stayed. Once the heartbeat comes, the record settles.
func TestRecordsOfACollectorWithoutAFreshHeartbeatDontSettle(t *testing.T) {
	config, c := serveHub(t)
	grants := grantsOf(viewer, viewerGrants)
	grants.Source = "e2e"
	grants.Identify()
	require.NoError(t, c.Create(t.Context(), grants))
	h, _ := startHub(t, config, Options{Tick: 50 * time.Millisecond})
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: unsettled})
	settledRuns(t, h)
	requireVerdicts(t, c, map[string]verdict{viewer: unsettled}) // never a pass, tick after tick

	require.NoError(t, c.Create(t.Context(), heartbeatOf("e2e", 3600, configv1alpha1.CollectorCapabilities{
		Produces: []configv1alpha1.ProducedType{declared(playbooktest.Grants, playbooktest.Role)}})))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
}

// No record is a heartbeat: one of any type, also one about a Collector that carries a declaration, as the heartbeats
// once were, is evidence that the index holds and the operations hear of, and declares nothing. The catalog takes the
// collectors' declarations from their CollectorHeartbeats alone.
func TestHubWorkersHoldNoHeartbeat(t *testing.T) {
	config, c := serveBeating(t)
	const declaredType = "example.declared.v1alpha1"
	declaration := recordOf("example.declaration.v1alpha1",
		playbook.Ref{Group: configv1alpha1.GroupVersion.Group, Kind: "Collector", Name: rbac},
		`{"graceSeconds": 3600, "types": [{"type": "`+declaredType+`", "subjects": [{"kind": "Pod"}]}]}`)
	held := []*fleetv1alpha1.HubEvidence{declaration, grantsOf(viewer, viewerGrants)}
	for _, e := range held {
		require.NoError(t, c.Create(t.Context(), e))
	}
	var observed sync.Map
	h, _ := startHub(t, config, Options{Observe: func(name string, r *playbook.Record) { observed.Store(name, r != nil) }})
	require.Eventually(t, h.Catalog().Synced, 10*time.Second, 10*time.Millisecond)

	for _, e := range held {
		_, indexed := h.engine.Version(e.Name)
		require.True(t, indexed, "the index holds the record of %s", e.Type)
		heard, _ := observed.Load(e.Name)
		require.Equal(t, true, heard, "the operations hear of the record of %s", e.Type)
	}
	_, declared := h.Catalog().Type(declaredType)
	require.False(t, declared, "a record declares nothing")
	_, typed := h.Catalog().Type(playbooktest.Grants)
	require.True(t, typed, "the heartbeat declares the grants")
	require.True(t, h.Catalog().Fresh(rbac, clusterA, time.Now()), "its Spoke stream renews the records of its cluster")
}

// A heartbeat gives the catalog an entry per stream, and the operations hear of each renewal: a Spoke stream renews its
// collector's records from the heartbeat's cluster, and a Hub stream the hub's own. A role that the heartbeat no longer
// has leaves the catalog, and the heartbeat's last role goes with it.
func TestTheCatalogFollowsAHeartbeatsRoles(t *testing.T) {
	config, _ := serveHub(t)
	type renewal struct {
		source, cluster string
		at              time.Time
	}
	var heard []renewal
	h := idleHub(t, config, Options{Beat: func(source, cluster string, at time.Time) {
		heard = append(heard, renewal{source, cluster, at})
	}})
	fresh := func(cluster string) bool { return h.Catalog().Fresh(rbac, cluster, time.Now()) }
	both := rbacHeartbeat()
	renewed := both.Streams[0].RenewTime
	both.Streams = append(both.Streams, configv1alpha1.CollectorStream{Role: configv1alpha1.CollectorRoleHub,
		State: configv1alpha1.CollectorStreamNone, Since: renewed, RenewTime: renewed})
	events := h.heartbeatEvents(t.Context())

	events.OnAdd(both, false)
	require.True(t, fresh(clusterA), "the Spoke stream's records come from the heartbeat's cluster")
	require.True(t, fresh(""), "the Hub stream's are the hub's own")
	require.Equal(t, []renewal{{rbac, clusterA, renewed.Time}, {rbac, "", renewed.Time}}, heard)

	spokeOnly := both.DeepCopy()
	spokeOnly.Streams = spokeOnly.Streams[:1]
	events.OnUpdate(both, spokeOnly)
	require.True(t, fresh(clusterA))
	require.False(t, fresh(""), "the role that the heartbeat no longer has")

	events.OnDelete(toolscache.DeletedFinalStateUnknown{Key: spokeOnly.Name, Obj: spokeOnly})
	require.False(t, fresh(clusterA), "the heartbeat went")
	_, typed := h.Catalog().Type(playbooktest.Grants)
	require.False(t, typed)
}

// A beat tells the collector's last sign of life from its heartbeat alone: the cluster is the heartbeat's own, also for
// the hub's own collectors, which Options.Beat tells as "".
func TestABeatIsTheLastSignOfLife(t *testing.T) {
	config, _ := serveHub(t)
	h := idleHub(t, config, Options{})
	events := h.heartbeatEvents(t.Context())
	made := time.Now().Add(-time.Hour).Truncate(time.Second)
	newBeat := func(name string, streams ...configv1alpha1.CollectorStream) *fleetv1alpha1.CollectorHeartbeat {
		b := rbacHeartbeat()
		b.Name, b.Collector, b.Streams = fleetv1alpha1.HeartbeatName(clusterA, name), name, streams
		b.Labels = map[string]string{fleetv1alpha1.LabelRole: string(configv1alpha1.CollectorRoleHub)}
		b.CreationTimestamp = metav1.NewTime(made)
		return b
	}
	stream := func(role configv1alpha1.CollectorRole, renewed time.Time) configv1alpha1.CollectorStream {
		return configv1alpha1.CollectorStream{Role: role, State: configv1alpha1.CollectorStreamLive,
			Since: metav1.NewTime(renewed), RenewTime: metav1.NewTime(renewed)}
	}
	early, late := made.Add(10*time.Minute), made.Add(20*time.Minute)
	spoke, hubRole := configv1alpha1.CollectorRoleSpoke, configv1alpha1.CollectorRoleHub
	two := newBeat("two", stream(spoke, late), stream(hubRole, early))
	none := newBeat("none")
	never := newBeat("never", configv1alpha1.CollectorStream{Role: spoke, State: configv1alpha1.CollectorStreamNone})
	for _, b := range []*fleetv1alpha1.CollectorHeartbeat{two, none, never} {
		events.OnAdd(b, false)
	}

	want := func(name string, at time.Time) Beat {
		return Beat{Cluster: clusterA, Collector: name, Role: hubRole, Time: at}
	}
	require.ElementsMatch(t, []Beat{want("two", early), want("none", made), want("never", made)}, h.Beats())

	events.OnDelete(toolscache.DeletedFinalStateUnknown{Key: two.Name, Obj: two})
	require.ElementsMatch(t, []Beat{want("none", made), want("never", made)}, h.Beats(), "a deleted heartbeat gives none")
}

// The load waits for each heartbeat that the hub lists, at its listed version, also while the informer hasn't handed it
// over: on a watch-list, a heartbeat renewed while the state was sent arrives after the bookmark.
func TestTheLoadWaitsForEveryListedHeartbeat(t *testing.T) {
	config, c := serveHub(t)
	beat := rbacHeartbeat()
	require.NoError(t, c.Create(t.Context(), beat))
	earlier := beat.DeepCopy()
	beat.GraceSeconds = 7200
	require.NoError(t, c.Update(t.Context(), beat))
	h := idleHub(t, config, Options{})
	loads := func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		return h.load(ctx)
	}
	require.False(t, loads(), "the catalog lacks the heartbeat")
	h.beat(t.Context(), earlier)
	require.False(t, loads(), "the catalog holds an earlier version than the listed one")
	h.beat(t.Context(), beat)
	require.True(t, loads())
}

// A run whose keyed lookup finds no record asks the operation that answers the key, and the answer runs it again: the
// guard keyed by the finding's vulnerability reads {exploited: false} and doesn't hold the finding open, since "no" is
// an answer, so the mitigation after it passes. Until the answer lands, the guard holds the pass open, and says why.
// The operation is asked once.
func TestTheEngineAsksTheOperationThatAnswersAKey(t *testing.T) {
	invoker := &notExploited{}
	h, c := startGuarded(t, invoker, nil)

	h.SetPlan(compile(t, exploitationGuarded(), playbooktest.NewCatalog()))

	requireFinding(t, c, verdict{warn, exploitationGuard, "held open: " + exploitationGuard + " couldn't run: no fresh " +
		"record of " + playbooktest.KnownExploited + ": look-up of " + knownExploited + " hasn't answered yet"})
	invoker.answer()
	requireFinding(t, c, verdict{pass, playbooktest.MitigatedByConfig, mitigatedMessage})
	require.Equal(t, []sdkcollector.Ref{cve1Ref}, invoker.subjects())
}

// The renewal of an answer whose data didn't change moves its time and runs no rule: the guard's answer, asked by key
// and read by the run of the image, is asked again at two thirds of its maximum age while that run reads it, and the
// hub writes it with its new time alone. The index puts it without queuing a run, and the result stays as it was: the
// run that the first answer's expiry queued is an hour away, and no run starts before.
func TestARenewalOfAnUnchangedAnswerRunsNoRule(t *testing.T) {
	clk := clocktesting.NewFakeClock(time.Now().Truncate(time.Second))
	invoker := &notExploited{clock: clk}
	invoker.answer()
	h, c := startGuarded(t, invoker, clk)
	h.SetPlan(compile(t, exploitationGuarded(), playbooktest.NewCatalog()))
	requireFinding(t, c, verdict{pass, playbooktest.MitigatedByConfig, mitigatedMessage})
	answer := NewStore(c, c).Name(knownExploited, playbooktest.KnownExploited, cve1Ref)
	result := findingOf(t, c)
	runs := settledRuns(t, h)
	require.Eventually(t, func() bool { return clk.Waiters() == 1 }, 10*time.Second, 10*time.Millisecond,
		"the operations wait for no renewal")

	clk.Step(40 * time.Minute)

	renewed := clk.Now()
	require.Eventually(t, func() bool {
		var e fleetv1alpha1.HubEvidence
		return c.Get(t.Context(), client.ObjectKey{Name: answer}, &e) == nil && renewed.Equal(e.Time.Time)
	}, 10*time.Second, 10*time.Millisecond, "the renewal doesn't move the answer's time")
	require.Never(t, func() bool { return h.RunsStarted() > runs }, 300*time.Millisecond, 10*time.Millisecond,
		"a run starts at the renewal")
	require.Equal(t, result.ResourceVersion, findingOf(t, c).ResourceVersion, "the result changes at the renewal")
	require.Len(t, invoker.subjects(), 2, "the operation is asked once more")
}

// The texts and names of the guarded playbook's test.
const mitigatedMessage = "the vulnerable feature is turned off in this workload"

var cve1Ref = sdkcollector.Ref{Group: playbooktest.Vulnerability.Group, Kind: playbooktest.Vulnerability.Kind, Name: cve1}

// startGuarded starts a hub, and the collectors' operations on clk, nil for the real clock, whose known-exploited
// collector looks up on request whether a vulnerability is exploited through invoker, an answer current for an hour.
// The hub holds the image's presence in shop, its findings, cve1 in pkg-a, and shop's config, which turns the
// vulnerable feature off. It returns the hub and a client of its API server.
func startGuarded(t *testing.T, invoker operations.Invoker, clk clock.WithTicker) (*Hub, client.WithWatch) {
	t.Helper()
	config, c := serveBeating(t)
	declared := &records.Declared{Version: "1.0.0", Capabilities: sdkcollector.Capabilities{
		Roles: []sdkcollector.Role{sdkcollector.RoleHub},
		Produces: []sdkcollector.EvidenceType{{Type: playbooktest.KnownExploited,
			Subjects: []schema.GroupKind{playbooktest.Vulnerability}, MaxAge: time.Hour}},
		Operations: []sdkcollector.Operation{{Name: "look-up", Subject: playbooktest.Vulnerability,
			Produces: []string{playbooktest.KnownExploited}, When: sdkcollector.WhenOnRequest}},
	}}
	kev := &configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: knownExploited},
		Spec: configv1alpha1.CollectorSpec{Role: configv1alpha1.CollectorRoleHub, GraceSeconds: ptr.To[int32](3600)}}
	// The heartbeat of the hub's collector declares as declared does, with its stream of the hub.
	vulnerability := playbooktest.APIKind(playbooktest.Vulnerability)
	hubsOwn := heartbeatOf(knownExploited, 3600, configv1alpha1.CollectorCapabilities{
		Produces: []configv1alpha1.ProducedType{{Type: playbooktest.KnownExploited,
			Subjects: []configv1alpha1.GroupKind{vulnerability}, MaxAgeSeconds: ptr.To[int64](3600)}},
		Operations: []configv1alpha1.CollectorOperation{{Name: "look-up", Subject: vulnerability,
			Produces: []string{playbooktest.KnownExploited}, When: configv1alpha1.OperationWhenOnRequest,
			TimeoutSeconds: 600}},
	})
	hubsOwn.Streams[0].Role, hubsOwn.Streams[0].State = configv1alpha1.CollectorRoleHub, configv1alpha1.CollectorStreamNone
	require.NoError(t, c.Create(t.Context(), hubsOwn))
	presence := recordOf(playbooktest.Presence, image, `{}`)
	presence.Resources = []fleetv1alpha1.ObjectRef{shop.ObjectRef()}
	findings := recordOf(playbooktest.VulnerablePackages, image,
		`{"vulnerabilities": [{"vulnerabilityID": "`+cve1+`", "packageID": "pkg-a"}]}`)
	findings.CoveragePercent = ptr.To[int32](100)
	mitigated := recordOf(playbooktest.WorkloadConfig, shop, `{"featureDisabled": true}`)
	for _, e := range []*fleetv1alpha1.HubEvidence{presence, findings, mitigated} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	var ops *operations.Runtime
	h, _ := startHub(t, config, Options{
		Observe: func(name string, r *playbook.Record) { ops.Observe(name, r) },
		Beat:    func(source, cluster string, at time.Time) { ops.Beat(source, cluster, at) },
		Ask:     func(evidenceType string, subject playbook.Ref) { ops.Ask(evidenceType, subject) },
		Why:     func(evidenceType string, about playbook.Ref) string { return ops.Why(evidenceType, about) },
	}, func(h *Hub) {
		scheme := runtime.NewScheme()
		require.NoError(t, configv1alpha1.AddToScheme(scheme))
		ops = operations.New(operations.Options{
			Pool: invoker, Catalog: h.Catalog(), Bodies: NewBodies(c), Store: NewStore(c, c),
			Collectors: fake.NewClientBuilder().WithScheme(scheme).WithObjects(kev).Build(),
			Context:    func(context.Context) (*collectorv1alpha2.Context, error) { return &collectorv1alpha2.Context{}, nil },
			Readers:    h.Readers, Queue: h.Queue, Clock: clk,
		})
		ops.Sync(kev, declared)
		ctx, cancel := context.WithCancel(context.Background())
		stopped := make(chan error, 1)
		go func() {
			// The operations start once the hub has loaded its records, as on the real clock they find when they look,
			// so that clk needn't move for them to look.
			if wait.PollUntilContextCancel(ctx, 10*time.Millisecond, true, func(context.Context) (bool, error) {
				return h.Catalog().Synced(), nil
			}) != nil {
				stopped <- nil
				return
			}
			stopped <- ops.Start(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			require.NoError(t, <-stopped)
		})
	})
	return h, c
}

// findingOf returns the result of cves for cve1.
func findingOf(t *testing.T, c client.Reader) fleetv1alpha1.Result {
	t.Helper()
	var list fleetv1alpha1.ResultList
	require.NoError(t, c.List(t.Context(), &list, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: cves}))
	for _, r := range list.Items {
		if r.Finding["vulnerabilityID"] == cve1 {
			return r
		}
	}
	require.FailNow(t, "no result of cves for "+cve1)
	return fleetv1alpha1.Result{}
}

// requireImageVerdicts waits until the results of cves say want, by their finding's vulnerability, "" for the image's
// own result, and the name of their resource.
func requireImageVerdicts(t *testing.T, c client.Reader, want map[[2]string]verdict) {
	t.Helper()
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		var list fleetv1alpha1.ResultList
		if !assert.NoError(collect, c.List(t.Context(), &list, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: cves})) {
			return
		}
		got := make(map[[2]string]verdict, len(list.Items))
		for _, r := range list.Items {
			got[[2]string{r.Finding["vulnerabilityID"], r.Resource.Name}] = verdict{r.Outcome, ptr.Deref(r.Rule, ""),
				ptr.Deref(r.Message, "")}
		}
		assert.Equal(collect, want, got)
	}, 10*time.Second, 20*time.Millisecond)
}

// requireFinding waits until the result of cves for cve1 says want.
func requireFinding(t *testing.T, c client.Reader, want verdict) {
	t.Helper()
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		var list fleetv1alpha1.ResultList
		if !assert.NoError(collect, c.List(t.Context(), &list, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: cves})) {
			return
		}
		got := map[string]verdict{}
		for _, r := range list.Items {
			got[r.Finding["vulnerabilityID"]] = verdict{r.Outcome, ptr.Deref(r.Rule, ""), ptr.Deref(r.Message, "")}
		}
		assert.Equal(collect, want, got[cve1])
	}, 10*time.Second, 20*time.Millisecond)
}

// exploitationGuarded is cves with a guard before its rules that holds a finding open while the record about its
// vulnerability, keyed by the finding's vulnerabilityID, says that it is exploited.
func exploitationGuarded() *configv1alpha1.Playbook {
	pb := playbooktest.CVEs()
	pb.Spec.Rules = append([]configv1alpha1.PlaybookRule{{Rule: exploitationGuard}}, pb.Spec.Rules...)
	return pb
}

// notExploited is an operations.Invoker whose collector answers each ask about a vulnerability, once answer was called,
// with a record that says it isn't exploited, stamped when it was asked, and keeps the subjects that it was asked about.
type notExploited struct {
	clock clock.PassiveClock // stamps the answers; nil: the real clock

	mu       sync.Mutex
	asked    []sdkcollector.Ref
	answered chan struct{}
	once     sync.Once
}

// answer lets the collector answer.
func (n *notExploited) answer() { n.once.Do(func() { close(n.answering()) }) }

// answering returns what closes once the collector answers.
func (n *notExploited) answering() chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.answered == nil {
		n.answered = make(chan struct{})
	}
	return n.answered
}

func (n *notExploited) Invoke(ctx context.Context, _ string, req *collectorv1alpha2.InvokeRequest) (
	grpc.ServerStreamingClient[collectorv1alpha2.InvokeResponse], error) {
	p := req.GetSubject()
	subject := sdkcollector.Ref{Cluster: p.GetCluster(), Group: p.GetGroup(), Kind: p.GetKind(), Namespace: p.GetNamespace(),
		Name: p.GetName()}
	asked := time.Now()
	if n.clock != nil {
		asked = n.clock.Now()
	}
	n.mu.Lock()
	n.asked = append(n.asked, subject)
	n.mu.Unlock()
	select {
	case <-n.answering():
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	record, err := sdkcollector.Record{Type: playbooktest.KnownExploited, Subject: subject, Time: asked,
		Data: json.RawMessage(`{"exploited": false}`)}.Proto()
	if err != nil {
		return nil, err
	}
	return &answerStream{records: []*collectorv1alpha2.Record{record}}, nil
}

// subjects returns the subjects that n was asked about, in order.
func (n *notExploited) subjects() []sdkcollector.Ref {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.asked)
}

// answerStream is the stream of an answer that holds records, and ends well after them.
type answerStream struct {
	grpc.ClientStream // the runtime calls Recv alone
	records           []*collectorv1alpha2.Record
}

func (s *answerStream) Recv() (*collectorv1alpha2.InvokeResponse, error) {
	if len(s.records) == 0 {
		return nil, io.EOF
	}
	record := s.records[0]
	s.records = s.records[1:]
	return &collectorv1alpha2.InvokeResponse{Record: record}, nil
}

// Without places of its own, the hub reads the clusters' labels from the Spokes: a Spoke that appears, goes or changes
// its spec, which holds the labels, queues the playbooks that match clusters. A change of its status changes no label.
func TestAChangedSpokeQueuesThePlaybooksThatMatchClusters(t *testing.T) {
	config, _ := serveHub(t)
	h := idleHub(t, config, Options{})
	h.engine.SetPlan(compile(t, inProduction(playbooktest.CVEs()), playbooktest.NewCatalog()))
	h.engine.Put(playbook.Record{Name: "presence", Type: playbooktest.Presence, Cluster: clusterA, Subject: image})
	spoke := &configv1alpha1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: clusterA, Generation: 1}}
	relabelled := spoke.DeepCopy()
	relabelled.Generation = 2
	events := h.spokeEvents()
	for _, tc := range []struct {
		name   string
		event  func()
		queued bool
	}{
		{"a new Spoke", func() { events.OnAdd(spoke, false) }, true},
		{"a changed spec", func() { events.OnUpdate(spoke, relabelled) }, true},
		{"a changed status", func() { events.OnUpdate(relabelled, relabelled.DeepCopy()) }, false},
		{"a deleted Spoke", func() { events.OnDelete(relabelled) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.event()
			if !tc.queued {
				require.Zero(t, h.runs.Len())
				return
			}
			require.Equal(t, 1, h.runs.Len())
			k, _ := h.runs.Get()
			h.runs.Done(k)
			require.Equal(t, engine.Key{Playbook: cves, Subject: image}, k)
		})
	}
}

// The production default reads the clusters' labels from the Spokes: no run starts before the Spokes' informer has
// synced, and a Spoke whose spec changes queues the subjects of the playbooks that match clusters.
func TestTheRunsWaitForTheSpokesAndFollowTheirChanges(t *testing.T) {
	config, c := serveBeating(t)
	require.NoError(t, c.Create(t.Context(), grantsOf(viewer, viewerGrants)))
	spokes := controllertest.NewFakeInformer()
	h, _ := startWithSpokes(t, config, Options{Places: playbooktest.Places{Clusters: map[string]labels.Set{clusterA: production}}},
		spokes)
	h.SetPlan(compile(t, inProduction(playbooktest.RoleReview()), playbooktest.NewCatalog()))
	require.Never(t, func() bool { return h.RunsStarted() > 0 }, 300*time.Millisecond, 10*time.Millisecond,
		"a run starts before the Spokes' informer has synced")

	spokes.Synced()
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
	runs := settledRuns(t, h)
	spoke := &configv1alpha1.Spoke{ObjectMeta: metav1.ObjectMeta{Name: clusterA, Generation: 1}}
	relabelled := spoke.DeepCopy()
	relabelled.Generation = 2
	spokes.Update(spoke, relabelled)
	require.Eventually(t, func() bool { return h.RunsStarted() > runs }, 10*time.Second, 10*time.Millisecond,
		"the relabelled cluster queues the role review")
}

// NamespacesChanged queues the subjects of the playbooks that match namespaces whose records come from the cluster, and
// no other: a playbook that doesn't match namespaces is queued by none.
func TestNamespacesChangedQueuesThePlaybooksThatMatchNamespaces(t *testing.T) {
	config, _ := serveHub(t)
	h := idleHub(t, config, Options{Registry: clusters.NewRegistry()})
	h.engine.SetPlan(compile(t, inProductionNamespaces(playbooktest.CVEs()), playbooktest.NewCatalog()))
	h.engine.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	h.engine.Put(playbook.Record{Name: "presence", Type: playbooktest.Presence, Cluster: clusterA, Subject: image})
	h.engine.Put(playbook.Record{Name: "grants-" + viewer, Type: playbooktest.Grants, Cluster: clusterA, Subject: role(viewer)})

	h.NamespacesChanged("cluster-b")
	require.Zero(t, h.runs.Len(), "another cluster's Namespaces")
	h.NamespacesChanged(clusterA)
	require.Equal(t, 1, h.runs.Len(), "the role review matches no namespace")
	k, _ := h.runs.Get()
	h.runs.Done(k)
	require.Equal(t, engine.Key{Playbook: cves, Subject: image}, k)
}

// Review Focus 4: after a restart the hub knows nothing of a cluster's Namespaces until the set of its Spoke reads them,
// and a cluster out of reach has no set. Its resources wait, so a run leaves their results as they are, whatever the
// records say meanwhile; once the registry knows the Namespaces, NamespacesChanged judges them again.
func TestAfterARestartTheResultsOfAClusterOutOfReachStayAsTheyAre(t *testing.T) {
	config, c := serveBeating(t)
	viewerRecord := grantsOf(viewer, viewerGrants)
	require.NoError(t, c.Create(t.Context(), viewerRecord))
	inProductionTeams := func() *configv1alpha1.Playbook { return inProductionNamespaces(playbooktest.RoleReview()) }
	read := clusters.NewRegistry()
	read.SetNamespaces(clusterA, map[string]map[string]string{teamA: production})
	first, stop := startWithSpokes(t, config, Options{Registry: read}, controllertest.NewFakeInformer(controllertest.Synced))
	first.SetPlan(compile(t, inProductionTeams(), playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
	stop()

	viewerRecord.Data.Raw = []byte(broadGrants)
	require.NoError(t, c.Update(t.Context(), viewerRecord))
	fresh := clusters.NewRegistry()
	second, _ := startWithSpokes(t, config, Options{Registry: fresh}, controllertest.NewFakeInformer(controllertest.Synced))
	second.SetPlan(compile(t, inProductionTeams(), playbooktest.NewCatalog()))
	require.Positive(t, settledRuns(t, second), "the restarted hub ran the role review")
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})

	fresh.SetNamespaces(clusterA, map[string]map[string]string{teamA: production})
	second.NamespacesChanged(clusterA)
	requireVerdicts(t, c, map[string]verdict{viewer: unsettled})
}

// The load waits for each record at the version that the hub lists, also when the index holds an earlier one: on a
// watch-list, a record that changed while the state was sent arrives after the bookmark.
func TestTheLoadWaitsForTheListedVersion(t *testing.T) {
	config, c := serveBeating(t)
	grants := grantsOf(viewer, broadGrants)
	require.NoError(t, c.Create(t.Context(), grants))
	bodies := &tapped{Bodies: NewBodies(c)}
	spokes := controllertest.NewFakeInformer() // until it syncs, the hub doesn't list
	h, _ := startWithSpokes(t, config, Options{Bodies: bodies, Registry: clusters.NewRegistry()}, spokes)
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	require.Eventually(t, func() bool {
		version, _ := h.engine.Version(grants.Name)
		return version == grants.ResourceVersion
	}, 10*time.Second, 10*time.Millisecond)

	release := bodies.holdBack(grants.Name)
	grants.Data.Raw = []byte(viewerGrants)
	require.NoError(t, c.Update(t.Context(), grants))
	require.Eventually(t, func() bool { return bodies.calls("Envelope", grants.Name) > 1 }, 10*time.Second,
		10*time.Millisecond, "the new version's envelope is read")
	spokes.Synced()
	require.Never(t, func() bool { return h.RunsStarted() > 0 }, 300*time.Millisecond, 10*time.Millisecond,
		"a run starts while the index holds an earlier version than the listed one")
	release()
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
}

// The results are up to date once no record is left to index and no run to make. A run that hangs and a record that
// fails to be indexed hold the time, and nothing is told while the hub loads its records.
func TestTheResultsAreUpToDateOnceNothingIsLeftToJudge(t *testing.T) {
	config, c := serveBeating(t)
	grants := grantsOf(viewer, viewerGrants)
	require.NoError(t, c.Create(t.Context(), grants))
	bodies := &stalling{Bodies: NewBodies(c)}
	release := bodies.envelopes.hold()
	h, _ := startHub(t, config, Options{Bodies: bodies})
	h.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	require.Eventually(t, func() bool { return bodies.envelopes.waiting.Load() > 0 }, 10*time.Second, 10*time.Millisecond)
	require.Never(t, func() bool { return !h.UpToDate().IsZero() }, 300*time.Millisecond, 10*time.Millisecond,
		"a time while the load waits")
	release()
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
	requireUpToDateNow(t, h, "nothing is left to judge")

	release = bodies.records.hold()
	changed := time.Now()
	grants.Data.Raw = []byte(broadGrants)
	require.NoError(t, c.Update(t.Context(), grants))
	require.Eventually(t, func() bool { return bodies.records.waiting.Load() > 0 }, 10*time.Second, 10*time.Millisecond)
	requireStands(t, h, changed, "a run hangs")
	release()
	requireVerdicts(t, c, map[string]verdict{viewer: unsettled})
	requireUpToDateNow(t, h, "the run that hung is done")

	bodies.failing.Store(true)
	changed = time.Now()
	grants.Data.Raw = []byte(viewerGrants)
	require.NoError(t, c.Update(t.Context(), grants))
	require.Eventually(t, func() bool { return bodies.failures.Load() > 1 }, 10*time.Second, 10*time.Millisecond)
	requireStands(t, h, changed, "a record can't be indexed")
	bodies.failing.Store(false)
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
	requireUpToDateNow(t, h, "the record is indexed")
}

// requireUpToDateNow waits until h is up to date now, for why.
func requireUpToDateNow(t *testing.T, h *Hub, why string) {
	t.Helper()
	require.Eventually(t, func() bool {
		now := time.Now()
		return !h.UpToDate().Before(now)
	}, 10*time.Second, 10*time.Millisecond, why)
}

// requireStands requires that h's time stands, for why: it stays before now, and no earlier than changed.
func requireStands(t *testing.T, h *Hub, changed time.Time, why string) {
	t.Helper()
	now := time.Now()
	require.Never(t, func() bool {
		at := h.UpToDate()
		return at.Before(changed) || !at.Before(now)
	}, 300*time.Millisecond, 10*time.Millisecond, "%s: the time moves on, or stands before the change", why)
}

// A worker whose context ended hands no item on: each would fail, and be logged, as the hub stops.
func TestTheWorkersStopQuietlyOnceTheContextEnds(t *testing.T) {
	q := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]())
	q.Add("grants-" + viewer)
	q.Add("grants-" + broad)
	q.ShutDown() // it still hands out what it holds
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	handled := 0
	work(ctx, q, "never logged", func(context.Context, string) (time.Duration, error) {
		handled++
		return 0, ctx.Err()
	})
	require.Zero(t, handled)
}

// A run whose kept results the hub refused for good did all that it can: the queue counts it as processed, so that the
// time moves on, and hands it out again at the next expiry of what it read, if anything it read expires. Any other
// error is tried again.
func TestARunThatEndsInRefusalsAloneIsProcessed(t *testing.T) {
	refusal := apierrors.NewInvalid(fleetv1alpha1.SchemeGroupVersion.WithKind("Result").GroupKind(), "r", nil)
	refused := func(after time.Duration) error { return &engine.RefusedError{Refusals: []error{refusal}, After: after} }
	for name, tc := range map[string]struct {
		err     error
		retry   bool
		expires bool
	}{
		"refusals alone":                   {err: refused(time.Hour), expires: true},
		"refusals alone, nothing expiring": {err: refused(0)},
		"another error":                    {err: errors.New("the hub API server doesn't answer"), retry: true},
		"refusals and another error":       {err: errors.Join(refused(0), errUnavailable), retry: true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				q := ctrlutil.NewIdleQueue("", workqueue.DefaultTypedControllerRateLimiter[string]())
				defer q.ShutDown()
				var runs atomic.Int32
				go work(t.Context(), q, "A run failed, trying again", func(context.Context, string) (time.Duration, error) {
					if runs.Add(1) == 1 {
						return time.Minute, tc.err // the error's time counts, not this one
					}
					return 0, nil
				})
				q.Add("run")
				time.Sleep(time.Minute)
				if tc.retry {
					require.EqualValues(t, 2, runs.Load(), "the run is tried again")
					return
				}
				require.EqualValues(t, 1, runs.Load())
				require.Equal(t, time.Now(), q.LastEmpty(), "the time moves on")
				time.Sleep(time.Hour)
				synctest.Wait()
				if !tc.expires {
					require.EqualValues(t, 1, runs.Load(), "nothing hands the run out again")
					return
				}
				require.EqualValues(t, 2, runs.Load(), "the run comes again at its expiry")
			})
		})
	}
}

// The index takes the version that the hub holds, older or newer, since a store wiped under a clock that stepped back
// hands out lower versions. An envelope at the version that the index holds changes nothing and queues no run.
func TestTheIndexTakesTheVersionThatTheHubHolds(t *testing.T) {
	config, _ := serveHub(t)
	for _, tc := range []struct {
		name             string
		cached, envelope string // the versions of the record in the cache and in the hub
		want             string // the version that the index holds then
		queued           bool
	}{
		{"the cache holds the version held", "7", "", "7", false},
		{"an older version", "3", "3", "3", true},
		{"a newer version", "9", "9", "9", true},
		{"a cache behind the version held", "5", "7", "7", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := idleHub(t, config, Options{Bodies: envelopeAt(tc.envelope)})
			h.cache = cachedAt{version: tc.cached}
			h.engine.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
			h.engine.Put(playbook.Record{Name: "grants-" + viewer, Type: playbooktest.Grants, ResourceVersion: "7", Subject: role(viewer)})

			_, err := h.index(t.Context(), "grants-"+viewer)
			require.NoError(t, err)
			version, _ := h.engine.Version("grants-" + viewer)
			require.Equal(t, tc.want, version)
			require.Equal(t, tc.queued, h.runs.Len() > 0, "whether the role review's run of the viewer is queued")
		})
	}
}

// A change that only renews a fresh record, to a later time or the same, with the same digest, its version and an
// answer's stamps aside, queues no run: a rule reads it as before, and the run that its earlier expiry queued runs
// once. Any other change queues the runs, a renewal of a record that is stale too, which a run reads as missing until
// then.
func TestARenewalQueuesNoRun(t *testing.T) {
	config, _ := serveHub(t)
	// The grants' collector declares them current for an hour.
	hourly := declared(playbooktest.Grants, playbooktest.Role)
	hourly.MaxAgeSeconds = ptr.To[int64](3600)
	grants := grantsOf(viewer, viewerGrants)
	beat := heartbeatOf(grants.Source, 3600, configv1alpha1.CollectorCapabilities{
		Produces: []configv1alpha1.ProducedType{hourly}})
	now := time.Now()
	held := playbook.Record{Name: grants.Name, Source: grants.Source, Type: grants.Type, Cluster: clusterA,
		ResourceVersion: "7", Time: now.Add(-10 * time.Minute), Subject: role(viewer),
		Annotations: map[string]string{records.AnnotationDigest: "aa11", records.AnnotationInputs: "bb22",
			records.AnnotationFeeds: "feed=1"}}
	later := func(r *playbook.Record) { r.Time = r.Time.Add(5 * time.Minute) }
	for _, tc := range []struct {
		name   string
		held   func(*playbook.Record) // what changes the record that the index holds; nil: nothing
		change func(*playbook.Record)
		queued bool
	}{
		{"a later time", nil, later, false},
		{"other stamps at the same time", nil, func(r *playbook.Record) {
			r.Annotations[records.AnnotationInputs], r.Annotations[records.AnnotationFeeds] = "cc33", "feed=2"
		}, false},
		{"a later time with another digest", nil, func(r *playbook.Record) {
			later(r)
			r.Annotations[records.AnnotationDigest] = "dd44"
		}, true},
		{"an earlier time", nil, func(r *playbook.Record) { r.Time = r.Time.Add(-5 * time.Minute) }, true},
		{"a later time with other resources", nil, func(r *playbook.Record) {
			later(r)
			r.Resources = []playbook.Ref{shop}
		}, true},
		{"a later time of a record without a digest", func(r *playbook.Record) {
			delete(r.Annotations, records.AnnotationDigest)
		}, later, true},
		{"a later time of a record past its maximum age", func(r *playbook.Record) {
			r.Time = now.Add(-2 * time.Hour)
		}, later, true},
		{"a later time of a record whose collector is out of reach", func(r *playbook.Record) {
			r.Source = "retired"
		}, later, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := held
			before.Annotations = maps.Clone(held.Annotations)
			if tc.held != nil {
				tc.held(&before)
			}
			after := before
			after.ResourceVersion, after.Annotations = "8", maps.Clone(before.Annotations)
			tc.change(&after)
			h := idleHub(t, config, Options{Bodies: envelopeOf{after}})
			h.beat(t.Context(), beat)
			h.cache = cachedAt{version: after.ResourceVersion}
			h.engine.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
			h.engine.Put(before)

			_, err := h.index(t.Context(), before.Name)
			require.NoError(t, err)
			require.Equal(t, tc.queued, h.runs.Len() > 0, "whether the role review's run of the viewer is queued")
			indexed, _ := h.engine.Envelope(before.Name)
			require.Equal(t, after, indexed, "the index holds the change")
		})
	}
}

// The collectors' operations hold every record of the hub once the catalog is synced, so that, once the hub has
// loaded its records, they ask nothing that the hub holds: the index tells them of a record before it holds it, and
// the load waits for the index.
func TestObserveHearsOfEveryRecordBeforeTheCatalogIsSynced(t *testing.T) {
	config, c := serveBeating(t)
	grants := grantsOf(viewer, viewerGrants)
	require.NoError(t, c.Create(t.Context(), grants))
	released := make(chan struct{})
	h, _ := startHub(t, config, Options{Observe: func(name string, _ *playbook.Record) {
		if name == grants.Name {
			<-released
		}
	}})
	var once sync.Once
	release := func() { once.Do(func() { close(released) }) }
	t.Cleanup(release) // before the manager stops, which waits for the record worker that waits here

	require.Never(t, h.Catalog().Synced, 300*time.Millisecond, 10*time.Millisecond,
		"the catalog is synced while the operations haven't heard of the grants")
	release()
	require.Eventually(t, h.Catalog().Synced, 10*time.Second, 10*time.Millisecond)
}

// production is the label of the clusters that inProduction's playbooks cover, and of the namespaces that
// inProductionNamespaces' cover.
var production = labels.Set{"tier": "production"}

// inProduction returns pb, covering the clusters labelled production alone.
func inProduction(pb *configv1alpha1.Playbook) *configv1alpha1.Playbook {
	pb.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{MatchLabels: production}}
	return pb
}

// inProductionNamespaces returns pb, covering the namespaces labelled production alone.
func inProductionNamespaces(pb *configv1alpha1.Playbook) *configv1alpha1.Playbook {
	pb.Spec.Match = &configv1alpha1.PlaybookMatch{Namespaces: &metav1.LabelSelector{MatchLabels: production}}
	return pb
}

// The load waits for each record that the hub listed, unless it is gone. A record that the cache lacks can still come,
// as one that changed while a watch-list sent its state, so only the hub says that a record is gone.
func TestARecordIsGoneOnlyWhenTheHubLacksIt(t *testing.T) {
	config, c := serveHub(t)
	held, absent := grantsOf(viewer, viewerGrants), grantsOf(broad, viewerGrants)
	require.NoError(t, c.Create(t.Context(), held))
	h := idleHub(t, config, Options{})
	h.cache = lacking{}
	require.False(t, h.gone(t.Context(), held.Name), "the hub holds it")
	require.True(t, h.gone(t.Context(), absent.Name), "the hub holds none of that name")
}

// lacking is a cache that holds no record.
type lacking struct{ cache.Cache }

func (lacking) Get(_ context.Context, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	return apierrors.NewNotFound(fleetv1alpha1.SchemeGroupVersion.WithResource("hubevidences").GroupResource(), key.Name)
}

func TestAVersionIsAtLeastAnotherAsANumber(t *testing.T) {
	for _, tc := range []struct {
		held, version string
		want          bool
	}{
		{"5", "5", true},
		{"6", "5", true},
		{"5", "6", false},
		{"10", "9", true},
		{"9", "10", false},
		{"a", "a", true},
		{"a", "5", false},
	} {
		require.Equal(t, tc.want, atLeast(tc.held, tc.version), "%s at least %s", tc.held, tc.version)
	}
}

// startHub runs a manager on the hub API server of config with a Hub of opts until the test ends, as startOn does.
func startHub(t *testing.T, config *rest.Config, opts Options, prepare ...func(*Hub)) (*Hub, func()) {
	t.Helper()
	return startOn(t, newManager(t, config), opts, prepare...)
}

// startOn runs mgr with a Hub of opts until the test ends, and returns the Hub and a function that stops the manager,
// which the test's end calls too. The Hub has playbooktest's places unless opts names others, or a Registry for the
// default ones, since the hub API server holds no Spokes. prepare changes the Hub before the manager starts it. A test
// that fails shows what was logged since.
func startOn(t *testing.T, mgr ctrl.Manager, opts Options, prepare ...func(*Hub)) (*Hub, func()) {
	t.Helper()
	if opts.Places == nil && opts.Registry == nil {
		opts.Places = playbooktest.Places{}
	}
	h := New(mgr, opts)
	for _, f := range prepare {
		f(h)
	}
	require.NoError(t, mgr.Add(h))
	from := len(logs.String())
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- mgr.Start(ctx) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			require.NoError(t, <-stopped, "the manager stops without an error")
		})
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			t.Log(logs.String()[from:])
		}
	})
	return h, stop
}

// startWithSpokes runs a Hub of opts as startHub does, with the production default of watching the Spokes, whose
// informer is spokes, since a manager on the hub API server can't watch them, and returns it and what stops it.
func startWithSpokes(t *testing.T, config *rest.Config, opts Options, spokes cache.Informer) (*Hub, func()) {
	t.Helper()
	return startHub(t, config, opts, func(h *Hub) {
		h.cache = withSpokes{Cache: h.cache, spokes: spokes}
		h.watchSpokes = true
	})
}

// withSpokes is a cache whose informer of the Spokes is spokes.
type withSpokes struct {
	cache.Cache
	spokes cache.Informer
}

func (c withSpokes) GetInformer(ctx context.Context, obj client.Object, opts ...cache.InformerGetOption) (cache.Informer, error) {
	if _, spoke := obj.(*configv1alpha1.Spoke); spoke {
		return c.spokes, nil
	}
	return c.Cache.GetInformer(ctx, obj, opts...)
}

// idleHub returns a Hub of opts on the hub API server of config that doesn't run; its queues end with the test.
func idleHub(t *testing.T, config *rest.Config, opts Options) *Hub {
	t.Helper()
	h := New(newManager(t, config), opts)
	t.Cleanup(func() {
		h.records.ShutDown()
		h.runs.ShutDown()
		h.stored.ShutDown()
	})
	return h
}

// settledRuns waits until no run has started for a while, and returns how many have.
func settledRuns(t *testing.T, h *Hub) int {
	t.Helper()
	last := -1
	require.Eventually(t, func() bool {
		started := h.RunsStarted()
		settled := started == last
		last = started
		return settled
	}, 10*time.Second, 300*time.Millisecond)
	return last
}

// failingLists is a reader whose first lists of results fail, as when the hub API server is briefly away.
type failingLists struct {
	client.Reader

	mu    sync.Mutex
	fails int // the lists of results that fail still
}

func (r *failingLists) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, results := list.(*fleetv1alpha1.ResultList); results && r.fail() {
		return errUnavailable
	}
	return r.Reader.List(ctx, list, opts...)
}

// fail says whether a list of results fails, and counts it.
func (r *failingLists) fail() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fails == 0 {
		return false
	}
	r.fails--
	return true
}

// left returns how many lists of results are still to fail.
func (r *failingLists) left() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fails
}

// cachedAt is a cache that holds every record at version.
type cachedAt struct {
	cache.Cache
	version string
}

func (c cachedAt) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	obj.SetName(key.Name)
	obj.SetResourceVersion(c.version)
	return nil
}

// envelopeAt is a Bodies whose every record is the viewer's grants at its version.
type envelopeAt string

func (v envelopeAt) Envelope(context.Context, string) (playbook.Record, bool, error) {
	return playbook.Record{Name: "grants-" + viewer, Type: playbooktest.Grants, ResourceVersion: string(v), Subject: role(viewer)}, true, nil
}

func (v envelopeAt) Record(ctx context.Context, name string) (playbook.Record, bool, error) {
	return v.Envelope(ctx, name)
}

// envelopeOf is a Bodies whose every record is r.
type envelopeOf struct{ r playbook.Record }

func (b envelopeOf) Envelope(context.Context, string) (playbook.Record, bool, error) {
	return b.r, true, nil
}

func (b envelopeOf) Record(ctx context.Context, name string) (playbook.Record, bool, error) {
	return b.Envelope(ctx, name)
}

// newManager returns a manager on config that it doesn't start, with client-go's kinds, the config group's and the
// fleet group's, and neither leader election, metrics nor probes. Its client, through which the hub writes its results,
// meets writes, when given.
func newManager(t *testing.T, config *rest.Config, writes ...interceptor.Funcs) ctrl.Manager {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	options := ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}}
	if len(writes) > 0 {
		options.NewClient = func(config *rest.Config, opts client.Options) (client.Client, error) {
			c, err := client.NewWithWatch(config, opts)
			if err != nil {
				return nil, err
			}
			return interceptor.NewClient(c, writes[0]), nil
		}
	}
	mgr, err := ctrl.NewManager(config, options)
	require.NoError(t, err)
	return mgr
}

// exploitationGuard is the guard of exploitationGuarded.
const exploitationGuard = "exploitation-guard"

// compile compiles pb with playbooktest's Rules, underReview and exploitationGuard, catalog, and playbooktest's kinds,
// and requires that it is Ready. With playbooktest's catalog, what the hub has loaded can't change a plan.
func compile(t *testing.T, pb *configv1alpha1.Playbook, catalog playbook.Catalog) *playbook.Plan {
	t.Helper()
	rules := playbooktest.Rules()
	rules[underReview] = &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: underReview}, Spec: configv1alpha1.RuleSpec{
		Inputs:            []configv1alpha1.RuleInput{{Name: "attest", Type: playbooktest.Attest}},
		Condition:         "attest.verdict == 'pending'",
		OutcomeExpression: ptr.To("'Warn'"),
		MessageExpression: ptr.To("'under review'"),
	}}
	rules[exploitationGuard] = &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: exploitationGuard},
		Spec: configv1alpha1.RuleSpec{
			Inputs: []configv1alpha1.RuleInput{
				{Name: "kev", Type: playbooktest.KnownExploited, Key: ptr.To("finding.vulnerabilityID")},
			},
			Condition:         "kev.exploited",
			OutcomeExpression: ptr.To("'Warn'"),
			MessageExpression: ptr.To("'known to be exploited'"),
		}}
	plan, err := playbook.Compile(pb, rules, catalog, 0, playbooktest.NewKinds())
	require.NoError(t, err)
	require.True(t, plan.Readiness().Ready, plan.Readiness().Message)
	return plan
}

// guarded is the role review with underReview before its rules.
func guarded() *configv1alpha1.Playbook {
	pb := playbooktest.RoleReview()
	pb.Spec.Rules = append([]configv1alpha1.PlaybookRule{{Rule: underReview}}, pb.Spec.Rules...)
	return pb
}

// imageKind is how the collector workloads introduces the images: by their digest, fleet-wide.
var imageKind = configv1alpha1.IntroducedKind{Group: playbooktest.Image.Group, Kind: playbooktest.Image.Kind,
	Key: "digest", Scope: configv1alpha1.KindScopeFleet}

// rbacTypes are the types that the collector rbac declares, which the fixtures' records are of.
var rbacTypes = []configv1alpha1.ProducedType{
	declared(playbooktest.Grants, playbooktest.Role), declared(playbooktest.Attest, playbooktest.Role),
}

// declared declares evidenceType about kind, untyped, current until replaced.
func declared(evidenceType string, kind schema.GroupKind) configv1alpha1.ProducedType {
	return configv1alpha1.ProducedType{Type: evidenceType, Subjects: []configv1alpha1.GroupKind{playbooktest.APIKind(kind)}}
}

// heartbeatOf returns the heartbeat of the collector source of cluster-a, which declares d, and whose Spoke stream,
// renewed now, stays available for grace seconds. It is unlabelled, as a test's stand-in, which the hub's own writer
// leaves alone.
func heartbeatOf(source string, grace int32, d configv1alpha1.CollectorCapabilities) *fleetv1alpha1.CollectorHeartbeat {
	now := metav1.Now()
	d.Watch = configv1alpha1.CollectorWatchSupported
	return &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: fleetv1alpha1.HeartbeatName(clusterA, source)},
		Cluster:    clusterA, Collector: source, GraceSeconds: grace, Declaration: &d,
		Streams: []configv1alpha1.CollectorStream{{Role: configv1alpha1.CollectorRoleSpoke,
			State: configv1alpha1.CollectorStreamLive, Since: now, RenewTime: now}},
	}
}

// rbacHeartbeat returns the heartbeat of rbac, the source of the fixtures' records, renewed now and available for an
// hour.
func rbacHeartbeat() *fleetv1alpha1.CollectorHeartbeat {
	return heartbeatOf(rbac, 3600, configv1alpha1.CollectorCapabilities{Produces: rbacTypes})
}

// serveBeating serves a hub as serveHub does, which holds rbacHeartbeat.
func serveBeating(t *testing.T) (*rest.Config, client.WithWatch) {
	t.Helper()
	config, c := serveHub(t)
	require.NoError(t, c.Create(t.Context(), rbacHeartbeat()))
	return config, c
}

// role names the Role name in team-a of cluster-a.
func role(name string) playbook.Ref {
	return playbook.Ref{Cluster: clusterA, Group: playbooktest.Role.Group, Kind: playbooktest.Role.Kind, Namespace: teamA, Name: name}
}

// grantsOf returns the Evidence of the grants of the Role name, with data in JSON.
func grantsOf(name, data string) *fleetv1alpha1.HubEvidence {
	return recordOf(playbooktest.Grants, role(name), data)
}

// recordOf returns the Evidence of evidenceType about subject from cluster-a, with data in JSON, named and labelled by
// its fields.
func recordOf(evidenceType string, subject playbook.Ref, data string) *fleetv1alpha1.HubEvidence {
	e := &fleetv1alpha1.HubEvidence{
		Cluster: ptr.To(clusterA),
		Type:    evidenceType,
		Source:  rbac,
		Time:    metav1.NewTime(made),
		Subject: subject.ObjectRef(),
		Data:    runtime.RawExtension{Raw: []byte(data)},
	}
	e.Identify()
	return e
}

// requireVerdicts waits until the role review's results in the hub of c say want, by the names of their subjects.
func requireVerdicts(t *testing.T, c client.Reader, want map[string]verdict) {
	t.Helper()
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		var list fleetv1alpha1.ResultList
		if !assert.NoError(collect, c.List(t.Context(), &list, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: roleReview})) {
			return
		}
		got := make(map[string]verdict, len(list.Items))
		for _, r := range list.Items {
			got[r.Subject.Name] = verdict{r.Outcome, ptr.Deref(r.Rule, ""), ptr.Deref(r.Message, "")}
		}
		assert.Equal(collect, want, got)
	}, 10*time.Second, 20*time.Millisecond)
}

// requireChange requires that h asks the Playbook controller to compile the playbook name again, for why, and asks for
// nothing else.
func requireChange(t *testing.T, h *Hub, name, why string) {
	t.Helper()
	select {
	case e := <-h.PlaybookChanges():
		require.Equal(t, name, e.Object.GetName(), why)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the hub asks to compile no playbook again", why)
	}
	require.Never(t, func() bool { return len(h.changes) > 0 }, 300*time.Millisecond, 10*time.Millisecond,
		"the hub asks to compile another playbook again: %s", why)
}

// tapped is the Bodies of a hub over another, which counts the reads of each method by record, and can hold back the
// envelopes of a record.
type tapped struct {
	engine.Bodies

	mu       sync.Mutex
	counts   map[string]int // by method and record
	hold     string         // the record whose envelopes wait for released
	released chan struct{}
}

// holdBack holds back the envelopes of the record name, until the function that it returns is called.
func (b *tapped) holdBack(name string) (release func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	released := make(chan struct{})
	b.hold, b.released = name, released
	return func() { close(released) }
}

func (b *tapped) Record(ctx context.Context, name string) (playbook.Record, bool, error) {
	b.count("Record", name)
	return b.Bodies.Record(ctx, name)
}

func (b *tapped) Envelope(ctx context.Context, name string) (playbook.Record, bool, error) {
	if released := b.count("Envelope", name); released != nil {
		select {
		case <-released:
		case <-ctx.Done():
			return playbook.Record{}, false, ctx.Err()
		}
	}
	return b.Bodies.Envelope(ctx, name)
}

// count counts a read of method of the record name, and returns what releases the record when it is held back.
func (b *tapped) count(method, name string) <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.counts == nil {
		b.counts = map[string]int{}
	}
	b.counts[method+" "+name]++
	if name != b.hold {
		return nil
	}
	return b.released
}

// calls returns how often method read the record of name.
func (b *tapped) calls(method, name string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.counts[method+" "+name]
}

// stalling is the Bodies of a hub over another, whose reads of records and of envelopes wait while their gate is held,
// and whose envelopes fail while failing.
type stalling struct {
	engine.Bodies
	records, envelopes gate
	failing            atomic.Bool
	failures           atomic.Int32
}

func (b *stalling) Record(ctx context.Context, name string) (playbook.Record, bool, error) {
	if err := b.records.pass(ctx); err != nil {
		return playbook.Record{}, false, err
	}
	return b.Bodies.Record(ctx, name)
}

func (b *stalling) Envelope(ctx context.Context, name string) (playbook.Record, bool, error) {
	if err := b.envelopes.pass(ctx); err != nil {
		return playbook.Record{}, false, err
	}
	if b.failing.Load() {
		b.failures.Add(1)
		return playbook.Record{}, false, errors.New("the envelope can't be read")
	}
	return b.Bodies.Envelope(ctx, name)
}

// gate holds the reads that pass it while it is held, and counts those that wait.
type gate struct {
	mu      sync.Mutex
	held    chan struct{} // nil while it isn't held
	waiting atomic.Int32
}

// hold holds the reads until the function that it returns is called.
func (g *gate) hold() (release func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	held := make(chan struct{})
	g.held = held
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.held = nil
		close(held)
	}
}

// pass waits while g is held, or until ctx ends.
func (g *gate) pass(ctx context.Context) error {
	g.mu.Lock()
	held := g.held
	g.mu.Unlock()
	if held == nil {
		return nil
	}
	g.waiting.Add(1)
	defer g.waiting.Add(-1)
	select {
	case <-held:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// logs holds what the code under test logs, and client-go: a test reads it, and one that fails shows its part.
var logs = &logRecorder{}

// logRecorder keeps what a logger writes. The hubs log from many goroutines, so it is safe for concurrent use.
type logRecorder struct {
	mu    sync.Mutex
	lines strings.Builder
}

func (l *logRecorder) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lines.Write(p)
}

// String returns everything written so far.
func (l *logRecorder) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lines.String()
}

func TestMain(m *testing.M) {
	logger := zap.New(zap.WriteTo(logs))
	logf.SetLogger(logger)
	klog.SetLogger(logger)
	os.Exit(m.Run())
}
