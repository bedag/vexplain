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
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllertest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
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
	config, c := serveHub(t)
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
	config, c := serveHub(t)
	// The guard's record sorts after the grants, so that a single record worker would index the grants before it waits.
	attestation := recordOf("guard-viewer", playbooktest.Attest, role(viewer), `{"verdict": "pending"}`)
	grants := grantsOf(viewer, viewerGrants)
	for _, e := range []*fleetv1alpha1.Evidence{grants, attestation} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	bodies := &tapped{Bodies: newBodies(c)}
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
	config, c := serveHub(t)
	broadRecord := grantsOf(broad, broadGrants)
	for _, e := range []*fleetv1alpha1.Evidence{grantsOf(viewer, viewerGrants), grantsOf(platformView, platformViewGrants), broadRecord} {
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
	grants := grantsOf(viewer, viewerGrants)
	grants.Time = metav1.Now()
	require.NoError(t, c.Create(t.Context(), grants))
	catalog := playbooktest.NewCatalog()
	catalog.SetMaxAge(playbooktest.Grants, 5*time.Second) // the record keeps whole seconds, so it can be a second older
	h, _ := startHub(t, config, Options{Catalog: catalog})
	h.SetPlan(compile(t, playbooktest.RoleReview(), catalog))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
	requireVerdicts(t, c, map[string]verdict{viewer: unsettled})
}

// The index drops a record's data, which decoded is several times its JSON: a record reaches it through an envelope,
// and only a run whose plan reads the record's type reads it whole.
func TestTheIndexTakesEnvelopesOnly(t *testing.T) {
	config, c := serveHub(t)
	attestation := recordOf("guard-viewer", playbooktest.Attest, role(viewer),
		`{"verdict": "pending", "statement": "`+strings.Repeat("a", 5<<20)+`"}`)
	for _, e := range []*fleetv1alpha1.Evidence{grantsOf(viewer, viewerGrants), attestation} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	bodies := &tapped{Bodies: newBodies(c)}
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
			config, c := serveHub(t)
			retiredRecord := grantsOf(retired, readOnlyGrants)
			for _, e := range []*fleetv1alpha1.Evidence{grantsOf(viewer, viewerGrants), retiredRecord} {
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
	stored := engine.Key{Playbook: roleReview} // no subject: the playbook's results in the hub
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
			require.Zero(t, h.runs.Len(), step.name)
			continue
		}
		require.Equal(t, 1, h.runs.Len(), step.name)
		k, _ := h.runs.Get()
		h.runs.Done(k)
		require.Equal(t, stored, k, step.name)
	}
}

// A playbook deleted and created again under its name runs while the garbage collector still removes the results of the
// one before, which its runs list and update to their new owner. A result that the collector removes after the list
// answers its update with NotFound, and is created again, so every subject's results come back.
func TestAPlaybookCreatedAgainGetsItsResultsBack(t *testing.T) {
	config, c := serveHub(t)
	for _, e := range []*fleetv1alpha1.Evidence{grantsOf(viewer, viewerGrants), grantsOf(platformView, platformViewGrants)} {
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

// The stand-in catalog follows the records in the hub: a type's first record can feed a rule or make a playbook Ready,
// and a kind's first record makes the kind exist. The playbooks that read the type, or name the kind, compile again.
func TestTheCatalogsChangesReachThePlaybooks(t *testing.T) {
	config, c := serveHub(t)
	require.NoError(t, c.Create(t.Context(), grantsOf(viewer, viewerGrants)))
	h, _ := startHub(t, config, Options{})
	require.Eventually(t, h.Catalog().Synced, 10*time.Second, 10*time.Millisecond)
	h.SetPlan(compile(t, guarded(), playbooktest.NewCatalog()))
	h.SetPlan(compile(t, playbooktest.CVEs(), playbooktest.NewCatalog()))

	require.NoError(t, c.Create(t.Context(), recordOf("guard-viewer", playbooktest.Attest, role(viewer), `{"verdict": "pending"}`)))
	requireChange(t, h, roleReview, "the first attestation, which the guard reads")
	require.NoError(t, c.Create(t.Context(), recordOf("presence", playbooktest.Presence, image, `{}`)))
	requireChange(t, h, cves, "the first record about an image, its subject kind; it reads no presence")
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
	config, c := serveHub(t)
	require.NoError(t, c.Create(t.Context(), grantsOf(viewer, viewerGrants)))
	spokes := controllertest.NewFakeInformer()
	h := startWithSpokes(t, config, Options{Places: playbooktest.Places{Clusters: map[string]labels.Set{clusterA: production}}},
		spokes, controllertest.NewFakeInformer(controllertest.Synced))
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

// Without places of its own, the hub reads the labels of its own cluster's Namespaces from the manager's cache: a
// Namespace that appears, goes or changes its labels queues the playbooks that match namespaces. Any other change of a
// Namespace changes no label, and a playbook that doesn't match namespaces is queued by none.
func TestAChangedNamespaceQueuesThePlaybooksThatMatchNamespaces(t *testing.T) {
	config, _ := serveHub(t)
	h := idleHub(t, config, Options{})
	h.engine.SetPlan(compile(t, inProductionNamespaces(playbooktest.CVEs()), playbooktest.NewCatalog()))
	h.engine.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	h.engine.Put(playbook.Record{Name: "presence", Type: playbooktest.Presence, Cluster: clusterA, Subject: image})
	h.engine.Put(playbook.Record{Name: "grants-" + viewer, Type: playbooktest.Grants, Cluster: clusterA, Subject: role(viewer)})
	created := namespaceOf(teamA, nil)
	relabelled := namespaceOf(teamA, production)
	annotated := relabelled.DeepCopy()
	annotated.Annotations = map[string]string{"example.com/note": "annotated"}
	moved := annotated.DeepCopy()
	moved.ResourceVersion = "2" // a change of its status, which a watch of its metadata shows by the version alone
	events := h.namespaceEvents()
	for _, tc := range []struct {
		name   string
		event  func()
		queued bool
	}{
		{"a new Namespace", func() { events.OnAdd(created, false) }, true},
		{"a changed label", func() { events.OnUpdate(created, relabelled) }, true},
		{"a changed annotation", func() { events.OnUpdate(relabelled, annotated) }, false},
		{"a changed status", func() { events.OnUpdate(annotated, moved) }, false},
		{"a deleted Namespace", func() { events.OnDelete(moved) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.event()
			if !tc.queued {
				require.Zero(t, h.runs.Len())
				return
			}
			require.Equal(t, 1, h.runs.Len(), "the role review matches no namespace")
			k, _ := h.runs.Get()
			h.runs.Done(k)
			require.Equal(t, engine.Key{Playbook: cves, Subject: image}, k)
		})
	}
}

// The production default reads the labels of the hub's own cluster's Namespaces from the manager's cache: no run starts
// before the Namespaces' informer has synced, and a Namespace whose labels come to match queues the subjects of the
// playbooks that match namespaces.
func TestTheRunsWaitForTheNamespacesAndFollowTheirChanges(t *testing.T) {
	const auditor = "auditor" // a Role in team-b
	config, c := serveHub(t)
	inTeamB := playbook.Ref{Cluster: clusterA, Group: playbooktest.Role.Group, Kind: playbooktest.Role.Kind, Namespace: teamB, Name: auditor}
	for _, e := range []*fleetv1alpha1.Evidence{
		grantsOf(viewer, viewerGrants), recordOf("grants-"+auditor, playbooktest.Grants, inTeamB, readOnlyGrants),
	} {
		require.NoError(t, c.Create(t.Context(), e))
	}
	cached := cacheOf(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: teamA, Labels: production}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: teamB}}, operatorConfigOf(clusterA))
	namespaces := controllertest.NewFakeInformer()
	h := startWithSpokes(t, config, Options{Places: newSpokes(cached)}, controllertest.NewFakeInformer(controllertest.Synced),
		namespaces)
	h.SetPlan(compile(t, inProductionNamespaces(playbooktest.RoleReview()), playbooktest.NewCatalog()))
	require.Never(t, func() bool { return h.RunsStarted() > 0 }, 300*time.Millisecond, 10*time.Millisecond,
		"a run starts before the Namespaces' informer has synced")

	namespaces.Synced()
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
	settledRuns(t, h)
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly}) // team-b's Role has no result, as its run settled

	var labelled corev1.Namespace
	require.NoError(t, cached.Get(t.Context(), client.ObjectKey{Name: teamB}, &labelled))
	labelled.Labels = production
	require.NoError(t, cached.Update(t.Context(), &labelled))
	namespaces.Update(namespaceOf(teamB, nil), namespaceOf(teamB, production))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly, auditor: readOnly})
}

// The hub's own cluster has no Spoke, and no labels: a playbook whose match.clusters is {} covers its resources, and one
// whose selector requires a label covers none of them.
func TestAPlaybookThatMatchesClustersCoversTheHubsOwnCluster(t *testing.T) {
	config, c := serveHub(t)
	require.NoError(t, c.Create(t.Context(), grantsOf(viewer, viewerGrants)))
	h, _ := startHub(t, config, Options{Places: newSpokes(cacheOf(t, operatorConfigOf(clusterA)))})
	everyCluster := playbooktest.RoleReview()
	everyCluster.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{}}
	h.SetPlan(compile(t, everyCluster, playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})

	labelled := inProduction(playbooktest.RoleReview())
	labelled.Generation = 1 // the changed spec has a new generation, as the API server gives it
	h.SetPlan(compile(t, labelled, playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{})
}

// The load waits for each record at the version that the hub lists, also when the index holds an earlier one: on a
// watch-list, a record that changed while the state was sent arrives after the bookmark.
func TestTheLoadWaitsForTheListedVersion(t *testing.T) {
	config, c := serveHub(t)
	grants := grantsOf(viewer, broadGrants)
	require.NoError(t, c.Create(t.Context(), grants))
	bodies := &tapped{Bodies: newBodies(c)}
	spokes := controllertest.NewFakeInformer() // until it syncs, the hub doesn't list
	h := startWithSpokes(t, config, Options{Bodies: bodies}, spokes, controllertest.NewFakeInformer(controllertest.Synced))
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

// namespaceOf returns the Namespace name labelled set, as the hub's cache holds it: its metadata alone.
func namespaceOf(name string, set labels.Set) *metav1.PartialObjectMetadata {
	return &metav1.PartialObjectMetadata{
		TypeMeta:   metav1.TypeMeta{APIVersion: corev1.SchemeGroupVersion.String(), Kind: "Namespace"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: set},
	}
}

// The load waits for each record that the hub listed, unless it is gone. A record that the cache lacks can still come,
// as one that changed while a watch-list sent its state, so only the hub says that a record is gone.
func TestARecordIsGoneOnlyWhenTheHubLacksIt(t *testing.T) {
	config, c := serveHub(t)
	require.NoError(t, c.Create(t.Context(), grantsOf(viewer, viewerGrants)))
	h := idleHub(t, config, Options{})
	h.cache = lacking{}
	require.False(t, h.gone(t.Context(), "grants-"+viewer), "the hub holds it")
	require.True(t, h.gone(t.Context(), "grants-"+broad), "the hub holds none of that name")
}

// lacking is a cache that holds no record.
type lacking struct{ cache.Cache }

func (lacking) Get(_ context.Context, key client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
	return apierrors.NewNotFound(fleetv1alpha1.SchemeGroupVersion.WithResource("evidences").GroupResource(), key.Name)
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
// which the test's end calls too. The Hub has playbooktest's places unless opts names others, since the hub API server
// holds no Spokes. prepare changes the Hub before the manager starts it. A test that fails shows what was logged since.
func startOn(t *testing.T, mgr ctrl.Manager, opts Options, prepare ...func(*Hub)) (*Hub, func()) {
	t.Helper()
	if opts.Places == nil {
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

// startWithSpokes runs a Hub of opts as startHub does, with the production default of watching the Spokes and the
// Namespaces, whose informers are spokes and namespaces, since a manager on the hub API server can watch neither.
func startWithSpokes(t *testing.T, config *rest.Config, opts Options, spokes, namespaces cache.Informer) *Hub {
	t.Helper()
	h, _ := startHub(t, config, opts, func(h *Hub) {
		h.cache = withSpokes{Cache: h.cache, spokes: spokes, namespaces: namespaces}
		h.watchSpokes = true
	})
	return h
}

// withSpokes is a cache whose informers of the Spokes and of the Namespaces' metadata are spokes and namespaces.
type withSpokes struct {
	cache.Cache
	spokes, namespaces cache.Informer
}

func (c withSpokes) GetInformer(ctx context.Context, obj client.Object, opts ...cache.InformerGetOption) (cache.Informer, error) {
	if _, spoke := obj.(*configv1alpha1.Spoke); spoke {
		return c.spokes, nil
	}
	if _, metadata := obj.(*metav1.PartialObjectMetadata); metadata && obj.GetObjectKind().GroupVersionKind().Kind == "Namespace" {
		return c.namespaces, nil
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

// compile compiles pb with playbooktest's Rules and underReview, catalog, and playbooktest's kinds, and requires that it
// is Ready. With playbooktest's catalog, what the hub has loaded can't change a plan.
func compile(t *testing.T, pb *configv1alpha1.Playbook, catalog playbook.Catalog) *playbook.Plan {
	t.Helper()
	rules := playbooktest.Rules()
	rules[underReview] = &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: underReview}, Spec: configv1alpha1.RuleSpec{
		Inputs:            []configv1alpha1.RuleInput{{Name: "attest", Type: playbooktest.Attest}},
		Condition:         "attest.verdict == 'pending'",
		Outcome:           ptr.To(configv1alpha1.RuleOutcomeWarn),
		MessageExpression: ptr.To("'under review'"),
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

// role names the Role name in team-a of cluster-a.
func role(name string) playbook.Ref {
	return playbook.Ref{Cluster: clusterA, Group: playbooktest.Role.Group, Kind: playbooktest.Role.Kind, Namespace: teamA, Name: name}
}

// grantsOf returns the Evidence of the grants of the Role name, with data in JSON.
func grantsOf(name, data string) *fleetv1alpha1.Evidence {
	return recordOf("grants-"+name, playbooktest.Grants, role(name), data)
}

// recordOf returns the Evidence name of evidenceType about subject from cluster-a, with data in JSON.
func recordOf(name, evidenceType string, subject playbook.Ref, data string) *fleetv1alpha1.Evidence {
	return &fleetv1alpha1.Evidence{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Cluster:    ptr.To(clusterA),
		Type:       evidenceType,
		Source:     "rbac",
		Time:       metav1.NewTime(made),
		Subject:    subject.ObjectRef(),
		Data:       runtime.RawExtension{Raw: []byte(data)},
	}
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
