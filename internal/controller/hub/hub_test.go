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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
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
	bodies := &tapped{Bodies: newBodies(c), hold: attestation.Name, release: make(chan struct{})}
	h, _ := startHub(t, config, Options{Bodies: bodies})
	h.SetPlan(compile(t, guarded(), playbooktest.NewCatalog()))

	require.Eventually(t, func() bool {
		_, indexed := h.engine.Version(grants.Name)
		return indexed
	}, 10*time.Second, 10*time.Millisecond)
	require.Never(t, func() bool { return h.RunsStarted() > 0 }, 300*time.Millisecond, 10*time.Millisecond,
		"a run starts while the guard's record isn't indexed")
	close(bodies.release)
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
// first plan of their playbook queues their subjects, whose runs remove them.
func TestAResultLeftFromBeforeARestartGoes(t *testing.T) {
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
	second, _ := startHub(t, config, Options{})
	second.SetPlan(compile(t, playbooktest.RoleReview(), playbooktest.NewCatalog()))
	requireVerdicts(t, c, map[string]verdict{viewer: readOnly})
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
	require.Equal(t, roleReview, nextChange(t, h), "the first attestation, which the guard reads")
	require.NoError(t, c.Create(t.Context(), recordOf("presence", playbooktest.Presence, image, `{}`)))
	require.Equal(t, cves, nextChange(t, h), "the first record about an image, its subject kind; it reads no presence")
}

// Without places of its own, the hub reads the clusters' labels from the Spokes: a Spoke that appears, goes or changes
// its spec, which holds the labels, queues the playbooks that match clusters. A change of its status changes no label.
func TestAChangedSpokeQueuesThePlaybooksThatMatchClusters(t *testing.T) {
	config, _ := serveHub(t)
	h := idleHub(t, config)
	inProduction := playbooktest.CVEs()
	inProduction.Spec.Match = &configv1alpha1.PlaybookMatch{
		Clusters: &metav1.LabelSelector{MatchLabels: map[string]string{"tier": "production"}},
	}
	h.engine.SetPlan(compile(t, inProduction, playbooktest.NewCatalog()))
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

// The load waits for each record that the hub listed, unless it is gone. A record that the cache lacks can still come,
// as one that changed while a watch-list sent its state, so only the hub says that a record is gone.
func TestARecordIsGoneOnlyWhenTheHubLacksIt(t *testing.T) {
	config, c := serveHub(t)
	require.NoError(t, c.Create(t.Context(), grantsOf(viewer, viewerGrants)))
	h := idleHub(t, config)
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

// startHub runs a manager on the hub API server of config with a Hub of opts until the test ends, and returns the Hub
// and a function that stops the manager, which the test's end calls too. The Hub has playbooktest's places unless opts
// names others, since the hub API server holds no Spokes. A test that fails shows what was logged since.
func startHub(t *testing.T, config *rest.Config, opts Options) (*Hub, func()) {
	t.Helper()
	if opts.Places == nil {
		opts.Places = playbooktest.Places{}
	}
	mgr := newManager(t, config)
	h := New(mgr, opts)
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

// idleHub returns a Hub on the hub API server of config, with the Spokes' places, that doesn't run; its queues end with
// the test.
func idleHub(t *testing.T, config *rest.Config) *Hub {
	t.Helper()
	h := New(newManager(t, config), Options{})
	t.Cleanup(func() {
		h.records.ShutDown()
		h.runs.ShutDown()
	})
	return h
}

// newManager returns a manager on config that it doesn't start, with client-go's kinds, the config group's and the
// fleet group's, and neither leader election, metrics nor probes.
func newManager(t *testing.T, config *rest.Config) ctrl.Manager {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	mgr, err := ctrl.NewManager(config, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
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
	plan, err := playbook.Compile(pb, rules, catalog, playbooktest.NewKinds())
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
	return playbook.Ref{Cluster: clusterA, Group: playbooktest.Role.Group, Kind: playbooktest.Role.Kind, Namespace: "team-a", Name: name}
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

// nextChange returns the name of the next playbook that h asks the Playbook controller to compile again.
func nextChange(t *testing.T, h *Hub) string {
	t.Helper()
	select {
	case e := <-h.PlaybookChanges():
		return e.Object.GetName()
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the hub asks to compile no playbook again")
		return ""
	}
}

// tapped is the Bodies of a hub over another, which counts the reads of each method by record, and holds back the
// envelope of the record hold until release is closed.
type tapped struct {
	engine.Bodies
	hold    string
	release chan struct{}

	mu     sync.Mutex
	counts map[string]int // by method and record
}

func (b *tapped) Record(ctx context.Context, name string) (playbook.Record, bool, error) {
	b.count("Record", name)
	return b.Bodies.Record(ctx, name)
}

func (b *tapped) Envelope(ctx context.Context, name string) (playbook.Record, bool, error) {
	b.count("Envelope", name)
	if name == b.hold {
		select {
		case <-b.release:
		case <-ctx.Done():
			return playbook.Record{}, false, ctx.Err()
		}
	}
	return b.Bodies.Envelope(ctx, name)
}

func (b *tapped) count(method, name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.counts == nil {
		b.counts = map[string]int{}
	}
	b.counts[method+" "+name]++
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
