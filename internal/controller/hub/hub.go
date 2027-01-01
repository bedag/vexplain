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
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	"github.com/bedag/vexplain/internal/ctrlutil"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/playbook"
)

const (
	// recordWorkers index the hub's records, and runWorkers make the runs.
	recordWorkers = 2
	runWorkers    = 1
	// defaultAPIPoll is how often the hub probes its API server before it starts, unless Options says otherwise.
	defaultAPIPoll = 10 * time.Second
	// defaultTick is how often the hub tells the catalog the time, unless Options says otherwise: a heartbeat past its
	// grace goes then.
	defaultTick = 10 * time.Second
	// loadPoll is how often the load looks whether the index holds every record that the hub listed.
	loadPoll = 100 * time.Millisecond
	// pendingChanges is how many playbooks to compile again wait for the Playbook controller before the next one waits
	// too.
	pendingChanges = 64
)

// The hub reads its records and the collectors' heartbeats and keeps its results in the hub API server, and writes no
// record.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=hubevidences,verbs=get;list;watch
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=collectorheartbeats,verbs=get;list;watch
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=results,verbs=get;list;watch;create;update;delete

// Options are what a Hub reads through.
type Options struct {
	Places playbook.Places // nil: the Spokes' labels, whose changes queue runs, and Registry's namespaces
	// Registry holds the labels of each cluster's namespaces, which the default Places reads; NamespacesChanged queues
	// the runs that their changes ask for. Required when Places is nil.
	Registry *clusters.Registry
	Bodies   engine.Bodies               // nil: the hub API server; a test passes its own
	Probe    func(context.Context) error // nil: a list of one Evidence, metadata only, through the API reader
	APIPoll  time.Duration               // how often it probes before it starts; 0: 10 seconds
	Tick     time.Duration               // how often it tells the catalog the time; 0: 10 seconds
	// Observe hears of each change of the index: a record's envelope, or nil once it went; nil: nothing hears. Beat hears
	// of each renewal of a collector's stream from a cluster, "" for the hub's own, once the catalog holds it; nil:
	// nothing hears. Ask and Why are the engine's. The collectors' operations take them.
	Observe func(name string, r *playbook.Record)
	Beat    func(source, cluster string, at time.Time)
	Ask     func(evidenceType string, subject playbook.Ref)
	Why     func(evidenceType string, about playbook.Ref) string
}

// Hub runs the engine, on the leader only, over the catalog that it gathers from the collectors' heartbeats in the hub
// API server. It satisfies config.PlanSink.
type Hub struct {
	engine      *engine.Engine
	catalog     *catalog.Catalog
	opts        Options
	cache       cache.Cache   // the manager's, which holds the hub's records metadata-only, and the Spokes and heartbeats
	reader      client.Reader // the manager's API reader, so that no record or result enters the cache whole
	watchSpokes bool          // the places are the Spokes', whose changes queue runs

	records     *ctrlutil.IdleQueue[string]     // the names of the records to index
	runs        *ctrlutil.IdleQueue[engine.Key] // the runs to make
	stored      *ctrlutil.IdleQueue[stored]     // the playbooks' stored results to read
	changes     chan event.GenericEvent         // the playbooks to compile again
	listed      sync.Map                        // by playbook, the UID of the Playbook whose results the hub last read
	beats       sync.Map                        // by heartbeat, the heldBeat that the catalog holds of it
	loaded      atomic.Bool                     // the hub has loaded its records, and queued the runs that wait for them
	runsStarted atomic.Int64
	counts      *counts          // of the results that the runs leave stored
	now         func() time.Time // the clock that Counts asks about freshness; a test stands in for it

	// mu keeps together a tick, a plan or the end of a read of stored results with the runs that it queues, and the
	// noting of when the judging started over, so that Counts never sees a change without its runs. It is taken before
	// the locks of the catalog, the engine, the queues and the counts, and never while a send waits.
	mu   sync.Mutex
	over startedOver
}

// startedOver holds when the judging last started over: for each cluster, "" for every one, as at the start and for
// the hub's own collectors, and for each playbook.
type startedOver struct{ clusters, playbooks map[string]time.Time }

// heldBeat is what the catalog holds of a heartbeat: its version, and the names of the entries that it gave, one per
// stream, and its last sign of life.
type heldBeat struct {
	version string
	names   []string
	beat    Beat
}

// Beat is the last sign of life of a collector, as its heartbeat says.
type Beat struct {
	Cluster, Collector string
	Role               configv1beta1.CollectorRole
	// Time is the oldest renewal of its streams, or when the heartbeat was made if that is later.
	Time time.Time
}

// Beats returns the last sign of life of each collector whose heartbeat the hub holds. The cluster is the heartbeat's
// own, also for the hub's own collectors, which Options.Beat tells as "".
func (h *Hub) Beats() []Beat {
	var out []Beat
	h.beats.Range(func(_, v any) bool {
		out = append(out, v.(heldBeat).beat)
		return true
	})
	return out
}

// New returns a Hub that runs the engine in mgr, through opts.
func New(mgr ctrl.Manager, opts Options) *Hub {
	h := &Hub{
		catalog:     catalog.New(),
		cache:       mgr.GetCache(),
		reader:      mgr.GetAPIReader(),
		watchSpokes: opts.Places == nil,
		records:     ctrlutil.NewIdleQueue("hub-records", workqueue.DefaultTypedControllerRateLimiter[string]()),
		runs:        ctrlutil.NewIdleQueue("hub-runs", workqueue.DefaultTypedControllerRateLimiter[engine.Key]()),
		stored:      ctrlutil.NewIdleQueue("hub-stored", workqueue.DefaultTypedControllerRateLimiter[stored]()),
		changes:     make(chan event.GenericEvent, pendingChanges),
		counts:      &counts{},
		now:         time.Now,
		over:        startedOver{clusters: map[string]time.Time{}, playbooks: map[string]time.Time{}},
	}
	if opts.Places == nil {
		opts.Places = newSpokes(mgr.GetCache(), opts.Registry)
	}
	if opts.Bodies == nil {
		opts.Bodies = NewBodies(mgr.GetAPIReader())
	}
	if opts.Probe == nil {
		opts.Probe = func(ctx context.Context) error { return h.reader.List(ctx, evidenceList(), client.Limit(1)) }
	}
	opts.APIPoll = cmp.Or(opts.APIPoll, defaultAPIPoll)
	opts.Tick = cmp.Or(opts.Tick, defaultTick)
	h.opts = opts
	h.engine = engine.New(engine.Options{
		Bodies:  opts.Bodies,
		Results: newResults(mgr.GetAPIReader(), mgr.GetClient(), h.counts),
		Places:  opts.Places,
		Catalog: h.catalog,
		Ask:     opts.Ask,
		Why:     opts.Why,
	})
	return h
}

// NeedLeaderElection says that the Hub runs on the leader only, since two would write every result twice.
func (h *Hub) NeedLeaderElection() bool { return true }

// Catalog returns the catalog that the hub gathers from the collectors' heartbeats in the hub API server.
func (h *Hub) Catalog() *catalog.Catalog { return h.catalog }

// CatalogGeneration returns the catalog's, which moves with every change of it that can change a plan.
func (h *Hub) CatalogGeneration() uint64 { return h.catalog.Generation() }

// Readers returns the runs whose last reads include the records of evidenceType about about, as the engine's Readers.
func (h *Hub) Readers(evidenceType string, about playbook.Ref) []engine.Key {
	return h.engine.Readers(evidenceType, about)
}

// SetPlan holds p in place of its playbook's last plan, and queues the runs of its subjects, unless the last plan has
// p's fingerprint; they start once the hub has loaded its records. At the first plan of a Playbook, by its UID, it also
// queues the read of the playbook's results in the hub, which counts them and queues the runs of the subjects that they
// name: a subject whose records went while no plan was held, as before a start of the manager, has results that no
// record queues any more, and its run removes them. The UID tells a Playbook created again under its name also when one
// reconcile merges its delete and its create, and DeletePlan never comes between them. The counts expect the read
// before the plan is held, so that every run of it holds after. A plan that queues runs starts the judging of its
// playbook over.
func (h *Hub) SetPlan(p *playbook.Plan) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := stored{playbook: p.Name(), uid: p.Owner().UID}
	if listed, _ := h.listed.Swap(s.playbook, s.uid); listed != s.uid {
		h.counts.expect(s)
		h.stored.Add(s)
	}
	if keys := h.engine.SetPlan(p); len(keys) > 0 {
		h.Queue(keys)
		h.over.playbooks[p.Name()] = time.Now()
	}
}

// DeletePlan drops the plan of the playbook name. Its results go with the Playbook, which owns them, unless the delete
// orphaned them: a playbook created again under its name has its results in the hub queued again at its first plan.
func (h *Hub) DeletePlan(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.engine.DeletePlan(name)
	h.listed.Delete(name)
	h.counts.drop(name)
	delete(h.over.playbooks, name)
}

// PlaybookCounts are the results that the hub holds of a playbook.
type PlaybookCounts struct {
	Playbook string
	Results  map[Counted]int
	Judged   map[string]bool // by cluster: everything there has been judged with what its collectors say now
}

// Counts returns them for each playbook whose stored results were read whole, with Judged for each of clusterNames.
func (h *Hub) Counts(clusterNames []string) []PlaybookCounts {
	h.mu.Lock()
	defer h.mu.Unlock()
	// The runs count without mu. So the counts are copied after the runs were last empty, and hold every run that
	// Judged waits for, and before the time that freshness is asked about, so that a run which found a collector stale
	// before the copy finds it away.
	empty := h.runs.LastEmpty()
	names := h.counts.readWhole()
	out := make([]PlaybookCounts, 0, len(names))
	for _, name := range names {
		out = append(out, PlaybookCounts{Playbook: name, Results: h.counts.sumsOf(name)})
	}
	now := h.now()
	for i := range out {
		out[i].Judged = make(map[string]bool, len(clusterNames))
		for _, cluster := range clusterNames {
			out[i].Judged[cluster] = h.judged(out[i].Playbook, cluster, empty, now)
		}
	}
	return out
}

// judged says whether everything of the playbook name on cluster has been judged with what its collectors say at now:
// its plan is Ready, no collector of what it reads is away there, and the runs were last empty, at empty, after the
// judging last started over for the playbook or the cluster. Nothing is judged before the start. h.mu is held.
func (h *Hub) judged(name, cluster string, empty, now time.Time) bool {
	p, ok := h.engine.Plan(name)
	if !ok || !p.Readiness().Ready || h.catalog.Away(p.Reads(), cluster, now) {
		return false
	}
	started := h.over.clusters[""]
	over := slices.MaxFunc([]time.Time{started, h.over.clusters[cluster], h.over.playbooks[name]}, time.Time.Compare)
	return !started.IsZero() && empty.After(over)
}

// PlaybookChanges returns the playbooks to compile again, since the catalog's entry of a type that they read, or of a
// kind that they name, changed.
func (h *Hub) PlaybookChanges() <-chan event.GenericEvent { return h.changes }

// Start runs the engine until ctx ends, and returns nil then, also while it waits for the hub API server: the manager
// never exits for a hub API server that doesn't serve yet, as on a fresh install, whose certificate the manager issues.
// It probes the server every APIPoll until it answers, takes the collectors' heartbeats into the catalog and indexes the
// hub's records, and only then starts the runs, since a run over part of them would miss a record that settles a
// finding or names a resource, or count a collector's records as stale. The playbooks' stored results are read
// meanwhile. From then on it tells the catalog the time every Tick.
func (h *Hub) Start(ctx context.Context) error {
	ctx = logf.IntoContext(ctx, logf.FromContext(ctx).WithName("engine"))
	var workers sync.WaitGroup
	defer workers.Wait()
	defer h.runs.ShutDown()
	defer h.records.ShutDown()
	defer h.stored.ShutDown()
	if !h.probed(ctx) {
		return nil
	}
	synced, err := h.watch(ctx)
	if err != nil {
		return err
	}
	// shortcut: a worker holds a record's JSON while it reads its envelope, so memory peaks at the workers times the largest record, up to the hub's request limit of 68 MiB; a metadata-only informer also lists again, decoding every body on the hub, after each 410; stream the envelope, or lower the workers, when a live run shows it
	for range recordWorkers {
		workers.Go(func() { work(ctx, h.records, "Could not index a record, trying again", h.index) })
	}
	// A read of stored results needs no record, so the counts are whole while the load and the runs still go on.
	workers.Go(func() { work(ctx, h.stored, "Could not read the stored results, trying again", h.readStored) })
	if !toolscache.WaitForCacheSync(ctx.Done(), synced...) || !h.load(ctx) {
		return nil
	}
	// A tick before the first run, so that the next ticks compare the collectors' freshness with what the first runs
	// saw. The judging starts with every subject queued.
	h.mu.Lock()
	changes := h.ticked()
	h.catalog.MarkSynced()
	h.Queue(h.engine.MarkSynced())
	h.over.clusters[""] = time.Now()
	h.mu.Unlock()
	h.changed(ctx, changes)
	h.loaded.Store(true)
	workers.Go(func() { wait.UntilWithContext(ctx, h.tick, h.opts.Tick) })
	// The runs go through one workqueue, which hands a key to one worker at a time, so two runs of one key never
	// overlap: each forgets at its start what the key's last run read.
	// shortcut: one run worker, since a run keeps every record that it read, decoded to about ten times its JSON, and two runs that each decode a bulky record pass the manager's 1Gi; so does one run that reads two bulky records, such as two sources' SBOMs of one image, or a keyed type with records in many clusters; a per-run evidence budget, or compressed bulky evidence, lifts both
	for range runWorkers {
		workers.Go(func() { work(ctx, h.runs, "A run failed, trying again", h.run) })
	}
	<-ctx.Done()
	return nil
}

// UpToDate returns when the results were last up to date: when last no record was left to index, no stored results to
// read and no run to make, the earliest of the three, since a record or a read that hangs or fails holds back the runs
// that it would queue. It is zero until the hub has loaded its records, before which no run starts.
func (h *Hub) UpToDate() time.Time {
	if !h.loaded.Load() {
		return time.Time{}
	}
	return slices.MinFunc([]time.Time{h.records.LastEmpty(), h.stored.LastEmpty(), h.runs.LastEmpty()},
		time.Time.Compare)
}

// probed probes the hub API server every APIPoll until it answers, and logs once while it waits; false when ctx ends
// first.
func (h *Hub) probed(ctx context.Context) bool {
	logged := false
	return wait.PollUntilContextCancel(ctx, h.opts.APIPoll, true, func(ctx context.Context) (bool, error) {
		err := h.opts.Probe(ctx)
		if err != nil && !logged {
			logf.FromContext(ctx).Info("Waiting for the hub API server", "err", err)
			logged = true
		}
		return err == nil, nil
	}) == nil
}

// watch adds the handlers of the collectors' heartbeats, of the hub's records, metadata-only, and, when the places are
// theirs, of the Spokes, and returns what says when each handler has had its informer's state.
func (h *Hub) watch(ctx context.Context) ([]toolscache.InformerSynced, error) {
	beatsSynced, err := h.handle(ctx, &fleetv1alpha1.CollectorHeartbeat{}, h.heartbeatEvents(ctx))
	if err != nil {
		return nil, fmt.Errorf("watch the collectors' heartbeats: %w", err)
	}
	add := func(obj any) { h.records.Add(nameOf(obj)) }
	recordsSynced, err := h.handle(ctx, evidenceMetadata(), toolscache.ResourceEventHandlerFuncs{
		AddFunc: add, UpdateFunc: func(_, obj any) { add(obj) }, DeleteFunc: add,
	})
	if err != nil {
		return nil, fmt.Errorf("watch the hub's evidence: %w", err)
	}
	if !h.watchSpokes {
		return []toolscache.InformerSynced{beatsSynced, recordsSynced}, nil
	}
	spokesSynced, err := h.handle(ctx, &configv1beta1.Spoke{}, h.spokeEvents())
	if err != nil {
		return nil, fmt.Errorf("watch the Spokes: %w", err)
	}
	return []toolscache.InformerSynced{beatsSynced, recordsSynced, spokesSynced}, nil
}

// handle adds handler to the cache's informer of obj's kind, and returns what says when the handler has had the
// informer's state.
func (h *Hub) handle(ctx context.Context, obj client.Object, handler toolscache.ResourceEventHandler) (toolscache.InformerSynced, error) {
	informer, err := h.cache.GetInformer(ctx, obj, cache.BlockUntilSynced(false))
	if err != nil {
		return nil, err
	}
	registration, err := informer.AddEventHandler(handler)
	if err != nil {
		return nil, err
	}
	return registration.HasSynced, nil
}

// spokeEvents queues the runs of the playbooks that match clusters when a Spoke appears, goes or changes its spec,
// which holds the cluster's labels. A change of its status changes no label.
func (h *Hub) spokeEvents() toolscache.ResourceEventHandler {
	changed := func(obj any) { h.Queue(h.engine.ClusterChanged(nameOf(obj))) }
	return toolscache.ResourceEventHandlerFuncs{
		AddFunc: changed,
		UpdateFunc: func(old, obj any) {
			if old.(*configv1beta1.Spoke).Generation != obj.(*configv1beta1.Spoke).Generation {
				changed(obj)
			}
		},
		DeleteFunc: changed,
	}
}

// NamespacesChanged queues the runs of the playbooks that match namespaces whose subjects have resources in cluster, once
// the labels of the cluster's namespaces that the registry holds changed, as when the cluster's set first reads them.
func (h *Hub) NamespacesChanged(cluster string) {
	h.Queue(h.engine.NamespaceChanged(cluster))
}

// heartbeatEvents takes each heartbeat into the catalog as it comes and changes, and out of it once it went.
func (h *Hub) heartbeatEvents(ctx context.Context) toolscache.ResourceEventHandler {
	beat := func(obj any) { h.beat(ctx, obj.(*fleetv1alpha1.CollectorHeartbeat)) }
	return toolscache.ResourceEventHandlerFuncs{
		AddFunc:    beat,
		UpdateFunc: func(_, obj any) { beat(obj) },
		DeleteFunc: func(obj any) { h.forget(ctx, nameOf(obj)) },
	}
}

// nameOf returns the name of an informer's object, or of the tombstone of one whose deletion it missed: the hub's
// records, the heartbeats and the Spokes are cluster-scoped, so their key is their name.
func nameOf(obj any) string {
	name, _ := toolscache.DeletionHandlingMetaNamespaceKeyFunc(obj) // an informer's object always has a key
	return name
}

// index takes the record of name into the index as the cache holds it: out when the cache no longer holds it, unchanged
// when the index holds its version, and else its envelope as the hub holds it, never the record whole, since the index
// drops the data, and decoded, data is several times its JSON. Any other version reads the envelope, an older one too,
// since a store wiped under a clock that stepped back hands out lower versions; an envelope at the version held changes
// nothing, as when the cache was behind the hub. Observe hears of a record before it goes into the index, so that the
// load, which waits for the index, ends with the collectors' operations holding it. A change that only renews a record
// queues no run.
func (h *Hub) index(ctx context.Context, name string) (time.Duration, error) {
	cached := evidenceMetadata()
	switch err := h.cache.Get(ctx, client.ObjectKey{Name: name}, cached); {
	case apierrors.IsNotFound(err):
		h.changed(ctx, h.catalog.Delete(name, time.Now()))
		h.Queue(h.engine.Delete(name).Keys)
		h.observe(name, nil)
		return 0, nil
	case err != nil:
		return 0, err
	}
	held, indexed := h.engine.Envelope(name)
	if indexed && held.ResourceVersion == cached.ResourceVersion {
		return 0, nil
	}
	r, found, err := h.opts.Bodies.Envelope(ctx, name)
	if err != nil || !found { // one that went since the cache had it goes with the cache's next event
		return 0, err
	}
	if indexed && r.ResourceVersion == held.ResourceVersion {
		return 0, nil
	}
	h.observe(name, &r)
	keys := h.engine.Put(r).Keys
	// shortcut: a renewal queues no run, so that a rule that reads a record's time, meta.<input>.time, sees the renewed
	// time only at the subject's next run, at the latest when the record held would have expired, a third of its
	// maximum age after its renewal; queue the runs of the plans whose rules read the time, if one needs it sooner.
	if !indexed || !h.renews(held, r, time.Now()) {
		h.Queue(keys)
	}
	return 0, nil
}

// renews says whether r, the record of held's name as the hub holds it now, only renews held, and both are current at
// now, where r isn't when it is dated ahead: it differs in its version, an answer's stamps and a time no earlier
// alone, and carries held's digest, which stands for its data. A run reads the same data, source, subject, resources
// and coverage of it as of held, and finds it as fresh until held's expiry; only its time differs, which a rule can
// read. So it queues none: the run that held's expiry queued runs once, and writes nothing unless a rule reads the
// time. A record without a digest, as one written by hand, renews nothing.
func (h *Hub) renews(held, r playbook.Record, now time.Time) bool {
	digest := r.Annotations[records.AnnotationDigest]
	current := func(r playbook.Record) bool {
		is, _ := playbook.Current(r.Type, r, now, h.catalog.MaxAge,
			func(source, cluster string) bool { return h.catalog.Fresh(source, cluster, now) })
		return is
	}
	return digest != "" && digest == held.Annotations[records.AnnotationDigest] && !r.Time.Before(held.Time) &&
		r.Source == held.Source && r.Type == held.Type && r.Cluster == held.Cluster && r.Subject == held.Subject &&
		slices.Equal(r.Resources, held.Resources) && ptr.Equal(r.CoveragePercent, held.CoveragePercent) &&
		current(held) && current(r)
}

// observe tells Options.Observe of a change of the index, if it hears.
func (h *Hub) observe(name string, r *playbook.Record) {
	if h.opts.Observe != nil {
		h.opts.Observe(name, r)
	}
}

// beat takes the heartbeat b into the catalog, an entry per stream, in place of the entries that it gave before: one of
// a role that b no longer has goes. Beat hears of each entry's renewal once the catalog holds it. The version is held
// last, so that the load, which waits for it, ends with the catalog and Beat's hearer holding b.
//
// Options.Beat gets each renewal's date as the heartbeat gives it, not the one from which the catalog counts it, which
// is earlier for one dated ahead. Runtime.beat, which takes the dates of the hub's own collectors alone, so measures
// the gap between two renewals as the clock that dated both had it, and passes over one that isn't dated after the
// last, as after that clock was set back.
func (h *Hub) beat(ctx context.Context, b *fleetv1alpha1.CollectorHeartbeat) {
	now := time.Now()
	entries := catalog.HeartbeatsOf(b)
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name
		h.changed(ctx, h.catalog.Put(e, now))
	}
	for _, name := range h.held(b.Name).names {
		if !slices.Contains(names, name) {
			h.changed(ctx, h.catalog.Delete(name, now))
		}
	}
	if h.opts.Beat != nil {
		for _, e := range entries {
			h.opts.Beat(e.Source, e.Cluster, e.Time)
		}
	}
	last, _ := b.OldestRenewal()
	if made := b.CreationTimestamp.Time; last.Before(made) {
		last = made
	}
	h.beats.Store(b.Name, heldBeat{version: b.ResourceVersion, names: names, beat: Beat{Cluster: b.Cluster,
		Collector: b.Collector, Role: configv1beta1.CollectorRole(b.Labels[fleetv1alpha1.LabelRole]), Time: last}})
}

// forget takes the entries of the heartbeat of name out of the catalog, once it went.
func (h *Hub) forget(ctx context.Context, name string) {
	held, _ := h.beats.LoadAndDelete(name)
	gone, _ := held.(heldBeat)
	for _, entry := range gone.names {
		h.changed(ctx, h.catalog.Delete(entry, time.Now()))
	}
}

// held returns what the catalog holds of the heartbeat of name; nothing before its first beat.
func (h *Hub) held(name string) heldBeat {
	held, _ := h.beats.Load(name)
	b, _ := held.(heldBeat)
	return b
}

// tick tells the catalog the time: the playbooks of the types and kinds that heartbeats gone stale changed compile
// again, and the runs that the records of each collector whose freshness flipped asked for run again.
func (h *Hub) tick(ctx context.Context) {
	h.mu.Lock()
	changes := h.ticked()
	h.mu.Unlock()
	h.changed(ctx, changes)
}

// ticked tells the catalog the time, queues the runs that the records of each collector whose freshness flipped ask
// for, and then starts the judging over on the collector's cluster, or on every one for the hub's own; it returns what
// changed in the catalog. h.mu is held.
func (h *Hub) ticked() catalog.Changes {
	changes, flipped := h.catalog.Tick(time.Now())
	for _, c := range flipped {
		h.Queue(h.engine.SourceChanged(c.Source, c.Cluster))
	}
	now := time.Now()
	for _, c := range flipped {
		h.over.clusters[c.Cluster] = now
	}
	return changes
}

// changed asks the Playbook controller to compile again the playbooks that read a type, or name a kind, whose entry in
// the catalog changed. A send waits for the controller, or ends with ctx.
func (h *Hub) changed(ctx context.Context, c catalog.Changes) {
	for _, name := range slices.Concat(h.engine.PlaybooksReading(c.Types), h.engine.PlaybooksNaming(c.Kinds)) {
		select {
		case h.changes <- event.GenericEvent{Object: &configv1beta1.Playbook{ObjectMeta: metav1.ObjectMeta{Name: name}}}:
		case <-ctx.Done():
			return
		}
	}
}

// Queue adds the runs of keys.
func (h *Hub) Queue(keys []engine.Key) {
	for _, k := range keys {
		h.runs.Add(k)
	}
}

// load waits until the catalog holds every heartbeat that the hub lists, and the index every record, each at its listed
// version or a newer one, unless the hub no longer holds it; false when ctx ends first. An informer that has synced can
// still lack one: on a watch-list, one that changed while the state was sent is left out of it, and arrives after the
// bookmark, as a heartbeat renewed meanwhile. A list that fails is tried again, and logged once.
func (h *Hub) load(ctx context.Context) bool {
	var beats, listed map[string]string // the version of each heartbeat and of each record, by name; nil until listed
	logged := false
	return wait.PollUntilContextCancel(ctx, loadPoll, true, func(ctx context.Context) (bool, error) {
		var err error
		if beats == nil {
			beats, err = h.versions(ctx, heartbeatList())
		}
		if err == nil && listed == nil {
			listed, err = h.versions(ctx, evidenceList())
		}
		if err != nil {
			if !logged {
				logf.FromContext(ctx).Error(err, "Could not list the hub's heartbeats and evidence, trying again")
				logged = true
			}
			return false, nil
		}
		for name, version := range beats {
			if atLeast(h.held(name).version, version) ||
				apierrors.IsNotFound(h.reader.Get(ctx, client.ObjectKey{Name: name}, heartbeatMetadata())) {
				delete(beats, name)
			}
		}
		for name, version := range listed {
			if held, ok := h.engine.Version(name); (ok && atLeast(held, version)) || h.gone(ctx, name) {
				delete(listed, name)
			}
		}
		return len(beats)+len(listed) == 0, nil
	}) == nil
}

// gone says whether the hub no longer holds the record of name. One that the cache lacks can still come, as one that
// changed while a watch-list sent its state, so the hub decides.
func (h *Hub) gone(ctx context.Context, name string) bool {
	key := client.ObjectKey{Name: name}
	return apierrors.IsNotFound(h.cache.Get(ctx, key, evidenceMetadata())) &&
		apierrors.IsNotFound(h.reader.Get(ctx, key, evidenceMetadata()))
}

// versions returns the resource version of each object of list's kind that the hub holds, by name, listed
// metadata-only and in pages through the API reader.
func (h *Hub) versions(ctx context.Context, list *metav1.PartialObjectMetadataList) (map[string]string, error) {
	versions := map[string]string{}
	var next string
	for {
		page := list.DeepCopy()
		if err := h.reader.List(ctx, page, client.Limit(fleetclient.PageSize), client.Continue(next)); err != nil {
			return nil, err
		}
		for _, m := range page.Items {
			versions[m.Name] = m.ResourceVersion
		}
		if next = page.Continue; next == "" {
			return versions, nil
		}
	}
}

// run makes the run of k.
func (h *Hub) run(ctx context.Context, k engine.Key) (time.Duration, error) {
	h.runsStarted.Add(1)
	return h.engine.Run(ctx, k, time.Now())
}

// readStored reads the stored results of s in the hub, in pages through the API reader: it counts them, and queues the
// run of each subject that they name. A read that fails starts again from its beginning.
func (h *Hub) readStored(ctx context.Context, s stored) (time.Duration, error) {
	h.counts.begin(s)
	if err := fleetclient.ListResults(ctx, h.reader, func(page []fleetv1beta1.Result) {
		h.counts.add(s, page)
		for _, r := range page {
			h.runs.Add(engine.Key{Playbook: s.playbook, Subject: playbook.RefOf(r.Subject)})
		}
	}, client.MatchingLabels{fleetv1beta1.LabelPlaybook: s.playbook}); err != nil {
		return 0, fmt.Errorf("list the results of the playbook %s: %w", s.playbook, err)
	}
	// The runs of the subjects that the read named are queued: the judging of the playbook starts over with its counts.
	h.mu.Lock()
	defer h.mu.Unlock()
	h.counts.whole(s)
	h.over.playbooks[s.playbook] = time.Now()
	return 0, nil
}

// work hands the items of q to do until q shuts down, or ctx ends, after which an item would only fail, and be logged,
// as the hub stops. An item that fails is logged with what, and handed out again after the rate limiter's wait; one that
// do asks for again after a while comes back then. A run that ends in refusals alone, an *engine.RefusedError and
// nothing else, is logged too, but done: no retry changes what the server refuses, so it comes back at the next expiry
// of what it read, as one that passed does, and the queue doesn't hold the time for it.
func work[T comparable](ctx context.Context, q workqueue.TypedRateLimitingInterface[T], what string,
	do func(context.Context, T) (time.Duration, error)) {
	for {
		item, shutdown := q.Get()
		if shutdown {
			return
		}
		if ctx.Err() != nil {
			q.Done(item)
			return
		}
		after, err := do(ctx, item)
		if refused, ok := err.(*engine.RefusedError); ok {
			logf.FromContext(ctx).Error(err, "The hub API server refused results of a run for good", "item", item)
			err, after = nil, refused.After
		}
		switch {
		case err != nil:
			logf.FromContext(ctx).Error(err, what, "item", item)
			q.AddRateLimited(item)
		case after > 0:
			q.Forget(item)
			q.AddAfter(item, after)
		default:
			q.Forget(item)
		}
		q.Done(item)
	}
}

// atLeast says whether the resource version held is version or a newer one. The hub API server's versions are integers
// that grow with every write of a store; one that isn't an integer counts only when it is the same.
func atLeast(held, version string) bool {
	heldNumber, errHeld := strconv.ParseUint(held, 10, 64)
	versionNumber, errVersion := strconv.ParseUint(version, 10, 64)
	if errHeld != nil || errVersion != nil {
		return held == version
	}
	return heldNumber >= versionNumber
}

// evidenceMetadata returns an Evidence as the hub's cache holds it: its metadata alone, so that no record enters the
// cache whole.
func evidenceMetadata() *metav1.PartialObjectMetadata {
	m := &metav1.PartialObjectMetadata{}
	m.SetGroupVersionKind(fleetv1beta1.SchemeGroupVersion.WithKind("HubEvidence"))
	return m
}

// evidenceList returns a list of Evidence metadata, as the hub lists its records.
func evidenceList() *metav1.PartialObjectMetadataList {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(fleetv1beta1.SchemeGroupVersion.WithKind("HubEvidenceList"))
	return l
}

// heartbeatMetadata returns a heartbeat's metadata alone, as the load reads whether the hub still holds one.
func heartbeatMetadata() *metav1.PartialObjectMetadata {
	m := &metav1.PartialObjectMetadata{}
	m.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("CollectorHeartbeat"))
	return m
}

// heartbeatList returns a list of heartbeats' metadata, as the load lists them.
func heartbeatList() *metav1.PartialObjectMetadataList {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("CollectorHeartbeatList"))
	return l
}
