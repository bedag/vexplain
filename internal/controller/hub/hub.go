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
	"maps"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
)

const (
	// recordWorkers index the hub's records, and runWorkers make the runs.
	recordWorkers = 2
	runWorkers    = 1
	// defaultAPIPoll is how often the hub probes its API server before it starts, unless Options says otherwise.
	defaultAPIPoll = 10 * time.Second
	// loadPoll is how often the load looks whether the index holds every record that the hub listed.
	loadPoll = 100 * time.Millisecond
	// pendingChanges is how many playbooks to compile again wait for the Playbook controller before the next one waits
	// too.
	pendingChanges = 64
)

// The hub reads its records and keeps its results in the hub API server, and writes no record.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=evidences,verbs=get;list;watch
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=results,verbs=get;list;watch;create;update;delete

// Options are what a Hub reads through.
type Options struct {
	Catalog playbook.Catalog            // nil: the engine's stand-in; the collector API's catalog comes in here
	Places  playbook.Places             // nil: the Spokes' labels and the hub's own Namespaces', whose changes queue runs
	Bodies  engine.Bodies               // nil: the hub API server; a test passes its own
	Probe   func(context.Context) error // nil: a list of one Evidence, metadata only, through the API reader
	APIPoll time.Duration               // how often it probes before it starts; 0: 10 seconds
}

// Hub runs the engine, on the leader only. It satisfies config.PlanSink.
type Hub struct {
	engine      *engine.Engine
	opts        Options
	cache       cache.Cache   // the manager's, which holds the hub's records and the Namespaces metadata-only, and the Spokes
	reader      client.Reader // the manager's API reader, so that no record or result enters the cache whole
	watchSpokes bool          // the places are the Spokes' and the hub's own Namespaces', whose changes queue runs

	records     workqueue.TypedRateLimitingInterface[string]     // the names of the records to index
	runs        workqueue.TypedRateLimitingInterface[engine.Key] // the runs to make
	changes     chan event.GenericEvent                          // the playbooks to compile again
	listed      sync.Map                                         // by playbook, the UID of the Playbook whose results in the hub were last queued
	runsStarted atomic.Int64
}

// New returns a Hub that runs the engine in mgr, through opts.
func New(mgr ctrl.Manager, opts Options) *Hub {
	h := &Hub{
		cache:       mgr.GetCache(),
		reader:      mgr.GetAPIReader(),
		watchSpokes: opts.Places == nil,
		records:     workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
		runs:        workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[engine.Key]()),
		changes:     make(chan event.GenericEvent, pendingChanges),
	}
	if opts.Places == nil {
		opts.Places = newSpokes(mgr.GetCache())
	}
	if opts.Bodies == nil {
		opts.Bodies = newBodies(mgr.GetAPIReader())
	}
	if opts.Probe == nil {
		opts.Probe = func(ctx context.Context) error { return h.reader.List(ctx, evidenceList(), client.Limit(1)) }
	}
	opts.APIPoll = cmp.Or(opts.APIPoll, defaultAPIPoll)
	h.opts = opts
	h.engine = engine.New(engine.Options{
		Bodies:  opts.Bodies,
		Results: newResults(mgr.GetAPIReader(), mgr.GetClient()),
		Places:  opts.Places,
		Catalog: opts.Catalog,
	})
	return h
}

// NeedLeaderElection says that the Hub runs on the leader only, since two would write every result twice.
func (h *Hub) NeedLeaderElection() bool { return true }

// Catalog returns the engine's catalog: Options.Catalog, or the stand-in that the hub's records give.
func (h *Hub) Catalog() playbook.Catalog { return h.engine.Catalog() }

// CatalogGeneration returns the engine's, which moves with every change of the stand-in that can change a plan.
func (h *Hub) CatalogGeneration() uint64 { return h.engine.CatalogGeneration() }

// SetPlan holds p in place of its playbook's last plan, and queues the runs of its subjects, unless the last plan has
// p's fingerprint; they start once the hub has loaded its records. At the first plan of a Playbook, by its UID, it also
// queues the playbook's results in the hub, whose subjects a run worker queues in turn: a subject whose records went
// while no plan was held, as before a start of the manager, has results that no record queues any more, and its run
// removes them. The UID tells a Playbook created again under its name also when one reconcile merges its delete and
// its create, and DeletePlan never comes between them.
func (h *Hub) SetPlan(p *playbook.Plan) {
	h.queue(h.engine.SetPlan(p))
	if listed, _ := h.listed.Swap(p.Name(), p.Owner().UID); listed != p.Owner().UID {
		h.runs.Add(engine.Key{Playbook: p.Name()}) // no subject: the playbook's results in the hub
	}
}

// DeletePlan drops the plan of the playbook name. Its results go with the Playbook, which owns them, unless the delete
// orphaned them: a playbook created again under its name has its results in the hub queued again at its first plan.
func (h *Hub) DeletePlan(name string) {
	h.engine.DeletePlan(name)
	h.listed.Delete(name)
}

// PlaybookChanges returns the playbooks to compile again, since the catalog's entry of a type that they read, or of a
// kind that they name, changed.
func (h *Hub) PlaybookChanges() <-chan event.GenericEvent { return h.changes }

// Start runs the engine until ctx ends, and returns nil then, also while it waits for the hub API server: the manager
// never exits for a hub API server that doesn't serve yet, as on a fresh install, whose certificate the manager issues.
// It probes the server every APIPoll until it answers, indexes the hub's records, and only then starts the runs, since a
// run over part of the records would miss one that settles a finding or names a resource.
func (h *Hub) Start(ctx context.Context) error {
	ctx = logf.IntoContext(ctx, logf.FromContext(ctx).WithName("engine"))
	var workers sync.WaitGroup
	defer workers.Wait()
	defer h.runs.ShutDown()
	defer h.records.ShutDown()
	if !h.probed(ctx) {
		return nil
	}
	synced, err := h.watch(ctx)
	if err != nil {
		return err
	}
	// shortcut: a worker holds a record's JSON while it reads its envelope, so memory peaks at the workers times the largest record, up to the hub's request limit of 50 MiB; a metadata-only informer also lists again, decoding every body on the hub, after each 410; stream the envelope, or lower the workers, when a live run shows it
	for range recordWorkers {
		workers.Go(func() { work(ctx, h.records, "Could not index a record, trying again", h.index) })
	}
	if !toolscache.WaitForCacheSync(ctx.Done(), synced...) || !h.load(ctx) {
		return nil
	}
	h.queue(h.engine.MarkSynced())
	// The runs go through one workqueue, which hands a key to one worker at a time, so two runs of one key never
	// overlap: each forgets at its start what the key's last run read.
	// shortcut: one run worker, since a run keeps every record that it read, decoded to about ten times its JSON, and two runs that each decode a bulky record pass the manager's 1Gi; so does one run that reads two bulky records, such as two sources' SBOMs of one image, or a keyed type with records in many clusters; a per-run evidence budget, or compressed bulky evidence, lifts both
	for range runWorkers {
		workers.Go(func() { work(ctx, h.runs, "A run failed, trying again", h.run) })
	}
	<-ctx.Done()
	return nil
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

// watch adds the handlers of the hub's records, metadata-only, and, when the places are theirs, of the Spokes and of the
// hub's own Namespaces, metadata-only, and returns what says when each handler has had its informer's state.
func (h *Hub) watch(ctx context.Context) ([]toolscache.InformerSynced, error) {
	add := func(obj any) { h.records.Add(nameOf(obj)) }
	recordsSynced, err := h.handle(ctx, evidenceMetadata(), toolscache.ResourceEventHandlerFuncs{
		AddFunc: add, UpdateFunc: func(_, obj any) { add(obj) }, DeleteFunc: add,
	})
	if err != nil {
		return nil, fmt.Errorf("watch the hub's evidence: %w", err)
	}
	if !h.watchSpokes {
		return []toolscache.InformerSynced{recordsSynced}, nil
	}
	spokesSynced, err := h.handle(ctx, &configv1alpha1.Spoke{}, h.spokeEvents())
	if err != nil {
		return nil, fmt.Errorf("watch the Spokes: %w", err)
	}
	namespacesSynced, err := h.handle(ctx, namespaceMetadata(), h.namespaceEvents())
	if err != nil {
		return nil, fmt.Errorf("watch the Namespaces: %w", err)
	}
	return []toolscache.InformerSynced{recordsSynced, spokesSynced, namespacesSynced}, nil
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
	changed := func(obj any) { h.queue(h.engine.ClusterChanged(nameOf(obj))) }
	return toolscache.ResourceEventHandlerFuncs{
		AddFunc: changed,
		UpdateFunc: func(old, obj any) {
			if old.(*configv1alpha1.Spoke).Generation != obj.(*configv1alpha1.Spoke).Generation {
				changed(obj)
			}
		},
		DeleteFunc: changed,
	}
}

// The hub watches the Namespaces of its own cluster, metadata-only, whose labels match.namespaces selects on.
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch

// namespaceEvents queues the runs of the playbooks that match namespaces when a Namespace appears, goes or changes its
// labels. Any other change of a Namespace changes no label.
func (h *Hub) namespaceEvents() toolscache.ResourceEventHandler {
	changed := func(any) { h.queue(h.engine.NamespaceChanged()) }
	return toolscache.ResourceEventHandlerFuncs{
		AddFunc: changed,
		UpdateFunc: func(old, obj any) {
			if !maps.Equal(old.(metav1.Object).GetLabels(), obj.(metav1.Object).GetLabels()) {
				changed(obj)
			}
		},
		DeleteFunc: changed,
	}
}

// nameOf returns the name of an informer's object, or of the tombstone of one whose deletion it missed: the hub's
// records and the Spokes are cluster-scoped, so their key is their name.
func nameOf(obj any) string {
	name, _ := toolscache.DeletionHandlingMetaNamespaceKeyFunc(obj) // an informer's object always has a key
	return name
}

// index takes the record of name into the index as the cache holds it: out when the cache no longer holds it, unchanged
// when the index holds its version, and else its envelope as the hub holds it, never the record whole, since the index
// drops the data, and decoded, data is several times its JSON. Any other version reads the envelope, an older one too,
// since a store wiped under a clock that stepped back hands out lower versions; an envelope at the version held changes
// nothing, as when the cache was behind the hub.
func (h *Hub) index(ctx context.Context, name string) (time.Duration, error) {
	cached := evidenceMetadata()
	switch err := h.cache.Get(ctx, client.ObjectKey{Name: name}, cached); {
	case apierrors.IsNotFound(err):
		h.changed(ctx, h.engine.Delete(name))
		return 0, nil
	case err != nil:
		return 0, err
	}
	held, indexed := h.engine.Version(name)
	if indexed && held == cached.ResourceVersion {
		return 0, nil
	}
	r, found, err := h.opts.Bodies.Envelope(ctx, name)
	if err != nil || !found { // one that went since the cache had it goes with the cache's next event
		return 0, err
	}
	if !indexed || r.ResourceVersion != held {
		h.changed(ctx, h.engine.Put(r))
	}
	return 0, nil
}

// changed queues the runs that c asks for, and asks the Playbook controller to compile again the playbooks that read a
// type, or name a kind, whose entry in the catalog changed. A send waits for the controller, or ends with ctx.
func (h *Hub) changed(ctx context.Context, c engine.Change) {
	h.queue(c.Keys)
	for _, name := range slices.Concat(h.engine.PlaybooksReading(c.Types), h.engine.PlaybooksNaming(c.Kinds)) {
		select {
		case h.changes <- event.GenericEvent{Object: &configv1alpha1.Playbook{ObjectMeta: metav1.ObjectMeta{Name: name}}}:
		case <-ctx.Done():
			return
		}
	}
}

// queue adds the runs of keys.
func (h *Hub) queue(keys []engine.Key) {
	for _, k := range keys {
		h.runs.Add(k)
	}
}

// load waits until the index holds every record that the hub lists, each at its listed version or a newer one, unless
// the hub no longer holds it; false when ctx ends first. An informer that has synced can still lack a record: on a
// watch-list, one that changed while the state was sent is left out of it, and arrives after the bookmark. A list that
// fails is tried again, and logged once.
func (h *Hub) load(ctx context.Context) bool {
	var listed map[string]string // the version of each record, by name; nil until a list succeeds
	logged := false
	return wait.PollUntilContextCancel(ctx, loadPoll, true, func(ctx context.Context) (bool, error) {
		if listed == nil {
			var err error
			if listed, err = h.listEvidence(ctx); err != nil {
				if !logged {
					logf.FromContext(ctx).Error(err, "Could not list the hub's evidence, trying again")
					logged = true
				}
				return false, nil
			}
		}
		for name, version := range listed {
			if held, ok := h.engine.Version(name); (ok && atLeast(held, version)) || h.gone(ctx, name) {
				delete(listed, name)
			}
		}
		return len(listed) == 0, nil
	}) == nil
}

// gone says whether the hub no longer holds the record of name. One that the cache lacks can still come, as one that
// changed while a watch-list sent its state, so the hub decides.
func (h *Hub) gone(ctx context.Context, name string) bool {
	key := client.ObjectKey{Name: name}
	return apierrors.IsNotFound(h.cache.Get(ctx, key, evidenceMetadata())) &&
		apierrors.IsNotFound(h.reader.Get(ctx, key, evidenceMetadata()))
}

// listEvidence returns the resource version of each record that the hub holds, by name, listed metadata-only and in
// pages through the API reader.
func (h *Hub) listEvidence(ctx context.Context) (map[string]string, error) {
	versions := map[string]string{}
	var next string
	for {
		page := evidenceList()
		if err := h.reader.List(ctx, page, client.Limit(pageSize), client.Continue(next)); err != nil {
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

// run makes the run of k. A key without a subject, which SetPlan queues at a playbook's first plan, stands for the
// playbook's results in the hub: run queues the run of each subject that they name.
func (h *Hub) run(ctx context.Context, k engine.Key) (time.Duration, error) {
	if k.Subject == (playbook.Ref{}) {
		return 0, h.queueStored(ctx, k.Playbook)
	}
	h.runsStarted.Add(1)
	return h.engine.Run(ctx, k, time.Now())
}

// queueStored queues the run of each subject that the results of the playbook name in the hub, listed in pages through
// the API reader.
func (h *Hub) queueStored(ctx context.Context, name string) error {
	var next string
	for {
		var page fleetv1alpha1.ResultList
		if err := h.reader.List(ctx, &page, client.MatchingLabels{fleetv1alpha1.LabelPlaybook: name},
			client.Limit(pageSize), client.Continue(next)); err != nil {
			return fmt.Errorf("list the results of the playbook %s: %w", name, err)
		}
		for _, r := range page.Items {
			h.runs.Add(engine.Key{Playbook: name, Subject: playbook.RefOf(r.Subject)})
		}
		if next = page.Continue; next == "" {
			return nil
		}
	}
}

// work hands the items of q to do until q shuts down, or ctx ends, after which an item would only fail, and be logged,
// as the hub stops. An item that fails is logged with what, and handed out again after the rate limiter's wait; one that
// do asks for again after a while comes back then.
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
		switch after, err := do(ctx, item); {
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
	m.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("Evidence"))
	return m
}

// namespaceMetadata returns a Namespace as the hub's cache holds it: its metadata alone, which holds its labels.
func namespaceMetadata() *metav1.PartialObjectMetadata {
	m := &metav1.PartialObjectMetadata{}
	m.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("Namespace"))
	return m
}

// evidenceList returns a list of Evidence metadata, as the hub lists its records.
func evidenceList() *metav1.PartialObjectMetadataList {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("EvidenceList"))
	return l
}
