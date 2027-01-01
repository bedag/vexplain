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

package copier

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/collector/streams"
	"github.com/bedag/vexplain/internal/ctrlutil"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/sdk/collector"
)

// AnnotationCopyOf is on a copy: the name of the spoke's record that it copies.
const AnnotationCopyOf = "vexplain.bedag.ch/copy-of"

const (
	defaultAPIPoll = 10 * time.Second
	sweepEvery     = 10 * time.Minute
	workers        = 2
	pageSize       = 500
)

// The copier writes the copies into the hub API server, where it reads the heartbeats of the cluster's collectors. It
// reads a cluster's evidence through the client that its set gives it, with the hub's credential on that cluster, so
// the manager holds no right on the spoke's records.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=hubevidences,verbs=get;list;watch;create;update;delete
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=collectorheartbeats,verbs=list;watch

// Options are what a Copier reads and writes through.
type Options struct {
	Spoke     client.WithWatch // the cluster, whose spoke API server serves its evidence
	Hub       client.Client    // writes the hub API server
	HubReader client.WithWatch // lists the copies, metadata-only, and watches the cluster's heartbeats
	Cluster   string           // the cluster's name, its Spoke's
	APIPoll   time.Duration    // how often it probes before it starts; 0: 10 seconds
	// SweepEvery is how often it checks the copies against the records; 0: 10 minutes.
	SweepEvery time.Duration
	// Refused hears of each record of a source that the hub refuses to copy, or can't decode. Optional.
	Refused func(source string)
}

// writing stands in Copier.held for the digest of a copy while a worker writes it.
const writing = "writing"

// errHeldBack is what reconcile returns of a record that waits for the heartbeat of its collector.
var errHeldBack = errors.New("the hub holds no heartbeat of the record's collector with its declaration")

// kindKey names a kind that a heartbeat introduces.
type kindKey struct{ group, kind string }

// declared is what the heartbeats of the cluster in the hub say. Its maps are never changed once made.
type declared struct {
	// sources are the collectors whose heartbeat holds a declaration, with the heartbeat's UID: another one says that the
	// hub lost the heartbeat, and so perhaps the copies.
	sources map[string]types.UID
	fleet   map[kindKey]bool // the kinds that they introduce with scope Fleet
}

// Copier copies the records of one cluster, which it reads from its spoke API server, into the hub API server, on the
// leader only. It copies no record of another cluster, and none that the hub produces.
//
// It copies a record only while the hub holds the heartbeat of the record's collector, with what it declares, and
// leaves the record and its copies as they are until then. The heartbeats alone say which kinds are fleet-wide, so a
// record copied before its heartbeat could name a subject that doesn't exist, about which the hub's operations would
// ask the collectors, and keep the answers for a day.
type Copier struct {
	opts  Options
	queue *ctrlutil.IdleQueue[string] // the names of the spoke's records
	store toolscache.Store            // the names of the spoke's records, from the informer
	beats toolscache.Store            // the cluster's heartbeats in the hub, from their informer
	heard atomic.Int64                // when the spoke's API server last answered the informer, in Unix nanoseconds
	swept atomic.Pointer[time.Time]   // when the first sweep had queued every record

	learnt chan struct{} // says that the heartbeats declare something else than at the last full sweep

	mu sync.Mutex
	// held is, by spoke record, the copies that the hub holds of it, with their digests; "" while nobody knows what a copy
	// says, or whether it is there, since a write of it or its delete failed: it may have landed, and its reply was lost.
	held     map[string]map[string]string
	declared declared
	awaited  map[string]bool // the sources whose heartbeat a record waits for, each logged once
}

// New returns a Copier over opts, with its queue named copier-<cluster> so that the work-queue metrics tell the clusters
// apart.
func New(opts Options) *Copier {
	opts.APIPoll = cmp.Or(opts.APIPoll, defaultAPIPoll)
	opts.SweepEvery = cmp.Or(opts.SweepEvery, sweepEvery)
	return &Copier{
		opts:    opts,
		queue:   ctrlutil.NewIdleQueue("copier-"+opts.Cluster, workqueue.DefaultTypedControllerRateLimiter[string]()),
		learnt:  make(chan struct{}, 1),
		held:    map[string]map[string]string{},
		awaited: map[string]bool{},
	}
}

// UpToDate returns the earlier of when the copier last heard of the cluster's records and when its queue was last
// empty: a record that waits, is copied, failed and waits to be tried again, or waits for its collector's heartbeat
// holds it. It is zero until the queue has been empty after the first sweep, which queues every record.
func (c *Copier) UpToDate() time.Time {
	swept, heard := c.swept.Load(), c.heard.Load()
	if swept == nil || heard == 0 {
		return time.Time{}
	}
	empty := c.queue.LastEmpty()
	if !empty.After(*swept) {
		return time.Time{}
	}
	return time.Unix(0, min(heard, empty.UnixNano()))
}

// NeedLeaderElection says that the Copier runs on the leader only, since two would write each copy twice.
func (c *Copier) NeedLeaderElection() bool { return true }

// Start copies until ctx ends, and returns nil then, also while it waits for the API servers: the manager never exits
// for one that doesn't serve yet, as on a fresh install. It probes both every APIPoll until they answer, reads the
// heartbeats of the cluster's collectors in the hub, which say which kinds are fleet-wide, reads the copies it holds,
// sweeps them, and then copies each record whose collector has a heartbeat, and sweeps again every 10 minutes. A change
// of the collectors whose heartbeats hold a declaration, a heartbeat written anew, or a change of the kinds that they
// introduce with scope Fleet has it read the copies and look at every record again.
func (c *Copier) Start(ctx context.Context) error {
	ctx = logf.IntoContext(ctx, logf.FromContext(ctx).WithName("copier"))
	var running sync.WaitGroup
	defer running.Wait()
	defer c.queue.ShutDown()
	if !c.probed(ctx) {
		return nil
	}
	informer := toolscache.NewSharedIndexInformer(fleetclient.Heard(
		listWatch(c.opts.Spoke, func() client.ObjectList { return spokeList() }, nil),
		func() { c.heard.Store(time.Now().UnixNano()) }), spokeMetadata(), 0, toolscache.Indexers{})
	_, err := informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc:    c.enqueue,
		UpdateFunc: func(_, obj any) { c.enqueue(obj) },
		DeleteFunc: c.enqueue,
	})
	if err != nil {
		return err
	}
	c.store = informer.GetStore()
	beats := toolscache.NewSharedIndexInformer(listWatch(c.opts.HubReader,
		func() client.ObjectList { return &fleetv1alpha1.CollectorHeartbeatList{} }, c.ofCluster()),
		&fleetv1alpha1.CollectorHeartbeat{}, 0, toolscache.Indexers{})
	learn := func(any) {
		if c.learn() {
			select {
			case c.learnt <- struct{}{}:
			default: // the sweep that waits covers this change too
			}
		}
	}
	if _, err := beats.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc: learn, UpdateFunc: func(_, obj any) { learn(obj) }, DeleteFunc: learn,
	}); err != nil {
		return err
	}
	c.beats = beats.GetStore()
	running.Go(func() { informer.RunWithContext(ctx) })
	running.Go(func() { beats.RunWithContext(ctx) })
	// Every heartbeat that the hub holds is read before a record is copied, so that no record waits at a restart, and a
	// kind that another collector introduces is known. The hub can hold none yet, as when the cluster joins.
	if !toolscache.WaitForCacheSync(ctx.Done(), informer.HasSynced, beats.HasSynced) {
		return nil
	}
	select {
	case <-c.learnt: // the first sweep covers what the heartbeats said so far
	default:
	}
	c.learn()
	// What the hub holds comes first, so that an unchanged record writes nothing after a restart.
	if !c.sweepFully(ctx) {
		return nil
	}
	swept := time.Now()
	c.swept.Store(&swept)
	for range workers {
		running.Go(func() { c.work(ctx) })
	}
	c.keepSwept(ctx)
	return nil
}

// keepSwept sweeps every SweepEvery, and fully once the heartbeats declare something else, until ctx ends. It alone
// sweeps, one sweep after the other, so that none replaces what it holds with an older list.
func (c *Copier) keepSwept(ctx context.Context) {
	ticker := time.NewTicker(c.opts.SweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.sweep(ctx, false)
		case <-c.learnt:
			c.sweepFully(ctx)
		}
	}
}

// sweepFully sweeps fully, trying again every APIPoll while the hub doesn't list the copies; false when ctx ends first.
func (c *Copier) sweepFully(ctx context.Context) bool {
	return wait.PollUntilContextCancel(ctx, c.opts.APIPoll, true, func(ctx context.Context) (bool, error) {
		return c.sweep(ctx, true), nil
	}) == nil
}

// probed lists one record of each API server every APIPoll until both answer, and logs once while it waits; false when
// ctx ends first.
func (c *Copier) probed(ctx context.Context) bool {
	logged := false
	return wait.PollUntilContextCancel(ctx, c.opts.APIPoll, true, func(ctx context.Context) (bool, error) {
		err := c.opts.Spoke.List(ctx, spokeList(), client.Limit(1))
		if err == nil {
			err = c.opts.HubReader.List(ctx, hubList(), client.Limit(1))
		}
		if err != nil && !logged {
			logf.FromContext(ctx).Info("Waiting for the API servers", "err", err)
			logged = true
		}
		return err == nil, nil
	}) == nil
}

// ofCluster selects the hub's objects of the copier's cluster by their cluster label.
func (c *Copier) ofCluster() labels.Selector {
	return labels.SelectorFromSet(labels.Set{fleetv1alpha1.LabelCluster: c.opts.Cluster})
}

func spokeMetadata() *metav1.PartialObjectMetadata {
	m := &metav1.PartialObjectMetadata{}
	m.SetGroupVersionKind(clusterv1alpha1.SchemeGroupVersion.WithKind("SpokeEvidence"))
	return m
}

func spokeList() *metav1.PartialObjectMetadataList {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(clusterv1alpha1.SchemeGroupVersion.WithKind("SpokeEvidenceList"))
	return l
}

func hubMetadata() *metav1.PartialObjectMetadata {
	m := &metav1.PartialObjectMetadata{}
	m.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("HubEvidence"))
	return m
}

func hubList() *metav1.PartialObjectMetadataList {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("HubEvidenceList"))
	return l
}

// listWatch lists and watches through c the objects of the lists that newList returns, such as the spoke's records
// metadata-only, that selector selects, or all of them when it is nil, in pages. A page carries its limit and continue
// token as its own, since a client's list options would otherwise replace them with none.
func listWatch(c client.WithWatch, newList func() client.ObjectList, selector labels.Selector) toolscache.ListerWatcher {
	return fleetclient.InPages(&toolscache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			list := newList()
			err := c.List(ctx, list, &client.ListOptions{Raw: &options, LabelSelector: selector, Limit: options.Limit,
				Continue: options.Continue})
			return list, err
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			return c.Watch(ctx, newList(), &client.ListOptions{Raw: &options, LabelSelector: selector})
		},
	})
}

func (c *Copier) enqueue(obj any) {
	if key, err := toolscache.DeletionHandlingMetaNamespaceKeyFunc(obj); err == nil {
		c.queue.Add(key)
	}
}

func (c *Copier) enqueueAll() {
	for _, key := range c.store.ListKeys() {
		c.queue.Add(key)
	}
}

func (c *Copier) work(ctx context.Context) {
	for {
		name, shutdown := c.queue.Get()
		if shutdown {
			return
		}
		// After the set's stop the queue still drains, and each reconcile fails on the ended context: no line for those.
		switch err := c.reconcile(ctx, name); {
		case errors.Is(err, errHeldBack):
			c.queue.Hold(name) // until the sweep that the heartbeat's arrival asks for
		case err != nil && ctx.Err() == nil:
			logf.FromContext(ctx).Error(err, "Could not copy a record, trying again", "record", name)
			c.queue.AddRateLimited(name)
		default:
			c.queue.Forget(name)
		}
		c.queue.Done(name)
	}
}

// reconcile makes the hub's copy of the spoke's record name equal to it: written when its digest differs, and deleted
// when the record is gone, unless another record has the fact now. While the cluster holds a fact under both names of its
// type, the record under the name of now alone writes. The former one mostly says something older. When the cluster goes
// back to the version before the rename, it is the newer one, and is copied only once the collector's initial events are
// through, when the one under the name of now goes. reconcile leaves the copies of a record whose collector has no
// heartbeat, and returns errHeldBack.
func (c *Copier) reconcile(ctx context.Context, name string) error {
	if name == "" { // a copy that names no record
		return c.drop(ctx, name, "")
	}
	var e clusterv1alpha1.SpokeEvidence
	err := c.opts.Spoke.Get(ctx, client.ObjectKey{Name: name}, &e)
	gone := apierrors.IsNotFound(err)
	if err != nil && !gone {
		return err
	}
	if _, inStore, _ := c.store.GetByKey(name); inStore == gone {
		// The informer is behind, and may not know yet of the record that has the fact now, or that this one has it. It
		// queues this one again when it hears that it is gone or there, and has heard by then of what the cluster wrote
		// before. It hears nothing of a record that was there again after its delete and went while the watch was broken:
		// that one's copy stays until the next sweep.
		return nil
	}
	if gone {
		if err := c.handOver(ctx, name); err != nil {
			return err
		}
		return c.drop(ctx, name, "")
	}
	c.mu.Lock()
	known := c.declared
	c.mu.Unlock()
	if _, ok := known.sources[e.Source]; !ok {
		c.await(ctx, e.Source)
		return errHeldBack
	}
	if c.replaced(&e) {
		return c.handOver(ctx, name) // and no drop: the copy stays until the other record writes it
	}
	digest, err := digestOf(&e)
	if err != nil {
		// A record that doesn't decode never will: it stays uncopied until it changes.
		logf.FromContext(ctx).Error(err, "Not copying a record that doesn't decode", "record", name)
		c.refused(&e)
		return c.drop(ctx, name, "") // its earlier version's copy would say what the spoke no longer holds
	}
	cp := c.copyOf(&e, digest, known.fleet)
	c.mu.Lock()
	held, had := c.held[name][cp.Name]
	c.mu.Unlock()
	if !had || held != digest {
		c.note(name, cp.Name, writing)
		switch err := streams.WriteRecord(ctx, c.opts.Hub, cp, held); {
		case errors.As(err, new(*collector.Refusal)):
			logf.FromContext(ctx).Error(err, "Not copying a record that the hub refuses", "record", name)
			c.refused(&e)
			return c.drop(ctx, name, "")
		case err != nil:
			c.note(name, cp.Name, "")
			return err
		}
		c.noteWritten(name, cp.Name, digest)
		if c.replaced(&e) { // the other record came meanwhile, and this write may have come after its own
			return c.handOver(ctx, name)
		}
	}
	return c.drop(ctx, name, cp.Name)
}

// note holds that the hub's copy copyName of the spoke's record name has the digest; "": nobody knows.
func (c *Copier) note(name, copyName, digest string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held[name] == nil {
		c.held[name] = map[string]string{}
	}
	c.held[name][copyName] = digest
}

// noteWritten is note once a write of the copy has answered. When a hand-over or a sweep noted something else since the
// write began, another write may have landed after this one: nobody knows what the copy says, and whoever noted it has
// queued the record.
func (c *Copier) noteWritten(name, copyName, digest string) {
	c.mu.Lock()
	overtaken := c.held[name][copyName] != writing
	if !overtaken {
		c.held[name][copyName] = digest
	}
	c.mu.Unlock()
	if overtaken {
		c.note(name, copyName, "")
	}
}

// replaced says whether e has a former name of its type, and the cluster holds the same fact under the name of now.
func (c *Copier) replaced(e *clusterv1alpha1.SpokeEvidence) bool {
	current := evidenceschema.CurrentType(e.Type)
	if current == e.Type {
		return false
	}
	_, inStore, _ := c.store.GetByKey(clusterv1alpha1.EvidenceName(current, e.Subject, e.Source))
	return inStore
}

// handOver gives each copy of the spoke's record name, which is gone or replaced, to the record that has the same fact
// under the other name of its type, if the cluster holds one, and queues that record: it writes the copy anew, or has it
// deleted when the hub refuses it. So a copy stays while the cluster changes from a type's former name to the one of now,
// or back. The copy itself says whose it is, so that a restart in between loses nothing.
func (c *Copier) handOver(ctx context.Context, name string) error {
	c.mu.Lock()
	old := maps.Clone(c.held[name])
	c.mu.Unlock()
	for copyName := range old {
		var cp fleetv1alpha1.HubEvidence
		switch err := c.opts.Hub.Get(ctx, client.ObjectKey{Name: copyName}, &cp); {
		case apierrors.IsNotFound(err):
			continue
		case err != nil:
			return err
		}
		other := c.otherRecord(&cp, name)
		if other == "" || cp.Annotations[AnnotationCopyOf] != name {
			continue
		}
		cp.Annotations[AnnotationCopyOf] = other
		// With the resourceVersion that was read: when the other record wrote the copy meanwhile, this one tries again.
		if err := c.opts.Hub.Update(ctx, &cp); err != nil {
			c.note(name, copyName, "") // the copy may be the other record's by now, so both look at it again
			c.note(other, copyName, "")
			c.queue.Add(other)
			return err
		}
		c.mu.Lock()
		delete(c.held[name], copyName)
		c.mu.Unlock()
		// What the copy says, which isn't what c.held had when the reply to a write was lost: the other record writes its
		// own unless the copy says that already.
		c.note(other, copyName, cp.Annotations[records.AnnotationDigest])
		c.queue.Add(other)
	}
	return nil
}

// otherRecord returns the name of the record, other than name, that the cluster holds of cp's fact, under the type's
// name of now or its former one; "" for none.
func (c *Copier) otherRecord(cp *fleetv1alpha1.HubEvidence, name string) string {
	subject := clusterv1alpha1.ObjectRef{Group: cp.Subject.Group, Kind: cp.Subject.Kind, Namespace: cp.Subject.Namespace,
		Name: cp.Subject.Name}
	current := evidenceschema.CurrentType(cp.Type) // the hub's own copy can be from before the rename
	for _, evidenceType := range []string{current, evidenceschema.FormerType(current)} {
		other := clusterv1alpha1.EvidenceName(evidenceType, subject, cp.Source)
		if _, inStore, _ := c.store.GetByKey(other); inStore && other != name {
			return other
		}
	}
	return ""
}

// drop deletes the copies of the spoke's record name, but keep, and forgets them. A copy that another record wrote
// since, the same fact's under the other name of its type, stays.
func (c *Copier) drop(ctx context.Context, name, keep string) error {
	c.mu.Lock()
	old := maps.Clone(c.held[name])
	c.mu.Unlock()
	for copyName := range old {
		if copyName == keep {
			continue
		}
		cp := hubMetadata()
		err := c.opts.Hub.Get(ctx, client.ObjectKey{Name: copyName}, cp)
		if err == nil && cp.Annotations[AnnotationCopyOf] == name {
			err = c.opts.Hub.Delete(ctx, cp, client.Preconditions{ResourceVersion: &cp.ResourceVersion})
		}
		if client.IgnoreNotFound(err) != nil {
			c.note(name, copyName, "")
			return err
		}
		c.mu.Lock()
		delete(c.held[name], copyName)
		c.mu.Unlock()
	}
	return nil
}

// await logs, once for each source until its heartbeat comes, that the records of source wait for it.
func (c *Copier) await(ctx context.Context, source string) {
	c.mu.Lock()
	logged := c.awaited[source]
	c.awaited[source] = true
	c.mu.Unlock()
	if !logged {
		logf.FromContext(ctx).Info("Not copying a collector's records until the hub holds its heartbeat with its "+
			"declaration", "collector", source)
	}
}

// learn takes what the heartbeats of the cluster declare: the collectors with a declaration, and the kinds that they
// introduce with scope Fleet. It says whether either changed. It keeps to the heartbeats that name the cluster, since a
// store's label filter that let another cluster's heartbeat through would make its kinds this cluster's.
func (c *Copier) learn() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := declared{sources: map[string]types.UID{}, fleet: map[kindKey]bool{}}
	for _, obj := range c.beats.List() {
		h := obj.(*fleetv1alpha1.CollectorHeartbeat)
		if h.Cluster != c.opts.Cluster || h.Declaration == nil {
			continue
		}
		now.sources[h.Collector] = h.UID
		delete(c.awaited, h.Collector)
		for _, k := range h.Declaration.Kinds {
			if k.Scope == configv1alpha1.KindScopeFleet {
				now.fleet[kindKey{k.Group, k.Kind}] = true
			}
		}
	}
	changed := !maps.Equal(now.sources, c.declared.sources) || !maps.Equal(now.fleet, c.declared.fleet)
	c.declared = now
	return changed
}

// digestOf is the digest of the record e: the one it carries, and else the one that its writer would have set.
func digestOf(e *clusterv1alpha1.SpokeEvidence) (string, error) {
	if d := e.Annotations[records.AnnotationDigest]; d != "" {
		return d, nil
	}
	data, err := records.Data(e.Data, e.BinaryData, string(ptr.Deref(e.DataContentEncoding, "")))
	if err != nil {
		return "", err
	}
	r := collector.Record{Type: e.Type, Subject: refOf(e.Subject), CoveragePercent: e.CoveragePercent, Data: data}
	for _, res := range e.Resources {
		r.Resources = append(r.Resources, refOf(res))
	}
	return records.Digest(r), nil
}

func refOf(r clusterv1alpha1.ObjectRef) collector.Ref {
	return collector.Ref{Group: ptr.Deref(r.Group, ""), Kind: r.Kind, Namespace: ptr.Deref(r.Namespace, ""), Name: r.Name}
}

// refused reports that the hub refuses e. It has the record of the same fact under the former name of its type looked at
// again, which gives up the copy that it may still have: e alone writes the fact.
func (c *Copier) refused(e *clusterv1alpha1.SpokeEvidence) {
	if c.opts.Refused != nil {
		c.opts.Refused(e.Source)
	}
	former := clusterv1alpha1.EvidenceName(evidenceschema.FormerType(e.Type), e.Subject, e.Source)
	if _, inStore, _ := c.store.GetByKey(former); inStore && former != e.Name {
		c.queue.Add(former)
	}
}

// copyOf returns the hub's copy of e: its fields as they are, but a type's former name as the name of now, with the
// cluster, and with its subject's cluster unless the subject is of a kind in fleet.
func (c *Copier) copyOf(e *clusterv1alpha1.SpokeEvidence, digest string, fleet map[kindKey]bool) *fleetv1alpha1.HubEvidence {
	cluster := c.opts.Cluster
	ref := func(r clusterv1alpha1.ObjectRef) fleetv1alpha1.ObjectRef {
		return fleetv1alpha1.ObjectRef{Cluster: &cluster, Group: r.Group, Kind: r.Kind, Namespace: r.Namespace, Name: r.Name}
	}
	cp := &fleetv1alpha1.HubEvidence{
		Cluster: &cluster, Type: evidenceschema.CurrentType(e.Type), Source: e.Source, Time: e.Time,
		CoveragePercent: e.CoveragePercent, Subject: ref(e.Subject), Data: e.Data, BinaryData: e.BinaryData,
	}
	if fleet[kindKey{ptr.Deref(e.Subject.Group, ""), e.Subject.Kind}] {
		cp.Subject.Cluster = nil
	}
	for _, r := range e.Resources {
		cp.Resources = append(cp.Resources, ref(r))
	}
	if e.DataContentEncoding != nil {
		cp.DataContentEncoding = ptr.To(fleetv1alpha1.DataContentEncoding(*e.DataContentEncoding))
	}
	cp.Identify()
	cp.Annotations = map[string]string{records.AnnotationDigest: digest, AnnotationCopyOf: e.Name}
	return cp
}

// sweep reads the copies that the hub holds of its cluster's records, and has the records looked at again that need it:
// every one when full, at the start and when the heartbeats declare something else, and else those whose copy is
// missing, not the only one or in doubt, or holds another digest than the record's, and those whose record the informer
// lacks, whose copies the record's reconcile deletes once the spoke says that it is gone. A periodic sweep reads no
// record body that it can leave. It says whether it could list the copies. The copies of a cluster that no Spoke names
// any more are the workers controller's to delete.
func (c *Copier) sweep(ctx context.Context, full bool) bool {
	held, err := c.listHeld(ctx)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Could not list the copies, trying again")
		return false
	}
	c.mu.Lock()
	if c.swept.Load() != nil { // before, no worker has noted anything, and every record would be written again
		doubt(held, c.held)
	}
	c.held = map[string]map[string]string{}
	for of, copies := range held {
		c.held[of] = maps.Clone(copies)
	}
	names := slices.Collect(maps.Keys(c.held))
	c.mu.Unlock()
	for _, of := range names {
		if _, inStore, _ := c.store.GetByKey(of); !inStore {
			c.queue.Add(of)
		}
	}
	if full {
		c.enqueueAll()
		return true
	}
	for _, key := range c.store.ListKeys() {
		obj, _, _ := c.store.GetByKey(key)
		want := obj.(*metav1.PartialObjectMetadata).Annotations[records.AnnotationDigest]
		copies := held[key]
		digests := slices.Collect(maps.Values(copies))
		switch {
		case len(copies) != 1: // two: one of another subject, which a worker wrote while a sweep listed the copies
			c.queue.Add(key)
		case slices.Contains(digests, "") || want != "" && !slices.Contains(digests, want):
			c.queue.Add(key)
		}
	}
	return true
}

// doubt takes the digest from each copy in listed of which known, what the workers noted by the end of the listing, says
// something else, and adds the copies that known alone has, without one. A worker wrote or deleted such a copy during the
// listing, or its reply was lost, so its record looks at it again and writes what it says itself.
func doubt(listed, known map[string]map[string]string) {
	for of, copies := range listed {
		for name, digest := range copies {
			if noted, ok := known[of][name]; !ok || noted != digest {
				copies[name] = ""
			}
		}
	}
	for of, copies := range known {
		for name := range copies {
			if _, ok := listed[of][name]; ok {
				continue
			}
			if listed[of] == nil {
				listed[of] = map[string]string{}
			}
			listed[of][name] = ""
		}
	}
}

// listHeld lists the copies of the cluster's records metadata-only, in pages, by the record that each copies.
func (c *Copier) listHeld(ctx context.Context) (map[string]map[string]string, error) {
	held := map[string]map[string]string{}
	selector := c.ofCluster()
	var next string
	for {
		page := hubList()
		err := c.opts.HubReader.List(ctx, page, client.MatchingLabelsSelector{Selector: selector}, client.Limit(pageSize),
			client.Continue(next))
		if err != nil {
			return nil, err
		}
		for _, m := range page.Items {
			of := m.Annotations[AnnotationCopyOf]
			if held[of] == nil {
				held[of] = map[string]string{}
			}
			held[of][m.Name] = m.Annotations[records.AnnotationDigest]
		}
		if next = page.Continue; next == "" {
			return held, nil
		}
	}
}
