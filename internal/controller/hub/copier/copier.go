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
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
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
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

// AnnotationCopyOf is on a copy: the name of the spoke's record that it copies.
const AnnotationCopyOf = "vexplain.bedag.ch/copy-of"

const (
	defaultAPIPoll = 10 * time.Second
	sweepEvery     = 10 * time.Minute
	workers        = 2
	pageSize       = 500
)

// The copier reads the hub's own cluster's evidence through its spoke API server, and writes the copies into the hub's.
// +kubebuilder:rbac:groups=cluster.vexplain.bedag.ch,resources=spokeevidences,verbs=get;list;watch
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=hubevidences,verbs=get;list;watch;create;update;delete

// Options are what a Copier reads and writes through.
type Options struct {
	Spoke     client.WithWatch                          // the hub's own cluster, whose spoke API server serves its evidence
	Hub       client.Client                             // writes the hub API server
	HubReader client.Reader                             // lists it, metadata-only
	Cluster   func(ctx context.Context) (string, error) // the hub's own cluster's name, as clusters.Local gives it
	APIPoll   time.Duration                             // how often it probes before it starts; 0: 10 seconds
	// SweepEvery is how often it checks the copies against the records; 0: 10 minutes.
	SweepEvery time.Duration
}

// kindKey names a kind that a heartbeat introduces.
type kindKey struct{ group, kind string }

// Copier copies the records of the hub's own cluster, which it reads from the spoke API server, into the hub API
// server, on the leader only. It copies no record of another cluster, and none that the hub produces.
type Copier struct {
	opts  Options
	queue workqueue.TypedRateLimitingInterface[string] // the names of the spoke's records
	store toolscache.Store                             // the names of the spoke's records, from the informer

	mu      sync.Mutex
	cluster string                       // the hub's own cluster's name, as the last sweep read it
	held    map[string]map[string]string // by spoke record, the copies that the hub holds of it, with their digests
	beats   map[string]map[kindKey]bool  // by heartbeat, the kinds that it introduces with scope Fleet
	fleet   map[kindKey]bool             // the union of beats
}

// New returns a Copier over opts.
func New(opts Options) *Copier {
	opts.APIPoll = cmp.Or(opts.APIPoll, defaultAPIPoll)
	opts.SweepEvery = cmp.Or(opts.SweepEvery, sweepEvery)
	return &Copier{
		opts:  opts,
		queue: workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
		held:  map[string]map[string]string{},
		beats: map[string]map[kindKey]bool{},
		fleet: map[kindKey]bool{},
	}
}

// NeedLeaderElection says that the Copier runs on the leader only, since two would write each copy twice.
func (c *Copier) NeedLeaderElection() bool { return true }

// Start copies until ctx ends, and returns nil then, also while it waits for the API servers: the manager never exits
// for one that doesn't serve yet, as on a fresh install. It probes both every APIPoll until they answer, reads the
// copies it holds, sweeps them, reads the heartbeats, which say which kinds are fleet-wide, and then copies each record,
// and sweeps again every 10 minutes.
func (c *Copier) Start(ctx context.Context) error {
	ctx = logf.IntoContext(ctx, logf.FromContext(ctx).WithName("copier"))
	var running sync.WaitGroup
	defer running.Wait()
	defer c.queue.ShutDown()
	if !c.probed(ctx) {
		return nil
	}
	informer := toolscache.NewSharedIndexInformer(c.listWatch(), spokeMetadata(), 0, toolscache.Indexers{})
	_, err := informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc:    c.enqueue,
		UpdateFunc: func(_, obj any) { c.enqueue(obj) },
		DeleteFunc: c.enqueue,
	})
	if err != nil {
		return err
	}
	c.store = informer.GetStore()
	running.Go(func() { informer.RunWithContext(ctx) })
	if !toolscache.WaitForCacheSync(ctx.Done(), informer.HasSynced) {
		return nil
	}
	// What the hub holds comes first, so that an unchanged record writes nothing after a restart.
	if wait.PollUntilContextCancel(ctx, c.opts.APIPoll, true, func(ctx context.Context) (bool, error) {
		return c.sweep(ctx, true), nil
	}) != nil {
		return nil
	}
	// Every heartbeat is read before a record is copied: a record of a fleet-wide kind copied without its heartbeat
	// would be copied under a name with its cluster, and its right copy deleted.
	if wait.PollUntilContextCancel(ctx, c.opts.APIPoll, true, func(ctx context.Context) (bool, error) {
		return c.loadHeartbeats(ctx), nil
	}) != nil {
		return nil
	}
	for range workers {
		running.Go(func() { c.work(ctx) })
	}
	running.Go(func() {
		_ = wait.PollUntilContextCancel(ctx, c.opts.SweepEvery, false, func(ctx context.Context) (bool, error) {
			c.sweep(ctx, false)
			return false, nil
		})
	})
	<-ctx.Done()
	return nil
}

// probed lists one record of each API server every APIPoll until both answer and the cluster's name is known, and logs
// once while it waits; false when ctx ends first.
func (c *Copier) probed(ctx context.Context) bool {
	logged := false
	return wait.PollUntilContextCancel(ctx, c.opts.APIPoll, true, func(ctx context.Context) (bool, error) {
		name, err := c.opts.Cluster(ctx)
		if err == nil {
			err = c.opts.Spoke.List(ctx, spokeList(), client.Limit(1))
		}
		if err == nil {
			err = c.opts.HubReader.List(ctx, hubList(), client.Limit(1))
		}
		if err != nil && !logged {
			logf.FromContext(ctx).Info("Waiting for the API servers", "err", err)
			logged = true
		}
		if err == nil {
			c.setCluster(name)
		}
		return err == nil, nil
	}) == nil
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

func hubList() *metav1.PartialObjectMetadataList {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("HubEvidenceList"))
	return l
}

// listWatch lists and watches the spoke's records metadata-only. A list carries the reflector's limit and continue
// token as its own, since a client's list options would otherwise replace them with none.
func (c *Copier) listWatch() *toolscache.ListWatch {
	return &toolscache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			list := spokeList()
			err := c.opts.Spoke.List(ctx, list, &client.ListOptions{Raw: &options, Limit: options.Limit, Continue: options.Continue})
			return list, err
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			return c.opts.Spoke.Watch(ctx, spokeList(), &client.ListOptions{Raw: &options})
		},
	}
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
		if err := c.reconcile(ctx, name); err != nil {
			logf.FromContext(ctx).Error(err, "Could not copy a record, trying again", "record", name)
			c.queue.AddRateLimited(name)
		} else {
			c.queue.Forget(name)
		}
		c.queue.Done(name)
	}
}

// loadHeartbeats reads the cluster's heartbeats, and says whether it read every one.
func (c *Copier) loadHeartbeats(ctx context.Context) bool {
	ok := true
	for _, key := range c.store.ListKeys() {
		obj, found, _ := c.store.GetByKey(key)
		if !found {
			continue
		}
		if source := obj.(*metav1.PartialObjectMetadata).Labels[clusterv1alpha1.LabelSource]; key == heartbeatName(source) {
			if err := c.reconcile(ctx, key); err != nil {
				logf.FromContext(ctx).Error(err, "Could not read a heartbeat, trying again", "record", key)
				ok = false
			}
		}
	}
	return ok
}

// heartbeatName is the name of the record of evidence.TypeCollector that source's Collector has in the spoke.
func heartbeatName(source string) string {
	return clusterv1alpha1.EvidenceName(evidence.TypeCollector, clusterv1alpha1.ObjectRef{
		Group: ptr.To(configv1alpha1.GroupVersion.Group), Kind: "Collector", Name: source}, source)
}

// reconcile makes the hub's copy of the spoke's record name equal to it: written when its digest differs, and deleted
// when the record is gone.
func (c *Copier) reconcile(ctx context.Context, name string) error {
	if name == "" { // a copy that names no record
		return c.drop(ctx, name, "")
	}
	var e clusterv1alpha1.SpokeEvidence
	switch err := c.opts.Spoke.Get(ctx, client.ObjectKey{Name: name}, &e); {
	case apierrors.IsNotFound(err):
		if c.setHeartbeat(name, nil) {
			c.enqueueAll()
		}
		return c.drop(ctx, name, "")
	case err != nil:
		return err
	}
	if e.Type == evidence.TypeCollector {
		if c.setHeartbeat(name, fleetKinds(&e)) {
			c.enqueueAll()
		}
	}
	digest, err := digestOf(&e)
	if err != nil {
		// A record that doesn't decode never will: it stays uncopied until it changes.
		logf.FromContext(ctx).Error(err, "Not copying a record that doesn't decode", "record", name)
		return c.drop(ctx, name, "") // its earlier version's copy would say what the spoke no longer holds
	}
	c.mu.Lock()
	fleet := maps.Clone(c.fleet)
	c.mu.Unlock()
	cp := c.copyOf(&e, digest, fleet)
	c.mu.Lock()
	held, had := c.held[name][cp.Name]
	c.mu.Unlock()
	if !had || held != digest {
		switch err := streams.WriteRecord(ctx, c.opts.Hub, cp, held); {
		case errors.As(err, new(*collector.Refusal)):
			logf.FromContext(ctx).Error(err, "Not copying a record that the hub refuses", "record", name)
			return c.drop(ctx, name, "")
		case err != nil:
			return err
		}
		c.mu.Lock()
		if c.held[name] == nil {
			c.held[name] = map[string]string{}
		}
		c.held[name][cp.Name] = digest
		c.mu.Unlock()
	}
	return c.drop(ctx, name, cp.Name)
}

// drop deletes the copies of the spoke's record name, but keep, and forgets them.
func (c *Copier) drop(ctx context.Context, name, keep string) error {
	c.mu.Lock()
	old := maps.Clone(c.held[name])
	c.mu.Unlock()
	for copyName := range old {
		if copyName == keep {
			continue
		}
		err := client.IgnoreNotFound(c.opts.Hub.Delete(ctx, &fleetv1alpha1.HubEvidence{ObjectMeta: metav1.ObjectMeta{Name: copyName}}))
		if err != nil {
			return err
		}
		c.mu.Lock()
		delete(c.held[name], copyName)
		c.mu.Unlock()
	}
	return nil
}

// setHeartbeat records the kinds that the heartbeat name introduces as fleet-wide, none for nil, and says whether the
// kinds that the cluster's heartbeats introduce changed.
func (c *Copier) setHeartbeat(name string, kinds map[kindKey]bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if kinds == nil {
		delete(c.beats, name)
	} else {
		c.beats[name] = kinds
	}
	union := map[kindKey]bool{}
	for _, k := range c.beats {
		maps.Copy(union, k)
	}
	changed := !maps.Equal(union, c.fleet)
	c.fleet = union
	return changed
}

// fleetKinds returns the kinds that the heartbeat e introduces with scope Fleet; none, for one that doesn't decode.
func fleetKinds(e *clusterv1alpha1.SpokeEvidence) map[kindKey]bool {
	data, err := records.Data(e.Data, e.BinaryData, string(ptr.Deref(e.DataContentEncoding, "")))
	if err != nil {
		return map[kindKey]bool{}
	}
	d, err := records.DeclarationFrom(data)
	if err != nil {
		return map[kindKey]bool{}
	}
	out := map[kindKey]bool{}
	for _, k := range d.Kinds {
		if k.Scope == configv1alpha1.KindScopeFleet {
			out[kindKey{k.Group, k.Kind}] = true
		}
	}
	return out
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

// copyOf returns the hub's copy of e: its fields as they are, with the cluster, and with its subject's cluster unless
// the subject is of a kind in fleet.
func (c *Copier) copyOf(e *clusterv1alpha1.SpokeEvidence, digest string, fleet map[kindKey]bool) *fleetv1alpha1.HubEvidence {
	cluster := c.clusterName()
	ref := func(r clusterv1alpha1.ObjectRef) fleetv1alpha1.ObjectRef {
		return fleetv1alpha1.ObjectRef{Cluster: &cluster, Group: r.Group, Kind: r.Kind, Namespace: r.Namespace, Name: r.Name}
	}
	cp := &fleetv1alpha1.HubEvidence{
		Cluster: &cluster, Type: e.Type, Source: e.Source, Time: e.Time, CoveragePercent: e.CoveragePercent,
		Subject: ref(e.Subject), Data: e.Data, BinaryData: e.BinaryData,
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

func (c *Copier) clusterName() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cluster
}

func (c *Copier) setCluster(name string) {
	c.mu.Lock()
	c.cluster = name
	c.mu.Unlock()
}

// sweep reads the copies that the hub holds of its cluster's records, and has the records looked at again that need it:
// every one when full, at the start and when the cluster's name changed, and else those whose copy is missing, or holds
// another digest than the record's, and those whose record the informer lacks, whose copies the record's reconcile
// deletes once the spoke says that it is gone. A periodic sweep reads no record body that it can leave. It says whether
// it could list the copies.
//
// shortcut: copies under a name that the cluster had while no copier ran stay until someone deletes them by their
// cluster label; the cluster's naming moves to the remote spokes' phase, which lists the names it holds.
func (c *Copier) sweep(ctx context.Context, full bool) bool {
	log := logf.FromContext(ctx)
	name, err := c.opts.Cluster(ctx)
	if err != nil {
		log.Error(err, "Could not read the cluster's name, trying again")
		return false
	}
	renamed := name != c.clusterName()
	c.setCluster(name)
	held, err := c.listHeld(ctx)
	if err != nil {
		log.Error(err, "Could not list the copies, trying again")
		return false
	}
	c.mu.Lock()
	if !renamed { // the copies under the old name stay in c.held, until their records are copied under the new one
		c.held = map[string]map[string]string{}
		for of, copies := range held {
			c.held[of] = maps.Clone(copies)
		}
	}
	names := slices.Collect(maps.Keys(c.held))
	c.mu.Unlock()
	for _, of := range names {
		if _, inStore, _ := c.store.GetByKey(of); !inStore {
			c.queue.Add(of)
		}
	}
	if full || renamed {
		c.enqueueAll()
		return true
	}
	for _, key := range c.store.ListKeys() {
		obj, _, _ := c.store.GetByKey(key)
		want := obj.(*metav1.PartialObjectMetadata).Annotations[records.AnnotationDigest]
		copies := held[key]
		switch {
		case len(copies) == 0:
			c.queue.Add(key)
		case want != "" && !slices.Contains(slices.Collect(maps.Values(copies)), want):
			c.queue.Add(key)
		}
	}
	return true
}

// listHeld lists the copies of the cluster's records metadata-only, in pages, by the record that each copies.
func (c *Copier) listHeld(ctx context.Context) (map[string]map[string]string, error) {
	held := map[string]map[string]string{}
	selector := labels.SelectorFromSet(labels.Set{fleetv1alpha1.LabelCluster: c.clusterName()})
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
