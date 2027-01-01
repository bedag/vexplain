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

package evidence

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/utils/clock"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/playbook"
)

// Hub reads the hub API server's Evidence, and keeps a catalog of its own from the CollectorHeartbeats there, as the hub
// controller does. It is a Reader once it has synced.
type Hub struct {
	hub     client.WithWatch
	clock   clock.PassiveClock
	catalog *catalog.Catalog
	synced  atomic.Bool

	mu sync.Mutex
	// marks holds, by catalog entry and type, what the declaration's schema of the type marks.
	marks map[string]map[string]evidenceschema.Marks
	// names holds, by catalog entry and type, the path of the field that the declaration's schema marks as the
	// subject's name.
	names map[string]map[string][]string
	// held holds, by heartbeat, the names of the catalog entries that it gave last.
	held map[string][]string
	// builtIn holds, by type, what the SDK's schema of the type marks, once read.
	builtIn map[string]evidenceschema.Marks
	// changes is Changed's channel; nil while nobody asked for it, and the records aren't watched.
	changes chan string
}

var _ Reader = (*Hub)(nil)

// NewHub returns a Hub that reads the hub API server through hub, and tells a record's freshness by clk.
func NewHub(hub client.WithWatch, clk clock.PassiveClock) *Hub {
	return &Hub{hub: hub, clock: clk, catalog: catalog.New(), marks: map[string]map[string]evidenceschema.Marks{},
		names: map[string]map[string][]string{}, held: map[string][]string{}, builtIn: map[string]evidenceschema.Marks{}}
}

// NeedLeaderElection says that a Hub runs on every replica, since every replica of vexplain-mcp serves, unless it tells
// of the changed records, which the triage controller hears on the leader alone: a replica where nobody reads them would
// wait forever to tell one.
func (h *Hub) NeedLeaderElection() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.changes != nil
}

// Changed sends the label value of the subject, as the record's fleetv1beta1.LabelSubject holds it, of every record that
// was written or deleted, for the triage controller's superseding: a record created, whose data, subject, resources or
// coverage changed, or that went, and never a renewal. It reads no record for it. It sends "" when a collector counts
// again, or what is declared of a type changed, since either can change what any case reads though no record did. It must
// be asked for before the Hub is added to a manager, which asks where it runs, and so before Start, which watches the
// records only for it; once it is, it must be read without pause.
func (h *Hub) Changed() <-chan string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.changes == nil {
		h.changes = make(chan string)
	}
	return h.changes
}

// Start lists and watches the heartbeats until ctx ends; Records and Type answer once it has synced. When Changed was
// asked for, it also watches every record's metadata.
func (h *Hub) Start(ctx context.Context) error {
	ctx = logf.IntoContext(ctx, logf.FromContext(ctx).WithName("evidence"))
	var running sync.WaitGroup
	defer running.Wait()
	heartbeats := toolscache.NewSharedIndexInformer(h.listWatch(heartbeatList), &fleetv1alpha1.CollectorHeartbeat{},
		0, toolscache.Indexers{})
	registration, err := heartbeats.AddEventHandler(toolscache.ResourceEventHandlerDetailedFuncs{
		AddFunc: func(obj any, initial bool) {
			if h.beat(obj) && !initial {
				h.send(ctx, "")
			}
		},
		UpdateFunc: func(_, obj any) {
			if h.beat(obj) {
				h.send(ctx, "")
			}
		},
		DeleteFunc: func(obj any) { h.forget(nameOf(obj)) },
	})
	if err != nil {
		return err
	}
	h.mu.Lock()
	changes := h.changes
	h.mu.Unlock()
	if changes != nil {
		if err := h.watchRecords(ctx, &running); err != nil {
			return err
		}
	}
	running.Go(func() { heartbeats.RunWithContext(ctx) })
	if toolscache.WaitForCacheSync(ctx.Done(), registration.HasSynced) {
		h.catalog.MarkSynced()
		h.synced.Store(true)
	}
	<-ctx.Done()
	return nil
}

// heartbeatList returns a list of the heartbeats, whole: they hold the collectors' declarations.
func heartbeatList() client.ObjectList { return &fleetv1alpha1.CollectorHeartbeatList{} }

// metadataList returns a list of the records' metadata alone: a record's data can be bulky.
func metadataList() client.ObjectList {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(fleetv1beta1.SchemeGroupVersion.WithKind("HubEvidenceList"))
	return l
}

// listWatch lists and watches the hub's records into the lists that list returns, in pages. A page carries its limit and
// continue token as its own, since a client's list options would otherwise replace them with none.
func (h *Hub) listWatch(list func() client.ObjectList, opts ...client.ListOption) toolscache.ListerWatcher {
	return fleetclient.InPages(&toolscache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			l := list()
			err := h.hub.List(ctx, l, append(slices.Clip(opts),
				&client.ListOptions{Raw: &options, Limit: options.Limit, Continue: options.Continue})...)
			return l, err
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			return h.hub.Watch(ctx, list(), append(slices.Clip(opts), &client.ListOptions{Raw: &options})...)
		},
	})
}

// beat takes a heartbeat into the catalog, an entry per stream, with the fields that its declaration's schemas mark, in
// place of the entries that it gave before: one of a role that it no longer has goes, with its marks. It says whether
// its collector counts again, or what is declared of a type changed.
func (h *Hub) beat(obj any) bool {
	b, ok := obj.(*fleetv1alpha1.CollectorHeartbeat)
	if !ok {
		return false
	}
	entries := catalog.HeartbeatsOf(b)
	names := make([]string, len(entries))
	byEntry := make(map[string]map[string]evidenceschema.Marks, len(entries))
	namesByEntry := make(map[string]map[string][]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name
		byType := make(map[string]evidenceschema.Marks, len(e.Declaration.Types))
		named := map[string][]string{}
		for _, t := range e.Declaration.Types {
			if len(t.Schema) > 0 {
				byType[t.Type] = evidenceschema.MarksIn(t.Schema)
				if segs := subjectNameIn(t.Schema, byType[t.Type]); segs != nil {
					named[t.Type] = segs
				}
			}
		}
		byEntry[e.Name], namesByEntry[e.Name] = byType, named
	}
	// The marks and the catalog change under one lock, so that Type never sees a type served without its marks.
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock.Now()
	var changed bool
	for _, e := range entries {
		h.marks[e.Name], h.names[e.Name] = byEntry[e.Name], namesByEntry[e.Name]
		counted := h.catalog.Fresh(e.Source, e.Cluster, now)
		types := h.catalog.Put(e, now).Types
		changed = changed || len(types) > 0 || !counted && h.catalog.Fresh(e.Source, e.Cluster, now)
	}
	for _, name := range h.held[b.Name] {
		if !slices.Contains(names, name) {
			delete(h.marks, name)
			delete(h.names, name)
			h.catalog.Delete(name, now)
		}
	}
	h.held[b.Name] = names
	return changed
}

// forget drops the entries of the heartbeat of name, once it went.
func (h *Hub) forget(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, entry := range h.held[name] {
		delete(h.marks, entry)
		delete(h.names, entry)
		h.catalog.Delete(entry, h.clock.Now())
	}
	delete(h.held, name)
}

// watchRecords watches every record's metadata, and sends on Changed the subject's label value of each that changes.
func (h *Hub) watchRecords(ctx context.Context, running *sync.WaitGroup) error {
	informer := toolscache.NewSharedIndexInformer(h.listWatch(metadataList), &metav1.PartialObjectMetadata{}, 0,
		toolscache.Indexers{})
	if _, err := informer.AddEventHandler(toolscache.ResourceEventHandlerDetailedFuncs{
		AddFunc: func(obj any, initial bool) {
			if !initial {
				h.tell(ctx, obj)
			}
		},
		UpdateFunc: func(old, obj any) {
			if !renewed(old, obj) {
				h.tell(ctx, obj)
			}
		},
		DeleteFunc: func(obj any) {
			if tombstone, ok := obj.(toolscache.DeletedFinalStateUnknown); ok {
				obj = tombstone.Obj
			}
			h.tell(ctx, obj)
		},
	}); err != nil {
		return err
	}
	running.Go(func() { informer.RunWithContext(ctx) })
	return nil
}

// renewed says whether the record obj, which was old, changed only its time, as at a renewal, which its digest tells. A
// record without a digest, as one written by hand, tells no renewal from a change.
func renewed(old, obj any) bool {
	was, ok := old.(*metav1.PartialObjectMetadata)
	is, isMeta := obj.(*metav1.PartialObjectMetadata)
	if !ok || !isMeta {
		return false
	}
	digest := is.Annotations[records.AnnotationDigest]
	return digest != "" && digest == was.Annotations[records.AnnotationDigest]
}

// tell sends the subject's label value of the record obj on Changed.
func (h *Hub) tell(ctx context.Context, obj any) {
	m, ok := obj.(*metav1.PartialObjectMetadata)
	if !ok {
		return
	}
	if subject, ok := m.Labels[fleetv1beta1.LabelSubject]; ok {
		h.send(ctx, subject)
	}
}

// send sends subject on Changed, if that was asked for, or gives up when ctx ends.
func (h *Hub) send(ctx context.Context, subject string) {
	if h.changes == nil {
		return
	}
	select {
	case h.changes <- subject:
	case <-ctx.Done():
	}
}

// nameOf returns the name of an informer's object, or of the tombstone of one whose deletion it missed: the hub's records
// are cluster-scoped, so their key is their name.
func nameOf(obj any) string {
	name, _ := toolscache.DeletionHandlingMetaNamespaceKeyFunc(obj) // an informer's object always has a key
	return name
}

// recordPage is the most records that one list of Records reads.
const recordPage = 500

// Records returns the hub's records of the type about the subject, sorted by cluster, each with its data decoded and
// without the details that the type's schemas mark, and, when it is stale, when it went stale: exactly when the engine
// counts it as missing. Its error is ErrNotSynced until the Hub holds every heartbeat.
func (h *Hub) Records(ctx context.Context, evidenceType string, subject fleetv1beta1.ObjectRef) ([]Record, error) {
	if !h.synced.Load() {
		return nil, ErrNotSynced
	}
	// In pages: the hub API server answers a list without a limit only when it fits in one page, and a record can be
	// large.
	var items []fleetv1beta1.HubEvidence
	for next := ""; ; {
		var page fleetv1beta1.HubEvidenceList
		if err := h.hub.List(ctx, &page, client.MatchingLabels{
			fleetv1beta1.LabelSubject: subject.LabelValue(), fleetv1beta1.LabelType: fleetv1beta1.TypeLabelValue(evidenceType),
		}, client.Limit(recordPage), client.Continue(next)); err != nil {
			return nil, err
		}
		items = append(items, page.Items...)
		if next = page.Continue; next == "" {
			break
		}
	}
	now := h.clock.Now()
	h.catalog.Tick(now)
	h.mu.Lock()
	details := h.marksOf(evidenceType).Details
	h.mu.Unlock()
	out := make([]Record, 0, len(items))
	for _, e := range items {
		// The labels hold digests, which two types or subjects could share.
		if e.Type != evidenceType || !reflect.DeepEqual(e.Subject, subject) {
			continue
		}
		data, err := records.Data(e.Data, e.BinaryData, string(ptr.Deref(e.DataContentEncoding, "")))
		if err != nil {
			return nil, fmt.Errorf("read the data of the record %s: %w", e.Name, err)
		}
		out = append(out, Record{
			Name: e.Name, Type: e.Type, Source: e.Source, Cluster: e.Cluster, Subject: e.Subject, Resources: e.Resources,
			Time: e.Time.Time, CoveragePercent: e.CoveragePercent, Data: withoutDetails(data, details),
			StaleSince: h.staleSince(evidenceType, e.Source, ptr.Deref(e.Cluster, ""), e.Time.Time, now),
		})
	}
	slices.SortFunc(out, func(a, b Record) int {
		return cmp.Or(cmp.Compare(ptr.Deref(a.Cluster, ""), ptr.Deref(b.Cluster, "")), cmp.Compare(a.Name, b.Name))
	})
	return out, nil
}

// staleSince returns when a record of evidenceType from source and cluster, made at made, went stale, decided as the
// engine decides it; nil while it is current. It went stale at the earlier of the two ends that the catalog knows of, of
// its collector's heartbeat and of its maximum age, which the catalog's declaration of its source gives; now when
// neither has passed, as for a source without any heartbeat, or a record that is dated ahead.
func (h *Hub) staleSince(evidenceType, source, cluster string, made time.Time, now time.Time) *time.Time {
	current, _ := playbook.Current(evidenceType, playbook.Record{Source: source, Cluster: cluster, Time: made}, now,
		h.catalog.MaxAge, func(source, cluster string) bool { return h.catalog.Fresh(source, cluster, now) })
	if current {
		return nil
	}
	since := now
	if beat, ok := h.catalog.Expiry(source, cluster); ok && beat.Before(since) {
		since = beat
	}
	if maxAge := h.catalog.MaxAge(evidenceType, source); maxAge > 0 && made.Add(maxAge).Before(since) {
		since = made.Add(maxAge)
	}
	return &since
}

// Type returns the catalog's subject kinds of the type, and the pointers of the fields that are marked by the schema of
// any declaration of it that the Hub holds, fresh or stale, and, for a type that the SDK defines, by the SDK's schema:
// a field stays withheld while one of them marks it, even from a producer that declares the type without a schema, and
// is a detail while one of them marks it so. Its error is ErrNotSynced until the Hub holds every heartbeat.
func (h *Hub) Type(evidenceType string) (Type, bool, error) {
	if !h.synced.Load() {
		return Type{}, false, ErrNotSynced
	}
	// One lock over the catalog and the marks, which beat and forget change together.
	h.mu.Lock()
	defer h.mu.Unlock()
	h.catalog.Tick(h.clock.Now())
	t, ok := h.catalog.Type(evidenceType)
	if !ok {
		return Type{}, false, nil
	}
	m := h.marksOf(evidenceType)
	return Type{Subjects: t.Subjects, Withheld: m.Withheld, Details: m.Details, SubjectName: h.nameOf(evidenceType)},
		true, nil
}

// Namers returns, by type, the path of the field that names a subject of the kind, for each type that the catalog
// serves about the kind and whose schema marks one. Its error is ErrNotSynced until the Hub holds every heartbeat.
func (h *Hub) Namers(kind schema.GroupKind) (map[string][]string, error) {
	if !h.synced.Load() {
		return nil, ErrNotSynced
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.catalog.Tick(h.clock.Now())
	out := map[string][]string{}
	for _, byType := range h.names {
		for evidenceType := range byType {
			if t, ok := h.catalog.Type(evidenceType); ok && slices.Contains(t.Subjects, kind) {
				out[evidenceType] = h.nameOf(evidenceType)
			}
		}
	}
	return out, nil
}

// Absences returns the collectors that declare one of the types and whose heartbeat is stale now. Its error is
// ErrNotSynced until the Hub holds every heartbeat, since a collector that its heartbeats don't show yet could be away.
func (h *Hub) Absences(types []string) ([]catalog.Absence, error) {
	if !h.synced.Load() {
		return nil, ErrNotSynced
	}
	return h.catalog.Absences(types, h.clock.Now()), nil
}

// Clusters returns the clusters that a heartbeat comes from. Its error is ErrNotSynced until the Hub holds every
// heartbeat.
func (h *Hub) Clusters() ([]string, error) {
	if !h.synced.Load() {
		return nil, ErrNotSynced
	}
	return h.catalog.Clusters(), nil
}

// TypesAbout returns the types that some collector declares about the kind; none until the Hub holds every heartbeat,
// which Absences says.
func (h *Hub) TypesAbout(kind schema.GroupKind) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.catalog.Tick(h.clock.Now())
	return h.catalog.TypesAbout(kind)
}

// nameOf returns the path of the field that names the subject of evidenceType, as the first declaration of it by its
// entry's name marks it, so that the answer never flaps between two declarations; nil when none marks one. h.mu is
// held.
func (h *Hub) nameOf(evidenceType string) []string {
	for _, entry := range slices.Sorted(maps.Keys(h.names)) {
		if segs, ok := h.names[entry][evidenceType]; ok {
			return segs
		}
	}
	return nil
}

// subjectNameIn returns the path of the field that the schema marks as the subject's name, nil without one or when
// the schema makes no table.
func subjectNameIn(raw []byte, marks evidenceschema.Marks) []string {
	table, err := evidenceschema.TableOf([][]byte{raw}, marks)
	if err != nil || table.SubjectName == "" {
		return nil
	}
	for _, f := range table.Lists[0].Fields {
		if f.Path == table.SubjectName {
			return f.Segs
		}
	}
	return nil
}

// marksOf returns what the SDK's schema of evidenceType marks and what the schema of each declaration of it that the
// Hub holds marks, each pointer once, sorted. h.mu is held.
func (h *Hub) marksOf(evidenceType string) evidenceschema.Marks {
	return h.builtInMarks(evidenceType).Union(slices.Collect(func(yield func(evidenceschema.Marks) bool) {
		for _, byType := range h.marks {
			if !yield(byType[evidenceType]) {
				return
			}
		}
	})...)
}

// builtInMarks returns what the SDK's schema of evidenceType marks, read once; nothing for a type it doesn't define.
// h.mu is held.
func (h *Hub) builtInMarks(evidenceType string) evidenceschema.Marks {
	m, ok := h.builtIn[evidenceType]
	if !ok {
		m = evidenceschema.MarksOf(evidenceType)
		h.builtIn[evidenceType] = m
	}
	return m
}
