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
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/cel/openapi"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/kube-openapi/pkg/validation/spec"
	"k8s.io/utils/clock"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/playbook"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

// WithheldKeyword is the keyword of a type's schema that marks a field, with true, whose values are never shown to a
// model, such as the labels and annotations that name a workload's owner.
const WithheldKeyword = "x-vexplain-withheld"

// Hub reads the hub API server's Evidence, and keeps a catalog of its own from the heartbeats there, as the engine does.
// It is a Reader once it has synced.
type Hub struct {
	hub     client.WithWatch
	clock   clock.PassiveClock
	catalog *catalog.Catalog
	synced  atomic.Bool

	mu sync.Mutex
	// withheld holds, by heartbeat and type, the pointers that the declaration's schema of the type marks.
	withheld map[string]map[string][]string
	// builtIn holds, by type, the pointers that the SDK's schema of the type marks, once read.
	builtIn map[string][]string
	// changes is Changed's channel; nil while nobody asked for it, and the records aren't watched.
	changes chan string
}

var _ Reader = (*Hub)(nil)

// NewHub returns a Hub that reads the hub API server through hub, and tells a record's freshness by clk.
func NewHub(hub client.WithWatch, clk clock.PassiveClock) *Hub {
	return &Hub{hub: hub, clock: clk, catalog: catalog.New(), withheld: map[string]map[string][]string{},
		builtIn: map[string][]string{}}
}

// NeedLeaderElection says that a Hub runs on every replica, since every replica of vexplain-mcp serves, unless it tells
// of the changed records, which the triage controller hears on the leader alone: a replica where nobody reads them would
// wait forever to tell one.
func (h *Hub) NeedLeaderElection() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.changes != nil
}

// Changed sends the label value of the subject, as the record's fleetv1alpha1.LabelSubject holds it, of every record that
// was written or deleted, for the triage controller's superseding: a record created, whose data, subject, resources or
// coverage changed, or that went, and never a heartbeat or a renewal. It reads no record for it. It must be asked for
// before the Hub is added to a manager, which asks where it runs, and so before Start, which watches the records only
// for it; once it is, it must be read without pause.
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
	heartbeats := toolscache.NewSharedIndexInformer(h.listWatch(heartbeatList, heartbeatsOnly), &fleetv1alpha1.Evidence{},
		0, toolscache.Indexers{})
	registration, err := heartbeats.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { h.beat(ctx, obj) },
		UpdateFunc: func(_, obj any) { h.beat(ctx, obj) },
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

// heartbeatsOnly selects the heartbeats among the hub's records.
var heartbeatsOnly = client.MatchingLabels{fleetv1alpha1.LabelType: fleetv1alpha1.TypeLabelValue(sdkevidence.TypeCollector)}

// heartbeatList returns a list of the heartbeats, whole: their data is the collectors' declarations.
func heartbeatList() client.ObjectList { return &fleetv1alpha1.EvidenceList{} }

// metadataList returns a list of the records' metadata alone: a record's data can be bulky.
func metadataList() client.ObjectList {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("EvidenceList"))
	return l
}

// listWatch lists and watches the hub's records into the lists that list returns. A list carries the reflector's limit
// and continue token as its own, since a client's list options would otherwise replace them with none.
func (h *Hub) listWatch(list func() client.ObjectList, opts ...client.ListOption) *toolscache.ListWatch {
	return &toolscache.ListWatch{
		ListWithContextFunc: func(ctx context.Context, options metav1.ListOptions) (runtime.Object, error) {
			l := list()
			err := h.hub.List(ctx, l, append(slices.Clip(opts),
				&client.ListOptions{Raw: &options, Limit: options.Limit, Continue: options.Continue})...)
			return l, err
		},
		WatchFuncWithContext: func(ctx context.Context, options metav1.ListOptions) (watch.Interface, error) {
			return h.hub.Watch(ctx, list(), append(slices.Clip(opts), &client.ListOptions{Raw: &options})...)
		},
	}
}

// beat takes a heartbeat into the catalog, with the fields that its declaration's schemas mark. A heartbeat whose
// declaration doesn't read leaves its collector out of the catalog, whose records then count as stale, as the engine's
// catalog leaves it out.
func (h *Hub) beat(ctx context.Context, obj any) {
	e, ok := obj.(*fleetv1alpha1.Evidence)
	if !ok {
		return
	}
	data, err := records.Data(e.Data, e.BinaryData, string(ptr.Deref(e.DataContentEncoding, "")))
	var d records.Declaration
	if err == nil {
		d, err = records.DeclarationFrom(data)
	}
	if err != nil {
		logf.FromContext(ctx).Error(err, "The heartbeat doesn't read, so the catalog leaves its collector out", "record", e.Name)
		h.forget(e.Name)
		return
	}
	withheld := make(map[string][]string, len(d.Types))
	for _, t := range d.Types {
		if len(t.Schema) > 0 {
			withheld[t.Type] = markedIn(t.Schema)
		}
	}
	// The marks and the catalog change under one lock, so that Type never sees a type served without its marks.
	h.mu.Lock()
	defer h.mu.Unlock()
	h.withheld[e.Name] = withheld
	h.catalog.Put(catalog.Heartbeat{
		Name: e.Name, Collector: catalog.Collector{Source: e.Source, Cluster: ptr.Deref(e.Cluster, "")}, Time: e.Time.Time,
		Declaration: d,
	}, h.clock.Now())
}

// forget drops the heartbeat of name.
func (h *Hub) forget(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.withheld, name)
	h.catalog.Delete(name, h.clock.Now())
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

// tell sends the subject's label value of the record obj on Changed, or gives up when ctx ends. A heartbeat is about a
// Collector, and no case's subject.
func (h *Hub) tell(ctx context.Context, obj any) {
	m, ok := obj.(*metav1.PartialObjectMetadata)
	if !ok || m.Labels[fleetv1alpha1.LabelType] == fleetv1alpha1.TypeLabelValue(sdkevidence.TypeCollector) {
		return
	}
	subject, ok := m.Labels[fleetv1alpha1.LabelSubject]
	if !ok {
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

// Records returns the hub's records of the type about the subject, sorted by cluster, each with its data decoded and,
// when it is stale, when it went stale: exactly when the engine counts it as missing. Its error is ErrNotSynced until
// the Hub holds every heartbeat.
func (h *Hub) Records(ctx context.Context, evidenceType string, subject fleetv1alpha1.ObjectRef) ([]Record, error) {
	if !h.synced.Load() {
		return nil, ErrNotSynced
	}
	var list fleetv1alpha1.EvidenceList
	if err := h.hub.List(ctx, &list, client.MatchingLabels{
		fleetv1alpha1.LabelSubject: subject.LabelValue(), fleetv1alpha1.LabelType: fleetv1alpha1.TypeLabelValue(evidenceType),
	}); err != nil {
		return nil, err
	}
	now := h.clock.Now()
	h.catalog.Tick(now)
	out := make([]Record, 0, len(list.Items))
	for _, e := range list.Items {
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
			Time: e.Time.Time, CoveragePercent: e.CoveragePercent, Data: data,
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
// its collector's heartbeat and of its maximum age, which only a fresh declaration of its source gives; now when
// neither has passed, as for a source without any heartbeat.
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
// a field stays withheld while one of them marks it, even from a producer that declares the type without a schema.
// Its error is ErrNotSynced until the Hub holds every heartbeat.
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
	withheld := slices.Clone(h.builtInMarks(evidenceType))
	for _, byType := range h.withheld {
		withheld = append(withheld, byType[evidenceType]...)
	}
	slices.Sort(withheld)
	return Type{Subjects: t.Subjects, Withheld: slices.Compact(withheld)}, true, nil
}

// builtInMarks returns the pointers that the SDK's schema of evidenceType marks; none for a type it doesn't define.
// h.mu is held.
func (h *Hub) builtInMarks(evidenceType string) []string {
	if marks, ok := h.builtIn[evidenceType]; ok {
		return marks
	}
	var marks []string
	if raw, ok := sdkevidence.Schema(evidenceType); ok {
		marks = markedIn(raw)
	}
	h.builtIn[evidenceType] = marks
	return marks
}

// markedIn returns the pointers of the fields that the JSON Schema raw marks with WithheldKeyword, with * for every
// element of an array and every member of an object. It returns "", the whole data, when the schema doesn't read, when
// the walk found fewer marks than the schema holds, as declared or inlined, as under a keyword that it doesn't follow,
// when inlining dropped a mark, and when a mark isn't the boolean true: a mark that can't be placed withholds all.
func markedIn(raw []byte) []string {
	s, ok := catalog.Schema(raw).(*openapi.Schema)
	if !ok || s == nil || s.Schema == nil {
		return []string{""}
	}
	var out []string
	marked(s.Schema, "", &out)
	var declared, doc any
	inlined, err := json.Marshal(s.Schema)
	if err == nil {
		err = json.Unmarshal(inlined, &doc)
	}
	if err == nil {
		err = json.Unmarshal(raw, &declared)
	}
	// Inlining can drop a mark, as a $ref's target's properties beside the site's own, so the marks are also counted in
	// the schema as declared; one in a definition that nothing references counts too, which withholds all.
	marks, allTrue := countMarks(doc)
	declaredMarks, declaredTrue := countMarks(declared)
	if err != nil || !allTrue || !declaredTrue || marks > len(out) || declaredMarks > len(out) || marks < declaredMarks ||
		shadowsMark(declared) {
		return []string{""}
	}
	return out
}

// shadowsMark says whether a $ref of the declared schema doc can't be followed, being outside it, naming nothing, or
// in a cycle, or sits beside a keyword that its target also sets with a mark below it: inlining keeps the site's own
// keyword then, and drops the target's mark. Each site is looked at, since totals can't tell one site from another.
func shadowsMark(doc any) bool {
	shadowed := false
	var visit func(v any)
	visit = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if _, isRef := v["$ref"]; isRef {
				chain, ok := targetsOf(doc, v)
				if !ok {
					shadowed = true
					return
				}
				for key := range v {
					for _, target := range chain {
						if value, set := target[key]; set && key != "$ref" && holdsMark(doc, value, map[string]bool{}) {
							shadowed = true
						}
					}
				}
			}
			for _, value := range v {
				visit(value)
			}
		case []any:
			for _, value := range v {
				visit(value)
			}
		}
	}
	visit(doc)
	return shadowed
}

// targetsOf returns the targets of site's $ref in doc, the first one and each that one refers to in turn; false when a
// reference isn't a local one that resolves, or the chain comes round.
func targetsOf(doc any, site map[string]any) ([]map[string]any, bool) {
	var chain []map[string]any
	seen := map[string]bool{}
	for at := site; ; {
		ref, isRef := at["$ref"]
		if !isRef {
			return chain, true
		}
		name, isText := ref.(string)
		if !isText || seen[name] {
			return nil, false
		}
		seen[name] = true
		target, ok := resolve(doc, name)
		next, isObject := target.(map[string]any)
		if !ok || !isObject {
			return nil, false
		}
		chain = append(chain, next)
		at = next
	}
}

// resolve returns what the local reference ref names in doc; false for one that isn't local, or names nothing.
func resolve(doc any, ref string) (any, bool) {
	if ref == "#" {
		return doc, true
	}
	pointer, local := strings.CutPrefix(ref, "#/")
	if !local || badEscape.MatchString(pointer) {
		return nil, false
	}
	at := doc
	for segment := range strings.SplitSeq(pointer, "/") {
		switch node := at.(type) {
		case map[string]any:
			var ok bool
			if at, ok = node[unescape.Replace(segment)]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(segment)
			if err != nil || i < 0 || i >= len(node) {
				return nil, false
			}
			at = node[i]
		default:
			return nil, false
		}
	}
	return at, true
}

// holdsMark says whether v holds WithheldKeyword, also through its references, each followed once; a reference that
// can't be followed holds one, since nobody knows.
func holdsMark(doc, v any, followed map[string]bool) bool {
	switch v := v.(type) {
	case map[string]any:
		if _, marked := v[WithheldKeyword]; marked {
			return true
		}
		if ref, isRef := v["$ref"]; isRef {
			name, isText := ref.(string)
			if !isText {
				return true
			}
			if !followed[name] {
				followed[name] = true
				target, ok := resolve(doc, name)
				if !ok || holdsMark(doc, target, followed) {
					return true
				}
			}
		}
		for _, value := range v {
			if holdsMark(doc, value, followed) {
				return true
			}
		}
	case []any:
		for _, value := range v {
			if holdsMark(doc, value, followed) {
				return true
			}
		}
	}
	return false
}

// countMarks returns how many objects in v hold WithheldKeyword, and whether each holds the boolean true.
func countMarks(v any) (int, bool) {
	marks, allTrue := 0, true
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			if key == WithheldKeyword {
				marks++
				allTrue = allTrue && value == true
			}
			n, all := countMarks(value)
			marks, allTrue = marks+n, allTrue && all
		}
	case []any:
		for _, value := range v {
			n, all := countMarks(value)
			marks, allTrue = marks+n, allTrue && all
		}
	}
	return marks, allTrue
}

// escape turns a key into a JSON pointer's segment.
var escape = strings.NewReplacer("~", "~0", "/", "~1")

// marked appends to out the pointers below at of the fields that s marks, s's own included.
func marked(s *spec.Schema, at string, out *[]string) {
	if s == nil {
		return
	}
	if withheld, _ := s.Extensions.GetBool(WithheldKeyword); withheld {
		*out = append(*out, at)
		return
	}
	for name, p := range s.Properties {
		marked(&p, at+"/"+escape.Replace(name), out)
	}
	for _, p := range s.PatternProperties {
		marked(&p, at+"/*", out)
	}
	if s.AdditionalProperties != nil {
		marked(s.AdditionalProperties.Schema, at+"/*", out)
	}
	if s.Items != nil {
		marked(s.Items.Schema, at+"/*", out)
		for i := range s.Items.Schemas {
			marked(&s.Items.Schemas[i], at+"/*", out)
		}
	}
	for _, all := range [][]spec.Schema{s.AllOf, s.AnyOf, s.OneOf} {
		for i := range all {
			marked(&all[i], at, out)
		}
	}
}
