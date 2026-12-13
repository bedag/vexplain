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
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/utils/clock"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/playbook"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

// WithheldKeyword is the keyword of a type's schema that marks a field, with true, whose values are never shown to a
// model, such as the labels and annotations that name a workload's owner.
const WithheldKeyword = "x-vexplain-withheld"

// DetailKeyword is the keyword of a type's schema that marks a field, with true, as a detail: a bulky field that rules
// and matchers read and a model doesn't need, such as the documents of an SBOM. The hub keeps it, and the triage plane
// reads records without it.
const DetailKeyword = "x-vexplain-detail"

// Hub reads the hub API server's Evidence, and keeps a catalog of its own from the CollectorHeartbeats there, as the hub
// controller does. It is a Reader once it has synced.
type Hub struct {
	hub     client.WithWatch
	clock   clock.PassiveClock
	catalog *catalog.Catalog
	synced  atomic.Bool

	mu sync.Mutex
	// marks holds, by catalog entry and type, what the declaration's schema of the type marks.
	marks map[string]map[string]marked
	// held holds, by heartbeat, the names of the catalog entries that it gave last.
	held map[string][]string
	// builtIn holds, by type, what the SDK's schema of the type marks, once read.
	builtIn map[string]marked
	// changes is Changed's channel; nil while nobody asked for it, and the records aren't watched.
	changes chan string
}

// marked holds the pointers of the fields that a schema marks withheld, and of those that it marks as details.
type marked struct{ withheld, details []string }

var _ Reader = (*Hub)(nil)

// NewHub returns a Hub that reads the hub API server through hub, and tells a record's freshness by clk.
func NewHub(hub client.WithWatch, clk clock.PassiveClock) *Hub {
	return &Hub{hub: hub, clock: clk, catalog: catalog.New(), marks: map[string]map[string]marked{},
		held: map[string][]string{}, builtIn: map[string]marked{}}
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
	heartbeats := toolscache.NewSharedIndexInformer(h.listWatch(heartbeatList), &fleetv1alpha1.CollectorHeartbeat{},
		0, toolscache.Indexers{})
	registration, err := heartbeats.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { h.beat(obj) },
		UpdateFunc: func(_, obj any) { h.beat(obj) },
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
	l.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("HubEvidenceList"))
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
// place of the entries that it gave before: one of a role that it no longer has goes, with its marks.
func (h *Hub) beat(obj any) {
	b, ok := obj.(*fleetv1alpha1.CollectorHeartbeat)
	if !ok {
		return
	}
	entries := catalog.HeartbeatsOf(b)
	names := make([]string, len(entries))
	byEntry := make(map[string]map[string]marked, len(entries))
	for i, e := range entries {
		names[i] = e.Name
		byType := make(map[string]marked, len(e.Declaration.Types))
		for _, t := range e.Declaration.Types {
			if len(t.Schema) > 0 {
				byType[t.Type] = marksIn(t.Schema)
			}
		}
		byEntry[e.Name] = byType
	}
	// The marks and the catalog change under one lock, so that Type never sees a type served without its marks.
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.clock.Now()
	for _, e := range entries {
		h.marks[e.Name] = byEntry[e.Name]
		h.catalog.Put(e, now)
	}
	for _, name := range h.held[b.Name] {
		if !slices.Contains(names, name) {
			delete(h.marks, name)
			h.catalog.Delete(name, now)
		}
	}
	h.held[b.Name] = names
}

// forget drops the entries of the heartbeat of name, once it went.
func (h *Hub) forget(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, entry := range h.held[name] {
		delete(h.marks, entry)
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

// tell sends the subject's label value of the record obj on Changed, or gives up when ctx ends.
func (h *Hub) tell(ctx context.Context, obj any) {
	m, ok := obj.(*metav1.PartialObjectMetadata)
	if !ok {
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

// recordPage is the most records that one list of Records reads.
const recordPage = 500

// Records returns the hub's records of the type about the subject, sorted by cluster, each with its data decoded and
// without the details that the type's schemas mark, and, when it is stale, when it went stale: exactly when the engine
// counts it as missing. Its error is ErrNotSynced until the Hub holds every heartbeat.
func (h *Hub) Records(ctx context.Context, evidenceType string, subject fleetv1alpha1.ObjectRef) ([]Record, error) {
	if !h.synced.Load() {
		return nil, ErrNotSynced
	}
	// In pages: the hub API server builds the reply to a list without a limit whole, and a record can be large.
	var items []fleetv1alpha1.HubEvidence
	for next := ""; ; {
		var page fleetv1alpha1.HubEvidenceList
		if err := h.hub.List(ctx, &page, client.MatchingLabels{
			fleetv1alpha1.LabelSubject: subject.LabelValue(), fleetv1alpha1.LabelType: fleetv1alpha1.TypeLabelValue(evidenceType),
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
	details := h.marksOf(evidenceType).details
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
	return Type{Subjects: t.Subjects, Withheld: m.withheld, Details: m.details}, true, nil
}

// marksOf returns what the SDK's schema of evidenceType marks and what the schema of each declaration of it that the
// Hub holds marks, each pointer once, sorted. h.mu is held.
func (h *Hub) marksOf(evidenceType string) marked {
	m := h.builtInMarks(evidenceType)
	withheld, details := slices.Clone(m.withheld), slices.Clone(m.details)
	for _, byType := range h.marks {
		withheld = append(withheld, byType[evidenceType].withheld...)
		details = append(details, byType[evidenceType].details...)
	}
	slices.Sort(withheld)
	slices.Sort(details)
	return marked{withheld: slices.Compact(withheld), details: slices.Compact(details)}
}

// builtInMarks returns what the SDK's schema of evidenceType marks; nothing for a type it doesn't define. h.mu is held.
func (h *Hub) builtInMarks(evidenceType string) marked {
	if m, ok := h.builtIn[evidenceType]; ok {
		return m
	}
	var m marked
	if raw, ok := sdkevidence.Schema(evidenceType); ok {
		m = marksIn(raw)
	}
	h.builtIn[evidenceType] = m
	return m
}

// marksIn returns what the JSON Schema raw marks.
func marksIn(raw []byte) marked {
	return marked{withheld: markedIn(raw, WithheldKeyword), details: detailsIn(raw)}
}

// detailsIn returns the pointers of the fields that the JSON Schema raw marks with DetailKeyword, found as the withheld
// ones are. A detail mark that can't be placed marks nothing, where a withheld one withholds all: a detail is left out
// for its size alone, and a record that keeps it is only larger.
func detailsIn(raw []byte) []string {
	details := markedIn(raw, DetailKeyword)
	if slices.Contains(details, "") {
		return nil
	}
	return details
}

// maxPointers bounds the pointers that one schema marks: marks that references fan out beyond it can't be placed.
const maxPointers = 1024

// errUnfollowed is the walk's error for a part of a schema that it can't follow for sure.
var errUnfollowed = errors.New("the walk can't follow this part of the schema")

// markedIn returns the pointers of the fields that the JSON Schema raw, as its producer declared it, marks with the
// keyword, with * for every element of an array and every member of an object. It returns "", the whole data, when raw
// doesn't read or holds a key twice in an object, when the walk meets what it can't follow for sure, and when a mark is
// one the walk didn't reach: a withheld mark that can't be placed withholds all. A schema without any mark gives none.
// The walk resolves references as 2020-12 does, so a schema that marks a field and that its root doesn't declare in
// exactly that dialect, or that holds $schema or an id below its root, gives "" too.
func markedIn(raw []byte, keyword string) []string {
	var doc any
	if keyTwice(raw) || json.Unmarshal(raw, &doc) != nil {
		return []string{""}
	}
	marks := countMarks(doc, keyword)
	if marks == 0 {
		return nil
	}
	root, _ := doc.(map[string]any)
	if root["$schema"] != dialect || slices.ContainsFunc(slices.Collect(maps.Values(root)), rebases) {
		return []string{""}
	}
	defs, _ := root["$defs"].(map[string]any)
	w := &walker{keyword: keyword, defs: defs, done: map[string][]string{}, open: map[string]bool{},
		reached: map[string]bool{}}
	out, err := w.schema(doc, "")
	if err != nil || len(w.reached) < marks || slices.Contains(out, "") {
		return []string{""}
	}
	return out
}

// walker walks a declared schema from its root for the marks of its keyword, and follows its references into the
// root's $defs alone.
type walker struct {
	keyword string
	defs    map[string]any
	// done holds a definition's pointers, relative to where it is referenced, once walked: a definition is walked once.
	done map[string][]string
	// open holds the definitions being walked, which a reference that comes round names again.
	open map[string]bool
	// reached holds where in the declared schema each mark that the walk reached is.
	reached map[string]bool
}

// beside gives, by keyword, where the schemas of a keyword apply, relative to where the schema that holds it does; *
// for every element or member.
var beside = map[string]string{
	"additionalProperties": "/*", "unevaluatedProperties": "/*", "items": "/*", "additionalItems": "/*",
	"unevaluatedItems": "/*", "contains": "/*", "not": "", "if": "", "then": "", "else": "",
}

// lists gives, by keyword whose value is an array of schemas, where they apply.
var lists = map[string]string{"items": "/*", "prefixItems": "/*", "allOf": "", "anyOf": "", "oneOf": ""}

// byName gives, by keyword whose value is an object of schemas, where they apply; a property's under its name.
var byName = map[string]string{"patternProperties": "/*", "dependentSchemas": ""}

// sub is a schema that a keyword holds: where it applies, relative to its holder, and where it is in the schema.
type sub struct {
	prefix, at string
	schema     any
}

// schema returns the pointers, relative to the data that v describes, of the fields that v marks. at is where v is in
// the declared schema.
func (w *walker) schema(v any, at string) ([]string, error) {
	node, ok := v.(map[string]any)
	if !ok {
		if holds(v, w.keyword) {
			return nil, errUnfollowed // neither a schema object nor a boolean, yet it holds a mark or a reference
		}
		return nil, nil
	}
	var out, refs []string
	var subs []sub
	for key, value := range node {
		applied, isApplicator := subsOf(key, value, at)
		switch {
		case key == w.keyword:
			if value != true {
				return nil, errUnfollowed
			}
			w.reached[at] = true
			out = append(out, "")
		case key == "$ref":
			var err error
			if refs, err = w.ref(value); err != nil {
				return nil, err
			}
		case isApplicator:
			subs = append(subs, applied...)
		case key == "$defs" || key == "definitions":
			// Definitions apply only where a reference names them; a mark that none reaches can't be placed.
		case key == "$id" && at != "", key == "$dynamicRef", key == "$recursiveRef", holds(value, w.keyword):
			// An $id below the root changes what a local reference names, a dynamic reference is told at run time, and
			// another keyword's schemas are ones the walk doesn't apply.
			return nil, errUnfollowed
		}
	}
	out = append(out, refs...)
	for _, s := range subs {
		if len(out) > maxPointers {
			return nil, errUnfollowed
		}
		pointers, err := w.schema(s.schema, s.at)
		if err != nil {
			return nil, err
		}
		for _, p := range pointers {
			out = append(out, s.prefix+p)
		}
	}
	if len(out) > maxPointers {
		return nil, errUnfollowed
	}
	return out, nil
}

// subsOf returns the schemas that the keyword key, of value, holds as an applicator that the walk follows, or false.
func subsOf(key string, value any, at string) ([]sub, bool) {
	at += "/" + escape.Replace(key)
	members, isObject := value.(map[string]any)
	list, isList := value.([]any)
	named, isNamed := byName[key]
	listed, isListed := lists[key]
	var subs []sub
	switch prefix, isBeside := beside[key]; {
	case isObject && (key == "properties" || isNamed):
		for name, s := range members {
			prefix := named
			if !isNamed {
				prefix = "/" + escape.Replace(name) // a property's name is a name, whatever it is spelled
			}
			subs = append(subs, sub{prefix: prefix, at: at + "/" + escape.Replace(name), schema: s})
		}
	case isList && isListed:
		for i, s := range list {
			subs = append(subs, sub{prefix: listed, at: at + "/" + strconv.Itoa(i), schema: s})
		}
	case isBeside && !isList:
		subs = []sub{{prefix: prefix, at: at, schema: value}}
	default:
		return nil, false
	}
	return subs, true
}

// ref returns the pointers that the definition that the reference value names marks, relative to where it applies.
// The reference must name an entry of the root's $defs by one reference token: any other form fails the walk.
func (w *walker) ref(value any) ([]string, error) {
	ref, _ := value.(string)
	token, ok := strings.CutPrefix(ref, "#/$defs/")
	if !ok || !referenceToken.MatchString(token) {
		return nil, errUnfollowed
	}
	name := unescape.Replace(token)
	def, ok := w.defs[name]
	if !ok || w.open[name] {
		return nil, errUnfollowed
	}
	if pointers, ok := w.done[name]; ok {
		return pointers, nil
	}
	w.open[name] = true
	pointers, err := w.schema(def, "/$defs/"+token)
	delete(w.open, name)
	w.done[name] = pointers
	return pointers, err
}

// referenceToken matches one reference token as a URI's fragment holds it unchanged, with ~0 and ~1 its only escapes:
// no /, no percent-escape, and nothing that a reader of the URI could take for something else, such as # or a space.
var referenceToken = regexp.MustCompile(`^(?:[A-Za-z0-9\-._!$&'()*+,;=:@?]|~[01])*$`)

// holds says whether v holds, at any depth, a mark of the keyword or a reference, as a key of an object.
func holds(v any, keyword string) bool {
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			switch key {
			case keyword, "$ref", "$dynamicRef", "$recursiveRef":
				return true
			}
			if holds(value, keyword) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, func(element any) bool { return holds(element, keyword) })
	}
	return false
}

// keyTwice says whether an object in the JSON raw holds a key twice, or whether raw doesn't read: a decoder keeps one
// of the two values, and a mark in the other would be lost without a trace. It reads tokens, since a map holds a key
// once.
func keyTwice(raw []byte) bool {
	type object struct {
		keys    map[string]bool // nil for an array
		wantKey bool
	}
	var open []*object
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := dec.Token()
		if err != nil {
			return len(open) > 0 || !errors.Is(err, io.EOF)
		}
		if n := len(open); n > 0 && open[n-1].keys != nil {
			if top := open[n-1]; top.wantKey {
				if key, isKey := token.(string); isKey {
					if top.keys[key] {
						return true
					}
					top.keys[key], top.wantKey = true, false
					continue
				}
			} else {
				top.wantKey = true // this token starts the key's value
			}
		}
		switch token {
		case json.Delim('{'):
			open = append(open, &object{keys: map[string]bool{}, wantKey: true})
		case json.Delim('['):
			open = append(open, &object{})
		case json.Delim('}'), json.Delim(']'):
			open = open[:len(open)-1]
		}
	}
}

// dialect is the one dialect whose resolution of references the walk follows.
const dialect = "https://json-schema.org/draft/2020-12/schema"

// rebases says whether v holds, as a key of an object at any depth, $schema, or an id of text, which an older dialect
// takes for a new base of the references below it.
func rebases(v any) bool {
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			if _, isText := value.(string); key == "$schema" || key == "id" && isText || rebases(value) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, rebases)
	}
	return false
}

// countMarks returns how many keys of objects in v are the keyword.
func countMarks(v any, keyword string) int {
	marks := 0
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			if key == keyword {
				marks++
			}
			marks += countMarks(value, keyword)
		}
	case []any:
		for _, value := range v {
			marks += countMarks(value, keyword)
		}
	}
	return marks
}

// escape turns a key into a JSON pointer's segment.
var escape = strings.NewReplacer("~", "~0", "/", "~1")
