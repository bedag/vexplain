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

package catalog

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/cel/common"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

// Collector names the Collectors of one name in one cluster: the source of their records, and the cluster that the
// records come from, "" for the hub's own.
type Collector struct{ Source, Cluster string }

// Heartbeat is what the catalog holds of one stream of a collector: its name, whose records it renews, when it was last
// renewed, and what the collector declares.
type Heartbeat struct {
	Name string
	Collector
	Time        time.Time // of the renewal; Put moves one that is dated ahead to when it hears of it
	Declaration records.Declaration
	told        time.Time // the renewal's date as the collector's cluster gave it, which Put keeps
}

// expiry is when h goes stale: its declaration's grace after its renewal.
func (h Heartbeat) expiry() time.Time {
	return h.Time.Add(time.Duration(h.Declaration.GraceSeconds) * time.Second)
}

// HeartbeatsOf returns what the catalog holds of the heartbeat h: an entry per stream, named by h's name and the
// stream's role, renewed at the stream's renewTime, and declaring what h declares. A Spoke stream renews the
// collector's records from h's cluster, and a Hub stream the hub's own; a stream of another role renews none, so that
// it gives no entry.
func HeartbeatsOf(h *fleetv1alpha1.CollectorHeartbeat) []Heartbeat {
	d := declarationOf(h)
	out := make([]Heartbeat, 0, len(h.Streams))
	for _, s := range h.Streams {
		var cluster string
		switch s.Role {
		case configv1alpha1.CollectorRoleSpoke:
			cluster = h.Cluster
		case configv1alpha1.CollectorRoleHub:
		default:
			continue
		}
		d.Stream = records.Stream{State: string(s.State), Since: s.Since.Time, RenewTime: s.RenewTime.Time}
		out = append(out, Heartbeat{Name: h.Name + "/" + string(s.Role),
			Collector: Collector{Source: h.Collector, Cluster: cluster}, Time: s.RenewTime.Time, Declaration: d})
	}
	return out
}

// declarationOf returns what the heartbeat h declares, as records.DeclarationOf gives it: its version and grace, each
// produced type with its schema's text, and each operation with its timeout, or the default where it declares none.
func declarationOf(h *fleetv1alpha1.CollectorHeartbeat) records.Declaration {
	d := records.Declaration{Version: ptr.Deref(h.Version, ""), GraceSeconds: h.GraceSeconds,
		Kinds: []records.DeclaredKind{}, Types: []records.DeclaredType{}, Operations: []records.DeclaredOperation{},
		Feeds: []records.DeclaredFeed{}}
	if c := h.Declaration; c != nil {
		for _, k := range c.Kinds {
			d.Kinds = append(d.Kinds, records.DeclaredKind{Group: k.Group, Kind: k.Kind, Key: k.Key, Scope: k.Scope})
		}
		for _, p := range c.Produces {
			t := records.DeclaredType{Type: p.Type, Subjects: p.Subjects, Resources: p.Resources, MaxAgeSeconds: p.MaxAgeSeconds}
			if p.Schema != nil {
				t.Schema = json.RawMessage(*p.Schema)
			}
			d.Types = append(d.Types, t)
		}
		for _, o := range c.Operations {
			d.Operations = append(d.Operations, records.DeclaredOperation{Name: o.Name, Subject: o.Subject,
				Produces: o.Produces, Consumes: o.Consumes, When: o.When,
				TimeoutSeconds: cmp.Or(o.TimeoutSeconds, records.DefaultTimeoutSeconds)})
		}
	}
	for _, f := range h.Feeds {
		feed := records.DeclaredFeed{Name: f.Name, Version: f.Version}
		if f.BuiltTime != nil {
			feed.BuiltTime = ptr.To(f.BuiltTime.Time)
		}
		d.Feeds = append(d.Feeds, feed)
	}
	return d
}

// Changes are what a change of the catalog changed in its answers.
type Changes struct {
	Types []string           // whose entry appeared, went or changed: its Type, or a source's maximum age
	Kinds []schema.GroupKind // whose Introduced answer changed
}

// Operation is an operation that a collector declares.
type Operation struct {
	Collector string
	records.DeclaredOperation
}

// Catalog is the union of the declarations that the collectors' fresh heartbeats carry, a playbook.Catalog. A heartbeat
// is fresh while its expiry is after the time asked about: it went stale at its expiry. A type or kind that no fresh
// heartbeat declares is answered by the stale ones that do, since their collectors still produce it, unavailable, until
// their heartbeats go. Its methods share one lock, since the hub's handler of the heartbeats, its tick, the engine's
// runs and the controllers call it at once.
type Catalog struct {
	mu         sync.Mutex
	heartbeats map[string]Heartbeat    // by name
	expiries   map[Collector]time.Time // when each collector's freshest heartbeat goes stale
	reported   map[Collector]bool      // the collectors that the last Tick found fresh
	returned   map[Collector]bool      // the collectors that a heartbeat made fresh again since the last Tick
	now        time.Time               // the latest time that the catalog was changed at, which its view holds for
	view       view
	generation uint64
	synced     bool
}

// view is what the declarations say: the fresh ones, and the stale ones of what no fresh one declares.
type view struct {
	types      map[string]entry
	introduced map[schema.GroupKind]bool   // the kinds whose every declaration has one key and one scope
	conflicts  map[string][]string         // by source, what of its declaration conflicts, sorted
	operations []Operation                 // one per collector and name, sorted by them
	feeds      map[string][]collector.Feed // by source, one per name, sorted by it
	withheld   map[string][]string         // by a declared schema's JSON, the pointers of the fields that it withholds
}

// entry is what the catalog answers for a type.
type entry struct {
	playbook.Type
	schema  string                   // the JSON of its declarations' widest schema, Type.Schema's; "": none
	maxAges map[string]time.Duration // by source, the shortest that its declarations give; absent: none
	schemas [][]byte                 // its declarations' schemas, which schema is the widest of
}

// same says whether e and other answer alike, whatever schemas the answer was chosen from.
func (e entry) same(other entry) bool {
	return slices.Equal(e.Subjects, other.Subjects) && e.schema == other.schema && e.Conflict == other.Conflict &&
		slices.Equal(e.Withheld, other.Withheld) && maps.Equal(e.maxAges, other.maxAges)
}

// declared is a declaration of a type or a kind, and its collector's source.
type declared[T any] struct {
	source string
	of     T
}

// New returns a catalog that holds no heartbeat, and isn't synced.
func New() *Catalog {
	return &Catalog{heartbeats: map[string]Heartbeat{}, reported: map[Collector]bool{},
		returned: map[Collector]bool{}, view: view{types: map[string]entry{}, introduced: map[schema.GroupKind]bool{}}}
}

// Put holds h in place of the heartbeat of its name, and returns what changed in the catalog as of now. It notes a
// collector that h makes fresh again, which the next Tick names.
//
// A renewal is dated by its cluster's clock, and now is the hub's. One that is dated ahead counts from now, or a
// collector that is gone would seem alive for as long as that clock runs ahead. The same renewal told again, as an
// informer tells every heartbeat once it lists anew, counts from when it was first heard of, also once now has passed
// the date that it gives. It still counts no later than now, as the hub's clock can be set back after it was taken.
func (c *Catalog) Put(h Heartbeat, now time.Time) Changes {
	c.mu.Lock()
	defer c.mu.Unlock()
	h.told = h.Time
	if held, ok := c.heartbeats[h.Name]; ok && held.told.Equal(h.told) {
		h.Time = held.Time
	}
	if h.Time.After(now) {
		h.Time = now
	}
	was := c.expiries[h.Collector].After(now)
	c.heartbeats[h.Name] = h
	changes := c.rebuild(now)
	if !was && c.expiries[h.Collector].After(now) {
		c.returned[h.Collector] = true
	}
	return changes
}

// Delete drops the heartbeat of name, and returns what changed in the catalog as of now.
func (c *Catalog) Delete(name string, now time.Time) Changes {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.heartbeats[name]; !ok {
		return Changes{}
	}
	delete(c.heartbeats, name)
	return c.rebuild(now)
}

// Tick returns what changed in the catalog as of now, as heartbeats went stale, and the collectors whose freshness
// changed since the last Tick: their records went stale, or are fresh again. One that a heartbeat made fresh again
// since then is among them, whatever it is now, since what ran in between saw it otherwise. A collector before its
// first heartbeat is not fresh.
func (c *Catalog) Tick(now time.Time) (Changes, []Collector) {
	c.mu.Lock()
	defer c.mu.Unlock()
	changes := c.rebuild(now)
	fresh := map[Collector]bool{}
	for col, expiry := range c.expiries {
		if expiry.After(c.now) {
			fresh[col] = true
		}
	}
	var flipped []Collector
	for col := range c.expiries {
		if fresh[col] != c.reported[col] || c.returned[col] {
			flipped = append(flipped, col)
		}
	}
	for col := range joined(c.reported, c.returned) {
		if _, held := c.expiries[col]; !held {
			flipped = append(flipped, col)
		}
	}
	c.reported, c.returned = fresh, map[Collector]bool{}
	slices.SortFunc(flipped, func(a, b Collector) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Cluster, b.Cluster))
	})
	return changes, flipped
}

// MarkSynced records that the catalog holds every heartbeat of the hub, so that it answers for every type.
func (c *Catalog) MarkSynced() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.synced = true
}

// Synced says whether the catalog holds every heartbeat of the hub, before which a type could be missing.
func (c *Catalog) Synced() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.synced
}

// Generation returns a number that moves with each change of the catalog that Changes names, which can change a plan,
// and never with a heartbeat's renewal: a plan compiled at one generation and set at another may have missed a change.
func (c *Catalog) Generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation
}

// Type returns what the declarations of evidenceType say: those of its one producer, the Collectors of one name, with
// the union of their subjects. Where their clusters declare different schemas, as while a new version rolls out, the
// one that holds all that the others do types it, and without such a one it is untyped. A type that Collectors of two
// names declare is in conflict, alike or not. The fresh declarations alone count while one has it. False: no heartbeat
// declares it.
func (c *Catalog) Type(evidenceType string) (playbook.Type, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.view.types[evidenceType]
	return e.Type, ok
}

// Introduced says whether a declaration introduces gk, and every one that does with the same key and scope; the fresh
// ones alone count while one does.
func (c *Catalog) Introduced(gk schema.GroupKind) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.view.introduced[gk]
}

// MaxAge returns the shortest maximum age that source's declarations of evidenceType give, of those that Type answers
// from, a 0 counting as none; 0 when none gives one.
func (c *Catalog) MaxAge(evidenceType, source string) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.view.types[evidenceType].maxAges[source]
}

// Fresh says whether the collector source has a heartbeat from cluster, "" for the hub's own, that is younger than its
// grace at now.
func (c *Catalog) Fresh(source, cluster string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	expiry, ok := c.expiries[Collector{Source: source, Cluster: cluster}]
	return ok && expiry.After(now)
}

// Away says whether a collector that declares one of types, in cluster or on the hub, is away at now: its heartbeat
// is stale, or it came back since the last Tick, so that nobody has queued yet what its return asks for. A collector
// without a heartbeat isn't away, as one that the cluster never had.
func (c *Catalog) Away(types []string, cluster string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	declares := func(d records.DeclaredType) bool { return slices.Contains(types, d.Type) }
	for _, h := range c.heartbeats {
		away := !c.expiries[h.Collector].After(now) || c.returned[h.Collector]
		if away && (h.Cluster == cluster || h.Cluster == "") && slices.ContainsFunc(h.Declaration.Types, declares) {
			return true
		}
	}
	return false
}

// Absence is a collector that is away: its cluster, "" for one on the hub, which is away for every cluster, and when
// its heartbeat went stale.
type Absence struct {
	Collector, Cluster string
	Since              time.Time
}

// Absences returns the collectors that declare one of types and whose heartbeat is stale at now, one per collector and
// cluster, sorted by them. It judges staleness alone: a collector that came back and waits for the next Tick isn't
// listed, since that wait says nothing of what the collector holds.
func (c *Catalog) Absences(types []string, now time.Time) []Absence {
	c.mu.Lock()
	defer c.mu.Unlock()
	declares := func(d records.DeclaredType) bool { return slices.Contains(types, d.Type) }
	seen := map[Collector]bool{}
	var out []Absence
	for _, h := range c.heartbeats {
		expiry := c.expiries[h.Collector]
		if !seen[h.Collector] && !expiry.After(now) && slices.ContainsFunc(h.Declaration.Types, declares) {
			seen[h.Collector] = true
			out = append(out, Absence{Collector: h.Source, Cluster: h.Cluster, Since: expiry})
		}
	}
	slices.SortFunc(out, func(a, b Absence) int {
		return cmp.Or(cmp.Compare(a.Collector, b.Collector), cmp.Compare(a.Cluster, b.Cluster))
	})
	return out
}

// Clusters returns the clusters that some heartbeat comes from, sorted. The hub's own collectors name none.
func (c *Catalog) Clusters() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	set := map[string]bool{}
	for _, h := range c.heartbeats {
		if h.Cluster != "" {
			set[h.Cluster] = true
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// TypesAbout returns the types that some collector declares about gk, sorted.
func (c *Catalog) TypesAbout(gk schema.GroupKind) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for name, e := range c.view.types {
		if slices.Contains(e.Subjects, gk) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// Expiry returns when the freshest heartbeat of the collector source from cluster, "" for the hub's own, goes stale, or
// went; false without any.
func (c *Catalog) Expiry(source, cluster string) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	expiry, ok := c.expiries[Collector{Source: source, Cluster: cluster}]
	return expiry, ok
}

// NextExpiry returns when the first of the heartbeats that are fresh at now goes stale; zero when none is fresh.
func (c *Catalog) NextExpiry(now time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	var next time.Time
	for _, h := range c.heartbeats {
		if expiry := h.expiry(); expiry.After(now) && (next.IsZero() || expiry.Before(next)) {
			next = expiry
		}
	}
	return next
}

// Conflict says what of source's declarations, of those that Type and Introduced answer from, conflicts with another's,
// each conflict apart; "": nothing.
func (c *Catalog) Conflict(source string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.view.conflicts[source], "; ")
}

// Operations returns the operations of the fresh declarations, one per collector and name, the hub's own declaration's
// before a cluster's, sorted by collector and name.
func (c *Catalog) Operations() []Operation {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.view.operations)
}

// Feeds returns the feeds of source's fresh declarations, one per name, the hub's own declaration's before a
// cluster's, sorted by name.
func (c *Catalog) Feeds(source string) []collector.Feed {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.view.feeds[source])
}

// rebuild makes the view what the heartbeats declare, fresh or stale at now, or at the latest time that the catalog was
// changed at, should now be earlier, so that what went stale never turns fresh on a call that took its time from the
// clock before it waited for the lock. It returns what changed, which moves the generation. c.mu is held.
func (c *Catalog) rebuild(now time.Time) Changes {
	if now.After(c.now) {
		c.now = now
	}
	c.expiries = map[Collector]time.Time{}
	var fresh, stale []Heartbeat
	for _, h := range c.heartbeats {
		if expiry := h.expiry(); expiry.After(c.expiries[h.Collector]) {
			c.expiries[h.Collector] = expiry
		}
		if h.expiry().After(c.now) {
			fresh = append(fresh, h)
		} else {
			stale = append(stale, h)
		}
	}
	// By collector, the hub's own declaration before a cluster's, so that the first of a collector's declarations is
	// the same one at every rebuild.
	for _, hs := range [][]Heartbeat{fresh, stale} {
		slices.SortFunc(hs, func(a, b Heartbeat) int {
			return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Cluster, b.Cluster), cmp.Compare(a.Name, b.Name))
		})
	}
	next := c.viewOf(fresh, stale)
	var changes Changes
	for evidenceType := range joined(c.view.types, next.types) {
		was, had := c.view.types[evidenceType]
		is, has := next.types[evidenceType]
		if had != has || !was.same(is) {
			changes.Types = append(changes.Types, evidenceType)
		}
	}
	for gk := range joined(c.view.introduced, next.introduced) {
		if c.view.introduced[gk] != next.introduced[gk] {
			changes.Kinds = append(changes.Kinds, gk)
		}
	}
	slices.Sort(changes.Types)
	slices.SortFunc(changes.Kinds, compareKinds)
	if len(changes.Types)+len(changes.Kinds) > 0 {
		c.generation++
	}
	c.view = next
	return changes
}

// viewOf returns what the fresh heartbeats declare, in their order, and what the stale ones declare of the types and
// kinds that no fresh one does: an unavailable collector still produces them, its records stale, until its heartbeat
// goes with its Collector. Operations and feeds are the fresh heartbeats' alone. c.mu is held.
func (c *Catalog) viewOf(fresh, stale []Heartbeat) view {
	v := view{
		types: map[string]entry{}, introduced: map[schema.GroupKind]bool{}, conflicts: map[string][]string{},
		feeds: map[string][]collector.Feed{}, withheld: map[string][]string{},
	}
	types, kinds := declarationsOf(fresh)
	staleTypes, staleKinds := declarationsOf(stale)
	for evidenceType, decls := range staleTypes {
		if _, ok := types[evidenceType]; !ok {
			types[evidenceType] = decls
		}
	}
	for gk, decls := range staleKinds {
		if _, ok := kinds[gk]; !ok {
			kinds[gk] = decls
		}
	}
	for _, h := range fresh {
		for _, o := range h.Declaration.Operations {
			if !slices.ContainsFunc(v.operations, func(held Operation) bool {
				return held.Collector == h.Source && held.Name == o.Name
			}) {
				v.operations = append(v.operations, Operation{Collector: h.Source, DeclaredOperation: o})
			}
		}
		for _, f := range h.Declaration.Feeds {
			if !slices.ContainsFunc(v.feeds[h.Source], func(held collector.Feed) bool { return held.Name == f.Name }) {
				v.feeds[h.Source] = append(v.feeds[h.Source],
					collector.Feed{Name: f.Name, Version: f.Version, BuiltTime: ptr.Deref(f.BuiltTime, time.Time{})})
			}
		}
	}
	slices.SortFunc(v.operations, func(a, b Operation) int {
		return cmp.Or(cmp.Compare(a.Collector, b.Collector), cmp.Compare(a.Name, b.Name))
	})
	for _, feeds := range v.feeds {
		slices.SortFunc(feeds, func(a, b collector.Feed) int { return cmp.Compare(a.Name, b.Name) })
	}
	for evidenceType, decls := range types {
		e := c.entryOf(evidenceType, decls)
		e.Withheld = c.withheldOf(evidenceType, slices.Concat(decls, staleTypes[evidenceType]), v.withheld)
		v.types[evidenceType] = e
		if e.Conflict != "" {
			for _, source := range sourcesOf(decls) {
				v.conflicts[source] = append(v.conflicts[source], evidenceType+" is "+e.Conflict)
			}
		}
	}
	for gk, decls := range kinds {
		if !slices.ContainsFunc(decls, func(d declared[records.DeclaredKind]) bool {
			return d.of.Key != decls[0].of.Key || d.of.Scope != decls[0].of.Scope
		}) {
			v.introduced[gk] = true
			continue
		}
		sources := sourcesOf(decls)
		for _, source := range sources {
			v.conflicts[source] = append(v.conflicts[source],
				fmt.Sprintf("%s is introduced by %s with different keys or scopes", kindName(gk), and(sources)))
		}
	}
	for _, conflicts := range v.conflicts {
		slices.Sort(conflicts)
	}
	return v
}

// declarationsOf returns the declarations of each type and each kind that heartbeats hold, in their order.
func declarationsOf(heartbeats []Heartbeat) (map[string][]declared[records.DeclaredType],
	map[schema.GroupKind][]declared[records.DeclaredKind]) {
	types := map[string][]declared[records.DeclaredType]{}
	kinds := map[schema.GroupKind][]declared[records.DeclaredKind]{}
	for _, h := range heartbeats {
		for _, t := range h.Declaration.Types {
			types[t.Type] = append(types[t.Type], declared[records.DeclaredType]{source: h.Source, of: t})
		}
		for _, k := range h.Declaration.Kinds {
			gk := schema.GroupKind{Group: k.Group, Kind: k.Kind}
			kinds[gk] = append(kinds[gk], declared[records.DeclaredKind]{source: h.Source, of: k})
		}
	}
	return types, kinds
}

// entryOf returns what the catalog answers for a type from its declarations, in their order: in conflict when
// Collectors of two names declare it; typed by the widest of one name's schemas; and untyped without one. Its subjects
// are the union of theirs. The widest is the view's, while evidenceType there has the same schemas, since to compare
// them takes a while, and heartbeats are renewed every minute. c.mu is held.
func (c *Catalog) entryOf(evidenceType string, decls []declared[records.DeclaredType]) entry {
	e := entry{maxAges: map[string]time.Duration{}}
	var subjects []configv1alpha1.GroupKind
	for _, d := range decls {
		subjects = append(subjects, d.of.Subjects...)
		if maxAge := time.Duration(ptr.Deref(d.of.MaxAgeSeconds, 0)) * time.Second; maxAge > 0 &&
			(e.maxAges[d.source] == 0 || maxAge < e.maxAges[d.source]) {
			e.maxAges[d.source] = maxAge
		}
	}
	e.Subjects = kindSet(subjects)
	if sources := sourcesOf(decls); len(sources) > 1 {
		e.Conflict = "produced by " + and(sources) + ", and a type has one producer"
		return e
	}
	e.schemas = schemasOf(decls)
	if was := c.view.types[evidenceType]; slices.EqualFunc(e.schemas, was.schemas, bytes.Equal) {
		e.schema, e.Schema = was.schema, was.Schema
	} else if e.schema = widest(e.schemas); e.schema != "" {
		e.Schema = c.schemaOf(e.schema)
	}
	return e
}

// schemasOf returns the schemas of decls, sorted by their bytes, each once; an absent one is empty.
func schemasOf(decls []declared[records.DeclaredType]) [][]byte {
	var schemas [][]byte
	for _, d := range decls {
		if !slices.ContainsFunc(schemas, func(s []byte) bool { return bytes.Equal(s, d.of.Schema) }) {
			schemas = append(schemas, d.of.Schema)
		}
	}
	slices.SortFunc(schemas, bytes.Compare)
	return schemas
}

// widest returns the one of schemas, as schemasOf gives them, that holds all that each other one does as the rules read
// them: the newest one, since a version only adds to a type. Of those that hold each other, it is the first, so that
// the answer doesn't go by which cluster declares which. "": none does, or one is absent or can't be read.
func widest(schemas [][]byte) string {
	if len(schemas) == 1 {
		return string(schemas[0])
	}
	docs := make([]any, len(schemas))
	for i, raw := range schemas {
		var ok bool
		if docs[i], ok = standalone(raw); !ok {
			return ""
		}
	}
	for i, wide := range docs {
		others := slices.Concat(docs[:i], docs[i+1:])
		if !slices.ContainsFunc(others, func(narrow any) bool { return !holds(wide, narrow) }) {
			return string(schemas[i])
		}
	}
	return ""
}

// holds says whether the JSON value wide has all that narrow has: an object each member, a list each value in any
// order, and anything else the same value. A schema's texts don't count. They are strings, while a type's own field of
// such a name is an object, which counts.
func holds(wide, narrow any) bool {
	switch narrow := narrow.(type) {
	case map[string]any:
		object, ok := wide.(map[string]any)
		if !ok {
			return false
		}
		for key, value := range narrow {
			switch key {
			case "$comment", "title", "description":
				if _, text := value.(string); text {
					continue
				}
			}
			if held, has := object[key]; !has || !holds(held, value) {
				return false
			}
		}
		return true
	case []any:
		list, ok := wide.([]any)
		return ok && !slices.ContainsFunc(narrow, func(value any) bool {
			return !slices.ContainsFunc(list, func(held any) bool { return holds(held, value) })
		})
	}
	return wide == narrow
}

// withheldOf returns the pointers of the fields that any of the declarations of evidenceType withholds from models, or
// the SDK's own schema of it, sorted, each once: the fields that vexplain-mcp and the rows withhold too. decls are the
// fresh declarations and the stale ones, so that a plan doesn't turn with the heartbeat of the one cluster that marks a
// field. What a schema marks is the view's, while a type there has the same JSON, as in schemaOf, and read holds it for
// the next. c.mu is held.
func (c *Catalog) withheldOf(evidenceType string, decls []declared[records.DeclaredType], read map[string][]string) []string {
	var schemas [][]byte
	if own, ok := evidence.Schema(evidenceType); ok {
		schemas = append(schemas, own)
	}
	for _, d := range decls {
		if len(d.of.Schema) > 0 {
			schemas = append(schemas, d.of.Schema)
		}
	}
	var out []string
	for _, raw := range schemas {
		pointers, ok := c.view.withheld[string(raw)]
		if !ok {
			pointers = evidenceschema.MarksIn(raw).Withheld
		}
		read[string(raw)] = pointers
		out = append(out, pointers...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// schemaOf returns the schema raw as a CEL type: the view's, while a type there has the same JSON, since a conversion
// takes a while, and heartbeats are renewed every minute. c.mu is held.
func (c *Catalog) schemaOf(raw string) common.Schema {
	for _, e := range c.view.types {
		if e.schema == raw {
			return e.Schema
		}
	}
	return Schema([]byte(raw))
}

// kindSet returns kinds sorted, each once.
func kindSet(kinds []configv1alpha1.GroupKind) []schema.GroupKind {
	out := make([]schema.GroupKind, len(kinds))
	for i, k := range kinds {
		out[i] = schema.GroupKind{Group: ptr.Deref(k.Group, ""), Kind: k.Kind}
	}
	slices.SortFunc(out, compareKinds)
	return slices.Compact(out)
}

// compareKinds orders kinds by group, then kind.
func compareKinds(a, b schema.GroupKind) int {
	return cmp.Or(cmp.Compare(a.Group, b.Group), cmp.Compare(a.Kind, b.Kind))
}

// sourcesOf returns the sources of decls, sorted, each once.
func sourcesOf[T any](decls []declared[T]) []string {
	sources := make([]string, len(decls))
	for i, d := range decls {
		sources[i] = d.source
	}
	slices.Sort(sources)
	return slices.Compact(sources)
}

// joined returns the keys of a and b, each once.
func joined[K comparable, V any](a, b map[K]V) map[K]bool {
	keys := make(map[K]bool, len(a)+len(b))
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	return keys
}

// kindName returns gk as messages name a kind: <group>/<Kind>, or <Kind> in the core group.
func kindName(gk schema.GroupKind) string {
	if gk.Group == "" {
		return gk.Kind
	}
	return gk.Group + "/" + gk.Kind
}

// and joins names as a sentence lists them: a, b and c.
func and(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}
