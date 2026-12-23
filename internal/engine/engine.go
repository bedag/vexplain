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

// Package engine holds what the hub's engine knows: the envelope of every record in the hub, what each run read, and
// the plan of each playbook; from them it tells which runs a change asks for. It knows no Kubernetes client: records,
// results, places and the catalog reach it through its interfaces, so that it is tested without any server.
package engine

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/playbook"
)

// Key names a run: a playbook and a subject. A workqueue keys on it.
type Key struct {
	Playbook string
	Subject  playbook.Ref
}

// Bodies reads a record from the hub.
type Bodies interface {
	// Record reads a record whole, its data decoded: a run's read, for the types that a rule reads.
	Record(ctx context.Context, name string) (playbook.Record, bool, error) // false: it no longer exists
	// Envelope reads a record without decoding its data (Data is nil): what the index holds. A record can be tens of
	// MiB of JSON, which decodes to several times that.
	Envelope(ctx context.Context, name string) (playbook.Record, bool, error)
}

// heldOpen is the message of a stored pass or skip that a run holds open as a warn.
const heldOpen = "held open: only stale records list the resource, " +
	"and the hub doesn't know its cluster's or namespace's labels yet"

// Kept is a resource that a run can't place yet, whose stored results Replace leaves.
type Kept struct {
	Resource playbook.Ref
	// HeldOpen is the message of the warn that Replace makes of the stored pass or skip of the resource, when no
	// current record lists it. Empty keeps them as they are.
	HeldOpen string
	// MissingEvidence is the type of the stale record that lists the resource, the smallest among them: the type that
	// its held-open warn waits for. Set with HeldOpen.
	MissingEvidence string
}

// Results holds what the runs store.
type Results interface {
	// Replace makes the stored results of the playbook name and subject exactly results: it creates the missing,
	// updates the changed, keeping nothing of theirs but their version, deletes the rest, and writes nothing for an
	// unchanged one, which keeps its time; where only the labels of a changed one differ, it keeps the time as well.
	// The stored results of the resources in keep stay as they are, but for two things: every one gets its labels anew,
	// and the pass or skip of one with a Kept.HeldOpen becomes a warn that says it, with Kept.MissingEvidence as its
	// property missingEvidence, made at now; nothing of a kept resource is deleted. A kept result that the server
	// refuses as Invalid does not keep the others from being written or deleted: Replace returns the refusals last, as a
	// *RefusedError when nothing else failed.
	Replace(ctx context.Context, name string, subject playbook.Ref, results []fleetv1alpha1.Result, keep []Kept,
		now time.Time) error
}

// RefusedError is what Results.Replace returns when the server refused kept results alone, for good, after everything
// else was written: the run did all that it can, and comes again After, at the next expiry of what it read; 0 for none.
type RefusedError struct {
	Refusals []error
	After    time.Duration
}

func (e *RefusedError) Error() string { return errors.Join(e.Refusals...).Error() }

// Unwrap returns the refusals, so that each is still told by what it is.
func (e *RefusedError) Unwrap() []error { return e.Refusals }

// Options are what an engine reads and writes through.
type Options struct {
	Bodies  Bodies
	Results Results
	Places  playbook.Places
	Catalog playbook.Catalog // required: the maximum ages and the collectors' freshness that the runs read
	// Ask hears of a keyed lookup that found no fresh record: the key's group, kind and name, which an operation may
	// answer; nil: nothing hears.
	Ask func(evidenceType string, subject playbook.Ref)
	// Why says why evidenceType has no fresh record about about, which the results of a run say; nil: nothing says.
	Why func(evidenceType string, about playbook.Ref) string
}

// Change is what a record's change asks for.
type Change struct {
	Keys []Key // the runs to make again
}

// ErrNotSynced is a run's error until the index holds every record of the hub, since a run over part of them would
// miss a record that settles a finding or names a resource.
var ErrNotSynced = errors.New("the engine hasn't loaded the hub's evidence yet")

// Engine holds the envelopes of the hub's records, the plans and what each run read. Its methods share one lock, since
// the hub's workers call it at once.
type Engine struct {
	opts Options

	// mu guards what follows.
	mu        sync.Mutex
	records   map[string]playbook.Record       // by name, without their data
	bySubject map[playbook.Ref]map[string]bool // the names of the records about each subject
	byRead    map[read]map[string]bool         // the names of the records that each read matches
	plans     map[string]*playbook.Plan        // by playbook
	reads     map[Key]map[read]bool            // what each run read
	readers   map[read]map[Key]bool            // the runs that read each
	synced    bool
}

// New returns an engine that holds no record and no plan.
func New(opts Options) *Engine {
	return &Engine{
		opts: opts, records: map[string]playbook.Record{}, bySubject: map[playbook.Ref]map[string]bool{},
		byRead: map[read]map[string]bool{}, plans: map[string]*playbook.Plan{}, reads: map[Key]map[read]bool{},
		readers: map[read]map[Key]bool{},
	}
}

// MarkSynced records that the index holds every record of the hub, so that runs may start, and returns the key of
// every subject of every plan.
func (e *Engine) MarkSynced() []Key {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.synced = true
	return e.subjects(e.plansBy(func(*playbook.Plan) bool { return true }))
}

// SetPlan holds p in place of its playbook's last plan, and returns the keys of the subjects of its kind: a Playbook's
// subject can't change, and the hub queues the results of one created again under its name by its new UID, whatever
// their kind. A plan with the last plan's fingerprint returns none: compiled from what the last was compiled from, as
// when the Playbook controller looks at a playbook again after a while, it judges every subject as the last did.
func (e *Engine) SetPlan(p *playbook.Plan) []Key {
	e.mu.Lock()
	defer e.mu.Unlock()
	last, held := e.plans[p.Name()]
	e.plans[p.Name()] = p
	if held && last.Fingerprint() == p.Fingerprint() {
		return nil
	}
	return e.subjects(map[schema.GroupKind][]string{p.Subject(): {p.Name()}})
}

// Plan returns the plan of the playbook name; false: none is held. Runs share it, so a caller only reads it.
func (e *Engine) Plan(name string) (*playbook.Plan, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, ok := e.plans[name]
	return p, ok
}

// DeletePlan drops the plan of the playbook name, and what its runs read, since none of them runs again.
func (e *Engine) DeletePlan(name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.plans, name)
	for k := range e.reads {
		if k.Playbook == name {
			e.forget(k)
		}
	}
}

// PlaybooksReading returns the names of the plans that read any of types, whose playbooks compile anew when the
// catalog's entry of one changes: it can make a playbook Ready, or feed one of its rules.
func (e *Engine) PlaybooksReading(types []string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var names []string
	for name, p := range e.plans {
		if slices.ContainsFunc(p.Reads(), func(t string) bool { return slices.Contains(types, t) }) {
			names = append(names, name)
		}
	}
	return names
}

// PlaybooksNaming returns the names of the plans whose subject kind or a report kind is among kinds, whose playbooks
// compile anew when the catalog's answer about one changes: a playbook is Ready only when the kinds it names exist.
func (e *Engine) PlaybooksNaming(kinds []schema.GroupKind) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var names []string
	for name, p := range e.plans {
		if slices.ContainsFunc(kinds, p.NamesKind) {
			names = append(names, name)
		}
	}
	return names
}

// ClusterChanged returns the key of every subject of every plan that matches clusters, since the labels of a cluster
// decide which resources such a plan covers. It queues them whichever cluster changed: a cluster's labels change
// rarely.
func (e *Engine) ClusterChanged(cluster string) []Key {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.subjects(e.plansBy((*playbook.Plan).MatchesClusters))
}

// NamespaceChanged returns the key of every subject of every plan that matches namespaces with a record from cluster, or
// one that names a resource in it, since the labels of the cluster's namespaces decide which of its resources such a
// plan covers. It queues them whichever of the cluster's namespaces changed, as ClusterChanged does for clusters.
func (e *Engine) NamespaceChanged(cluster string) []Key {
	e.mu.Lock()
	defer e.mu.Unlock()
	var keys []Key
	for _, k := range e.subjects(e.plansBy((*playbook.Plan).MatchesNamespaces)) {
		if e.touches(k.Subject, cluster) {
			keys = append(keys, k)
		}
	}
	return keys
}

// touches says whether a record about subject comes from cluster, or names a resource in it. e.mu is held.
func (e *Engine) touches(subject playbook.Ref, cluster string) bool {
	for _, r := range e.about(subject) {
		if r.Cluster == cluster || r.Subject.Cluster == cluster ||
			slices.ContainsFunc(r.Resources, func(res playbook.Ref) bool { return res.Cluster == cluster }) {
			return true
		}
	}
	return false
}

// SourceChanged returns the runs that a change of each record of the collector source from cluster asks for, "" for
// the hub's own: its subjects', and those that read it. The collector went out of reach, or came back, which makes
// every record of it from the cluster stale, or fresh again.
func (e *Engine) SourceChanged(source, cluster string) []Key {
	e.mu.Lock()
	defer e.mu.Unlock()
	keys := map[Key]bool{}
	for _, r := range e.records {
		if r.Source == source && r.Cluster == cluster {
			e.queue(keys, r)
		}
	}
	return slices.Collect(maps.Keys(keys))
}

// Readers returns the runs whose last reads include the records of evidenceType about about, by its kind and name in
// any cluster or namespace, as a run's lookup registers them.
func (e *Engine) Readers(evidenceType string, about playbook.Ref) []Key {
	e.mu.Lock()
	defer e.mu.Unlock()
	rd := read{evidenceType: evidenceType, kind: about.GroupKind(), name: about.Name}
	return slices.Collect(maps.Keys(e.readers[rd]))
}

// Envelope returns the envelope of the record of name that the index holds; false: it holds none. It shares its
// resources and annotations with the index, which never changes a held envelope, so a caller only reads them.
func (e *Engine) Envelope(name string) (playbook.Record, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.records[name]
	return r, ok
}

// plansBy returns the names of the plans that want accepts, by their subject kind. e.mu is held.
func (e *Engine) plansBy(want func(*playbook.Plan) bool) map[schema.GroupKind][]string {
	byKind := map[schema.GroupKind][]string{}
	for name, p := range e.plans {
		if want(p) {
			byKind[p.Subject()] = append(byKind[p.Subject()], name)
		}
	}
	return byKind
}

// subjects returns the key of each playbook that byKind names for the kind of each subject that a record is about.
// e.mu is held.
func (e *Engine) subjects(byKind map[schema.GroupKind][]string) []Key {
	var keys []Key
	for subject := range e.bySubject {
		for _, name := range byKind[subject.GroupKind()] {
			keys = append(keys, Key{Playbook: name, Subject: subject})
		}
	}
	return keys
}
