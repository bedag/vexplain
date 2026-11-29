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
	"slices"
	"sync"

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

// Results holds what the runs store.
type Results interface {
	// Replace makes the stored results of the playbook and subject exactly results: it creates the missing, updates the
	// changed, keeping nothing of theirs but their version, deletes the rest, and writes nothing for an unchanged one,
	// which keeps its time.
	Replace(ctx context.Context, name string, subject playbook.Ref, results []fleetv1alpha1.Result) error // name: the playbook's
}

// Options are what an engine reads and writes through.
type Options struct {
	Bodies  Bodies
	Results Results
	Places  playbook.Places
	Catalog playbook.Catalog // nil: the stand-in, derived from the records that the engine indexes
}

// Change is what a record's change asks for.
type Change struct {
	Keys  []Key              // the runs to make again
	Types []string           // the types whose entry in the stand-in catalog changed
	Kinds []schema.GroupKind // the kinds whose Introduced answer in the stand-in catalog changed
}

// ErrNotSynced is a run's error until the index holds every record of the hub, since a run over part of them would
// miss a record that settles a finding or names a resource.
var ErrNotSynced = errors.New("the engine hasn't loaded the hub's evidence yet")

// Engine holds the envelopes of the hub's records, the plans and what each run read. Its methods share one lock, since
// the hub's workers call it at once.
type Engine struct {
	opts Options

	// mu guards what follows. Engine code never calls the catalog's methods while it holds mu: the stand-in's take it
	// too, and a sync.Mutex isn't reentrant.
	mu        sync.Mutex
	records   map[string]playbook.Record       // by name, without their data
	bySubject map[playbook.Ref]map[string]bool // the names of the records about each subject
	byRead    map[read]map[string]bool         // the names of the records that each read matches
	plans     map[string]*playbook.Plan        // by playbook
	reads     map[Key]map[read]bool            // what each run read
	readers   map[read]map[Key]bool            // the runs that read each
	// produced counts, by type, its records about each kind: what the stand-in catalog answers from.
	produced   map[string]map[schema.GroupKind]int
	generation uint64 // moves with each change of the stand-in that a Change names
	synced     bool
}

// New returns an engine that holds no record and no plan.
func New(opts Options) *Engine {
	return &Engine{
		opts: opts, records: map[string]playbook.Record{}, bySubject: map[playbook.Ref]map[string]bool{},
		byRead: map[read]map[string]bool{}, plans: map[string]*playbook.Plan{}, reads: map[Key]map[read]bool{},
		readers: map[read]map[Key]bool{}, produced: map[string]map[schema.GroupKind]int{},
	}
}

// Catalog returns Options.Catalog, or the stand-in when it is nil.
func (e *Engine) Catalog() playbook.Catalog {
	if e.opts.Catalog != nil {
		return e.opts.Catalog
	}
	return standIn{e}
}

// MarkSynced records that the index holds every record of the hub, so that runs may start and the stand-in answers for
// every type, and returns the key of every subject of every plan.
func (e *Engine) MarkSynced() []Key {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.synced = true
	return e.subjects(e.plansBy(func(*playbook.Plan) bool { return true }))
}

// SetPlan holds p in place of its playbook's last plan, and returns the keys of the subjects of its kind, and of the
// kind that the last plan had, so that the runs of a playbook whose subject kind changed remove the old kind's results.
// A plan with the last plan's fingerprint returns none: compiled from what the last was compiled from, as when the
// Playbook controller looks at a playbook again after a while, it judges every subject as the last did.
func (e *Engine) SetPlan(p *playbook.Plan) []Key {
	e.mu.Lock()
	defer e.mu.Unlock()
	last, held := e.plans[p.Name()]
	e.plans[p.Name()] = p
	if held && last.Fingerprint() == p.Fingerprint() {
		return nil
	}
	byKind := map[schema.GroupKind][]string{p.Subject(): {p.Name()}}
	if held {
		byKind[last.Subject()] = []string{p.Name()}
	}
	return e.subjects(byKind)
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

// NamespaceChanged returns the key of every subject of every plan that matches namespaces, since the labels of a
// namespace decide which resources such a plan covers. It queues them whichever namespace changed, as ClusterChanged
// does for clusters.
func (e *Engine) NamespaceChanged() []Key {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.subjects(e.plansBy((*playbook.Plan).MatchesNamespaces))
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
