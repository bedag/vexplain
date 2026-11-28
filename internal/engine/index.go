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

package engine

import (
	"maps"
	"slices"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	"github.com/bedag/vexplain/internal/playbook"
)

// read is a lookup that a run made: the records of a type about a name of a kind. It leaves out the cluster and the
// namespace, so that a lookup about one subject and a lookup by key, in any cluster or namespace, register alike; a
// record that matches it queues the run, which at worst makes the run once more than it needs.
type read struct {
	evidenceType string
	kind         schema.GroupKind
	name         string
}

// readOf returns the read that r matches.
func readOf(r playbook.Record) read {
	return read{evidenceType: r.Type, kind: r.Subject.GroupKind(), name: r.Subject.Name}
}

// Put indexes r's envelope in place of the record of its name, and returns what the change asks for: what the record
// queued before, and what it queues now.
func (e *Engine) Put(r playbook.Record) Change {
	// The index holds an envelope of its own: decoded data is several times its JSON, and a run reads it from the hub;
	// a caller that changed what it passed would change a held envelope outside the lock.
	r.Data = nil
	r.Resources = slices.Clone(r.Resources)
	if r.CoveragePercent != nil {
		r.CoveragePercent = ptr.To(*r.CoveragePercent)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var before *playbook.Record
	if old, ok := e.records[r.Name]; ok {
		before = &old
	}
	return e.change(before, &r)
}

// Delete drops the record of name, and returns what it queued.
func (e *Engine) Delete(name string) Change {
	e.mu.Lock()
	defer e.mu.Unlock()
	old, ok := e.records[name]
	if !ok {
		return Change{}
	}
	return e.change(&old, nil)
}

// Version returns the ResourceVersion of the record of name that the index holds; false: it holds none.
func (e *Engine) Version(name string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.records[name]
	return r.ResourceVersion, ok
}

// change holds after in place of before, each nil where there is none, and returns what the change asks for: the runs
// that either queues, and, with the stand-in, what changed in it, which moves its generation. e.mu is held.
func (e *Engine) change(before, after *playbook.Record) Change {
	keys := map[Key]bool{}
	if before != nil {
		e.queue(keys, *before)
		e.unhold(*before)
	}
	if after != nil {
		e.queue(keys, *after)
		e.hold(*after)
	}
	c := Change{Keys: slices.Collect(maps.Keys(keys))}
	if e.opts.Catalog == nil {
		if c.Types, c.Kinds = e.recount(before, after); len(c.Types)+len(c.Kinds) > 0 {
			e.generation++
		}
	}
	return c
}

// queue adds to keys the runs that a change of r asks for: its subject's, for every plan of its kind, since a
// subject's records give its resources and its own inputs; and every run that read r's type about its subject's name.
// e.mu is held.
func (e *Engine) queue(keys map[Key]bool, r playbook.Record) {
	for name, p := range e.plans {
		if p.Subject() == r.Subject.GroupKind() {
			keys[Key{Playbook: name, Subject: r.Subject}] = true
		}
	}
	for k := range e.readers[readOf(r)] {
		keys[k] = true
	}
}

// hold indexes r by its name, its subject and the read it matches. e.mu is held.
func (e *Engine) hold(r playbook.Record) {
	e.records[r.Name] = r
	add(e.bySubject, r.Subject, r.Name)
	add(e.byRead, readOf(r), r.Name)
}

// unhold takes r out of the index. e.mu is held.
func (e *Engine) unhold(r playbook.Record) {
	delete(e.records, r.Name)
	remove(e.bySubject, r.Subject, r.Name)
	remove(e.byRead, readOf(r), r.Name)
}

// about returns the envelopes of the records about subject. e.mu is held.
func (e *Engine) about(subject playbook.Ref) []playbook.Record {
	return e.envelopes(e.bySubject[subject])
}

// matching returns the envelopes of the records that rd matches. e.mu is held.
func (e *Engine) matching(rd read) []playbook.Record {
	return e.envelopes(e.byRead[rd])
}

// envelopes returns the envelopes of the records of names. They share their Resources with the index, which never
// changes a held envelope, so a caller reads them and never changes them either. e.mu is held.
func (e *Engine) envelopes(names map[string]bool) []playbook.Record {
	records := make([]playbook.Record, 0, len(names))
	for name := range names {
		records = append(records, e.records[name])
	}
	return records
}

// read registers that the run of k read rd, unless its playbook has no plan: a run that was under way when its plan
// went leaves nothing behind. A run registers each lookup before it reads the index, so that a record that lands
// during the run is read by it or queues it again. e.mu is held.
func (e *Engine) read(k Key, rd read) {
	if e.plans[k.Playbook] == nil {
		return
	}
	add(e.reads, k, rd)
	add(e.readers, rd, k)
}

// forget drops what the run of k read. e.mu is held.
func (e *Engine) forget(k Key) {
	for rd := range e.reads[k] {
		remove(e.readers, rd, k)
	}
	delete(e.reads, k)
}

// add puts v into the set that m holds for k.
func add[K, V comparable](m map[K]map[V]bool, k K, v V) {
	if m[k] == nil {
		m[k] = map[V]bool{}
	}
	m[k][v] = true
}

// remove takes v out of the set that m holds for k, and the set out of m once it is empty, so that nothing gone stays.
func remove[K, V comparable](m map[K]map[V]bool, k K, v V) {
	delete(m[k], v)
	if len(m[k]) == 0 {
		delete(m, k)
	}
}
