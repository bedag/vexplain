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

// Put indexes r's envelope in place of the record of its name, and returns what the change asks for: what the record
// queued before, and what it queues now.
func (e *Engine) Put(r playbook.Record) Change {
	r.Data = nil // decoded data is several times its JSON, and a run reads it from the hub
	e.mu.Lock()
	defer e.mu.Unlock()
	var before *playbook.Record
	if old, ok := e.records[r.Name]; ok {
		before = &old
	}
	e.records[r.Name] = r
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
	delete(e.records, name)
	return e.change(&old, nil)
}

// Version returns the ResourceVersion of the record of name that the index holds; false: it holds none.
func (e *Engine) Version(name string) (string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.records[name]
	return r.ResourceVersion, ok
}

// change accounts for a record that was before and is after, nil where there is none, and returns what it asks for:
// the runs that either queues, and, with the stand-in, the types whose entry changed. e.mu is held.
func (e *Engine) change(before, after *playbook.Record) Change {
	keys := map[Key]bool{}
	for _, r := range []*playbook.Record{before, after} {
		if r != nil {
			e.queue(keys, *r)
		}
	}
	c := Change{Keys: slices.Collect(maps.Keys(keys))}
	if e.opts.Catalog == nil {
		c.Types = e.recount(before, after)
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
	for k := range e.readers[read{evidenceType: r.Type, kind: r.Subject.GroupKind(), name: r.Subject.Name}] {
		keys[k] = true
	}
}

// read registers that the run of k read rd. A run registers each lookup before it reads the index, so that a record
// that lands during the run is read by it or queues it again. e.mu is held.
func (e *Engine) read(k Key, rd read) {
	if e.reads[k] == nil {
		e.reads[k] = map[read]bool{}
	}
	e.reads[k][rd] = true
	if e.readers[rd] == nil {
		e.readers[rd] = map[Key]bool{}
	}
	e.readers[rd][k] = true
}

// forget drops what the run of k read. e.mu is held.
func (e *Engine) forget(k Key) {
	for rd := range e.reads[k] {
		delete(e.readers[rd], k)
		if len(e.readers[rd]) == 0 {
			delete(e.readers, rd)
		}
	}
	delete(e.reads, k)
}
