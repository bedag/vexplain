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
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/bedag/vexplain/internal/playbook"
)

// standIn is the catalog that the records in the hub give while nothing declares one: a type is produced while the
// index holds a record of it, about the kind of its records, and a kind is introduced while a record is about it.
// shortcut: the catalog is derived from the records in the hub, so a type has no schema and no maximum age; the collector API declares them, and its catalog replaces this one through Options.Catalog
type standIn struct{ e *Engine }

// Synced says whether the index holds every record of the hub, before which a type could be missing.
func (s standIn) Synced() bool {
	s.e.mu.Lock()
	defer s.e.mu.Unlock()
	return s.e.synced
}

// Type returns the subject kind of the records of evidenceType, without a schema, so that rules read them untyped;
// false while the index holds none, or they are about different kinds.
func (s standIn) Type(evidenceType string) (playbook.Type, bool) {
	s.e.mu.Lock()
	defer s.e.mu.Unlock()
	kind := s.e.kindOf(evidenceType)
	return playbook.Type{Subject: kind}, !kind.Empty()
}

// Introduced says whether a record is about gk.
func (s standIn) Introduced(gk schema.GroupKind) bool {
	s.e.mu.Lock()
	defer s.e.mu.Unlock()
	return s.e.introduced(gk)
}

// MaxAge is 0: a record stays current until it is replaced.
func (standIn) MaxAge(string, string) time.Duration { return 0 }

// CatalogGeneration returns a number that moves with every change of the stand-in that a Change names in Types or
// Kinds, and stays put otherwise; with Options.Catalog, whose changes the engine doesn't see, it stays 0. A plan
// compiled at one generation and set at another may have missed such a change.
func (e *Engine) CatalogGeneration() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.generation
}

// recount moves the stand-in's counts from before to after, nil where there is none, and returns the types whose entry
// appeared, went or changed kind, and the kinds that became or stopped being introduced. e.mu is held.
func (e *Engine) recount(before, after *playbook.Record) (types []string, kinds []schema.GroupKind) {
	wasType := map[string]schema.GroupKind{}
	wasIntroduced := map[schema.GroupKind]bool{}
	for _, r := range []*playbook.Record{before, after} {
		if r != nil {
			wasType[r.Type] = e.kindOf(r.Type)
			wasIntroduced[r.Subject.GroupKind()] = e.introduced(r.Subject.GroupKind())
		}
	}
	e.count(before, -1)
	e.count(after, 1)
	for evidenceType, kind := range wasType {
		if e.kindOf(evidenceType) != kind {
			types = append(types, evidenceType)
		}
	}
	for kind, was := range wasIntroduced {
		if e.introduced(kind) != was {
			kinds = append(kinds, kind)
		}
	}
	return types, kinds
}

// introduced says whether a record is about gk. e.mu is held.
func (e *Engine) introduced(gk schema.GroupKind) bool {
	for _, kinds := range e.produced {
		if kinds[gk] > 0 {
			return true
		}
	}
	return false
}

// count adds n to the records of r's type about r's subject kind; nothing for a nil r. e.mu is held.
func (e *Engine) count(r *playbook.Record, n int) {
	if r == nil {
		return
	}
	kind := r.Subject.GroupKind()
	kinds := e.produced[r.Type]
	if kinds == nil {
		kinds = map[schema.GroupKind]int{}
		e.produced[r.Type] = kinds
	}
	if kinds[kind] += n; kinds[kind] == 0 {
		delete(kinds, kind)
	}
	if len(kinds) == 0 {
		delete(e.produced, r.Type)
	}
}

// kindOf returns the subject kind of the records of evidenceType: zero while the index holds none, or they are about
// different kinds. e.mu is held.
func (e *Engine) kindOf(evidenceType string) schema.GroupKind {
	if kinds := e.produced[evidenceType]; len(kinds) == 1 {
		for kind := range kinds {
			return kind
		}
	}
	return schema.GroupKind{}
}
