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
	"slices"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/bedag/vexplain/internal/playbook"
)

// Read registers that the run of k read the records of evidenceType about name of kind, as a run registers each of its
// lookups.
func (e *Engine) Read(k Key, evidenceType string, kind schema.GroupKind, name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.read(k, read{evidenceType: evidenceType, kind: kind, name: name})
}

// Held returns the envelope that the index holds for the record of name.
func (e *Engine) Held(name string) (playbook.Record, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.records[name]
	return r, ok
}

// RecordsAbout returns the names of the records about subject, sorted, as a run's lookup finds them.
func (e *Engine) RecordsAbout(subject playbook.Ref) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return namesOf(e.about(subject))
}

// RecordsMatching returns the names of the records of evidenceType about name of kind, in any cluster or namespace,
// sorted, as a run's lookup by key finds them.
func (e *Engine) RecordsMatching(evidenceType string, kind schema.GroupKind, name string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return namesOf(e.matching(read{evidenceType: evidenceType, kind: kind, name: name}))
}

// namesOf returns the names of records, sorted.
func namesOf(records []playbook.Record) []string {
	names := make([]string, len(records))
	for i, r := range records {
		names[i] = r.Name
	}
	slices.Sort(names)
	return names
}
