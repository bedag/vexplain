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

package engine_test

import (
	"context"
	"sync"

	"github.com/bedag/vexplain/internal/playbook"
)

// Bodies is an engine.Bodies over the records that a test sets; the zero Bodies holds none. Envelope is Record with
// Data nil, and the calls of each are counted, so that a test can tell which one a path used. Its methods hold a lock,
// so that the engine's workers may call it at once.
type Bodies struct {
	mu      sync.Mutex
	records map[string]playbook.Record // by name
	calls   map[string]int             // by method
}

// Set makes records the records that b holds, by name.
func (b *Bodies) Set(records ...playbook.Record) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.records = map[string]playbook.Record{}
	for _, r := range records {
		b.records[r.Name] = r
	}
}

// Calls returns how often method, Record or Envelope, was called.
func (b *Bodies) Calls(method string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls[method]
}

// Record returns the record of name whole.
func (b *Bodies) Record(_ context.Context, name string) (playbook.Record, bool, error) {
	r, ok := b.read("Record", name)
	return r, ok, nil
}

// Envelope returns the record of name without its data.
func (b *Bodies) Envelope(_ context.Context, name string) (playbook.Record, bool, error) {
	r, ok := b.read("Envelope", name)
	r.Data = nil
	return r, ok, nil
}

// read counts a call of method, and returns the record of name.
func (b *Bodies) read(method, name string) (playbook.Record, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.calls == nil {
		b.calls = map[string]int{}
	}
	b.calls[method]++
	r, ok := b.records[name]
	return r, ok
}
