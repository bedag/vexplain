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
	"slices"
	"sync"
	"time"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
)

// Bodies is an engine.Bodies over the records that a test puts; the zero Bodies holds none. Envelope is Record with
// Data nil, and the calls of each are counted, so that a test can tell which one a path used. A test can make every
// read fail, and act while Record reads a record, as a record that lands in the index meanwhile. Its methods hold a
// lock, so that the engine's workers may call it at once.
type Bodies struct {
	mu       sync.Mutex
	records  map[string]playbook.Record // by name
	calls    map[string]int             // by method
	err      error                      // what every read returns once Fail set it
	onRecord func(name string)          // what Record calls before it reads the record of name
}

// Put holds records in b, each in place of the record of its name.
func (b *Bodies) Put(records ...playbook.Record) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.records == nil {
		b.records = map[string]playbook.Record{}
	}
	for _, r := range records {
		b.records[r.Name] = r
	}
}

// Fail makes every read fail with err from now on, or, with nil, succeed again.
func (b *Bodies) Fail(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.err = err
}

// OnRecord makes Record call f with the name of the record before it reads it, outside b's lock, so that f may change
// the engine and b.
func (b *Bodies) OnRecord(f func(name string)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.onRecord = f
}

// Calls returns how often method, Record or Envelope, was called.
func (b *Bodies) Calls(method string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls[method]
}

// Record returns the record of name whole.
func (b *Bodies) Record(_ context.Context, name string) (playbook.Record, bool, error) {
	b.mu.Lock()
	f := b.onRecord
	b.mu.Unlock()
	if f != nil {
		f(name)
	}
	return b.read("Record", name)
}

// Envelope returns the record of name without its data.
func (b *Bodies) Envelope(_ context.Context, name string) (playbook.Record, bool, error) {
	r, ok, err := b.read("Envelope", name)
	r.Data = nil
	return r, ok, err
}

// read counts a call of method, and returns the record of name, or the error that Fail set.
func (b *Bodies) read(method, name string) (playbook.Record, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.calls == nil {
		b.calls = map[string]int{}
	}
	b.calls[method]++
	if b.err != nil {
		return playbook.Record{}, false, b.err
	}
	r, ok := b.records[name]
	return r, ok, nil
}

// Results is an engine.Results that records each call of Replace; the zero Results has recorded none. A test can make
// Replace fail. Its methods hold a lock, so that the engine's workers may call it at once.
type Results struct {
	mu    sync.Mutex
	calls []Call
	err   error
}

// Call is a call of Replace: the playbook's name, the subject, the results and the resources kept.
type Call struct {
	Playbook string
	Subject  playbook.Ref
	Results  []fleetv1alpha1.Result
	Keep     []engine.Kept
	Time     time.Time
}

// Replace records the call, and returns the error that Fail set.
func (r *Results) Replace(_ context.Context, name string, subject playbook.Ref, results []fleetv1alpha1.Result, keep []engine.Kept, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, Call{Playbook: name, Subject: subject, Results: results, Keep: keep, Time: now})
	return r.err
}

// Fail makes Replace fail with err from now on, or, with nil, succeed again.
func (r *Results) Fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

// Calls returns the calls of Replace, in order.
func (r *Results) Calls() []Call {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}
