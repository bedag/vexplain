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

package ledger

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"sync"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// run names a run: an attempt at an Assessment.
type run struct {
	assessment string
	attempt    int32
}

// memory is a ledger in memory, which ends with the process.
type memory struct {
	mu   sync.Mutex
	runs map[run][]Entry
}

// NewMemory returns an empty ledger in memory, for tests and for what runs without the hub API server.
func NewMemory() Ledger { return &memory{runs: map[run][]Entry{}} }

func (m *memory) Append(_ context.Context, assessment string, attempt int32, e Entry) (Entry, error) {
	switch {
	case e.Time.IsZero():
		return Entry{}, ErrNoTime
	case len(e.Output) > MaxOutputBytes:
		return Entry{}, ErrTooLarge
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := run{assessment, attempt}
	entries := m.runs[r]
	if slices.ContainsFunc(entries, isSubmission) {
		return Entry{}, ErrEnded
	}
	e.ID = "ev-" + strconv.Itoa(len(entries)+1)
	m.runs[r] = append(entries, normal(e))
	return e, nil
}

func (m *memory) Begin(_ context.Context, assessment string, attempt int32, e Entry) (Entry, error) {
	switch {
	case e.Kind != fleetv1alpha1.LedgerEntryStart:
		return Entry{}, ErrNotStart
	case e.Time.IsZero():
		return Entry{}, ErrNoTime
	case len(e.Output) > MaxOutputBytes:
		return Entry{}, ErrTooLarge
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	r := run{assessment, attempt}
	if len(m.runs[r]) > 0 {
		return Entry{}, ErrTaken
	}
	e.ID = "ev-1"
	m.runs[r] = []Entry{normal(e)}
	return e, nil
}

func (m *memory) Entries(_ context.Context, assessment string, attempt int32) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	stored := m.runs[run{assessment, attempt}]
	entries := make([]Entry, 0, len(stored))
	for _, e := range stored {
		entries = append(entries, normal(e))
	}
	return entries, nil
}

func (m *memory) Submission(ctx context.Context, assessment string, attempt int32) (*Submission, error) {
	entries, _ := m.Entries(ctx, assessment, attempt)
	i := slices.IndexFunc(entries, isSubmission)
	if i < 0 {
		return nil, nil
	}
	var s Submission
	if err := json.Unmarshal(entries[i].Output, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func isSubmission(e Entry) bool { return e.Kind == fleetv1alpha1.LedgerEntrySubmission }
