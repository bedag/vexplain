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

// Package ledger is a run's ledger: everything an agent was given, called and submitted, entry by entry, each with an
// ID of its own in the run. It holds no Kubernetes client, so that the check of a proposal may read entries; the ledger
// in the hub API server is the package api beneath it.
package ledger

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/proposal"
)

// Entry is one thing that a run was given, called or submitted.
type Entry struct {
	ID        string // set by Append
	Kind      fleetv1alpha1.LedgerEntryKind
	Tool      string
	Arguments json.RawMessage
	OK        bool
	Error     string
	Duration  time.Duration
	Record    *evidence.Record // of an Evidence entry, without its Data, which is the Output
	Output    []byte
	Time      time.Time
}

// Usage is what a run took of its model.
type Usage struct {
	Steps        int32 `json:"steps,omitempty"`
	InputTokens  int64 `json:"inputTokens,omitempty"`
	OutputTokens int64 `json:"outputTokens,omitempty"`
}

// Submission is the output of a run's last entry.
type Submission struct {
	Proposal  *proposal.Proposal  `json:"proposal,omitempty"`
	NoVerdict *proposal.NoVerdict `json:"noVerdict,omitempty"`
	InputHash string              `json:"inputHash,omitempty"`
	Repairs   int32               `json:"repairs,omitempty"`
	Usage     *Usage              `json:"usage,omitempty"`
	Model     string              `json:"model,omitempty"`
}

// Ledger keeps the entries of runs, a run being an attempt at an Assessment. A run's submission is its lowest-numbered
// entry of kind Submission: two replicas that append one at once can both write theirs, and every reader then takes
// the earlier.
type Ledger interface {
	// Append stores e as the run's next entry and returns it with its ID. It never overwrites an entry.
	Append(ctx context.Context, assessment string, attempt int32, e Entry) (Entry, error)
	// Entries returns the run's entries in the order of their IDs.
	Entries(ctx context.Context, assessment string, attempt int32) ([]Entry, error)
	// Submission returns the run's submission, nil while there is none.
	Submission(ctx context.Context, assessment string, attempt int32) (*Submission, error)
}

// MaxOutputBytes is the largest output that an entry takes, as it is given: the cap on a tool's answer.
const MaxOutputBytes = 4 << 20

var (
	// ErrTooLarge refuses an entry whose output is larger than MaxOutputBytes, or than the store takes.
	ErrTooLarge = errors.New("the output is larger than the ledger takes")
	// ErrEnded refuses a Submission of a run that has one.
	ErrEnded = errors.New("the run has ended: it has a submission already")
)

// Same returns the earlier entry of the same tool and arguments that succeeded, comparing the arguments as canonical
// JSON.
func Same(entries []Entry, tool string, arguments json.RawMessage) (Entry, bool) {
	want := canonical(arguments)
	for _, e := range entries {
		if e.OK && e.Tool == tool && bytes.Equal(canonical(e.Arguments), want) {
			return e, true
		}
	}
	return Entry{}, false
}

// canonical returns raw with its keys sorted and without spaces, or raw itself when it isn't JSON. Numbers keep their
// text: 1 and 1.0 differ, so that two numbers that a float64 can't tell apart are never taken for the same call.
func canonical(raw json.RawMessage) []byte {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil || d.More() {
		return raw
	}
	out, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return out
}

// Excerpt returns at most maxBytes of an entry's output from offset, cut at a line or a rune, and the output's size.
// It ends after the last line that fits, or, when none does, before the first rune that doesn't. An output that isn't
// UTF-8 text is cut at maxBytes.
func Excerpt(e Entry, offset, maxBytes int) (shown []byte, total int) {
	total = len(e.Output)
	if offset < 0 || offset >= total || maxBytes <= 0 {
		return nil, total
	}
	rest := e.Output[offset:]
	return rest[:cut(rest, maxBytes)], total
}

// cut returns how many of the first bytes of out an excerpt of at most size bytes takes.
func cut(out []byte, size int) int {
	if len(out) <= size {
		return len(out)
	}
	if i := bytes.LastIndexByte(out[:size], '\n'); i >= 0 {
		return i + 1
	}
	n := size
	for n > 0 && !utf8.RuneStart(out[n]) {
		n--
	}
	if n > 0 {
		return n
	}
	// The first rune is larger than size: shown whole it would pass size, and cut it would be no text.
	if r, width := utf8.DecodeRune(out); r != utf8.RuneError || width > 1 {
		return 0
	}
	return size
}
