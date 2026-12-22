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

	"k8s.io/utils/ptr"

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

// Submission is the output of a run's submission entry: its lowest-numbered entry of kind Submission, and its last,
// since nothing is appended after it.
type Submission struct {
	Proposal  *proposal.Proposal  `json:"proposal,omitempty"`
	NoVerdict *proposal.NoVerdict `json:"noVerdict,omitempty"`
	InputHash string              `json:"inputHash,omitempty"`
	Repairs   int32               `json:"repairs,omitempty"`
	Usage     *Usage              `json:"usage,omitempty"`
	Model     string              `json:"model,omitempty"`
	// Returned says that a person's agent gave the case back: nothing is judged, and the case goes back in the queue.
	Returned bool `json:"returned,omitempty"`
}

// Ledger keeps the entries of runs, a run being an attempt at an Assessment. A run's submission is its lowest-numbered
// entry of kind Submission: two replicas that append one at once can both write theirs, and every reader then takes
// the earlier.
type Ledger interface {
	// Append stores e as the run's next entry and returns it with its ID. It never overwrites an entry, and refuses
	// every entry of a run that has its submission with ErrEnded, and one without its time with ErrNoTime.
	Append(ctx context.Context, assessment string, attempt int32, e Entry) (Entry, error)
	// Begin stores e, a Start, as the run's first entry, or returns ErrTaken when the run has an entry already. Two
	// callers that begin at once get one entry and one ErrTaken. It refuses any other kind with ErrNotStart.
	Begin(ctx context.Context, assessment string, attempt int32, e Entry) (Entry, error)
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
	// ErrTaken refuses a Begin when the run has its first entry.
	ErrTaken = errors.New("the run has its first entry")
	// ErrNotStart refuses a Begin of an entry that isn't a Start, the one kind that a run's first entry by name is.
	ErrNotStart = errors.New("only a Start begins a run")
	// ErrEnded refuses every entry of a run that has a submission, its last entry.
	ErrEnded = errors.New("the run has ended: it has a submission already")
	// ErrNoTime refuses an entry without its time, which the hub API server requires.
	ErrNoTime = errors.New("an entry needs the time it was made")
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
// UTF-8 text is cut at maxBytes. The offset may come from a model: one inside a rune moves on to the next rune, one
// below 0 counts as 0, and a maxBytes below utf8.UTFMax counts as utf8.UTFMax, so that an excerpt of what remains is
// never empty and paging always ends. At or past the end the excerpt is empty.
func Excerpt(e Entry, offset, maxBytes int) (shown []byte, total int) {
	out := e.Output
	total = len(out)
	offset = max(offset, 0)
	// The rune that starts up to 3 bytes before offset, if offset falls inside it.
	for back := 1; back < utf8.UTFMax && back <= offset && offset < total; back++ {
		if utf8.RuneStart(out[offset-back]) {
			if r, width := utf8.DecodeRune(out[offset-back:]); (r != utf8.RuneError || width > 1) && width > back {
				offset += width - back
			}
			break
		}
	}
	if offset >= total {
		return nil, total
	}
	rest := out[offset:]
	return rest[:cut(rest, max(maxBytes, utf8.UTFMax))], total
}

// cut returns how many of the first bytes of out an excerpt of at most size bytes, size being at least utf8.UTFMax,
// takes.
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
	return size // no rune starts within size bytes: this is no text
}

// normal returns a copy of e that shares nothing with it, as the hub API server keeps it: without the record's name and
// data, with its times in UTC to the second and its duration to the millisecond, and without empty slices.
func normal(e Entry) Entry {
	e.Arguments = nilIfEmpty(e.Arguments)
	e.Output = nilIfEmpty(e.Output)
	e.Duration = e.Duration.Truncate(time.Millisecond)
	e.Time = second(e.Time)
	if r := e.Record; r != nil {
		e.Record = &evidence.Record{
			Type: r.Type, Source: r.Source, Cluster: clone(r.Cluster), Subject: *r.Subject.DeepCopy(),
			Time: second(r.Time), CoveragePercent: clone(r.CoveragePercent),
		}
		for _, ref := range r.Resources {
			e.Record.Resources = append(e.Record.Resources, *ref.DeepCopy())
		}
		if r.StaleSince != nil {
			e.Record.StaleSince = ptr.To(second(*r.StaleSince))
		}
	}
	return e
}

func nilIfEmpty[T ~[]byte](b T) T {
	if len(b) == 0 {
		return nil
	}
	return bytes.Clone(b)
}

func second(t time.Time) time.Time { return t.Truncate(time.Second).UTC() }

func clone[T any](p *T) *T {
	if p == nil {
		return nil
	}
	return ptr.To(*p)
}
