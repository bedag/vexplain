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

// Package ledgertest holds the suite that every ledger passes, the one in memory as well as the one in the hub API
// server. A ledger's tests call Run.
package ledgertest

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/proposal"
)

// Assessment is the Assessment of the suite's runs.
const Assessment = "container-cves-abababababababababababababababababababab"

const (
	first         = "ev-1"
	queryEvidence = "query_evidence"
	sbom          = "example.sbom.v1alpha1"
	source        = "workloads"
)

// image returns the subject of the suite's records.
func image() fleetv1beta1.ObjectRef {
	return fleetv1beta1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
}

// at is a time of the suite: whole seconds in UTC, which the API keeps as they are.
func at(second int) time.Time { return time.Date(2026, 12, 1, 12, 0, second, 0, time.UTC) }

// Run runs the suite. open returns a new, empty backing store, of its own for the test that called it, and a function
// that returns a Ledger over that store each time it is called, as each replica of vexplain-mcp has its own.
func Run(t *testing.T, open func(t *testing.T) func() ledger.Ledger) {
	for _, tc := range []struct {
		name string
		test func(t *testing.T, newLedger func() ledger.Ledger)
	}{
		{"BeginWritesTheFirstEntryOnce", beginWritesTheFirstEntryOnce},
		{"BeginAfterAppendIsTaken", beginAfterAppendIsTaken},
		{"AppendAfterBeginFollowsTheStart", appendAfterBeginFollowsTheStart},
		{"BeginRefusesWhatAppendRefuses", beginRefusesWhatAppendRefuses},
		{"BeginTakesOnlyAStart", beginTakesOnlyAStart},
		{"AppendNumbersEntriesFromOne", appendNumbersEntriesFromOne},
		{"EntriesFollowTheirNumbersPastNine", entriesFollowTheirNumbersPastNine},
		{"ParallelAppendsGetDistinctIDs", parallelAppendsGetDistinctIDs},
		{"AnOutputAboveTheThresholdReadsBackWhole", anOutputAboveTheThresholdReadsBackWhole},
		{"EachAttemptHasALedgerOfItsOwn", eachAttemptHasALedgerOfItsOwn},
		{"TheSubmissionIsTheEntryOfThatKind", theSubmissionIsTheEntryOfThatKind},
		{"NothingIsAppendedAfterTheSubmission", nothingIsAppendedAfterTheSubmission},
		{"AnEntryWithoutATimeIsRefused", anEntryWithoutATimeIsRefused},
		{"AnEntryReadsBackAsTheHubAPIServerKeepsIt", anEntryReadsBackAsTheHubAPIServerKeepsIt},
		{"EntriesShareNothingWithTheLedger", entriesShareNothingWithTheLedger},
	} {
		t.Run(tc.name, func(t *testing.T) { tc.test(t, open(t)) })
	}
}

// toolResult returns a succeeded call of tool, with its output.
func toolResult(tool, output string) ledger.Entry {
	return ledger.Entry{
		Kind: fleetv1alpha1.LedgerEntryToolResult, Tool: tool, Arguments: json.RawMessage(`{"q":"a"}`), OK: true,
		Duration: 12 * time.Millisecond, Output: []byte(output), Time: at(1),
	}
}

func appendNumbersEntriesFromOne(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	given := []ledger.Entry{
		{
			Kind: fleetv1alpha1.LedgerEntryEvidence, Tool: queryEvidence,
			Arguments: json.RawMessage(`{"type":"example.sbom.v1alpha1"}`), OK: true, Duration: 3 * time.Second,
			Record: &evidence.Record{
				Type: sbom, Source: source, Cluster: ptr.To("cluster-a"),
				Subject: image(),
				Resources: []fleetv1beta1.ObjectRef{{
					Cluster: ptr.To("cluster-a"), Group: ptr.To("apps"), Kind: "Deployment", Namespace: ptr.To("team-a"),
					Name: "shop",
				}},
				Time: at(0), CoveragePercent: ptr.To[int32](95), StaleSince: ptr.To(at(1)),
			},
			Output: []byte(`{"packages":[]}`), Time: at(2),
		},
		{
			Kind: fleetv1alpha1.LedgerEntryToolResult, Tool: "advisories__fetch",
			Arguments: json.RawMessage(`{"url":"https://artifacts.example/a"}`), Error: "the server answered 404",
			Duration: 40 * time.Millisecond, Time: at(3),
		},
		{Kind: fleetv1alpha1.LedgerEntryContext, Output: []byte("the playbook's instructions"), Time: at(4)},
	}
	want := make([]ledger.Entry, 0, len(given))
	for i, e := range given {
		got, err := l.Append(t.Context(), Assessment, 1, e)
		require.NoError(t, err)
		e.ID = fmt.Sprintf("ev-%d", i+1)
		require.Equal(t, e, got)
		want = append(want, e)
	}
	entries, err := l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Equal(t, want, entries)
}

// Names end in the entry's number, so an order of names would put ev-10 before ev-2.
func entriesFollowTheirNumbersPastNine(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	for i := range 11 {
		_, err := l.Append(t.Context(), Assessment, 1, toolResult("search_evidence", fmt.Sprint(i)))
		require.NoError(t, err)
	}
	entries, err := l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Len(t, entries, 11)
	for i, e := range entries {
		require.Equal(t, fmt.Sprintf("ev-%d", i+1), e.ID)
		require.Equal(t, fmt.Sprint(i), string(e.Output))
	}
}

func parallelAppendsGetDistinctIDs(t *testing.T, newLedger func() ledger.Ledger) {
	replicas := []ledger.Ledger{newLedger(), newLedger()}
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		ids = map[string]int{}
	)
	for i := range 8 {
		wg.Go(func() {
			e, err := replicas[i%2].Append(t.Context(), Assessment, 1, toolResult("search_evidence", fmt.Sprint(i)))
			if !assertNoError(t, err) {
				return
			}
			mu.Lock()
			ids[e.ID]++
			mu.Unlock()
		})
	}
	wg.Wait()
	entries, err := replicas[0].Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Len(t, entries, 8)
	for i, e := range entries {
		id := fmt.Sprintf("ev-%d", i+1)
		require.Equal(t, id, e.ID)
		require.Equal(t, 1, ids[id], "%s was given %d times", id, ids[id])
	}
}

// assertNoError reports err in a goroutine, which may not end the test.
func assertNoError(t *testing.T, err error) bool {
	if err != nil {
		t.Errorf("append: %v", err)
	}
	return err == nil
}

// The ledger in the hub API server stores the larger output gzipped, which its own tests check.
func anOutputAboveTheThresholdReadsBackWhole(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	text := strings.Repeat("libbrotli1 1.0.9-2+deb12u2 installed\n", 200<<10/37+1)[:200<<10]
	_, err := l.Append(t.Context(), Assessment, 1, toolResult("read_evidence", text))
	require.NoError(t, err)
	entries, err := l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, text, string(entries[0].Output))

	_, err = l.Append(t.Context(), Assessment, 1, toolResult("read_evidence", strings.Repeat("a", 5<<20)))
	require.ErrorIs(t, err, ledger.ErrTooLarge)
	entries, err = l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Len(t, entries, 1, "nothing is stored")
}

func eachAttemptHasALedgerOfItsOwn(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	for range 2 {
		_, err := l.Append(t.Context(), Assessment, 1, toolResult("get_case", "1"))
		require.NoError(t, err)
	}
	e, err := l.Append(t.Context(), Assessment, 2, toolResult("get_case", "2"))
	require.NoError(t, err)
	require.Equal(t, first, e.ID)
	entries, err := l.Entries(t.Context(), Assessment, 2)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "2", string(entries[0].Output))
	entries, err = l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Len(t, entries, 2)
}

func theSubmissionIsTheEntryOfThatKind(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	s, err := l.Submission(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Nil(t, s)
	_, err = l.Append(t.Context(), Assessment, 1, toolResult("get_case", "{}"))
	require.NoError(t, err)
	s, err = l.Submission(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Nil(t, s, "a tool's result is no submission")

	want := ledger.Submission{
		Proposal: &proposal.Proposal{
			Outcome: "Fail", Message: "libbrotli1 1.0.9-2 is affected", Summary: "No fix is installed.",
			Claims: []proposal.Claim{{Text: "The image installs libbrotli1 1.0.9-2.", EvidenceIDs: []string{first}}},
		},
		InputHash: "sha256:" + strings.Repeat("0", 64), Repairs: 1,
		Usage: &ledger.Usage{Steps: 4, InputTokens: 1200, OutputTokens: 300}, Model: "model-a",
	}
	submit := func(s ledger.Submission) error {
		output, err := json.Marshal(s)
		require.NoError(t, err)
		_, err = l.Append(t.Context(), Assessment, 1, ledger.Entry{
			Kind: fleetv1alpha1.LedgerEntrySubmission, Tool: "submit_proposal", OK: true, Output: output, Time: at(5),
		})
		return err
	}
	require.NoError(t, submit(want))
	s, err = l.Submission(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Equal(t, &want, s)

	err = submit(ledger.Submission{NoVerdict: &proposal.NoVerdict{Message: "late"}})
	require.ErrorIs(t, err, ledger.ErrEnded)
	require.ErrorContains(t, err, "the run has ended")
	entries, err := l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	s, err = l.Submission(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Equal(t, &want, s)
}

// submission appends a Submission of no verdict to the run of attempt 1.
func submission(t *testing.T, l ledger.Ledger) {
	t.Helper()
	output, err := json.Marshal(ledger.Submission{NoVerdict: &proposal.NoVerdict{Message: "nothing settles it"}})
	require.NoError(t, err)
	_, err = l.Append(t.Context(), Assessment, 1, ledger.Entry{
		Kind: fleetv1alpha1.LedgerEntrySubmission, Tool: "submit_no_verdict", OK: true, Output: output, Time: at(5),
	})
	require.NoError(t, err)
}

// A run's last entry is its submission: a late call of its runner changes nothing.
func nothingIsAppendedAfterTheSubmission(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	submission(t, l)
	for _, kind := range []fleetv1alpha1.LedgerEntryKind{
		fleetv1alpha1.LedgerEntryToolResult, fleetv1alpha1.LedgerEntryEvidence, fleetv1alpha1.LedgerEntryContext,
	} {
		e := toolResult("search_evidence", "late")
		e.Kind = kind
		_, err := l.Append(t.Context(), Assessment, 1, e)
		require.ErrorIs(t, err, ledger.ErrEnded, kind)
	}
	entries, err := l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Len(t, entries, 1)
}

func anEntryWithoutATimeIsRefused(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	e := toolResult("get_case", "{}")
	e.Time = time.Time{}
	_, err := l.Append(t.Context(), Assessment, 1, e)
	require.ErrorIs(t, err, ledger.ErrNoTime)
	require.EqualError(t, err, ledger.ErrNoTime.Error())
	entries, err := l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Empty(t, entries, "nothing is stored")
}

// The hub API server keeps no record's name or data, times to the second and durations to the millisecond, and every
// ledger reads back as it does.
func anEntryReadsBackAsTheHubAPIServerKeepsIt(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	fine := time.Date(2026, 12, 1, 12, 0, 7, 123456789, time.FixedZone("east", 3600))
	given := ledger.Entry{
		Kind: fleetv1alpha1.LedgerEntryEvidence, Tool: queryEvidence, Arguments: json.RawMessage{}, OK: true,
		Duration: 1500 * time.Microsecond,
		Record: &evidence.Record{
			Name: "evidence-a", Type: sbom, Source: source,
			Subject:   image(),
			Resources: []fleetv1beta1.ObjectRef{}, Time: fine, Data: json.RawMessage(`{"packages":[]}`),
			StaleSince: ptr.To(fine.Add(time.Second)),
		},
		Output: []byte(`{"packages":[]}`), Time: fine,
	}
	got, err := l.Append(t.Context(), Assessment, 1, given)
	require.NoError(t, err)
	require.Equal(t, first, got.ID)

	whole := time.Date(2026, 12, 1, 11, 0, 7, 0, time.UTC)
	want := ledger.Entry{
		ID: first, Kind: fleetv1alpha1.LedgerEntryEvidence, Tool: queryEvidence, OK: true,
		Duration: time.Millisecond,
		Record: &evidence.Record{
			Type: sbom, Source: source,
			Subject: image(),
			Time:    whole, StaleSince: ptr.To(whole.Add(time.Second)),
		},
		Output: []byte(`{"packages":[]}`), Time: whole,
	}
	entries, err := l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Equal(t, []ledger.Entry{want}, entries)
}

// What a reader changes of what it read changes nothing in the ledger, nor does what a writer changes of what it gave.
func entriesShareNothingWithTheLedger(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	fixture := func() ledger.Entry {
		return ledger.Entry{
			Kind: fleetv1alpha1.LedgerEntryEvidence, Tool: queryEvidence, Arguments: json.RawMessage(`{"q":"a"}`),
			OK: true, Output: []byte("a"), Time: at(1),
			Record: &evidence.Record{
				Type: sbom, Source: source, Cluster: ptr.To("cluster-a"),
				Subject:   image(),
				Resources: []fleetv1beta1.ObjectRef{{Kind: "Deployment", Namespace: ptr.To("team-a"), Name: "shop"}},
				Time:      at(0), CoveragePercent: ptr.To[int32](95), StaleSince: ptr.To(at(1)),
			},
		}
	}
	given := fixture()
	_, err := l.Append(t.Context(), Assessment, 1, given)
	require.NoError(t, err)
	want := fixture()
	want.ID = first

	change := func(e *ledger.Entry) {
		e.Arguments[2] = 'x'
		e.Output[0] = 'x'
		*e.Record.Cluster = "cluster-b"
		e.Record.Resources[0].Name = "cart"
		*e.Record.Resources[0].Namespace = "team-b"
		*e.Record.Subject.Group = "apps"
		*e.Record.CoveragePercent = 1
		*e.Record.StaleSince = at(9)
	}
	change(&given)
	read, err := l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	change(&read[0])
	after, err := l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Equal(t, []ledger.Entry{want}, after)
}

// start returns the entry that begins a person's run.
func start() ledger.Entry {
	return ledger.Entry{
		Kind: fleetv1alpha1.LedgerEntryStart, Tool: "take_case", OK: true,
		Output: []byte(`{"person":"jane","client":"agent-a"}`), Time: at(1),
	}
}

func beginWritesTheFirstEntryOnce(t *testing.T, newLedger func() ledger.Ledger) {
	replicas := []ledger.Ledger{newLedger(), newLedger()}
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		begun []ledger.Entry
		taken int
	)
	for i := range 2 {
		wg.Go(func() {
			e, err := replicas[i].Begin(t.Context(), Assessment, 1, start())
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				begun = append(begun, e)
			case errors.Is(err, ledger.ErrTaken):
				taken++
			default:
				t.Errorf("Begin: %v", err)
			}
		})
	}
	wg.Wait()
	require.Len(t, begun, 1)
	require.Equal(t, 1, taken)
	require.Equal(t, first, begun[0].ID)
	entries, err := replicas[0].Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, fleetv1alpha1.LedgerEntryStart, entries[0].Kind)
}

func beginAfterAppendIsTaken(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	_, err := l.Append(t.Context(), Assessment, 1, toolResult("search_evidence", "a"))
	require.NoError(t, err)
	_, err = l.Begin(t.Context(), Assessment, 1, start())
	require.ErrorIs(t, err, ledger.ErrTaken)
	// Another attempt has a run of its own.
	_, err = l.Begin(t.Context(), Assessment, 2, start())
	require.NoError(t, err)
}

// appendAfterBeginFollowsTheStart: an entry appended after a Begin is ev-2, and Entries and the submission read the
// Start as the run's first entry.
func appendAfterBeginFollowsTheStart(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	_, err := l.Begin(t.Context(), Assessment, 1, start())
	require.NoError(t, err)
	appended, err := l.Append(t.Context(), Assessment, 1, toolResult("search_evidence", "a"))
	require.NoError(t, err)
	require.Equal(t, "ev-2", appended.ID)
	submitted, err := l.Append(t.Context(), Assessment, 1, ledger.Entry{Kind: fleetv1alpha1.LedgerEntrySubmission,
		Tool: "return_case", OK: true, Output: []byte(`{"returned":true}`), Time: at(2)})
	require.NoError(t, err)
	require.Equal(t, "ev-3", submitted.ID)

	entries, err := l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Len(t, entries, 3)
	require.Equal(t, "ev-1", entries[0].ID)
	require.Equal(t, fleetv1alpha1.LedgerEntryStart, entries[0].Kind)
	require.Equal(t, "ev-2", entries[1].ID)
	submission, err := l.Submission(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Equal(t, &ledger.Submission{Returned: true}, submission)
}

func beginRefusesWhatAppendRefuses(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	untimed := start()
	untimed.Time = time.Time{}
	_, err := l.Begin(t.Context(), Assessment, 1, untimed)
	require.ErrorIs(t, err, ledger.ErrNoTime)
	large := start()
	large.Output = []byte(strings.Repeat("a", ledger.MaxOutputBytes+1))
	_, err = l.Begin(t.Context(), Assessment, 1, large)
	require.ErrorIs(t, err, ledger.ErrTooLarge)
	// Neither took the run.
	_, err = l.Begin(t.Context(), Assessment, 1, start())
	require.NoError(t, err)
}

func beginTakesOnlyAStart(t *testing.T, newLedger func() ledger.Ledger) {
	l := newLedger()
	_, err := l.Begin(t.Context(), Assessment, 1, toolResult("get_case", "1"))
	require.ErrorIs(t, err, ledger.ErrNotStart)
	entries, err := l.Entries(t.Context(), Assessment, 1)
	require.NoError(t, err)
	require.Empty(t, entries)
}
