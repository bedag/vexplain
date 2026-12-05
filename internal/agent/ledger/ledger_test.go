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

package ledger_test

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/ledger/ledgertest"
)

const queryEvidence = "query_evidence"

func TestTheMemoryLedger(t *testing.T) {
	ledgertest.Run(t, func(*testing.T) func() ledger.Ledger {
		l := ledger.NewMemory()
		return func() ledger.Ledger { return l }
	})
}

func TestSameComparesArgumentsAsJSON(t *testing.T) {
	entries := []ledger.Entry{
		{ID: "ev-1", Tool: queryEvidence, Arguments: json.RawMessage(`{"a":1,"b":2}`)},
		{ID: "ev-2", Tool: queryEvidence, Arguments: json.RawMessage(`{"a":1,"b":2}`), OK: true},
		{ID: "ev-3", Tool: queryEvidence, Arguments: json.RawMessage(`{"a":1,"b":2}`), OK: true},
		{ID: "ev-4", Tool: "search_evidence", Arguments: json.RawMessage(`{"a":3}`), Error: "refused"},
	}
	e, ok := ledger.Same(entries, queryEvidence, json.RawMessage(`{ "b": 2, "a": 1 }`))
	require.True(t, ok)
	require.Equal(t, "ev-2", e.ID, "the earliest that succeeded")

	for name, tc := range map[string]struct {
		tool, arguments string
	}{
		"a failed earlier entry": {"search_evidence", `{"a":3}`},
		"another tool":           {"read_evidence", `{"a":1,"b":2}`},
		"other arguments":        {queryEvidence, `{"a":1,"b":3}`},
		"a number of another form, which may be another number": {queryEvidence, `{"a":1.0,"b":2}`},
	} {
		_, ok := ledger.Same(entries, tc.tool, json.RawMessage(tc.arguments))
		require.False(t, ok, name)
	}
}

func TestAnExcerptNeverCutsARune(t *testing.T) {
	text := strings.Repeat("aé€😀", 50) // runes of 1, 2, 3 and 4 bytes, and no line
	e := ledger.Entry{Output: []byte(text)}
	for maxBytes := 4; maxBytes <= 12; maxBytes++ {
		var paged []byte
		for offset := 0; offset < len(text); {
			shown, total := ledger.Excerpt(e, offset, maxBytes)
			require.Equal(t, len(text), total)
			require.NotEmpty(t, shown)
			require.LessOrEqual(t, len(shown), maxBytes)
			require.True(t, utf8.Valid(shown), "%q at %d of %d bytes", shown, offset, maxBytes)
			paged = append(paged, shown...)
			offset += len(shown)
		}
		require.Equal(t, text, string(paged))
	}

	shown, _ := ledger.Excerpt(ledger.Entry{Output: []byte("😀")}, 0, 3)
	require.Empty(t, shown, "a rune larger than the excerpt isn't cut")

	lines := ledger.Entry{Output: []byte("line one\nline two\n")}
	shown, total := ledger.Excerpt(lines, 0, 12)
	require.Equal(t, "line one\n", string(shown), "an excerpt ends at a line where one fits")
	require.Equal(t, 18, total)
	shown, _ = ledger.Excerpt(lines, 9, 100)
	require.Equal(t, "line two\n", string(shown))
	shown, _ = ledger.Excerpt(lines, 18, 100)
	require.Empty(t, shown, "nothing past the end")
}
