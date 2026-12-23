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

package mcpserver

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
)

func TestAnAnswerStopsAtWholeRows(t *testing.T) {
	rows := make([]string, 300)
	for i := range rows {
		rows[i] = strings.Repeat("x", 200)
	}
	const around = 1000
	kept, left := fit(rows, around)
	// Each row is 202 bytes of JSON and a comma: the most that fit beside around.
	want := (maxAnswerChars - around) / 203
	require.Len(t, kept, want)
	require.Equal(t, len(rows)-want, left)
	raw, err := json.Marshal(kept)
	require.NoError(t, err)
	require.LessOrEqual(t, len(raw)+around, maxAnswerChars)

	kept, left = fit([]string{strings.Repeat("x", 50000)}, around)
	require.Empty(t, kept)
	require.Equal(t, 1, left)
}

func TestTextOfOthersIsQuoted(t *testing.T) {
	const invisible = "a\u200bb\u202ec\ue000d"
	require.Equal(t, quoted{Quoted: "abcd"}, quote(invisible))

	// A record's data keeps its JSON, with the same characters out of every string, keys and numbers as they are.
	data := json.RawMessage(`{"` + invisible + `":["` + invisible + `",12345678901234567890,true]}`)
	got, err := json.Marshal(quote(data))
	require.NoError(t, err)
	require.JSONEq(t, `{"quoted":{"abcd":["abcd",12345678901234567890,true]}}`, string(got))
}

func TestTwoKeysThatBecomeOneKeepTheFirst(t *testing.T) {
	// "a" sorts before "a" with a zero-width space, which is stripped to "a".
	for range 20 {
		got := stripped(map[string]any{"a\u200b": "second", "a": "first"})
		require.Equal(t, map[string]any{"a": "first"}, got)
	}
}

func TestAnAssessmentViewPastAnAnswerGivesUpItsProperties(t *testing.T) {
	props := map[string]string{}
	for i := range 3000 {
		props[strings.Repeat("k", 20)+string(rune('a'+i%26))+strings.Repeat("v", i%7)+json2(i)] = strings.Repeat("v", 20)
	}
	a := triagev1alpha1.Assessment{}
	a.Status.Proposal = &triagev1alpha1.Proposal{Message: "m", Properties: props}
	view, err := assessmentView(a)
	require.NoError(t, err)
	raw, err := json.Marshal(view)
	require.NoError(t, err)
	require.LessOrEqual(t, len(raw), maxAnswerChars)
	require.Contains(t, string(raw), `"propertiesLeft":3000`)
}

// json2 returns i as text.
func json2(i int) string { raw, _ := json.Marshal(i); return string(raw) }
