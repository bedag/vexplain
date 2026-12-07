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

package runner

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/bedag/vexplain/internal/llm"
)

// entryID is what an entry's ID looks like, such as ev-3.
var entryID = regexp.MustCompile(`^ev-[1-9][0-9]*$`)

// shownEntry is what a stub needs of an entry as a tool shows it: its ID, and the bytes of all that a tool may show.
type shownEntry struct {
	ID    string `json:"id"`
	Total int    `json:"total"`
}

// stubOf returns the one line that stands for a tool's result once it is compacted. A result that shows entries names
// each of them, and how to read it again. Any other names its tool: a search, a page of read_evidence and a failed
// call are no entries of their own, and the tool can be called again.
func stubOf(tool, text string, isError bool) string {
	if !isError && tool != toolSearchEvidence && tool != toolReadEvidence {
		shown := shownIn(text)
		stubs := make([]string, 0, len(shown))
		for _, e := range shown {
			stubs = append(stubs, fmt.Sprintf("[%s: %s, %d tokens in the ledger. Call read_evidence with id %s if "+
				"you need it.]", e.ID, tool, (e.Total+3)/4, e.ID))
		}
		if len(stubs) > 0 {
			return strings.Join(stubs, " ")
		}
	}
	return fmt.Sprintf("[A result of %s, left out to save room. Call %s again if you need it.]", tool, tool)
}

// shownIn returns the entries that a result shows: an entry itself, as a tool of an MCP server answers, or the finding
// and the records of get_case and query_evidence.
func shownIn(text string) []shownEntry {
	var result struct {
		shownEntry
		Finding *shownEntry  `json:"finding"`
		Records []shownEntry `json:"records"`
	}
	if json.Unmarshal([]byte(text), &result) != nil {
		return nil
	}
	all := []shownEntry{result.shownEntry}
	if result.Finding != nil {
		all = append(all, *result.Finding)
	}
	all = append(all, result.Records...)
	return slices.DeleteFunc(all, func(e shownEntry) bool { return !entryID.MatchString(e.ID) })
}

// compacted returns the messages with every tool result but the last keep replaced by its stub. The messages
// themselves stay as they are.
func compacted(c conversation, keep int) []llm.Message {
	out := slices.Clone(c.messages)
	kept := 0
	for i := range slices.Backward(out) {
		stub, replaceable := c.stubs[i]
		if !replaceable {
			continue
		}
		if kept < keep {
			kept++
			continue
		}
		out[i].Content = stub
	}
	return out
}
