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
	"fmt"
	"time"
	"unicode/utf8"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// StartStands is how long a Start stands: one that the triage controller didn't hand out within it counts for
// nothing, to the controller and to vexplain-mcp alike.
const StartStands = time.Minute

// MaxPersonChars is the longest name of a person that a Start can name: the most that an Assessment's takenBy takes.
const MaxPersonChars = 253

// PersonOf returns the person that the Start e names, "" for any other entry, or one whose name takenBy can't take.
func PersonOf(e Entry) string {
	var start struct {
		Person string `json:"person"`
	}
	if e.Kind != fleetv1alpha1.LedgerEntryStart || !e.OK || json.Unmarshal(e.Output, &start) != nil ||
		utf8.RuneCountInString(start.Person) > MaxPersonChars {
		return ""
	}
	return start.Person
}

// Starts reads the runs of the assessment after the attempt, up to the first that holds nothing, and returns that
// one, free, the next run that a Start may begin, and the attempt and the person of the latest Start among them that
// is younger than StartStands at now, 0 and "" when there is none.
//
// shortcut: it lists every run up to the first empty one, stale Starts included; keep the young Starts in memory when
// the queues of people's profiles show in the hub API server's load.
func Starts(ctx context.Context, l Ledger, assessment string, after int32, now time.Time) (
	free, attempt int32, person string, err error) {
	for n := after + 1; ; n++ {
		entries, err := l.Entries(ctx, assessment, n)
		if err != nil {
			return 0, 0, "", fmt.Errorf("read the ledger of attempt %d of %s: %w", n, assessment, err)
		}
		if len(entries) == 0 {
			return n, attempt, person, nil
		}
		if who := PersonOf(entries[0]); who != "" && entries[0].Time.After(now.Add(-StartStands)) {
			attempt, person = n, who
		}
	}
}
