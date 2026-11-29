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

package config

import (
	"unicode/utf8"

	"github.com/bedag/vexplain/internal/text"
)

// What the controllers write in conditions and events: those of this package, and the hub's, which cut their messages
// with Truncate and CutChars.
const (
	// eventActionReconcile is the action of the Warning events that the controllers record: what
	// the controller was doing when it found the object failing.
	eventActionReconcile = "Reconcile"
	// maxMessageBytes is the longest condition message, and event note, that the controllers
	// write, but for a Playbook's condition message, which CutChars cuts. The events API takes a
	// note of 1 kB at most, and an error is text that no schema bounds.
	maxMessageBytes = 1024
	// maxMessageChars is the most characters of a Playbook's condition message: the engine cuts
	// the results of a playbook that isn't Ready, which repeat the message, to as many.
	maxMessageChars = 1024
)

// CutChars shortens s to at most maxMessageChars characters, and ends the text with "..." when it
// cuts, as the engine cuts the message of a Result.
func CutChars(s string) string {
	if utf8.RuneCountInString(s) <= maxMessageChars {
		return s
	}
	return text.CutChars(s, maxMessageChars-3) + "..."
}

// Truncate shortens s to at most maxMessageBytes. It cuts between characters, and ends the text
// with "..." when it cuts.
func Truncate(s string) string {
	if len(s) <= maxMessageBytes {
		return s
	}
	const ellipsis = "..."
	cut := maxMessageBytes - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + ellipsis
}
