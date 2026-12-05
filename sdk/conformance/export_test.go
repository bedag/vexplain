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

package conformance

import "time"

// RunWithin is RunWith with shorter limits, so that a test of a collector that never ends its initial events, or
// has a Fire that never answers, fails in seconds and not in a minute.
func RunWithin(r Reporter, target Target, initial, fire, invoke time.Duration) {
	lim := defaultLimits
	lim.initial, lim.fire, lim.invoke = initial, fire, invoke
	// A pod that the collector never lists fails the presence check within a second.
	lim.presence = time.Second
	run(r, target, lim)
}

// RunWithinPresence is RunWithin with a longer wait of the presence check for what a slow collector hasn't seen yet.
func RunWithinPresence(r Reporter, target Target, initial, presence time.Duration) {
	lim := defaultLimits
	lim.initial, lim.presence = initial, presence
	run(r, target, lim)
}
