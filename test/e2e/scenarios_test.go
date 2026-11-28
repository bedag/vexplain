//go:build e2e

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

package e2e

import (
	"fmt"

	. "github.com/onsi/ginkgo/v2"
)

// The scenarios of section 9 of docs/design/data-plane.md, worded as there. Each is skipped until the phase that
// it names writes its spec and removes it from this list: phase 4 brings the rules' scenarios and phase 5 the reports'.
// Phase 5 runs "a namespace's users read only their own namespace's reports" on the reports that the hub writes, where
// phase 2's spec of the API servers reads hand-written ones.
var scenarios = []struct {
	phase int
	name  string
}{
	{4, "a rule that fails while it runs shows error, and no later rule settles the finding"},
	{4, "a mitigation in one workload passes there and fails in the other workload of the same image"},
	{4, "in the role review, a read-only role passes, a platform default is skipped and a broad role stays open"},
	{4, "a priority changes which rule decides"},
	{5, "the workloads of an image that can't be scanned show error, never pass"},
	{5, "an image scanned only in part, with no findings, reads as partly checked"},
	{5, "with the hub stopped, owners still read their reports"},
	{5, "a spoke whose store is wiped gets its reports back"},
	{5, "a namespace's users read only their own namespace's reports"},
}

var _ = Describe("Scenarios of the design", func() {
	for _, s := range scenarios {
		It(s.name, func() {
			Skip(fmt.Sprintf("phase %d turns this scenario on", s.phase))
		})
	}
})
