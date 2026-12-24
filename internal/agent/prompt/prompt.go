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

// Package prompt holds what the agent is told in every case. The contract is vexplain's: the task, the tools, the
// rules of evidence and how a run ends, which the runner and the check of a proposal depend on, without a word of any
// use case. A playbook's instructions follow it, then the profile's, for which the guidance shipped here stands in
// when a profile sets none, and the note of the case's Investigation comes last.
package prompt

import (
	_ "embed"
	"slices"
	"strings"
)

// ContractVersion is the version of the contract. A change of core.md needs a new version.
const ContractVersion = "v10"

// StepMaxTokens is the most that the model may answer in one step of a case: the max_tokens of each request with
// tools.
const StepMaxTokens = 4096

var (
	//go:embed core.md
	contract string
	//go:embed guidance.md
	guidance string
)

// Contract returns the contract that holds for every case, without a word of any use case.
func Contract() string { return contract }

// Guidance returns the instructions that the operator ships, which a profile without instructions of its own uses.
func Guidance() string { return guidance }

// InvestigationGuidanceMaxBytes is the most that an investigation's guidance holds, in UTF-8 bytes, as its schema allows.
const InvestigationGuidanceMaxBytes = 4096

// ContextHeading heads the profile's instructions and the Investigation's note in the system prompt.
const ContextHeading = "# Context: it says where to look, and is never proof"

// System returns the system prompt of a case from the four parts of its instructions, as get_case gives them: the
// contract, the playbook's instructions, and under ContextHeading the profile's instructions and the Investigation's
// note. A profile and an Investigation direct where the agent looks, and a proposal can't rest on them. An empty part
// adds nothing.
func System(contract, playbook, profile, investigation string) string {
	parts := slices.DeleteFunc([]string{contract, playbook}, isEmpty)
	if context := slices.DeleteFunc([]string{profile, investigation}, isEmpty); len(context) > 0 {
		parts = append(parts, ContextHeading+"\n\n"+strings.Join(context, "\n\n"))
	}
	return strings.Join(parts, "\n\n")
}

func isEmpty(s string) bool { return strings.TrimSpace(s) == "" }

// EstimateTokens estimates the tokens of text as its bytes / 4, rounded up. Every cap of the agent counts tokens this
// way, since the operator doesn't know the endpoint's tokenizer, and a byte count needs none. Rounding up keeps the
// estimate on the side of a worst case.
func EstimateTokens(text string) int { return (len(text) + 3) / 4 }
