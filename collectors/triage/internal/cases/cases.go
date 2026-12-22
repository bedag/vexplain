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

package cases

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/bedag/vexplain/sdk/collector"
)

// The states of a case, and the reasons of the conditions that give them.
const (
	StateDecided         = "Decided"
	StateAwaitingVerdict = "AwaitingVerdict"
	StateNoVerdict       = "NoVerdict"
	StateInvestigating   = "Investigating"
	StateSuperseded      = "Superseded"

	readyJudged = "Judged"
	readyQueued = "Queued"
	// readyWaitsForAPerson is the triage controller's Ready message of a queued case that waits for a person's agent.
	readyWaitsForAPerson = "Waits for a person's agent."
	statusTrue           = "True"

	inForceProposedFail    = "ProposedFail"
	inForceVerdict         = "Verdict"
	inForceAwaitingVerdict = "AwaitingVerdict"
	inForceNoProposal      = "NoProposal"
	inForceSuperseded      = "Superseded"

	keyPrefix     = "triage."
	keyDecidedBy  = "triage.decided-by"
	keyAssessment = "triage.assessment"
	keyState      = "triage.state"
	keyVerdict    = "triage.verdict"
	keyProposal   = "triage.proposal"
	keyReason     = "triage.reason"
	byAgent       = "Agent"
	byVerdict     = "Verdict"
	outcomeFail   = "Fail"

	messageInvestigating   = "the agent is investigating the case"
	messageWaitsForAPerson = "the case waits for a person's agent"
	messageSuperseded      = "the evidence changed since the agent judged the case"
)

// Case is one entry of data.cases.
type Case struct {
	Playbook   string            `json:"playbook"`
	FindingKey map[string]string `json:"findingKey,omitempty"`
	State      string            `json:"state"`
	Outcome    string            `json:"outcome"`
	Message    string            `json:"message"`
	Properties map[string]string `json:"properties"`
}

// Data is the record's data.
type Data struct {
	Cases []Case `json:"cases"` // [] when none, never null
}

// Of lists the cases about subject, sorted by playbook and then by the key's JSON. An Assessment counts only while
// the agent has judged it and it isn't being deleted; one in another state of its run is a case under investigation,
// and nothing of it counts.
func Of(assessments []Assessment, subject collector.Ref) Data {
	out := Data{Cases: []Case{}}
	for _, a := range assessments {
		if a.Deleting || a.Subject != subject {
			continue
		}
		if c, ok := caseOf(a); ok {
			out.Cases = append(out.Cases, c)
		}
	}
	slices.SortStableFunc(out.Cases, func(x, y Case) int {
		return cmp.Or(cmp.Compare(x.Playbook, y.Playbook), cmp.Compare(keyJSON(x), keyJSON(y)),
			cmp.Compare(x.Properties[keyAssessment], y.Properties[keyAssessment]))
	})
	return out
}

// keyJSON sorts a map's keys while it marshals, which makes the order of the cases the same on every build.
func keyJSON(c Case) string {
	b, _ := json.Marshal(c.FindingKey)
	return string(b)
}

func caseOf(a Assessment) (Case, bool) {
	c := Case{Playbook: a.Playbook, FindingKey: a.FindingKey, Properties: map[string]string{}}
	// A decision's own triage.* keys, in any case, are dropped, so that every triage.* key of a case is the collector's:
	// a proposal's triage.verdict, or Triage.verdict, would otherwise show beside the agent's fail.
	set := func(state, outcome, message string, from map[string]string, own map[string]string) Case {
		c.State, c.Outcome, c.Message = state, outcome, message
		for k, v := range from {
			if !strings.HasPrefix(strings.ToLower(k), keyPrefix) {
				c.Properties[k] = v
			}
		}
		maps.Copy(c.Properties, own)
		c.Properties[keyState] = state
		c.Properties[keyAssessment] = a.Name
		return c
	}
	proposal := func() map[string]string {
		if a.Proposal == nil {
			return nil
		}
		return map[string]string{keyProposal: a.Proposal.Outcome}
	}

	if a.Ready == readyQueued && a.ReadyMessage == readyWaitsForAPerson {
		return set(StateInvestigating, "", messageWaitsForAPerson, nil, nil), true
	}
	if a.Ready != readyJudged {
		return set(StateInvestigating, "", messageInvestigating, nil, nil), true
	}
	switch a.InForce.Reason {
	case inForceProposedFail:
		if a.Proposal == nil {
			return Case{}, false
		}
		return set(StateDecided, outcomeFail, a.Proposal.Message, a.Proposal.Properties,
			map[string]string{keyDecidedBy: byAgent}), true
	case inForceVerdict:
		// The only case that can pass needs InForce True too: the collector's image can be of another version than the
		// operator's, so the reason alone isn't taken for a decision that counts.
		if a.Verdict == nil || a.InForce.Status != statusTrue {
			return Case{}, false
		}
		own := proposal()
		if own == nil {
			own = map[string]string{}
		}
		own[keyDecidedBy] = byVerdict
		own[keyVerdict] = a.Verdict.Name
		return set(StateDecided, a.Verdict.Outcome, a.Verdict.Message, a.Verdict.Properties, own), true
	case inForceAwaitingVerdict:
		if a.Proposal == nil {
			return Case{}, false
		}
		return set(StateAwaitingVerdict, "", a.Proposal.Message, nil, proposal()), true
	case inForceNoProposal:
		if a.NoVerdict == nil {
			return Case{}, false
		}
		return set(StateNoVerdict, "", a.NoVerdict.Message, nil,
			map[string]string{keyReason: a.NoVerdict.Reason}), true
	case inForceSuperseded:
		return set(StateSuperseded, "", messageSuperseded, nil, proposal()), true
	}
	// Judged, but the controller hasn't written what counts yet: nothing to show.
	return Case{}, false
}
