package cases

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"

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

	inForceProposedFail    = "ProposedFail"
	inForceVerdict         = "Verdict"
	inForceAwaitingVerdict = "AwaitingVerdict"
	inForceNoProposal      = "NoProposal"
	inForceSuperseded      = "Superseded"

	keyDecidedBy  = "triage.decided-by"
	keyAssessment = "triage.assessment"
	keyState      = "triage.state"
	byAgent       = "Agent"
	byVerdict     = "Verdict"
	outcomeFail   = "Fail"

	messageInvestigating = "the agent is investigating the case"
	messageSuperseded    = "the evidence changed since the agent judged the case"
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
	// The collector's keys go in last, so that no decision's property can replace one.
	set := func(state, outcome, message string, from map[string]string, own map[string]string) Case {
		c.State, c.Outcome, c.Message = state, outcome, message
		maps.Copy(c.Properties, from)
		maps.Copy(c.Properties, own)
		c.Properties[keyState] = state
		c.Properties[keyAssessment] = a.Name
		return c
	}
	proposal := func() map[string]string {
		if a.Proposal == nil {
			return nil
		}
		return map[string]string{"triage.proposal": a.Proposal.Outcome}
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
		if a.Verdict == nil {
			return Case{}, false
		}
		own := proposal()
		if own == nil {
			own = map[string]string{}
		}
		own[keyDecidedBy] = byVerdict
		own["triage.verdict"] = a.Verdict.Name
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
			map[string]string{"triage.reason": a.NoVerdict.Reason}), true
	case inForceSuperseded:
		return set(StateSuperseded, "", messageSuperseded, nil, proposal()), true
	}
	// Judged, but the controller hasn't written what counts yet: nothing to show.
	return Case{}, false
}
