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

// Package playbook holds a playbook's semantics: it compiles a Playbook with its Rules into a plan, which the engine runs
// once per subject. It knows no Kubernetes client: the platform's kinds, the collectors' types, the places of the fleet
// and the records reach it through its interfaces, so that its semantics are tested without any server.
package playbook

import (
	"slices"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// writeUrgency writes the urgency into the properties, whatever a rule set for its keys. Only a finding that needs
// action names the rule that rated it and the evidence that was missing: an outage of one collector changes both on
// nearly every finding of its cluster, and each change is a write.
func (v *Verdict) writeUrgency() {
	u := v.urgency
	if !fleetv1alpha1.NeedsAction(v.Outcome, string(u.step)) {
		u.rule, u.missing = "", ""
	}
	for key, value := range map[string]string{
		fleetv1alpha1.PropertyUrgency: string(u.step), fleetv1alpha1.PropertyUrgencyRule: u.rule,
		fleetv1alpha1.PropertyUrgencyMissingEvidence: u.missing,
	} {
		delete(v.Properties, key)
		if value != "" {
			v.Properties = addNew(v.Properties, map[string]string{key: value})
		}
	}
}

// urgency is how soon somebody has to act on a finding; the zero one: no rule said.
type urgency struct {
	step    configv1alpha1.RuleUrgency
	rule    string // the rule that gave it
	missing string // the type of evidence that a rule before it lacked, with which that rule could have given another
}

// rate takes what rule s gives, unless a rule before it gave an urgency. A pass or a skip gives none, since there is
// nothing to act on.
func (u *urgency) rate(s step, r result) {
	switch {
	case !s.rates || u.step != "":
	case r.held && r.urgency != "" && (r.outcome == "" || caution(r.outcome) > 0):
		u.step, u.rule = r.urgency, s.name
	case !r.held && r.lacking != (lack{}) && u.missing == "":
		u.missing = r.lacking.evidenceType
	}
}

// urgencies lists the steps from the most urgent, and last none.
var urgencies = []configv1alpha1.RuleUrgency{
	configv1alpha1.RuleUrgencyImmediate, configv1alpha1.RuleUrgencyOutOfCycle, configv1alpha1.RuleUrgencyScheduled,
	configv1alpha1.RuleUrgencyDefer, "",
}

// or returns the more urgent of u and other, u on a tie.
func (u urgency) or(other urgency) urgency {
	if other.step != u.step && moreUrgent(u.step, other.step) == other.step {
		return other
	}
	return u
}

// moreUrgent returns the more urgent of two steps.
func moreUrgent(a, b configv1alpha1.RuleUrgency) configv1alpha1.RuleUrgency {
	return urgencies[min(slices.Index(urgencies, a), slices.Index(urgencies, b))]
}
