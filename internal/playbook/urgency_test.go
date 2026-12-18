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

package playbook_test

import (
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
)

// The steps, as a rule's CEL and a result hold them.
const (
	immediate  = string(configv1alpha1.RuleUrgencyImmediate)
	outOfCycle = string(configv1alpha1.RuleUrgencyOutOfCycle)
	scheduled  = string(configv1alpha1.RuleUrgencyScheduled)
)

// The names of the Rules of the entries test.
const (
	fixRule    = "fix"
	ratingRule = "rating"
)

// The names of the Rules that rating adds: notes that give an urgency.
const (
	now1 = "rates-immediate"
	soon = "rates-out-of-cycle"
	wait = "rates-scheduled"
	mute = "rates-nothing"
	off  = "rates-when-false"
	sees = "rates-by-attest"
)

// rates is a note over inputs that gives the urgency, a CEL expression, when condition holds.
func rates(urgency, condition string, inputs ...configv1alpha1.RuleInput) *configv1alpha1.Rule {
	return &configv1alpha1.Rule{Spec: configv1alpha1.RuleSpec{
		Inputs: inputs, Condition: condition, UrgencyExpression: &urgency,
	}}
}

// rated is the role review with the rules named, in order, of testRules and of the notes that give an urgency.
func rated(names ...string) fixtures {
	f := review(names...)
	maps.Copy(f.rules, map[string]*configv1alpha1.Rule{
		now1: rates("'Immediate'", "true"),
		soon: rates("'OutOfCycle'", "true"),
		wait: rates("'Scheduled'", "true"),
		mute: rates("''", "true"),
		off:  rates("'Immediate'", "false"),
		sees: rates("'Scheduled'", "attest.verdict == 'good'", attestInput),
	})
	return f
}

// urgencyOf are the properties of v that say how soon to act.
func urgencyOf(v playbook.Verdict) map[string]string {
	out := map[string]string{}
	for _, key := range []string{fleetv1alpha1.PropertyUrgency, fleetv1alpha1.PropertyUrgencyRule,
		fleetv1alpha1.PropertyUrgencyMissingEvidence} {
		if value, ok := v.Properties[key]; ok {
			out[key] = value
		}
	}
	return out
}

// by are the properties of a finding that needs action: its step and the rule that gave it.
func by(step, rule string) map[string]string {
	return map[string]string{fleetv1alpha1.PropertyUrgency: step, fleetv1alpha1.PropertyUrgencyRule: rule}
}

// assumed are by's, with the evidence that a rule before rule lacked.
func assumed(step, rule, evidenceType string) map[string]string {
	out := by(step, rule)
	out[fleetv1alpha1.PropertyUrgencyMissingEvidence] = evidenceType
	return out
}

// only is the step of a finding that can wait, or that is a pass or a skip.
func only(step string) map[string]string {
	return map[string]string{fleetv1alpha1.PropertyUrgency: step}
}

func TestTheFirstRuleThatGivesAnUrgencyDecides(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rules []string
		first string // the rule with a priority, if any
		want  map[string]string
	}{
		{"a later one changes nothing, however urgent", []string{soon, now1}, "", by(outOfCycle, soon)},
		{"a priority goes before the list", []string{soon, now1}, now1, by(immediate, now1)},
		{"'' leaves it to the next", []string{mute, soon}, "", by(outOfCycle, soon)},
		{"so does a condition that doesn't hold", []string{off, soon}, "", by(outOfCycle, soon)},
		{"no rule gives one", []string{mute, off}, "", map[string]string{}},
		{"a step that can wait names no rule", []string{wait, now1}, "", only(scheduled)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := rated(append([]string{knownExploited}, tc.rules...)...)
			for i, entry := range f.pb.Spec.Rules {
				if entry.Rule == tc.first {
					f.pb.Spec.Rules[i].Priority = ptr.To[int32](10)
				}
			}
			got := f.verdict(t, viewerEvidence(t), viewer)
			require.Equal(t, warn, got.Outcome)
			require.Equal(t, tc.want, urgencyOf(got))
		})
	}
}

// A rule that settles a finding can say how soon to act on it. One that passes or skips it says nothing, since there is
// nothing to act on, also where its pass is held open. A note's urgency stays on a pass, which the label leaves out.
func TestARuleThatSettlesGivesItsUrgencyUnlessItPasses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rules   []string
		settles string // the rule that gets the urgency Immediate
		outcome fleetv1alpha1.Outcome
		want    map[string]string
	}{
		{"a fail", []string{readsSecrets, soon}, readsSecrets, fail, by(immediate, readsSecrets)},
		{"a guard", []string{knownExploited, soon}, knownExploited, warn, by(immediate, knownExploited)},
		{"a pass", []string{playbooktest.ReadOnly, soon}, playbooktest.ReadOnly, pass, only(outOfCycle)},
		{"a skip, and no note", []string{outOfScope}, outOfScope, skip, map[string]string{}},
		{"a pass held open", []string{attestedBad, playbooktest.ReadOnly, soon}, playbooktest.ReadOnly, warn,
			by(outOfCycle, soon)},
		// A pass that can't run could have given no urgency, so nothing is assumed for lack of its evidence.
		{"a pass that can't run", []string{attested, knownExploited, soon}, attested, warn, by(outOfCycle, soon)},
		{"a constant outcome after the first is skipped", []string{knownExploited, readsSecrets, soon}, readsSecrets, warn,
			by(outOfCycle, soon)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := rated(tc.rules...)
			f.rules[tc.settles].Spec.UrgencyExpression = ptr.To("'Immediate'")
			got := f.verdict(t, viewerEvidence(t), viewer)
			require.Equal(t, tc.outcome, got.Outcome)
			require.Equal(t, tc.want, urgencyOf(got))
		})
	}
}

// The triage rule's outcome reads evidence, so it runs after a finding is settled too: its outcome then counts for
// nothing, and so does its urgency, unless it is a note for that finding.
func TestAnOutcomeThatComesTooLateGivesNoUrgency(t *testing.T) {
	f := rated(knownExploited, fromVerdict, soon)
	f.rules[fromVerdict].Spec.UrgencyExpression = ptr.To("'Immediate'")
	require.Equal(t, by(outOfCycle, soon), urgencyOf(f.verdict(t, verdictEvidence(t, "Fail"), viewer)))
	require.Equal(t, by(immediate, fromVerdict), urgencyOf(f.verdict(t, verdictEvidence(t, ""), viewer)))
}

// So does the pass of a person's Verdict, which comes from evidence: only the note behind it rates the finding.
func TestAPassFromEvidenceGivesNoUrgency(t *testing.T) {
	f := rated(fromVerdict, soon)
	f.rules[fromVerdict].Spec.UrgencyExpression = ptr.To("'Immediate'")
	got := f.verdict(t, verdictEvidence(t, "Pass"), viewer)
	require.Equal(t, pass, got.Outcome)
	require.Equal(t, only(outOfCycle), urgencyOf(got))
	require.Equal(t, by(immediate, fromVerdict), urgencyOf(f.verdict(t, verdictEvidence(t, "Fail"), viewer)))
}

// A rule that fails makes the finding an error, as before, and the rules go on without it for the urgency alone.
func TestARuleThatFailsHidesNoUrgency(t *testing.T) {
	const brokenRating = "broken-rating"
	for _, tc := range []struct {
		name  string
		rules []string
		rule  string // that the error names: the first that failed
		want  map[string]string
	}{
		{"before the urgency rule", []string{broken, now1}, broken, by(immediate, now1)},
		{"after it", []string{now1, broken}, broken, by(immediate, now1)},
		{"a site's own urgency rule in front", []string{brokenRating, now1}, brokenRating, by(immediate, now1)},
		{"the last urgency rule", []string{broken, brokenRating}, broken, map[string]string{}},
		// Without the broken rule, the pass settles the finding, and the later fail is skipped as ever.
		{"a fail that a pass keeps from running", []string{broken, playbooktest.ReadOnly, readsSecrets, soon}, broken,
			by(outOfCycle, soon)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := rated(tc.rules...)
			f.rules[brokenRating] = rates("role.noSuchField", "true", grantsInput)
			f.rules[readsSecrets].Spec.UrgencyExpression = ptr.To("'Immediate'")
			got := f.verdict(t, viewerEvidence(t), viewer)
			require.Equal(t, failure, got.Outcome)
			require.Equal(t, tc.rule, got.Rule)
			require.Equal(t, tc.want, urgencyOf(got))
		})
	}
	t.Run("the error keeps the properties of the notes before it alone", func(t *testing.T) {
		got := rated(urgent, broken, calm, now1).verdict(t, viewerEvidence(t), viewer)
		want := by(immediate, now1)
		want[mood] = high
		require.Equal(t, want, got.Properties)
	})
	t.Run("an urgency that is no step", func(t *testing.T) {
		f := rated(brokenRating, now1)
		f.rules[brokenRating] = rates("role.verdict", "true", grantsInput)
		got := f.verdict(t, verdictEvidence(t, "immediate"), viewer)
		require.Equal(t, failure, got.Outcome)
		require.Contains(t, got.Message, `spec.urgencyExpression: gives "immediate"`)
		require.Equal(t, by(immediate, now1), urgencyOf(got))
	})
}

// A result that needs action says when its urgency is only assumed, for each resource by itself.
func TestAnUrgencyNamesTheEvidenceThatARuleBeforeItLacked(t *testing.T) {
	f := rated(knownExploited, sees, now1)
	f.catalog.SetMaxAge(playbooktest.Attest, time.Hour)
	ev := viewerEvidence(t)
	require.Equal(t, assumed(immediate, now1, playbooktest.Attest), urgencyOf(f.verdict(t, ev, viewer)), "no record")

	attestation := record(t, viewer, "attest", `{"verdict": "good"}`)
	ev.Set(playbooktest.Attest, attestation)
	require.Equal(t, only(scheduled), urgencyOf(f.verdict(t, ev, viewer)), "a record")

	attestation.Time = now.Add(-2 * time.Hour)
	ev.Set(playbooktest.Attest, attestation)
	require.Equal(t, assumed(immediate, now1, playbooktest.Attest), urgencyOf(f.verdict(t, ev, viewer)), "a stale record")

	attestation = record(t, viewer, "attest", `{"verdict": "bad"}`)
	ev.Set(playbooktest.Attest, attestation)
	require.Equal(t, by(immediate, now1), urgencyOf(f.verdict(t, ev, viewer)), "the rule ran, and left it to the next")

	f = rated(knownExploited, sees, wait)
	require.Equal(t, only(scheduled), urgencyOf(f.verdict(t, viewerEvidence(t), viewer)), "a step that can wait")
}

// The keys are the engine's: evidence that a rule hands on, such as an agent's proposal, never sets them.
func TestNoRuleSetsTheUrgencyAsAProperty(t *testing.T) {
	own := propertiesOf(property(fleetv1alpha1.PropertyUrgency, "'Scheduled'"),
		property(fleetv1alpha1.PropertyUrgencyRule, "'mine'"), property(fleetv1alpha1.PropertyUrgencyMissingEvidence, "'mine'"),
		property(team, "'a'"))
	f := rated(fromVerdict, now1)
	f.rules[fromVerdict].Spec.PropertiesExpression = own
	got := f.verdict(t, verdictEvidence(t, "Fail"), viewer)
	want := by(immediate, now1)
	want[team] = "a"
	require.Equal(t, want, got.Properties)

	f = rated(fromVerdict)
	f.rules[fromVerdict].Spec.PropertiesExpression = own
	require.Equal(t, map[string]string{team: "a"}, f.verdict(t, verdictEvidence(t, "Fail"), viewer).Properties)
}

// A finding that two records deliver keeps the more urgent step, whichever outcome stands: here the record that doesn't
// know of the exploitation fails, and the one that does holds the finding open.
func TestTheMostUrgentOfAFindingsEntriesStands(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	f := cves()
	f.catalog.SetMaxAge(playbooktest.VulnerablePackages, time.Hour)
	f.rules = map[string]*configv1alpha1.Rule{
		"guard":    ruleOf(configv1alpha1.RuleOutcomeWarn, "finding.exploited", "'exploited'"),
		fixRule:    ruleOf(configv1alpha1.RuleOutcomeFail, "true", "'a fix exists'"),
		ratingRule: rates("finding.exploited ? 'Immediate' : 'Scheduled'", "true"),
	}
	f.pb.Spec.Rules = entries([]string{"guard", fixRule, ratingRule})
	saying := func(exploited bool) string {
		return fmt.Sprintf(`{"vulnerabilityID": %q, "packageID": %q, "exploited": %t}`, cve1, pkgA, exploited)
	}
	for _, knows := range []string{"a", "b"} {
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.VulnerablePackages,
			findingsOf(t, "a", ptr.To[int32](100), vulnerabilities(saying(knows == "a"))),
			findingsOf(t, "b", ptr.To[int32](100), vulnerabilities(saying(knows == "b"))))
		got := f.judge(t, ev, image, shop).Verdicts
		require.Len(t, got, 2)
		require.Equal(t, fail, got[1].Outcome)
		require.Equal(t, by(immediate, ratingRule), urgencyOf(got[1]), "known from %s", knows)
		require.Empty(t, urgencyOf(got[0]), "the subject's own result")
	}

	// A pass that only a stale record lists is held open, and the notes' urgency stays with it.
	f.rules[fixRule] = ruleOf(configv1alpha1.RuleOutcomePass, "true", "'fixed'")
	f.pb.Spec.Rules = entries([]string{fixRule, ratingRule})
	stale := findingsOf(t, "a", ptr.To[int32](100), vulnerabilities(saying(true)))
	stale.Time = now.Add(-2 * time.Hour)
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.VulnerablePackages, stale)
	got := f.judge(t, ev, image, shop).Verdicts[1]
	require.Equal(t, warn, got.Outcome)
	require.Equal(t, missing(playbooktest.VulnerablePackages, by(immediate, ratingRule)), got.Properties)
}

// The engine's properties count into a result's 512, and the error of one that has more keeps them, so that an urgent
// finding stays on the list.
func TestAFindingWithTooManyPropertiesKeepsItsUrgency(t *testing.T) {
	f := rated(playbooktest.ReadOnly, now1)
	noted := func(keys int) {
		for i := 0; keys > 0; i++ {
			list := make([]string, min(keys, 32))
			for k := range list {
				list[k] = property(fmt.Sprintf("note%d.key%d", i, k), "'x'")
			}
			keys -= len(list)
			name := fmt.Sprintf("note-%d", i)
			f.rules[name] = noteOf(nil, "true", list...)
			f.pb.Spec.Rules = append(f.pb.Spec.Rules, configv1alpha1.PlaybookRule{Rule: name})
		}
	}
	noted(fleetv1alpha1.MaxResultProperties)
	got := f.verdict(t, viewerEvidence(t), viewer)
	require.Equal(t, failure, got.Outcome)
	require.Equal(t, "the finding has 513 properties, more than the 512 properties of a result", got.Message)
	require.Equal(t, by(immediate, now1), got.Properties, "a pass until then, so that it named no rule")
}

// Of several records of an input, the most urgent step counts of those for which the rule holds, so that a record that
// can't say, or that says less, never hides one that does.
func TestARulesUrgencyIsTheMostUrgentOfItsRecords(t *testing.T) {
	records := func(steps ...string) *playbooktest.Evidence {
		all := make([]playbook.Record, 0, 1+len(steps))
		all = append(all, record(t, viewer, "a", viewerGrants)) // for which the rule doesn't hold
		for i, step := range steps {
			all = append(all, record(t, viewer, fmt.Sprintf("b%d", i), verdictGrants(step)))
		}
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.Grants, all...)
		return ev
	}
	const byGrants = "by-grants"
	for _, steps := range [][]string{{"", "Scheduled", "Immediate"}, {"Immediate", "OutOfCycle", ""}} {
		f := rated(knownExploited, byGrants, wait)
		f.rules[byGrants] = rates("role.verdict", "has(role.verdict)", grantsInput)
		require.Equal(t, by(immediate, byGrants), urgencyOf(f.verdict(t, records(steps...), viewer)), "a note over %q", steps)

		f.rules[byGrants].Spec.OutcomeExpression = ptr.To("'Fail'")
		f.rules[byGrants].Spec.MessageExpression = ptr.To("'fails'")
		f.pb.Spec.Rules = entries([]string{byGrants, wait})
		require.Equal(t, by(immediate, byGrants), urgencyOf(f.verdict(t, records(steps...), viewer)), "a fail over %q", steps)
	}
}
