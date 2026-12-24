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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
)

// now is when the tests judge.
var now = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

// The places of the fixtures.
const (
	clusterA = "cluster-a"
	clusterB = "cluster-b"
	teamA    = "team-a"
)

// The outcomes, as a verdict holds them.
const (
	pass    = fleetv1alpha1.OutcomePass
	fail    = fleetv1alpha1.OutcomeFail
	warn    = fleetv1alpha1.OutcomeWarn
	skip    = fleetv1alpha1.OutcomeSkip
	failure = fleetv1alpha1.OutcomeError
)

// digest names the image of the fixtures.
const digest = "sha256:aa11"

// unsettled is the message of a finding that no rule settled.
const unsettled = "no rule settled the finding"

// The keys that the notes set.
const (
	mood = "mood"
	team = "team"
)

// What the note urgent gives mood.
const high = "high"

// exposure is a type about a Deployment, {hosts: [...]}: the host names that the workload answers to.
const exposure = "example.exposure.v1alpha1"

// The grants of the role review's Roles, and their source.
const (
	viewerGrants       = `{"platformDefault": false, "rules": [{"verbs": ["get", "list"], "resources": ["pods", "secrets"]}]}`
	platformViewGrants = `{"platformDefault": true, "rules": []}`
	broadGrants        = `{"platformDefault": false, "rules": [{"verbs": ["*"], "resources": ["*"]}]}`
	rbac               = "rbac"
)

// roleRef names the Role name in team-a of cluster-a.
func roleRef(name string) playbook.Ref {
	return playbook.Ref{Cluster: clusterA, Group: playbooktest.Role.Group, Kind: playbooktest.Role.Kind, Namespace: teamA, Name: name}
}

// deploymentRef names the Deployment name in team-a of cluster.
func deploymentRef(cluster, name string) playbook.Ref {
	return playbook.Ref{
		Cluster: cluster, Group: playbooktest.Deployment.Group, Kind: playbooktest.Deployment.Kind, Namespace: teamA, Name: name,
	}
}

var (
	// viewer is the Role whose grants read-only passes.
	viewer = roleRef("viewer")
	// view is a ClusterRole, which has no namespace.
	view = playbook.Ref{Cluster: clusterA, Group: playbooktest.ClusterRole.Group, Kind: playbooktest.ClusterRole.Kind, Name: "view"}
	// image is the subject of the playbooks about an image.
	image = playbook.Ref{Group: playbooktest.Image.Group, Kind: playbooktest.Image.Kind, Name: digest}
	// viewerPasses is what read-only gives for the viewer.
	viewerPasses = playbook.Verdict{Resource: viewer, Outcome: pass, Rule: playbooktest.ReadOnly, Message: "only get, list and watch"}
)

// affectedOn is what affected gives for resource.
func affectedOn(resource playbook.Ref) playbook.Verdict {
	return playbook.Verdict{Resource: resource, Outcome: fail, Rule: playbooktest.Affected, Message: "affected"}
}

// mitigatedOn is what mitigated-by-config gives for resource.
func mitigatedOn(resource playbook.Ref) playbook.Verdict {
	return playbook.Verdict{
		Resource: resource, Outcome: pass, Rule: playbooktest.MitigatedByConfig,
		Message: "the vulnerable feature is turned off in this workload",
	}
}

// record is a record of source about about, delivered now from about's cluster, with data decoded from JSON.
func record(t *testing.T, about playbook.Ref, source, data string) playbook.Record {
	t.Helper()
	var decoded any
	require.NoError(t, json.Unmarshal([]byte(data), &decoded))
	return playbook.Record{
		Name: about.Name + "-" + source, Source: source, Cluster: about.Cluster, Time: now, Subject: about, Data: decoded,
	}
}

// viewerEvidence holds the viewer's grants.
func viewerEvidence(t *testing.T) *playbooktest.Evidence {
	t.Helper()
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.Grants, record(t, viewer, rbac, viewerGrants))
	return ev
}

// ruleOf is a Rule towards outcome over inputs.
func ruleOf(outcome configv1alpha1.RuleOutcome, condition, message string, inputs ...configv1alpha1.RuleInput) *configv1alpha1.Rule {
	return &configv1alpha1.Rule{Spec: configv1alpha1.RuleSpec{
		Inputs: inputs, Condition: condition, OutcomeExpression: ptr.To("'" + string(outcome) + "'"),
		MessageExpression: &message,
	}}
}

// noteOf is a note over inputs that sets properties when condition holds.
func noteOf(inputs []configv1alpha1.RuleInput, condition string, properties ...string) *configv1alpha1.Rule {
	return &configv1alpha1.Rule{Spec: configv1alpha1.RuleSpec{
		Inputs: inputs, Condition: condition, PropertiesExpression: propertiesOf(properties...),
	}}
}

// property is one entry of a propertiesExpression.
func property(key, value string) string {
	return fmt.Sprintf("%q: %s", key, value)
}

// propertiesOf is the propertiesExpression that gives the entries.
func propertiesOf(entries ...string) *string {
	return ptr.To("{" + strings.Join(entries, ", ") + "}")
}

// The inputs of the rules below.
var (
	grantsInput   = configv1alpha1.RuleInput{Name: "role", Type: playbooktest.Grants}
	attestInput   = configv1alpha1.RuleInput{Name: "attest", Type: playbooktest.Attest}
	presenceInput = configv1alpha1.RuleInput{Name: "presence", Type: playbooktest.Presence}
	// answersInput is about a host, and needs key or keys.
	answersInput = configv1alpha1.RuleInput{Name: answersName, Type: playbooktest.HostAnswers}
	// exploitationInput is the record about the vulnerability that the grants name as their advisory.
	exploitationInput = configv1alpha1.RuleInput{
		Name: "exploitation", Type: playbooktest.KnownExploited, Key: ptr.To("role.advisory"),
	}
)

// grantsWith are grants that name advisory, read by exploitationInput.
func grantsWith(advisory string) string {
	return `{"platformDefault": false, "rules": [], "advisory": "` + advisory + `"}`
}

// The names of the Rules that testRules adds.
const (
	readsSecrets        = "reads-secrets"
	broken              = "broken"
	attested            = "attested"
	attestedBad         = "attested-bad"
	underReview         = "under-review"
	attestedAndReadOnly = "attested-and-read-only"
	allVerbs            = "all-verbs"
	knownExploited      = "known-exploited"
	exploited           = "exploited"
	outOfScope          = "out-of-scope"
	urgent              = "urgent"
	calm                = "calm"
	quiet               = "quiet"
	fromVerdict         = "from-verdict"
)

// testRules are playbooktest's Rules and those of these tests, by name. None reads the finding, since the playbooks
// here have no findings line: affected is one that doesn't.
func testRules() map[string]*configv1alpha1.Rule {
	all := playbooktest.Rules()
	maps.Copy(all, map[string]*configv1alpha1.Rule{
		playbooktest.Affected: ruleOf(configv1alpha1.RuleOutcomeFail, "true", "'affected'"),
		readsSecrets: ruleOf(configv1alpha1.RuleOutcomeFail, "role.rules.exists(r, 'secrets' in r.resources)",
			"'reads secrets'", grantsInput),
		broken:      ruleOf(configv1alpha1.RuleOutcomePass, "role.noSuchField == 'x'", "'never'", grantsInput),
		attested:    ruleOf(configv1alpha1.RuleOutcomePass, "attest.verdict == 'good'", "'attested'", attestInput),
		attestedBad: ruleOf(configv1alpha1.RuleOutcomeFail, "attest.verdict == 'bad'", "'attested as bad'", attestInput),
		underReview: ruleOf(configv1alpha1.RuleOutcomeWarn, "attest.verdict == 'pending'", "'under review'", attestInput),
		attestedAndReadOnly: ruleOf(configv1alpha1.RuleOutcomePass,
			"attest.verdict == 'good' && role.rules.all(r, r.verbs.all(v, v in ['get', 'list']))", "'attested, read only'",
			attestInput, grantsInput),
		allVerbs: ruleOf(configv1alpha1.RuleOutcomeFail, "role.rules.exists(r, '*' in r.verbs)",
			"'every verb, from ' + meta.role.source", grantsInput),
		knownExploited: ruleOf(configv1alpha1.RuleOutcomeWarn, "true", "'known to be exploited'"),
		exploited: ruleOf(configv1alpha1.RuleOutcomeWarn, "exploitation.exploited",
			"'advisory ' + role.advisory + ' is exploited'", grantsInput, exploitationInput),
		outOfScope: ruleOf(configv1alpha1.RuleOutcomeSkip, "true", "'out of scope'"),
		urgent:     noteOf(nil, "true", property(mood, "'high'")),
		calm:       noteOf(nil, "true", property(mood, "'low'"), property(team, "'a'")),
		quiet:      noteOf(nil, "false", property("owner", "'nobody'")),
		// Its outcome reads evidence: the verdict that the grants hold, when they hold one.
		fromVerdict: {Spec: configv1alpha1.RuleSpec{
			Inputs: []configv1alpha1.RuleInput{grantsInput}, Condition: "has(role.verdict)",
			OutcomeExpression:    ptr.To("role.verdict"),
			MessageExpression:    ptr.To("'the verdict of ' + meta.role.source"),
			PropertiesExpression: propertiesOf(property("verdict.source", "meta.role.source")),
		}},
	})
	return all
}

// verdictGrants are the viewer's grants with verdict, which from-verdict gives as its outcome.
func verdictGrants(verdict string) string {
	return `{"platformDefault": false, "rules": [{"verbs": ["get", "list"], "resources": ["pods", "secrets"]}], ` +
		`"verdict": "` + verdict + `"}`
}

// verdictEvidence holds the viewer's grants with verdict, from rbac.
func verdictEvidence(t *testing.T, verdict string) *playbooktest.Evidence {
	t.Helper()
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.Grants, record(t, viewer, rbac, verdictGrants(verdict)))
	return ev
}

// fromVerdictGives is what from-verdict gives as outcome, from the grants of source.
func fromVerdictGives(outcome fleetv1alpha1.Outcome, source string) playbook.Verdict {
	return playbook.Verdict{
		Resource: viewer, Outcome: outcome, Rule: fromVerdict, Message: "the verdict of " + source,
		Properties: map[string]string{"verdict.source": source},
	}
}

// notedRule names the rule that sets a property by itself.
const notedRule = "noted"

// missing is the property that marks a warn held open for a record of evidenceType, beside the properties given.
func missing(evidenceType string, properties ...map[string]string) map[string]string {
	marked := map[string]string{fleetv1alpha1.PropertyMissingEvidence: evidenceType}
	for _, p := range properties {
		maps.Copy(marked, p)
	}
	return marked
}

// fromVerdictCantRun is the warn of a finding that from-verdict held open, without a fresh record of the grants.
var fromVerdictCantRun = playbook.Verdict{
	Resource: viewer, Outcome: warn, Rule: fromVerdict,
	Message:    "held open: from-verdict couldn't run: no fresh record of example.grants.v1alpha1",
	Properties: map[string]string{fleetv1alpha1.PropertyMissingEvidence: playbooktest.Grants},
}

// urgentThenCalm is what the notes urgent and then calm set: each key with its first value.
func urgentThenCalm() map[string]string { return map[string]string{mood: high, team: "a"} }

// review is the role review with the rules named, in order, of testRules.
func review(names ...string) fixtures {
	f := fixtures{playbooktest.RoleReview(), testRules(), playbooktest.NewCatalog()}
	f.pb.Spec.Rules = entries(names)
	return f
}

// imageReview is a playbook about an image, judged as its own finding and reported on the Deployments that run it, with
// the rules named, in order, of testRules.
func imageReview(names ...string) fixtures {
	f := fixtures{playbooktest.CVEs(), testRules(), playbooktest.NewCatalog()}
	f.pb.Spec.Findings = nil
	f.pb.Spec.Rules = entries(names)
	return f
}

func entries(names []string) []configv1alpha1.PlaybookRule {
	out := make([]configv1alpha1.PlaybookRule, len(names))
	for i, name := range names {
		out[i] = configv1alpha1.PlaybookRule{Rule: name}
	}
	return out
}

// input is what a judgement of subject on resources reads: ev, now, and the maximum ages, the collectors' freshness and
// their heartbeats' expiries of f's catalog.
func (f fixtures) input(ev *playbooktest.Evidence, subject playbook.Ref, resources ...playbook.Ref) playbook.Input {
	return playbook.Input{
		Subject: subject, Resources: resources, Evidence: ev, Now: now, MaxAge: f.catalog.MaxAge,
		Fresh:  func(source, cluster string) bool { return f.catalog.Fresh(source, cluster, now) },
		Expiry: f.catalog.Expiry,
	}
}

// judge judges subject on resources with f's plan, which must be Ready.
func (f fixtures) judge(t *testing.T, ev *playbooktest.Evidence, subject playbook.Ref, resources ...playbook.Ref) playbook.Judgement {
	t.Helper()
	plan := f.compile(t)
	require.True(t, plan.Readiness().Ready, plan.Readiness().Message)
	got, err := plan.Judge(t.Context(), f.input(ev, subject, resources...))
	require.NoError(t, err)
	return got
}

// verdict judges subject on itself, as the role review reports a Role, and returns the one verdict.
func (f fixtures) verdict(t *testing.T, ev *playbooktest.Evidence, subject playbook.Ref) playbook.Verdict {
	t.Helper()
	got := f.judge(t, ev, subject, subject)
	require.Len(t, got.Verdicts, 1)
	return got.Verdicts[0]
}

func TestTheFirstRuleThatSettlesDecides(t *testing.T) {
	platformView, broad := roleRef("platform-view"), roleRef("broad")
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.Grants, record(t, viewer, rbac, viewerGrants),
		record(t, platformView, rbac, platformViewGrants), record(t, broad, rbac, broadGrants))
	for _, want := range []playbook.Verdict{
		viewerPasses,
		{Resource: platformView, Outcome: skip, Rule: playbooktest.PlatformDefault,
			Message: "a role that the platform puts into every namespace"},
		{Resource: broad, Outcome: warn, Message: unsettled},
	} {
		t.Run(want.Resource.Name, func(t *testing.T) {
			require.Equal(t, want, roleReview().verdict(t, ev, want.Resource))
		})
	}
}

func TestAPriorityChangesWhichRuleDecides(t *testing.T) {
	f := review(playbooktest.ReadOnly, readsSecrets)
	require.Equal(t, viewerPasses, f.verdict(t, viewerEvidence(t), viewer))

	f.pb.Spec.Rules[1].Priority = ptr.To[int32](10)
	require.Equal(t, playbook.Verdict{Resource: viewer, Outcome: fail, Rule: readsSecrets, Message: "reads secrets"},
		f.verdict(t, viewerEvidence(t), viewer))
}

func TestARuleThatFailsSettlesAsErrorAndNoLaterRuleDecides(t *testing.T) {
	got := review(urgent, broken, playbooktest.ReadOnly, calm).verdict(t, viewerEvidence(t), viewer)
	require.Equal(t, playbook.Verdict{
		Resource: viewer, Outcome: failure, Rule: broken,
		Message:    "the rule broken failed: spec.condition: no such key: noSuchField",
		Properties: map[string]string{mood: high}, // a note before it keeps its properties, one after it adds none
	}, got)
}

// The properties of a rule that settled would contradict the error, as a pass's vex.status would; the notes' stay, each
// key with its first value among the notes.
func TestAFailingNoteEndsTheWalkAndKeepsOnlyTheNotesProperties(t *testing.T) {
	f := review(urgent, playbooktest.ReadOnly, calm, "broken-note")
	f.rules[playbooktest.ReadOnly].Spec.PropertiesExpression = propertiesOf(
		property("vex.status", "'not_affected'"), property(team, "'platform'"),
	)
	f.rules["broken-note"] = noteOf([]configv1alpha1.RuleInput{grantsInput}, "role.noSuchField == 'x'",
		property("never", "'set'"))
	require.Equal(t, playbook.Verdict{
		Resource: viewer, Outcome: failure, Rule: "broken-note",
		Message:    "the rule broken-note failed: spec.condition: no such key: noSuchField",
		Properties: urgentThenCalm(),
	}, f.verdict(t, viewerEvidence(t), viewer))
}

// A Result takes at most MaxResultProperties properties, and the API server refuses one with more on every retry, so a
// verdict whose notes add up to more is an error, with no properties.
func TestTooManyPropertiesAreAnError(t *testing.T) {
	names := []string{playbooktest.ReadOnly}
	f := review(names...)
	for i := range fleetv1alpha1.MaxResultProperties/32 + 1 { // 17 notes of 32 keys each, none alike
		entries := make([]string, 32)
		for k := range entries {
			entries[k] = property(fmt.Sprintf("note%d.key%d", i, k), "'x'")
		}
		name := fmt.Sprintf("note-%d", i)
		f.rules[name] = noteOf(nil, "true", entries...)
		f.pb.Spec.Rules = append(f.pb.Spec.Rules, configv1alpha1.PlaybookRule{Rule: name})
	}
	got := f.verdict(t, viewerEvidence(t), viewer)
	require.Equal(t, failure, got.Outcome)
	require.Nil(t, got.Properties)
	require.Contains(t, got.Message, "more than the 512 properties of a result")
}

func TestAMissingOrStaleInputDoesntSettle(t *testing.T) {
	f := review(attested, playbooktest.Affected)
	f.catalog.SetMaxAge(playbooktest.Attest, time.Hour)
	attestation := func(source string, age time.Duration) playbook.Record {
		r := record(t, viewer, source, `{"verdict": "good"}`)
		r.Time = now.Add(-age)
		return r
	}
	fails := []playbook.Verdict{affectedOn(viewer)}
	passes := []playbook.Verdict{{Resource: viewer, Outcome: pass, Rule: attested, Message: "attested"}}
	for _, tc := range []struct {
		name    string
		records []playbook.Record
		want    playbook.Judgement
	}{
		{"no record", nil, playbook.Judgement{Verdicts: fails}},
		{"a stale record", []playbook.Record{attestation("attest", 2*time.Hour)}, playbook.Judgement{Verdicts: fails}},
		// A record stays current for its maximum age, and the run that rests on it comes again when it ends.
		{"a record as old as its maximum age", []playbook.Record{attestation("attest", time.Hour)},
			playbook.Judgement{Verdicts: fails}},
		{"a fresh record", []playbook.Record{attestation("attest", 30*time.Minute)},
			playbook.Judgement{Verdicts: passes, NextExpiry: now.Add(30 * time.Minute)}},
		{"the earliest expiry of the records bound",
			[]playbook.Record{attestation("a", 50*time.Minute), attestation("b", 20*time.Minute)},
			playbook.Judgement{Verdicts: passes, NextExpiry: now.Add(10 * time.Minute)}},
		// The stale record's source could say otherwise, were it current.
		{"a fresh record beside a stale one", []playbook.Record{attestation("a", 2*time.Hour), attestation("b", 0)},
			playbook.Judgement{Verdicts: fails, NextExpiry: now.Add(time.Hour)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.Attest, tc.records...)
			require.Equal(t, tc.want, f.judge(t, ev, viewer, viewer))
		})
	}

	t.Run("the inputs after a missing one are not read", func(t *testing.T) {
		ev := viewerEvidence(t)
		require.Equal(t, fails, review(attestedAndReadOnly, playbooktest.Affected).judge(t, ev, viewer, viewer).Verdicts)
		require.Zero(t, ev.AboutCalls(playbooktest.Grants))
	})
}

func TestNotesAlwaysRunAndTheFirstToSetAKeyKeepsIt(t *testing.T) {
	want := viewerPasses
	want.Properties = urgentThenCalm()
	require.Equal(t, want, review(urgent, quiet, playbooktest.ReadOnly, calm).verdict(t, viewerEvidence(t), viewer))
}

func TestAGuardHoldsTheFindingOpen(t *testing.T) {
	require.Equal(t, playbook.Verdict{Resource: viewer, Outcome: warn, Rule: knownExploited, Message: "known to be exploited"},
		review(knownExploited, playbooktest.ReadOnly).verdict(t, viewerEvidence(t), viewer))
}

func TestMissingEvidenceNeverMovesAnOutcomeTowardsPass(t *testing.T) {
	heldOpen := func(rule string, properties map[string]string) playbook.Verdict {
		return playbook.Verdict{
			Resource: viewer, Outcome: warn, Rule: rule,
			Message:    "held open: " + rule + " couldn't run: no fresh record of example.attest.v1alpha1",
			Properties: missing(playbooktest.Attest, properties),
		}
	}
	// read-only's property, which a pass held open drops, since it would contradict an open finding.
	reviewed := viewerPasses
	reviewed.Properties = map[string]string{"review": "not needed"}
	tests := []struct {
		name  string
		rules []string
		stale bool // the viewer has a stale attestation, else none
		want  playbook.Verdict
	}{
		{"a guard that can't run holds a pass open", []string{underReview, playbooktest.ReadOnly}, false,
			heldOpen(underReview, nil)},
		{"a guard whose record is stale holds a pass open", []string{underReview, playbooktest.ReadOnly}, true,
			heldOpen(underReview, nil)},
		{"a fail after a blind rule stands", []string{attestedBad, readsSecrets}, false,
			playbook.Verdict{Resource: viewer, Outcome: fail, Rule: readsSecrets, Message: "reads secrets"}},
		{"a skip after a blind rule is held open", []string{attestedBad, outOfScope}, false, heldOpen(attestedBad, nil)},
		{"the first later rule that settles ends the walk", []string{attestedBad, playbooktest.ReadOnly, readsSecrets},
			false, heldOpen(attestedBad, nil)},
		{"the first blind rule names why", []string{attestedBad, underReview, playbooktest.ReadOnly}, false,
			heldOpen(attestedBad, nil)},
		{"no rule settling after a blind rule", []string{attestedBad, calm}, false,
			heldOpen(attestedBad, map[string]string{mood: "low", team: "a"})},
		{"a pass rule that can't run holds nothing open", []string{attested, playbooktest.ReadOnly}, false, reviewed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := review(tc.rules...)
			f.rules[playbooktest.ReadOnly].Spec.PropertiesExpression = propertiesOf(property("review", "'not needed'"))
			f.catalog.SetMaxAge(playbooktest.Attest, time.Hour)
			ev := viewerEvidence(t)
			if tc.stale {
				attestation := record(t, viewer, "attest", `{"verdict": "pending"}`)
				attestation.Time = now.Add(-2 * time.Hour)
				ev.Set(playbooktest.Attest, attestation)
			}
			require.Equal(t, tc.want, f.verdict(t, ev, viewer))
		})
	}
}

func TestAFailOrWarnCombinationThatHoldsSettlesBesideAMissingOne(t *testing.T) {
	// Grants from two sources name an advisory each, which keys a record about a vulnerability.
	f := review(exploited, playbooktest.ReadOnly)
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.Grants, record(t, viewer, "a", grantsWith("ADV-1")), record(t, viewer, "b", grantsWith("ADV-2")))
	advisory := func(isExploited bool) playbook.Record {
		about := playbook.Ref{Group: playbooktest.Vulnerability.Group, Kind: playbooktest.Vulnerability.Kind, Name: "ADV-1"}
		return record(t, about, "advisories", fmt.Sprintf(`{"exploited": %t}`, isExploited))
	}

	ev.Set(playbooktest.KnownExploited, advisory(true))
	require.Equal(t, playbook.Verdict{Resource: viewer, Outcome: warn, Rule: exploited, Message: "advisory ADV-1 is exploited"},
		f.verdict(t, ev, viewer), "one combination that holds settles, whatever another lacks")

	ev.Set(playbooktest.KnownExploited, advisory(false))
	require.Equal(t, playbook.Verdict{
		Resource: viewer, Outcome: warn, Rule: exploited,
		Message:    "held open: exploited couldn't run: no fresh record of example.known-exploited.v1alpha1",
		Properties: missing(playbooktest.KnownExploited),
	}, f.verdict(t, ev, viewer), "with none that holds, the one that lacks a record holds the pass open")
}

// Combinations come in the order of their records, so a later input can lack a record before an earlier one does.
func TestAFindingHeldOpenNamesWhatItsFirstLackingCombinationMisses(t *testing.T) {
	f := review(exploited)
	f.catalog.SetMaxAge(playbooktest.Grants, time.Hour)
	stale := func(r playbook.Record) playbook.Record {
		r.Time = now.Add(-2 * time.Hour)
		return r
	}
	a, b := record(t, viewer, "a", grantsWith("ADV-1")), record(t, viewer, "b", grantsWith("ADV-2"))
	for _, tc := range []struct {
		name   string
		grants []playbook.Record
		missed string
	}{
		{"the first record's key has no record", []playbook.Record{a, stale(b)}, playbooktest.KnownExploited},
		{"the first record is stale", []playbook.Record{stale(a), b}, playbooktest.Grants},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.Grants, tc.grants...)
			require.Equal(t, playbook.Verdict{
				Resource: viewer, Outcome: warn, Rule: exploited,
				Message:    "held open: exploited couldn't run: no fresh record of " + tc.missed,
				Properties: missing(tc.missed),
			}, f.verdict(t, ev, viewer))
		})
	}
}

func TestEveryRecordForPassOrSkipAnyRecordForFailOrWarn(t *testing.T) {
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.Grants, record(t, viewer, "a", viewerGrants), record(t, viewer, "b", broadGrants))

	require.Equal(t, playbook.Verdict{Resource: viewer, Outcome: warn, Message: unsettled},
		review(playbooktest.ReadOnly).verdict(t, ev, viewer), "a pass that holds for a alone settles nothing")

	f := review(allVerbs)
	fromB := playbook.Verdict{Resource: viewer, Outcome: fail, Rule: allVerbs, Message: "every verb, from b"}
	require.Equal(t, fromB, f.verdict(t, ev, viewer), "a fail that holds for b alone settles, with b's message")

	// The records come in the order of their cluster, then their source and name.
	fromClusterB := record(t, viewer, "a", broadGrants)
	fromClusterB.Cluster = clusterB
	ev.Set(playbooktest.Grants, fromClusterB, record(t, viewer, "b", broadGrants))
	require.Equal(t, fromB, f.verdict(t, ev, viewer), "the message of the first record that held")
}

// Every complete combination is evaluated, even once one decides the outcome, so that an error in another never hides:
// a record that a rule can't read from a second source would otherwise let a later rule pass.
func TestAnErrorInAnyCombinationFailsTheRule(t *testing.T) {
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.Grants, record(t, viewer, "a", broadGrants), record(t, viewer, "b", `{"platformDefault": false}`))
	ev.Set(playbooktest.Attest, record(t, viewer, "attest", `{"verdict": "good"}`))

	require.Equal(t, playbook.Verdict{
		Resource: viewer, Outcome: failure, Rule: playbooktest.ReadOnly,
		Message: "the rule read-only failed: spec.condition: no such key: rules",
	}, review(playbooktest.ReadOnly, attested).verdict(t, ev, viewer), "a pass that a doesn't hold for, and b fails")

	require.Equal(t, playbook.Verdict{
		Resource: viewer, Outcome: failure, Rule: allVerbs,
		Message: "the rule all-verbs failed: spec.condition: no such key: rules",
	}, review(allVerbs).verdict(t, ev, viewer), "a fail that holds for a, and b fails")
}

// The evidence that an outcome from evidence lacks could give a fail.
func TestAnOutcomeFromEvidenceThatCantRunHoldsPassesOpen(t *testing.T) {
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.Attest, record(t, viewer, "attest", `{"verdict": "good"}`))
	require.Equal(t, fromVerdictCantRun, review(fromVerdict, attested).verdict(t, ev, viewer))
}

func TestAnOutcomeFromEvidenceSettles(t *testing.T) {
	// broken, were it to run, would make the finding error.
	require.Equal(t, fromVerdictGives(fail, rbac),
		review(fromVerdict, broken).verdict(t, verdictEvidence(t, "Fail"), viewer))
}

// attested-bad, before it, has no attestation to read.
func TestAnOutcomeFromEvidenceAfterARuleThatCantRun(t *testing.T) {
	f := review(attestedBad, fromVerdict)
	require.Equal(t, playbook.Verdict{
		Resource: viewer, Outcome: warn, Rule: attestedBad,
		Message:    "held open: attested-bad couldn't run: no fresh record of example.attest.v1alpha1",
		Properties: missing(playbooktest.Attest),
	}, f.verdict(t, verdictEvidence(t, "Pass"), viewer), "a pass is held open")
	require.Equal(t, fromVerdictGives(fail, rbac), f.verdict(t, verdictEvidence(t, "Fail"), viewer), "a fail stands")
}

func TestAnEmptyOutcomeIsANote(t *testing.T) {
	want := viewerPasses
	want.Properties = fromVerdictGives(pass, rbac).Properties
	require.Equal(t, want, review(fromVerdict, playbooktest.ReadOnly).verdict(t, verdictEvidence(t, ""), viewer))
}

// It may be a note for a finding that a rule before it settled.
func TestAnOutcomeFromEvidenceRunsAfterASettle(t *testing.T) {
	f := review(fromVerdict, playbooktest.Affected)
	f.pb.Spec.Rules[1].Priority = ptr.To[int32](10)

	want := affectedOn(viewer)
	want.Properties = fromVerdictGives(pass, rbac).Properties
	require.Equal(t, want, f.verdict(t, verdictEvidence(t, ""), viewer), "an empty outcome's properties join")
	require.Equal(t, affectedOn(viewer), f.verdict(t, verdictEvidence(t, "Pass"), viewer),
		"an outcome counts for nothing")
}

func TestSeveralRecordsTakeTheMostCautiousOutcome(t *testing.T) {
	// verdicts are the viewer's grants with verdict a, from source a in cluster-a, and with b, from b in cluster-b.
	verdicts := func(a, b string) *playbooktest.Evidence {
		fromB := record(t, viewer, "b", verdictGrants(b))
		fromB.Cluster = clusterB
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.Grants, record(t, viewer, "a", verdictGrants(a)), fromB)
		return ev
	}
	f := review(fromVerdict)
	require.Equal(t, fromVerdictGives(warn, "b"), f.verdict(t, verdicts("Pass", "Warn"), viewer),
		"a warn that one record gives, with that record's message")
	require.Equal(t, fromVerdictGives(fail, "b"), f.verdict(t, verdicts("Warn", "Fail"), viewer), "fail before warn")
	require.Equal(t, fromVerdictGives(pass, "a"), f.verdict(t, verdicts("Pass", "Pass"), viewer),
		"a pass that every record gives, with the first record's message")
	settlesNothing := playbook.Verdict{Resource: viewer, Outcome: warn, Message: unsettled}
	require.Equal(t, settlesNothing, f.verdict(t, verdicts("Pass", ""), viewer),
		"a pass from one record alone settles nothing and adds nothing")
	require.Equal(t, settlesNothing, f.verdict(t, verdicts("", "Pass"), viewer), "nor makes the rule a note")
	// A record without a verdict at all errors the expression for it, which holds nothing: a pass needs every record.
	fromB := record(t, viewer, "b", viewerGrants)
	fromB.Cluster = clusterB
	noVerdict := &playbooktest.Evidence{}
	noVerdict.Set(playbooktest.Grants, record(t, viewer, "a", verdictGrants("Pass")), fromB)
	require.Equal(t, settlesNothing, f.verdict(t, noVerdict, viewer), "a pass beside a record without a verdict")
}

// A record that is stale beside one that is fresh could give a fail: it keeps an outcome from evidence from settling
// towards pass and from being a note, and holds the passes after it open, but a fail or warn that the fresh record
// gives settles.
func TestAnOutcomeFromEvidenceBesideAStaleRecordHoldsPassesOpen(t *testing.T) {
	f := review(fromVerdict, attested)
	f.catalog.SetMaxAge(playbooktest.Grants, time.Hour)
	for _, tc := range []struct {
		name, verdict string // of the fresh record
		want          playbook.Verdict
	}{
		{"an empty outcome", "", fromVerdictCantRun},
		{"a pass", "Pass", fromVerdictCantRun},
		{"a warn", "Warn", fromVerdictGives(warn, "a")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stale := record(t, viewer, "b", verdictGrants(tc.verdict))
			stale.Cluster, stale.Time = clusterB, now.Add(-2*time.Hour)
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.Grants, record(t, viewer, "a", verdictGrants(tc.verdict)), stale)
			ev.Set(playbooktest.Attest, record(t, viewer, "attest", `{"verdict": "good"}`))
			require.Equal(t, tc.want, f.verdict(t, ev, viewer))
		})
	}
}

// An outcome that isn't one fails the rule, so the finding is error, never pass.
func TestAnUnknownOutcomeIsAnError(t *testing.T) {
	require.Equal(t, playbook.Verdict{
		Resource: viewer, Outcome: failure, Rule: fromVerdict,
		Message: `the rule from-verdict failed: spec.outcomeExpression: gives "Accepted", ` +
			`not one of Pass, Fail, Skip, Warn or ''`,
	}, review(fromVerdict, playbooktest.ReadOnly).verdict(t, verdictEvidence(t, "Accepted"), viewer))
}

// CEL's maps are equal only with the same keys, so a rule that names a case by a key literal without one of the key's
// fields finds no case for the finding.
func TestAKeyLiteralThatLeavesOutAFieldMatchesNoCase(t *testing.T) {
	const triageType, triageRule = "example.triage.v1alpha1", "triage"
	shop := deploymentRef(clusterA, "shop")
	f := cves()
	f.pb.Spec.Findings.Key = []string{"a", "b"}
	f.pb.Spec.Rules = entries([]string{triageRule})
	f.catalog.SetType(triageType, about(playbooktest.Image))
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.VulnerablePackages,
		findingsOf(t, scanner, ptr.To[int32](100), vulnerabilities(`{"a": "1", "b": "2"}`)))
	ev.Set(triageType, record(t, image, "triage", `{"cases": [{"playbook": "p", "findingKey": {"a": "1", "b": "2"}, `+
		`"outcome": "Pass", "message": "decided by a person"}]}`))
	own := ownResult(shop, pass, "1 finding; the findings source covers 100% of the subject", listedProps("1", "100"))
	finding := map[string]string{"a": "1", "b": "2"}
	for _, tc := range []struct {
		name, key string
		want      playbook.Verdict
	}{
		{"without a field", "{'a': finding.a}",
			playbook.Verdict{Finding: finding, Resource: shop, Outcome: warn, Message: unsettled}},
		{"with every field", "{'a': finding.a, 'b': finding.b}", playbook.Verdict{
			Finding: finding, Resource: shop, Outcome: pass, Rule: triageRule, Message: "decided by a person",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.rules[triageRule] = &configv1alpha1.Rule{Spec: configv1alpha1.RuleSpec{
				Inputs: []configv1alpha1.RuleInput{{Name: "triage", Type: triageType}},
				Variables: []configv1alpha1.RuleVariable{{
					Name:       "mine",
					Expression: "triage.cases.filter(c, c.playbook == 'p' && c.findingKey == " + tc.key + ")",
				}},
				Condition:         "size(variables.mine) == 1",
				OutcomeExpression: ptr.To("variables.mine[0].outcome"),
				MessageExpression: ptr.To("variables.mine[0].message"),
			}}
			require.Equal(t, []playbook.Verdict{own, tc.want}, f.judge(t, ev, image, shop).Verdicts)
		})
	}
}

func TestTooManyCombinationsIsAnErrorThatNamesTheLimit(t *testing.T) {
	// records returns n records of evidenceType about the viewer, from as many sources.
	records := func(evidenceType string, n int, data string) []playbook.Record {
		out := make([]playbook.Record, n)
		for i := range out {
			out[i] = record(t, viewer, fmt.Sprintf("%s-%03d", evidenceType, i), data)
		}
		return out
	}
	tooMany := playbook.Verdict{
		Resource: viewer, Outcome: failure, Rule: attestedAndReadOnly,
		Message: "the rule attested-and-read-only hit the limit of 256 combinations of records",
	}
	tests := []struct {
		name           string
		grants, attest int
		want           playbook.Verdict
	}{
		{"as many as the limit", playbook.MaxCombinations, 1,
			playbook.Verdict{Resource: viewer, Outcome: pass, Rule: attestedAndReadOnly, Message: "attested, read only"}},
		{"one more", playbook.MaxCombinations + 1, 1, tooMany},
		{"more of two inputs together", 16, 17, tooMany},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.Grants, records(playbooktest.Grants, tc.grants, viewerGrants)...)
			ev.Set(playbooktest.Attest, records(playbooktest.Attest, tc.attest, `{"verdict": "good"}`)...)
			require.Equal(t, tc.want, review(attestedAndReadOnly).verdict(t, ev, viewer))
		})
	}

	// The limit holds as the combinations grow, before they are built: a later input that every combination lacks
	// doesn't undo it.
	t.Run("before a later input that every combination lacks", func(t *testing.T) {
		f := review("grants-then-attest")
		f.rules["grants-then-attest"] = ruleOf(configv1alpha1.RuleOutcomePass, "true", "'never'", grantsInput, attestInput)
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.Grants, records(playbooktest.Grants, playbook.MaxCombinations+1, viewerGrants)...)
		require.Equal(t, playbook.Verdict{
			Resource: viewer, Outcome: failure, Rule: "grants-then-attest",
			Message: "the rule grants-then-attest hit the limit of 256 combinations of records",
		}, f.verdict(t, ev, viewer))
	})

	byHosts := answersInput
	byHosts.Keys = ptr.To("role.hosts")
	hostsAnswered := review("hosts-answered")
	hostsAnswered.rules["hosts-answered"] = ruleOf(configv1alpha1.RuleOutcomePass, "true", "'never'", grantsInput, byHosts)
	tooManyAnswered := playbook.Verdict{
		Resource: viewer, Outcome: failure, Rule: "hosts-answered",
		Message: "the rule hosts-answered hit the limit of 256 combinations of records",
	}
	// answers returns n answers about host, from as many sources.
	answers := func(t *testing.T, host string, n int) []playbook.Record {
		about := playbook.Ref{Group: playbooktest.Host.Group, Kind: playbooktest.Host.Kind, Name: host}
		out := make([]playbook.Record, n)
		for i := range out {
			out[i] = record(t, about, fmt.Sprintf("proxy-%02d", i), `{}`)
		}
		return out
	}

	// The first of 256 grants names a host that two answers are about, and the others none but the last: 256
	// combinations before the last grant's.
	for _, tc := range []struct {
		name  string
		hosts string // that the last grant names
		want  playbook.Verdict
	}{
		{"of a keyed input, across the combinations before it", `[]`, tooManyAnswered},
		// A combination whose keyed input comes back lacking is not one past the limit; it keeps the pass from settling.
		{"not of a keyed input that comes back lacking", `["c.example"]`,
			playbook.Verdict{Resource: viewer, Outcome: warn, Message: unsettled}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grants := records(playbooktest.Grants, playbook.MaxCombinations, `{"hosts": []}`)
			grants[0] = record(t, viewer, grants[0].Source, `{"hosts": ["a.example"]}`)
			last := len(grants) - 1
			grants[last] = record(t, viewer, grants[last].Source, `{"hosts": `+tc.hosts+`}`)
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.Grants, grants...)
			ev.Set(playbooktest.HostAnswers, answers(t, "a.example", 2)...)
			require.Equal(t, tc.want, hostsAnswered.verdict(t, ev, viewer))
		})
	}

	// The limit stops the lookups: no key after the one whose records pass it is looked up, not even one that would
	// leave the input lacking.
	t.Run("before the next key is looked up", func(t *testing.T) {
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.Grants, record(t, viewer, rbac, `{"hosts": ["a.example", "b.example", "c.example"]}`))
		ev.Set(playbooktest.HostAnswers, append(answers(t, "a.example", 17), answers(t, "b.example", 16)...)...)
		require.Equal(t, tooManyAnswered, hostsAnswered.verdict(t, ev, viewer))
		require.Equal(t, 2, ev.KeyedCalls(playbooktest.HostAnswers))
	})
}

func TestTheCostLimitIsAnErrorThatNamesIt(t *testing.T) {
	f := review("costly")
	f.rules["costly"] = ruleOf(configv1alpha1.RuleOutcomePass,
		"role.items.all(a, role.items.all(b, role.items.all(c, a + b + c >= 0)))", "'never'", grantsInput)
	items := make([]any, 1000)
	for i := range items {
		items[i] = float64(i) // as JSON decodes a number
	}
	big := record(t, viewer, rbac, `{}`)
	big.Data = map[string]any{"items": items}
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.Grants, big)
	require.Equal(t, playbook.Verdict{
		Resource: viewer, Outcome: failure, Rule: "costly",
		Message: "the rule costly hit the limit of 1000000 on the cost of one expression",
	}, f.verdict(t, ev, viewer))
}

func TestRulesOnTheSubjectsEvidenceRunOncePerFinding(t *testing.T) {
	shop, canary, shopB := deploymentRef(clusterA, "shop"), deploymentRef(clusterA, "shop-canary"),
		deploymentRef(clusterB, "shop")
	configs := func(disabled ...bool) []playbook.Record {
		out := make([]playbook.Record, len(disabled))
		for i, d := range []playbook.Ref{shop, canary, shopB} {
			out[i] = record(t, d, "config", fmt.Sprintf(`{"featureDisabled": %t}`, disabled[i]))
		}
		return out
	}

	t.Run("evaluated once, for every resource", func(t *testing.T) {
		f := imageReview("seen", playbooktest.MitigatedByConfig, playbooktest.Affected)
		f.rules["seen"] = noteOf([]configv1alpha1.RuleInput{presenceInput}, "true", property("seen", "'yes'"))
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.Presence, record(t, image, "workloads", `{}`))
		ev.Set(playbooktest.WorkloadConfig, configs(true, false, false)...)
		want := []playbook.Verdict{mitigatedOn(shop), affectedOn(canary), affectedOn(shopB)}
		for i := range want {
			want[i].Properties = map[string]string{"seen": "yes"}
		}
		require.Equal(t, want, f.judge(t, ev, image, shop, canary, shopB).Verdicts)
		require.Equal(t, 1, ev.AboutCalls(playbooktest.Presence))
		require.Equal(t, 3, ev.AboutCalls(playbooktest.WorkloadConfig))
	})

	t.Run("not before a walk reaches it", func(t *testing.T) {
		f := imageReview(playbooktest.MitigatedByConfig, "runs")
		f.rules["runs"] = ruleOf(configv1alpha1.RuleOutcomeFail, "true", "'the image runs'", presenceInput)
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.Presence, record(t, image, "workloads", `{}`))
		ev.Set(playbooktest.WorkloadConfig, configs(true, true, true)...)
		require.Equal(t, []playbook.Verdict{mitigatedOn(shop), mitigatedOn(canary), mitigatedOn(shopB)},
			f.judge(t, ev, image, shop, canary, shopB).Verdicts)
		require.Zero(t, ev.AboutCalls(playbooktest.Presence))
	})
}

func TestResourceAndNamespaceInputsBindTheirOwnRecords(t *testing.T) {
	t.Run("a resource's", func(t *testing.T) {
		shop, canary := deploymentRef(clusterA, "shop"), deploymentRef(clusterA, "shop-canary")
		ev := &playbooktest.Evidence{}
		ev.Set(playbooktest.WorkloadConfig, record(t, shop, "config", `{"featureDisabled": true}`),
			record(t, canary, "config", `{"featureDisabled": false}`))
		require.Equal(t, []playbook.Verdict{mitigatedOn(shop), affectedOn(canary)},
			imageReview(playbooktest.MitigatedByConfig, playbooktest.Affected).judge(t, ev, image, shop, canary).Verdicts)
	})

	t.Run("a namespace's", func(t *testing.T) {
		admin := roleRef("admin")
		f := review("namespace-approved", playbooktest.Affected)
		f.pb.Spec.Report = append(f.pb.Spec.Report, playbooktest.APIKind(playbooktest.ClusterRole))
		f.rules["namespace-approved"] = ruleOf(configv1alpha1.RuleOutcomePass, "policy.approved", "'the namespace is approved'",
			configv1alpha1.RuleInput{Name: "policy", Type: playbooktest.NamespacePolicy})
		ev := &playbooktest.Evidence{}
		namespace := playbook.Ref{Cluster: clusterA, Kind: "Namespace", Name: teamA}
		ev.Set(playbooktest.NamespacePolicy, record(t, namespace, "policies", `{"approved": true}`))
		require.Equal(t, []playbook.Verdict{
			affectedOn(view),
			{Resource: admin, Outcome: pass, Rule: "namespace-approved", Message: "the namespace is approved"},
		}, f.judge(t, ev, admin, view, admin).Verdicts)
		require.Equal(t, 1, ev.AboutCalls(playbooktest.NamespacePolicy), "a cluster-scoped resource has no namespace to read")
	})
}

func TestKeysBindTheRecordsTheyName(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	host := func(cluster, namespace, name string) playbook.Ref {
		return playbook.Ref{Cluster: cluster, Group: playbooktest.Host.Group, Kind: playbooktest.Host.Kind, Namespace: namespace, Name: name}
	}
	answers := []playbook.Record{
		record(t, host("", "", "a.example"), "proxy", `{"internet": false}`),
		record(t, host(clusterA, teamA, "b.example"), "proxy", `{"internet": false}`),
		record(t, host(clusterB, "", "b.example"), "proxy", `{"internet": true}`),       // another cluster's
		record(t, host(clusterA, "team-b", "b.example"), "proxy", `{"internet": true}`), // another namespace's
	}
	byHosts := answersInput
	byHosts.Keys = ptr.To("exposure.hosts")
	hosts := []configv1alpha1.RuleInput{{Name: exposureName, Type: exposure}, byHosts}
	f := imageReview("exposed", "counted")
	f.catalog.SetType(exposure, about(playbooktest.Deployment))
	f.rules["exposed"] = ruleOf(configv1alpha1.RuleOutcomeFail, "answers.exists(a, a.internet)",
		"'a host answers the internet'", hosts...)
	f.rules["counted"] = ruleOf(configv1alpha1.RuleOutcomePass, "true", "'answers: ' + string(answers.size())", hosts...)
	counted := func(n int) playbook.Verdict {
		return playbook.Verdict{Resource: shop, Outcome: pass, Rule: "counted", Message: fmt.Sprintf("answers: %d", n)}
	}
	heldOpen := func(evidenceType string) playbook.Verdict {
		return playbook.Verdict{
			Resource: shop, Outcome: warn, Rule: "exposed",
			Message:    "held open: exposed couldn't run: no fresh record of " + evidenceType,
			Properties: missing(evidenceType),
		}
	}
	tests := []struct {
		name  string
		hosts string // the hosts of shop's exposure; "" for no record
		want  playbook.Verdict
	}{
		{"the records that name no cluster or the resource's, and no namespace or the resource's",
			`["a.example", "b.example"]`, counted(2)},
		{"a key with no record leaves the input missing", `["a.example", "c.example"]`, heldOpen(playbooktest.HostAnswers)},
		{"duplicate keys bind once", `["a.example", "a.example"]`, counted(1)},
		{"no keys bind an empty list", `[]`, counted(0)},
		{"keys aren't computed without the inputs before them", "", heldOpen(exposure)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.HostAnswers, answers...)
			if tc.hosts != "" {
				ev.Set(exposure, record(t, shop, "exposure", `{"hosts": `+tc.hosts+`}`))
			}
			require.Equal(t, []playbook.Verdict{tc.want}, f.judge(t, ev, image, shop).Verdicts)
		})
	}
}

// A type's records about each of its kinds bind the resources of that kind: exposure, about every kind of workload.
func TestATypeOfSeveralSubjectKindsBindsEachResourcesRecord(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	db := playbook.Ref{
		Cluster: clusterA, Group: playbooktest.StatefulSet.Group, Kind: playbooktest.StatefulSet.Kind, Namespace: teamA, Name: "db",
	}
	exposed := configv1alpha1.RuleInput{Name: "exposure", Type: exposure}
	f := imageReview("internet-facing", "internal")
	f.pb.Spec.Report = append(f.pb.Spec.Report, playbooktest.APIKind(playbooktest.StatefulSet))
	f.catalog.SetType(exposure, about(playbooktest.Deployment, playbooktest.StatefulSet))
	f.rules["internet-facing"] = ruleOf(configv1alpha1.RuleOutcomeFail, "exposure.internet", "'internet-facing'", exposed)
	f.rules["internal"] = ruleOf(configv1alpha1.RuleOutcomePass, "!exposure.internet", "'internal'", exposed)
	ev := &playbooktest.Evidence{}
	ev.Set(exposure, record(t, shop, "network", `{"internet": false}`), record(t, db, "network", `{"internet": true}`))
	require.Equal(t, []playbook.Verdict{
		{Resource: shop, Outcome: pass, Rule: "internal", Message: "internal"},
		{Resource: db, Outcome: fail, Rule: "internet-facing", Message: "internet-facing"},
	}, f.judge(t, ev, image, shop, db).Verdicts)
}

// A collector whose heartbeat is stale or gone could no longer say that its records still hold: they count as stale,
// whatever their maximum age.
func TestARecordOfACollectorOutOfReachDoesntSettle(t *testing.T) {
	f := roleReview()
	f.catalog.SetFresh(rbac, clusterA, false)
	require.Equal(t, playbook.Verdict{Resource: viewer, Outcome: warn, Message: unsettled},
		f.verdict(t, viewerEvidence(t), viewer))
}

// A findings source whose collector is unavailable says which collector, on which cluster, and since when: the expiry
// of the collector's last renewal there.
func TestStaleReasonNamesCollectorClusterAndSince(t *testing.T) {
	shop := deploymentRef(clusterA, "shop")
	const stale = "the findings source example.vulnerable-packages.v1alpha1 is stale: "
	expiry := time.Date(2026, 11, 28, 9, 12, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, cluster string
		expiry        time.Time // zero: the catalog holds no heartbeat of the collector there
		message       string
	}{
		{"a cluster's collector", clusterB, expiry,
			stale + "collector workloads on cluster cluster-b unavailable since 2026-11-28T09:12:00Z"},
		{"the hub's collector", "", expiry, stale + "collector workloads on the hub unavailable since 2026-11-28T09:12:00Z"},
		{"a collector without a heartbeat", clusterB, time.Time{},
			stale + "collector workloads on cluster cluster-b unavailable, with no heartbeat"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := cves()
			f.catalog.SetFresh("workloads", tc.cluster, false)
			if !tc.expiry.IsZero() {
				f.catalog.SetExpiry("workloads", tc.cluster, tc.expiry)
			}
			findings := record(t, image, "workloads", `{"vulnerabilities": []}`)
			findings.Cluster, findings.CoveragePercent = tc.cluster, ptr.To[int32](100)
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.VulnerablePackages, findings)
			require.Equal(t, []playbook.Verdict{ownResult(shop, failure, tc.message,
				because(fleetv1alpha1.ReasonFindingsStale, nil))}, f.judge(t, ev, image, shop).Verdicts)
		})
	}
}

func TestARuleReadsTheEnvelopeOfItsRecords(t *testing.T) {
	f := review("envelope")
	f.rules["envelope"] = noteOf([]configv1alpha1.RuleInput{grantsInput}, "true",
		property("subject", "meta.role.subject.cluster + '/' + meta.role.subject.namespace + '/' + meta.role.subject.name"),
		property("source", "meta.role.source"),
		property("time", "string(meta.role.time)"),
		property("coverage", "has(meta.role.coveragePercent) ? string(meta.role.coveragePercent) : 'unset'"),
		// A ref leaves out its empty fields, as a cluster-scoped resource's namespace.
		property("resources", "meta.role.resources.map(r, has(r.namespace) ? r.namespace + '/' + r.name : r.name).join(', ')"),
	)
	grants := record(t, viewer, rbac, viewerGrants)
	grants.Resources = []playbook.Ref{view, deploymentRef(clusterA, "shop")}
	for _, tc := range []struct {
		name     string
		coverage *int32
		want     string
	}{
		{"without its coverage", nil, "unset"},
		{"with its coverage", ptr.To[int32](80), "80"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grants.CoveragePercent = tc.coverage
			ev := &playbooktest.Evidence{}
			ev.Set(playbooktest.Grants, grants)
			require.Equal(t, map[string]string{
				"subject": "cluster-a/team-a/viewer", "source": rbac, "time": "2026-11-28T10:00:00Z", "coverage": tc.want,
				"resources": "view, team-a/shop",
			}, f.verdict(t, ev, viewer).Properties)
		})
	}
}

func TestANotReadyPlaybookGivesEachResourceOneError(t *testing.T) {
	f := roleReview()
	delete(f.rules, playbooktest.ReadOnly)
	admin, adminB := roleRef("admin"), roleRef("admin")
	adminB.Cluster = clusterB
	ev := viewerEvidence(t)
	got, err := f.compile(t).Judge(t.Context(), f.input(ev, admin, admin, adminB))
	require.NoError(t, err)
	message := "the playbook isn't Ready: the Rule read-only doesn't exist"
	require.Equal(t, playbook.Judgement{Verdicts: []playbook.Verdict{
		ownResult(admin, failure, message, because(fleetv1alpha1.ReasonPlaybookNotReady, nil)),
		ownResult(adminB, failure, message, because(fleetv1alpha1.ReasonPlaybookNotReady, nil)),
	}}, got)
	require.Zero(t, ev.AboutCalls(playbooktest.Grants))
}

func TestNoResourceNoVerdict(t *testing.T) {
	ev := viewerEvidence(t)
	got := roleReview().judge(t, ev, viewer)
	require.Empty(t, got.Verdicts)
	require.True(t, got.NextExpiry.IsZero())
	require.Zero(t, ev.AboutCalls(playbooktest.Grants))
}

func TestAnEvidenceErrorFailsTheJudgement(t *testing.T) {
	errDown := errors.New("the hub's API server is down")
	t.Run("the records about the subject or a resource", func(t *testing.T) {
		f := roleReview()
		ev := viewerEvidence(t)
		ev.Fail(errDown)
		_, err := f.compile(t).Judge(t.Context(), f.input(ev, viewer, viewer))
		require.ErrorIs(t, err, errDown)
	})
	t.Run("the records that a key names", func(t *testing.T) {
		byName := answersInput
		byName.Key = ptr.To("'a.example'")
		f := review("internal")
		f.rules["internal"] = ruleOf(configv1alpha1.RuleOutcomePass, "!answers.internet", "'internal'", byName)
		ev := &playbooktest.Evidence{}
		ev.Fail(errDown)
		_, err := f.compile(t).Judge(t.Context(), f.input(ev, viewer, viewer))
		require.ErrorIs(t, err, errDown)
		require.Equal(t, 1, ev.KeyedCalls(playbooktest.HostAnswers))
	})
}

// Without the time of the judgement, every record would read as fresh.
func TestAJudgementWithoutATimeIsRefused(t *testing.T) {
	f := roleReview()
	ev := viewerEvidence(t)
	in := f.input(ev, viewer, viewer)
	in.Now = time.Time{}
	got, err := f.compile(t).Judge(t.Context(), in)
	require.EqualError(t, err, "the judgement needs Input.Now, without which every record would read as fresh")
	require.Empty(t, got.Verdicts)
	require.Zero(t, ev.AboutCalls(playbooktest.Grants))
}

// Without the maximum ages, the judgement couldn't tell a stale record; it refuses, since a panic in the hub's own run
// workers isn't recovered as a reconciler's is.
func TestAJudgementWithoutMaximumAgesIsRefused(t *testing.T) {
	f := roleReview()
	ev := viewerEvidence(t)
	in := f.input(ev, viewer, viewer)
	in.MaxAge = nil
	got, err := f.compile(t).Judge(t.Context(), in)
	require.EqualError(t, err, "the judgement needs Input.MaxAge, without which it can't tell a stale record")
	require.Empty(t, got.Verdicts)
	require.Zero(t, ev.AboutCalls(playbooktest.Grants))
}

// Without the collectors' freshness, a record of a collector out of reach would read as fresh.
func TestAJudgementWithoutTheCollectorsFreshnessIsRefused(t *testing.T) {
	f := roleReview()
	ev := viewerEvidence(t)
	in := f.input(ev, viewer, viewer)
	in.Fresh = nil
	got, err := f.compile(t).Judge(t.Context(), in)
	require.EqualError(t, err, "the judgement needs Input.Fresh, without which it can't tell a collector out of reach")
	require.Empty(t, got.Verdicts)
	require.Zero(t, ev.AboutCalls(playbooktest.Grants))
}

// Without when the collectors' heartbeats went stale, a stale findings source couldn't say since when.
func TestAJudgementWithoutTheCollectorsExpiriesIsRefused(t *testing.T) {
	f := roleReview()
	ev := viewerEvidence(t)
	in := f.input(ev, viewer, viewer)
	in.Expiry = nil
	got, err := f.compile(t).Judge(t.Context(), in)
	require.EqualError(t, err,
		"the judgement needs Input.Expiry, without which it can't say since when a collector is unavailable")
	require.Empty(t, got.Verdicts)
	require.Zero(t, ev.AboutCalls(playbooktest.Grants))
}

// A judgement that was cancelled isn't a rule that failed: it gives no verdict that could be stored as an error.
func TestACancelledJudgementGivesNoVerdict(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f := roleReview()
	got, err := f.compile(t).Judge(ctx, f.input(viewerEvidence(t), viewer, viewer))
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, got.Verdicts)
}

func TestOutcomeMapsEachWordAndAnUnknownOneToError(t *testing.T) {
	for in, want := range map[configv1alpha1.RuleOutcome]fleetv1alpha1.Outcome{
		configv1alpha1.RuleOutcomePass: fleetv1alpha1.OutcomePass,
		configv1alpha1.RuleOutcomeFail: fleetv1alpha1.OutcomeFail,
		configv1alpha1.RuleOutcomeWarn: fleetv1alpha1.OutcomeWarn,
		configv1alpha1.RuleOutcomeSkip: fleetv1alpha1.OutcomeSkip,
		"Unknown":                      fleetv1alpha1.OutcomeError,
		"":                             fleetv1alpha1.OutcomeError,
	} {
		require.Equal(t, want, playbook.Outcome(in), string(in))
	}
}

func TestARuleThatCantRunMarksItsWarn(t *testing.T) {
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.Attest, record(t, viewer, "attest", `{"verdict": "good"}`))
	got := review(fromVerdict, attested).verdict(t, ev, viewer)
	require.Equal(t, playbooktest.Grants, got.Properties[fleetv1alpha1.PropertyMissingEvidence])
	got = review(attestedBad, fromVerdict).verdict(t, verdictEvidence(t, "Pass"), viewer)
	require.Equal(t, playbooktest.Attest, got.Properties[fleetv1alpha1.PropertyMissingEvidence], "a pass turned warn")
}

func TestTheEngineKeyWinsOverARulesProperty(t *testing.T) {
	f := review(attestedBad, fromVerdict)
	f.rules[notedRule] = noteOf(nil, "1 == 1", property(fleetv1alpha1.PropertyMissingEvidence, "'x'"))
	f.pb.Spec.Rules = append(f.pb.Spec.Rules, configv1alpha1.PlaybookRule{Rule: notedRule})
	held := f.verdict(t, verdictEvidence(t, "Pass"), viewer)
	require.Equal(t, warn, held.Outcome)
	require.Equal(t, playbooktest.Attest, held.Properties[fleetv1alpha1.PropertyMissingEvidence])

	g := review(fromVerdict, playbooktest.ReadOnly)
	g.rules[notedRule] = f.rules[notedRule]
	g.pb.Spec.Rules = append(g.pb.Spec.Rules, configv1alpha1.PlaybookRule{Rule: notedRule})
	settled := g.verdict(t, verdictEvidence(t, "Fail"), viewer)
	require.Equal(t, fail, settled.Outcome)
	require.NotContains(t, settled.Properties, fleetv1alpha1.PropertyMissingEvidence)
}

func TestATriageRuleWithoutAProducerHoldsEveryPassOpen(t *testing.T) {
	const triageType = "example.triage.v1alpha1"
	f := review(playbooktest.ReadOnly)
	f.rules["triaged"] = &configv1alpha1.Rule{Spec: configv1alpha1.RuleSpec{
		Inputs:    []configv1alpha1.RuleInput{{Name: "triage", Type: triageType}},
		Condition: "1 == 1", OutcomeExpression: ptr.To("triage.verdict"),
	}}
	f.pb.Spec.Rules = entries([]string{"triaged", playbooktest.ReadOnly})
	require.Equal(t, []string{"triaged"}, f.compile(t).Readiness().Unfed)
	ev := &playbooktest.Evidence{}
	ev.Set(playbooktest.Grants, record(t, viewer, "a", viewerGrants))
	got := f.verdict(t, ev, viewer)
	require.Equal(t, warn, got.Outcome)
	require.Equal(t, triageType, got.Properties[fleetv1alpha1.PropertyMissingEvidence])
}
