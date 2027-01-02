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

package check_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/check"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/proposal"
)

const (
	sbomType     = "ch.bedag.vexplain.sbom.v1"
	presenceType = "ch.bedag.vexplain.presence.v1"
	fetch        = "advisories__fetch"
	group        = "vexplain.bedag.ch"
	image        = "sha256:aa11"

	// The IDs of a run's entries.
	ev1, ev2, ev3, ev4, ev5, ev6, ev9 = "ev-1", "ev-2", "ev-3", "ev-4", "ev-5", "ev-6", "ev-9"

	pass = string(triagev1alpha1.OutcomePass)
	fail = string(triagev1alpha1.OutcomeFail)
	warn = string(triagev1alpha1.OutcomeWarn)
	skip = string(triagev1alpha1.OutcomeSkip)

	// The checks that the code makes, by the name of their problems.
	outcomeCheck     = "Outcome"
	textCheck        = "Text"
	claimsCheck      = "Claims"
	citationCheck    = "Citation"
	supportCheck     = "Support"
	validationsCheck = "Validations"
)

var at = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// theCase is the case that every proposal here is about.
var theCase = cases.Case{
	Playbook:   "container-cves",
	Subject:    triagev1alpha1.Subject{Group: group, Kind: "Image", Name: image},
	FindingKey: map[string]string{"vulnerabilityID": "CVE-2026-0001"},
	Finding:    map[string]any{"vulnerabilityID": "CVE-2026-0001"},
	Results:    cases.Results{Warn: 2, Clusters: 1, Namespaces: 1, Resources: 2},
}

// The two validations of the design's playbook, as it writes them.
var designs = []configv1beta1.TriageValidation{
	{
		Name:       "sbom-covers-the-image",
		Expression: `evidence.sbom.exists(r, !r.stale && r.coveragePercent >= 90)`,
		Message:    "The SBOM covers less than 90% of the image, so a pass or a skip can't be proposed.",
	},
	{
		Name: "pass-cites-the-sbom-and-an-advisory",
		Expression: `proposal.cited.exists(e, e.name == "sbom") && ` +
			`proposal.cited.exists(e, e.kind == "ToolResult" && e.tool == "advisories__fetch")`,
		Message: "A pass must cite the SBOM and an advisory page.",
	},
}

// sbom is an Evidence entry: the image's fresh SBOM, which covers so much of it.
func sbom(id string, coveragePercent int32) ledger.Entry {
	return ledger.Entry{
		ID: id, Kind: fleetv1alpha1.LedgerEntryEvidence, OK: true, Time: at,
		Record: &evidence.Record{
			Type: sbomType, Source: "sbom", Cluster: ptr.To("cluster-a"),
			Subject:   fleetv1beta1.ObjectRef{Group: ptr.To(group), Kind: "Image", Name: image},
			Resources: []fleetv1beta1.ObjectRef{{Cluster: ptr.To("cluster-a"), Kind: "Pod", Namespace: ptr.To("team-a"), Name: "app"}},
			Time:      at, CoveragePercent: &coveragePercent,
		},
		Output: []byte(`{"packages":[{"name":"libbrotli1","version":"1.0.9-2+deb12u2"}]}`),
	}
}

// stale is e with a record that went stale.
func stale(e ledger.Entry) ledger.Entry {
	r := *e.Record
	r.StaleSince = &at
	e.Record = &r
	return e
}

// call is a ToolResult entry: a fetch of an advisory's page, which succeeded or failed.
func call(id string, ok bool) ledger.Entry {
	return ledger.Entry{
		ID: id, Kind: fleetv1alpha1.LedgerEntryToolResult, Tool: fetch, OK: ok, Time: at,
		Output: []byte("the advisory's page"),
	}
}

// given is a Context entry.
func given(id string) ledger.Entry {
	return ledger.Entry{ID: id, Kind: fleetv1alpha1.LedgerEntryContext, OK: true, Time: at, Output: []byte("the procedure")}
}

// citing is a proposal of the outcome with one claim, which cites the entries.
func citing(outcome string, ids ...string) proposal.Proposal {
	return proposal.Proposal{
		Outcome: outcome,
		Message: "libbrotli1 1.0.9-2+deb12u2 holds the fix for CVE-2026-0001",
		Summary: "The installed version is the one that the distribution's advisory names as fixed.",
		Claims:  []proposal.Claim{{Text: "The image installs libbrotli1 1.0.9-2+deb12u2 on Debian 12.", EvidenceIDs: ids}},
	}
}

// section is a playbook's triage section with the validations: it includes the SBOM and the presence records, and lets
// the agent ask for the exposure.
func section(vs ...configv1beta1.TriageValidation) *configv1beta1.PlaybookTriage {
	return &configv1beta1.PlaybookTriage{
		Evidence: &configv1beta1.TriageEvidence{
			Include: []configv1beta1.TriageEvidenceType{
				{Name: "sbom", Type: sbomType}, {Name: "presence", Type: presenceType}},
			OnDemand: []configv1beta1.TriageEvidenceType{{Name: "exposure", Type: "ch.bedag.vexplain.exposure.v1"}},
		},
		Validations: vs,
	}
}

func compiled(t *testing.T, vs ...configv1beta1.TriageValidation) *check.Validations {
	t.Helper()
	v, err := check.Compile(section(vs...))
	require.NoError(t, err)
	return v
}

// held is a playbook's validations that every proposal meets, for the tests of what the code checks.
func held(t *testing.T) *check.Validations {
	t.Helper()
	return compiled(t, configv1beta1.TriageValidation{Name: "holds", Expression: "true", Message: "It always holds."})
}

// checks returns the checks of the problems, in their order.
func checks(problems []check.Problem) []string {
	names := make([]string, len(problems))
	for i, p := range problems {
		names[i] = p.Check
	}
	return names
}

func TestAClaimMustCiteAnEntryThatExistsAndSucceeded(t *testing.T) {
	entries := []ledger.Entry{sbom(ev1, 95), call(ev2, false), given(ev3)}
	for _, id := range []string{ev9, ev2, "", "ev-01"} {
		problems := check.Check(citing(fail, ev1, id, id), theCase, entries, "", nil)
		require.Equal(t, []string{citationCheck}, checks(problems), id)
		require.Contains(t, problems[0].Message, fmt.Sprintf("%q", id))
	}
	// The ID is the model's own text, and a long one is cut.
	problems := check.Check(citing(fail, strings.Repeat("9", 4096)), theCase, entries, "", nil)
	require.Equal(t, []string{citationCheck}, checks(problems))
	require.Less(t, len(problems[0].Message), 256)

	// Each of them is named, once and in the order in which the claims cite them.
	p := citing(fail, ev9, ev1)
	p.Claims = append(p.Claims, proposal.Claim{Text: "The advisory names the fixed version.", EvidenceIDs: []string{ev2, ev9}})
	problems = check.Check(p, theCase, entries, "", nil)
	require.Equal(t, []string{citationCheck, citationCheck}, checks(problems))
	require.Contains(t, problems[0].Message, `"ev-9"`)
	require.Contains(t, problems[1].Message, `"ev-2"`)
}

func TestAPassNeedsMoreThanContext(t *testing.T) {
	recordless := sbom(ev6, 95)
	recordless.Record = nil
	entries := []ledger.Entry{
		sbom(ev1, 95), stale(sbom(ev2, 95)), given(ev3), call(ev4, false), call(ev5, true),
		recordless,
	}
	for _, outcome := range []string{pass, skip} {
		for _, tc := range []struct {
			name  string
			cited []string
			want  []string
		}{
			{"only context", []string{ev3}, []string{supportCheck}},
			{"only a stale record", []string{ev2}, []string{supportCheck}},
			{"only a failed call", []string{ev4}, []string{citationCheck, supportCheck}},
			{"a stale record and context", []string{ev2, ev3}, []string{supportCheck}},
			{"evidence whose record is unknown", []string{ev6}, []string{supportCheck}},
			{"nothing", nil, []string{supportCheck}},
			{"a fresh record", []string{ev1}, []string{}},
			{"a tool's result", []string{ev5}, []string{}},
			{"context and a tool's result", []string{ev3, ev5}, []string{}},
		} {
			problems := check.Check(citing(outcome, tc.cited...), theCase, entries, "", held(t))
			require.Equal(t, tc.want, checks(problems), "%s: %s", outcome, tc.name)
		}
	}
	// A fail or a warn may rest on context alone.
	for _, outcome := range []string{fail, warn} {
		require.Empty(t, check.Check(citing(outcome, ev3), theCase, entries, "", held(t)), outcome)
	}
}

// Only a fresh record and a tool's result support a pass: an entry of any other kind, a submission or one that this
// version doesn't know, supports nothing.
func TestAPassRestsOnlyOnTheKindsThatSupportIt(t *testing.T) {
	submitted := call(ev1, true)
	submitted.Kind = fleetv1alpha1.LedgerEntrySubmission
	invented := call(ev2, true)
	invented.Kind = "Proof"
	entries := []ledger.Entry{submitted, invented}
	for _, id := range []string{ev1, ev2} {
		for _, outcome := range []string{pass, skip} {
			require.Equal(t, []string{supportCheck}, checks(check.Check(citing(outcome, id), theCase, entries, "", held(t))),
				"%s citing %s", outcome, id)
		}
	}
}

// A validation that holds over an empty list, as an all() does, gives no pass: the pass has nothing to cite.
func TestAValidationThatHoldsVacuouslyGivesNoPass(t *testing.T) {
	v := compiled(t, configv1beta1.TriageValidation{Name: "all-covered",
		Expression: `proposal.cited.all(e, e.kind == "Evidence" && e.coveragePercent >= 90)`, Message: "Every record must cover."})
	for _, outcome := range []string{pass, skip} {
		problems := check.Check(citing(outcome), theCase, nil, "", v)
		require.NotEmpty(t, problems, outcome)
		require.Contains(t, checks(problems), supportCheck, outcome)
	}
}

func TestAPlaybookWithoutValidationsGetsNoPassAndNoSkip(t *testing.T) {
	entries := []ledger.Entry{sbom(ev1, 95)}
	for _, none := range []*check.Validations{nil, compiled(t)} {
		for _, outcome := range []string{pass, skip} {
			require.Equal(t, []string{validationsCheck}, checks(check.Check(citing(outcome, ev1), theCase, entries, "", none)), outcome)
		}
		for _, outcome := range []string{fail, warn} {
			require.Empty(t, check.Check(citing(outcome, ev1), theCase, entries, "", none), outcome)
		}
	}
}

func TestTheDesignsTwoValidations(t *testing.T) {
	v := compiled(t, designs...)
	covered := []ledger.Entry{sbom(ev1, 95), given(ev2), call(ev3, true)}
	require.Equal(t,
		[]check.Problem{{Check: designs[1].Name, Message: designs[1].Message}},
		check.Check(citing(pass, ev1), theCase, covered, "", v))

	sparse := []ledger.Entry{sbom(ev1, 80), given(ev2), call(ev3, true)}
	// Both are reported, in the playbook's order.
	require.Equal(t, []string{designs[0].Name, designs[1].Name}, checks(check.Check(citing(skip, ev1), theCase, sparse, "", v)))

	// A fail and a warn run neither.
	require.Empty(t, check.Check(citing(warn, ev1), theCase, sparse, "", v))

	// An SBOM whose coverage nobody knows covers nothing.
	unknown := sbom(ev1, 0)
	unknown.Record.CoveragePercent = nil
	entries := []ledger.Entry{unknown, given(ev2), call(ev3, true)}
	require.Equal(t, []string{designs[0].Name}, checks(check.Check(citing(pass, ev1, ev3), theCase, entries, "", v)))
}

func TestAValidationThatErrsRejects(t *testing.T) {
	const message = "Every entry must be covered."
	notJSON := sbom(ev1, 95)
	notJSON.Output = []byte("libbrotli1 1.0.9-2+deb12u2")
	unknown := sbom(ev2, 0)
	unknown.Record.CoveragePercent = nil
	many := make([]ledger.Entry, 200)
	for i := range many {
		many[i] = sbom(fmt.Sprintf("ev-%d", i+1), 95)
	}
	for _, tc := range []struct {
		name, expression string
		entries          []ledger.Entry
		want             string
	}{
		{
			"a field that a record lacks", "evidence.sbom.all(r, r.coveragePercent >= 90)",
			[]ledger.Entry{sbom(ev1, 95), unknown},
			message + " (the validation's expression failed: there is no field coveragePercent)",
		},
		{
			"the data of a record that is no JSON",
			`evidence.sbom.exists(r, r.data.packages.exists(p, p.name == "libbrotli1"))`,
			[]ledger.Entry{notJSON},
			message + " (the validation's expression failed: there is no field data)",
		},
		{
			"past the cost limit",
			"evidence.sbom.all(a, evidence.sbom.all(b, evidence.sbom.all(c, a.ok && b.ok && c.ok)))", many,
			message + " (the validation's expression hit the cost limit)",
		},
		{
			"no boolean", "proposal.message", []ledger.Entry{sbom(ev1, 95)},
			message + " (the validation's expression gave no boolean)",
		},
	} {
		v := compiled(t, configv1beta1.TriageValidation{Name: "covered", Expression: tc.expression, Message: message})
		for _, outcome := range []string{pass, skip} {
			require.Equal(t,
				[]check.Problem{{Check: "covered", Message: tc.want}},
				check.Check(citing(outcome, ev1), theCase, tc.entries, "", v), "%s: %s", outcome, tc.name)
		}
	}
}

func TestEveryProblemIsReportedAtOnce(t *testing.T) {
	entries := []ledger.Entry{sbom(ev1, 95)}
	p := citing(pass)
	p.Message, p.Claims = "", nil
	problems := check.Check(p, theCase, entries, "", held(t))
	require.Equal(t, []string{textCheck, claimsCheck, supportCheck}, checks(problems))
	for _, problem := range problems {
		require.NotEmpty(t, problem.Message, problem.Check)
	}
	// The playbook's validations come after the code's checks, and the same input gives the same answer.
	p = citing(pass, ev9)
	p.Summary = ""
	want := []string{textCheck, citationCheck, supportCheck, designs[0].Name, designs[1].Name}
	sparse := []ledger.Entry{sbom(ev1, 80)}
	require.Equal(t, want, checks(check.Check(p, theCase, sparse, "", compiled(t, designs...))))
	require.Equal(t, check.Check(p, theCase, sparse, "", compiled(t, designs...)), check.Check(p, theCase, sparse, "", compiled(t, designs...)))
}

func TestAnUnknownOutcomeIsRefused(t *testing.T) {
	entries := []ledger.Entry{sbom(ev1, 95)}
	for _, outcome := range []string{"pass", "NotAffected", "", "PASS", "Pass "} {
		require.Equal(t, []string{outcomeCheck}, checks(check.Check(citing(outcome, ev1), theCase, entries, "", held(t))), outcome)
		// Whatever isn't known as a fail or a warn is held to what a pass needs, so that one repair can fix all.
		require.Equal(t, []string{outcomeCheck, supportCheck, validationsCheck},
			checks(check.Check(citing(outcome), theCase, entries, "", nil)), outcome)
	}
}

func TestTheTextsAreHeldToTheSchemasLengths(t *testing.T) {
	entries := []ledger.Entry{sbom(ev1, 95)}
	// A character of two bytes: the bounds count characters.
	long := func(n int) string { return strings.Repeat("é", n) }
	longest := func() proposal.Proposal {
		p := proposal.Proposal{
			Outcome: fail, Message: long(proposal.MaxMessageLength), Summary: long(proposal.MaxSummaryLength),
			Remediation: long(proposal.MaxRemediationLength), Properties: map[string]string{},
		}
		for range proposal.MaxClaims {
			p.Claims = append(p.Claims, proposal.Claim{
				Text: long(proposal.MaxClaimLength), EvidenceIDs: slicesOf(ev1, proposal.MaxEvidenceIDs),
			})
		}
		for i := range proposal.MaxProperties - 1 {
			p.Properties[fmt.Sprintf("p%d", i)] = long(proposal.MaxPropertyValueLength)
		}
		p.Properties[strings.Repeat("a", proposal.MaxPropertyNameLength)] = ""
		return p
	}
	require.Empty(t, check.Check(longest(), theCase, entries, "", nil))

	for name, mutate := range map[string]func(*proposal.Proposal){
		"an empty message":                  func(p *proposal.Proposal) { p.Message = "" },
		"a long message":                    func(p *proposal.Proposal) { p.Message += "a" },
		"an empty summary":                  func(p *proposal.Proposal) { p.Summary = "" },
		"a long summary":                    func(p *proposal.Proposal) { p.Summary += "a" },
		"one claim too many":                func(p *proposal.Proposal) { p.Claims = append(p.Claims, p.Claims[0]) },
		"a long claim":                      func(p *proposal.Proposal) { p.Claims[3].Text += "a" },
		"an empty claim":                    func(p *proposal.Proposal) { p.Claims[3].Text = "" },
		"one cited entry too many":          func(p *proposal.Proposal) { p.Claims[3].EvidenceIDs = append(p.Claims[3].EvidenceIDs, ev1) },
		"a long remediation":                func(p *proposal.Proposal) { p.Remediation += "a" },
		"one property too many":             func(p *proposal.Proposal) { p.Properties["one-more"] = "" },
		"a long property's name":            func(p *proposal.Proposal) { delete(p.Properties, "p0"); p.Properties[strings.Repeat("a", 64)] = "" },
		"a property's name of another form": func(p *proposal.Proposal) { delete(p.Properties, "p0"); p.Properties["-vex"] = "" },
		"a property without a name":         func(p *proposal.Proposal) { delete(p.Properties, "p0"); p.Properties[""] = "" },
		"a long value of a property":        func(p *proposal.Proposal) { p.Properties["p0"] += "a" },
	} {
		p := longest()
		mutate(&p)
		problems := check.Check(p, theCase, entries, "", nil)
		require.Equal(t, []string{textCheck}, checks(problems), name)
		require.NotEmpty(t, problems[0].Message, name)
	}

	// Each text has a problem of its own, and those of the properties come in the order of their names.
	p := longest()
	p.Message, p.Summary = "", ""
	p.Properties = map[string]string{"b": long(proposal.MaxPropertyValueLength + 1), "a": long(proposal.MaxPropertyValueLength + 1)}
	problems := check.Check(p, theCase, entries, "", nil)
	require.Equal(t, []string{textCheck, textCheck, textCheck, textCheck}, checks(problems))
	require.Contains(t, problems[2].Message, `"a"`)
	require.Contains(t, problems[3].Message, `"b"`)
}

// slicesOf returns n times s.
func slicesOf(s string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = s
	}
	return out
}

func TestWhatAValidationReads(t *testing.T) {
	recordless := sbom(ev5, 95)
	recordless.Record = nil
	whole := []ledger.Entry{sbom(ev1, 95), stale(sbom(ev2, 95)), call(ev3, true), given(ev4)}
	p := citing(pass, ev3, ev1, ev3, ev4, ev9)
	p.Properties = map[string]string{"vex.status": "not_affected"}
	reads := func(p proposal.Proposal, entries []ledger.Entry, expression string) {
		t.Helper()
		v := compiled(t, configv1beta1.TriageValidation{Name: "reads", Expression: expression, Message: "It reads another value."})
		// The ID that names no entry is the one problem.
		require.Equal(t, []string{citationCheck}, checks(check.Check(p, theCase, entries, "", v)), expression)
	}
	for _, expression := range []string{
		`proposal.outcome == "Pass" && proposal.message.startsWith("libbrotli1") && proposal.summary.startsWith("The installed")`,
		`proposal.remediation == "" && proposal.properties == {"vex.status": "not_affected"}`,
		`proposal.claims.size() == 1 && proposal.claims[0].text.startsWith("The image")`,
		`proposal.claims[0].evidenceIDs == ["ev-3", "ev-1", "ev-3", "ev-4", "ev-9"]`,
		// Each cited entry once, in the order of the IDs; an ID that names no entry is in no list.
		`proposal.cited.map(e, e.id) == ["ev-1", "ev-3", "ev-4"]`,
		`proposal.cited.map(e, e.kind) == ["Evidence", "ToolResult", "Context"]`,
		`proposal.cited.all(e, e.ok && !e.stale) && proposal.cited.map(e, e.tool) == ["", "advisories__fetch", ""]`,
		`proposal.cited[0] == evidence.sbom[0]`,
		// What isn't a record has no envelope and no data.
		`proposal.cited.filter(e, has(e.type) || has(e.coveragePercent) || has(e.data)).map(e, e.id) == ["ev-1"]`,
		`evidence.sbom.map(r, r.id) == ["ev-1", "ev-2"] && evidence.sbom.map(r, r.stale) == [false, true]`,
		`evidence.sbom.all(r, r.name == "sbom" && r.kind == "Evidence" && r.tool == "" && r.ok)`,
		`evidence.sbom[0].type == "ch.bedag.vexplain.sbom.v1" && evidence.sbom[0].source == "sbom"`,
		`evidence.sbom[0].cluster == "cluster-a" && evidence.sbom[0].coveragePercent == 95`,
		`evidence.sbom[0].time == timestamp("2026-03-01T12:00:00Z")`,
		`evidence.sbom[0].subject.kind == "Image" && evidence.sbom[0].subject.name == "sha256:aa11"`,
		`evidence.sbom[0].subject.group == case.subject.group && evidence.sbom[0].subject.group == "vexplain.bedag.ch"`,
		// An absent field of a subject or a resource is "", as in the case.
		`evidence.sbom[0].subject.cluster == "" && evidence.sbom[0].subject.namespace == ""`,
		`evidence.sbom[0].resources.size() == 1 && evidence.sbom[0].resources[0].group == ""`,
		`evidence.sbom[0].resources.exists(r, r.cluster == "cluster-a" && r.kind == "Pod" && r.namespace == "team-a" && r.name == "app")`,
		`evidence.sbom[0].data.packages[0].name == "libbrotli1"`,
		`case.playbook == "container-cves" && case.results.warn == 2 && case.finding.vulnerabilityID == "CVE-2026-0001"`,
	} {
		reads(p, whole, expression)
	}
	// Evidence without its record isn't known to be fresh, so it is stale.
	reads(citing(pass, ev1, ev5, ev9), []ledger.Entry{sbom(ev1, 95), recordless},
		`proposal.cited.map(e, e.stale) == [false, true] && proposal.cited[1].name == "" && !has(proposal.cited[1].data)`)
}

func TestCompileRefusesAValidationThatDoesNotCompile(t *testing.T) {
	for name, expression := range map[string]string{
		"no CEL":              `evidence.sbom.exists(r, r.kind ==`,
		"an unknown variable": `records.size() > 0`,
		"no boolean":          `"Pass"`,
	} {
		v, err := check.Compile(section(
			designs[0], configv1beta1.TriageValidation{Name: "broken", Expression: expression, Message: "It is broken."}))
		require.ErrorContains(t, err, "validations[broken]", name)
		require.Nil(t, v, name)
	}
}

func TestTriageFindsWhatIsWrong(t *testing.T) {
	require.NoError(t, check.Triage(sampleTriage(t)))
	require.NoError(t, check.Triage(&configv1beta1.PlaybookTriage{}), "a section without an expression")

	for name, tc := range map[string]struct {
		change func(*configv1beta1.PlaybookTriage)
		want   []string // the place first
	}{
		"a match condition": {func(s *configv1beta1.PlaybookTriage) {
			s.MatchConditions = []configv1beta1.MatchCondition{{Name: "only-open", Expression: "case.results.warn >"}}
		}, []string{"matchConditions[only-open]: ", "Syntax error"}},
		"a match condition that reads evidence": {func(s *configv1beta1.PlaybookTriage) {
			s.MatchConditions = []configv1beta1.MatchCondition{{Name: "with-sbom", Expression: "evidence.sbom.size() > 0"}}
		}, []string{"matchConditions[with-sbom]: ", "undeclared reference to 'evidence'"}},
		"a key under include": {func(s *configv1beta1.PlaybookTriage) {
			s.Evidence.Include[1].Key = ptr.To("finding.packageID")
		}, []string{"the key of " + presenceType + ": ", "undeclared reference to 'finding'"}},
		"a key under onDemand": {func(s *configv1beta1.PlaybookTriage) {
			s.Evidence.OnDemand[0].Key = ptr.To("case.results.warn > 0")
		}, []string{"the key of ch.bedag.vexplain.exposure.v1: ", "gives bool, not string"}},
		"a validation": {func(s *configv1beta1.PlaybookTriage) {
			s.Validations[0].Expression = "evidence.sbon.exists(r, true)"
		}, []string{"validations[shop]: ", `no type under include has the name "sbon"`}},
	} {
		t.Run(name, func(t *testing.T) {
			triage := section(configv1beta1.TriageValidation{Name: "shop", Expression: notInShop, Message: "m"})
			require.NoError(t, check.Triage(triage))
			tc.change(triage)

			err := check.Triage(triage)

			require.Error(t, err)
			require.True(t, strings.HasPrefix(err.Error(), tc.want[0]), err.Error())
			require.ErrorContains(t, err, tc.want[1])
			require.NotContains(t, err.Error(), "\n")
		})
	}
}
