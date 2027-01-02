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
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/check"
	"github.com/bedag/vexplain/internal/agent/ledger"
)

const (
	// notInShop wants something absent: the image runs nowhere in the namespace shop.
	notInShop = `!evidence.presence.exists(r, r.data.workloads.exists(w, w.namespace == "shop"))`

	// The problem of a validation whose expression is false, and of one whose expression fails.
	refused = "Refused."
	failed  = refused + " (the validation's expression failed)"
)

// presence is an Evidence entry: the image's presence record of the cluster, with one workload in the namespace.
func presence(id, cluster, namespace string) ledger.Entry {
	e := sbom(id, 100)
	e.Record.Type, e.Record.Source, e.Record.Cluster = presenceType, "workloads", ptr.To(cluster)
	e.Output = fmt.Appendf(nil, `{"workloads":[{"namespace":%q,"name":"web"}]}`, namespace)
	return e
}

// problemOf is the problem of a validation with the expression for a pass over the entries that cites ids, and "" for
// none.
func problemOf(t *testing.T, expression string, entries []ledger.Entry, finding string, ids ...string) string {
	t.Helper()
	v := compiled(t, configv1beta1.TriageValidation{Name: "v", Expression: expression, Message: refused})
	problems := check.Check(citing(pass, ids...), theCase, entries, finding, v)
	if len(problems) == 0 {
		return ""
	}
	require.Equal(t, []string{"v"}, checks(problems), expression)
	return problems[0].Message
}

func TestAWrongExpressionDoesNotCompile(t *testing.T) {
	const noEvidence, noCoverage = "undeclared reference to 'evidence'", "undefined field 'coverage'"
	for expression, want := range map[string]string{
		`!evidence.sbon.exists(r, true)`:    `no type under include has the name "sbon" (the names are sbom, presence)`,
		`evidence.exposure.exists(r, true)`: `no type under include has the name "exposure"`,
		`!has(evidence.sbon)`:               `no type under include has the name "sbon"`,
		// Only the name that isn't there is named, not one beside it that is.
		`evidence.sbom.exists(r, true) && evidence.sbon.exists(r, true)`: `has the name "sbon"`,
		`!evidence["sbom"].exists(r, true)`:                              noEvidence,
		`!("sbom" in evidence)`:                                          noEvidence,
		`!dyn(evidence).sbom.exists(r, true)`:                            noEvidence,
		`!.evidence.sbon.exists(r, true)`:                                "validations[v]: ",
		`!evidence.?sbon.hasValue()`:                                     "validations[v]: ",
		`size(evidence) == 0`:                                            noEvidence,
		`!has(evidence.sbom)`:                                            noEvidence,
		`!ledger.exists(e, e.type == "x")`:                               "undeclared reference to 'ledger'",
		`!evidence.presence.workloads.exists(w, true)`:                   "does not support field selection",
		`evidence.sbom.exists(r, r.coverage >= 90)`:                      noCoverage,
		`!evidence.sbom.exists(r, has(r.coverage))`:                      noCoverage,
		`!evidence.sbom.exists(r, r.?coverage.hasValue())`:               noCoverage,
		`evidence.presence.filter(r, r.stale)`:                           "gives list(vexplain.Record), not bool",
	} {
		_, err := check.Compile(section(configv1beta1.TriageValidation{Name: "v", Expression: expression, Message: "m"}))
		require.ErrorContains(t, err, want, expression)
		require.ErrorContains(t, err, "validations[v]: ", expression)
		require.NotContains(t, err.Error(), "\n", expression)
	}

	// A playbook that includes nothing has no name to offer.
	nothing := section(configv1beta1.TriageValidation{Name: "v", Expression: notInShop, Message: "m"})
	for _, e := range []*configv1beta1.TriageEvidence{nil, {OnDemand: nothing.Evidence.Include}} {
		nothing.Evidence = e
		_, err := check.Compile(nothing)
		require.EqualError(t, err, `validations[v]: no type under include has the name "presence" (there are none)`)
	}
}

// The pattern of a name takes words that CEL keeps for itself. Reading such a name as it stands is no CEL, and the name
// holds up no other validation of the playbook.
func TestANameThatIsAWordOfCEL(t *testing.T) {
	for _, name := range []string{"in", "true", "null"} {
		triage := section(configv1beta1.TriageValidation{Name: "v", Expression: "evidence.sbom.exists(r, true)", Message: "m"})
		triage.Evidence.Include[1].Name = name
		v, err := check.Compile(triage)
		require.NoError(t, err, name)
		require.Empty(t, check.Check(citing(pass, ev1), theCase,
			[]ledger.Entry{sbom(ev1, 95), presence(ev2, "cluster-a", "shop")}, "", v), name)

		triage.Validations[0].Expression = "!evidence." + name + ".exists(r, true)"
		_, err = check.Compile(triage)
		require.ErrorContains(t, err, "validations[v]: ", name)
	}
}

func TestAValidationThatWantsSomethingAbsent(t *testing.T) {
	web, shop := presence(ev2, "cluster-a", "web"), presence(ev3, "cluster-b", "shop")
	recordless := presence(ev3, "cluster-b", "shop")
	recordless.Record = nil
	renamed := web
	renamed.Output = []byte(`{"places":[{"namespace":"shop"}]}`)
	unstated := sbom(ev2, 0)
	unstated.Record.CoveragePercent = nil
	for _, tc := range []struct {
		name, expression string
		others           []ledger.Entry // beside an SBOM that covers 95%
		finding          string
		want             string // "": the pass is let through
	}{
		{"one of two clusters says it", notInShop, []ledger.Entry{web, shop}, "", refused},
		{"no cluster says it", notInShop, []ledger.Entry{web}, "", ""},
		{"asked of all", `evidence.presence.all(r, !r.data.workloads.exists(w, w.namespace == "shop"))`,
			[]ledger.Entry{web, shop}, "", refused},
		{"nobody looked", notInShop, nil, "", failed},
		{"nobody looked, and the first record is asked for", `!evidence.presence[?0].hasValue()`, nil, "", failed},
		{"nobody looked, and the records are counted", `evidence.presence.size() == 0`, nil, "", failed},
		{"a record is gone", notInShop, []ledger.Entry{web, recordless}, "", failed},
		{"the finding alone is there", notInShop, []ledger.Entry{web}, ev2, failed},
		{"the field has another name", notInShop, []ledger.Entry{renamed}, "",
			refused + " (the validation's expression failed: there is no field workloads)"},
		{"a record states no coverage", `!evidence.sbom.exists(r, r.coveragePercent < 90)`, []ledger.Entry{unstated}, "",
			refused + " (the validation's expression failed: there is no field coveragePercent)"},
	} {
		entries := append([]ledger.Entry{sbom(ev1, 95)}, tc.others...)
		require.Equal(t, tc.want, problemOf(t, tc.expression, entries, tc.finding, ev1), tc.name)
	}
}

func TestACitedEntryHasAName(t *testing.T) {
	exposure := presence(ev4, "cluster-a", "web")
	exposure.Record.Type = "ch.bedag.vexplain.exposure.v1"
	entries := []ledger.Entry{sbom(ev1, 95), call(ev2, true), sbom(ev3, 95), exposure}

	const citesTheSBOM = `proposal.cited.exists(e, e.name == "sbom")`
	require.Empty(t, problemOf(t, citesTheSBOM, entries, ev3, ev1))
	require.Equal(t, refused, problemOf(t, citesTheSBOM, entries, ev3, ev2), "a tool's result")
	require.Equal(t, refused, problemOf(t, citesTheSBOM, entries, ev3, ev3), "the entry of the finding")

	const citesNoExposure = `proposal.cited.all(e, e.name != "exposure")`
	require.Empty(t, problemOf(t, citesNoExposure, entries, ev3, ev2))
	require.Equal(t, refused, problemOf(t, citesNoExposure, entries, ev3, ev2, ev4), "a type under onDemand has its name")
}

// A key that isn't there can be a record's value, which no message repeats.
func TestAMessageNamesAMissingFieldAndNoValue(t *testing.T) {
	e := sbom(ev1, 95)
	e.Output = json.RawMessage(`{"secret": "s3cr3t", "m": {"a": 1}}`)
	require.Equal(t, failed,
		problemOf(t, `evidence.sbom.exists(r, r.data.m[r.data.secret] == 1)`, []ledger.Entry{e}, "", ev1))
	require.Equal(t, refused+" (the validation's expression failed: there is no field nope)",
		problemOf(t, `case.nope == 1`, []ledger.Entry{e}, "", ev1))
}
