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

package cases_test

import (
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/stretchr/testify/require"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/rules"
)

// designsCase returns the design's case, with its finding read.
func designsCase(t *testing.T) cases.Case {
	t.Helper()
	cs := cases.Group(playbook, designs(key))
	require.Len(t, cs, 1)
	cs[0].Finding = designsFinding()
	return cs[0]
}

func TestConditionsOfThePlaybookAndTheInvestigationMustAllHold(t *testing.T) {
	playbooks := []configv1beta1.MatchCondition{{Name: "only-open", Expression: "case.results.warn > 0"}}
	this := []configv1beta1.MatchCondition{
		{Name: "this-cve", Expression: `case.finding.vulnerabilityID == "` + cve + `"`}}
	that := []configv1beta1.MatchCondition{
		{Name: "that-cve", Expression: `case.finding.vulnerabilityID == "CVE-2026-0002"`}}

	for _, tc := range []struct {
		conds [][]configv1beta1.MatchCondition
		match bool
	}{
		{nil, true},
		{[][]configv1beta1.MatchCondition{playbooks}, true},
		{[][]configv1beta1.MatchCondition{playbooks, this}, true},
		{[][]configv1beta1.MatchCondition{playbooks, that}, false},
		{[][]configv1beta1.MatchCondition{that, playbooks}, false},
	} {
		conds, err := cases.CompileConditions(tc.conds...)
		require.NoError(t, err)
		match, err := conds.Match(designsCase(t))
		require.NoError(t, err)
		require.Equal(t, tc.match, match, tc.conds)
	}

	_, err := cases.CompileConditions(playbooks, []configv1beta1.MatchCondition{{Name: "broken", Expression: "case.("}})
	require.ErrorContains(t, err, "broken")
	_, err = cases.CompileConditions([]configv1beta1.MatchCondition{{Name: "not-bool", Expression: `"yes"`}})
	require.ErrorContains(t, err, "not-bool")
	_, err = cases.CompileConditions([]configv1beta1.MatchCondition{{Name: "unknown", Expression: "ledger.size() > 0"}})
	require.ErrorContains(t, err, "unknown", "a condition sees case alone")
}

// A condition's message and a log's line show the error on one line, while CEL shows the expression under it.
func TestAnExpressionThatDoesntCompileGivesAnErrorOfOneLine(t *testing.T) {
	_, condition := cases.CompileConditions([]configv1beta1.MatchCondition{{Name: "broken", Expression: "case.results.warn >\n  nope"}})
	_, key := cases.CompileKey("nope.packageID")
	for name, err := range map[string]error{"matchConditions[broken]: ": condition, "key: ": key} {
		require.ErrorContains(t, err, name)
		require.ErrorContains(t, err, "undeclared reference to 'nope'")
		require.NotContains(t, err.Error(), "\n")
	}
}

func TestAConditionThatFailsNamesItself(t *testing.T) {
	conds, err := cases.CompileConditions([]configv1beta1.MatchCondition{
		{Name: "only-open", Expression: "case.results.warn > 0"},
		{Name: "no-such-field", Expression: "case.finding.nope > 1"},
	})
	require.NoError(t, err)
	match, err := conds.Match(designsCase(t))
	require.ErrorContains(t, err, "no-such-field")
	require.False(t, match)

	conds, err = cases.CompileConditions([]configv1beta1.MatchCondition{{Name: "dyn", Expression: "case.finding.vulnerabilityID"}})
	require.NoError(t, err, "dyn is checked when it runs")
	match, err = conds.Match(designsCase(t))
	require.ErrorContains(t, err, "dyn")
	require.False(t, match)
}

// TestAFailureQuotesNothingOfTheCase evaluates a condition and a key that fail over a field of the finding, with an error
// of CEL that quotes it.
func TestAFailureQuotesNothingOfTheCase(t *testing.T) {
	c := designsCase(t)
	c.Finding["match"] = "KEPTFROMMODELS"
	conds, err := cases.CompileConditions([]configv1beta1.MatchCondition{{Name: "ours", Expression: "ip(case.finding.match).family() == 4"}})
	require.NoError(t, err)
	_, failed := conds.Match(c)
	key, err := cases.CompileKey("url(case.finding.match).getHost()")
	require.NoError(t, err)
	_, noName := key.Name(c)
	for field, err := range map[string]error{"matchConditions[ours]": failed, "key": noName} {
		require.EqualError(t, err, field+": failed, and why isn't shown, as it could quote the case's finding: "+
			"a finding can lack a field, which has() tells")
	}
}

func TestAConditionPastTheCostLimitIsAnError(t *testing.T) {
	c := designsCase(t)
	items := make([]any, 1000)
	for i := range items {
		items[i] = int64(i)
	}
	c.Finding["items"] = items
	conds, err := cases.CompileConditions([]configv1beta1.MatchCondition{{Name: "costly",
		Expression: "case.finding.items.all(a, case.finding.items.all(b, case.finding.items.all(c, a + b + c >= 0)))"}})
	require.NoError(t, err)
	match, err := conds.Match(c)
	require.ErrorIs(t, err, rules.ErrCostLimit)
	require.ErrorContains(t, err, "costly")
	require.False(t, match)

	// Every program of the environment carries the limit, also one that its caller builds.
	env, err := cases.Env(nil, cel.Variable("items", cel.DynType))
	require.NoError(t, err)
	ast, issues := env.Compile("items.all(a, items.all(b, items.all(c, a + b + c >= 0)))")
	require.NoError(t, issues.Err())
	program, err := env.Program(ast)
	require.NoError(t, err)
	_, _, err = program.Eval(map[string]any{"case": c.Object(), "items": items})
	require.ErrorContains(t, err, "cost limit")
}

func TestAKeyNamesASubject(t *testing.T) {
	k, err := cases.CompileKey(`case.finding.vulnerabilityID + "/" + case.finding.packageID`)
	require.NoError(t, err)
	name, err := k.Name(designsCase(t))
	require.NoError(t, err)
	require.Equal(t, cve+"/"+libbrotli, name)

	_, err = cases.CompileKey("case.results.warn > 0")
	require.Error(t, err, "a key is a string")
	k, err = cases.CompileKey("case.finding.knownExploited")
	require.NoError(t, err, "dyn is checked when it runs")
	_, err = k.Name(designsCase(t))
	require.Error(t, err)
}
