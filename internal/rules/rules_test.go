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

package rules_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/cel/common"
	"k8s.io/apiserver/pkg/cel/openapi"
	"k8s.io/kube-openapi/pkg/validation/spec"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/rules"
)

// The inputs of the rules below. The package never reads an input's type.
var (
	role     = configv1alpha1.RuleInput{Name: "role", Type: "example.grants.v1alpha1"}
	exposure = configv1alpha1.RuleInput{Name: "exposure", Type: "example.exposure.v1alpha1"}
	contents = configv1alpha1.RuleInput{Name: "contents", Type: "example.image-contents.v1alpha1"}
	hosts    = configv1alpha1.RuleInput{Name: "hosts", Type: "example.hosts.v1alpha1"}
)

// answers is an input about host names, which takes key or keys.
func answers(key, keys *string) configv1alpha1.RuleInput {
	return configv1alpha1.RuleInput{Name: "answers", Type: "example.host-answers.v1alpha1", Key: key, Keys: keys}
}

// always is a condition that holds.
const always = "true"

// The fields that errors start with.
const (
	conditionField = "spec.condition"
	keyField       = "spec.inputs[answers].key"
)

// The rules that the design of the data plane shows, with its CEL and neutral evidence types.

func packageRemoved() configv1alpha1.RuleSpec {
	return configv1alpha1.RuleSpec{
		Description:          ptr.To("The vulnerable package is removed in a later layer of the image."),
		Inputs:               []configv1alpha1.RuleInput{contents},
		Condition:            "contents.removedPackages.exists(p, p == finding.packageName)",
		OutcomeExpression:    ptr.To("'Pass'"),
		MessageExpression:    ptr.To("'the vulnerable package ' + finding.packageName + ' is removed in a later layer'"),
		PropertiesExpression: ptr.To("{'vex.status': 'not_affected', 'vex.justification': 'component_not_present'}"),
	}
}

func urgencyNotExposed() configv1alpha1.RuleSpec {
	return configv1alpha1.RuleSpec{
		Inputs:            []configv1alpha1.RuleInput{exposure},
		Condition:         "!exposure.external.exposed",
		UrgencyExpression: ptr.To("finding.knownExploited ? 'OutOfCycle' : 'Scheduled'"),
	}
}

func readOnly() configv1alpha1.RuleSpec {
	return configv1alpha1.RuleSpec{
		Inputs:            []configv1alpha1.RuleInput{role},
		Condition:         "role.rules.all(r, r.verbs.all(v, v in ['get', 'list', 'watch']))",
		OutcomeExpression: ptr.To("'Pass'"),
		MessageExpression: ptr.To("'only get, list and watch'"),
	}
}

// decoded is what JSON decodes from s, as a record's data and a finding arrive.
func decoded(t *testing.T, s string) any {
	t.Helper()
	var v any
	require.NoError(t, json.Unmarshal([]byte(s), &v))
	return v
}

// sourced is the meta of a record that source delivered.
func sourced(source string) map[string]any {
	return map[string]any{"source": source}
}

func mustCompile(t *testing.T, rule configv1alpha1.RuleSpec, decls rules.Declarations) *rules.Rule {
	t.Helper()
	r, err := rules.Compile(rule, decls)
	require.NoError(t, err)
	return r
}

func TestCompileAcceptsTheDesignsRules(t *testing.T) {
	for name, rule := range map[string]configv1alpha1.RuleSpec{
		"package-removed":     packageRemoved(),
		"urgency-not-exposed": urgencyNotExposed(),
		"read-only":           readOnly(),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := rules.Compile(rule, rules.Declarations{Finding: true})
			require.NoError(t, err)
		})
	}
}

func TestCompileRefusesWhatCannotRun(t *testing.T) {
	typedExposure := &openapi.Schema{Schema: new(spec.Schema).Typed("object", "").SetProperty("external",
		*new(spec.Schema).Typed("object", "").SetProperty("exposed", *spec.BooleanProperty()))}
	tests := []struct {
		name   string
		change func(*configv1alpha1.RuleSpec, *rules.Declarations)
		field  string   // the error starts with it
		holds  []string // and holds these
	}{
		{"a condition that names nothing declared",
			func(r *configv1alpha1.RuleSpec, _ *rules.Declarations) { r.Condition = "missing == 1" },
			conditionField, []string{"undeclared reference to 'missing'"}},
		{"a condition that gives a string",
			func(r *configv1alpha1.RuleSpec, _ *rules.Declarations) { r.Condition = "'yes'" },
			conditionField, []string{"spec.condition: gives string, not bool"}},
		{"a message that gives an int",
			func(r *configv1alpha1.RuleSpec, _ *rules.Declarations) { r.MessageExpression = ptr.To("1") },
			"spec.messageExpression", []string{"spec.messageExpression: gives int, not string"}},
		{"properties that give a bool",
			func(r *configv1alpha1.RuleSpec, _ *rules.Declarations) { r.PropertiesExpression = ptr.To("true") },
			"spec.propertiesExpression",
			[]string{"spec.propertiesExpression: gives bool, not map(string, string)"}},
		{"a variable that reads one listed after it",
			func(r *configv1alpha1.RuleSpec, _ *rules.Declarations) {
				r.Variables = []configv1alpha1.RuleVariable{{Name: "a", Expression: "variables.b"}, {Name: "b", Expression: "1"}}
			},
			"spec.variables[a].expression", []string{"undefined field 'b'"}},
		{"keys that read an input listed after their own",
			func(r *configv1alpha1.RuleSpec, _ *rules.Declarations) {
				r.Inputs = append(r.Inputs, answers(nil, ptr.To("hosts.items")), hosts)
			},
			"spec.inputs[answers].keys", []string{"undeclared reference to 'hosts'"}},
		{"a key that reads the finding without one",
			func(r *configv1alpha1.RuleSpec, d *rules.Declarations) {
				r.Inputs, d.Finding = append(r.Inputs, answers(ptr.To("finding.id"), nil)), false
			},
			keyField, []string{"undeclared reference to 'finding'"}},
		{"a key that reads a variable",
			func(r *configv1alpha1.RuleSpec, _ *rules.Declarations) {
				r.Inputs = append(r.Inputs, answers(ptr.To("variables.host"), nil))
			},
			keyField, []string{"undeclared reference to 'variables'"}},
		{"a key that gives an int",
			func(r *configv1alpha1.RuleSpec, _ *rules.Declarations) {
				r.Inputs = append(r.Inputs, answers(ptr.To("1"), nil))
			},
			keyField, []string{"spec.inputs[answers].key: gives int, not string"}},
		{"keys that give a string",
			func(r *configv1alpha1.RuleSpec, _ *rules.Declarations) {
				r.Inputs = append(r.Inputs, answers(nil, ptr.To("'a'")))
			},
			"spec.inputs[answers].keys", []string{"spec.inputs[answers].keys: gives string, not list(string)"}},
		{"a condition that reads the finding without one",
			func(r *configv1alpha1.RuleSpec, d *rules.Declarations) {
				r.Condition, d.Finding = "finding.id == 'x'", false
			},
			conditionField, []string{"undeclared reference to 'finding'"}},
		{"a misspelt field of a typed input",
			func(r *configv1alpha1.RuleSpec, d *rules.Declarations) {
				r.Condition, d.Schemas = "exposure.external.exposd", map[string]common.Schema{exposure.Name: typedExposure}
			},
			conditionField, []string{"undefined field 'exposd'"}},
		{"a misspelt field of meta",
			func(r *configv1alpha1.RuleSpec, _ *rules.Declarations) { r.Condition = "meta.exposure.sourc == 'x'" },
			conditionField, []string{"undefined field 'sourc'"}},
		{"a function of vexplain's own",
			func(r *configv1alpha1.RuleSpec, _ *rules.Declarations) { r.Condition = "vexplain.compare('1', '2')" },
			conditionField, []string{"undeclared reference"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rule, decls := urgencyNotExposed(), rules.Declarations{Finding: true}
			rule.MessageExpression = ptr.To("'exposed'")
			tc.change(&rule, &decls)
			_, err := rules.Compile(rule, decls)
			require.Error(t, err)
			require.True(t, strings.HasPrefix(err.Error(), tc.field+": "), "%q starts with %s", err, tc.field)
			require.NotContains(t, err.Error(), "\n", "a condition's message and a result's are read on one line")
			for _, part := range tc.holds {
				require.ErrorContains(t, err, part)
			}
		})
	}
}

func TestTheKubernetesLibrariesAreThere(t *testing.T) {
	for _, condition := range []string{
		"isCIDR('10.0.0.0/8')",
		"url('https://shop.example.com/a').getHost() == 'shop.example.com'",
		"quantity('1Gi').isGreaterThan(quantity('1Mi'))",
		"ip('10.0.0.1').family() == 4",
		"'v1.2.3'.matches('^v[0-9]')",
		"['a', 'b'].isSorted()",
		"'a,b'.split(',').size() == 2",
	} {
		t.Run(condition, func(t *testing.T) {
			got, err := mustCompile(t, configv1alpha1.RuleSpec{Condition: condition}, rules.Declarations{}).Evaluate(t.Context(), nil, nil)
			require.NoError(t, err)
			require.True(t, got.Held)
		})
	}
}

func TestEvaluate(t *testing.T) {
	got, err := mustCompile(t, readOnly(), rules.Declarations{}).
		Evaluate(t.Context(), nil, map[string]rules.Value{role.Name: {Data: decoded(t, `{"rules": [{"verbs": ["get", "list"]}]}`)}})
	require.NoError(t, err)
	require.Equal(t, rules.Evaluation{Held: true, Outcome: "Pass", Message: "only get, list and watch"}, got)

	// A rule that doesn't hold evaluates neither its message nor its properties, which here would fail.
	rule := readOnly()
	rule.PropertiesExpression = ptr.To("{'missing': string(role.missing)}")
	got, err = mustCompile(t, rule, rules.Declarations{}).
		Evaluate(t.Context(), nil, map[string]rules.Value{role.Name: {Data: decoded(t, `{"rules": [{"verbs": ["*"]}]}`)}})
	require.NoError(t, err)
	require.Equal(t, rules.Evaluation{}, got)
}

func TestARecordWithoutTheFieldFailsTheRule(t *testing.T) {
	rule := configv1alpha1.RuleSpec{Inputs: []configv1alpha1.RuleInput{role}, Condition: "role.noSuchField == 'x'"}
	got, err := mustCompile(t, rule, rules.Declarations{}).
		Evaluate(t.Context(), nil, map[string]rules.Value{role.Name: {Data: decoded(t, `{"rules": []}`)}})
	require.ErrorContains(t, err, "spec.condition: no such key: noSuchField")
	require.False(t, got.Held)
}

func TestVariablesAreEvaluatedOnlyWhenRead(t *testing.T) {
	rule := configv1alpha1.RuleSpec{
		Inputs:    []configv1alpha1.RuleInput{role},
		Variables: []configv1alpha1.RuleVariable{{Name: "broken", Expression: "role.noSuchField"}},
		Condition: always,
	}
	bound := map[string]rules.Value{role.Name: {Data: decoded(t, `{"rules": []}`)}}
	got, err := mustCompile(t, rule, rules.Declarations{}).Evaluate(t.Context(), nil, bound)
	require.NoError(t, err)
	require.True(t, got.Held)

	rule.Condition = "variables.broken == 'x'"
	_, err = mustCompile(t, rule, rules.Declarations{}).Evaluate(t.Context(), nil, bound)
	require.ErrorContains(t, err, "spec.variables[broken].expression: no such key: noSuchField")
}

// dyn passes the check, so only the evaluation keeps a variable to those before it. One that read itself would recurse
// without end.
func TestAVariableReadsOnlyTheVariablesBeforeIt(t *testing.T) {
	for _, tc := range []struct {
		name      string
		variables []configv1alpha1.RuleVariable
		condition string
		want      string
	}{
		{"one listed after it",
			[]configv1alpha1.RuleVariable{{Name: "a", Expression: "dyn(variables).b"}, {Name: "b", Expression: "'later'"}},
			"variables.a == 'later'", "spec.variables[a].expression: no such key: b"},
		{"itself",
			[]configv1alpha1.RuleVariable{{Name: "a", Expression: "dyn(variables).a"}},
			"variables.a == 1", "spec.variables[a].expression: no such key: a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := configv1alpha1.RuleSpec{Variables: tc.variables, Condition: tc.condition}
			_, err := mustCompile(t, rule, rules.Declarations{}).Evaluate(t.Context(), nil, nil)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

// costly costs more than the cost limit over the items of bigRole.
const costly = "role.items.all(a, role.items.all(b, role.items.all(c, a + b + c >= 0)))"

// bigRole binds role to a thousand items, and to yes and no, which let || and && decide without the items.
func bigRole() map[string]rules.Value {
	items := make([]any, 1000)
	for i := range items {
		items[i] = float64(i) // as JSON decodes a number
	}
	return map[string]rules.Value{role.Name: {Data: map[string]any{"items": items, "yes": true, "no": false}}}
}

func TestTheCostLimitStopsAnExpression(t *testing.T) {
	rule := configv1alpha1.RuleSpec{Inputs: []configv1alpha1.RuleInput{role}, Condition: costly}
	_, err := mustCompile(t, rule, rules.Declarations{}).Evaluate(t.Context(), nil, bigRole())
	require.ErrorIs(t, err, rules.ErrCostLimit)
}

// Inline, the cost limit stops the whole expression. A variable that it stopped stops the rule too, rather than being
// an error that || and && could decide without.
func TestTheCostLimitStopsTheRuleInAVariable(t *testing.T) {
	for _, condition := range []string{"variables.big || role.yes", "variables.big && role.no"} {
		t.Run(condition, func(t *testing.T) {
			rule := configv1alpha1.RuleSpec{
				Inputs:    []configv1alpha1.RuleInput{role},
				Variables: []configv1alpha1.RuleVariable{{Name: "big", Expression: costly}},
				Condition: condition,
			}
			_, err := mustCompile(t, rule, rules.Declarations{}).Evaluate(t.Context(), nil, bigRole())
			require.ErrorIs(t, err, rules.ErrCostLimit)
			require.ErrorContains(t, err, "spec.condition: spec.variables[big].expression: ")
		})
	}
}

// A cancelled context interrupts a comprehension with an error, which || could decide without.
func TestACancelledContextStopsTheRule(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for name, rule := range map[string]configv1alpha1.RuleSpec{
		"inline": {Inputs: []configv1alpha1.RuleInput{role}, Condition: "role.items.all(i, i >= 0) || role.yes"},
		"in a variable": {
			Inputs:    []configv1alpha1.RuleInput{role},
			Variables: []configv1alpha1.RuleVariable{{Name: "nonNegative", Expression: "role.items.all(i, i >= 0)"}},
			Condition: "variables.nonNegative || role.yes",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := mustCompile(t, rule, rules.Declarations{}).Evaluate(ctx, nil, bigRole())
			require.ErrorIs(t, err, context.Canceled)
		})
	}
}

func TestKeysReadTheFindingAndTheInputsBefore(t *testing.T) {
	bound := map[string]rules.Value{exposure.Name: {Data: decoded(t, `{"hosts": ["a.example", "b.example"]}`)}}
	for _, tc := range []struct {
		name    string
		answers configv1alpha1.RuleInput
		want    []string
	}{
		{"keys", answers(nil, ptr.To("exposure.hosts")), []string{"a.example", "b.example"}},
		{"a key", answers(ptr.To("exposure.hosts[0]"), nil), []string{"a.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := configv1alpha1.RuleSpec{Inputs: []configv1alpha1.RuleInput{exposure, tc.answers}, Condition: always}
			got, err := mustCompile(t, rule, rules.Declarations{}).Keys(t.Context(), "answers", nil, bound)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}

	t.Run("the finding", func(t *testing.T) {
		rule := configv1alpha1.RuleSpec{
			Inputs: []configv1alpha1.RuleInput{{
				Name: "exploitation", Type: "example.known-exploited.v1alpha1", Key: ptr.To("finding.vulnerabilityID"),
			}},
			Condition: "exploitation.exploited",
		}
		got, err := mustCompile(t, rule, rules.Declarations{Finding: true}).
			Keys(t.Context(), "exploitation", decoded(t, `{"vulnerabilityID": "CVE-2026-1111"}`), nil)
		require.NoError(t, err)
		require.Equal(t, []string{"CVE-2026-1111"}, got)
	})
}

// dyn passes the check, so only the evaluation keeps a key from the meta of an input after its own.
func TestAKeySeesNoInputAfterItsOwn(t *testing.T) {
	rule := configv1alpha1.RuleSpec{
		Inputs:    []configv1alpha1.RuleInput{answers(ptr.To("dyn(meta).hosts.source"), nil), hosts},
		Condition: always,
	}
	_, err := mustCompile(t, rule, rules.Declarations{}).Keys(t.Context(), "answers", nil,
		map[string]rules.Value{hosts.Name: {Data: map[string]any{}, Meta: sourced("later")}})
	require.ErrorContains(t, err, "spec.inputs[answers].key: no such key: hosts")
}

// A rule never sees a missing input. As an error, || could decide without it.
func TestAnInputThatIsNotBoundIsRefused(t *testing.T) {
	bound := map[string]rules.Value{exposure.Name: {Data: map[string]any{}}}
	t.Run("by Evaluate", func(t *testing.T) {
		rule := configv1alpha1.RuleSpec{Inputs: []configv1alpha1.RuleInput{exposure, role}, Condition: "role.yes || true"}
		_, err := mustCompile(t, rule, rules.Declarations{}).Evaluate(t.Context(), nil, bound)
		require.ErrorContains(t, err, "spec.inputs[role]: is not bound")
	})
	t.Run("by Keys, before the key's own", func(t *testing.T) {
		rule := configv1alpha1.RuleSpec{
			Inputs:    []configv1alpha1.RuleInput{role, exposure, answers(ptr.To("'a.example'"), nil)},
			Condition: always,
		}
		_, err := mustCompile(t, rule, rules.Declarations{}).Keys(t.Context(), "answers", nil, bound)
		require.ErrorContains(t, err, "spec.inputs[role]: is not bound")
	})
}

// A declared finding that isn't bound would be null, and an error that || could decide without.
func TestAFindingThatIsNotBoundIsRefused(t *testing.T) {
	declared := rules.Declarations{Finding: true}
	t.Run("by Evaluate", func(t *testing.T) {
		rule := configv1alpha1.RuleSpec{Condition: "finding.vulnerabilityID == 'CVE-2026-1111' || true"}
		_, err := mustCompile(t, rule, declared).Evaluate(t.Context(), nil, nil)
		require.ErrorContains(t, err, "finding: is not bound")
	})
	t.Run("by Keys", func(t *testing.T) {
		rule := configv1alpha1.RuleSpec{
			Inputs: []configv1alpha1.RuleInput{{
				Name: "exploitation", Type: "example.known-exploited.v1alpha1", Key: ptr.To("finding.vulnerabilityID"),
			}},
			Condition: always,
		}
		_, err := mustCompile(t, rule, declared).Keys(t.Context(), "exploitation", nil, nil)
		require.ErrorContains(t, err, "finding: is not bound")
	})
}

func TestMetaHoldsTheEnvelope(t *testing.T) {
	envelope := map[string]any{
		"source":          "grants",
		"time":            time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC),
		"coveragePercent": int32(100),
		"subject": map[string]any{
			"cluster": "cluster-a", "group": "rbac.authorization.k8s.io", "kind": "Role", "namespace": "team-a", "name": "admin",
		},
	}
	bound := map[string]rules.Value{role.Name: {Data: decoded(t, `{"rules": []}`), Meta: envelope}}
	rule := configv1alpha1.RuleSpec{
		Inputs: []configv1alpha1.RuleInput{role},
		Condition: "meta.role.source == 'grants' && meta.role.coveragePercent == 100 && meta.role.subject.kind == 'Role' && " +
			"meta.role.time < timestamp('2027-01-01T00:00:00Z')",
	}
	got, err := mustCompile(t, rule, rules.Declarations{}).Evaluate(t.Context(), nil, bound)
	require.NoError(t, err)
	require.True(t, got.Held)

	delete(envelope, "coveragePercent")
	rule.Condition = "has(meta.role.coveragePercent)"
	got, err = mustCompile(t, rule, rules.Declarations{}).Evaluate(t.Context(), nil, bound)
	require.NoError(t, err)
	require.False(t, got.Held)
}

func TestAKeysInputIsAList(t *testing.T) {
	answer := func(internet bool, source string) rules.Value {
		return rules.Value{Data: map[string]any{"internet": internet}, Meta: sourced(source)}
	}
	bound := map[string]rules.Value{"answers": {List: []rules.Value{answer(false, "proxy-a"), answer(true, "proxy-b")}}}
	for _, condition := range []string{"answers.exists(a, a.internet)", "meta.answers[1].source == 'proxy-b'"} {
		t.Run(condition, func(t *testing.T) {
			rule := configv1alpha1.RuleSpec{
				Inputs:    []configv1alpha1.RuleInput{answers(nil, ptr.To("['a.example', 'b.example']"))},
				Condition: condition,
			}
			got, err := mustCompile(t, rule, rules.Declarations{}).Evaluate(t.Context(), nil, bound)
			require.NoError(t, err)
			require.True(t, got.Held)
		})
	}
}

func TestFindingIsTheEntry(t *testing.T) {
	got, err := mustCompile(t, packageRemoved(), rules.Declarations{Finding: true}).Evaluate(t.Context(),
		decoded(t, `{"packageName": "openssl"}`),
		map[string]rules.Value{"contents": {Data: decoded(t, `{"removedPackages": ["openssl"]}`)}})
	require.NoError(t, err)
	require.Equal(t, rules.Evaluation{
		Held:    true,
		Outcome: configv1alpha1.RuleOutcomePass,
		Message: "the vulnerable package openssl is removed in a later layer",
		Properties: map[string]string{
			"vex.status":        "not_affected",
			"vex.justification": "component_not_present",
		},
	}, got)
}

const (
	triageName = "triage"
	inputName  = "input"
	testType   = "ch.bedag.vexplain.test.v1alpha1"
)

func TestAConstantOutcomeIsKnownBeforeTheRuleRuns(t *testing.T) {
	for expression, want := range map[string]struct {
		outcome  configv1alpha1.RuleOutcome
		constant bool
	}{"'Fail'": {"Fail", true}, "variables.mine[0].outcome": {"", false}, "'Fa' + 'il'": {"", false}} {
		got, constant := rules.ConstantOutcome(configv1alpha1.RuleSpec{OutcomeExpression: ptr.To(expression)})
		require.Equal(t, want.outcome, got, expression)
		require.Equal(t, want.constant, constant, expression)
	}
	got, constant := rules.ConstantOutcome(configv1alpha1.RuleSpec{})
	require.Equal(t, configv1alpha1.RuleOutcome(""), got)
	require.True(t, constant)
}

func TestAConstantOutcomeThatIsNoOutcomeDoesntCompile(t *testing.T) {
	_, err := rules.Compile(configv1alpha1.RuleSpec{Condition: always, OutcomeExpression: ptr.To("'Affected'")},
		rules.Declarations{})
	require.ErrorContains(t, err, "spec.outcomeExpression")
}

func TestAnOutcomeFromEvidenceIsEvaluated(t *testing.T) {
	triage := configv1alpha1.RuleInput{Name: triageName, Type: "ch.bedag.vexplain.triage.v1alpha1"}
	rule := mustCompile(t, configv1alpha1.RuleSpec{
		Inputs: []configv1alpha1.RuleInput{triage}, Condition: always, OutcomeExpression: ptr.To("triage.outcome"),
	}, rules.Declarations{})
	for _, outcome := range []configv1alpha1.RuleOutcome{"Skip", ""} {
		got, err := rule.Evaluate(t.Context(), nil, map[string]rules.Value{
			triageName: {Data: map[string]any{"outcome": string(outcome)}},
		})
		require.NoError(t, err)
		require.Equal(t, rules.Evaluation{Held: true, Outcome: outcome}, got)
	}
}

func TestAnUnknownOutcomeFromEvidenceFails(t *testing.T) {
	triage := configv1alpha1.RuleInput{Name: triageName, Type: "ch.bedag.vexplain.triage.v1alpha1"}
	rule := mustCompile(t, configv1alpha1.RuleSpec{
		Inputs: []configv1alpha1.RuleInput{triage}, Condition: always, OutcomeExpression: ptr.To("triage.outcome"),
	}, rules.Declarations{})
	_, err := rule.Evaluate(t.Context(), nil,
		map[string]rules.Value{triageName: {Data: map[string]any{"outcome": "Accepted"}}})
	require.ErrorContains(t, err, "spec.outcomeExpression")
	require.ErrorContains(t, err, "Accepted")
}

func TestPropertiesComeFromOneMap(t *testing.T) {
	in := configv1alpha1.RuleInput{Name: inputName, Type: testType}
	// Kubernetes' CEL wants the entries of a map literal to share a type, so the input's v is typed as a string.
	typed := &openapi.Schema{Schema: new(spec.Schema).Typed("object", "").SetProperty("v", *spec.StringProperty())}
	rule := mustCompile(t, configv1alpha1.RuleSpec{
		Inputs: []configv1alpha1.RuleInput{in}, Condition: always,
		PropertiesExpression: ptr.To("{'vex.status': 'affected', 'k': input.v}"),
	}, rules.Declarations{Schemas: map[string]common.Schema{inputName: typed}})
	got, err := rule.Evaluate(t.Context(), nil, map[string]rules.Value{inputName: {Data: map[string]any{"v": "x"}}})
	require.NoError(t, err)
	require.Equal(t, map[string]string{"vex.status": "affected", "k": "x"}, got.Properties)

	fromEvidence := mustCompile(t, configv1alpha1.RuleSpec{
		Inputs: []configv1alpha1.RuleInput{in}, Condition: always, PropertiesExpression: ptr.To("input.v"),
	}, rules.Declarations{})
	eval := func(v any) (rules.Evaluation, error) {
		return fromEvidence.Evaluate(t.Context(), nil, map[string]rules.Value{inputName: {Data: map[string]any{"v": v}}})
	}
	entries := func(n int) map[string]any {
		m := map[string]any{}
		for i := range n {
			m[fmt.Sprintf("k%d", i)] = "v"
		}
		return m
	}
	got, err = eval(entries(rules.MaxProperties))
	require.NoError(t, err, "exactly the limit passes")
	require.Len(t, got.Properties, rules.MaxProperties)
	_, err = eval(entries(rules.MaxProperties + 1))
	require.ErrorContains(t, err, "spec.propertiesExpression")

	_, err = eval(map[string]any{"k": 1})
	require.ErrorContains(t, err, "spec.propertiesExpression")

	for key, ok := range map[string]bool{
		strings.Repeat("k", 63): true, strings.Repeat("k", 64): false, "a b": false, "": false, "-a": false,
	} {
		_, err = eval(map[string]any{key: "x"})
		if ok {
			require.NoError(t, err, key)
		} else {
			require.ErrorContains(t, err, "spec.propertiesExpression", key)
			require.ErrorContains(t, err, fmt.Sprintf("%q", key))
		}
	}

	// Two bad keys give the same message every run, the first in sorted order, so that a Result isn't rewritten.
	for range 20 {
		_, err = eval(map[string]any{"b b": "x", "a a": "x", "c c": "x"})
		require.ErrorContains(t, err, `"a a"`)
	}
}

func TestTheOldFieldsAreRefused(t *testing.T) {
	_, err := rules.Compile(configv1alpha1.RuleSpec{Condition: always, Outcome: ptr.To(configv1alpha1.RuleOutcomePass)},
		rules.Declarations{})
	require.ErrorContains(t, err, "spec.outcome is replaced by spec.outcomeExpression: remove spec.outcome")
	_, err = rules.Compile(configv1alpha1.RuleSpec{Condition: always,
		Properties: []configv1alpha1.RuleProperty{{Key: "k", ValueExpression: "'v'"}}}, rules.Declarations{})
	require.ErrorContains(t, err, "spec.properties is replaced by spec.propertiesExpression: remove spec.properties")
}

// The four steps of SSVC's set ssvc:DSOI:1.0.0, and an empty one for a rule that can't say, whether the rule writes one as it is
// or takes it from evidence.
func TestARuleGivesAnUrgency(t *testing.T) {
	in := configv1alpha1.RuleInput{Name: inputName, Type: testType}
	for _, step := range []configv1alpha1.RuleUrgency{
		configv1alpha1.RuleUrgencyImmediate, configv1alpha1.RuleUrgencyOutOfCycle, configv1alpha1.RuleUrgencyScheduled,
		configv1alpha1.RuleUrgencyDefer, "",
	} {
		for _, expression := range []string{"'" + string(step) + "'", "input.step"} {
			rule := mustCompile(t, configv1alpha1.RuleSpec{
				Inputs: []configv1alpha1.RuleInput{in}, Condition: always, UrgencyExpression: ptr.To(expression),
			}, rules.Declarations{})
			got, err := rule.Evaluate(t.Context(), nil, map[string]rules.Value{
				inputName: {Data: map[string]any{"step": string(step)}},
			})
			require.NoError(t, err, expression)
			require.Equal(t, rules.Evaluation{Held: true, Urgency: step}, got, expression)
		}
	}
}

func TestAnUrgencyThatIsNoStepIsRefused(t *testing.T) {
	const field, detail = "spec.urgencyExpression", "not one of Immediate, OutOfCycle, Scheduled, Defer or ''"
	in := configv1alpha1.RuleInput{Name: inputName, Type: testType}
	compile := func(expression string) (*rules.Rule, error) {
		return rules.Compile(configv1alpha1.RuleSpec{
			Inputs: []configv1alpha1.RuleInput{in}, Condition: always, UrgencyExpression: ptr.To(expression),
		}, rules.Declarations{})
	}
	for _, literal := range []string{"'high'", "'immediate'", "'Out-of-Cycle'"} {
		_, err := compile(literal)
		require.ErrorContains(t, err, field+": gives")
		require.ErrorContains(t, err, detail)
	}
	_, err := compile("1 + 1")
	require.ErrorContains(t, err, field+": gives int, not string")

	rule, err := compile("input.step")
	require.NoError(t, err)
	_, err = rule.Evaluate(t.Context(), nil, map[string]rules.Value{inputName: {Data: map[string]any{"step": "high"}}})
	require.ErrorContains(t, err, field+`: gives "high", `+detail)
}
