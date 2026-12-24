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
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/cel/common"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/rules"
)

// kept is a value that a type withholds from models, wherever it is in the records below.
const kept = "KEPTFROMMODELS"

// findingWithheld and hostWithheld are the types of the finding and of the input host below, and what each withholds.
var (
	findingSchema = catalog.Schema([]byte(`{"type":"object","properties":{
		"detector":{"type":"string"},
		"match":{"type":"string"},
		"owner-team":{"type":"string"},
		"a__dash__b":{"type":"string"},
		"teams":{"type":"object","additionalProperties":{"type":"object","properties":{
			"lead":{"type":"string"},"size":{"type":"integer"}}}},
		"tags":{"type":"object","additionalProperties":{"type":"string"}},
		"env":{"type":"object","additionalProperties":{"type":"string"}}}}`))
	findingWithheld = []string{"/match", "/owner-team", "/a__dash__b", "/teams/*/lead", "/tags", "/env/*"}

	hostSchema = catalog.Schema([]byte(`{"type":"object","properties":{
		"name":{"type":"string"},
		"workloads":{"type":"array","items":{"type":"object","properties":{
			"kind":{"type":"string"},"name":{"type":"string"},
			"labels":{"type":"array","items":{"type":"object","properties":{
				"key":{"type":"string"},"value":{"type":"string"}}}}}}}}}`))
	hostWithheld = []string{"/workloads/*/labels"}
)

// withholding declares the finding and the input host with what their types withhold, typed or not.
func withholding(typed bool) rules.Declarations {
	d := rules.Declarations{Finding: true, Withheld: map[string][]string{"finding": findingWithheld, host.Name: hostWithheld}}
	if typed {
		d.FindingSchema, d.Schemas = findingSchema, map[string]common.Schema{host.Name: hostSchema}
	}
	return d
}

var (
	host = configv1alpha1.RuleInput{Name: "host", Type: "example.host.v1alpha1"}

	keptFinding = map[string]any{"detector": "aws", "match": kept, "owner-team": kept, "a__dash__b": kept,
		"teams": map[string]any{"a": map[string]any{"lead": kept, "size": int64(3)}}, "tags": map[string]any{"t": kept},
		"env": map[string]any{kept: kept}}
	keptHost = map[string]any{"workloads": []any{map[string]any{"kind": "Deployment", "name": "web",
		"labels": []any{map[string]any{"key": kept, "value": kept}}}}}
)

// variables are the rule's variables in the cases below: one that reads a withheld field, one that reads it through the
// first, and one that reads none.
var variables = []configv1alpha1.RuleVariable{
	{Name: "m", Expression: "finding.match"},
	{Name: "n", Expression: "'n: ' + variables.m"},
	{Name: "k", Expression: "'match'"},
}

func TestWhatAModelReadsCopiesNoWithheldField(t *testing.T) {
	const (
		match  = "reads finding.match, "
		team   = "reads finding.owner-team, "
		raw    = "reads finding.a__dash__b, "
		lead   = "reads finding.teams.*.lead, "
		tags   = "reads finding.tags, "
		env    = "reads finding.env.*, "
		labels = "reads host.workloads.*.labels, "

		overTyped = "typed"
	)
	for _, tc := range []struct {
		expr    string
		refused string // what the error says, "" where the expression compiles
		only    string // typed or untyped, where the expression compiles over such values alone
	}{
		// However the field is named, the tree names one field.
		{expr: "finding.match", refused: match},
		{expr: "'x: ' + finding.match", refused: match},
		{expr: "string(dyn(finding).match)", refused: match},
		{expr: "string(dyn(finding)['match'])", refused: match},
		{expr: "finding.?match.orValue('none')", refused: match},
		{expr: "finding.?match.value()", refused: match},
		{expr: "finding.?detector.orValue(finding.match)", refused: match},
		{expr: "dyn(finding).?match.optMap(m, string(m)).orValue('none')", refused: match},
		{expr: "finding.owner__dash__team", refused: team},
		{expr: "string(dyn(finding).owner__dash__team)", refused: team},
		{expr: "string(dyn(finding)['owner-team'])", refused: team},
		{expr: "string(dyn(finding)['a__dash__b'])", refused: raw}, // an untyped value takes a name as it is
		// A computed member can be any.
		{expr: "string(dyn(finding)[variables.k])", refused: match},
		{expr: "finding.teams.a.lead", refused: lead},
		{expr: "finding.teams['a'].lead", refused: lead},
		{expr: "finding.teams.map(k, finding.teams[k].lead).join(',')", refused: lead},
		{expr: "finding.teams.transformList(k, v, v.lead).join(',')", refused: lead},
		{expr: "host.workloads[0].labels[0].value", refused: labels},
		// A loop's variable stands for each member.
		{expr: "finding.tags.map(k, finding.tags[k]).join(',')", refused: tags},
		{expr: "finding.tags.map(k, k).join(',')", refused: tags},
		{expr: "dyn(finding).transformList(k, v, string(v)).join(',')", refused: match},
		// The name of a member that is withheld says that it is there.
		{expr: "finding.env.map(name, name).join(',')", refused: env},
		{expr: "finding.env.transformList(name, value, name).join(',')", refused: env},
		{expr: "dyn(finding).transformList(name, value, name).join(',')", refused: match},
		{expr: "host.workloads.map(w, w.labels.map(l, l.value).join(',')).join(',')", refused: labels},
		{expr: "host.workloads.exists(w, w.labels.exists(l, l.value == 'x')) ? 'a' : 'b'", refused: labels},
		// A loop's variable can take an input's name, and a dot before the name still means the input.
		{expr: "['a'].map(finding, .finding.match).join(',')", refused: match},
		{expr: "['a'].map(finding, ['b'].map(.finding, .finding.match).join('')).join(',')", refused: match},
		{expr: "['a'].exists(finding, .finding.match == 'x') ? 'a' : 'b'", refused: match},
		{expr: "finding.teams.transformList(k, variables, .variables.m).join(',')", refused: match},
		{expr: "optional.of('a').optMap(host, .host.workloads[0].labels[0].value).orValue('b')", refused: labels},
		// Whatever is built from it holds it.
		{expr: "[finding.match, 'a'].join(',')", refused: match, only: overTyped},
		{expr: "{'a': finding.match}['a']", refused: match},
		{expr: "'%s'.format([finding.match])", refused: match},
		{expr: "{finding.match: 'a'}.map(k, k).join(',')", refused: match},
		{expr: "vexplain.finding{match: finding.match}.match", refused: match, only: overTyped},
		{expr: "dyn(finding).?teams.optMap(t, string(t.a.lead)).orValue('none')", refused: lead},
		{expr: "(true ? finding : finding).match", refused: match},
		{expr: "[finding][0].match", refused: match},
		{expr: "'%s'.format([finding])", refused: match, only: "untyped"},
		// What it is compared with, whether it is there and how long it is say something of it.
		{expr: "finding.match == 'x' ? 'a' : 'b'", refused: match},
		{expr: "has(finding.match) ? 'found' : 'nothing'", refused: match},
		{expr: "['b', 'a'].sortBy(x, finding.match + x).join(',')", refused: match},
		{expr: "string(dyn(host).name[finding.match])", refused: match},
		{expr: "string(size(finding.match))", refused: match},
		// A variable reads what its expression reads, however it is named.
		{expr: "variables.m", refused: match},
		{expr: "variables.n", refused: match},
		{expr: "string(dyn(variables).m)", refused: match},
		{expr: "string(dyn(variables)['m'])", refused: match},
		{expr: "string(dyn(variables)[variables.k])", refused: match},
		{expr: "dyn(variables).map(k, string(dyn(variables)[k])).join(',')", refused: match},
		// filter hands on whole entries, so it is refused though a kind and a name alone show.
		{expr: "host.workloads.filter(w, w.kind == 'Deployment').map(w, w.name).join(',')", refused: labels},

		{expr: "finding.detector"},
		{expr: "variables.k"},
		{expr: "string(finding.teams.a.size)"},
		{expr: "string(size(finding.teams))"},
		{expr: "finding.teams.transformList(name, team, name + ': ' + string(team.size)).join(',')"},
		{expr: "string(dyn(finding).?detector.optMap(d, string(d)).orValue('none'))"},
		{expr: "host.workloads[0].name"},
		{expr: "host.workloads.map(w, w.name).join(',')"},
		{expr: "host.?workloads.orValue([]).map(w, w.name).join(',')"},
		{expr: "host.workloads.map(w, w.kind == 'Deployment', w.name).join(',')"},
		{expr: "host.workloads.exists(w, w.kind == 'Deployment') ? 'yes' : 'no'"},
		{expr: "has(host.workloads) ? 'yes' : 'no'"},
		{expr: "string(size(host.workloads)) + ' workloads'"},
		{expr: "string(host.workloads.size()) + ' workloads'"},
		{expr: "['a'].map(finding, finding).join(',')"},
		{expr: "['a'].map(finding, .finding.detector).join(',')"},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			rule := configv1alpha1.RuleSpec{Condition: always, MessageExpression: ptr.To(tc.expr), Variables: variables,
				Inputs: []configv1alpha1.RuleInput{host}}
			for over, typed := range map[string]bool{overTyped: true, "untyped": false} {
				if tc.only != "" && tc.only != over {
					continue
				}
				_, err := rules.Compile(rule, withholding(typed))
				if tc.refused == "" {
					require.NoError(t, err)
					// What compiles shows nothing that is withheld.
					got, err := mustCompile(t, rule, withholding(typed)).Evaluate(t.Context(), keptFinding,
						map[string]rules.Value{host.Name: {Data: keptHost, Meta: sourced("x")}})
					if typed {
						require.NoError(t, err)
					}
					require.NotContains(t, got.Message, kept)
					continue
				}
				require.ErrorContains(t, err, "spec.messageExpression: "+tc.refused+
					"which its type withholds from models (x-vexplain-withheld)")
				marked := withholding(typed)
				marked.Withheld = nil
				_, err = rules.Compile(rule, marked)
				require.NoError(t, err, "without the marks, the rule stands")
			}
		})
	}
}

func TestEveryPlaceThatAModelReadsIsChecked(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule configv1alpha1.RuleSpec
		want string // "" where the rule compiles
	}{
		{"a message", configv1alpha1.RuleSpec{MessageExpression: ptr.To("finding.match")},
			"spec.messageExpression: reads finding.match, which its type withholds from models (x-vexplain-withheld)"},
		{"properties", configv1alpha1.RuleSpec{PropertiesExpression: ptr.To("{'match': finding.match}")},
			"spec.propertiesExpression: reads finding.match, which its type withholds from models (x-vexplain-withheld)"},
		{"through a variable", configv1alpha1.RuleSpec{Variables: variables, MessageExpression: ptr.To("variables.n")},
			"spec.messageExpression: reads finding.match, which its type withholds from models (x-vexplain-withheld), " +
				"through variables.n"},
		{"a key", configv1alpha1.RuleSpec{Inputs: []configv1alpha1.RuleInput{answers(ptr.To("finding.match"), nil)}},
			"spec.inputs[answers].key: reads finding.match, which its type withholds from models (x-vexplain-withheld)"},
		{"keys", configv1alpha1.RuleSpec{Inputs: []configv1alpha1.RuleInput{answers(nil, ptr.To("[finding.match]"))}},
			"spec.inputs[answers].keys: reads finding.match, which its type withholds from models (x-vexplain-withheld)"},
		{"a condition, an outcome, an urgency and a variable", configv1alpha1.RuleSpec{Variables: variables,
			Condition:         "variables.m.startsWith('AKIA')",
			OutcomeExpression: ptr.To("finding.match == 'x' ? 'Pass' : 'Warn'"),
			MessageExpression: ptr.To("'a key of ' + finding.detector"),
			UrgencyExpression: ptr.To("has(finding.match) ? 'Immediate' : ''")}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.rule.Condition == "" {
				tc.rule.Condition = always
			}
			_, err := rules.Compile(tc.rule, withholding(false))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tc.want)
		})
	}
}

// TestAMarkCountsForEachRecordOfAKeysInput compiles a message over the records of a keys input, which is a list of
// them, and one over a type that withholds all of itself, as one whose schema can't be followed does.
func TestAMarkCountsForEachRecordOfAKeysInput(t *testing.T) {
	input := answers(nil, ptr.To("['a']"))
	rule := func(message string) configv1alpha1.RuleSpec {
		return configv1alpha1.RuleSpec{Condition: always, MessageExpression: ptr.To(message),
			Inputs: []configv1alpha1.RuleInput{input}}
	}
	marked := rules.Declarations{Withheld: map[string][]string{input.Name: {"/owner"}}}
	_, err := rules.Compile(rule("answers.map(a, string(a.owner)).join(',')"), marked)
	require.ErrorContains(t, err, "spec.messageExpression: reads answers.*.owner, ")
	_, err = rules.Compile(rule("answers.map(a, string(a.name)).join(',')"), marked)
	require.NoError(t, err)

	whole := rules.Declarations{Withheld: map[string][]string{input.Name: {""}}}
	_, err = rules.Compile(rule("string(size(answers))"), whole)
	require.NoError(t, err, "how many records there are says nothing of one")
	_, err = rules.Compile(rule("answers.map(a, string(a.name)).join(',')"), whole)
	require.ErrorContains(t, err, "spec.messageExpression: reads answers.*, ")
}

// TestAnErrorQuotesNoWithheldValue evaluates expressions that fail over a withheld value, with errors of CEL that quote
// it: the error says which expression failed, and not why. The cost limit and a cancelled context still show.
func TestAnErrorQuotesNoWithheldValue(t *testing.T) {
	evaluate := func(ctx context.Context, rule configv1alpha1.RuleSpec, decls rules.Declarations) error {
		_, err := mustCompile(t, rule, decls).Evaluate(ctx, keptFinding, nil)
		return err
	}
	const why = ": failed, and why isn't shown, as it reads finding.match, which its type withholds from models"
	fails := []configv1alpha1.RuleVariable{{Name: "u", Expression: "url(string(finding.match)).getHost()"}}
	for _, tc := range []struct {
		name string
		rule configv1alpha1.RuleSpec
		want string
	}{
		{"a condition", configv1alpha1.RuleSpec{Condition: "ip(string(finding.match)).family() == 4"},
			conditionField + why},
		{"a variable", configv1alpha1.RuleSpec{Condition: "variables.u == 'x'", Variables: fails}, conditionField + why},
		{"an outcome", configv1alpha1.RuleSpec{Condition: always,
			OutcomeExpression: ptr.To("url(string(finding.match)).getHost() == 'x' ? 'Pass' : 'Fail'")},
			"spec.outcomeExpression" + why},
		{"an outcome that is none", configv1alpha1.RuleSpec{Condition: always, OutcomeExpression: ptr.To("finding.match")},
			"spec.outcomeExpression: gives a withheld value, not one of Pass, Fail, Skip, Warn or ''"},
		{"an urgency that is none", configv1alpha1.RuleSpec{Condition: always, UrgencyExpression: ptr.To("finding.match")},
			"spec.urgencyExpression: gives a withheld value, not one of Immediate, OutOfCycle, Scheduled, Defer or ''"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorContains(t, evaluate(t.Context(), tc.rule, rules.Declarations{Finding: true}), kept,
				"without the mark, the error quotes the value")
			require.EqualError(t, evaluate(t.Context(), tc.rule, withholding(false)), tc.want)
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, evaluate(ctx, configv1alpha1.RuleSpec{Condition: "finding.match == 'x'"}, withholding(false)),
		context.Canceled)
}
