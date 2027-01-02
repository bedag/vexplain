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

// Package check is the check of a proposal: the one place that decides whether what an agent proposes may reach a
// person. It checks in code what holds for every playbook, and then the playbook's own validations, and it has no
// model, no clock and no Kubernetes client. A pass or a skip gets through on proof alone: an unknown value, a missing
// or stale record, a failed call, an expression that fails and a limit each reject it.
package check

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/google/cel-go/cel"
	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/interpreter"
	k8sjson "k8s.io/apimachinery/pkg/util/json"
	apiservercel "k8s.io/apiserver/pkg/cel"
	"k8s.io/utils/ptr"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/proposal"
	"github.com/bedag/vexplain/internal/rules"
)

// The checks in code, as Problem.Check names them. A validation's name is in lower case, so it is never one of them.
const (
	checkOutcome     = "Outcome"
	checkText        = "Text"
	checkClaims      = "Claims"
	checkCitation    = "Citation"
	checkSupport     = "Support"
	checkValidations = "Validations"
)

// Problem is one thing that keeps a proposal from reaching a person: the check that it failed, one of the code's or a
// validation of the playbook by its name, and what the agent must know to repair it.
type Problem struct{ Check, Message string }

// Validations are a playbook's validations, compiled.
type Validations struct {
	include     []string          // the names of the types under include
	names       map[string]string // by the type, its name under include or onDemand
	validations []validation
}

// validation is one compiled validation.
type validation struct {
	name, message string
	fields        map[string]bool // the fields that the expression reads
	program       cel.Program
}

// evidencePrefix starts the variable of each type under include. There is no variable evidence above them, so that no
// expression can ask whether a name is there.
const evidencePrefix = "evidence."

// fieldKind is the kind of an entry, and of a subject or a resource, as a validation reads it.
const fieldKind = "kind"

// recordType is a record in evidence.<name>. Its data is open: what is in it is in the type's schema, which the
// playbook doesn't tell.
var recordType = rules.ObjectType("vexplain.Record", map[string]*apiservercel.DeclType{
	"name":            apiservercel.StringType,
	"id":              apiservercel.StringType,
	fieldKind:         apiservercel.StringType,
	"tool":            apiservercel.StringType,
	"ok":              apiservercel.BoolType,
	"stale":           apiservercel.BoolType,
	"type":            apiservercel.StringType,
	"source":          apiservercel.StringType,
	"cluster":         apiservercel.StringType,
	"subject":         rules.RefType,
	"resources":       apiservercel.NewListType(rules.RefType, -1),
	"time":            apiservercel.TimestampType,
	"coveragePercent": apiservercel.IntType,
	"data":            apiservercel.DynType,
})

// Triage returns the first of the section's expressions that is wrong: of its match conditions, then of its types' keys,
// then of its validations. The error is one line, which names the expression.
func Triage(t *configv1beta1.PlaybookTriage) error {
	if _, err := cases.CompileConditions(t.MatchConditions); err != nil {
		return err
	}
	if t.Evidence != nil {
		for _, e := range slices.Concat(t.Evidence.Include, t.Evidence.OnDemand) {
			if e.Key == nil {
				continue
			}
			if _, err := cases.CompileKey(*e.Key); err != nil {
				return fmt.Errorf("the key of %s: %w", e.Type, err)
			}
		}
	}
	_, err := Compile(t)
	return err
}

// Compile compiles the validations of a playbook's triage section over case, proposal and evidence.<name>, the list of
// the run's records of each type under include. The error of a validation that doesn't compile or gives no boolean is
// one line, which names it.
func Compile(t *configv1beta1.PlaybookTriage) (*Validations, error) {
	out := &Validations{names: map[string]string{}}
	variables := []cel.EnvOption{cel.Variable("proposal", cel.DynType)}
	if t.Evidence != nil {
		for _, e := range t.Evidence.Include {
			out.include = append(out.include, e.Name)
			variables = append(variables, cel.Variable(evidencePrefix+e.Name, cel.ListType(recordType.CelType())))
		}
		for _, e := range slices.Concat(t.Evidence.Include, t.Evidence.OnDemand) {
			out.names[e.Type] = e.Name
		}
	}
	env, err := cases.Env([]*apiservercel.DeclType{recordType}, variables...)
	if err != nil {
		return nil, err
	}
	for _, tv := range t.Validations {
		name := "validations[" + tv.Name + "]"
		ast, issues := env.Compile(tv.Expression)
		if err := issues.Err(); err != nil {
			if unknown := out.unknownName(env, tv.Expression, err); unknown != "" {
				return nil, fmt.Errorf("%s: %s", name, unknown)
			}
			return nil, fmt.Errorf("%s: %s", name, rules.OneLine(err.Error()))
		}
		if got := ast.OutputType(); got.Kind() != types.DynKind && !got.IsExactType(cel.BoolType) {
			return nil, fmt.Errorf("%s: gives %s, not %s", name, got, cel.BoolType)
		}
		program, err := env.Program(ast)
		if err != nil {
			return nil, fmt.Errorf("%s: %s", name, rules.OneLine(err.Error()))
		}
		v := validation{name: tv.Name, message: tv.Message, fields: map[string]bool{}, program: program}
		visitFields(ast, func(s celast.SelectExpr) { v.fields[s.FieldName()] = true })
		out.validations = append(out.validations, v)
	}
	return out, nil
}

// unknownName says which name the expression reads of evidence that no type under include has, and which names there
// are. It is "" when CEL's error err is about something else.
func (v *Validations) unknownName(env *cel.Env, expression string, err error) string {
	if !strings.Contains(err.Error(), "undeclared reference to 'evidence'") {
		return ""
	}
	parsed, issues := env.Parse(expression)
	if issues.Err() != nil {
		return ""
	}
	unknown := ""
	visitFields(parsed, func(s celast.SelectExpr) {
		of := s.Operand()
		if unknown == "" && of.Kind() == celast.IdentKind && of.AsIdent() == "evidence" &&
			!slices.Contains(v.include, s.FieldName()) {
			unknown = s.FieldName()
		}
	})
	if unknown == "" {
		return ""
	}
	there := "there are none"
	if len(v.include) > 0 {
		there = "the names are " + strings.Join(v.include, ", ")
	}
	return fmt.Sprintf("no type under include has the name %q (%s)", unknown, there)
}

// visitFields calls visit for each field that ast reads, in the order of the expression.
func visitFields(ast *cel.Ast, visit func(celast.SelectExpr)) {
	celast.PostOrderVisit(ast.NativeRep().Expr(), celast.NewExprVisitor(func(e celast.Expr) {
		if e.Kind() == celast.SelectKind {
			visit(e.AsSelect())
		}
	}))
}

// Check returns what keeps p from reaching a person; none means it may. v is nil for a playbook without validations.
// The entries are the run's, in the order of their IDs, as a ledger gives them. finding is the ID of the entry that
// holds the case's finding in place of its record's data, "" for none. The problems come in a fixed order: those of the
// code's checks, then those of the playbook's validations in the playbook's order.
func Check(p proposal.Proposal, c cases.Case, entries []ledger.Entry, finding string, v *Validations) []Problem {
	var problems []Problem
	outcome := triagev1alpha1.Outcome(p.Outcome)
	switch outcome {
	case triagev1alpha1.OutcomePass, triagev1alpha1.OutcomeFail, triagev1alpha1.OutcomeWarn, triagev1alpha1.OutcomeSkip:
	default:
		problems = append(problems, Problem{Check: checkOutcome, Message: "the outcome must be Pass, Fail, Warn or Skip"})
	}
	problems = append(problems, texts(p)...)
	if len(p.Claims) == 0 {
		problems = append(problems, Problem{Check: checkClaims, Message: "a proposal needs at least one claim"})
	}

	byID := make(map[string]ledger.Entry, len(entries))
	for _, e := range entries {
		byID[e.ID] = e
	}
	cited, supported := map[string]bool{}, false
	for _, claim := range p.Claims {
		for _, id := range claim.EvidenceIDs {
			if cited[id] {
				continue
			}
			cited[id] = true
			switch e, exists := byID[id]; {
			case !exists:
				problems = append(problems, Problem{Check: checkCitation,
					Message: "a claim cites " + quoted(id) + ", which is no entry of this run's ledger"})
			case !e.OK:
				problems = append(problems, Problem{Check: checkCitation,
					Message: "a claim cites " + quoted(id) + ", which failed, so nothing rests on it"})
			case supports(e):
				supported = true
			}
		}
	}

	// A fail and a warn are the cautious outcomes. Every other, also one that this version doesn't know, is held to
	// what a pass needs.
	if outcome == triagev1alpha1.OutcomeFail || outcome == triagev1alpha1.OutcomeWarn {
		return problems
	}
	if !supported {
		problems = append(problems, Problem{Check: checkSupport, Message: "a pass or a skip must cite at least one " +
			"fresh record or one result of a tool that succeeded: context, a stale record and a failed call support nothing"})
	}
	if v == nil || len(v.validations) == 0 {
		return append(problems, Problem{Check: checkValidations,
			Message: "the playbook has no validations, so only a fail or a warn can be proposed"})
	}

	citedEntries, records, known := []any{}, map[string][]any{}, true
	for _, e := range entries {
		o, name := object(e), ""
		switch {
		case e.Kind != fleetv1alpha1.LedgerEntryEvidence:
		case e.Record == nil:
			known = false
		case e.ID != finding:
			name = v.names[e.Record.Type]
			records[name] = append(records[name], o)
		}
		o["name"] = name
		if cited[e.ID] {
			citedEntries = append(citedEntries, o)
		}
	}
	variables := map[string]any{"case": c.Object(), "proposal": submitted(p, citedEntries)}
	// A name without a record is left out, so that an expression that reads it fails, and a failure rejects: of an empty
	// list, it would be true that no record says what must not be. An entry without its record could be of any type, so it
	// leaves out every name.
	for _, name := range v.include {
		if known && len(records[name]) > 0 {
			variables[evidencePrefix+name] = records[name]
		}
	}
	for _, validation := range v.validations {
		if message, held := validation.holds(variables); !held {
			problems = append(problems, Problem{Check: validation.name, Message: message})
		}
	}
	return problems
}

// holds says whether the validation's expression gives true over the variables, and otherwise the message of its
// problem. An expression that fails, hits the cost limit or gives anything but a boolean doesn't hold, and the message
// says which it was without the error's text, which can hold values of the ledger. So can the key that CEL didn't find:
// it is named only where the expression itself reads a field of that name.
func (v validation) holds(variables map[string]any) (string, bool) {
	value, _, err := v.program.Eval(variables)
	var cancelled interpreter.EvalCancelledError
	switch {
	case errors.As(err, &cancelled) && cancelled.Cause == interpreter.CostLimitExceeded:
		return v.message + " (the validation's expression hit the cost limit)", false
	case err != nil:
		if field, missing := strings.CutPrefix(err.Error(), "no such key: "); missing && v.fields[field] {
			return v.message + " (the validation's expression failed: there is no field " + field + ")", false
		}
		return v.message + " (the validation's expression failed)", false
	case value == nil:
		return v.message + " (the validation's expression failed)", false
	}
	held, isBool := value.Value().(bool)
	if !isBool {
		return v.message + " (the validation's expression gave no boolean)", false
	}
	return v.message, held
}

// supports says whether a pass or a skip can rest on e: a fresh record or the result of a tool, and neither if it
// failed. Context supports nothing, nor does a kind that this version doesn't know.
func supports(e ledger.Entry) bool {
	return e.OK && !stale(e) &&
		(e.Kind == fleetv1alpha1.LedgerEntryEvidence || e.Kind == fleetv1alpha1.LedgerEntryToolResult)
}

// stale says whether e's record went stale. An Evidence entry without its record is stale too: nobody knows that it
// is fresh.
func stale(e ledger.Entry) bool {
	if e.Record == nil {
		return e.Kind == fleetv1alpha1.LedgerEntryEvidence
	}
	return e.Record.StaleSince != nil
}

var propertyName = regexp.MustCompile(proposal.PropertyNamePattern)

// texts returns the problems of p's texts: a message or a summary that is absent, and whatever is longer or has more
// items than the schema of a proposal takes. The properties come in the order of their names.
func texts(p proposal.Proposal) []Problem {
	var problems []Problem
	text := func(format string, args ...any) {
		problems = append(problems, Problem{Check: checkText, Message: fmt.Sprintf(format, args...)})
	}
	length := func(what, s string, least, most int) {
		switch n := utf8.RuneCountInString(s); {
		case n < least:
			text("%s is empty", what)
		case n > most:
			text("%s has %d characters, and at most %d fit", what, n, most)
		}
	}
	count := func(what string, n, most int) {
		if n > most {
			text("there are %d %s, and at most %d fit", n, what, most)
		}
	}

	length("the message", p.Message, 1, proposal.MaxMessageLength)
	length("the summary", p.Summary, 1, proposal.MaxSummaryLength)
	count("claims", len(p.Claims), proposal.MaxClaims)
	for i, claim := range p.Claims {
		length(fmt.Sprintf("the text of claims[%d]", i), claim.Text, 1, proposal.MaxClaimLength)
		count(fmt.Sprintf("entries that claims[%d] cites", i), len(claim.EvidenceIDs), proposal.MaxEvidenceIDs)
	}
	length("the remediation", p.Remediation, 0, proposal.MaxRemediationLength)
	count("properties", len(p.Properties), proposal.MaxProperties)
	for _, name := range slices.Sorted(maps.Keys(p.Properties)) {
		if utf8.RuneCountInString(name) > proposal.MaxPropertyNameLength || !propertyName.MatchString(name) {
			text("the name of the property %s must be 1-%d letters, digits, '-', '_' and '.', and start and end with "+
				"a letter or a digit", quoted(name), proposal.MaxPropertyNameLength)
		}
		length("the value of the property "+quoted(name), p.Properties[name], 0, proposal.MaxPropertyValueLength)
	}
	return problems
}

// quoted is s in quotes, for a problem's message. s is the model's own text, so it is cut where it is longer than a
// name or an ID ever is.
func quoted(s string) string {
	if r := []rune(s); len(r) > proposal.MaxPropertyNameLength {
		s = string(r[:proposal.MaxPropertyNameLength]) + "…"
	}
	return strconv.Quote(s)
}

// submitted returns p as a validation reads it: every field of the submission, an absent one empty, and cited, the
// entries that its claims cite.
func submitted(p proposal.Proposal, cited []any) map[string]any {
	claims := make([]any, len(p.Claims))
	for i, claim := range p.Claims {
		ids := make([]any, len(claim.EvidenceIDs))
		for j, id := range claim.EvidenceIDs {
			ids[j] = id
		}
		claims[i] = map[string]any{"text": claim.Text, "evidenceIDs": ids}
	}
	properties := make(map[string]any, len(p.Properties))
	for name, value := range p.Properties {
		properties[name] = value
	}
	return map[string]any{
		"outcome": p.Outcome, "message": p.Message, "summary": p.Summary, "claims": claims,
		"remediation": p.Remediation, "properties": properties, "cited": cited,
	}
}

// object returns e as a validation reads it. An Evidence entry also has its record's envelope, and data, its output
// decoded as JSON. What nobody knows is absent, so that an expression over it fails, and a failure rejects: the
// coverage of a record that states none, and the data of an output that is no JSON.
func object(e ledger.Entry) map[string]any {
	o := map[string]any{"id": e.ID, fieldKind: string(e.Kind), "tool": e.Tool, "ok": e.OK, "stale": stale(e)}
	r := e.Record
	if e.Kind != fleetv1alpha1.LedgerEntryEvidence || r == nil {
		return o
	}
	resources := make([]any, len(r.Resources))
	for i, resource := range r.Resources {
		resources[i] = ref(resource)
	}
	o["type"], o["source"], o["cluster"] = r.Type, r.Source, ptr.Deref(r.Cluster, "")
	o["subject"], o["resources"], o["time"] = ref(r.Subject), resources, r.Time
	if r.CoveragePercent != nil {
		o["coveragePercent"] = int64(*r.CoveragePercent)
	}
	// Integers decode as int64, as the engine decodes a record for a rule.
	var data any
	if k8sjson.Unmarshal(e.Output, &data) == nil {
		o["data"] = data
	}
	return o
}

// ref returns r as a case's subject is: with every field, an absent one as "".
func ref(r fleetv1beta1.ObjectRef) map[string]any {
	return map[string]any{
		"cluster": ptr.Deref(r.Cluster, ""), "group": ptr.Deref(r.Group, ""), fieldKind: r.Kind,
		"namespace": ptr.Deref(r.Namespace, ""), "name": r.Name,
	}
}
