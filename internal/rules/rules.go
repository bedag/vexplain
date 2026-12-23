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

// Package rules compiles one Rule's CEL and evaluates it over the values that it is given. It knows no playbook, no
// evidence store and no Kubernetes client. Each of its errors starts with the field of the expression that it is
// about, such as spec.condition.
package rules

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/google/cel-go/cel"
	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
	"github.com/google/cel-go/interpreter"
	"k8s.io/apimachinery/pkg/util/version"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	apiservercel "k8s.io/apiserver/pkg/cel"
	"k8s.io/apiserver/pkg/cel/common"
	"k8s.io/apiserver/pkg/cel/environment"
	"k8s.io/apiserver/pkg/cel/lazy"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/evidenceschema"
)

// CostLimit is the most that one evaluation of an expression may cost: the Kubernetes environment's per-call limit.
const CostLimit = celconfig.PerCallLimit

// ErrCostLimit is wrapped by the error of an evaluation that CostLimit stopped.
var ErrCostLimit = errors.New("an expression hit the cost limit")

// propertyKey is what a key of a result's properties looks like. The hub API server refuses a longer key.
var propertyKey = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$|^[A-Za-z0-9]$`)

// MaxProperties is the most entries that a propertiesExpression may give.
const MaxProperties = 32

// Declarations are what a rule's expressions may name besides its inputs, meta and variables.
type Declarations struct {
	Schemas       map[string]common.Schema // the schema of each input's data, by input name; without one, untyped
	Finding       bool                     // declares finding, for a playbook with a findings line
	FindingSchema common.Schema            // types finding; nil: untyped
	// Withheld are the JSON pointers of the fields that the types withhold from models, * for every element or member
	// and "" for all: of an input's data by the input's name, and of the finding under finding.
	Withheld map[string][]string
}

// Value is what an input binds in one evaluation: one record, or the records of a keys input.
type Value struct {
	Data any // the record's data, decoded from JSON
	// Meta is its envelope: source, time (a time.Time), coveragePercent (absent when unset), subject, resources; a ref
	// is a map of cluster, group, kind, namespace and name, without the empty ones.
	Meta map[string]any
	List []Value // a keys input: one record per key, in the keys' order; Data and Meta are unset
}

// Evaluation is what an evaluation of a rule gives.
type Evaluation struct {
	Held       bool
	Outcome    configv1alpha1.RuleOutcome // when held; "" for a note
	Message    string                     // when held and the rule has a messageExpression
	Properties map[string]string          // when held
	Urgency    configv1alpha1.RuleUrgency // when held; "" when the rule can't say, or has no urgencyExpression
}

// Rule is a compiled Rule.
type Rule struct {
	order         []string              // the inputs, in list order
	inputs        map[string]input      // how each input binds, by its name
	keys          map[string]expression // the key or keys of an input, by its name
	finding       *input                // nil: not declared
	variablesType *apiservercel.DeclType
	variables     []named
	condition     expression
	outcome       *expression
	message       *expression
	properties    *expression
	urgency       *expression
}

// input is how a value binds: typed by its schema or untyped, and as a list for a keys input.
type input struct {
	schema common.Schema // nil: untyped
	list   bool
}

// expression is a compiled expression and the field that holds it, which its errors name.
type expression struct {
	field   string
	program cel.Program
	// reads is a withheld field that it reads, "" for none, and through the variable that reads it, "" for none: errors
	// then quote neither what it gives nor why it fails, since CEL's own can quote what was read.
	reads, through string
}

// named is a variable's expression with its name.
type named struct {
	name string
	expression
}

// Compile compiles a rule's expressions as a ValidatingAdmissionPolicy compiles its own. Its error is one line.
func Compile(spec configv1alpha1.RuleSpec, decls Declarations) (*Rule, error) {
	if spec.Outcome != nil { //nolint:staticcheck // refusing the field is its use
		return nil, errors.New("spec.outcome is replaced by spec.outcomeExpression: remove spec.outcome")
	}
	if spec.Properties != nil { //nolint:staticcheck // refusing the field is its use
		return nil, errors.New("spec.properties is replaced by spec.propertiesExpression: remove spec.properties")
	}
	r := &Rule{
		inputs:        make(map[string]input, len(spec.Inputs)),
		keys:          map[string]expression{},
		variablesType: apiservercel.NewObjectType("vexplain.variables", map[string]*apiservercel.DeclField{}),
	}
	// meta and variables gain a field after each input and each variable compiles, as a ValidatingAdmissionPolicy's
	// variables do, so that an expression reads only those listed before it.
	meta := apiservercel.NewObjectType("vexplain.meta", map[string]*apiservercel.DeclField{})
	declTypes := []*apiservercel.DeclType{envelopeType, meta, r.variablesType}
	opts := []cel.EnvOption{cel.Variable("meta", meta.CelType())}
	if decls.Finding {
		t, schema := typeOf(decls.FindingSchema, "vexplain.finding")
		r.finding = &input{schema: schema}
		declTypes, opts = append(declTypes, t), append(opts, cel.Variable("finding", t.CelType()))
	}
	inputTypes := make([]*cel.Type, len(spec.Inputs))
	for i, in := range spec.Inputs {
		t, schema := typeOf(decls.Schemas[in.Name], "vexplain.inputs."+in.Name)
		declTypes, inputTypes[i] = append(declTypes, t), t.CelType()
		if in.Keys != nil {
			inputTypes[i] = cel.ListType(inputTypes[i])
		}
		r.inputs[in.Name] = input{schema: schema, list: in.Keys != nil}
		r.order = append(r.order, in.Name)
	}
	hidden := withheldFrom(spec, decls)
	set, err := base.Extend(environment.VersionedOptions{
		IntroducedVersion: version.MajorMinor(1, 0), EnvOptions: opts, DeclTypes: declTypes,
	})
	if err != nil {
		return nil, err
	}
	env := set.StoredExpressionsEnv()

	for i, in := range spec.Inputs {
		metaType := envelopeType
		switch {
		case in.Key != nil:
			r.keys[in.Name], err = compileShown(env, hidden, "spec.inputs["+in.Name+"].key", *in.Key, cel.StringType)
		case in.Keys != nil:
			r.keys[in.Name], err = compileShown(env, hidden, "spec.inputs["+in.Name+"].keys", *in.Keys,
				cel.ListType(cel.StringType))
			metaType = apiservercel.NewListType(envelopeType, -1)
		}
		if err != nil {
			return nil, err
		}
		meta.Fields[in.Name] = apiservercel.NewDeclField(in.Name, metaType, true, nil, nil)
		if env, err = env.Extend(cel.Variable(in.Name, inputTypes[i])); err != nil {
			return nil, err
		}
	}
	if env, err = env.Extend(cel.Variable("variables", r.variablesType.CelType())); err != nil {
		return nil, err
	}

	for _, v := range spec.Variables {
		e, t, err := compile(env, hidden, "spec.variables["+v.Name+"].expression", v.Expression, cel.DynType)
		if err != nil {
			return nil, err
		}
		if e.reads != "" {
			hidden.variables[v.Name] = e.reads
		}
		// The variable keeps the type that its expression was checked to.
		r.variablesType.Fields[v.Name] = apiservercel.NewDeclField(v.Name,
			apiservercel.NewSimpleTypeWithMinSize(t.String(), t, nil, 1), true, nil, nil)
		r.variables = append(r.variables, named{v.Name, e})
	}
	if r.condition, _, err = compile(env, hidden, "spec.condition", spec.Condition, cel.BoolType); err != nil {
		return nil, err
	}
	if spec.OutcomeExpression != nil {
		outcome, _, err := compile(env, hidden, "spec.outcomeExpression", *spec.OutcomeExpression, cel.StringType)
		if err != nil {
			return nil, err
		}
		if c, ok := ConstantOutcome(spec); ok {
			if err := checkOutcome(outcome, string(c)); err != nil {
				return nil, err
			}
		}
		r.outcome = &outcome
	}
	if spec.MessageExpression != nil {
		message, err := compileShown(env, hidden, "spec.messageExpression", *spec.MessageExpression, cel.StringType)
		if err != nil {
			return nil, err
		}
		r.message = &message
	}
	if spec.PropertiesExpression != nil {
		properties, err := compileShown(env, hidden, "spec.propertiesExpression", *spec.PropertiesExpression,
			cel.MapType(cel.StringType, cel.StringType))
		if err != nil {
			return nil, err
		}
		r.properties = &properties
	}
	if spec.UrgencyExpression != nil {
		urgency, _, err := compile(env, hidden, "spec.urgencyExpression", *spec.UrgencyExpression, cel.StringType)
		if err != nil {
			return nil, err
		}
		if u, ok := literal(*spec.UrgencyExpression); ok {
			if err := checkUrgency(urgency, u); err != nil {
				return nil, err
			}
		}
		r.urgency = &urgency
	}
	return r, nil
}

// ConstantOutcome returns the outcome of a rule whose outcomeExpression is one string literal, such as 'Fail', and
// true; "" and true for a rule without an outcomeExpression; "" and false for any other. It only parses the
// expression, so it answers for a rule that doesn't compile too.
func ConstantOutcome(spec configv1alpha1.RuleSpec) (configv1alpha1.RuleOutcome, bool) {
	if spec.OutcomeExpression == nil {
		return "", true
	}
	outcome, ok := literal(*spec.OutcomeExpression)
	return configv1alpha1.RuleOutcome(outcome), ok
}

// literal returns the text of an expression that is one string literal, and whether it is one.
func literal(expression string) (string, bool) {
	env, err := cel.NewEnv()
	if err != nil {
		return "", false
	}
	parsed, issues := env.Parse(expression)
	if issues.Err() != nil {
		return "", false
	}
	e := parsed.NativeRep().Expr()
	if e.Kind() != celast.LiteralKind {
		return "", false
	}
	s, ok := e.AsLiteral().(types.String)
	return string(s), ok
}

// checkOutcome refuses what isn't an outcome. The empty one is a note.
func checkOutcome(e expression, got string) error {
	switch configv1alpha1.RuleOutcome(got) {
	case "", configv1alpha1.RuleOutcomePass, configv1alpha1.RuleOutcomeFail, configv1alpha1.RuleOutcomeSkip,
		configv1alpha1.RuleOutcomeWarn:
		return nil
	}
	return fmt.Errorf("%s: gives %s, not one of Pass, Fail, Skip, Warn or ''", e.field, e.quoted(got))
}

// checkUrgency refuses what isn't a step. The empty one says nothing.
func checkUrgency(e expression, got string) error {
	switch configv1alpha1.RuleUrgency(got) {
	case "", configv1alpha1.RuleUrgencyImmediate, configv1alpha1.RuleUrgencyOutOfCycle,
		configv1alpha1.RuleUrgencyScheduled, configv1alpha1.RuleUrgencyDefer:
		return nil
	}
	return fmt.Errorf("%s: gives %s, not one of Immediate, OutOfCycle, Scheduled, Defer or ''", e.field, e.quoted(got))
}

// quoted returns a value that e gave as an error names it.
func (e expression) quoted(got string) string {
	if e.reads != "" {
		return "a withheld value"
	}
	return strconv.Quote(got)
}

// compile compiles one expression in env, checks that it gives want, and notes what it reads of hidden.
func compile(env *cel.Env, hidden withheld, field, expr string, want *cel.Type) (expression, *cel.Type, error) {
	ast, issues := env.Compile(expr)
	if err := issues.Err(); err != nil {
		return expression{}, nil, fmt.Errorf("%s: %s", field, oneLine(err.Error()))
	}
	if !fits(ast.OutputType(), want) {
		return expression{}, nil, fmt.Errorf("%s: gives %s, not %s", field, ast.OutputType(), want)
	}
	program, err := env.Program(ast, cel.CostLimit(CostLimit), cel.InterruptCheckFrequency(celconfig.CheckFrequency))
	if err != nil {
		return expression{}, nil, fmt.Errorf("%s: %w", field, err)
	}
	e := expression{field: field, program: program}
	e.reads, e.through = hidden.readBy(ast.NativeRep().Expr())
	return e, ast.OutputType(), nil
}

// compileShown is compile for an expression whose value models read: a message, properties, and a key, which is a name.
// It refuses one that reads a withheld field.
func compileShown(env *cel.Env, hidden withheld, field, expr string, want *cel.Type) (expression, error) {
	e, _, err := compile(env, hidden, field, expr, want)
	if err != nil || e.reads == "" {
		return e, err
	}
	var through string
	if e.through != "" {
		through = ", through variables." + e.through
	}
	return expression{}, fmt.Errorf("%s: reads %s, which its type withholds from models (%s)%s", field, e.reads,
		evidenceschema.WithheldKeyword, through)
}

// oneLine returns the lines of s joined by "; ", each without the spaces around it. CEL shows a compile error with the
// expression and a caret under it, on lines of their own; a condition's message and a result's are read on one line.
func oneLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	return strings.Join(lines, "; ")
}

// fits says whether an expression that gives got gives want. dyn fits either way, at any depth, and is checked when
// the expression runs.
func fits(got, want *cel.Type) bool {
	if got.Kind() == types.DynKind || want.Kind() == types.DynKind {
		return true
	}
	if got.Kind() != want.Kind() || got.TypeName() != want.TypeName() || len(got.Parameters()) != len(want.Parameters()) {
		return false
	}
	for i, p := range got.Parameters() {
		if !fits(p, want.Parameters()[i]) {
			return false
		}
	}
	return true
}

// Keys returns the key, or the keys, that the input names, over the finding and the inputs bound before it. Each
// input before it must be bound, and the finding when the rule declares it; no other input is read.
func (r *Rule) Keys(ctx context.Context, input string, finding any, bound map[string]Value) ([]string, error) {
	k, ok := r.keys[input]
	if !ok {
		return nil, fmt.Errorf("spec.inputs[%s]: has no key or keys", input)
	}
	ev, err := r.newEvaluation(ctx, finding, bound, r.order[:slices.Index(r.order, input)])
	if err != nil {
		return nil, err
	}
	if r.inputs[input].list {
		return ev.texts(k)
	}
	key, err := ev.text(k)
	if err != nil {
		return nil, err
	}
	return []string{key}, nil
}

// Evaluate evaluates the condition, and, when it holds, what the rule concludes. finding is nil without one,
// and must be bound when the rule declares it. Each input must be bound.
func (r *Rule) Evaluate(ctx context.Context, finding any, bound map[string]Value) (Evaluation, error) {
	ev, err := r.newEvaluation(ctx, finding, bound, r.order)
	if err != nil {
		return Evaluation{}, err
	}
	ev.act["variables"] = ev.view(len(r.variables))
	held, err := ev.held(r.condition)
	if err != nil || !held {
		return Evaluation{}, err
	}
	out := Evaluation{Held: true}
	if r.outcome != nil {
		o, err := ev.text(*r.outcome)
		if err != nil {
			return Evaluation{}, err
		}
		if err := checkOutcome(*r.outcome, o); err != nil {
			return Evaluation{}, err
		}
		out.Outcome = configv1alpha1.RuleOutcome(o)
	}
	if r.message != nil {
		if out.Message, err = ev.text(*r.message); err != nil {
			return Evaluation{}, err
		}
	}
	if r.properties != nil {
		if out.Properties, err = ev.properties(*r.properties); err != nil {
			return Evaluation{}, err
		}
	}
	if r.urgency != nil {
		u, err := ev.text(*r.urgency)
		if err != nil {
			return Evaluation{}, err
		}
		if err := checkUrgency(*r.urgency, u); err != nil {
			return Evaluation{}, err
		}
		out.Urgency = configv1alpha1.RuleUrgency(u)
	}
	return out, nil
}

// evaluation is one evaluation of a rule's expressions.
type evaluation struct {
	ctx     context.Context
	rule    *Rule
	act     map[string]any   // the finding, the inputs and their meta, and for Evaluate every variable
	values  []ref.Val        // each variable's value, once it was read
	views   []*lazy.MapValue // views[n]: variables as an expression sees it that reads the first n
	stopped error            // the error of a variable that the cost limit stopped
}

// newEvaluation binds the finding and the named inputs with their meta. It refuses a declared finding or an input that
// isn't bound: a rule never sees a missing input, and as an error, && and || could decide without it.
func (r *Rule) newEvaluation(ctx context.Context, finding any, bound map[string]Value, names []string) (*evaluation, error) {
	meta := make(map[string]any, len(names))
	act := map[string]any{"meta": meta}
	if r.finding != nil {
		if finding == nil {
			return nil, errors.New("finding: is not bound")
		}
		act["finding"] = bind(finding, r.finding.schema)
	}
	for _, name := range names {
		v, ok := bound[name]
		if !ok {
			return nil, fmt.Errorf("spec.inputs[%s]: is not bound", name)
		}
		in := r.inputs[name]
		if !in.list {
			act[name], meta[name] = bind(v.Data, in.schema), v.Meta
			continue
		}
		data, metas := make([]any, len(v.List)), make([]any, len(v.List))
		for i, record := range v.List {
			data[i], metas[i] = bind(record.Data, in.schema), record.Meta
		}
		act[name], meta[name] = data, metas
	}
	return &evaluation{
		ctx: ctx, rule: r, act: act,
		values: make([]ref.Val, len(r.variables)), views: make([]*lazy.MapValue, len(r.variables)+1),
	}, nil
}

// view returns variables as an expression sees it that reads the first n variables. The views share each variable's
// value, so that a variable runs when it is first read, and at most once per evaluation.
func (ev *evaluation) view(n int) *lazy.MapValue {
	if ev.views[n] == nil {
		ev.views[n] = lazy.NewMapValue(ev.rule.variablesType)
		for i, v := range ev.rule.variables[:n] {
			ev.views[n].Append(v.name, func(*lazy.MapValue) ref.Val { return ev.variable(i) })
		}
	}
	return ev.views[n]
}

// variable evaluates the i-th variable over a view of the variables before it. dyn passes the check, so a view of all
// would let a variable read those after it, and itself without end.
func (ev *evaluation) variable(i int) ref.Val {
	if ev.stopped != nil {
		return types.WrapErr(ev.stopped)
	}
	if ev.values[i] == nil {
		act := maps.Clone(ev.act)
		act["variables"] = ev.view(i)
		value, err := ev.eval(ev.rule.variables[i].expression, act)
		if err != nil {
			if errors.Is(err, ErrCostLimit) {
				ev.stopped = err
			}
			value = types.WrapErr(err)
		}
		ev.values[i] = value
	}
	return ev.values[i]
}

// bind gives the CEL value of data: typed by its schema, as Kubernetes binds an object, or as it is when untyped.
func bind(data any, schema common.Schema) any {
	if schema == nil {
		return data
	}
	return common.UnstructuredToVal(data, schema)
}

// eval evaluates e over act. A variable that the cost limit stopped, and a comprehension that a cancelled context
// interrupted, are error values, which && and || could decide without; so both stop the expression here, as the cost
// limit does inline.
func (ev *evaluation) eval(e expression, act map[string]any) (ref.Val, error) {
	value, _, err := e.program.ContextEval(ev.ctx, act)
	var cancelled interpreter.EvalCancelledError
	switch {
	case ev.ctx.Err() != nil:
		err = context.Cause(ev.ctx)
	case ev.stopped != nil:
		err = ev.stopped
	case errors.As(err, &cancelled) && cancelled.Cause == interpreter.CostLimitExceeded:
		err = ErrCostLimit
	case err == nil:
		return value, nil
	case e.reads != "":
		err = fmt.Errorf("failed, and why isn't shown, as it reads %s, which its type withholds from models", e.reads)
	}
	return nil, fmt.Errorf("%s: %w", e.field, err)
}

// held evaluates a condition. Its type, when dyn, is checked here.
func (ev *evaluation) held(e expression) (bool, error) {
	value, err := ev.eval(e, ev.act)
	if err != nil {
		return false, err
	}
	b, ok := value.(types.Bool)
	if !ok {
		return false, fmt.Errorf("%s: gives %s, not bool", e.field, value.Type().TypeName())
	}
	return bool(b), nil
}

// text evaluates an expression that gives a string. Its type, when dyn, is checked here.
func (ev *evaluation) text(e expression) (string, error) {
	value, err := ev.eval(e, ev.act)
	if err != nil {
		return "", err
	}
	s, ok := value.(types.String)
	if !ok {
		return "", fmt.Errorf("%s: gives %s, not string", e.field, value.Type().TypeName())
	}
	return string(s), nil
}

// properties evaluates an expression that gives a map of strings to strings, of at most MaxProperties entries. Its
// type, when dyn, is checked here.
func (ev *evaluation) properties(e expression) (map[string]string, error) {
	value, err := ev.eval(e, ev.act)
	if err != nil {
		return nil, err
	}
	m, ok := value.(traits.Mapper)
	if !ok {
		return nil, fmt.Errorf("%s: gives %s, not map(string, string)", e.field, value.Type().TypeName())
	}
	if n := m.Size().(types.Int); n > MaxProperties {
		return nil, fmt.Errorf("%s: gives %d entries, more than %d", e.field, n, MaxProperties)
	}
	// Sorted, so that a map with several bad entries names the same one every run: the message is part of a Result,
	// which is rewritten whenever it changes.
	var keys []ref.Val
	for it := m.Iterator(); it.HasNext() == types.True; {
		keys = append(keys, it.Next())
	}
	slices.SortFunc(keys, func(a, b ref.Val) int { return strings.Compare(fmt.Sprint(a.Value()), fmt.Sprint(b.Value())) })
	out := map[string]string{}
	for _, k := range keys {
		key, ok := k.(types.String)
		if !ok {
			return nil, fmt.Errorf("%s: gives a key of %s, not string", e.field, k.Type().TypeName())
		}
		if !propertyKey.MatchString(string(key)) {
			return nil, fmt.Errorf("%s: gives the key %q, which is not 1 to 63 letters, digits, '-', '_' or '.' "+
				"starting and ending with a letter or digit", e.field, string(key))
		}
		switch v := m.Get(k).(type) {
		case types.String:
			out[string(key)] = string(v)
		case *types.Err:
			return nil, fmt.Errorf("%s: %w", e.field, v)
		default:
			return nil, fmt.Errorf("%s: gives %s for %q, not string", e.field, v.Type().TypeName(), string(key))
		}
	}
	return out, nil
}

// texts evaluates an expression that gives a list of strings. Its type, when dyn, is checked here.
func (ev *evaluation) texts(e expression) ([]string, error) {
	value, err := ev.eval(e, ev.act)
	if err != nil {
		return nil, err
	}
	list, ok := value.(traits.Lister)
	if !ok {
		return nil, fmt.Errorf("%s: gives %s, not list(string)", e.field, value.Type().TypeName())
	}
	var out []string
	for it := list.Iterator(); it.HasNext() == types.True; {
		switch item := it.Next().(type) {
		case types.String:
			out = append(out, string(item))
		case *types.Err:
			return nil, fmt.Errorf("%s: %w", e.field, item)
		default:
			return nil, fmt.Errorf("%s: gives a list holding %s, not list(string)", e.field, item.Type().TypeName())
		}
	}
	return out, nil
}
