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

	"github.com/google/cel-go/cel"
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
)

// CostLimit is the most that one evaluation of an expression may cost: the Kubernetes environment's per-call limit.
const CostLimit = celconfig.PerCallLimit

// ErrCostLimit is wrapped by the error of an evaluation that CostLimit stopped.
var ErrCostLimit = errors.New("an expression hit the cost limit")

// Declarations are what a rule's expressions may name besides its inputs, meta and variables.
type Declarations struct {
	Schemas       map[string]common.Schema // the schema of each input's data, by input name; without one, untyped
	Finding       bool                     // declares finding, for a playbook with a findings line
	FindingSchema common.Schema            // types finding; nil: untyped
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
	Message    string            // when held and the rule has a messageExpression
	Properties map[string]string // when held
}

// Rule is a compiled Rule.
type Rule struct {
	inputs        map[string]input      // how each input binds, by its name
	keys          map[string]expression // the key or keys of an input, by its name
	finding       *input                // nil: not declared
	variablesType *apiservercel.DeclType
	variables     []named
	condition     expression
	message       *expression
	properties    []named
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
}

// named is a variable's expression with its name, or a property's with its key.
type named struct {
	name string
	expression
}

// Compile compiles a rule's expressions as a ValidatingAdmissionPolicy compiles its own.
func Compile(spec configv1alpha1.RuleSpec, decls Declarations) (*Rule, error) {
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
	}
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
			r.keys[in.Name], _, err = compile(env, "spec.inputs["+in.Name+"].key", *in.Key, cel.StringType)
		case in.Keys != nil:
			r.keys[in.Name], _, err = compile(env, "spec.inputs["+in.Name+"].keys", *in.Keys, cel.ListType(cel.StringType))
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
		e, t, err := compile(env, "spec.variables["+v.Name+"].expression", v.Expression, cel.DynType)
		if err != nil {
			return nil, err
		}
		// The variable keeps the type that its expression was checked to.
		r.variablesType.Fields[v.Name] = apiservercel.NewDeclField(v.Name,
			apiservercel.NewSimpleTypeWithMinSize(t.String(), t, nil, 1), true, nil, nil)
		r.variables = append(r.variables, named{v.Name, e})
	}
	if r.condition, _, err = compile(env, "spec.condition", spec.Condition, cel.BoolType); err != nil {
		return nil, err
	}
	if spec.MessageExpression != nil {
		message, _, err := compile(env, "spec.messageExpression", *spec.MessageExpression, cel.StringType)
		if err != nil {
			return nil, err
		}
		r.message = &message
	}
	for _, p := range spec.Properties {
		e, _, err := compile(env, "spec.properties["+p.Key+"].valueExpression", p.ValueExpression, cel.StringType)
		if err != nil {
			return nil, err
		}
		r.properties = append(r.properties, named{p.Key, e})
	}
	return r, nil
}

// compile compiles one expression in env, and checks that it gives want.
func compile(env *cel.Env, field, expr string, want *cel.Type) (expression, *cel.Type, error) {
	ast, issues := env.Compile(expr)
	if err := issues.Err(); err != nil {
		return expression{}, nil, fmt.Errorf("%s: %w", field, err)
	}
	if !fits(ast.OutputType(), want) {
		return expression{}, nil, fmt.Errorf("%s: gives %s, not %s", field, ast.OutputType(), want)
	}
	program, err := env.Program(ast, cel.CostLimit(CostLimit), cel.InterruptCheckFrequency(celconfig.CheckFrequency))
	if err != nil {
		return expression{}, nil, fmt.Errorf("%s: %w", field, err)
	}
	return expression{field: field, program: program}, ast.OutputType(), nil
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

// Keys returns the key, or the keys, that the input names, over the finding and the inputs bound before it.
func (r *Rule) Keys(ctx context.Context, input string, finding any, bound map[string]Value) ([]string, error) {
	k, ok := r.keys[input]
	if !ok {
		return nil, fmt.Errorf("spec.inputs[%s]: has no key or keys", input)
	}
	act := r.activation(finding, bound)
	if r.inputs[input].list {
		return k.texts(ctx, act)
	}
	key, err := k.text(ctx, act)
	if err != nil {
		return nil, err
	}
	return []string{key}, nil
}

// Evaluate evaluates the condition, and, when it holds, the message and the properties. finding is nil without one.
func (r *Rule) Evaluate(ctx context.Context, finding any, bound map[string]Value) (Evaluation, error) {
	act := r.activation(finding, bound)
	// A variable is evaluated when an expression first reads it, and at most once per evaluation.
	variables := lazy.NewMapValue(r.variablesType)
	for _, v := range r.variables {
		variables.Append(v.name, func(*lazy.MapValue) ref.Val {
			value, err := v.eval(ctx, act)
			if err != nil {
				return types.WrapErr(err)
			}
			return value
		})
	}
	act["variables"] = variables

	held, err := r.condition.held(ctx, act)
	if err != nil || !held {
		return Evaluation{}, err
	}
	out := Evaluation{Held: true}
	if r.message != nil {
		if out.Message, err = r.message.text(ctx, act); err != nil {
			return Evaluation{}, err
		}
	}
	for _, p := range r.properties {
		value, err := p.text(ctx, act)
		if err != nil {
			return Evaluation{}, err
		}
		if out.Properties == nil {
			out.Properties = make(map[string]string, len(r.properties))
		}
		out.Properties[p.name] = value
	}
	return out, nil
}

// activation binds the finding, the inputs in bound and their meta.
func (r *Rule) activation(finding any, bound map[string]Value) map[string]any {
	meta := make(map[string]any, len(bound))
	act := map[string]any{"meta": meta}
	if r.finding != nil {
		act["finding"] = bind(finding, r.finding.schema)
	}
	for name, v := range bound {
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
	return act
}

// bind gives the CEL value of data: typed by its schema, as Kubernetes binds an object, or as it is when untyped.
func bind(data any, schema common.Schema) any {
	if schema == nil {
		return data
	}
	return common.UnstructuredToVal(data, schema)
}

func (e expression) eval(ctx context.Context, act map[string]any) (ref.Val, error) {
	value, _, err := e.program.ContextEval(ctx, act)
	if err != nil {
		var cancelled interpreter.EvalCancelledError
		if errors.As(err, &cancelled) && cancelled.Cause == interpreter.CostLimitExceeded {
			err = ErrCostLimit
		}
		return nil, fmt.Errorf("%s: %w", e.field, err)
	}
	return value, nil
}

// held evaluates a condition. Its type, when dyn, is checked here.
func (e expression) held(ctx context.Context, act map[string]any) (bool, error) {
	value, err := e.eval(ctx, act)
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
func (e expression) text(ctx context.Context, act map[string]any) (string, error) {
	value, err := e.eval(ctx, act)
	if err != nil {
		return "", err
	}
	s, ok := value.(types.String)
	if !ok {
		return "", fmt.Errorf("%s: gives %s, not string", e.field, value.Type().TypeName())
	}
	return string(s), nil
}

// texts evaluates an expression that gives a list of strings. Its type, when dyn, is checked here.
func (e expression) texts(ctx context.Context, act map[string]any) ([]string, error) {
	value, err := e.eval(ctx, act)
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
