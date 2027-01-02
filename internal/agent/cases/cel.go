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

package cases

import (
	"errors"
	"fmt"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/interpreter"
	"k8s.io/apimachinery/pkg/util/version"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	apiservercel "k8s.io/apiserver/pkg/cel"
	"k8s.io/apiserver/pkg/cel/environment"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/rules"
)

// base is Kubernetes' CEL environment, as a rule's: the triage plane's expressions compile in its StoredExpressions
// environment, so that one that compiled once still compiles after an upgrade.
var base = environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())

// costLimit is a library whose program options cel-go adds to every program of an environment that has it, so that no
// caller can build a program without the cost limit.
type costLimit struct{}

func (costLimit) CompileOptions() []cel.EnvOption { return nil }

func (costLimit) ProgramOptions() []cel.ProgramOption {
	return []cel.ProgramOption{cel.CostLimit(rules.CostLimit), cel.InterruptCheckFrequency(celconfig.CheckFrequency)}
}

// Env returns the environment of the triage plane's expressions: case, which is dyn, and the variables given. declared
// are the object types that they use. Every program built from it stops at rules.CostLimit.
func Env(declared []*apiservercel.DeclType, variables ...cel.EnvOption) (*cel.Env, error) {
	set, err := base.Extend(environment.VersionedOptions{
		IntroducedVersion: version.MajorMinor(1, 0), DeclTypes: declared,
		EnvOptions: append([]cel.EnvOption{cel.Variable("case", cel.DynType), cel.Lib(costLimit{})}, variables...),
	})
	if err != nil {
		return nil, err
	}
	return set.StoredExpressionsEnv(), nil
}

// expression is one compiled expression over case, named for its errors.
type expression struct {
	name    string
	program cel.Program
}

// compile compiles expr, named name, over case; it must give want or dyn. Its error is one line, as a condition's
// message shows it.
func compile(env *cel.Env, name, expr string, want *cel.Type) (expression, error) {
	ast, issues := env.Compile(expr)
	if err := issues.Err(); err != nil {
		return expression{}, fmt.Errorf("%s: %s", name, rules.OneLine(err.Error()))
	}
	if got := ast.OutputType(); got.Kind() != types.DynKind && !got.IsExactType(want) {
		return expression{}, fmt.Errorf("%s: gives %s, not %s", name, got, want)
	}
	program, err := env.Program(ast)
	if err != nil {
		return expression{}, fmt.Errorf("%s: %s", name, rules.OneLine(err.Error()))
	}
	return expression{name: name, program: program}, nil
}

// errFailed stands for CEL's own error, which can quote what the expression read: a case's finding holds the fields that
// its type withholds from models too, and what a condition says ends in an Investigation's status and in an answer.
var errFailed = errors.New("failed, and why isn't shown, as it could quote the case's finding: a finding can lack a field, " +
	"which has() tells")

// eval evaluates e over c, and checks that it gives a value of Go type T. An evaluation that the cost limit stopped
// wraps rules.ErrCostLimit, and any other that fails errFailed.
func eval[T any](e expression, c Case) (T, error) {
	var zero T
	value, _, err := e.program.Eval(map[string]any{"case": c.Object()})
	var cancelled interpreter.EvalCancelledError
	switch {
	case errors.As(err, &cancelled) && cancelled.Cause == interpreter.CostLimitExceeded:
		return zero, fmt.Errorf("%s: %w", e.name, rules.ErrCostLimit)
	case err != nil:
		return zero, fmt.Errorf("%s: %w", e.name, errFailed)
	}
	v, ok := value.Value().(T)
	if !ok {
		return zero, fmt.Errorf("%s: gives %s, not %T", e.name, value.Type().TypeName(), zero)
	}
	return v, nil
}

// Conditions are the match conditions that a case must meet.
type Conditions struct{ expressions []expression }

// CompileConditions compiles the conditions of each list in turn: the playbook's and the Investigation's. Its error
// names the condition.
func CompileConditions(conds ...[]configv1beta1.MatchCondition) (*Conditions, error) {
	env, err := Env(nil)
	if err != nil {
		return nil, err
	}
	c := &Conditions{}
	for _, list := range conds {
		for _, mc := range list {
			e, err := compile(env, "matchConditions["+mc.Name+"]", mc.Expression, cel.BoolType)
			if err != nil {
				return nil, err
			}
			c.expressions = append(c.expressions, e)
		}
	}
	return c, nil
}

// Match says whether every condition holds for cs. A condition that can't be evaluated is an error that names it, and
// no match.
func (c *Conditions) Match(cs Case) (bool, error) {
	for _, e := range c.expressions {
		held, err := eval[bool](e, cs)
		if err != nil || !held {
			return false, err
		}
	}
	return true, nil
}

// Key is the CEL of an evidence type's key over case.
type Key struct{ expression expression }

// CompileKey compiles a key's expression, which gives a string.
func CompileKey(expr string) (*Key, error) {
	env, err := Env(nil)
	if err != nil {
		return nil, err
	}
	e, err := compile(env, "key", expr, cel.StringType)
	if err != nil {
		return nil, err
	}
	return &Key{expression: e}, nil
}

// Name returns the name that the key gives for cs.
func (k *Key) Name(cs Case) (string, error) { return eval[string](k.expression, cs) }
