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

package rules

import (
	"maps"
	"slices"
	"strings"

	celast "github.com/google/cel-go/common/ast"
	"github.com/google/cel-go/common/operators"
	"github.com/google/cel-go/common/types"
	apiservercel "k8s.io/apiserver/pkg/cel"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

// The names that an expression knows besides those of the inputs.
const (
	findingName   = "finding"
	variablesName = "variables"
)

// anyMember stands in a path for every element of a list and every member of a map.
const anyMember = "*"

// path names a value: an input, the finding or variables, and then the member of each step on the way to it.
type path []string

// member returns the path of p's member name, and nil, the path of no value that is known, where p is nil.
func (p path) member(name string) path {
	if p == nil {
		return nil
	}
	return append(slices.Clone(p), name)
}

// withheld is what the expressions of a rule can read of the fields that their types withhold from models.
type withheld struct {
	fields    []path
	variables map[string]string // by the variable's name, the withheld field that its expression reads
}

// withheldFrom returns the withheld fields of spec's inputs and of its finding. A keys input is a list of records.
func withheldFrom(spec configv1alpha1.RuleSpec, decls Declarations) withheld {
	h := withheld{variables: map[string]string{}}
	add := func(root path, pointers []string) {
		for _, pointer := range pointers {
			f := slices.Clone(root)
			for _, segment := range strings.Split(pointer, "/")[1:] {
				f = append(f, unescape.Replace(segment))
			}
			h.fields = append(h.fields, f)
		}
	}
	add(path{findingName}, decls.Withheld[findingName])
	for _, in := range spec.Inputs {
		root := path{in.Name}
		if in.Keys != nil {
			root = root.member(anyMember)
		}
		add(root, decls.Withheld[in.Name])
	}
	return h
}

// unescape turns a JSON pointer's segment into the key it names.
var unescape = strings.NewReplacer("~1", "/", "~0", "~")

// readBy returns the first withheld field that e reads, and the variable through which it reads it, "" for none. The
// checked tree tells it and not the text, so that finding.match, finding['match'] and dyn(finding).match read one
// field. A form that the walk doesn't know reads everything that it names, never less.
func (h withheld) readBy(e celast.Expr) (field, through string) {
	r := reader{withheld: h, own: scope{variablesName: {variablesName}}}
	for _, f := range h.fields {
		r.own[f[0]] = f[:1:1]
	}
	r.read(e, r.own, true)
	return r.field, r.through
}

// reader walks one expression.
type reader struct {
	withheld
	own            scope // the names that no loop's variable has taken: the inputs, the finding and variables
	field, through string
}

// scope holds the path of what each name stands for: a loop's variable stands for each member of what it loops over.
type scope map[string]path

// read notes what e reads, whose value is read whole, or only for its presence, its number of members or a loop over
// them. It returns the path of e, nil where e names none.
func (r *reader) read(e celast.Expr, names scope, whole bool) path {
	if p := r.pathOf(e, names); p != nil {
		r.note(p, whole && (e.Kind() != celast.SelectKind || !e.AsSelect().IsTestOnly()))
		return p
	}
	switch e.Kind() {
	case celast.SelectKind:
		r.read(e.AsSelect().Operand(), names, true)
	case celast.CallKind:
		c := e.AsCall()
		whole := c.FunctionName() != "size" && c.FunctionName() != "hasValue"
		if c.IsMemberFunction() {
			r.read(c.Target(), names, whole)
		}
		for _, arg := range c.Args() {
			r.read(arg, names, whole)
		}
	case celast.ListKind:
		for _, element := range e.AsList().Elements() {
			r.read(element, names, true)
		}
	case celast.MapKind:
		for _, entry := range e.AsMap().Entries() {
			r.read(entry.AsMapEntry().Key(), names, true)
			r.read(entry.AsMapEntry().Value(), names, true)
		}
	case celast.StructKind:
		for _, field := range e.AsStruct().Fields() {
			r.read(field.AsStructField().Value(), names, true)
		}
	case celast.ComprehensionKind:
		c := e.AsComprehension()
		each, member := c.IterVar(), r.read(c.IterRange(), names, false).member(anyMember)
		if c.HasIterVar2() { // the first is then an index, or a member's name, which says that the member is there
			each = c.IterVar2()
			r.note(member, false)
		}
		inside := maps.Clone(names)
		inside[each] = member
		r.read(c.AccuInit(), names, true)
		for _, part := range []celast.Expr{c.LoopCondition(), c.LoopStep(), c.Result()} {
			r.read(part, inside, true)
		}
	}
	return nil
}

// pathOf returns the path that e names, nil where it names none, and reads what computes a member on the way.
func (r *reader) pathOf(e celast.Expr, names scope) path {
	switch e.Kind() {
	case celast.IdentKind:
		// .finding is the finding inside a loop too whose variable is called finding.
		if name, own := strings.CutPrefix(e.AsIdent(), "."); own {
			return r.own[name]
		}
		return names[e.AsIdent()]
	case celast.SelectKind:
		return r.pathOf(e.AsSelect().Operand(), names).member(e.AsSelect().FieldName())
	case celast.CallKind:
		switch c := e.AsCall(); c.FunctionName() {
		case "dyn":
			return r.pathOf(c.Args()[0], names)
		case operators.Index, operators.OptIndex, operators.OptSelect:
			p, key := r.pathOf(c.Args()[0], names), c.Args()[1]
			if p == nil {
				return nil
			}
			if key.Kind() != celast.LiteralKind {
				r.read(key, names, true)
				return p.member(anyMember)
			}
			if name, ok := key.AsLiteral().(types.String); ok {
				return p.member(string(name))
			}
			return p.member(anyMember)
		case "value", "orValue": // of an optional: what it holds, or else the argument
			if !c.IsMemberFunction() {
				return nil
			}
			p := r.pathOf(c.Target(), names)
			if p != nil {
				for _, arg := range c.Args() {
					r.read(arg, names, true)
				}
			}
			return p
		}
	}
	return nil
}

// note keeps the first withheld field that reading p shows, none where p is nil. A variable shows what its own
// expression reads.
func (r *reader) note(p path, whole bool) {
	if r.field != "" || p == nil {
		return
	}
	if p[0] == variablesName {
		for _, name := range slices.Sorted(maps.Keys(r.variables)) {
			if len(p) == 1 || sameMember(p[1], name) {
				r.field, r.through = r.variables[name], name
				return
			}
		}
		return
	}
	if i := slices.IndexFunc(r.fields, func(f path) bool { return shows(p, f, whole) }); i >= 0 {
		r.field = strings.Join(r.fields[i], ".")
	}
}

// shows says whether reading p shows the withheld field f: at f and inside it always, and around it where the value is
// read whole.
func shows(p, f path, whole bool) bool {
	for i := range min(len(p), len(f)) {
		if !sameMember(p[i], f[i]) {
			return false
		}
	}
	return whole || len(f) <= len(p)
}

// sameMember says whether the member that an expression names can be the one that a type does. An expression escapes a
// name that is no CEL identifier, as owner__dash__team, and an untyped value takes the name as it is.
func sameMember(named, declared string) bool {
	unescaped, _ := apiservercel.Unescape(named)
	return named == anyMember || declared == anyMember || named == declared || unescaped == declared
}
