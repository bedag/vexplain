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

package collector

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/bedag/vexplain/sdk/evidence"
)

// CheckCapabilities refuses capabilities that contradict themselves, or that vexplain would have to
// guess the meaning of:
//   - a role other than RoleSpoke and RoleHub, and operations without RoleHub, since operations run
//     on the hub;
//   - a kind declared twice, or without a key or a scope;
//   - a type declared twice, off evidence.TypePattern, without subjects, with a schema
//     that doesn't compile, or with a maximum age that isn't 0 or from MinMaxAge to MaxMaxAge in whole seconds;
//   - an operation without a name, of a name declared twice, producing a type that the collector
//     doesn't produce, of a subject kind that isn't a subject kind of each type it produces,
//     OnRequest and producing a type without a maximum age (its answers would never go), with a
//     timeout beyond MaxTimeout or not in whole seconds, with a timeout (DefaultTimeout when it sets
//     none) of more than two thirds of the maximum age of a type that it produces (its answer could be
//     out of date when it arrives), or with an unset When;
//   - a schedule without a name or a cron expression, or two of one name.
//
// The errors name the part, and repeat the capabilities' own names: they go to the collector's
// author, not to vexplain.
func CheckCapabilities(c Capabilities) error {
	for _, role := range c.Roles {
		if role != RoleSpoke && role != RoleHub {
			return fmt.Errorf("the capabilities list the role %d, which is neither RoleSpoke nor RoleHub", role)
		}
	}
	if len(c.Operations) > 0 && !slices.Contains(c.Roles, RoleHub) {
		return errors.New("the capabilities declare operations, which run on the hub, and don't list RoleHub")
	}
	if err := checkKinds(c.Kinds); err != nil {
		return err
	}
	produced, err := checkTypes(c.Produces)
	if err != nil {
		return err
	}
	if err := checkOperations(c.Operations, produced); err != nil {
		return err
	}
	scheduled := make(map[string]bool, len(c.Schedules))
	for _, schedule := range c.Schedules {
		switch {
		case schedule.Name == "":
			return errors.New("the capabilities declare a schedule without a name")
		case scheduled[schedule.Name]:
			return fmt.Errorf("the capabilities declare two schedules named %q", schedule.Name)
		case schedule.Cron == "":
			return fmt.Errorf("schedule %q has no cron expression", schedule.Name)
		}
		scheduled[schedule.Name] = true
	}
	return nil
}

func checkKinds(kinds []Kind) error {
	seen := make(map[schema.GroupKind]bool, len(kinds))
	for _, kind := range kinds {
		switch {
		case seen[kind.GroupKind]:
			return fmt.Errorf("the kind %s is declared twice", kind.GroupKind)
		case kind.Key == "":
			return fmt.Errorf("the kind %s has no key, which says what names a subject of it", kind.GroupKind)
		case kind.Scope != KindScopeFleet && kind.Scope != KindScopeCluster:
			return fmt.Errorf("the kind %s has no scope, which is KindScopeFleet or KindScopeCluster", kind.GroupKind)
		}
		seen[kind.GroupKind] = true
	}
	return nil
}

// checkTypes checks the types, and returns them by name.
func checkTypes(types []EvidenceType) (map[string]EvidenceType, error) {
	byName := make(map[string]EvidenceType, len(types))
	for _, t := range types {
		switch {
		case !evidence.ValidType(t.Type):
			return nil, fmt.Errorf("the type %q doesn't match evidence.TypePattern", t.Type)
		case byName[t.Type].Type != "":
			return nil, fmt.Errorf("the type %q is declared twice", t.Type)
		case len(t.Subjects) == 0:
			return nil, fmt.Errorf("the type %q has no subjects", t.Type)
		case t.MaxAge != 0 && (t.MaxAge < MinMaxAge || t.MaxAge > MaxMaxAge || t.MaxAge%time.Second != 0):
			return nil, fmt.Errorf("the type %q has the maxAge %s, which is none (0) or from %s to %s in whole seconds",
				t.Type, t.MaxAge, MinMaxAge, MaxMaxAge)
		}
		if _, err := compileSchema(fmt.Sprintf("the schema of the type %q", t.Type), t.Schema); err != nil {
			return nil, err
		}
		byName[t.Type] = t
	}
	return byName, nil
}

func checkOperations(operations []Operation, produced map[string]EvidenceType) error {
	named := make(map[string]bool, len(operations))
	for _, op := range operations {
		switch {
		case op.Name == "":
			return errors.New("the capabilities declare an operation without a name")
		case named[op.Name]:
			return fmt.Errorf("the capabilities declare two operations named %q", op.Name)
		case op.When != WhenEverySubject && op.When != WhenOnRequest:
			return fmt.Errorf("operation %q has no When, which is WhenEverySubject or WhenOnRequest", op.Name)
		case op.Timeout < 0 || op.Timeout > MaxTimeout || op.Timeout%time.Second != 0:
			return fmt.Errorf("operation %q has the timeout %s, which is none (0) or up to %s in whole seconds",
				op.Name, op.Timeout, MaxTimeout)
		}
		named[op.Name] = true
		for _, name := range op.Produces {
			t, ok := produced[name]
			switch {
			case !ok:
				return fmt.Errorf("operation %q produces %q, which the collector doesn't produce", op.Name, name)
			case !slices.Contains(t.Subjects, op.Subject):
				return fmt.Errorf("operation %q is for the kind %s, which isn't a subject kind of %q", op.Name, op.Subject, name)
			case op.When == WhenOnRequest && t.MaxAge == 0:
				return fmt.Errorf("operation %q is asked on request and produces %q, which has no maxAge: "+
					"its answers would never go", op.Name, name)
			case t.MaxAge != 0 && cmp.Or(op.Timeout, DefaultTimeout)*3 > t.MaxAge*2:
				return fmt.Errorf("operation %q has the timeout %s, more than two thirds of the maxAge %s of %q: "+
					"its answer could be out of date when it arrives", op.Name, cmp.Or(op.Timeout, DefaultTimeout), t.MaxAge, name)
			}
		}
	}
	return nil
}

// The reasons that a record is refused.
const (
	ReasonUndeclaredType         = "UndeclaredType"
	ReasonUndeclaredSubjectKind  = "UndeclaredSubjectKind"
	ReasonUndeclaredResourceKind = "UndeclaredResourceKind"
	ReasonSchemaViolation        = "SchemaViolation"
	ReasonMalformed              = "Malformed"
	ReasonTooLarge               = "TooLarge"
	ReasonSourceSet              = "SourceSet"
)

// Refusal is why a record is refused. Reason is one of the Reason constants. The message names the
// part of the record and never repeats a value of it: an author sees it, and so do vexplain's logs
// and statuses.
type Refusal struct{ Reason, Message string }

func (r *Refusal) Error() string { return r.Reason + ": " + r.Message }

const (
	// maxResources is the most resources that a record names.
	maxResources = 4096
	// maxViolations is how many violations of a schema a refusal names.
	maxViolations = 3
)

// checked is what the Checker holds for a type.
type checked struct {
	subjects, resources []schema.GroupKind
	schema              *jsonschema.Schema // nil: untyped
	maxAge              time.Duration      // 0: none
}

// Checker checks records against the types that a collector produces.
type Checker struct{ types map[string]checked }

// NewChecker compiles the schema of each type once.
func NewChecker(produces []EvidenceType) (*Checker, error) {
	c := &Checker{types: make(map[string]checked, len(produces))}
	for _, t := range produces {
		compiled, err := compileSchema(fmt.Sprintf("the schema of the type %q", t.Type), t.Schema)
		if err != nil {
			return nil, err
		}
		c.types[t.Type] = checked{subjects: t.Subjects, resources: t.Resources, schema: compiled, maxAge: t.MaxAge}
	}
	return c, nil
}

// Check returns nil for a record that is valid evidence of a type that the collector produces, and
// else a *Refusal. The first refusal wins, in this order: a type that isn't produced; a subject
// without a kind or a name, a zero time, a coverage outside 0 to 100, more than 4096 resources, or
// data that isn't a JSON object; a subject kind that isn't among the type's subjects; a resource
// kind that isn't among its resources; data that breaks the schema.
func (c *Checker) Check(r Record) error {
	t, ok := c.types[r.Type]
	if !ok {
		return &Refusal{Reason: ReasonUndeclaredType, Message: "the type isn't one that the collector produces"}
	}
	malformed := func(message string) error { return &Refusal{Reason: ReasonMalformed, Message: message} }
	switch {
	case r.Subject.Kind == "" || r.Subject.Name == "":
		return malformed("the subject has no kind or no name")
	case r.Time.IsZero():
		return malformed("the record has no time")
	case r.CoveragePercent != nil && (*r.CoveragePercent < 0 || *r.CoveragePercent > 100):
		return malformed("the coverage is outside 0 to 100")
	case len(r.Resources) > maxResources:
		return malformed("the record names more resources than the most that a record may")
	}
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(r.Data))
	if _, isObject := instance.(map[string]any); err != nil || !isObject {
		return malformed("the data isn't a JSON object")
	}
	if !slices.Contains(t.subjects, r.Subject.GroupKind()) {
		return &Refusal{Reason: ReasonUndeclaredSubjectKind, Message: "the subject's kind isn't a subject kind of the type"}
	}
	for i, resource := range r.Resources {
		if !slices.Contains(t.resources, resource.GroupKind()) {
			return &Refusal{Reason: ReasonUndeclaredResourceKind,
				Message: fmt.Sprintf("resource %d is of a kind that isn't a resource kind of the type", i)}
		}
	}
	if t.schema == nil {
		return nil
	}
	if err := t.schema.Validate(instance); err != nil {
		return &Refusal{Reason: ReasonSchemaViolation, Message: "the data breaks the schema at " + pointers(err)}
	}
	return nil
}

// CheckTime returns a *Refusal of a record of a type with a maximum age that is dated more than evidence.MaxAhead after
// now, the time by the clock of whoever takes the record from its collector, and else nil. Without a maximum age, the
// date plays no part in a judgement, and refusing the record would only take good evidence away. It stands apart from
// Check, by which the SDK's server ends the collector's stream: a clock that is wrong costs the record alone.
func (c *Checker) CheckTime(r Record, now time.Time) error {
	if c.types[r.Type].maxAge == 0 || !r.Time.After(now.Add(evidence.MaxAhead)) {
		return nil
	}
	return &Refusal{Reason: ReasonMalformed,
		Message: fmt.Sprintf("the record's time is more than %d minutes in the future", int(evidence.MaxAhead.Minutes()))}
}

// pointers names the first violations of a validation by the JSON pointer of the data that broke
// and the schema keyword that it broke, in the order of the pointers, and never by a value.
func pointers(err error) string {
	var invalid *jsonschema.ValidationError
	if !errors.As(err, &invalid) {
		return "the data as a whole"
	}
	var found []string
	var walk func(unit jsonschema.OutputUnit)
	walk = func(unit jsonschema.OutputUnit) {
		if unit.Error != nil {
			keyword := unit.KeywordLocation[strings.LastIndex(unit.KeywordLocation, "/")+1:]
			found = append(found, fmt.Sprintf("%s (%s)", pointerOrRoot(unit.InstanceLocation), keyword))
		}
		for _, cause := range unit.Errors {
			walk(cause)
		}
	}
	walk(*invalid.DetailedOutput())
	slices.Sort(found)
	found = slices.Compact(found)
	more := ""
	if len(found) > maxViolations {
		found, more = found[:maxViolations], " and more"
	}
	return strings.Join(found, ", ") + more
}

// pointerOrRoot is a JSON pointer, which is "" for the root.
func pointerOrRoot(pointer string) string {
	if pointer == "" {
		return "the root"
	}
	return pointer
}
