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

package playbook

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/rules"
	"github.com/bedag/vexplain/sdk/evidence"
)

// MaxCombinations is the most combinations of records that one evaluation of a rule may have. Each is evaluated, and on
// the hub a fleet-wide subject has a record per cluster for each type that the spokes deliver.
const MaxCombinations = 256

// Judge evaluates the rules for each finding of in.Subject on each of in.Resources: each entry of the findings line, or
// the subject itself as its one finding; with a findings line, each resource also gets the subject's own result. Its
// error is in.Evidence's, the context's when the judgement was cancelled, or a refusal of a zero in.Now, a nil
// in.MaxAge or a nil in.Fresh; a rule that fails is a verdict.
func (p *Plan) Judge(ctx context.Context, in Input) (Judgement, error) {
	if in.Now.IsZero() {
		return Judgement{}, errors.New("the judgement needs Input.Now, without which every record would read as fresh")
	}
	if in.MaxAge == nil {
		return Judgement{}, errors.New("the judgement needs Input.MaxAge, without which it can't tell a stale record")
	}
	if in.Fresh == nil {
		return Judgement{}, errors.New("the judgement needs Input.Fresh, without which it can't tell a collector out of reach")
	}
	if in.Expiry == nil {
		return Judgement{}, errors.New(
			"the judgement needs Input.Expiry, without which it can't say since when a collector is unavailable")
	}
	verdicts := make([]Verdict, 0, len(in.Resources))
	if !p.readiness.Ready {
		// Each resource says why, in place of its findings' results, so that its report neither keeps stale passes nor
		// falls silent.
		for _, resource := range in.Resources {
			v := ownError(fleetv1alpha1.ReasonPlaybookNotReady, "the playbook isn't Ready: "+p.readiness.Message)
			v.Resource = resource
			verdicts = append(verdicts, v)
		}
		return Judgement{Verdicts: verdicts}, nil
	}
	j := &judgement{plan: p, in: in}
	if p.findings != nil {
		found, err := j.judgeFindings(ctx)
		if err != nil {
			return Judgement{}, err
		}
		return Judgement{Verdicts: withinLimit(found), NextExpiry: j.nextExpiry}, nil
	}
	once := map[int]result{} // for the one finding, which is the subject itself
	for _, resource := range in.Resources {
		v, _, err := j.walk(ctx, nil, nil, resource, once)
		if err != nil {
			return Judgement{}, err
		}
		verdicts = append(verdicts, v)
	}
	return Judgement{Verdicts: withinLimit(verdicts), NextExpiry: j.nextExpiry}, nil
}

// withinLimit writes each verdict's urgency into its properties, the last of them, and turns each verdict with more
// properties than a Result holds into an error with none but the urgency's: the API server refuses such a Result on
// every retry, which would freeze the subject's other Results too, and an urgent finding must not drop off the list.
func withinLimit(verdicts []Verdict) []Verdict {
	for i := range verdicts {
		v := &verdicts[i]
		v.writeUrgency()
		if n := len(v.Properties); n > fleetv1alpha1.MaxResultProperties {
			v.Outcome, v.Rule, v.Properties = fleetv1alpha1.OutcomeError, "", nil
			v.Message = fmt.Sprintf("the finding has %d properties, more than the %d properties of a result", n,
				fleetv1alpha1.MaxResultProperties)
			v.writeUrgency()
		}
		v.urgency = urgency{}
	}
	return verdicts
}

// judgement is one call of Judge.
type judgement struct {
	plan       *Plan
	in         Input
	nextExpiry time.Time // the earliest time that a record it bound stops being current; zero: none
}

// result is what one rule gives for one finding on one resource, over every combination of its records.
type result struct {
	held    bool
	outcome configv1alpha1.RuleOutcome // when held; "" for a note
	// lacking is the input that the first combination lacking one misses; the zero lack when none lacks one.
	lacking lack
	// failed is the message of a rule that failed: its CEL failed, or it hit a limit; "" when it didn't.
	failed     string
	message    string                     // of the first combination that held with the outcome
	properties map[string]string          // of the first combination that held with the outcome
	urgency    configv1alpha1.RuleUrgency // the most urgent of every combination that held
}

// walk runs the rules in order for one finding on one resource, until the first that settles, and after it the notes
// and the rules whose outcome reads evidence, which may be notes for the finding. key is the finding's key, which the
// verdict holds; nil for the subject as its one finding. once holds the results of the rules that run once per
// finding, by their place in the order. Besides the verdict, it returns the notes' properties, which are all that a
// verdict held open keeps. A rule that fails ends the verdict, and not the walk: the rules go on as if it weren't there,
// for the urgency alone, so that a mistake in one rule hides no urgent finding.
func (j *judgement) walk(ctx context.Context, finding any, key map[string]string, resource Ref, once map[int]result) (Verdict, map[string]string, error) {
	v := Verdict{Finding: maps.Clone(key), Resource: resource}
	settled := false
	// The notes' properties, each key with its first value among them, are all that a walk ending as error keeps: the
	// properties of a rule that settled would contradict the error, as a pass's vex.status would.
	var notes map[string]string
	// The first rule towards Fail or Warn that couldn't run, and the input it lacked. It holds the finding open, since
	// the evidence that it lacks could have settled the finding towards caution: missing evidence never moves an
	// outcome towards pass.
	var blind string
	var lacked lack
	var failed *Verdict // what the first rule that failed makes of the finding
	// The key is the engine's, so a rule's value for it never stays on a finding that isn't held open.
	unmark := func() {
		delete(v.Properties, fleetv1alpha1.PropertyMissingEvidence)
		delete(notes, fleetv1alpha1.PropertyMissingEvidence)
	}
	for i, s := range j.plan.steps {
		if settled && s.outcome != "" {
			continue
		}
		r, ok := once[i]
		if !ok {
			var err error
			if r, err = j.evaluate(ctx, s, finding, resource); err != nil {
				return Verdict{}, nil, err
			}
			if s.once {
				once[i] = r
			}
		}
		if !settled || r.outcome == "" { // an outcome after another rule settled the finding counts for nothing
			v.urgency.rate(s, r)
		}
		switch {
		case r.failed != "":
			// A note too, even after a rule settled, since its properties would otherwise be missing without a word.
			if failed == nil {
				failed = &Verdict{Finding: v.Finding, Resource: resource, Outcome: fleetv1alpha1.OutcomeError, Rule: s.name,
					Message: r.failed, Properties: maps.Clone(notes)}
				delete(failed.Properties, fleetv1alpha1.PropertyMissingEvidence)
			}
		case !r.held:
			if blind == "" && r.lacking != (lack{}) && towardsFailOrWarn(s) {
				blind, lacked = s.name, r.lacking
			}
		case r.outcome == "":
			v.Properties = addNew(v.Properties, r.properties)
			notes = addNew(notes, r.properties)
		case settled:
			// An outcome from evidence counts for nothing once a rule before it settled the finding.
		case blind != "" && caution(r.outcome) == 0:
			// A pass or skip held open leaves out its properties, which would contradict an open finding.
			settled = true
		default:
			settled = true
			v.Outcome, v.Rule, v.Message = outcome(r.outcome), s.name, r.message
			v.Properties = addNew(v.Properties, r.properties)
		}
	}
	if failed != nil {
		failed.urgency = v.urgency
		return *failed, failed.Properties, nil
	}
	if v.Outcome == "" && blind != "" {
		v.Outcome, v.Rule = fleetv1alpha1.OutcomeWarn, blind
		v.Message = j.why(fmt.Sprintf("held open: %s couldn't run: no fresh record of %s", blind, lacked.evidenceType),
			lacked)
		v.Properties = markMissing(v.Properties, lacked.evidenceType)
		return v, notes, nil
	} else if v.Outcome == "" {
		v.Outcome, v.Message = fleetv1alpha1.OutcomeWarn, "no rule settled the finding"
	}
	unmark()
	return v, notes, nil
}

// markMissing sets the property that says a warn waits for a record of evidenceType, whatever a rule set for it, and
// returns the properties, made if there were none.
func markMissing(properties map[string]string, evidenceType string) map[string]string {
	if properties == nil {
		properties = make(map[string]string, 1)
	}
	properties[fleetv1alpha1.PropertyMissingEvidence] = evidenceType
	return properties
}

// outcome names a rule's outcome in a result's words. A word it doesn't know is an error rather than a pass, so that
// a value one API gains and the other lacks can't settle a finding as fine.
func outcome(o configv1alpha1.RuleOutcome) fleetv1alpha1.Outcome {
	switch o {
	case configv1alpha1.RuleOutcomePass:
		return fleetv1alpha1.OutcomePass
	case configv1alpha1.RuleOutcomeFail:
		return fleetv1alpha1.OutcomeFail
	case configv1alpha1.RuleOutcomeWarn:
		return fleetv1alpha1.OutcomeWarn
	case configv1alpha1.RuleOutcomeSkip:
		return fleetv1alpha1.OutcomeSkip
	}
	return fleetv1alpha1.OutcomeError
}

// towardsFailOrWarn says whether rule s may settle a finding as one that needs a look: a constant Fail or Warn, or an
// outcome that reads evidence, which may give either. While such a rule can't run, it holds the finding open.
func towardsFailOrWarn(s step) bool {
	return s.dynamic || caution(s.outcome) > 0
}

// caution ranks a rule's outcome: Fail above Warn, and both above the others, which settle a finding only when every
// combination of records gives the same one.
func caution(o configv1alpha1.RuleOutcome) int {
	switch o {
	case configv1alpha1.RuleOutcomeFail:
		return 2
	case configv1alpha1.RuleOutcomeWarn:
		return 1
	}
	return 0
}

// addNew adds to properties the keys of more that it lacks, since the first rule that sets a key keeps it.
func addNew(properties, more map[string]string) map[string]string {
	for key, v := range more {
		if _, ok := properties[key]; ok {
			continue
		}
		if properties == nil {
			properties = make(map[string]string, len(more))
		}
		properties[key] = v
	}
	return properties
}

// evaluate evaluates rule s for finding on resource over every combination of its records, and gives the outcome of
// the first combination that holds with the most cautious one. A Fail or Warn holds when any combination gives it; a
// Pass or Skip when every combination holds and gives it, and none lacks an input; a note when every combination that
// holds gives no outcome. While a combination lacks an input, an outcome that reads evidence holds only as a Fail or
// Warn, since the evidence it lacks could give a fail. Its error is in.Evidence's or the context's: a rule that fails
// gives a result.
func (j *judgement) evaluate(ctx context.Context, s step, finding any, resource Ref) (result, error) {
	cs, failed, err := j.combine(ctx, s, finding, resource)
	if failed != "" || err != nil {
		return result{failed: failed}, err
	}
	var r result
	every, same := true, true // every combination holds; those that hold give the same outcome
	for _, c := range cs.list {
		if c.lacking != (lack{}) {
			r.lacking = c.lacking
			continue
		}
		// Every combination is evaluated, even once the outcome is clear, so that an error is never hidden.
		got, err := s.rule.Evaluate(ctx, finding, c.bound)
		if err != nil {
			failed, err := failure(ctx, s.name, err)
			return result{failed: failed}, err
		}
		every = every && got.Held
		if !got.Held {
			continue
		}
		same = same && (!r.held || got.Outcome == r.outcome)
		if !r.held || caution(got.Outcome) > caution(r.outcome) {
			r.held, r.outcome, r.message, r.properties = true, got.Outcome, got.Message, got.Properties
		}
		r.urgency = moreUrgent(r.urgency, got.Urgency)
	}
	switch {
	case caution(r.outcome) > 0: // whatever the other combinations give or lack
	case s.dynamic && r.lacking != (lack{}):
		r.held = false
	case r.outcome == "":
		r.held = r.held && same
	default:
		r.held = every && same && r.lacking == (lack{})
	}
	return r, nil
}

// failure returns the message of a rule that failed with err, naming the limit it hit; or, when the judgement was
// cancelled, the context's error, since that is no rule failing.
func failure(ctx context.Context, rule string, err error) (string, error) {
	switch {
	case ctx.Err() != nil:
		return "", context.Cause(ctx)
	case errors.Is(err, rules.ErrCostLimit):
		return fmt.Sprintf("the rule %s hit the limit of %d on the cost of one expression", rule, rules.CostLimit), nil
	default:
		return fmt.Sprintf("the rule %s failed: %v", rule, err), nil
	}
}

// combination is one combination of records: what it binds to the inputs so far, or the input it lacks.
type combination struct {
	bound   map[string]rules.Value
	lacking lack
}

// lack is an input that a combination lacks: no fresh record of its type is about what its records would be about.
type lack struct {
	evidenceType string
	about        Ref
}

// why returns message, followed by why lacked has no fresh record when in.Missing says so.
func (j *judgement) why(message string, lacked lack) string {
	if j.in.Missing == nil {
		return message
	}
	if why := j.in.Missing(lacked.evidenceType, lacked.about); why != "" {
		return message + ": " + why
	}
	return message
}

// combinations are combinations of records in the order of their records. Of those that lack an input, they keep the
// first: a combination that lacks one is never extended, so no later one comes before it, and only the first names
// the type that a rule held open lacks.
type combinations struct {
	list     []combination
	complete int // those that lack nothing
}

// add appends c, unless it lacks an input and one before it does too.
func (cs *combinations) add(c combination) {
	switch {
	case c.lacking == (lack{}):
		cs.complete++
	case cs.complete < len(cs.list):
		return
	}
	cs.list = append(cs.list, c)
}

// errTooMany stops a rule's combinations at the first past MaxCombinations, before it is built.
var errTooMany = errors.New("too many combinations of records")

// combine binds the inputs of rule s for finding on resource, in list order: each record of an input extends each
// combination of the inputs before it, and a keyed input's keys are computed in each. It returns the message of a rule
// that failed, as failure does, or that would have more than MaxCombinations; its error is in.Evidence's or the
// context's.
func (j *judgement) combine(ctx context.Context, s step, finding any, resource Ref) (combinations, string, error) {
	var cs combinations
	cs.add(combination{bound: map[string]rules.Value{}})
	for _, b := range s.inputs {
		if b.from == byKey {
			var next combinations
			for _, c := range cs.list {
				if c.lacking != (lack{}) {
					next.add(c)
					continue
				}
				// c binds every input before b, which a key may read.
				keys, err := s.rule.Keys(ctx, b.name, finding, c.bound)
				if err != nil {
					failed, err := failure(ctx, s.name, err)
					return combinations{}, failed, err
				}
				// The combinations that extend c have the room that those of the combinations before it left.
				grown, err := j.byKeys(ctx, b, resource, c, keys, MaxCombinations-next.complete)
				if err != nil {
					return stop(s, err)
				}
				for _, g := range grown.list {
					next.add(g)
				}
			}
			cs = next
		} else {
			records, about, err := j.records(ctx, b, resource)
			if err != nil {
				return combinations{}, "", err
			}
			if cs, err = j.grow(cs, b, about, records, MaxCombinations); err != nil {
				return stop(s, err)
			}
		}
		if cs.complete == 0 {
			break // every combination lacks an input, and none binds more
		}
	}
	return cs, "", nil
}

// stop returns what combine gives for err: the message of a rule past MaxCombinations, or err, the evidence's.
func stop(s step, err error) (combinations, string, error) {
	if errors.Is(err, errTooMany) {
		return combinations{}, fmt.Sprintf("the rule %s hit the limit of %d combinations of records", s.name,
			MaxCombinations), nil
	}
	return combinations{}, "", err
}

// byKeys returns the combinations that extend c with the records that keys name, each key once: one record, or for a
// keys input a list of one record per key, the product over the keys. A key with no record leaves the input lacking.
// It builds at most room combinations that lack nothing, c counting as one when no key extends it; past that, its error
// is errTooMany, before the combination past it is built and before the next key is looked up.
func (j *judgement) byKeys(ctx context.Context, b binding, resource Ref, c combination, keys []string, room int) (combinations, error) {
	// Without keys, c itself would be the combination past the room. With keys, only their records extend c, which grow
	// refuses past the room, and a key without a fresh record leaves c lacking, which is no combination past it.
	if room == 0 && len(keys) == 0 {
		return combinations{}, errTooMany
	}
	if b.list {
		bound := maps.Clone(c.bound)
		bound[b.name] = rules.Value{List: []rules.Value{}} // no keys bind an empty list
		c = combination{bound: bound}
	}
	var cs combinations
	cs.add(c)
	seen := map[string]bool{}
	for _, key := range keys {
		if seen[key] {
			continue
		}
		seen[key] = true
		records, err := j.keyed(ctx, b, resource, key)
		if err != nil {
			return combinations{}, err
		}
		// Past the room, or once every combination lacks the input, nothing more binds.
		about := Ref{Group: b.kind.Group, Kind: b.kind.Kind, Name: key}
		if cs, err = j.grow(cs, b, about, records, room); err != nil || cs.complete == 0 {
			return cs, err
		}
	}
	return cs, nil
}

// grow returns the combinations that extend each of cs that lacks nothing with each of records, b's records about
// about, in their order: a fresh record binds input b, or the next entry of its list for a keys input; a stale one, or
// none at all, leaves b lacking. It builds at most room combinations that lack nothing, so that the work stays bounded
// before the last input; past that, its error is errTooMany.
func (j *judgement) grow(cs combinations, b binding, about Ref, records []Record, room int) (combinations, error) {
	var out combinations
	for _, c := range cs.list {
		if c.lacking != (lack{}) {
			out.add(c)
			continue
		}
		if len(records) == 0 {
			out.add(combination{lacking: lack{evidenceType: b.evidenceType, about: about}})
		}
		for _, r := range records {
			if !j.fresh(b.evidenceType, r) {
				out.add(combination{lacking: lack{evidenceType: b.evidenceType, about: about}})
				continue
			}
			if out.complete == room {
				return combinations{}, errTooMany
			}
			bound := maps.Clone(c.bound)
			if b.list {
				bound[b.name] = rules.Value{List: append(slices.Clip(bound[b.name].List), value(r))}
			} else {
				bound[b.name] = value(r)
			}
			out.add(combination{bound: bound})
		}
	}
	return out, nil
}

// fresh says whether record r of evidenceType is current. The earliest time that a record stops being current by its
// age, or that one that is dated ahead comes to count, is when the judgement has to run again; a heartbeat that goes
// stale runs it again by itself.
func (j *judgement) fresh(evidenceType string, r Record) bool {
	current, expiry := Current(evidenceType, r, j.in.Now, j.in.MaxAge, j.in.Fresh)
	if expiry.After(j.in.Now) && (j.nextExpiry.IsZero() || expiry.Before(j.nextExpiry)) {
		j.nextExpiry = expiry
	}
	return current
}

// Current says whether record r of evidenceType is current at now: while fresh says that its collector has a fresh
// heartbeat from its cluster, for the maximum age that maxAge gives, when that isn't 0. A record with a maximum age
// that is dated more than evidence.MaxAhead after now, which is the hub's clock, isn't current yet, or it would stay
// so past that age. It also returns when the record stops being current by its age, or stopped, or from when one that
// is dated ahead counts; zero when it has no maximum age, or its collector is out of reach. Every reader of the hub's
// records that tells a stale one decides it here, so that a record is stale to each alike.
func Current(evidenceType string, r Record, now time.Time, maxAge func(evidenceType, source string) time.Duration,
	fresh func(source, cluster string) bool) (bool, time.Time) {
	if !fresh(r.Source, r.Cluster) {
		return false, time.Time{}
	}
	age := maxAge(evidenceType, r.Source)
	if age == 0 {
		return true, time.Time{}
	}
	if counts := r.Time.Add(-evidence.MaxAhead); counts.After(now) {
		return false, counts
	}
	expiry := r.Time.Add(age)
	return expiry.After(now), expiry
}

// records returns the records of input b, whose type is about the subject, the resource or its namespace, in their
// order, and what they are about: none where the resource has no namespace or nothing produces the type.
func (j *judgement) records(ctx context.Context, b binding, resource Ref) ([]Record, Ref, error) {
	var about Ref
	switch b.from {
	case ofSubject:
		about = j.in.Subject
	case ofResource:
		about = resource
	case ofNamespace:
		if resource.Namespace == "" {
			return nil, Ref{}, nil // a cluster-scoped resource has no namespace
		}
		about = Ref{Cluster: resource.Cluster, Kind: namespaceKind.Kind, Name: resource.Namespace}
	default:
		return nil, Ref{}, nil // nothing produces the type
	}
	records, err := j.in.Evidence.About(ctx, b.evidenceType, about)
	if err != nil {
		return nil, Ref{}, err
	}
	return inOrder(records), about, nil
}

// keyed returns the records of input b about key that name no cluster or resource's, and no namespace or resource's,
// in their order.
func (j *judgement) keyed(ctx context.Context, b binding, resource Ref, key string) ([]Record, error) {
	records, err := j.in.Evidence.Keyed(ctx, b.evidenceType, b.kind, key)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(inOrder(records), func(r Record) bool {
		return r.Subject.Cluster != "" && r.Subject.Cluster != resource.Cluster ||
			r.Subject.Namespace != "" && r.Subject.Namespace != resource.Namespace
	}), nil
}

// inOrder returns a sorted copy of records, the evidence's own: by the cluster that each came from, then its source and
// its name, the order in which the first combination that held gives the message and the properties.
func inOrder(records []Record) []Record {
	return slices.SortedFunc(slices.Values(records), func(a, b Record) int {
		return cmp.Or(cmp.Compare(a.Cluster, b.Cluster), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Name, b.Name))
	})
}

// value is record r as a rule reads it: its data, and its envelope as meta.
func value(r Record) rules.Value {
	resources := make([]any, len(r.Resources))
	for i, resource := range r.Resources {
		resources[i] = refValue(resource)
	}
	meta := map[string]any{"source": r.Source, "time": r.Time, "subject": refValue(r.Subject), "resources": resources}
	if r.CoveragePercent != nil {
		meta["coveragePercent"] = *r.CoveragePercent
	}
	return rules.Value{Data: r.Data, Meta: meta}
}

// refValue is ref as meta holds one: its fields, without the empty ones.
func refValue(ref Ref) map[string]any {
	fields := map[string]any{}
	for name, v := range map[string]string{
		"cluster": ref.Cluster, "group": ref.Group, "kind": ref.Kind, "namespace": ref.Namespace, "name": ref.Name,
	} {
		if v != "" {
			fields[name] = v
		}
	}
	return fields
}
