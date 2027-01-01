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
	"errors"
	"fmt"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/cel/common"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/rules"
)

// namespaceKind is the core kind Namespace: an input of a type about it reads the record of the resource's namespace.
var namespaceKind = schema.GroupKind{Kind: "Namespace"}

// Plan is a Playbook compiled with its Rules, which the engine runs once per subject. It doesn't change once compiled,
// so that runs can share it.
type Plan struct {
	name              string
	owner             metav1.OwnerReference
	subject           schema.GroupKind
	report            map[schema.GroupKind]bool
	findings          *configv1alpha1.PlaybookFindings // nil: the subject is its one finding
	steps             []step                           // the rules, in the order they run
	reads             []string
	matchesClusters   bool
	matchesNamespaces bool
	// The selectors of match, nil for an absent one. Both are nil while one doesn't parse, so that no resource falls
	// silent while the playbook isn't Ready.
	clusters, namespaces labels.Selector
	readiness            Readiness
	fingerprint          string
}

// step is a rule as the plan runs it.
type step struct {
	name    string
	rule    *rules.Rule                // nil when the Rule doesn't exist or doesn't compile
	outcome configv1alpha1.RuleOutcome // a constant one; "" for a note and for one that reads evidence
	dynamic bool                       // the outcome reads evidence, so only an evaluation tells it
	rates   bool                       // it can give an urgency: it has an urgencyExpression, and no constant Pass or Skip
	inputs  []binding                  // in list order
	// once is true when every input binds the subject's records: the rule then runs once per finding, and its outcome
	// holds for every resource.
	once bool
}

// binding is where the records of one input come from.
type binding struct {
	name, evidenceType string
	from               source
	kind               schema.GroupKind // of a keyed input, the one subject kind of the type: a key names a record of it
	list               bool             // a keys input binds a list, one record per key
}

// source is where the records of an input come from, by the subject kinds of its type.
type source int

const (
	unfed       source = iota // nothing produces the type, so the input is always missing
	ofSubject                 // the subject's records
	ofResource                // the resource's records
	ofNamespace               // the records of the resource's namespace
	byKey                     // the records that key or keys name
)

// Compile compiles pb with the rules it names, found in byName, and catalog as it answers at catalogGeneration: a
// number that moves with each change of the catalog that can change a plan. Its error is only Kinds', such as one that
// wraps ErrUnread, but for one that wraps ErrNoCluster, which makes a plan that isn't Ready.
func Compile(pb *configv1alpha1.Playbook, byName map[string]*configv1alpha1.Rule, catalog Catalog,
	catalogGeneration uint64, kinds Kinds) (*Plan, error) {
	p := &Plan{
		name: pb.Name,
		owner: metav1.OwnerReference{
			APIVersion: configv1alpha1.GroupVersion.String(), Kind: "Playbook", Name: pb.Name, UID: pb.UID,
		},
		subject:           groupKind(pb.Spec.Subject),
		report:            make(map[schema.GroupKind]bool, len(pb.Spec.Report)),
		findings:          pb.Spec.Findings.DeepCopy(),
		matchesClusters:   pb.Spec.Match != nil && pb.Spec.Match.Clusters != nil,
		matchesNamespaces: pb.Spec.Match != nil && pb.Spec.Match.Namespaces != nil,
	}
	for _, kind := range pb.Spec.Report {
		p.report[groupKind(kind)] = true
	}

	// Each reason keeps the first message that applies to it. All are worked out, whatever the first, so that Reads
	// and ResourcesOf hold for a plan that isn't Ready.
	kindNotFound, err := p.kindNotFound(pb.Spec.Report, catalog, kinds)
	if err != nil {
		return nil, err
	}
	invalid := p.setMatch(pb.Spec.Match)
	findingSchema, findingsInvalid, notProduced := p.findingsType(catalog)
	invalid = cmp.Or(invalid, findingsInvalid)
	var ruleNotFound, ruleInvalid string
	var unfedRules []string
	for _, entry := range Ordered(pb.Spec.Rules) {
		rule, ok := byName[entry.Rule]
		if !ok {
			ruleNotFound = cmp.Or(ruleNotFound, fmt.Sprintf("the Rule %s doesn't exist", entry.Rule))
			p.steps = append(p.steps, step{name: entry.Rule})
			continue
		}
		s, err := p.compileRule(entry.Rule, rule.Spec, catalog, findingSchema)
		if err != nil {
			ruleInvalid = cmp.Or(ruleInvalid, fmt.Sprintf("the rule %s doesn't compile: %s", entry.Rule, err))
		}
		if slices.ContainsFunc(s.inputs, func(b binding) bool { return b.from == unfed }) {
			unfedRules = append(unfedRules, entry.Rule)
		}
		p.steps = append(p.steps, s)
	}
	p.reads = TypesOf(pb, byName)
	slices.Sort(unfedRules)

	p.readiness = Readiness{
		Ready: true, Reason: configv1alpha1.ReasonValid, Message: "The playbook is ready to run.", Unfed: unfedRules,
	}
	for _, why := range []struct{ reason, message string }{
		{configv1alpha1.ReasonKindNotFound, kindNotFound},
		{configv1alpha1.ReasonInvalid, invalid},
		{configv1alpha1.ReasonRuleNotFound, ruleNotFound},
		{configv1alpha1.ReasonRuleInvalid, ruleInvalid},
		{configv1alpha1.ReasonFindingsNotProduced, notProduced},
	} {
		if why.message != "" {
			p.readiness = Readiness{Reason: why.reason, Message: why.message, Unfed: unfedRules}
			break
		}
	}
	p.fingerprint = fmt.Sprintf("%s/%d %d %t %q %q %q", pb.UID, pb.Generation, catalogGeneration, p.readiness.Ready,
		p.readiness.Reason, p.readiness.Message, p.readiness.Unfed)
	for _, entry := range pb.Spec.Rules {
		p.fingerprint += " " + entry.Rule + "="
		if rule, ok := byName[entry.Rule]; ok {
			p.fingerprint += fmt.Sprintf("%s/%d", rule.UID, rule.Generation)
		}
	}
	return p, nil
}

// TypesOf returns the evidence types that pb reads: its findings type and the types of the inputs of every rule that
// it names and byName holds, sorted and each once.
func TypesOf(pb *configv1alpha1.Playbook, byName map[string]*configv1alpha1.Rule) []string {
	var types []string
	for _, entry := range pb.Spec.Rules {
		if rule, ok := byName[entry.Rule]; ok {
			for _, in := range rule.Spec.Inputs {
				types = append(types, in.Type)
			}
		}
	}
	if pb.Spec.Findings != nil {
		types = append(types, pb.Spec.Findings.Type)
	}
	slices.Sort(types)
	return slices.Compact(types)
}

// kindNotFound returns why a kind that the playbook names doesn't exist: a subject kind is a Kubernetes kind or one
// that a collector introduces, and a report kind a Kubernetes kind, since reports go into the clusters. While the hub
// has no Spoke, no Kubernetes kind exists.
func (p *Plan) kindNotFound(report []configv1alpha1.GroupKind, catalog Catalog, kinds Kinds) (string, error) {
	if !catalog.Introduced(p.subject) {
		switch ok, err := kinds.Kubernetes(p.subject); {
		case errors.Is(err, ErrNoCluster):
			return noCluster("subject", p.subject), nil
		case err != nil:
			return "", err
		case !ok:
			return fmt.Sprintf("the subject kind %s is neither a Kubernetes kind nor one that a collector introduces",
				kindName(p.subject)), nil
		}
	}
	for _, kind := range report {
		gk := groupKind(kind)
		switch ok, err := kinds.Kubernetes(gk); {
		case errors.Is(err, ErrNoCluster):
			return noCluster("report", gk), nil
		case err != nil:
			return "", err
		case !ok:
			return fmt.Sprintf("the report kind %s is not a Kubernetes kind", kindName(gk)), nil
		}
	}
	return "", nil
}

// noCluster says why the kind gk, the playbook's of role, isn't found while the hub has no Spoke.
func noCluster(role string, gk schema.GroupKind) string {
	return fmt.Sprintf("no cluster serves the %s kind %s: the hub has no Spoke", role, kindName(gk))
}

// setMatch sets the selectors of m, and returns why one doesn't parse.
func (p *Plan) setMatch(m *configv1alpha1.PlaybookMatch) string {
	if m == nil {
		return ""
	}
	clusters, err := selector(m.Clusters)
	if err != nil {
		return "spec.match.clusters: " + err.Error()
	}
	namespaces, err := selector(m.Namespaces)
	if err != nil {
		return "spec.match.namespaces: " + err.Error()
	}
	p.clusters, p.namespaces = clusters, namespaces
	return ""
}

// selector returns the selector of s, nil for an absent s.
func selector(s *metav1.LabelSelector) (labels.Selector, error) {
	if s == nil {
		return nil, nil
	}
	return metav1.LabelSelectorAsSelector(s)
}

// findingsType checks the findings line against what the catalog declares of its type. It returns the schema of a
// finding, nil for untyped entries; why the line doesn't fit its type; and that nothing produces the type.
func (p *Plan) findingsType(catalog Catalog) (entry common.Schema, invalid, notProduced string) {
	f := p.findings
	if f == nil {
		return nil, "", ""
	}
	t, ok := catalog.Type(f.Type)
	switch {
	case !ok:
		if invalid = keyWithheld(f, withheldOf(catalog, f.Type)); invalid != "" {
			return nil, invalid, ""
		}
		notProduced = "nothing produces the findings type " + f.Type
		if current := evidenceschema.CurrentType(f.Type); current != f.Type {
			notProduced += ", which is now " + current
		}
		return nil, "", notProduced
	case t.Conflict != "":
		return nil, fmt.Sprintf("spec.findings.type: %s is %s", f.Type, t.Conflict), ""
	case !slices.Contains(t.Subjects, p.subject):
		return nil, fmt.Sprintf("spec.findings.type: %s is about %s, not the subject kind %s",
			f.Type, kindNames(t.Subjects), kindName(p.subject)), ""
	}
	if invalid = keyWithheld(f, t.Withheld); invalid != "" {
		return nil, invalid, ""
	}
	if common.SchemaDeclType(t.Schema, false) == nil {
		return nil, "", "" // a schema that gives CEL no type, such as {}, is read untyped, as the rules read it
	}
	list := field(t.Schema, f.Each)
	if list == nil || list.Type() != "array" {
		return nil, fmt.Sprintf("spec.findings.each: %s is not a list in the schema of %s", f.Each, f.Type), ""
	}
	if entry = list.Items(); common.SchemaDeclType(entry, false) == nil {
		return nil, "", ""
	}
	for _, key := range f.Key {
		if field(entry, key) == nil {
			return nil, fmt.Sprintf("spec.findings.key: %s is not a field of an entry of %s", key, f.Each), ""
		}
	}
	return entry, "", ""
}

// withheldOf returns what evidenceType keeps from models. For a type that nothing produces, the SDK's own schema of it
// marks that, so that a rule is refused before its collector arrives.
func withheldOf(catalog Catalog, evidenceType string) []string {
	if t, ok := catalog.Type(evidenceType); ok {
		return t.Withheld
	}
	return evidenceschema.MarksOf(evidenceType).Withheld
}

// keyWithheld returns why the findings key holds a field that its type, which marks withheld, keeps from models.
func keyWithheld(f *configv1alpha1.PlaybookFindings, withheld []string) string {
	pointers := evidenceschema.InEntries(withheld, f.Each)
	for _, key := range f.Key {
		if slices.ContainsFunc(pointers, func(p string) bool {
			first, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
			return p == "" || first == "*" || first == key // a key holds nothing that a pointer escapes
		}) {
			return fmt.Sprintf("spec.findings.key: %s is a field that %s withholds from models (%s), and a key shows in "+
				"names", key, f.Type, evidenceschema.WithheldKeyword)
		}
	}
	return ""
}

// field returns the schema of the field name of an object of schema s: one of its properties, or its additional
// properties when it is a map; nil when it has none.
func field(s common.Schema, name string) common.Schema {
	if additional := s.AdditionalProperties(); additional != nil && additional.Schema() != nil {
		return additional.Schema()
	}
	return s.Properties()[name]
}

// compileRule binds the inputs of a rule by the subject kinds of their types, and compiles its expressions with the
// types' schemas. Its error is why the rule can't run in this playbook, such as an input of a type in conflict.
func (p *Plan) compileRule(name string, spec configv1alpha1.RuleSpec, catalog Catalog, findingSchema common.Schema) (step, error) {
	outcome, constant := rules.ConstantOutcome(spec)
	s := step{name: name, outcome: outcome, dynamic: !constant, once: true,
		rates: spec.UrgencyExpression != nil && (outcome == "" || caution(outcome) > 0)}
	decls := rules.Declarations{Schemas: map[string]common.Schema{}, Finding: p.findings != nil,
		FindingSchema: findingSchema, Withheld: map[string][]string{}}
	if p.findings != nil {
		decls.Withheld["finding"] = evidenceschema.InEntries(withheldOf(catalog, p.findings.Type), p.findings.Each)
	}
	var unbound error
	for _, in := range spec.Inputs {
		b := binding{name: in.Name, evidenceType: in.Type}
		decls.Withheld[in.Name] = withheldOf(catalog, in.Type)
		if t, ok := catalog.Type(in.Type); ok {
			var err error
			if b, err = p.bind(in, t); err != nil && unbound == nil {
				unbound = err
			}
			decls.Schemas[in.Name] = t.Schema
		}
		s.inputs = append(s.inputs, b)
		s.once = s.once && b.from == ofSubject
	}
	if unbound != nil {
		return s, unbound
	}
	var err error
	s.rule, err = rules.Compile(spec, decls)
	return s, err
}

// bind returns where the records of an input of type t come from, or why the input can't read them: those of the
// subject when the subject kind is among the type's, else those of the resource when a report kind is, else those of
// the resource's namespace when Namespace is; the records of any other kind need a key, which names a record of the
// type's one subject kind, since a name could be one of each of two kinds. A type in conflict has no input.
func (p *Plan) bind(in configv1alpha1.RuleInput, t Type) (binding, error) {
	b := binding{name: in.Name, evidenceType: in.Type, from: byKey, list: in.Keys != nil}
	if t.Conflict != "" {
		return b, fmt.Errorf("spec.inputs[%s]: its type %s is %s", in.Name, in.Type, t.Conflict)
	}
	switch {
	case slices.Contains(t.Subjects, p.subject):
		b.from = ofSubject
	case slices.ContainsFunc(t.Subjects, func(gk schema.GroupKind) bool { return p.report[gk] }):
		b.from = ofResource
	case slices.Contains(t.Subjects, namespaceKind):
		b.from = ofNamespace
	}
	keyed := in.Key != nil || in.Keys != nil
	switch {
	case b.from != byKey && keyed:
		key := "key"
		if in.Keys != nil {
			key = "keys"
		}
		return b, fmt.Errorf("spec.inputs[%s].%s: its type %s is about %s, whose record follows from the subject, so it takes no %s",
			in.Name, key, in.Type, kindNames(t.Subjects), key)
	case b.from == byKey && !keyed:
		return b, fmt.Errorf("spec.inputs[%s]: its type %s is about %s, so it needs key or keys",
			in.Name, in.Type, kindNames(t.Subjects))
	case b.from == byKey && len(t.Subjects) != 1:
		return b, fmt.Errorf("spec.inputs[%s]: its type %s is about %s, and a key names a subject of one kind",
			in.Name, in.Type, kindNames(t.Subjects))
	case b.from == byKey:
		b.kind = t.Subjects[0]
	}
	return b, nil
}

// Ordered returns the entries by priority, the higher first; equal priorities keep their list order: the order in which
// the playbook's rules judge a finding.
func Ordered(entries []configv1alpha1.PlaybookRule) []configv1alpha1.PlaybookRule {
	out := slices.Clone(entries)
	slices.SortStableFunc(out, func(a, b configv1alpha1.PlaybookRule) int {
		return cmp.Compare(ptr.Deref(b.Priority, 0), ptr.Deref(a.Priority, 0))
	})
	return out
}

// groupKind returns kind as the API machinery names it.
func groupKind(kind configv1alpha1.GroupKind) schema.GroupKind {
	return schema.GroupKind{Group: ptr.Deref(kind.Group, ""), Kind: kind.Kind}
}

// kindName returns gk as messages name a kind: <group>/<Kind>, or <Kind> in the core group.
func kindName(gk schema.GroupKind) string {
	if gk.Group == "" {
		return gk.Kind
	}
	return gk.Group + "/" + gk.Kind
}

// kindNames returns kinds as messages name them, in their order: A, B and C.
func kindNames(kinds []schema.GroupKind) string {
	names := make([]string, len(kinds))
	for i, gk := range kinds {
		names[i] = kindName(gk)
	}
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// Name returns the name of the Playbook.
func (p *Plan) Name() string { return p.name }

// Owner returns the reference that each Result holds to the Playbook, so that the Results go with it.
func (p *Plan) Owner() metav1.OwnerReference { return p.owner }

// Subject returns the kind of the playbook's subjects.
func (p *Plan) Subject() schema.GroupKind { return p.subject }

// NamesKind says whether the playbook names gk, as its subject kind or a report kind.
func (p *Plan) NamesKind(gk schema.GroupKind) bool { return gk == p.subject || p.report[gk] }

// Fingerprint returns what the plan was compiled from, as far as that can change it: the Playbook and each Rule that it
// names, by UID and generation, since one deleted and created again under its name starts at generation 1 again, and a
// missing Rule as none; the catalog's generation; and the readiness, which also holds what the platform's kinds
// answered.
func (p *Plan) Fingerprint() string { return p.fingerprint }

// Readiness returns whether the plan can run, and why not. Its Unfed is a copy, since runs share the plan unchanged.
func (p *Plan) Readiness() Readiness {
	r := p.readiness
	r.Unfed = slices.Clone(r.Unfed)
	return r
}

// Order returns the rules, in the order they run.
func (p *Plan) Order() []string {
	names := make([]string, len(p.steps))
	for i, s := range p.steps {
		names[i] = s.name
	}
	return names
}

// Reads returns the types of the inputs and the findings line, sorted, those that nothing produces included: a type
// that appears can make the plan Ready, or feed a rule. It is a copy, since runs share the plan unchanged.
func (p *Plan) Reads() []string { return slices.Clone(p.reads) }

// MatchesClusters says whether match.clusters is set, so that the labels of a cluster can change the resources.
func (p *Plan) MatchesClusters() bool { return p.matchesClusters }

// MatchesNamespaces says whether match.namespaces is set, so that the labels of a namespace can change the resources.
func (p *Plan) MatchesNamespaces() bool { return p.matchesNamespaces }

// ResourcesOf returns the resources that subject is reported on within match (covered), and those whose cluster or
// namespace labels places doesn't know yet (waiting), each sorted and once. A resource outside match is in neither. The
// resources are those of its records, and the subject itself, that are of a report kind and name a cluster. A plan that
// isn't Ready because of its match ignores it, so that no resource falls silent.
func (p *Plan) ResourcesOf(subject Ref, records []Record, places Places) (covered, waiting []Ref) {
	seen := map[Ref]bool{}
	consider := func(r Ref) {
		// A Result needs the cluster of its resource, which the hub names for every Kubernetes object.
		if r.Cluster == "" || !p.report[r.GroupKind()] || seen[r] {
			return
		}
		seen[r] = true
		switch in, known := p.covers(r, places); {
		case !known:
			waiting = append(waiting, r)
		case in:
			covered = append(covered, r)
		}
	}
	consider(subject)
	for _, record := range records {
		for _, r := range record.Resources {
			consider(r)
		}
	}
	slices.SortFunc(covered, compareRefs)
	slices.SortFunc(waiting, compareRefs)
	return covered, waiting
}

// covers says whether r is within match, by the labels of its cluster and its namespace that places knows; known is
// false while a label set that decides it isn't known yet, so that the resource waits until it is.
func (p *Plan) covers(r Ref, places Places) (in, known bool) {
	if p.clusters != nil {
		set, ok := places.ClusterLabels(r.Cluster)
		if !ok {
			return false, false
		}
		if !p.clusters.Matches(set) {
			return false, true
		}
	}
	namespace := r.Namespace
	if r.GroupKind() == namespaceKind {
		namespace = r.Name // a Namespace is matched on its own labels
	}
	// A cluster-scoped resource is never left out by match.namespaces, as an admission webhook's namespaceSelector
	// never skips one.
	if p.namespaces == nil || namespace == "" {
		return true, true
	}
	set, ok := places.NamespaceLabels(r.Cluster, namespace)
	if !ok {
		return false, false
	}
	return p.namespaces.Matches(set), true
}

// compareRefs orders refs by cluster, group, kind, namespace and name.
func compareRefs(a, b Ref) int {
	return cmp.Or(cmp.Compare(a.Cluster, b.Cluster), cmp.Compare(a.Group, b.Group), cmp.Compare(a.Kind, b.Kind),
		cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}
