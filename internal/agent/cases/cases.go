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

// Package cases says what a case of the triage plane is: one finding of one playbook on one subject, grouped from the
// playbook's results. It orders cases, compiles the CEL of match conditions and keys over the case, and hashes what a
// case rests on. It decides and holds no Kubernetes client.
package cases

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
)

// Results counts a case's results over all its resources.
type Results struct {
	Pass, Fail, Warn, Skip, Error   int
	WaitingForEvidence              int // the warns that only wait for missing or stale evidence, a part of Warn
	Clusters, Namespaces, Resources int
	PropertyValues                  map[string][]string // sorted, distinct
}

// Case is one finding of one playbook on one subject.
type Case struct {
	Playbook   string
	Subject    triagev1alpha1.Subject
	FindingKey map[string]string
	Finding    map[string]any // nil until a caller sets it
	Results    Results
	Since      time.Time // when its oldest warn result last changed
}

// Name returns the name of the case's Assessment.
func (c Case) Name() string { return triagev1alpha1.CaseName(c.Playbook, c.Subject, c.FindingKey) }

// Open says whether one of the case's results is a warn other than one that only waits for evidence: that warn passes
// or fails by itself once the evidence is back, so an agent run on it is wasted.
func (c Case) Open() bool { return c.Results.Warn > c.Results.WaitingForEvidence }

// Object returns the case as CEL and get_case see it: its subject with every field, an absent one as "", and its
// finding empty when it has none.
func (c Case) Object() map[string]any {
	finding := map[string]any{}
	if c.Finding != nil {
		finding = c.Finding
	}
	values := make(map[string]any, len(c.Results.PropertyValues))
	for property, vs := range c.Results.PropertyValues {
		list := make([]any, len(vs))
		for i, v := range vs {
			list[i] = v
		}
		values[property] = list
	}
	r := c.Results
	return map[string]any{
		"playbook": c.Playbook,
		"subject": map[string]any{
			"group": c.Subject.Group, "kind": c.Subject.Kind, "cluster": ptr.Deref(c.Subject.Cluster, ""),
			"namespace": ptr.Deref(c.Subject.Namespace, ""), "name": c.Subject.Name,
		},
		"finding": finding,
		"results": map[string]any{
			"pass": int64(r.Pass), "fail": int64(r.Fail), "warn": int64(r.Warn), "skip": int64(r.Skip),
			"error": int64(r.Error), "clusters": int64(r.Clusters), "namespaces": int64(r.Namespaces),
			"resources": int64(r.Resources), "propertyValues": values,
		},
	}
}

// Ref returns the subject as the hub names it in evidence and results.
func Ref(s triagev1alpha1.Subject) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{
		Cluster: present(ptr.Deref(s.Cluster, "")), Group: present(s.Group), Kind: s.Kind,
		Namespace: present(ptr.Deref(s.Namespace, "")), Name: s.Name,
	}
}

// subjectOf returns the subject that r names, Ref's inverse.
func subjectOf(r fleetv1alpha1.ObjectRef) triagev1alpha1.Subject {
	return triagev1alpha1.Subject{
		Group: ptr.Deref(r.Group, ""), Kind: r.Kind, Cluster: present(ptr.Deref(r.Cluster, "")),
		Namespace: present(ptr.Deref(r.Namespace, "")), Name: r.Name,
	}
}

// present returns a pointer to s, or nil for "", which names nothing.
func present(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// grouped is a case while its results are counted. Its lists are sorted and distinct.
type grouped struct {
	Case
	clusters, namespaces, resources []string
	values                          map[string][]string // by property
}

// Groups groups a playbook's results into cases as they come, a page at a time. Of each case it keeps the counts and
// the distinct clusters, namespaces, resources and property values, not the results. It keeps them in sorted lists,
// and each distinct string once for all the cases, since a playbook's cases share most of them: a set of each in every
// case took twice as much.
type Groups struct {
	playbook string
	byName   map[string]*grouped
	strings  map[string]string // the one copy of each string that the cases keep
}

// NewGroups returns the Groups of the playbook's results, without any yet.
func NewGroups(playbook string) *Groups {
	return &Groups{playbook: playbook, byName: map[string]*grouped{}, strings: map[string]string{}}
}

// insert returns the sorted, distinct values with v among them, as the copy of v that g keeps.
func (g *Groups) insert(values []string, v string) []string {
	i, found := slices.BinarySearch(values, v)
	if found {
		return values
	}
	return slices.Insert(values, i, g.intern(v))
}

// intern returns the copy of s that g keeps, which is s when g keeps none yet.
func (g *Groups) intern(s string) string {
	if kept, ok := g.strings[s]; ok {
		return kept
	}
	g.strings[s] = s
	return s
}

// Group returns the cases of the playbook's results: one per subject and finding, in the order of their names.
func Group(playbook string, results []fleetv1alpha1.Result) []Case {
	g := NewGroups(playbook)
	g.Add(results)
	return g.Cases()
}

// Add counts the results into their cases.
func (g *Groups) Add(results []fleetv1alpha1.Result) {
	for _, r := range results {
		c := Case{Playbook: g.playbook, Subject: subjectOf(r.Subject), FindingKey: r.Finding}
		if len(c.FindingKey) == 0 {
			c.FindingKey = nil
		}
		k := g.byName[c.Name()]
		if k == nil {
			k = &grouped{Case: c, values: map[string][]string{}}
			g.byName[c.Name()] = k
		}
		switch r.Outcome {
		case fleetv1alpha1.OutcomePass:
			k.Results.Pass++
		case fleetv1alpha1.OutcomeFail:
			k.Results.Fail++
		case fleetv1alpha1.OutcomeWarn:
			k.Results.Warn++
			if _, waits := r.Properties[fleetv1alpha1.PropertyMissingEvidence]; waits {
				k.Results.WaitingForEvidence++
			}
			if k.Since.IsZero() || r.Time.Time.Before(k.Since) {
				k.Since = r.Time.Time
			}
		case fleetv1alpha1.OutcomeSkip:
			k.Results.Skip++
		default: // error, and an outcome this version doesn't know, which must never count as a pass
			k.Results.Error++
		}
		cluster := ptr.Deref(r.Resource.Cluster, "")
		k.clusters = g.insert(k.clusters, cluster)
		if namespace := ptr.Deref(r.Resource.Namespace, ""); namespace != "" {
			k.namespaces = g.insert(k.namespaces, cluster+"/"+namespace)
		}
		k.resources = g.insert(k.resources, r.Resource.LabelValue())
		for property, value := range r.Properties {
			property = g.intern(property)
			k.values[property] = g.insert(k.values[property], value)
		}
	}
}

// Cases returns the cases of the results added so far: one per subject and finding, in the order of their names. The
// cases share their property values with g, so that they aren't held twice: an Add after Cases changes them.
func (g *Groups) Cases() []Case {
	cases := make([]Case, 0, len(g.byName))
	for _, name := range slices.Sorted(maps.Keys(g.byName)) {
		k := g.byName[name]
		c := k.Case
		c.Results.Clusters, c.Results.Namespaces, c.Results.Resources = len(k.clusters), len(k.namespaces), len(k.resources)
		c.Results.PropertyValues = k.values
		cases = append(cases, c)
	}
	return cases
}

// Reach counts the clusters, namespaces and resources of the results of the cases, each once, however many of the
// cases reach it. A namespace is told by its cluster, and a cluster-scoped resource has none.
func (g *Groups) Reach(cs []Case) (clusters, namespaces, resources int) {
	cl, ns, rs := sets.New[string](), sets.New[string](), sets.New[string]()
	for _, c := range cs {
		if k := g.byName[c.Name()]; k != nil {
			cl.Insert(k.clusters...)
			ns.Insert(k.namespaces...)
			rs.Insert(k.resources...)
		}
	}
	return cl.Len(), ns.Len(), rs.Len()
}

// Order sorts cases as an Investigation hands them out: the most warn resources first, then those in the most
// clusters, then the oldest, then by name.
func Order(cs []Case) {
	slices.SortFunc(cs, func(a, b Case) int {
		return cmp.Or(
			cmp.Compare(b.Results.Warn, a.Results.Warn),
			cmp.Compare(b.Results.Clusters, a.Results.Clusters),
			a.Since.Compare(b.Since),
			cmp.Compare(a.Name(), b.Name()),
		)
	})
}
