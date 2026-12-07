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

// Open says whether one of the case's results is warn.
func (c Case) Open() bool { return c.Results.Warn > 0 }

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

// grouped is a case while its results are counted.
type grouped struct {
	Case
	clusters, namespaces, resources sets.Set[string]
	values                          map[string]sets.Set[string]
}

// Group returns the cases of the playbook's results: one per subject and finding, in the order of their names.
func Group(playbook string, results []fleetv1alpha1.Result) []Case {
	byName := map[string]*grouped{}
	for _, r := range results {
		c := Case{Playbook: playbook, Subject: subjectOf(r.Subject), FindingKey: r.Finding}
		if len(c.FindingKey) == 0 {
			c.FindingKey = nil
		}
		g := byName[c.Name()]
		if g == nil {
			g = &grouped{Case: c, clusters: sets.New[string](), namespaces: sets.New[string](),
				resources: sets.New[string](), values: map[string]sets.Set[string]{}}
			byName[c.Name()] = g
		}
		switch r.Outcome {
		case fleetv1alpha1.OutcomePass:
			g.Results.Pass++
		case fleetv1alpha1.OutcomeFail:
			g.Results.Fail++
		case fleetv1alpha1.OutcomeWarn:
			g.Results.Warn++
			if g.Since.IsZero() || r.Time.Time.Before(g.Since) {
				g.Since = r.Time.Time
			}
		case fleetv1alpha1.OutcomeSkip:
			g.Results.Skip++
		default: // error, and an outcome this version doesn't know, which must never count as a pass
			g.Results.Error++
		}
		cluster := ptr.Deref(r.Resource.Cluster, "")
		g.clusters.Insert(cluster)
		if namespace := ptr.Deref(r.Resource.Namespace, ""); namespace != "" {
			g.namespaces.Insert(cluster + "/" + namespace)
		}
		g.resources.Insert(r.Resource.LabelValue())
		for property, value := range r.Properties {
			if g.values[property] == nil {
				g.values[property] = sets.New[string]()
			}
			g.values[property].Insert(value)
		}
	}
	cases := make([]Case, 0, len(byName))
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		g := byName[name]
		g.Results.Clusters, g.Results.Namespaces, g.Results.Resources = g.clusters.Len(), g.namespaces.Len(), g.resources.Len()
		g.Results.PropertyValues = make(map[string][]string, len(g.values))
		for property, values := range g.values {
			g.Results.PropertyValues[property] = sets.List(values)
		}
		cases = append(cases, g.Case)
	}
	return cases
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
