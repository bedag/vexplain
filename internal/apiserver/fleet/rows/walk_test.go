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

package rows

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// The walk's names of a kind and of an object.
type (
	walkedKind   struct{ group, kind string }
	walkedObject struct{ cluster, group, kind, namespace, name string }
)

func walkedOf(r fleetv1alpha1.ObjectRef) walkedObject {
	return walkedObject{ptr.Deref(r.Cluster, ""), ptr.Deref(r.Group, ""), r.Kind, ptr.Deref(r.Namespace, ""), r.Name}
}

// walkAsk is a selector as the walk reads it: the fields by their names, and the states that it asks for or leaves out.
type walkAsk struct {
	want              map[string]string
	states, notStates []string
}

func readWalkAsk(selector string) (walkAsk, error) {
	a := walkAsk{want: map[string]string{}}
	for term := range strings.SplitSeq(selector, ",") {
		switch name, value, ok := strings.Cut(term, "="); {
		case term == "":
		case !ok:
			return a, fmt.Errorf("no value in %q", term)
		case strings.HasSuffix(name, "!"):
			if name != "state!" {
				return a, fmt.Errorf("%s takes = alone", name)
			}
			a.notStates = append(a.notStates, value)
		case name == "state":
			a.states = append(a.states, value)
		default:
			a.want[name] = value
		}
	}
	if a.want["type"] == "" && len(a.states)+len(a.notStates) > 0 {
		return a, errors.New("state needs a type")
	}
	return a, nil
}

// listed says whether a record in state is listed.
func (a walkAsk) listed(state fleetv1alpha1.EvidenceState) bool {
	for _, s := range a.states {
		if string(state) != s {
			return false
		}
	}
	return !slices.Contains(a.notStates, string(state))
}

// gapsListed says whether the subjects without a record are: as no state is asked for, or Missing alone, and never
// where Missing is left out.
func (a walkAsk) gapsListed() bool {
	missing := string(fleetv1alpha1.EvidenceMissing)
	return !slices.ContainsFunc(a.states, func(s string) bool { return s != missing }) &&
		!slices.Contains(a.notStates, missing)
}

// walker holds the records that a walk reads.
type walker struct {
	walkAsk
	records []fleetv1alpha1.HubEvidence
}

// runs says where a record's subject runs: the record's resources and its subject where that is a cluster's object,
// or, for a record that names no resource, those that other records name for its subject.
func (w walker) runs(e fleetv1alpha1.HubEvidence) []walkedObject {
	var out []walkedObject
	for _, r := range e.Resources {
		out = append(out, walkedOf(r))
	}
	if e.Subject.Cluster != nil {
		out = append(out, walkedOf(e.Subject))
	}
	if len(e.Resources) == 0 {
		out = append(out, namedFor(w.records, e.Subject)...)
	}
	return out
}

// reaches says whether the choice reaches a subject that runs where.
func (w walker) reaches(where []walkedObject, subject fleetv1alpha1.ObjectRef) bool {
	if v, ok := w.want["subject.name"]; ok && v != subject.Name {
		return false
	}
	chosen := false
	for name := range w.want {
		chosen = chosen || strings.HasPrefix(name, "resource.")
	}
	return !chosen || slices.ContainsFunc(where, w.chosen)
}

// chosen says whether the choice's resources, all of them, choose o.
func (w walker) chosen(o walkedObject) bool {
	for name, got := range map[string]string{"resource.cluster": o.cluster, "resource.namespace": o.namespace,
		"resource.kind": o.kind, "resource.name": o.name} {
		if v, ok := w.want[name]; ok && v != got {
			return false
		}
	}
	return true
}

// shown returns the resources among where that the choice chooses, each once by the order of cluster, group, kind,
// namespace and name: how many, and the first 10.
func (w walker) shown(where []walkedObject) (*int32, []fleetv1alpha1.ObjectRef) {
	var out []fleetv1alpha1.ObjectRef
	seen := map[walkedObject]bool{}
	for _, o := range where {
		if !seen[o] && w.chosen(o) {
			seen[o] = true
			out = append(out, walkedRef(o))
		}
	}
	slices.SortFunc(out, func(a, b fleetv1alpha1.ObjectRef) int { return strings.Compare(walkedKey(a), walkedKey(b)) })
	count := ptr.To(int32(len(out)))
	return count, out[:min(len(out), 10)]
}

// walkedRef is o as the API names it: what is empty is left out.
func walkedRef(o walkedObject) fleetv1alpha1.ObjectRef {
	r := fleetv1alpha1.ObjectRef{Kind: o.kind, Name: o.name}
	for p, v := range map[**string]string{&r.Cluster: o.cluster, &r.Group: o.group, &r.Namespace: o.namespace} {
		if v != "" {
			*p = ptr.To(v)
		}
	}
	return r
}

// walk returns what a list with selector asks for at now, as the design's section 3 says it, in plain loops over the
// decoded records and heartbeats: every answer of the rows is compared with it, so it shares no code with them. Without
// a type it is the overview of the choice; with one it is a row for each record that the choice's state allows,
// named after the record, and one for each missing subject, named after it, with the summary of the subjects that the
// choice reaches. The fixture declares no maximum age, so the walk reads none.
func walk(records []fleetv1alpha1.HubEvidence, heartbeats []fleetv1alpha1.CollectorHeartbeat, selector string,
	now time.Time) (*fleetv1alpha1.EvidenceRowList, error) {
	ask, err := readWalkAsk(selector)
	if err != nil {
		return nil, err
	}
	w := walker{walkAsk: ask, records: records}
	// What every heartbeat declares of each type: its subjects' kinds, and when the operations that produce it run.
	subjects := map[string][]walkedKind{}
	produced := map[string][]configv1alpha1.OperationWhen{}
	for _, h := range heartbeats {
		for _, p := range h.Declaration.Produces {
			if _, ok := subjects[p.Type]; !ok {
				subjects[p.Type] = nil // declared, also without a subject
			}
			for _, s := range p.Subjects {
				subjects[p.Type] = append(subjects[p.Type], walkedKind{ptr.Deref(s.Group, ""), s.Kind})
			}
		}
		for _, o := range h.Declaration.Operations {
			for _, t := range o.Produces {
				produced[t] = append(produced[t], o.When)
			}
		}
	}
	list := &fleetv1alpha1.EvidenceRowList{Items: []fleetv1alpha1.EvidenceRow{}}
	for _, t := range slices.Sorted(maps.Keys(subjects)) {
		if w.want["type"] != "" && w.want["type"] != t {
			continue
		}
		items, summary, gaps := w.ofType(t, heartbeats, produced, subjects[t], now)
		if w.want["type"] == "" {
			list.Items = append(list.Items, fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: t}, Type: t,
				Summary: &summary})
			continue
		}
		list.Summary, list.Items = &summary, items
		if slices.Equal(w.states, []string{string(fleetv1alpha1.EvidenceMissing)}) {
			list.Items = []fleetv1alpha1.EvidenceRow{} // nothing but the gaps
		}
		if w.gapsListed() {
			for _, g := range gaps {
				where := namedFor(w.records, g)
				if g.Cluster != nil {
					where = append(where, walkedOf(g))
				}
				count, resources := w.shown(where)
				list.Items = append(list.Items, fleetv1alpha1.EvidenceRow{
					ObjectMeta: metav1.ObjectMeta{Name: "missing-" + g.LabelValue()}, Type: t, Subject: ptr.To(g),
					State: ptr.To(fleetv1alpha1.EvidenceMissing), ResourceCount: count, Resources: resources})
			}
		}
	}
	return list, nil
}

// ofType returns the rows of the records of t that the choice reaches and its state allows, by their names, the summary
// of the subjects that it reaches, and its gaps, by their keys.
func (w walker) ofType(t string, heartbeats []fleetv1alpha1.CollectorHeartbeat,
	produced map[string][]configv1alpha1.OperationWhen, kinds []walkedKind, now time.Time) (
	[]fleetv1alpha1.EvidenceRow, fleetv1alpha1.EvidenceRowSummary, []fleetv1alpha1.ObjectRef) {
	rank := map[fleetv1alpha1.EvidenceState]int{fleetv1alpha1.EvidenceCurrent: 1, fleetv1alpha1.EvidencePartial: 2,
		fleetv1alpha1.EvidenceStale: 3}
	worst := map[walkedObject]fleetv1alpha1.EvidenceState{}
	items := []fleetv1alpha1.EvidenceRow{}
	for _, e := range w.records {
		if e.Type != t || !w.reaches(w.runs(e), e.Subject) {
			continue
		}
		state := walkedState(e, heartbeats, now)
		if rank[state] > rank[worst[walkedOf(e.Subject)]] {
			worst[walkedOf(e.Subject)] = state
		}
		if w.listed(state) {
			count, resources := w.shown(w.runs(e))
			items = append(items, fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: e.Name}, Type: t,
				Subject: ptr.To(e.Subject), Source: ptr.To(e.Source), Cluster: e.Cluster, State: ptr.To(state),
				Time: ptr.To(e.Time), CoveragePercent: e.CoveragePercent, ResourceCount: count, Resources: resources})
		}
	}
	slices.SortFunc(items, func(a, b fleetv1alpha1.EvidenceRow) int { return strings.Compare(a.Name, b.Name) })
	counts := map[fleetv1alpha1.EvidenceState]int32{}
	for _, s := range worst {
		counts[s]++
	}
	summary := fleetv1alpha1.EvidenceRowSummary{Current: ptr.To(counts[fleetv1alpha1.EvidenceCurrent]),
		Partial: ptr.To(counts[fleetv1alpha1.EvidencePartial]), Stale: ptr.To(counts[fleetv1alpha1.EvidenceStale])}
	var gaps []fleetv1alpha1.ObjectRef
	// A type that is answered on request alone misses nothing.
	if len(produced[t]) == 0 || slices.ContainsFunc(produced[t], func(w configv1alpha1.OperationWhen) bool {
		return w != configv1alpha1.OperationWhenOnRequest
	}) {
		gaps = walkedMissing(w.records, produced, kinds, worst, w.reaches)
		summary.Missing = ptr.To(int32(len(gaps)))
	}
	slices.SortFunc(gaps, func(a, b fleetv1alpha1.ObjectRef) int { return strings.Compare(walkedKey(a), walkedKey(b)) })
	return items, summary, gaps
}

// walkedKey orders subjects by cluster, group, kind, namespace and name, as the rows do.
func walkedKey(r fleetv1alpha1.ObjectRef) string {
	o := walkedOf(r)
	return strings.Join([]string{o.cluster, o.group, o.kind, o.namespace, o.name}, "\x00")
}

// namedFor returns the resources that records name for subject.
func namedFor(records []fleetv1alpha1.HubEvidence, subject fleetv1alpha1.ObjectRef) []walkedObject {
	var out []walkedObject
	for _, e := range records {
		if walkedOf(e.Subject) == walkedOf(subject) {
			for _, r := range e.Resources {
				out = append(out, walkedOf(r))
			}
		}
	}
	return out
}

// walkedState is the state of record e at now: stale unless its collector has a stream from its cluster, or from the
// hub for the hub's own, within its grace.
func walkedState(e fleetv1alpha1.HubEvidence, heartbeats []fleetv1alpha1.CollectorHeartbeat,
	now time.Time) fleetv1alpha1.EvidenceState {
	cluster := ptr.Deref(e.Cluster, "")
	for _, h := range heartbeats {
		for _, s := range h.Streams {
			spoke := s.Role == configv1alpha1.CollectorRoleSpoke && h.Cluster == cluster
			hub := s.Role == configv1alpha1.CollectorRoleHub && cluster == ""
			if h.Collector != e.Source || !spoke && !hub ||
				!s.RenewTime.Add(time.Duration(h.GraceSeconds)*time.Second).After(now) {
				continue
			}
			if e.CoveragePercent != nil && *e.CoveragePercent < 100 {
				return fleetv1alpha1.EvidencePartial
			}
			return fleetv1alpha1.EvidenceCurrent
		}
	}
	return fleetv1alpha1.EvidenceStale
}

// walkedMissing returns the objects of kinds that a stream's record is about or names among its resources, that the
// choice reaches by where they run (themselves where they are a cluster's object, and what records name for them), and
// that have no state in has: only a stream says that a subject exists.
func walkedMissing(records []fleetv1alpha1.HubEvidence, produced map[string][]configv1alpha1.OperationWhen,
	kinds []walkedKind, has map[walkedObject]fleetv1alpha1.EvidenceState,
	reaches func([]walkedObject, fleetv1alpha1.ObjectRef) bool) []fleetv1alpha1.ObjectRef {
	var out []fleetv1alpha1.ObjectRef
	seen := map[walkedObject]bool{}
	for _, e := range records {
		if len(produced[e.Type]) > 0 {
			continue
		}
		for _, o := range append([]fleetv1alpha1.ObjectRef{e.Subject}, e.Resources...) {
			k := walkedOf(o)
			if _, ok := has[k]; ok || seen[k] || !slices.Contains(kinds, walkedKind{k.group, k.kind}) {
				continue
			}
			where := namedFor(records, o)
			if o.Cluster != nil {
				where = append(where, k)
			}
			if reaches(where, o) {
				seen[k] = true
				out = append(out, o)
			}
		}
	}
	return out
}
