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
	"maps"
	"slices"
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

// walk returns the overview of records at now, as the design's section 3 says it, in plain loops over the decoded
// records and heartbeats: every answer of the rows is compared with it, so it shares no code with them. The fixture
// declares no maximum age, so the walk reads none.
func walk(records []fleetv1alpha1.HubEvidence, heartbeats []fleetv1alpha1.CollectorHeartbeat,
	now time.Time) *fleetv1alpha1.EvidenceRowList {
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
	rank := map[fleetv1alpha1.EvidenceState]int{fleetv1alpha1.EvidenceCurrent: 1, fleetv1alpha1.EvidencePartial: 2,
		fleetv1alpha1.EvidenceStale: 3}
	list := &fleetv1alpha1.EvidenceRowList{Items: []fleetv1alpha1.EvidenceRow{}}
	for _, t := range slices.Sorted(maps.Keys(subjects)) {
		worst := map[walkedObject]fleetv1alpha1.EvidenceState{}
		for _, e := range records {
			if state := walkedState(e, heartbeats, now); e.Type == t && rank[state] > rank[worst[walkedOf(e.Subject)]] {
				worst[walkedOf(e.Subject)] = state
			}
		}
		counts := map[fleetv1alpha1.EvidenceState]int32{}
		for _, s := range worst {
			counts[s]++
		}
		summary := fleetv1alpha1.EvidenceRowSummary{Current: ptr.To(counts[fleetv1alpha1.EvidenceCurrent]),
			Partial: ptr.To(counts[fleetv1alpha1.EvidencePartial]), Stale: ptr.To(counts[fleetv1alpha1.EvidenceStale])}
		// A type that is answered on request alone misses nothing.
		if len(produced[t]) == 0 || slices.ContainsFunc(produced[t], func(w configv1alpha1.OperationWhen) bool {
			return w != configv1alpha1.OperationWhenOnRequest
		}) {
			summary.Missing = ptr.To(walkedMissing(records, produced, subjects[t], worst))
		}
		list.Items = append(list.Items, fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: t}, Type: t,
			Summary: &summary})
	}
	return list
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

// walkedMissing counts the objects of kinds that a stream's record is about or names among its resources, and that
// have no state in has: only a stream says that a subject exists.
func walkedMissing(records []fleetv1alpha1.HubEvidence, produced map[string][]configv1alpha1.OperationWhen,
	kinds []walkedKind, has map[walkedObject]fleetv1alpha1.EvidenceState) int32 {
	missing := map[walkedObject]bool{}
	for _, e := range records {
		if len(produced[e.Type]) > 0 {
			continue
		}
		for _, o := range append([]fleetv1alpha1.ObjectRef{e.Subject}, e.Resources...) {
			k := walkedOf(o)
			if _, ok := has[k]; !ok && slices.Contains(kinds, walkedKind{k.group, k.kind}) {
				missing[k] = true
			}
		}
	}
	return int32(len(missing))
}
