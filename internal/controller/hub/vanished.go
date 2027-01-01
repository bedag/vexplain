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

package hub

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
	"github.com/bedag/vexplain/internal/playbook"
)

// A change of the playbook or a collector can take nearly every finding at once, and somebody pays for the lines.
const (
	maxVanished      = 20 // findings of a subject that one run names
	maxNewForSameKey = 10 // values that a line names
)

// vanishedFinding is a finding that lost its results at resources that are still judged.
type vanishedFinding struct {
	key       string                // the finding's JSON
	rank      int                   // of the most urgent of its results
	urgent    *fleetv1alpha1.Result // that result
	resources []string              // their label values
}

// logVanished logs the findings whose results, among stored, are not in want although want still judges their resource:
// it gives the resource the subject's own result with an outcome other than error. stored is by name, without the
// results of the resources that wait.
func logVanished(ctx context.Context, name string, subject playbook.Ref, stored map[string]*fleetv1alpha1.Result,
	want []fleetv1alpha1.Result) {
	judged, wanted := map[string]bool{}, map[string]bool{}
	for _, w := range want {
		wanted[w.Name] = true
		if len(w.Finding) == 0 && w.Outcome != fleetv1alpha1.OutcomeError {
			judged[w.Resource.LabelValue()] = true
		}
	}
	byKey := map[string]*vanishedFinding{}
	for _, n := range slices.Sorted(maps.Keys(stored)) {
		s := stored[n]
		resource := s.Resource.LabelValue()
		if len(s.Finding) == 0 || wanted[n] || !judged[resource] {
			continue
		}
		urgency := s.Properties[fleetv1alpha1.PropertyUrgency]
		if s.Outcome == fleetv1alpha1.OutcomePass || s.Outcome == fleetv1alpha1.OutcomeSkip {
			urgency = ""
		}
		rank := reports.UrgencyRank(urgency)
		b, _ := json.Marshal(s.Finding) // a map of strings, which always marshals, its keys sorted
		v := byKey[string(b)]
		if v == nil {
			v = &vanishedFinding{key: string(b), rank: rank, urgent: s}
			byKey[v.key] = v
		} else if rank < v.rank {
			v.rank, v.urgent = rank, s
		}
		v.resources = append(v.resources, resource)
	}
	if len(byKey) == 0 {
		return
	}
	added := map[string][]map[string]string{} // the new findings, by resource
	for _, w := range want {
		if _, ok := stored[w.Name]; !ok && len(w.Finding) > 0 {
			added[w.Resource.LabelValue()] = append(added[w.Resource.LabelValue()], w.Finding)
		}
	}
	log := logf.FromContext(ctx).WithValues("playbook", name, "subject", reports.Subject(subject.ObjectRef()))
	vanished := slices.SortedFunc(maps.Values(byKey), func(a, b *vanishedFinding) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(a.key, b.key))
	})
	for _, v := range vanished[:min(len(vanished), maxVanished)] {
		log.Info("Finding no longer reported, though its subject is still judged", "finding", v.urgent.Finding,
			"outcome", v.urgent.Outcome, "properties", v.urgent.Properties, "resources", len(v.resources),
			"newForSameKey", newForSameKey(v, added))
	}
	if more := len(vanished) - maxVanished; more > 0 {
		log.Info("More findings no longer reported, though their subject is still judged", "more", more)
	}
}

// newForSameKey returns what the resources that lost v got in the same run with the same value in a field of its key:
// the values that differ, of each new finding that differs in any.
func newForSameKey(v *vanishedFinding, added map[string][]map[string]string) []string {
	old := v.urgent.Finding
	values := []string{} // logged as an empty list, not as null
	for _, resource := range v.resources {
		for _, finding := range added[resource] {
			same, differ := false, []string{}
			for _, field := range slices.Sorted(maps.Keys(finding)) {
				if was, ok := old[field]; ok && was == finding[field] {
					same = true
				} else {
					differ = append(differ, finding[field])
				}
			}
			if same && len(differ) > 0 {
				values = append(values, strings.Join(differ, " "))
			}
		}
	}
	slices.Sort(values)
	values = slices.Compact(values)
	return values[:min(len(values), maxNewForSameKey)]
}
