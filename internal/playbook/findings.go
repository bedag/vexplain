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
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// cautious lists the outcomes from the most cautious: of the verdicts on the entries that deliver one finding, the most
// cautious stands, so that one source's pass never hides another's fail.
var cautious = []fleetv1alpha1.Outcome{
	fleetv1alpha1.OutcomeFail, fleetv1alpha1.OutcomeWarn, fleetv1alpha1.OutcomeError, fleetv1alpha1.OutcomePass,
	fleetv1alpha1.OutcomeSkip,
}

// listed is one finding of the union: its key's fields, the JSON of the key, by which the findings are ordered, and the
// entries that deliver it, in the order of their records.
type listed struct {
	key     map[string]string
	id      string
	entries []any
}

// judgeFindings gives each resource the subject's own result, and the verdict of each finding. A finding that several
// entries deliver is judged once per entry, and the most cautious verdict stands; on a tie, the first in record order.
func (j *judgement) judgeFindings(ctx context.Context) ([]Verdict, error) {
	if len(j.in.Resources) == 0 {
		return nil, nil // nothing to report on, so the findings source, which can be large, isn't read
	}
	own, findings, err := j.list(ctx)
	if err != nil {
		return nil, err
	}
	verdicts := make([]Verdict, 0, len(j.in.Resources)*(1+len(findings)))
	for _, resource := range j.in.Resources {
		v := own
		v.Resource, v.Properties = resource, maps.Clone(own.Properties)
		verdicts = append(verdicts, v)
	}
	for _, f := range findings {
		// The rules see each entry as the finding, so a rule that runs once per finding runs once per entry.
		once := make([]map[int]result, len(f.entries))
		for i := range once {
			once[i] = map[int]result{}
		}
		for _, resource := range j.in.Resources {
			var stands Verdict
			for i, entry := range f.entries {
				v, err := j.walk(ctx, entry, f.key, resource, once[i])
				if err != nil {
					return nil, err
				}
				if i == 0 || slices.Index(cautious, v.Outcome) < slices.Index(cautious, stands.Outcome) {
					stands = v
				}
			}
			verdicts = append(verdicts, stands)
		}
	}
	return verdicts, nil
}

// list returns the subject's own result, without a resource, and the findings of the subject's fresh records of the
// findings type: the union by key, in the order of the keys' JSON. A missing or stale source gives no finding. A record
// without the list, or an entry without a value for a field of the key, makes the own result error, so that a misspelt
// list or field never reads as clean, and leaves the other entries listed.
func (j *judgement) list(ctx context.Context) (Verdict, []*listed, error) {
	f := j.plan.findings
	records, err := j.in.Evidence.About(ctx, f.Type, j.in.Subject)
	if err != nil {
		return Verdict{}, nil, err
	}
	var fresh []Record
	var newest *Record // of the stale records
	for _, r := range inOrder(records) {
		switch {
		case j.fresh(f.Type, r):
			fresh = append(fresh, r)
		case newest == nil || r.Time.After(newest.Time):
			newest = &r
		}
	}
	switch {
	case len(records) == 0:
		return ownError(fmt.Sprintf("no record of %s is about the subject: the findings source is missing", f.Type)), nil, nil
	case len(fresh) == 0:
		return ownError(fmt.Sprintf("the findings source %s is stale: its newest record is from %s, past its maximum age of %s",
			f.Type, newest.Time.UTC().Format(time.RFC3339), j.in.MaxAge(f.Type, newest.Source))), nil, nil
	}

	byKey := map[string]*listed{}
	listless := false
	var unkeyed string // why the first entry without its key is no finding
	// The coverage is the highest of the fresh records, since together they cover at least as much as each; a record
	// that doesn't state its coverage counts as 0, so that a source has to say how much it covers.
	var coverage int32
	known := false
	for _, r := range fresh {
		if r.CoveragePercent != nil {
			coverage, known = max(coverage, *r.CoveragePercent), true
		}
		data, _ := r.Data.(map[string]any)
		entries, ok := data[f.Each].([]any)
		if !ok {
			listless = true
			continue
		}
		for i, entry := range entries {
			key, lacking := keyOf(entry, f.Key)
			if lacking != "" {
				unkeyed = cmp.Or(unkeyed, fmt.Sprintf("%s[%d] in %s lacks a value for the key field %s", f.Each, i, f.Type, lacking))
				continue
			}
			id, _ := json.Marshal(key) // a map of strings always encodes
			l := byKey[string(id)]
			if l == nil {
				l = &listed{key: key, id: string(id)}
				byKey[l.id] = l
			}
			l.entries = append(l.entries, entry)
		}
	}
	findings := slices.SortedFunc(maps.Values(byKey), func(a, b *listed) int { return cmp.Compare(a.id, b.id) })

	switch {
	case listless:
		return ownError(fmt.Sprintf("the data of %s holds no list %s", f.Type, f.Each)), findings, nil
	case unkeyed != "":
		return ownError(unkeyed), findings, nil
	}
	own := Verdict{Properties: map[string]string{"findings": strconv.Itoa(len(findings))}}
	if known {
		own.Properties["coveragePercent"] = strconv.Itoa(int(coverage))
	}
	switch minimum := ptr.Deref(f.MinCoveragePercent, 100); {
	case coverage < minimum && !known:
		own.Outcome, own.Message = fleetv1alpha1.OutcomeWarn, "the findings source doesn't say how much of the subject it covers"
	case coverage < minimum:
		own.Outcome, own.Message = fleetv1alpha1.OutcomeWarn, fmt.Sprintf(
			"the findings source covers %d%% of the subject, below the playbook's minimum of %d%%", coverage, minimum)
	default:
		counted := "findings"
		if len(findings) == 1 {
			counted = "finding"
		}
		own.Outcome, own.Message = fleetv1alpha1.OutcomePass, fmt.Sprintf(
			"%d %s; the findings source covers %d%% of the subject", len(findings), counted, coverage)
	}
	return own, findings, nil
}

// ownError is the subject's own result for a findings source that can't be listed in full. It carries no properties,
// which would describe a listing that the error contradicts.
func ownError(message string) Verdict {
	return Verdict{Outcome: fleetv1alpha1.OutcomeError, Message: message}
}

// keyOf returns the key of an entry, each field of key with its value's text; or the first field without a value.
func keyOf(entry any, fields []string) (key map[string]string, lacking string) {
	object, _ := entry.(map[string]any)
	key = make(map[string]string, len(fields))
	for _, field := range fields {
		text, ok := textOf(object[field])
		if !ok {
			return nil, field
		}
		key[field] = text
	}
	return key, ""
}

// textOf returns a value of a key's field as text: text as it is, and a number or a boolean as its JSON text. Anything
// else, an object, a list or null, identifies no finding, so it is no value.
func textOf(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case bool, float64, int64: // int64 as the hub decodes integers
		text, err := json.Marshal(v)
		return string(text), err == nil
	}
	return "", false
}
