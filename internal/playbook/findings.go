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
	"github.com/bedag/vexplain/sdk/evidence"
)

// cautious lists the outcomes from the most cautious: of the verdicts on the entries that deliver one finding, the most
// cautious stands, so that one source's pass never hides another's fail.
var cautious = []fleetv1alpha1.Outcome{
	fleetv1alpha1.OutcomeFail, fleetv1alpha1.OutcomeWarn, fleetv1alpha1.OutcomeError, fleetv1alpha1.OutcomePass,
	fleetv1alpha1.OutcomeSkip,
}

// listed is one finding of the union: its key's fields, the JSON of the key, by which the findings are ordered, and the
// entries that deliver it from fresh records and from stale ones, each in the order of their records.
type listed struct {
	key          map[string]string
	id           string
	fresh, stale []any
}

// judgeFindings gives each resource the subject's own result, and the verdict of each finding. A finding that several
// entries deliver is judged once per entry, and the most cautious verdict stands; on a tie, the first in record order.
// Of the entries' urgencies the most urgent stands, whichever verdict does, so that an entry that doesn't know of an
// exploitation never hides one that does.
// A finding is judged on its fresh records' entries; one that only stale records deliver, on theirs, and it ends no
// better than warn, since their source could no longer say that the finding is still there.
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
		entries, held := f.fresh, false
		if len(entries) == 0 {
			entries, held = f.stale, true
		}
		// The rules see each entry as the finding, so a rule that runs once per finding runs once per entry.
		once := make([]map[int]result, len(entries))
		for i := range once {
			once[i] = map[int]result{}
		}
		for _, resource := range j.in.Resources {
			var stands Verdict
			var notes map[string]string
			var most urgency
			for i, entry := range entries {
				v, n, err := j.walk(ctx, entry, f.key, resource, once[i])
				if err != nil {
					return nil, err
				}
				most = most.or(v.urgency)
				if i == 0 || slices.Index(cautious, v.Outcome) < slices.Index(cautious, stands.Outcome) {
					stands, notes = v, n
				}
			}
			stands.urgency = most
			if held && (stands.Outcome == fleetv1alpha1.OutcomePass || stands.Outcome == fleetv1alpha1.OutcomeSkip) {
				// A pass or skip held open keeps only the notes' properties: the rest would contradict an open finding.
				stands.Outcome, stands.Rule = fleetv1alpha1.OutcomeWarn, ""
				stands.Properties = markMissing(maps.Clone(notes), j.plan.findings.Type)
				stands.Message = "held open: the finding comes only from stale records of " + j.plan.findings.Type
			}
			verdicts = append(verdicts, stands)
		}
	}
	return verdicts, nil
}

// list returns the subject's own result, without a resource, and the findings of the subject's records of the findings
// type: the union by key, in the order of the keys' JSON. A stale record still lists its findings, so that none
// vanishes, but adds no coverage. A record without the list, or an entry without a value for a field of the key, makes
// the own result error, so that a misspelt list or field never reads as clean, and leaves the other entries listed. An
// own result without a fresh record says why the record is missing, as in.Missing tells it.
func (j *judgement) list(ctx context.Context) (Verdict, []*listed, error) {
	f := j.plan.findings
	records, err := j.in.Evidence.About(ctx, f.Type, j.in.Subject)
	if err != nil {
		return Verdict{}, nil, err
	}
	missing := lack{evidenceType: f.Type, about: j.in.Subject}
	if len(records) == 0 {
		return ownError(fleetv1alpha1.ReasonFindingsMissing, j.why(fmt.Sprintf(
			"no record of %s is about the subject: the findings source is missing", f.Type), missing)), nil, nil
	}
	records = inOrder(records)
	// A source is fresh while one of its records is, so that copies of it from several clusters count as one.
	isFresh := make([]bool, len(records))
	freshSources := map[string]bool{}
	for n, r := range records {
		isFresh[n] = j.fresh(f.Type, r)
		freshSources[r.Source] = freshSources[r.Source] || isFresh[n]
	}
	anyFresh := slices.Contains(isFresh, true)

	byKey := map[string]*listed{}
	listless := false
	var unkeyed string // why the first entry without its key is no finding
	// The coverage is the highest of the fresh records, since together they cover at least as much as each; a record
	// that doesn't state its coverage counts as 0, so that a source has to say how much it covers.
	var coverage int32
	known := false
	// stale is the newest record of the first source, in record order, of which no record is fresh; with no fresh record
	// at all, the newest record.
	var stale *Record
	for n := range records {
		r := &records[n]
		if isFresh[n] && r.CoveragePercent != nil {
			coverage, known = max(coverage, *r.CoveragePercent), true
		}
		if !freshSources[r.Source] && (stale == nil || r.Time.After(stale.Time) && (!anyFresh || r.Source == stale.Source)) {
			stale = r
		}
		data, _ := r.Data.(map[string]any)
		entries, ok := data[f.Each].([]any)
		if !ok {
			listless = true
			continue
		}
		for i, entry := range entries {
			key, lacking := KeyOf(entry, f.Key)
			if lacking != "" {
				unkeyed = cmp.Or(unkeyed, fmt.Sprintf("%s[%d] in the record %s of %s, from %s, lacks a value for the key field %s",
					f.Each, i, r.Name, f.Type, origin(r), lacking))
				continue
			}
			id, _ := json.Marshal(key) // a map of strings always encodes
			l := byKey[string(id)]
			if l == nil {
				l = &listed{key: key, id: string(id)}
				byKey[l.id] = l
			}
			if isFresh[n] {
				l.fresh = append(l.fresh, entry)
			} else {
				l.stale = append(l.stale, entry)
			}
		}
	}
	findings := slices.SortedFunc(maps.Values(byKey), func(a, b *listed) int { return cmp.Compare(a.id, b.id) })

	switch {
	case !anyFresh:
		return ownError(fleetv1alpha1.ReasonFindingsStale, j.why(j.staleness(f.Type, stale), missing)), findings, nil
	case listless:
		return ownError(fleetv1alpha1.ReasonFindingsMalformed,
			fmt.Sprintf("the data of %s holds no list %s", f.Type, f.Each)), findings, nil
	case unkeyed != "":
		return ownError(fleetv1alpha1.ReasonFindingsMalformed, unkeyed), findings, nil
	}
	return j.listedInFull(len(findings), coverage, known, stale), findings, nil
}

// listedInFull returns the subject's own result for findings records that list every entry by its key: warn for a
// source of which every record is stale beside fresh ones, or for a coverage below the minimum; else pass. Its
// properties are the number of findings, the coverage when a fresh record states it, and a warn's reason.
func (j *judgement) listedInFull(findings int, coverage int32, known bool, stale *Record) Verdict {
	own := Verdict{Properties: map[string]string{"findings": strconv.Itoa(findings)}}
	if known {
		own.Properties["coveragePercent"] = strconv.Itoa(int(coverage))
	}
	switch minimum := ptr.Deref(j.plan.findings.MinCoveragePercent, 100); {
	case stale != nil:
		own.Outcome, own.Message = fleetv1alpha1.OutcomeWarn, j.staleness(stale.Source, stale)
		markMissing(own.Properties, j.plan.findings.Type)
		own.Properties[fleetv1alpha1.PropertyReason] = fleetv1alpha1.ReasonSourceStale
	case coverage < minimum:
		own.Outcome, own.Message = fleetv1alpha1.OutcomeWarn, checked(coverage, known, minimum, findings)
		own.Properties[fleetv1alpha1.PropertyReason] = fleetv1alpha1.ReasonCoverageBelowMinimum
		if !known {
			own.Properties[fleetv1alpha1.PropertyReason] = fleetv1alpha1.ReasonCoverageUnknown
		}
	default:
		own.Outcome, own.Message = fleetv1alpha1.OutcomePass, checked(coverage, known, minimum, findings)
	}
	return own
}

// checked is the message of the subject's own result whose findings source isn't stale: first how much of the subject
// was checked, and how much the playbook asks for unless it asks for nothing, then what was found.
func checked(coverage int32, known bool, minimum int32, findings int) string {
	message := "Checked: unknown"
	if known {
		message = fmt.Sprintf("Checked: %d%%", coverage)
	}
	if minimum > 0 {
		message += fmt.Sprintf(", required: %d%%", minimum)
	}
	switch findings {
	case 0:
		return message + ". No findings."
	case 1:
		return message + ". 1 finding."
	}
	return fmt.Sprintf("%s. %d findings.", message, findings)
}

// staleness says that the findings source named is stale, by r, its newest record: the record is dated ahead of the
// hub's clock, or past its maximum age, or its collector is unavailable on the record's cluster since its heartbeat
// there expired. A collector without a heartbeat there has no such time.
func (j *judgement) staleness(named string, r *Record) string {
	if j.in.Fresh(r.Source, r.Cluster) {
		if r.Time.After(j.in.Now.Add(evidence.MaxAhead)) {
			return fmt.Sprintf("the findings source %s is stale: its newest record is dated ahead, at %s",
				named, r.Time.UTC().Format(time.RFC3339))
		}
		return fmt.Sprintf("the findings source %s is stale: its newest record is from %s, past its maximum age of %s",
			named, r.Time.UTC().Format(time.RFC3339), j.in.MaxAge(j.plan.findings.Type, r.Source))
	}
	where := "on cluster " + r.Cluster
	if r.Cluster == "" {
		where = "on the hub"
	}
	since, ok := j.in.Expiry(r.Source, r.Cluster)
	if !ok {
		return fmt.Sprintf("the findings source %s is stale: collector %s %s unavailable, with no heartbeat", named,
			r.Source, where)
	}
	return fmt.Sprintf("the findings source %s is stale: collector %s %s unavailable since %s", named, r.Source, where,
		since.UTC().Format(time.RFC3339))
}

// origin names where record r came from: its source, and the cluster it came from unless the hub produced it.
func origin(r *Record) string {
	if r.Cluster == "" {
		return r.Source
	}
	return r.Source + " in " + r.Cluster
}

// ownError is the subject's own result for a findings source that can't be listed in full. It carries no property but
// its reason: the others would describe a listing that the error contradicts.
func ownError(reason, message string) Verdict {
	return Verdict{Outcome: fleetv1alpha1.OutcomeError, Message: message,
		Properties: map[string]string{fleetv1alpha1.PropertyReason: reason}}
}

// KeyOf returns the key of an entry of a findings record, each field of key with its value's text; or, when a field has
// no value, nil and the first such field.
func KeyOf(entry any, fields []string) (key map[string]string, lacking string) {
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
