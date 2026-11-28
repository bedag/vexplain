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

package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"time"
	"unicode/utf8"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/text"
)

// maxChars is the most characters that a Result takes in its message and in each value of its properties and finding.
const maxChars = 1024

// Run judges the subject of k with the plan of k's playbook, and stores the results, one per finding and resource, in
// place of those of its last run; none when no record is about the subject, or the subject isn't of the plan's kind,
// so that results go with a subject's last record, and with a kind that the playbook no longer judges. It returns how
// long until a record that it read stops being current, when it has to run again; 0 when none does. Without a plan of
// k's playbook it does nothing. Before MarkSynced its error is ErrNotSynced; an error of Bodies, or a judgement that
// fails, fails it before it stores anything, and an error of Results fails it too. Two runs of one key must not
// overlap: each forgets the key's reads at its start, so one would drop what the other read.
func (e *Engine) Run(ctx context.Context, k Key, now time.Time) (requeueAfter time.Duration, err error) {
	plan, records, err := e.begin(k)
	if err != nil || plan == nil {
		return 0, err
	}
	if len(records) == 0 || k.Subject.GroupKind() != plan.Subject() {
		return 0, e.opts.Results.Replace(ctx, plan.Name(), k.Subject, nil)
	}
	j, err := plan.Judge(ctx, playbook.Input{
		Subject:   k.Subject,
		Resources: plan.ResourcesOf(k.Subject, records, e.opts.Places),
		Evidence:  &evidence{e: e, k: k, bodies: map[string]*playbook.Record{}},
		Now:       now,
		MaxAge:    e.Catalog().MaxAge,
	})
	if err != nil {
		return 0, err
	}
	results := make([]fleetv1alpha1.Result, len(j.Verdicts))
	for i, v := range j.Verdicts {
		results[i] = resultOf(plan, k.Subject, v, now)
	}
	if err = e.opts.Results.Replace(ctx, plan.Name(), k.Subject, results); err != nil {
		return 0, err
	}
	if j.NextExpiry.IsZero() {
		return 0, nil
	}
	return j.NextExpiry.Sub(now), nil
}

// begin forgets what the last run of k read, so that the index routes by what this run reads alone, and returns the
// plan of k's playbook, nil without one, and the envelopes of the records about k's subject, which the run only reads.
func (e *Engine) begin(k Key) (*playbook.Plan, []playbook.Record, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.synced {
		return nil, nil, ErrNotSynced
	}
	e.forget(k)
	return e.plans[k.Playbook], e.about(k.Subject), nil
}

// lookUp registers that the run of k read rd before it reads the index, so that a record that lands during the run is
// read by it or queues it again, and returns the envelopes of the records that rd matches, which the run only reads.
func (e *Engine) lookUp(k Key, rd read) []playbook.Record {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.read(k, rd)
	return e.matching(rd)
}

// evidence is the playbook.Evidence of a run: the records that the index finds, read whole from the hub.
type evidence struct {
	e *Engine
	k Key
	// bodies holds each record that the run read, by name, nil where the hub no longer holds it, so that the run reads
	// each once: a rule that runs once per finding asks for the same records for every finding, and a record can be
	// tens of MiB.
	bodies map[string]*playbook.Record
}

// About returns the records of evidenceType about exactly about.
func (ev *evidence) About(ctx context.Context, evidenceType string, about playbook.Ref) ([]playbook.Record, error) {
	return ev.find(ctx, read{evidenceType: evidenceType, kind: about.GroupKind(), name: about.Name},
		func(r playbook.Record) bool { return r.Subject == about })
}

// Keyed returns the records of evidenceType about name of kind, in any cluster or namespace.
func (ev *evidence) Keyed(ctx context.Context, evidenceType string, kind schema.GroupKind, name string) ([]playbook.Record, error) {
	return ev.find(ctx, read{evidenceType: evidenceType, kind: kind, name: name},
		func(playbook.Record) bool { return true })
}

// find returns the records that rd matches and that about accepts, as the hub holds them now, and reads no other
// record. One that the hub no longer holds, or that changed since the index took it so that it no longer matches, is
// left out, so that no rule reads it as this lookup's: its change queues the run again.
func (ev *evidence) find(ctx context.Context, rd read, about func(playbook.Record) bool) ([]playbook.Record, error) {
	held := ev.e.lookUp(ev.k, rd)
	records := make([]playbook.Record, 0, len(held))
	for _, envelope := range held {
		if !about(envelope) {
			continue
		}
		r, err := ev.body(ctx, envelope.Name)
		if err != nil {
			return nil, err
		}
		if r != nil && readOf(*r) == rd && about(*r) {
			records = append(records, *r)
		}
	}
	return records, nil
}

// body returns the record of name, read whole from the hub at the run's first ask; nil when the hub no longer holds it.
func (ev *evidence) body(ctx context.Context, name string) (*playbook.Record, error) {
	if r, ok := ev.bodies[name]; ok {
		return r, nil
	}
	r, found, err := ev.e.opts.Bodies.Record(ctx, name)
	if err != nil {
		return nil, err
	}
	if !found {
		ev.bodies[name] = nil
		return nil, nil
	}
	ev.bodies[name] = &r
	return &r, nil
}

// resultOf returns the Result of verdict v of plan about subject, made at now.
func resultOf(plan *playbook.Plan, subject playbook.Ref, v playbook.Verdict, now time.Time) fleetv1alpha1.Result {
	subjectRef, resourceRef := subject.ObjectRef(), v.Resource.ObjectRef()
	result := fleetv1alpha1.Result{
		ObjectMeta: metav1.ObjectMeta{
			Name: resultName(plan.Name(), subjectRef, v.Finding, resourceRef),
			Labels: map[string]string{
				fleetv1alpha1.LabelPlaybook: plan.Name(),
				fleetv1alpha1.LabelSubject:  subjectRef.LabelValue(),
				fleetv1alpha1.LabelResource: resourceRef.LabelValue(),
			},
			OwnerReferences: []metav1.OwnerReference{plan.Owner()},
		},
		Playbook:   plan.Name(),
		Subject:    subjectRef,
		Finding:    fitValues(v.Finding),
		Resource:   resourceRef,
		Outcome:    v.Outcome,
		Properties: fitValues(v.Properties),
		Time:       metav1.NewTime(now),
	}
	if v.Rule != "" {
		result.Rule = ptr.To(v.Rule)
	}
	if v.Message != "" { // the API takes no empty message
		result.Message = ptr.To(fit(v.Message))
	}
	return result
}

// resultName returns the name of the Result of the playbook for finding of subject on resource: the playbook's name
// and the first 40 hex digits of the SHA-256 of the JSON of the three, the finding left out when absent, so that every
// run names a result alike. It hashes the finding as the rule gave it, so that two findings that read alike once they
// fit a Result keep two names.
func resultName(playbookName string, subject fleetv1alpha1.ObjectRef, finding map[string]string, resource fleetv1alpha1.ObjectRef) string {
	b, _ := json.Marshal(struct { // two refs and a map of strings cannot fail to marshal
		Subject  fleetv1alpha1.ObjectRef `json:"subject"`
		Finding  map[string]string       `json:"finding,omitempty"`
		Resource fleetv1alpha1.ObjectRef `json:"resource"`
	}{subject, finding, resource})
	sum := sha256.Sum256(b)
	return playbookName + "-" + hex.EncodeToString(sum[:])[:40]
}

// fitValues returns a copy of values, each made to fit a Result; nil for nil.
func fitValues(values map[string]string) map[string]string {
	out := maps.Clone(values)
	for key, v := range out {
		out[key] = fit(v)
	}
	return out
}

// fit makes s fit a Result: printable, since rules write it from evidence, which a crafted image can influence, and
// kubectl prints it as it is; and cut to maxChars characters, the last three "...", since the API server refuses a
// whole Result for one value over its limit, and the run would fail again on every retry.
func fit(s string) string {
	if s = text.Printable(s); utf8.RuneCountInString(s) <= maxChars {
		return s
	}
	return text.CutChars(s, maxChars-3) + "..."
}
