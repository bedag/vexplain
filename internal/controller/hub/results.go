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
	"maps"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/playbook"
)

// results keeps the runs' results in the hub API server: it lists them through reader, writes them through writer, and
// holds in counts what it leaves stored.
type results struct {
	reader client.Reader
	writer client.Writer
	counts *counts
}

func newResults(reader client.Reader, writer client.Writer, counts *counts) engine.Results {
	return results{reader: reader, writer: writer, counts: counts}
}

// Replace lists the results of the playbook and subject by their labels, in pages, and then creates and updates
// before it deletes. It leaves the results of the resources in keep as they are, but for two things: the
// pass or skip of one is held open, and every one gets its labels anew, since a result stored before the labels of its
// finding lacks them, and the API server refuses an update that leaves them out. Before it writes or deletes anything
// else, it logs the findings that vanish while their resource is still judged. An error ends it at once, but for
// Invalid on a kept result: the server refuses that one on every retry, and would keep the held-open passes of the
// resources after it from being written, so Replace goes on to them, and then writes want and deletes the rest, and
// only then returns the refusals, as an *engine.RefusedError: a refused result belongs to a resource that this run
// didn't judge, so nothing in want depends on it, and returning first would leave the old results of every other
// resource of the subject, a pass among them, standing on every retry. It writes one result at a time, so that the
// hub's run worker holds at most one of its four mutating requests in flight; client-go retries a 429 on its
// Retry-After up to ten times, and then the run fails and is requeued. A paged list is not a snapshot on this server,
// where a page can read newer data than the first: a result that is gone by its update is created, a NotFound on a
// delete is not an error, and an AlreadyExists on a create adopts the result that the list missed. A kept result that
// is gone by its update ends the run, which lists again when it is requeued. Once it has written want and deleted the
// rest, it counts what it left stored, a refused result as the server kept it; a Replace that ends otherwise leaves the
// count, since the run comes again.
//
// The subject's own results, those without a finding, are written after the results of the findings, each group in name
// order: an own result that no longer says that the findings can't be listed tells a reader, such as the triage
// controller, that a finding without a result is gone, so it must not stand before the findings' results do. Only one
// that takes a stored pass back is written before them: the pass would otherwise stand for as long as the write of a
// finding's result fails.
func (r results) Replace(ctx context.Context, name string, subject playbook.Ref, want []fleetv1alpha1.Result,
	keep []engine.Kept, now time.Time) error {
	stored, err := r.list(ctx, name, subject)
	if err != nil {
		return err
	}
	var refused []error
	var left []fleetv1alpha1.Result // as stored
	for _, k := range keep {
		label := k.Resource.ObjectRef().LabelValue()
		for n, s := range stored {
			if s.Labels[fleetv1alpha1.LabelResource] != label {
				continue
			}
			delete(stored, n) // a waiting resource's result is never deleted
			kept := s.DeepCopy()
			if k.HeldOpen != "" && (s.Outcome == fleetv1alpha1.OutcomePass || s.Outcome == fleetv1alpha1.OutcomeSkip) {
				// A held-open verdict keeps no rule or properties that could contradict the open finding.
				kept.Outcome, kept.Rule, kept.Properties = fleetv1alpha1.OutcomeWarn, nil, map[string]string{}
				if k.MissingEvidence != "" {
					kept.Properties[fleetv1alpha1.PropertyMissingEvidence] = k.MissingEvidence
				}
				if len(s.Finding) == 0 { // the subject's own result, which says why in a word
					kept.Properties[fleetv1alpha1.PropertyReason] = fleetv1alpha1.ReasonLabelsUnknown
				}
				kept.Message, kept.Time = ptr.To(k.HeldOpen), metav1.NewTime(now)
			}
			kept.Labels = kept.DerivedLabels()
			switch err := r.update(ctx, s, kept); {
			case apierrors.IsInvalid(err):
				refused, left = append(refused, err), append(left, *s)
			case err != nil:
				return err
			default:
				left = append(left, *kept)
			}
		}
	}
	// Before want is written: a run that fails comes again, and would no longer see what this one found new.
	logVanished(ctx, name, subject, stored, want)
	byName := func(a, b fleetv1alpha1.Result) int { return cmp.Compare(a.Name, b.Name) }
	turn := func(w fleetv1alpha1.Result) int {
		old := stored[w.Name]
		switch {
		case len(w.Finding) > 0:
			return 1
		case old != nil && old.Outcome == fleetv1alpha1.OutcomePass && w.Outcome != fleetv1alpha1.OutcomePass:
			return 0
		default:
			return 2
		}
	}
	inTurn := func(a, b fleetv1alpha1.Result) int { return cmp.Or(cmp.Compare(turn(a), turn(b)), byName(a, b)) }
	for _, w := range slices.SortedFunc(slices.Values(want), inTurn) {
		if err := r.write(ctx, stored[w.Name], &w); err != nil {
			return err
		}
		left = append(left, w)
		delete(stored, w.Name)
	}
	for _, gone := range slices.Sorted(maps.Keys(stored)) {
		if err := r.writer.Delete(ctx, stored[gone]); client.IgnoreNotFound(err) != nil {
			return err
		}
	}
	r.counts.hold(name, subject, left)
	if len(refused) > 0 {
		return &engine.RefusedError{Refusals: refused}
	}
	return nil
}

// list returns the results of the playbook name about subject that the hub holds, by name.
func (r results) list(ctx context.Context, name string, subject playbook.Ref) (map[string]*fleetv1alpha1.Result, error) {
	selector := client.MatchingLabels{
		fleetv1alpha1.LabelPlaybook: name,
		fleetv1alpha1.LabelSubject:  subject.ObjectRef().LabelValue(),
	}
	stored := map[string]*fleetv1alpha1.Result{}
	if err := fleetclient.ListResults(ctx, r.reader, func(page []fleetv1alpha1.Result) {
		for i := range page {
			stored[page[i].Name] = &page[i]
		}
	}, selector); err != nil {
		return nil, err
	}
	return stored, nil
}

// write creates want when old is nil, and updates old to want, at old's version, unless they say the same: a result
// that changed since it was read fails the update, and the run, which lists again when it retries. An update that
// answers NotFound creates want instead, since nothing else would bring the result back: the old one went after the
// list, as when a Playbook created again under its name runs while the garbage collector removes the results of the
// one before. A create that answers AlreadyExists adopts the result of want's name that the list missed, as one created
// after the list had read past its name: write reads it, and updates it as old.
func (r results) write(ctx context.Context, old, want *fleetv1alpha1.Result) error {
	if old != nil {
		if err := r.update(ctx, old, want); !apierrors.IsNotFound(err) {
			return err
		}
	}
	if err := r.writer.Create(ctx, want.DeepCopy()); !apierrors.IsAlreadyExists(err) {
		return err
	}
	old = &fleetv1alpha1.Result{}
	if err := r.reader.Get(ctx, client.ObjectKeyFromObject(want), old); err != nil {
		return err
	}
	return r.update(ctx, old, want)
}

// update updates old to want, at old's version, unless they say the same. Where only the labels differ, it keeps old's
// time: a report carries the time as its result's timestamp, and a case counts from it how long the result has been
// open, which new labels don't change.
func (r results) update(ctx context.Context, old, want *fleetv1alpha1.Result) error {
	if unchanged(old, want) {
		return nil
	}
	update := want.DeepCopy()
	update.ResourceVersion = old.ResourceVersion
	update.Labels = old.Labels
	if unchanged(old, update) {
		update.Time = old.Time
	}
	update.Labels = want.Labels
	return r.writer.Update(ctx, update)
}

// unchanged says whether old says what want says: the same playbook, subject, finding, resource, outcome, rule,
// message, properties, labels and ownerReferences, whatever their times and the metadata that the server sets. A nil
// map and an empty one are alike, since the server drops an empty one.
func unchanged(old, want *fleetv1alpha1.Result) bool {
	said := func(r *fleetv1alpha1.Result) fleetv1alpha1.Result {
		return fleetv1alpha1.Result{
			ObjectMeta: metav1.ObjectMeta{Labels: r.Labels, OwnerReferences: r.OwnerReferences},
			Playbook:   r.Playbook, Subject: r.Subject, Finding: r.Finding, Resource: r.Resource, Outcome: r.Outcome,
			Rule: r.Rule, Message: r.Message, Properties: r.Properties,
		}
	}
	return equality.Semantic.DeepEqual(said(old), said(want))
}
