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
	"github.com/bedag/vexplain/internal/playbook"
)

// pageSize is the most results that one list of Replace reads.
const pageSize = 500

// results keeps the runs' results in the hub API server: it lists them through reader, and writes them through writer.
type results struct {
	reader client.Reader
	writer client.Writer
}

func newResults(reader client.Reader, writer client.Writer) engine.Results {
	return results{reader: reader, writer: writer}
}

// Replace lists the results of the playbook and subject by their labels, in pages, and then creates and updates, in
// name order, before it deletes, and leaves the results of the resources in keep as they are, but for the pass or skip
// of one to hold open; the first error ends it. It writes one result at a time, so that the hub's run worker holds at
// most one of its four mutating requests in flight; client-go retries a 429 on its Retry-After up to ten times, and
// then the run fails and is requeued. A paged list is not a snapshot on this server, where a page can read newer data
// than the first: a result that is gone by its update is created, a NotFound on a delete is not an error, and an
// AlreadyExists on a create adopts the result that the list missed.
func (r results) Replace(ctx context.Context, name string, subject playbook.Ref, want []fleetv1alpha1.Result,
	keep []engine.Kept, now time.Time) error {
	stored, err := r.list(ctx, name, subject)
	if err != nil {
		return err
	}
	for _, k := range keep {
		label := k.Resource.ObjectRef().LabelValue()
		for n, s := range stored {
			if s.Labels[fleetv1alpha1.LabelResource] != label {
				continue
			}
			delete(stored, n) // a waiting resource's result is never deleted, nor updated but to hold it open
			if k.HeldOpen != "" && (s.Outcome == fleetv1alpha1.OutcomePass || s.Outcome == fleetv1alpha1.OutcomeSkip) {
				// A held-open verdict keeps no rule or properties that could contradict the open finding.
				held := s.DeepCopy()
				held.Outcome, held.Rule, held.Properties = fleetv1alpha1.OutcomeWarn, nil, nil
				held.Message, held.Time = ptr.To(k.HeldOpen), metav1.NewTime(now)
				if err := r.update(ctx, s, held); err != nil {
					return err
				}
			}
		}
	}
	byName := func(a, b fleetv1alpha1.Result) int { return cmp.Compare(a.Name, b.Name) }
	for _, w := range slices.SortedFunc(slices.Values(want), byName) {
		if err := r.write(ctx, stored[w.Name], &w); err != nil {
			return err
		}
		delete(stored, w.Name)
	}
	for _, gone := range slices.Sorted(maps.Keys(stored)) {
		if err := r.writer.Delete(ctx, stored[gone]); client.IgnoreNotFound(err) != nil {
			return err
		}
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
	var next string
	for {
		var page fleetv1alpha1.ResultList
		if err := r.reader.List(ctx, &page, selector, client.Limit(pageSize), client.Continue(next)); err != nil {
			return nil, err
		}
		for i := range page.Items {
			stored[page.Items[i].Name] = &page.Items[i]
		}
		if next = page.Continue; next == "" {
			return stored, nil
		}
	}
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

// update updates old to want, at old's version, unless they say the same.
func (r results) update(ctx context.Context, old, want *fleetv1alpha1.Result) error {
	if unchanged(old, want) {
		return nil
	}
	update := want.DeepCopy()
	update.ResourceVersion = old.ResourceVersion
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
