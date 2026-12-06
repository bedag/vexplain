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

package triage

import (
	"context"

	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
)

// superseder wakes the Assessments of each subject that a record about it changed, by their subject label, so that
// each looks again at whether its evidence is still what it was judged on.
//
// shortcut: it hears of the changed records on Options.RecordChanges, which nothing in the manager feeds yet, so that a
// judged case's changed evidence is seen only when its Investigation queues it again; feed it from a watch of the hub's
// Evidence.
type superseder struct {
	changes <-chan fleetv1alpha1.ObjectRef
	// reader reads the Assessments from the manager's cache.
	reader client.Reader
	wake   func(name string)
}

// Start wakes the Assessments of each subject that arrives, until ctx ends.
func (s *superseder) Start(ctx context.Context) error {
	for {
		var subject fleetv1alpha1.ObjectRef
		var open bool
		select {
		case <-ctx.Done():
			return nil
		case subject, open = <-s.changes:
		}
		if !open {
			// A closed channel tells of no more changes.
			s.changes = nil
			continue
		}
		var list triagev1alpha1.AssessmentList
		if err := s.reader.List(ctx, &list, client.MatchingLabels{triagev1alpha1.LabelSubject: subject.LabelValue()}); err != nil {
			logf.FromContext(ctx).Error(err, "Could not list the Assessments of a subject whose records changed")
			continue
		}
		for _, a := range list.Items {
			s.wake(a.Name)
		}
	}
}
