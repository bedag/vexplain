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

	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
)

// superseder wakes the Assessments of each subject that a record about it changed, by their subject label, so that
// each looks again at whether its evidence is still what it was judged on. It hears of the changed records' subjects, by
// their label values, on Options.RecordChanges, which the manager feeds from its evidence.Hub's Changed. For "", which
// says that a collector counts again or that what a type declares changed, it wakes every judged one.
//
// shortcut: a collector that goes silent, or whose heartbeat goes, wakes none, so a decision on its records counts
// until the next look; tell it once a fail keeps counting on evidence that is only stale.
type superseder struct {
	changes <-chan string
	// reader reads the Assessments from the manager's cache.
	reader client.Reader
	wake   func(name string)
}

// Start wakes the Assessments of each subject that arrives, or every judged one, until ctx ends.
func (s *superseder) Start(ctx context.Context) error {
	for {
		var subject string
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
		selector := client.MatchingLabels{}
		if subject != "" {
			selector[triagev1alpha1.LabelSubject] = subject
		}
		var list triagev1alpha1.AssessmentList
		if err := s.reader.List(ctx, &list, selector); err != nil {
			logf.FromContext(ctx).Error(err, "Could not list the Assessments whose evidence may have changed")
			continue
		}
		for i := range list.Items {
			if a := &list.Items[i]; subject != "" || phaseOf(a) == judgedPhase {
				s.wake(a.Name)
			}
		}
	}
}
