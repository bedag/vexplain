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

package evidence

import (
	"cmp"
	"context"
	"slices"
	"sync"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

// Fake is a Reader for tests: it holds the records put into it and serves the types it is told to. Its zero value
// holds nothing and serves nothing.
type Fake struct {
	mu      sync.Mutex
	records []Record
	types   map[string]Type
}

var _ Reader = (*Fake)(nil)

// Put adds r.
func (f *Fake) Put(r Record) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, r)
}

// Serve makes the catalog say t of evidenceType.
func (f *Fake) Serve(evidenceType string, t Type) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.types == nil {
		f.types = map[string]Type{}
	}
	f.types[evidenceType] = t
}

// Records returns the records put of the type about the subject, sorted by cluster, each without the details that
// Serve said of the type.
func (f *Fake) Records(_ context.Context, evidenceType string, subject fleetv1alpha1.ObjectRef) ([]Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var found []Record
	for _, r := range f.records {
		if r.Type == evidenceType && r.Subject.LabelValue() == subject.LabelValue() {
			r.Data = withoutDetails(r.Data, f.types[evidenceType].Details)
			found = append(found, r)
		}
	}
	slices.SortStableFunc(found, func(a, b Record) int {
		return cmp.Compare(ptr.Deref(a.Cluster, ""), ptr.Deref(b.Cluster, ""))
	})
	return found, nil
}

// Type returns what Serve said of the type.
func (f *Fake) Type(evidenceType string) (Type, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.types[evidenceType]
	return t, ok, nil
}

// Namers returns the SubjectName that Serve said of each type about the kind.
func (f *Fake) Namers(kind schema.GroupKind) (map[string][]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string][]string{}
	for evidenceType, t := range f.types {
		if len(t.SubjectName) > 0 && slices.Contains(t.Subjects, kind) {
			out[evidenceType] = t.SubjectName
		}
	}
	return out, nil
}
