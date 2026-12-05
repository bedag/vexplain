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

package streams

import (
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/text"
	"github.com/bedag/vexplain/sdk/collector"
)

// The bounds of the refusals in a Collector's status, as its schema bounds them.
const (
	// MaxRefusedTypes is how many types of refused records the status lists.
	MaxRefusedTypes = 32
	// The most characters of a refused type, a reason and a message.
	maxTypeLength    = 253
	maxReasonLength  = 63
	maxMessageLength = 1024
)

// Refusals tallies by collector and type the records that a runtime refused since the manager started, as a
// Collector's status shows them: at most MaxRefusedTypes types for a collector, so that one that sends ever new types
// can't grow the manager's memory, each with its count, and the last reason, message and time. The streams runtime and
// the hub's operations each keep one, whose lists the deployer merges. It is safe for concurrent use; the zero
// Refusals holds none.
type Refusals struct {
	mu     sync.Mutex
	byName map[string]map[string]configv1alpha1.RefusedType // by collector and type
}

// Add counts a record of evidenceType that the runtime refused of the collector name, for refusal, at the time at. The
// type and the message can be the collector's text, which the status shows: they are made printable, and cut to its
// bounds.
func (r *Refusals) Add(name, evidenceType string, refusal *collector.Refusal, at time.Time) {
	evidenceType = text.Required(evidenceType, maxTypeLength)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byName == nil {
		r.byName = map[string]map[string]configv1alpha1.RefusedType{}
	}
	byType := r.byName[name]
	if byType == nil {
		byType = map[string]configv1alpha1.RefusedType{}
		r.byName[name] = byType
	}
	counted, ok := byType[evidenceType]
	if !ok && len(byType) == MaxRefusedTypes {
		return
	}
	byType[evidenceType] = configv1alpha1.RefusedType{
		Type:        evidenceType,
		Count:       counted.Count + 1,
		LastReason:  text.Required(refusal.Reason, maxReasonLength),
		LastMessage: text.Required(refusal.Message, maxMessageLength),
		LastTime:    metav1.NewTime(at),
	}
}

// List lists by type what was refused of the collector name, each with a count of one or more, sorted by type.
func (r *Refusals) List(name string) []configv1alpha1.RefusedType {
	r.mu.Lock()
	defer r.mu.Unlock()
	refused := slices.Collect(maps.Values(r.byName[name]))
	slices.SortFunc(refused, func(a, b configv1alpha1.RefusedType) int { return strings.Compare(a.Type, b.Type) })
	return refused
}

// Forget forgets what was refused of the collector name.
func (r *Refusals) Forget(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.byName, name)
}
