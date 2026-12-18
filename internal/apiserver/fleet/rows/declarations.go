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

package rows

import (
	"cmp"
	"slices"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/playbook"
)

// declared is what every declaration that the hub holds says of a type.
type declared struct {
	name      string
	subjects  []schema.GroupKind
	streamed  bool // no operation produces it: its records say that a subject exists
	onRequest bool // only operations that are asked on request produce it: nothing of it is missing
}

// declarations is what the collectors' heartbeats declare of each evidence type, and when a record is current.
//
// Its methods may be called by several goroutines at once; put and forget of one heartbeat in the order of its changes.
// Each call sees the heartbeats as a whole put or forget left them.
//
// A type is what every held declaration says of it, fresh or stale, since a collector that falls silent changes no
// table. Whether a record is current is the catalog's to say, which answers from the fresh declarations, as it does for
// the engine.
type declarations struct {
	mu      sync.Mutex
	held    map[string][]string          // by heartbeat, the names of its entries
	entries map[string]catalog.Heartbeat // by name
	catalog *catalog.Catalog             // the same entries
	due     time.Time                    // when the next held entry goes stale, which the catalog learns at a tick
}

func newDeclarations() *declarations {
	return &declarations{held: map[string][]string{}, entries: map[string]catalog.Heartbeat{}, catalog: catalog.New()}
}

// put holds what h declares, an entry per stream, in place of the entries that it gave before: one of a role that h no
// longer has goes.
func (d *declarations) put(h *fleetv1alpha1.CollectorHeartbeat, now time.Time) {
	entries := catalog.HeartbeatsOf(h)
	names := make([]string, len(entries))
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, e := range entries {
		names[i] = e.Name
		d.entries[e.Name] = e
		d.catalog.Put(e, now)
	}
	for _, name := range d.held[h.Name] {
		if !slices.Contains(names, name) {
			delete(d.entries, name)
			d.catalog.Delete(name, now)
		}
	}
	d.held[h.Name] = names
	d.plan(now)
}

// forget drops the entries of the heartbeat of name, once it went.
func (d *declarations) forget(heartbeat string, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, name := range d.held[heartbeat] {
		delete(d.entries, name)
		d.catalog.Delete(name, now)
	}
	delete(d.held, heartbeat)
	d.plan(now)
}

// of returns what the held declarations say of evidenceType; false: none declares it.
func (d *declarations) of(evidenceType string) (declared, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	t := declared{name: evidenceType, streamed: true, onRequest: true}
	var found bool
	for _, e := range d.entries {
		for _, dt := range e.Declaration.Types {
			if dt.Type != evidenceType {
				continue
			}
			found = true
			for _, k := range dt.Subjects {
				t.subjects = append(t.subjects, schema.GroupKind{Group: ptr.Deref(k.Group, ""), Kind: k.Kind})
			}
		}
		for _, o := range e.Declaration.Operations {
			if slices.Contains(o.Produces, evidenceType) {
				t.streamed = false
				t.onRequest = t.onRequest && o.When == configv1alpha1.OperationWhenOnRequest
			}
		}
	}
	t.onRequest = t.onRequest && !t.streamed
	slices.SortFunc(t.subjects, func(a, b schema.GroupKind) int {
		return cmp.Or(cmp.Compare(a.Group, b.Group), cmp.Compare(a.Kind, b.Kind))
	})
	t.subjects = slices.Compact(t.subjects)
	return t, found
}

// types returns the types that the held declarations declare, sorted.
func (d *declarations) types() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, e := range d.entries {
		for _, dt := range e.Declaration.Types {
			out = append(out, dt.Type)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// state returns how far r can be relied on at now, as the engine decides it: Stale where its collector's heartbeat is
// stale or it is past its maximum age, else Partial where it covers less than all of its subject, and else Current.
func (d *declarations) state(r record, now time.Time) fleetv1alpha1.EvidenceState {
	d.mu.Lock()
	defer d.mu.Unlock() // so that the maximum age and the freshness come from the same heartbeats
	if !d.due.IsZero() && !now.Before(d.due) {
		// An entry went stale since the catalog last looked, and with it, maybe, the maximum age that it gave.
		d.catalog.Tick(now)
		d.plan(now)
	}
	current, _ := playbook.Current(r.evidenceType, playbook.Record{Source: r.source, Cluster: r.cluster, Time: r.made},
		now, d.catalog.MaxAge, func(source, cluster string) bool { return d.catalog.Fresh(source, cluster, now) })
	switch {
	case !current:
		return fleetv1alpha1.EvidenceStale
	case r.coverage != nil && *r.coverage < 100:
		return fleetv1alpha1.EvidencePartial
	}
	return fleetv1alpha1.EvidenceCurrent
}

// plan sets when the next held entry goes stale after now, the catalog having looked at now. d.mu is held.
func (d *declarations) plan(now time.Time) {
	d.due = time.Time{}
	for _, e := range d.entries {
		expiry := e.Time.Add(time.Duration(e.Declaration.GraceSeconds) * time.Second)
		if expiry.After(now) && (d.due.IsZero() || expiry.Before(d.due)) {
			d.due = expiry
		}
	}
}
