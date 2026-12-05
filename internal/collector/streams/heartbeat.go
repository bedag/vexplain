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
	"bytes"
	"context"
	"reflect"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

// The states of a collector's stream, as its heartbeat says them.
const (
	stateNone     = "None"     // the collector doesn't watch
	stateStarting = "Starting" // a stream opens, and hasn't ended its initial events
	stateLive     = "Live"     // the stream ended its initial events
	stateDown     = "Down"     // the stream broke, and opens again
)

// worker runs one role of a collector: it keeps the collector's stream open while the collector watches, and its
// heartbeat in the role's store.
type worker struct {
	runtime *Runtime
	name    string // the collector's, which is the source of its records
	role    collector.Role
	store   Store
	// heartbeat is the name of the collector's heartbeat in the store.
	heartbeat string

	// cancel stops the worker, and done closes once it stopped; launch sets both.
	cancel context.CancelFunc
	done   chan struct{}
	// wake says that what the heartbeat says changed: the Collector, what it declared, or the state of its stream.
	// tick says that a renewal is due.
	wake, tick chan struct{}

	// mu guards what follows.
	mu sync.Mutex
	c  *configv1alpha1.Collector
	// declared is what the collector declared, with feeds of the worker's own, which the stream's feed changes update.
	declared records.Declared
	// settings are the Collector's, or {} without any.
	settings []byte
	// generation counts the changes of what a stream opens with: the collector's version, capabilities and settings.
	generation int
	// state is the state of the stream, and bookmark when the stream last sent a bookmark.
	state    records.Stream
	bookmark time.Time
	// opened is the context of the cluster that the stream last opened with; nil until it opens.
	opened *collectorv1alpha2.Context
}

func newWorker(r *Runtime, name string, role collector.Role, s Store) *worker {
	// The subject of records.Heartbeat's record.
	subject := collector.Ref{Group: configv1alpha1.GroupVersion.Group, Kind: "Collector", Name: name}
	return &worker{runtime: r, name: name, role: role, store: s, heartbeat: s.Name(name, evidence.TypeCollector, subject),
		wake: make(chan struct{}, 1), tick: make(chan struct{}, 1)}
}

// set takes the Collector c and what it declared, d, and wakes the worker when what it writes changed. A change of the
// collector's version, capabilities or settings starts a new generation of its stream.
func (w *worker) set(c *configv1alpha1.Collector, d *records.Declared) {
	settings := []byte("{}")
	if c.Spec.Settings != nil && len(c.Spec.Settings.Raw) > 0 {
		settings = c.Spec.Settings.Raw
	}
	declared := *d
	declared.Feeds = slices.Clone(d.Feeds) // a feed change updates the worker's own
	w.mu.Lock()
	defer w.mu.Unlock()
	restart := w.c == nil || declared.Version != w.declared.Version || !bytes.Equal(settings, w.settings) ||
		!reflect.DeepEqual(declared.Capabilities, w.declared.Capabilities)
	changed := restart || !reflect.DeepEqual(records.DeclarationOf(c, &declared, records.Stream{}),
		records.DeclarationOf(w.c, &w.declared, records.Stream{}))
	w.c, w.declared, w.settings = c.DeepCopy(), declared, settings
	if restart {
		w.generation++
	}
	if changed {
		signal(w.wake)
	}
}

// run keeps the collector's stream open while it watches, and writes its heartbeat at once, at each change and at each
// renewal, until ctx ends. Its stream has stopped when it returns. A collector that doesn't watch, from the worker's
// start or since a change, keeps none of the records that its streams wrote before: under its heartbeat, which the
// worker renews, they would stay current.
func (w *worker) run(ctx context.Context) {
	defer close(w.done)
	ctx = logf.IntoContext(ctx, logf.FromContext(ctx).WithValues("collector", w.name, "role", roles[w.role]))
	var s *stream
	defer func() { s.stop() }()
	var renewed time.Time // when the worker last renewed the heartbeat
	var digest string     // of the heartbeat that the store holds, as far as the worker knows
	renewing := false
	dropping := false // the records of the collector's earlier streams wait to be deleted
	for {
		if s = w.keepStream(ctx, s, renewing); s != nil {
			// A stream runs, whose initial events delete what it leaves out: a drop would delete what it writes.
			dropping = false
		} else if w.setState(stateNone) || dropping {
			dropping = !w.dropStreamed(ctx)
		}
		renewed, digest = w.beat(ctx, renewed, digest)
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
			renewing = false
		case <-w.tick:
			renewing = true
		}
	}
}

// keepStream returns the stream that runs: s, or a new one where s runs with an older generation, or, at a renewal,
// with another context than the cluster's; none while the collector doesn't watch.
func (w *worker) keepStream(ctx context.Context, s *stream, renewing bool) *stream {
	w.mu.Lock()
	watches, generation := w.declared.Capabilities.Watches, w.generation
	w.mu.Unlock()
	if !watches {
		s.stop()
		return nil
	}
	if s != nil && s.generation == generation && (!renewing || !w.contextChanged(ctx)) {
		return s
	}
	s.stop()
	w.setState(stateStarting)
	return w.startStream(ctx, generation)
}

// contextChanged says whether the context of the cluster differs from the one that the stream last opened with. A
// context that can't be read changes nothing.
func (w *worker) contextChanged(ctx context.Context) bool {
	cluster, err := w.runtime.opts.Context(ctx)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Could not read the context of the cluster again")
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.opened != nil && !proto.Equal(cluster, w.opened)
}

// beat writes the collector's heartbeat, and returns when the worker last renewed it and the digest that the store
// holds. A renewal gives the heartbeat the time now: while the collector doesn't watch, or while its stream is Live
// with a bookmark at most bookmarkAge old. Otherwise the heartbeat keeps the time of its last renewal, and goes stale
// on the hub after the collector's grace; a worker that hasn't renewed it yet writes nothing.
func (w *worker) beat(ctx context.Context, renewed time.Time, digest string) (time.Time, string) {
	now := w.runtime.opts.Clock.Now()
	w.mu.Lock()
	declaration := records.DeclarationOf(w.c, &w.declared, w.state)
	renew := w.state.State == stateNone || (w.state.State == stateLive && !now.After(w.bookmark.Add(bookmarkAge)))
	w.mu.Unlock()
	at := renewed
	if renew {
		at = now
	}
	if at.IsZero() {
		return renewed, digest
	}
	r, err := records.Heartbeat(w.name, declaration, at)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Could not make the collector's heartbeat")
		return renewed, digest
	}
	_, written, err := w.store.Put(ctx, w.name, r, digest, nil)
	if err != nil {
		if !notServed(err) {
			logf.FromContext(ctx).Error(err, "Could not write the collector's heartbeat, trying again at the next renewal")
		}
		return renewed, digest
	}
	return at, written
}

// dropStreamed deletes the collector's records in the store but its heartbeat, which are those that its streams wrote,
// since a store's Held leaves out its answers, and says whether it got through. A store whose API the cluster doesn't
// serve holds none.
func (w *worker) dropStreamed(ctx context.Context) bool {
	held, err := w.store.Held(ctx, w.name)
	if notServed(err) {
		return true
	}
	if err == nil {
		delete(held, w.heartbeat)
		for name := range held {
			if err = w.store.Delete(ctx, name); err != nil {
				break
			}
		}
	}
	if err != nil {
		logf.FromContext(ctx).Error(err, "Could not delete the records of the collector's streams, which it no longer "+
			"has, trying again at the next renewal")
		return false
	}
	return true
}

// setState sets the state of the stream, since now when it changes, and says whether it changed.
func (w *worker) setState(state string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.State == state {
		return false
	}
	w.state = records.Stream{State: state, Since: w.runtime.opts.Clock.Now()}
	return true
}

// enter sets the state of the stream from its goroutine, and wakes the worker when it changes, so that the heartbeat
// says it.
func (w *worker) enter(state string) {
	if w.setState(state) {
		signal(w.wake)
	}
}

// stop stops the worker, if it runs.
func (w *worker) stop() {
	if w.cancel != nil {
		w.cancel()
	}
}

// wait waits until the worker stopped, if it ran, or until ctx ends.
func (w *worker) wait(ctx context.Context) error {
	if w.done == nil {
		return nil
	}
	select {
	case <-w.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// signal wakes whoever waits on ch, unless a wake waits already.
func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
