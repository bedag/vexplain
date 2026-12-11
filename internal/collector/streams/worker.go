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
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

// The states of a collector's stream, as the Collector's status says them.
const (
	stateNone     = "None"     // the collector doesn't watch
	stateStarting = "Starting" // a stream opens, and hasn't ended its initial events
	stateLive     = "Live"     // the stream ended its initial events
	stateDown     = "Down"     // the stream broke, and opens again
)

// worker runs one role of a collector: it keeps the collector's stream open while the collector watches, and reports
// the role's stream, which the deployer writes into the Collector's status.
type worker struct {
	runtime *Runtime
	name    string // the collector's, which is the source of its records
	role    collector.Role
	store   Store

	// cancel stops the worker, and done closes once it stopped; launch sets both.
	cancel context.CancelFunc
	done   chan struct{}
	// wake says that what the stream opens with, or its state, changed. tick says that a renewal is due.
	wake, tick chan struct{}

	// mu guards what follows.
	mu sync.Mutex
	// declared is what the collector declared.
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
	// report is the role's stream as the worker's last beat left it, with the time of its last renewal; nil until the
	// worker first renews it.
	report *configv1alpha1.CollectorStream
}

func newWorker(r *Runtime, name string, role collector.Role, s Store) *worker {
	return &worker{runtime: r, name: name, role: role, store: s,
		wake: make(chan struct{}, 1), tick: make(chan struct{}, 1)}
}

// set takes the Collector c and what it declared, d. The first, and a change of the collector's version, capabilities
// or settings, start a new generation of its stream, and wake the worker.
func (w *worker) set(c *configv1alpha1.Collector, d *records.Declared) {
	settings := []byte("{}")
	if c.Spec.Settings != nil && len(c.Spec.Settings.Raw) > 0 {
		settings = c.Spec.Settings.Raw
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	restart := w.generation == 0 || d.Version != w.declared.Version || !bytes.Equal(settings, w.settings) ||
		!reflect.DeepEqual(d.Capabilities, w.declared.Capabilities)
	w.declared, w.settings = *d, settings
	if restart {
		w.generation++
		signal(w.wake)
	}
}

// run keeps the collector's stream open while it watches, and beats at once, at each change and at each renewal, until
// ctx ends. Its stream has stopped when it returns. A collector that doesn't watch, from the worker's start or since a
// change, keeps none of the records that its streams wrote before: under its renewals, they would stay current. So
// nothing renews it until they are deleted.
func (w *worker) run(ctx context.Context) {
	defer close(w.done)
	ctx = logf.IntoContext(ctx, logf.FromContext(ctx).WithValues("collector", w.name, "role", roles[w.role]))
	var s *stream
	defer func() { s.stop() }()
	renewing := false
	dropping := false // the records of the collector's earlier streams wait to be deleted
	for {
		if s = w.keepStream(ctx, s, renewing); s != nil {
			// A stream runs, whose initial events delete what it leaves out: a drop would delete what it writes.
			dropping = false
		} else if w.setState(stateNone) || dropping {
			dropping = !w.dropStreamed(ctx)
		}
		w.beat(!dropping)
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

// beat reports the role's stream as it is now. When renew allows it, a renewal gives the report the time now: while the
// collector doesn't watch, or while its stream is Live with a bookmark at most bookmarkAge old. Otherwise the report
// keeps the time of its last renewal, and goes stale on the hub after the collector's grace; a worker that hasn't
// renewed it yet reports nothing. A report that changed asks the deployer to write it.
func (w *worker) beat(renew bool) {
	now := w.runtime.opts.Clock.Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	var at time.Time
	if w.report != nil {
		at = w.report.RenewTime.Time
	}
	if renew && (w.state.State == stateNone || (w.state.State == stateLive && !now.After(w.bookmark.Add(bookmarkAge)))) {
		at = now
	}
	if at.IsZero() {
		return
	}
	report := &configv1alpha1.CollectorStream{Role: roles[w.role],
		State: configv1alpha1.CollectorStreamState(w.state.State), Since: metav1.NewTime(w.state.Since),
		RenewTime: metav1.NewTime(at)}
	changed := w.report == nil || !equality.Semantic.DeepEqual(*w.report, *report)
	w.report = report
	if changed {
		w.runtime.ask(w.name)
	}
}

// dropStreamed deletes the collector's records in the store, which are those that its streams wrote, since a store's
// Held leaves out its answers, and says whether it got through. A store whose API the cluster doesn't serve holds none.
func (w *worker) dropStreamed(ctx context.Context) bool {
	held, err := w.store.Held(ctx, w.name)
	if notServed(err) {
		return true
	}
	if err == nil {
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

// enter sets the state of the stream from its goroutine, and wakes the worker when it changes, so that its report says
// it.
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
