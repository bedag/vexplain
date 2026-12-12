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

// Package streams writes the collectors' streams into the API servers. For each Collector that is Ready, and each role
// that it takes and that the manager runs, it reads the collector's Watch, checks the records, and writes them into
// the role's API server: the cluster's spoke API server for the spoke role, the hub API server for the hub role. Beside
// them it renews each role's stream while the stream is well, and reports its state and its last renewal, which the
// deployer writes into the Collector's status: the hub counts the collector's records stale once that renewal is older
// than the collector's grace.
package streams

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/clock"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	// renewal is how often the workers renew their streams, and read the context of the cluster again.
	renewal = time.Minute
	// bookmarkAge is how old the last bookmark of a Live stream may be at a renewal: two of the intervals at which a
	// live stream sends one.
	bookmarkAge = 2 * collector.BookmarkInterval
	// firstRetry is how long a broken stream waits before it opens again, twice as long after each break that
	// follows, and lastRetry at most.
	firstRetry = time.Second
	lastRetry  = time.Minute
	// pendingEvents is how many of the runtime's requests to reconcile a Collector wait for the deployer. One more is
	// dropped: the deployer's resync writes the report all the same.
	pendingEvents = 64
)

// roles are the roles of the collector API by the names of the Collector resource, which name the stores.
var roles = map[collector.Role]configv1alpha1.CollectorRole{
	collector.RoleSpoke: configv1alpha1.CollectorRoleSpoke,
	collector.RoleHub:   configv1alpha1.CollectorRoleHub,
}

// Watcher opens a collector's stream, as collectorclient.Pool does.
type Watcher interface {
	Watch(ctx context.Context, name string, req *collectorv1alpha2.WatchRequest) (
		grpc.ServerStreamingClient[collectorv1alpha2.WatchResponse], error)
}

// Options are what a Runtime reads and writes through.
type Options struct {
	Pool   Watcher
	Stores map[configv1alpha1.CollectorRole]Store // a role without a store runs nothing
	// Context builds what each stream tells the collector about the cluster, as collectorclient.ClusterContext does.
	Context func(context.Context) (*collectorv1alpha2.Context, error)
	// Feeds hears of each feed change of a stream, from the stream's goroutine; nil: nothing does. The hub's
	// operations ask again what the change concerns.
	Feeds func(source string, feed collector.Feed, subjects []collector.Ref)
	Clock clock.WithTicker // nil: the real clock
}

// Runtime runs the streams of the collectors. It is a config.CollectorRuntime: the deployer tells it of each Collector
// after each reconcile, writes what it refused and what it reports of each stream into the Collector's status, and
// lets a deleted Collector go once it forgot it.
//
// For each Collector that Sync finds Ready, and each role that the collector takes and that has a store, a worker
// keeps the collector's stream open while the collector watches, and reports the role's stream:
//   - the stream writes the records of the collector's Watch, each once it passed RecordOf and the collector's
//     Checker, and refuses the others, which it counts by type. A record that it refuses deletes the store's record of
//     its type and subject, so that the subject reads as missing. The end of the initial events deletes the records of
//     the collector that the store held when the stream opened and that the stream left out, but the answers of the
//     collector's operations, which are theirs. A stream that ends, or fails, is Down, and opens again after a second,
//     twice as long after each break that follows, a minute at most, and a second again after a stream that got Live.
//     A collector that doesn't watch, from the worker's start or since its declaration changed, keeps none of the
//     records that its streams wrote.
//   - the report, the state of the stream and the time of its last renewal, which Streams gives the deployer, is made
//     at once, at each change of the stream's state, and at each renewal, every minute. It is renewed, with the time
//     now, while the collector doesn't watch and none of its streams' records wait to be deleted, or while its stream
//     is Live with a bookmark at most a minute old; otherwise it keeps the time of its last renewal, so that it goes
//     stale on the hub after the collector's grace. The worker writes nothing of it into the store.
//
// A change of the collector's version, capabilities or settings, or of the context of the cluster, which the runtime
// reads at each renewal, opens a new stream. The runtime runs on the leader only: two would write every record twice.
type Runtime struct {
	opts Options
	// events carries the requests to reconcile a Collector whose report changed.
	events chan event.GenericEvent

	// mu guards ctx and workers.
	mu sync.Mutex
	// ctx is Start's while it runs, under which the workers run; nil before and after.
	ctx     context.Context
	workers map[workerKey]*worker
	// refusals are what the streams refused since the manager started.
	refusals Refusals
	// running counts the workers that run.
	running sync.WaitGroup
}

// workerKey is a role of a collector, which one worker runs.
type workerKey struct {
	collector string
	role      collector.Role
}

// New returns a runtime that streams through opts.
func New(opts Options) *Runtime {
	if opts.Clock == nil {
		opts.Clock = clock.RealClock{}
	}
	return &Runtime{opts: opts, workers: map[workerKey]*worker{}, events: make(chan event.GenericEvent, pendingEvents)}
}

// NeedLeaderElection says that the runtime runs on the leader only: two would write every record twice.
func (r *Runtime) NeedLeaderElection() bool { return true }

// Start runs the workers until ctx ends, and returns nil once they stopped. It tells each worker when a renewal is
// due.
func (r *Runtime) Start(ctx context.Context) error {
	ctx = logf.IntoContext(ctx, logf.FromContext(ctx).WithName("collector-streams"))
	ticker := r.opts.Clock.NewTicker(renewal)
	defer ticker.Stop()
	r.mu.Lock()
	r.ctx = ctx
	for _, w := range r.workers {
		r.launch(w)
	}
	r.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			r.mu.Lock()
			r.ctx = nil
			r.mu.Unlock()
			r.running.Wait()
			return nil
		case <-ticker.C():
			r.mu.Lock()
			for _, w := range r.workers {
				signal(w.tick)
			}
			r.mu.Unlock()
		}
	}
}

// launch runs w while Start runs; Start launches it otherwise. Callers hold mu.
func (r *Runtime) launch(w *worker) {
	if r.ctx == nil {
		return
	}
	ctx, cancel := context.WithCancel(r.ctx)
	w.cancel, w.done = cancel, make(chan struct{})
	r.running.Go(func() { w.run(ctx) })
}

// Sync runs a worker for the role that spec.role of the Collector c names, if d declares it and it has a store, while
// d, what it declared, says that it is Ready, and stops its other workers: all of them for a nil d. A worker that runs
// takes c and d.
func (r *Runtime) Sync(c *configv1alpha1.Collector, d *records.Declared) {
	stores := map[collector.Role]Store{}
	if d != nil {
		for _, role := range d.Capabilities.Roles {
			if roles[role] != c.Role() {
				continue
			}
			if s := r.opts.Stores[roles[role]]; s != nil {
				stores[role] = s
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, w := range r.workers {
		if key.collector == c.Name && stores[key.role] == nil {
			w.stop()
			delete(r.workers, key)
		}
	}
	for role, s := range stores {
		key := workerKey{collector: c.Name, role: role}
		w, ok := r.workers[key]
		if !ok {
			w = newWorker(r, c.Name, role, s)
			r.workers[key] = w
		}
		w.set(c, d)
		if !ok {
			r.launch(w)
		}
	}
}

// Forget stops the collector's workers and waits for them, deletes every record of the collector that each store
// holds, and forgets what the runtime refused of it. Its answers are left to the operations that wrote them, as
// Store.Held says. A store whose API the cluster doesn't serve holds nothing.
func (r *Runtime) Forget(ctx context.Context, name string) error {
	r.mu.Lock()
	var stopped []*worker
	for key, w := range r.workers {
		if key.collector == name {
			w.stop()
			stopped = append(stopped, w)
			delete(r.workers, key)
		}
	}
	r.mu.Unlock()
	for _, w := range stopped {
		if err := w.wait(ctx); err != nil {
			return err
		}
	}
	r.refusals.Forget(name)
	for role, s := range r.opts.Stores {
		held, err := s.Held(ctx, name)
		if notServed(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("list the records of collector %s in the store of the %s role: %w", name, role, err)
		}
		for record := range held {
			if err := s.Delete(ctx, record); err != nil {
				return fmt.Errorf("delete the record %s of collector %s: %w", record, name, err)
			}
		}
	}
	return nil
}

// notServed says whether err says that the cluster serves no API of the store, as where no API server of vexplain is
// registered. A discovery that failed, as of an API server that restarts, isn't that.
func notServed(err error) bool {
	return meta.IsNoMatchError(err) && !errors.As(err, new(*apiutil.ErrResourceDiscoveryFailed))
}

// Events asks the deployer to reconcile each Collector whose report of a stream changed, at a renewal or a change of the
// stream's state, so that its status says it at once: at the deployer's resync alone, the hub could see a renewal late
// enough to leave a short grace little headroom. The report is made before the request.
func (r *Runtime) Events() <-chan event.GenericEvent { return r.events }

// ask asks the deployer to reconcile the Collector of the name, and never waits for it: a request that finds the
// channel full is dropped, since the deployer's resync writes the report all the same.
func (r *Runtime) ask(name string) {
	select {
	case r.events <- event.GenericEvent{Object: &configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: name}}}:
	default:
	}
}

// Refused lists by type what the runtime refused of the collector's records since the manager started, each with a
// count of one or more.
func (r *Runtime) Refused(name string) []configv1alpha1.RefusedType { return r.refusals.List(name) }

// Streams reports the collector's streams, one for each role whose worker has renewed it at least once, sorted by role:
// its state, since when, and when the worker last renewed it. A role without a worker, as of a collector that isn't
// Ready, reports none.
func (r *Runtime) Streams(name string) []configv1alpha1.CollectorStream {
	r.mu.Lock()
	defer r.mu.Unlock()
	var reported []configv1alpha1.CollectorStream
	for role := range roles {
		if w := r.workers[workerKey{collector: name, role: role}]; w != nil {
			w.mu.Lock()
			if w.report != nil {
				reported = append(reported, *w.report)
			}
			w.mu.Unlock()
		}
	}
	slices.SortFunc(reported, func(a, b configv1alpha1.CollectorStream) int { return cmp.Compare(a.Role, b.Role) })
	return reported
}
