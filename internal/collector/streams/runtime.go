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
// them it keeps the collector's heartbeat, a record of evidence.TypeCollector that declares what the collector produces
// and whether its stream is live, which the hub reads to count the collector's records stale once it is.
package streams

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/utils/clock"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	// renewal is how often the runtime renews the heartbeats, and reads the context of the cluster again.
	renewal = time.Minute
	// bookmarkAge is how old the last bookmark of a Live stream may be at a renewal: two of the intervals at which a
	// live stream sends one.
	bookmarkAge = 2 * collector.BookmarkInterval
	// firstRetry is how long a broken stream waits before it opens again, twice as long after each break that
	// follows, and lastRetry at most.
	firstRetry = time.Second
	lastRetry  = time.Minute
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

// Runtime runs the streams and the heartbeats of the collectors. It is a config.CollectorRuntime: the deployer tells
// it of each Collector after each reconcile, lists what it refused in the Collector's status, and lets a deleted
// Collector go once it forgot it.
//
// For each Collector that Sync finds Ready, and each role that the collector takes and that has a store, a worker
// keeps the collector's stream open while the collector watches, and its heartbeat in the role's store:
//   - the stream writes the records of the collector's Watch, each once it passed RecordOf and the collector's
//     Checker, and refuses the others, which it counts by type. A record that it refuses deletes the store's record of
//     its type and subject, so that the subject reads as missing. The end of the initial events deletes the records of
//     the collector that the store held when the stream opened and that the stream left out, but the heartbeat and the
//     answers of the collector's operations, which are theirs. A stream that ends, or fails, is Down, and opens again
//     after a second, twice as long after each break that follows, a minute at most, and a second again after a
//     stream that got Live. A collector that doesn't watch, from the worker's start or since its declaration changed,
//     keeps none of the records that its streams wrote.
//   - the heartbeat, records.Heartbeat of the collector's declaration and the state of its stream, is written at once,
//     at each change of either, and at each renewal, every minute. It is renewed, with its time now, while the
//     collector doesn't watch, or while its stream is Live with a bookmark at most a minute old; otherwise it keeps the
//     time of its last renewal, so that it goes stale on the hub after the collector's grace.
//
// A change of the collector's version, capabilities or settings, or of the context of the cluster, which the runtime
// reads at each renewal, opens a new stream. The runtime runs on the leader only: two would write every record twice.
type Runtime struct {
	opts Options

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
	return &Runtime{opts: opts, workers: map[workerKey]*worker{}}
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

// Sync runs a worker for each role that the Collector c takes and that has a store while d, what it declared, says that
// it is Ready, and stops its other workers: all of them for a nil d. A worker that runs takes c and d.
func (r *Runtime) Sync(c *configv1alpha1.Collector, d *records.Declared) {
	stores := map[collector.Role]Store{}
	if d != nil {
		for _, role := range d.Capabilities.Roles {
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
// holds, its heartbeats included, and forgets what the runtime refused of it. Its answers are left to the operations
// that wrote them, as Store.Held says. A store whose API the cluster doesn't serve holds nothing.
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

// Refused lists by type what the runtime refused of the collector's records since the manager started, each with a
// count of one or more.
func (r *Runtime) Refused(name string) []configv1alpha1.RefusedType { return r.refusals.List(name) }
