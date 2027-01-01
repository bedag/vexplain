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

package operations

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/utils/clock"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/collector/streams"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	// defaultConcurrency is how many asks a collector gets at once, unless its Collector's maxConcurrentOperations says.
	defaultConcurrency = 4
	// loadPoll is how often the runtime looks whether the hub has loaded its records, before which it asks nothing.
	loadPoll = time.Second
	// maxFailureLength is the most characters of a status's message that the runtime keeps of a failure.
	maxFailureLength = 1024
)

// The operations read each Collector's settings and maxConcurrentOperations from the manager's cache.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=collectors,verbs=get;list;watch

// Invoker asks a collector's operation, as collectorclient.Pool does.
type Invoker interface {
	Invoke(ctx context.Context, name string, req *collectorv1beta1.InvokeRequest) (
		grpc.ServerStreamingClient[collectorv1beta1.InvokeResponse], error)
}

// Options are what a Runtime reads and writes through.
type Options struct {
	Pool       Invoker
	Catalog    *catalog.Catalog
	Bodies     engine.Bodies // reads inputs whole
	Store      streams.Store // the hub store, which keeps the answers
	Collectors client.Reader // each Collector's settings and maxConcurrentOperations, from the manager's cache
	// Context builds what each ask tells the collector about the cluster, as collectorclient.ClusterContext does.
	Context func(context.Context) (*collectorv1beta1.Context, error)
	// Readers are the runs that read a type about a subject, the engine's, and Queue queues runs, the Hub's: a why that
	// changes queues the runs that read the type about the subject.
	Readers func(evidenceType string, about playbook.Ref) []engine.Key
	Queue   func(keys []engine.Key)
	Clock   clock.WithTicker // nil: the real clock
}

// Runtime asks the collectors' operations on the hub. It is a config.CollectorRuntime: the deployer tells it of each
// Collector after each reconcile, lists what it refused in the Collector's status, and lets a deleted Collector go once
// it forgot it.
//
// It asks once the hub has loaded its records, so that an answer that the hub holds isn't asked again, and only a
// Collector that is Ready, about one subject at a time:
//   - an operation of every subject about each subject of its kind that a stream record is about, one that is no answer,
//     of a type that no operation of its source produces, while it has no whole answer about it: a record of the
//     collector of a type that the operation produces, with each other record of its answer;
//   - the operation that answers a type for a subject's kind about the subject that Ask names, while the runtime holds
//     no fresh record of the type about it from the operation's collector;
//   - an operation on request about a subject of which the runtime holds a fresh part of an answer, as after someone
//     deleted a record of it.
//
// Either way an ask waits until the subject has a fresh record of each type that the operation consumes, which it
// sends as the inputs, read whole, with their sources and clusters. A call has the operation's timeout as its deadline,
// and a collector gets at most as many at once as its Collector's maxConcurrentOperations says, 4 when it says
// nothing: RESOURCE_EXHAUSTED halves that, to one at least, and each answer raises it by one again. An answer counts
// once its stream ended without an error, and is written whole or not at all, in place of the collector's records of
// the operation's types about the subject, stamped with records.AnnotationInputs, records.AnnotationFeeds,
// records.AnnotationFeedsBuilt and records.AnnotationAnswer. A failure, a status other than OK, a stream that broke or
// a refused record, stores nothing, and the ask is asked again after a minute, twice as long after each failure that
// follows, an hour at most.
//
// It keeps the answers current, as upkeep.go says: it asks an answer again before it reaches its maximum age, when an
// input or a feed changes, and when either changed while it couldn't hear of it, after a start or while the
// collector's stream was out of reach or missed a change, and deletes the answers that nothing needs.
//
// It holds the envelope of each record of the hub, as Observe hands them on from the Hub's index, with what it writes
// itself, and the whys that it told, whose changes queue the runs that read them; Beat hands on the renewals of the
// collectors' streams, as the Hub takes their heartbeats into the catalog. It runs on the leader only: two would ask
// each operation twice.
//
// shortcut: it keeps the envelopes of the hub's records beside the engine's index, which holds them too; share the
// index when the hub holds hundreds of thousands of records.
type Runtime struct {
	opts Options
	// wakes tells the upkeep that something changed that can move when it is next due.
	wakes chan struct{}

	// mu guards what follows.
	mu sync.Mutex
	// ctx is Start's once the hub has loaded its records, under which the asks run; nil before and after.
	ctx        context.Context
	collectors map[string]*collectorState
	asks       map[askKey]*ask
	// records are the envelopes of the hub's records, by name, without their resources; bySubject holds their names by
	// their subjects.
	records   map[string]playbook.Record
	bySubject map[playbook.Ref]map[string]bool
	// told are the whys that the runtime last said, by subject and type.
	told map[playbook.Ref]map[string]string
	// started is when Start began, in whole seconds as a renewal's time; beats are when each collector's stream on the
	// hub was last renewed, by the collector's name; and unchecked are the collectors whose answers the runtime is to
	// compare with what they would be asked with now, once the collector's stream on the hub was renewed at or after the
	// time held: after the start, and whenever its stream may have missed a change.
	started   time.Time
	beats     map[string]time.Time
	unchecked map[string]time.Time
	// unstreamed holds since when each subject that an answer of an operation of every subject is about has had no
	// stream record.
	unstreamed map[playbook.Ref]time.Time
	// refusals are what the asks refused since the manager started.
	refusals streams.Refusals
	// running counts the goroutines of the asks.
	running sync.WaitGroup
}

// collectorState is what the runtime knows of a collector.
type collectorState struct {
	ready    bool                     // the deployer last found it Ready
	produces []collector.EvidenceType // what it declared, which checker checks
	checker  *collector.Checker
	// limit is how many asks it gets at once, 0 before the first; running counts those that run, and freed closes
	// whenever one ends.
	limit, running int
	freed          chan struct{}
	// grace is how long its heartbeat stays fresh after a renewal, as it declares it; 0 before the deployer's first
	// report. known are its feeds, by name, as the deployer last reported them or Feed heard them since while the
	// runtime ran; nil before the first report. Their times stamp the answers: the catalog learns of a new feed only
	// with the next heartbeat, after Feed has asked again.
	grace time.Duration
	known map[string]collector.Feed
}

// New returns a runtime that asks through opts.
func New(opts Options) *Runtime {
	if opts.Clock == nil {
		opts.Clock = clock.RealClock{}
	}
	return &Runtime{opts: opts, wakes: make(chan struct{}, 1), collectors: map[string]*collectorState{},
		asks: map[askKey]*ask{}, records: map[string]playbook.Record{}, bySubject: map[playbook.Ref]map[string]bool{},
		told: map[playbook.Ref]map[string]string{}, beats: map[string]time.Time{}, unchecked: map[string]time.Time{},
		unstreamed: map[playbook.Ref]time.Time{}}
}

// NeedLeaderElection says that the runtime runs on the leader only: two would ask each operation twice.
func (r *Runtime) NeedLeaderElection() bool { return true }

// Start waits until the hub has loaded its records, asks what is wanted, and runs the asks and keeps the answers
// current until ctx ends. It returns nil once the asks stopped.
func (r *Runtime) Start(ctx context.Context) error {
	ctx = logf.IntoContext(ctx, logf.FromContext(ctx).WithName("collector-operations"))
	r.mu.Lock()
	r.started = r.opts.Clock.Now().Truncate(time.Second)
	r.mu.Unlock()
	if !r.loaded(ctx) {
		return nil
	}
	r.mu.Lock()
	r.ctx = ctx
	for _, rec := range r.records {
		if isAnswer(rec) {
			r.compareAfter(rec.Source, r.started)
		}
	}
	r.mu.Unlock()
	r.considerAll()
	r.keepUp(ctx)
	r.mu.Lock()
	r.ctx = nil
	r.mu.Unlock()
	r.running.Wait()
	return nil
}

// loaded waits until the catalog is synced, which the Hub marks once its index holds every record of the hub, and so
// the runtime too; false when ctx ends first.
func (r *Runtime) loaded(ctx context.Context) bool {
	if r.opts.Catalog.Synced() {
		return true
	}
	ticker := r.opts.Clock.NewTicker(loadPoll)
	defer ticker.Stop()
	for !r.opts.Catalog.Synced() {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C():
		}
	}
	return true
}

// Sync takes the Collector c as the deployer left it: while d, what it declared, says that it is Ready, it is asked
// what it is wanted for, and its answers are checked against d, and compared again when d reports other feeds; while d
// is nil, its asks stop. A Collector of another role than Hub is never asked, since the hub's manager doesn't run it,
// and the asks of a Hub-role Collector of its name that the runtime still holds, one deleted and made anew, stop.
func (r *Runtime) Sync(c *configv1alpha1.Collector, d *records.Declared) {
	r.mu.Lock()
	st := r.collectors[c.Name]
	if c.Role() != configv1alpha1.CollectorRoleHub {
		d = nil
		if st == nil {
			r.mu.Unlock()
			return
		}
	}
	if st == nil {
		st = &collectorState{freed: make(chan struct{})}
		r.collectors[c.Name] = st
	}
	wasReady := st.ready
	st.ready = d != nil
	if d != nil && (!wasReady || !reflect.DeepEqual(st.produces, d.Capabilities.Produces)) {
		// The deployer finds a collector Ready once its declaration checked, whose schemas compiled as they do here.
		checker, err := collector.NewChecker(d.Capabilities.Produces)
		st.ready = err == nil
		st.checker, st.produces = checker, slices.Clone(d.Capabilities.Produces)
	}
	if d != nil {
		r.reported(c, st, d)
	}
	if !st.ready {
		r.stopAsks(c.Name)
	}
	ready := st.ready
	r.mu.Unlock()
	if ready && !wasReady {
		r.considerAll()
	}
}

// Forget stops the collector's asks and waits for them, forgets what it refused, and deletes its answers: its records
// in the hub that carry records.AnnotationInputs, which the streams runtime leaves to the operations. It finds them
// among the envelopes that it holds, so it waits until the hub has loaded its records. A store whose API the cluster
// doesn't serve holds none.
func (r *Runtime) Forget(ctx context.Context, name string) error {
	r.mu.Lock()
	stopped := r.stopAsks(name)
	for k := range r.asks {
		if k.collector == name {
			delete(r.asks, k)
		}
	}
	delete(r.collectors, name)
	delete(r.unchecked, name)
	delete(r.beats, name)
	r.mu.Unlock()
	r.refusals.Forget(name)
	for _, done := range stopped {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if !r.opts.Catalog.Synced() {
		// A cluster that serves no hub API holds no answer, and its hub never loads: the store's listing says so.
		if _, err := r.opts.Store.Held(ctx, name); notServed(err) {
			return nil
		}
		return fmt.Errorf("the hub hasn't loaded its records yet, among them the answers of collector %s", name)
	}
	for _, answer := range r.answersOf(name) {
		if err := r.opts.Store.Delete(ctx, answer); err != nil && !notServed(err) {
			return fmt.Errorf("delete the answer %s of collector %s: %w", answer, name, err)
		}
	}
	r.retellAll()
	return nil
}

// stopAsks cancels the collector's asks, and returns what closes once each stopped. r.mu is held.
func (r *Runtime) stopAsks(name string) []chan struct{} {
	var stopped []chan struct{}
	for k, a := range r.asks {
		if k.collector == name && a.cancel != nil {
			a.cancel()
			stopped = append(stopped, a.done)
		}
	}
	return stopped
}

// answersOf returns the names of the collector's answers among the records that the runtime holds.
func (r *Runtime) answersOf(name string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var answers []string
	for n, rec := range r.records {
		if _, stamped := rec.Annotations[records.AnnotationInputs]; stamped && rec.Source == name && rec.Cluster == "" {
			answers = append(answers, n)
		}
	}
	return answers
}

// notServed says whether err says that the cluster serves no API of the store, as where no hub API server is
// registered. A discovery that failed, as of an API server that restarts, isn't that.
func notServed(err error) bool {
	return meta.IsNoMatchError(err) && !errors.As(err, new(*apiutil.ErrResourceDiscoveryFailed))
}

// Observe takes a change of the Hub's index: the envelope rec of the record name, or nil once it went. The record's
// subjects are considered again, before and after the change.
func (r *Runtime) Observe(name string, rec *playbook.Record) {
	r.mu.Lock()
	var subjects []playbook.Ref
	old, held := r.records[name]
	if held {
		subjects = append(subjects, old.Subject)
	}
	if held && (rec == nil || rec.Subject != old.Subject) {
		r.drop(name)
	}
	if rec != nil {
		r.hold(*rec)
		subjects = append(subjects, rec.Subject)
	}
	r.mu.Unlock()
	r.consider(subjects...)
}

// Beat takes a renewal at at of the stream of the collector source from cluster, "" for the hub's own, once the Hub's
// catalog holds it. A renewal can change the catalog, so every subject is considered again.
func (r *Runtime) Beat(source, cluster string, at time.Time) {
	if cluster == "" {
		r.mu.Lock()
		r.beat(source, at)
		r.mu.Unlock()
	}
	r.considerAll()
}

// hold holds the envelope rec in place of any of its name, which is about the same subject, without its resources,
// which the runtime doesn't read, forgets what it told of its type about its subject, which a run reads now, and takes
// note of the change. r.mu is held.
func (r *Runtime) hold(rec playbook.Record) {
	before, held := r.records[rec.Name]
	r.records[rec.Name] = playbook.Record{Name: rec.Name, Source: rec.Source, Type: rec.Type, Cluster: rec.Cluster,
		Time: rec.Time, Subject: rec.Subject, Annotations: maps.Clone(rec.Annotations)}
	if r.bySubject[rec.Subject] == nil {
		r.bySubject[rec.Subject] = map[string]bool{}
	}
	r.bySubject[rec.Subject][rec.Name] = true
	delete(r.told[rec.Subject], rec.Type)
	r.noteHeld(before, held, rec)
}

// drop drops the envelope of name, if held, an input that went. With its subject's last record, what the runtime told
// about the subject goes, and since when it has had no stream record, and the asks about it that neither run nor were
// requested, with how they failed. r.mu is held.
func (r *Runtime) drop(name string) {
	rec, held := r.records[name]
	if !held {
		return
	}
	r.inputChanged(rec.Type, rec.Subject)
	subject := rec.Subject
	delete(r.records, name)
	delete(r.bySubject[subject], name)
	if len(r.bySubject[subject]) > 0 {
		return
	}
	delete(r.bySubject, subject)
	delete(r.told, subject)
	delete(r.unstreamed, subject)
	for k, a := range r.asks {
		if k.subject == subject && a.cancel == nil && a.requested == "" {
			delete(r.asks, k)
		}
	}
}

// Refused lists by type what the runtime refused of the collector's answers since the manager started, each with a
// count of one or more.
func (r *Runtime) Refused(name string) []configv1alpha1.RefusedType { return r.refusals.List(name) }

// Streams reports none: the runtime asks the collector's operations, and runs none of its streams.
func (r *Runtime) Streams(string) []configv1alpha1.CollectorStream { return nil }

// Events asks for no reconcile, since the runtime reports no stream.
func (r *Runtime) Events() <-chan event.GenericEvent { return nil }

// acquire waits until the collector has a slot free, among own at most, and takes it; false when ctx ends first, or
// the collector is forgotten.
func (r *Runtime) acquire(ctx context.Context, name string, own int) bool {
	for {
		r.mu.Lock()
		c := r.collectors[name]
		if c == nil {
			r.mu.Unlock()
			return false
		}
		if c.limit == 0 || c.limit > own {
			c.limit = own
		}
		if c.running < c.limit {
			c.running++
			r.mu.Unlock()
			return true
		}
		freed := c.freed
		r.mu.Unlock()
		select {
		case <-freed:
		case <-ctx.Done():
			return false
		}
	}
}

// release frees a slot of the collector: an answer raises how many asks it gets at once by one, up to own, and
// RESOURCE_EXHAUSTED halves it, to one at least.
func (r *Runtime) release(name string, own int, answered, exhausted bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.collectors[name]
	if c == nil {
		return
	}
	c.running--
	switch {
	case exhausted:
		c.limit = max(1, c.limit/2)
	case answered:
		c.limit = min(own, c.limit+1)
	}
	close(c.freed)
	c.freed = make(chan struct{})
}
