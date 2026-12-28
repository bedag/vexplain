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
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/klog/v2"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/playbook"
)

// The resources of the hub's store that the rows follow.
var (
	evidence   = schema.GroupResource{Group: fleetv1alpha1.SchemeGroupVersion.Group, Resource: "hubevidences"}
	heartbeats = schema.GroupResource{Group: fleetv1alpha1.SchemeGroupVersion.Group, Resource: "collectorheartbeats"}
)

const (
	batchSize = 64       // the records that one transaction of the file makes
	pageBytes = 32 << 20 // the most bytes of data that a page of the store's lists holds
	reopen    = 10 * time.Second
	pause     = time.Second // after a change of the file that failed, or a fill
)

// errStopped is wait's error once run has ended.
var errStopped = errors.New("the rows have stopped")

// follower keeps the rows' file equal to the hub's store: it follows the store's evidence into the file, and the
// collectors' heartbeats into the declarations.
//
// Its methods may be called by several goroutines at once; run once. Run's goroutine is the reader: it alone takes in
// the store's watches, and only notes the names of the records that changed, so that it never holds a watch up for
// long, and the store never waits for it: a watch that falls behind is closed by the store, and the reader lists
// again. A worker, which run starts, makes the noted records' rows. One mutex guards what both share with wait,
// failed and behind; nobody holds it during a call of the store or the file.
//
// How it knows that it has everything: the store puts each change up to CurrentVersion in the channel of every watch
// that it hasn't closed. So a wait asks the reader, which reads that version, takes in as many events as its channels
// hold then, and looks whether one has closed, which lost a change: then it lists again. Each note takes the next
// number, and the file holds every change whose note has a number up to done.
//
// The fields of a type change with the heartbeats, not with the evidence: the worker brings the file's tables in line
// with the declarations at the start of each change, and makes the rows of every record that was made with other fields
// again, which the file itself names. Those are no notes, so that no other type waits for them; a wait for the type
// itself looks in its snapshot whether its rows are whole.
//
// The indexes come last: once the file holds every note of the store's listing and no record waits to be made again,
// the worker makes the indexes that the tables lack, one in each change, in turns with batches of the records noted
// since. A wait for a type looks in its snapshot whether its indexes are there too.
type follower struct {
	store    store.Store
	open     func(context.Context) (*file, error)
	decl     *declarations
	patience time.Duration // how long wait waits
	grace    time.Duration // how long a list waits before it needs a place in waiting
	reopen   time.Duration // how long it waits to open the file again after it couldn't
	marks    chan chan mark
	breaks   chan struct{} // the file broke, once in a while: the reader stops following it
	waiting  chan struct{} // the places of the lists that wait for longer; nil: none needs one

	mu      sync.Mutex
	changed chan struct{} // closed and replaced whenever what a waiter or the worker waits for changes
	file    *file         // nil while none is open
	gen     uint64        // counts the files opened, so that a mark of one never vouches for the next
	openErr error         // why no file is open: the last open's error, or errStopped; nil while one may open
	closing bool          // the file broke or closes: no change or snapshot begins on it
	full    error         // the last change's error that the file is full; nil once one went through
	listed  bool          // the file was compared with the store, and no watch has closed since
	using   int           // changes and snapshots that run, or are about to begin, on file
	seq     uint64        // the number of the last note
	pending map[string]*entry
	queue   []queued // by number
	taken   []queued // what the worker makes, by number
	heldAll time.Time
	beaten  bool // the heartbeats were listed once, so the declarations are whole and the tables may follow them
	// The file whose tables are those of the declarations' version, as the last change that went through left them, and
	// how many records it holds whose rows were made with other fields.
	alignedFile, alignedDecl uint64
	stale                    int
	// The file and the declarations' version whose tables, as the last change that went through left them, lack no index.
	indexedFile, indexedDecl uint64
	// The number of the last note of the store's last comparison with the file, and whether an index goes before the
	// next batch.
	listedSeq uint64
	indexTurn bool

	// The reader's own.
	asked []chan mark       // the waiters that it answers once it has taken in everything up to the store's version
	beats map[string]uint64 // the heartbeats held in decl, with the version held
}

// entry is a record whose rows wait to be made.
type entry struct {
	since time.Time // when it began to wait: a record that changes again goes on waiting since then
	seq   uint64    // the number of its place in the queue; 0 while it has none
	gone  bool      // the store holds it no more, as its last note said
}

// queued is a record in the queue, by its name, at the number of its note.
type queued struct {
	name string
	seq  uint64
	gone bool // set when the worker takes it
}

// mark is what a waiter waits for: a file to hold every note up to seq.
type mark struct{ gen, seq uint64 }

// newFollower returns a follower of s. open is openFile with its arguments: the follower opens its file itself, every
// 10 seconds again while it can't, and once more after it discarded a broken one.
func newFollower(s store.Store, open func(context.Context) (*file, error), d *declarations) *follower {
	return &follower{store: s, open: open, decl: d, patience: Patience, reopen: reopen,
		marks: make(chan chan mark), breaks: make(chan struct{}, 1), changed: make(chan struct{}),
		pending: map[string]*entry{}, heldAll: time.Now(), beats: map[string]uint64{}}
}

// run follows the store until ctx ends, and then closes the file: roll back every snapshot before.
func (f *follower) run(ctx context.Context) {
	tell(f)
	defer running.CompareAndSwap(f, nil)
	worker := make(chan struct{})
	go func() {
		defer close(worker)
		f.work(ctx)
	}()
	for f.opened(ctx) {
		f.follow(ctx)
		f.mu.Lock()
		discard := f.closing && ctx.Err() == nil
		f.mu.Unlock()
		if discard {
			f.shut(ctx, true)
		}
	}
	<-worker
	f.mu.Lock()
	f.openErr = errStopped
	f.mu.Unlock()
	f.shut(ctx, false)
}

// opened opens the file unless one is open, and tries again every reopen until ctx ends; false: ctx ended.
func (f *follower) opened(ctx context.Context) bool {
	for ctx.Err() == nil {
		f.mu.Lock()
		open := f.file != nil
		f.mu.Unlock()
		if open {
			return true
		}
		fl, err := f.open(ctx)
		f.mu.Lock()
		if err == nil {
			f.file, f.openErr, f.closing, f.full, f.listed, f.stale = fl, nil, false, nil, false, 0
			f.gen++
			select {
			case <-f.breaks: // of the file before
			default:
			}
		} else {
			f.openErr = err
		}
		f.signal()
		f.mu.Unlock()
		if err == nil {
			return true
		}
		klog.FromContext(ctx).Error(err, "Can't open the rows' file")
		sleep(ctx, f.reopen)
	}
	return false
}

// shut closes the file, or discards it, once no change and no snapshot uses it, or once ctx ends.
func (f *follower) shut(ctx context.Context, discard bool) {
	f.mu.Lock()
	fl := f.file
	if fl == nil {
		f.mu.Unlock()
		return
	}
	f.update(time.Now())
	f.closing, f.listed = true, false
	f.signal()
	f.mu.Unlock()
	// The file's last connection deletes its log by the file's path, so the file goes before another takes the path.
	// A snapshot that is never rolled back would hold it for ever: once ctx ends, it goes all the same, and the path
	// stays free while this follower lives.
	for idle := false; !idle; {
		f.mu.Lock()
		idle = f.using == 0 && fl.read.Stats().InUse == 0
		f.mu.Unlock()
		if !idle && ctx.Err() != nil {
			klog.FromContext(ctx).Info("Closing the rows' file while a snapshot is still open")
			break
		}
		if !idle {
			sleep(ctx, 10*time.Millisecond)
		}
	}
	f.mu.Lock()
	f.file = nil
	f.signal()
	f.mu.Unlock()
	end := fl.close
	if discard {
		end = fl.discard
	}
	if err := end(); err != nil {
		klog.FromContext(ctx).Error(err, "Can't close the rows' file")
	}
}

// follow fills the file, and then notes every change and answers the waiters, until the file breaks, the store fails
// or ctx ends. A watch that closes is filled again alone: the heartbeats' list is short, and the evidence's long.
func (f *follower) follow(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx) // ends the watches
	defer cancel()
	var beats, events <-chan store.Event
	for {
		var err error
		if beats == nil {
			beats, err = f.fillBeats(ctx)
		}
		if err == nil && events == nil {
			events, err = f.fillEvidence(ctx)
		}
		if err != nil {
			if ctx.Err() == nil {
				f.mu.Lock()
				f.update(time.Now())
				f.listed = false // nothing is followed until a fill succeeds
				f.mu.Unlock()
				_ = f.failed(err)
				klog.FromContext(ctx).Error(err, "Can't follow the hub's evidence into the rows' file")
				sleep(ctx, pause)
			}
			return
		}
		if len(f.asked) > 0 {
			if beats, events = f.catchUp(ctx, beats, events); beats == nil || events == nil {
				continue // what closed is filled again first
			}
			f.answer()
		}
		select {
		case e, ok := <-beats:
			if ok {
				f.beat(ctx, e)
			} else {
				beats = nil
			}
		case e, ok := <-events:
			if ok {
				f.note(e)
			} else {
				events = nil
			}
		case reply := <-f.marks:
			f.asked = append(f.asked, reply)
		case <-f.breaks:
			return
		case <-ctx.Done():
			return
		}
	}
}

// catchUp takes in every change up to the store's version, and returns the watches, nil for one that has closed.
// While the version can't be read, the waiters that asked go unanswered, and wait no longer than their patience.
func (f *follower) catchUp(ctx context.Context, beats, events <-chan store.Event) (_, _ <-chan store.Event) {
	if _, err := f.store.CurrentVersion(ctx); err != nil {
		klog.FromContext(ctx).Error(err, "Can't read the store's version for the rows")
		f.asked = nil
		return beats, events
	}
	for range len(beats) {
		if e, ok := <-beats; ok {
			f.beat(ctx, e)
		} else {
			beats = nil
			break
		}
	}
	for range len(events) {
		if e, ok := <-events; ok {
			f.note(e)
		} else {
			events = nil
			break
		}
	}
	select { // a closed channel shows here, once its events are taken
	case e, ok := <-beats:
		if ok {
			f.beat(ctx, e)
		} else {
			beats = nil
		}
	default:
	}
	select {
	case e, ok := <-events:
		if ok {
			f.note(e)
		} else {
			events = nil
		}
	default:
	}
	return beats, events
}

// answer tells the waiters that asked what the file has to hold.
func (f *follower) answer() {
	f.mu.Lock()
	m := mark{gen: f.gen, seq: f.seq}
	f.mu.Unlock()
	for _, reply := range f.asked {
		reply <- m
	}
	f.asked = nil
}

// fillBeats holds what every heartbeat declares, forgets those that are gone, and watches them from their list's
// version.
func (f *follower) fillBeats(ctx context.Context) (<-chan store.Event, error) {
	held := map[string]bool{}
	version, err := f.list(ctx, heartbeats, func(o store.Object) {
		held[o.Name] = true
		f.hold(ctx, o)
	})
	if err != nil {
		return nil, err
	}
	for name := range f.beats {
		if !held[name] {
			f.decl.forget(name, time.Now())
			delete(f.beats, name)
		}
	}
	f.mu.Lock()
	f.beaten = true
	f.signal()
	f.mu.Unlock()
	return f.store.Watch(ctx, heartbeats, store.WatchOptions{ResourceVersion: version})
}

// fillEvidence lists the evidence, notes each record whose version in the file differs, and watches it from its list's
// version.
func (f *follower) fillEvidence(ctx context.Context) (<-chan store.Event, error) {
	f.mu.Lock()
	fl := f.file
	f.update(time.Now())
	f.listed = false
	since := f.heldAll // the lost changes wait since the file last held everything
	// What the worker makes may have been read before a deletion that a closed watch lost, and be written after the
	// file's versions are read: it is made again.
	taken := slices.Clone(f.taken)
	f.mu.Unlock()

	inStore := map[string]uint64{}
	version, err := f.list(ctx, evidence, func(o store.Object) { inStore[o.Name] = o.ResourceVersion })
	if err != nil {
		return nil, err
	}
	inFile, err := fl.versions(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	for name, v := range inStore {
		if inFile[name] != v {
			f.noteLocked(name, false, since)
		}
	}
	for name := range inFile {
		if _, ok := inStore[name]; !ok {
			f.noteLocked(name, true, since)
		}
	}
	for _, q := range taken {
		_, ok := inStore[q.name]
		f.noteLocked(q.name, !ok, since)
	}
	f.signal()
	f.mu.Unlock()
	events, err := f.store.Watch(ctx, evidence, store.WatchOptions{ResourceVersion: version})
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.listed, f.listedSeq = true, f.seq
	f.signal() // the worker may wait for it to make indexes
	f.mu.Unlock()
	return events, nil
}

// list calls each for every object of resource, a page at a time, and returns the list's version.
func (f *follower) list(ctx context.Context, resource schema.GroupResource, each func(store.Object)) (uint64, error) {
	opts := store.ListOptions{MaxBytes: pageBytes}
	for {
		page, err := f.store.List(ctx, resource, opts)
		if err != nil {
			return 0, err
		}
		for _, o := range page.Objects {
			each(o)
		}
		if page.Continue == "" {
			return page.ResourceVersion, nil
		}
		opts.Continue = page.Continue
	}
}

// beat holds what a heartbeat's change declares, unless the heartbeat's list showed a later one.
func (f *follower) beat(ctx context.Context, e store.Event) {
	if e.Object.ResourceVersion <= f.beats[e.Object.Name] {
		return
	}
	if e.Type == watch.Deleted {
		f.decl.forget(e.Object.Name, time.Now())
		delete(f.beats, e.Object.Name)
		f.wake()
		return
	}
	f.hold(ctx, e.Object)
	f.wake()
}

// hold holds what the heartbeat o declares.
func (f *follower) hold(ctx context.Context, o store.Object) {
	var h fleetv1alpha1.CollectorHeartbeat
	if err := json.Unmarshal(o.Data, &h); err != nil {
		klog.FromContext(ctx).Error(err, "Can't read a CollectorHeartbeat", "name", o.Name)
		return
	}
	f.decl.put(&h, time.Now())
	f.beats[o.Name] = o.ResourceVersion
}

// wake has the worker look whether the declarations changed a type.
func (f *follower) wake() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signal()
}

// note notes the record of an event of the evidence.
func (f *follower) note(e store.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.noteLocked(e.Object.Name, e.Type == watch.Deleted, time.Now())
	f.signal()
}

// noteLocked notes that the record of name changed, and is gone or not; since is when it began to wait unless it
// waits already. f.mu is held.
func (f *follower) noteLocked(name string, gone bool, since time.Time) {
	f.seq++
	e := f.pending[name]
	if e == nil {
		e = &entry{since: since}
		f.pending[name] = e
	}
	e.gone = gone
	if e.seq == 0 {
		e.seq = f.seq
		f.queue = append(f.queue, queued{name: name, seq: f.seq})
	}
}

// work makes the rows of the noted records, a batch at a time, until ctx ends. Each change first makes the file's
// tables those of the declarations, and then, where a batch has room, makes again the rows of records that were made
// with other fields.
func (f *follower) work(ctx context.Context) {
	var failing string            // the last error logged, so that a full file isn't logged at every try
	skipped := map[string]error{} // the types whose index failed since the indexes were last tried all
	for {
		w := f.take(ctx)
		if w.file == nil {
			return
		}
		err := w.file.change(ctx, func(b *batch) error {
			changed, err := b.align(w.types)
			if err != nil {
				return err
			}
			for _, q := range w.records {
				if err := f.build(ctx, b, q.name, q.gone, w.types); err != nil {
					return err
				}
			}
			if w.index && !changed {
				made, err := b.index(w.types, skipped)
				if err == nil && !made && len(skipped) > 0 {
					// Every other type has its indexes: those that failed are tried again after a pause.
					var errs []error
					for _, name := range slices.Sorted(maps.Keys(skipped)) {
						errs = append(errs, skipped[name])
					}
					err = errors.Join(errs...)
					clear(skipped)
				}
				w.indexed = err == nil && !made
				return err
			}
			if !changed && !w.fresh && w.stale == 0 {
				return nil
			}
			names, _, err := b.unmade(max(batchSize-len(w.records), 1))
			if err != nil {
				return err
			}
			for _, name := range names {
				if err := f.build(ctx, b, name, false, w.types); err != nil {
					return err
				}
			}
			_, w.stale, err = b.unmade(0)
			return err
		})
		f.settle(w, err)
		switch {
		case err == nil:
			failing = ""
		case ctx.Err() == nil && !broken(err):
			if err.Error() != failing {
				klog.FromContext(ctx).Error(err, "Can't make the rows of the hub's evidence")
				failing = err.Error()
			}
			sleep(ctx, pause)
		}
	}
}

// work is what one change of the worker does.
type work struct {
	file    *file
	gen     uint64              // of the file
	records []queued            // the noted records that it makes
	types   map[string]declared // what the declarations say of each type
	version uint64              // of the declarations' types
	stale   int                 // the records made with other fields, before the change and, once it went through, after
	fresh   bool                // the first change on its file to go through: a stopped remake may have left records
	index   bool                // it makes an index in place of rows
	indexed bool                // once it went through: the tables lack no index
}

// take waits until records wait, or the tables differ from the declarations or may lack an index, and a file is open,
// and takes up to a batch of the records; its file is nil once ctx ends. An index waits until the file holds every
// note of the store's last comparison with it, and no record waits to be made again, so that it comes after a fill;
// then indexes and batches of what was noted since take turns, so that a stream of writes holds no index back.
func (f *follower) take(ctx context.Context) work {
	f.mu.Lock()
	defer f.mu.Unlock()
	for ctx.Err() == nil {
		if f.file != nil && !f.closing && f.beaten {
			types, version := f.decl.shapes()
			aligned := f.alignedFile == f.gen && f.alignedDecl == version
			if f.stale == 0 && aligned && f.listed && f.done() >= f.listedSeq &&
				(f.indexedFile != f.gen || f.indexedDecl != version) && (f.indexTurn || len(f.queue) == 0) {
				f.indexTurn = false
				f.using++
				return work{file: f.file, gen: f.gen, types: types, version: version, index: true}
			}
			popped := len(f.queue) > 0
			for len(f.queue) > 0 && len(f.taken) < batchSize {
				q := f.queue[0]
				f.queue = f.queue[1:]
				if e := f.pending[q.name]; e != nil && e.seq == q.seq {
					e.seq, q.gone = 0, e.gone
					f.taken = append(f.taken, q)
				}
			}
			if popped {
				f.signal() // a place left behind by a record noted again may have gone, and done risen
			}
			if len(f.taken) > 0 || f.stale > 0 || !aligned {
				f.indexTurn = true
				f.using++
				return work{file: f.file, gen: f.gen, records: slices.Clone(f.taken), types: types, version: version,
					stale: f.stale, fresh: f.alignedFile != f.gen}
			}
		}
		changed := f.changed
		f.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
		f.mu.Lock()
	}
	return work{}
}

// build puts the record of name in the batch as the store holds it now, with the rows of the table that types says of
// its type, or drops it. Only a record that can't be read is at fault itself: every value of one that can fits its
// columns, so a put fails for the file's sake alone.
func (f *follower) build(ctx context.Context, b *batch, name string, gone bool, types map[string]declared) error {
	if gone {
		return b.drop(name)
	}
	o, err := f.store.Get(ctx, store.Key{Resource: evidence, Name: name})
	if errors.Is(err, store.ErrNotFound) {
		return b.drop(name)
	}
	if err != nil {
		return err
	}
	r, data, err := recordOf(o)
	if err != nil {
		// The record's own fault holds no other back: it has no rows, as if it were missing.
		klog.FromContext(ctx).Error(err, "Can't read a HubEvidence for its rows", "name", name)
		return b.drop(name)
	}
	return b.put(r, types[r.evidenceType].table, data)
}

// settle ends the worker's change: after err, its records wait again in their places.
func (f *follower) settle(w work, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.using--
	if err == nil {
		for _, q := range f.taken {
			if f.pending[q.name].seq == 0 {
				delete(f.pending, q.name)
			}
		}
		f.full = nil
		if w.gen == f.gen {
			f.alignedFile, f.alignedDecl, f.stale = w.gen, w.version, w.stale
			if w.indexed {
				f.indexedFile, f.indexedDecl = w.gen, w.version
			}
		}
	} else {
		// A record noted again meanwhile has a later place, which its earlier one stands for.
		for _, q := range f.taken {
			f.pending[q.name].seq = q.seq
		}
		f.queue = append(f.taken, f.queue...)
		switch {
		case broken(err):
			f.breakLocked()
		case errors.Is(err, errFull):
			f.full = err
		}
	}
	f.taken = nil
	f.signal()
}

// wait waits until the file holds everything that the store held when wait was called, and returns a snapshot of it,
// taken before anything else changes it. The snapshot also holds every row of types, in the tables of the fields that
// the caller read, with their indexes: where the declarations' fields of one differ from those, its error at once is a
// Timeout that asks to try again. After patience, its error is a Timeout that asks to try again in a second and says
// how many records are left, or that the indexes are being made; with a full file, it says so at once. While no file
// is open because it can't be, its error says why at once, and names the file's path.
//
// A list that has waited for grace needs a place in waiting to wait on. While the rows are being made, which takes
// longer than that, it needs one as soon as it has to wait. Where none is free, wait's error is a TooManyRequests that
// asks to try again in a second.
func (f *follower) wait(ctx context.Context, types ...declared) (*sql.Tx, error) {
	p := f.newPlace()
	defer p.leave()
	return f.waitAt(ctx, p, types...)
}

// waitAt is wait for a list that waits more than once: its waits share p, and grace is for all of them together. The
// list leaves p after the last, so that none that has its rows is refused at the next wait.
func (f *follower) waitAt(ctx context.Context, p *place, types ...declared) (*sql.Tx, error) {
	timer := time.NewTimer(f.patience)
	defer timer.Stop()
	defer p.begin()()
	var (
		m     mark
		asked bool
	)
	for {
		if err := f.changedFields(types); err != nil {
			return nil, err
		}
		f.mu.Lock()
		if f.file == nil && f.openErr != nil {
			err := f.openErr
			f.mu.Unlock()
			return nil, apierrors.NewServiceUnavailable(err.Error())
		}
		ready := asked && f.file != nil && !f.closing && m.gen == f.gen
		if ready && f.done() >= m.seq {
			fl, changed := f.file, f.changed
			f.using++
			f.mu.Unlock()
			tx, err := f.snapshotOf(ctx, fl, types)
			if err != nil || tx != nil {
				return tx, err
			}
			// The rows of a type are made again: the next change that goes through may end it.
			if err := p.take(); err != nil {
				return nil, err
			}
			if err := f.next(ctx, changed, timer.C, p); err != nil {
				return nil, err
			}
			continue
		}
		if ready && f.full != nil {
			err := f.full
			f.mu.Unlock()
			return nil, apierrors.NewServiceUnavailable(err.Error())
		}
		ask := !asked || m.gen != f.gen
		// What the worker makes holds up only a list whose rows aren't there, which the reader's answer tells.
		making, changed := f.away() || !ask && f.making(), f.changed
		f.mu.Unlock()

		if making {
			if err := p.take(); err != nil {
				return nil, err
			}
		}
		if ask {
			var err error
			if m, err = f.ask(ctx, timer.C, p); err != nil {
				return nil, err
			}
			asked = true
			continue
		}
		if err := f.next(ctx, changed, timer.C, p); err != nil {
			return nil, err
		}
	}
}

// away says whether the reader opens, compares or closes the file, and answers no list meanwhile. f.mu is held.
func (f *follower) away() bool {
	return f.file == nil || f.closing || !f.listed
}

// making says whether the worker makes what the reader's comparison found missing, a type's rows again, or indexes.
// f.mu is held.
func (f *follower) making() bool {
	if f.done() < f.listedSeq || f.indexedFile != f.gen {
		return true
	}
	_, version := f.decl.shapes()
	return f.indexedDecl != version
}

// ask asks the reader for wait's mark, and takes the place once it is due, until timeout. The reader answers in no time
// while it follows the store.
func (f *follower) ask(ctx context.Context, timeout <-chan time.Time, p *place) (mark, error) {
	reply, marks := make(chan mark, 1), f.marks
	for {
		select {
		case marks <- reply:
			marks = nil // it asks once
		case m := <-reply:
			return m, nil
		case <-p.due:
			if err := p.take(); err != nil {
				return mark{}, err
			}
		case <-timeout:
			return mark{}, f.late()
		case <-ctx.Done():
			return mark{}, ctx.Err()
		}
	}
}

// next waits for changed, or until the place is due, which it then takes, until timeout. Its error is wait's.
func (f *follower) next(ctx context.Context, changed <-chan struct{}, timeout <-chan time.Time, p *place) error {
	select {
	case <-changed:
		return nil
	case <-p.due:
		return p.take()
	case <-timeout:
		return f.late()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// place is a list's place in the follower's waiting, which it needs once it has waited for left.
type place struct {
	in    chan struct{}
	left  time.Duration
	due   <-chan time.Time // tells once left is over
	taken bool
}

func (f *follower) newPlace() *place { return &place{in: f.waiting, left: f.grace} }

// begin begins a wait of the list, and returns what ends it: what the wait took is over.
func (p *place) begin() (end func()) {
	began, due := time.Now(), time.NewTimer(p.left)
	p.due = due.C
	return func() {
		due.Stop()
		p.left -= time.Since(began)
	}
}

// leave frees the place, if the list took it.
func (p *place) leave() {
	if p.taken {
		<-p.in
		p.taken = false
	}
}

// take takes the place, unless the list has it already or none needs one. Its error is wait's.
func (p *place) take() error {
	if p.taken || p.in == nil {
		return nil
	}
	select {
	case p.in <- struct{}{}:
		p.taken = true
		return nil
	default:
		return apierrors.NewTooManyRequests("as many lists wait for the rows as may", 1)
	}
}

// changedFields returns wait's error where the declarations' fields of one of types differ from those that it has.
func (f *follower) changedFields(types []declared) error {
	for _, t := range types {
		if now, _ := f.decl.of(t.name); now.fingerprint != t.fingerprint {
			return apierrors.NewTimeoutError(fmt.Sprintf("the fields of %s changed while it was read: try again", t.name), 1)
		}
	}
	return nil
}

// snapshotOf returns a snapshot of fl, which wait counts in using, that holds every row of types; nil while the rows
// of one are made again, unless the file is full.
func (f *follower) snapshotOf(ctx context.Context, fl *file, types []declared) (*sql.Tx, error) {
	tx, err := fl.snapshot(ctx)
	f.mu.Lock()
	f.using--
	f.mu.Unlock()
	if err != nil {
		return nil, f.failed(err)
	}
	ok, err := whole(ctx, tx, types)
	if err == nil && ok {
		return tx, nil
	}
	_ = tx.Rollback()
	if err != nil {
		return nil, f.failed(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.full != nil {
		return nil, apierrors.NewServiceUnavailable(f.full.Error())
	}
	return nil, nil
}

// done returns the number up to which the file holds every note. f.mu is held.
func (f *follower) done() uint64 {
	switch {
	case len(f.taken) > 0:
		return f.taken[0].seq - 1
	case len(f.queue) > 0:
		return f.queue[0].seq - 1 // a place left behind by a record noted again stands for less, never more
	}
	return f.seq
}

// late is wait's error after its patience. While no record waits, what a wait waits for is an index.
func (f *follower) late() error {
	n, _ := f.behind()
	if n == 0 {
		return apierrors.NewTimeoutError("the rows' indexes are being made", 1)
	}
	return apierrors.NewTimeoutError(fmt.Sprintf("the rows wait for %d of the hub's records", n), 1)
}

// failed takes an error that a reader got from the file. Of a broken file it has a new one made, and returns a
// Timeout as wait does; any other error it returns as it is.
func (f *follower) failed(err error) error {
	if !broken(err) {
		return err
	}
	f.mu.Lock()
	f.breakLocked()
	f.mu.Unlock()
	return f.late()
}

// breakLocked has the reader discard the file, which broke. f.mu is held.
func (f *follower) breakLocked() {
	if f.file == nil || f.closing {
		return
	}
	f.update(time.Now())
	f.closing, f.listed = true, false
	f.signal()
	select {
	case f.breaks <- struct{}{}:
	default:
	}
}

// behind returns how many records wait, and when none did last; before that, newFollower's time.
func (f *follower) behind() (waiting int, heldAll time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.update(time.Now())
	waiting = len(f.pending) + f.stale
	if f.file == nil || f.closing || !f.listed {
		waiting = max(waiting, 1) // whatever it knows, the file may lack more
	}
	return waiting, f.heldAll
}

// update moves heldAll to now, or to when the record that waits longest began to wait, while the file is open and
// compared with the store and with no record waiting to be made again; else it stands. f.mu is held.
func (f *follower) update(now time.Time) {
	if f.file == nil || f.closing || !f.listed || f.stale > 0 {
		return
	}
	// shortcut: a walk of every waiting record, at most once a scrape and a fill, upgrade to an order by since if the
	// records that wait become millions
	held := now
	for _, e := range f.pending {
		if e.since.Before(held) {
			held = e.since
		}
	}
	if held.After(f.heldAll) {
		f.heldAll = held
	}
}

// signal wakes whoever waits for a change of f. f.mu is held.
func (f *follower) signal() {
	close(f.changed)
	f.changed = make(chan struct{})
}

// stored is what the rows need of a HubEvidence.
type stored struct {
	Cluster             *string                            `json:"cluster"`
	Type                string                             `json:"type"`
	Source              string                             `json:"source"`
	Time                metav1.Time                        `json:"time"`
	CoveragePercent     *int32                             `json:"coveragePercent"`
	Subject             fleetv1alpha1.ObjectRef            `json:"subject"`
	Resources           []fleetv1alpha1.ObjectRef          `json:"resources"`
	Data                json.RawMessage                    `json:"data"`
	BinaryData          []byte                             `json:"binaryData"`
	DataContentEncoding *fleetv1alpha1.DataContentEncoding `json:"dataContentEncoding"`
}

// recordOf returns what the file holds of the HubEvidence o, and its data. Data that can't be opened fails to read.
func recordOf(o store.Object) (record, io.Reader, error) {
	var s stored
	if err := json.Unmarshal(o.Data, &s); err != nil {
		return record{}, nil, err
	}
	r := record{name: o.Name, evidenceType: s.Type, source: s.Source, version: o.ResourceVersion, made: s.Time.Time,
		coverage: s.CoveragePercent, subject: playbook.RefOf(s.Subject)}
	if s.Cluster != nil {
		r.cluster = *s.Cluster
	}
	for _, ref := range s.Resources {
		r.resources = append(r.resources, playbook.RefOf(ref))
	}
	data, err := records.Open(runtime.RawExtension{Raw: s.Data}, s.BinaryData, string(ptr.Deref(s.DataContentEncoding,
		"")))
	if err != nil {
		data = unopened{err}
	}
	return r, data, nil
}

// unopened is data that can't be opened: reading it fails with why.
type unopened struct{ err error }

func (u unopened) Read([]byte) (int, error) { return 0, u.err }

// sleep waits for d, or until ctx ends.
func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}
