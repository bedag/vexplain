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

package store

import (
	"context"
	"sync"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
)

// Feed keeps a store's last changes and sends them to its watches. A store gives each write its version with
// NextVersion, commits it and publishes it, all under its own write lock, so that changes reach the feed in order. A
// store with a Feed returns the Feed's version from CurrentVersion: a version read from the store's data can run ahead
// of the watches between a commit and its publish. One mutex guards the feed, so that a watch joins the live changes
// where its replay ends, and no change falls between them.
//
// The history and every watch share the objects of each change, as kube-apiserver's watch cache shares its events, so
// a write costs one copy of its data however many watch it. A watch keeps the objects of the events in its channel
// after the history lets go of them: at worst a replay of the history, about HistoryBytes, and live events up to
// BufferBytes, or one that alone is larger.
type Feed struct {
	opts     Options
	mu       sync.Mutex
	version  uint64   // the version of the last change, or the start
	oldest   uint64   // the oldest version that a watch can start from: every change after it is in history
	history  []change // the last changes, the oldest first
	bytes    int64    // the bytes of Data that history holds
	watchers map[*watcher]struct{}
}

// change is a write: the object before it and after it, nil where there is none, and the bytes of their Data. Neither
// object changes afterwards.
type change struct {
	version       uint64
	before, after *Object
	size          int64
}

// watcher is a watch: the objects that it takes, and its channel, with the bytes of Data of the events in it.
type watcher struct {
	resource  schema.GroupResource
	namespace string
	selector  labels.Selector
	events    chan Event
	sizes     []int64     // the bytes of each event sent that may not have been received yet, 0 for those replayed
	bytes     int64       // the sum of sizes
	stop      func() bool // stops waiting for the end of the watch's context
}

// NewFeed returns the feed of a store whose version is start before its first write. It panics when opts.History or
// opts.Buffer is below 1.
func NewFeed(opts Options, start uint64) *Feed {
	if opts.History < 1 || opts.Buffer < 1 {
		panic("store: a store keeps at least one change for its watches, and a watch holds at least one event more")
	}
	return &Feed{opts: opts, version: start, oldest: start, watchers: map[*watcher]struct{}{}}
}

// Version returns the version of the last change published, or the start. Each change at or below it is in the
// channel of every watch that was open when it was published, unless the feed has closed that watch.
func (f *Feed) Version() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.version
}

// Publish keeps the change at version from before to after, nil where there is none, and sends it to the watches. The
// feed keeps before and after as they are, and its watches share them, so the store never changes them afterwards.
func (f *Feed) Publish(version uint64, before, after *Object) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := change{version: version, before: before, after: after, size: dataSize(before) + dataSize(after)}
	f.version = version
	f.history = append(f.history, c)
	f.bytes += c.size
	for len(f.history) > f.opts.History ||
		(f.opts.HistoryBytes > 0 && f.bytes > f.opts.HistoryBytes && len(f.history) > 1) {
		f.oldest = f.history[0].version
		f.bytes -= f.history[0].size
		f.history[0] = change{} // lets go of its objects, which the array behind history would keep
		f.history = f.history[1:]
	}
	for w := range f.watchers {
		if e, ok := w.see(c); ok {
			f.send(w, e)
		}
	}
}

// Watch implements Store's Watch for the changes published to f. What a watch from a version replays is in its
// channel when Watch returns.
func (f *Feed) Watch(ctx context.Context, resource schema.GroupResource, opts WatchOptions) (<-chan Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	from := opts.ResourceVersion
	if from != 0 && (from < f.oldest || from > f.version) {
		return nil, ErrExpired
	}
	i := len(f.history) // a watch from now replays nothing
	for from != 0 && i > 0 && f.history[i-1].version > from {
		i--
	}
	w := &watcher{
		resource:  resource,
		namespace: opts.Namespace,
		selector:  opts.Selector,
		events:    make(chan Event, len(f.history)-i+f.opts.Buffer), // the replay always fits
	}
	w.stop = context.AfterFunc(ctx, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.closeWatch(w)
	})
	f.watchers[w] = struct{}{}
	for _, c := range f.history[i:] {
		if e, ok := w.see(c); ok {
			w.events <- e                // never waits: the channel has room for the whole replay
			w.sizes = append(w.sizes, 0) // HistoryBytes bounds the replay, so BufferBytes leaves it out
		}
	}
	return w.events, nil
}

// see returns the event that w sees of c, if any: a change that moves an object out of w's selection is a deletion,
// of its last state in the selection at the change's version, and one that moves it in is an addition.
func (w *watcher) see(c change) (Event, bool) {
	switch was, is := w.has(c.before), w.has(c.after); {
	case was && is:
		before := *c.before
		return Event{Type: watch.Modified, Object: *c.after, Previous: &before}, true
	case is:
		return Event{Type: watch.Added, Object: *c.after}, true
	case was:
		before := *c.before
		e := Event{Type: watch.Deleted, Object: before, Previous: &before}
		e.Object.ResourceVersion = c.version
		return e, true
	default:
		return Event{}, false
	}
}

// send sends e to w, or closes w when it is too far behind: when its channel is full, or when the live events in it
// would hold more than BufferBytes of Data with e, which it takes anyway when they hold none.
func (f *Feed) send(w *watcher, e Event) {
	// The events sent that have left the channel were received, and leave the count. The watch may receive more
	// meanwhile, which leaves the count too high for a moment, never too low.
	received := len(w.sizes) - len(w.events)
	for _, n := range w.sizes[:received] {
		w.bytes -= n
	}
	w.sizes = w.sizes[received:]
	size := dataSize(&e.Object)
	if e.Type != watch.Deleted { // a deletion's object is the one before it
		size += dataSize(e.Previous)
	}
	if f.opts.BufferBytes > 0 && w.bytes > 0 && w.bytes+size > f.opts.BufferBytes {
		f.closeWatch(w)
		return
	}
	select {
	case w.events <- e:
		w.sizes = append(w.sizes, size)
		w.bytes += size
	default:
		// shortcut: a slow watcher is closed and watches again, upgrade to a queue per watcher if clients complain
		f.closeWatch(w)
	}
}

// closeWatch forgets w and closes its channel, once.
func (f *Feed) closeWatch(w *watcher) {
	if _, ok := f.watchers[w]; ok {
		delete(f.watchers, w)
		w.stop()
		close(w.events)
	}
}

// has says whether o, which may be nil, is one of the objects that w takes.
func (w *watcher) has(o *Object) bool {
	return o != nil && o.Resource == w.resource && Match(*o, w.namespace, w.selector)
}

// dataSize is the length of o's Data, or 0 when o is nil.
func dataSize(o *Object) int64 {
	if o == nil {
		return 0
	}
	return int64(len(o.Data))
}
