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
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
)

// Memory is a Store that keeps everything in memory, and loses it with the process. One mutex guards it all, so that
// a watch joins the live changes where its history ends, and no change falls between them.
type Memory struct {
	mu       sync.Mutex
	objects  map[Key]Object
	version  uint64
	changes  []change // a ring of the last changes, of which changes[next] is the oldest once the ring is full
	next     int
	oldest   uint64 // the oldest version that a watch can start from: every change after it is in the ring
	watchers map[*watcher]struct{}
}

// change is a write: the object before it and after it, nil where there is none. Neither changes afterwards.
type change struct {
	version       uint64
	before, after *Object
}

// filter is what a list or a watch takes: the objects of a resource, of the namespace unless it is empty, that the
// selector matches unless it is nil.
type filter struct {
	resource  schema.GroupResource
	namespace string
	selector  labels.Selector
}

type watcher struct {
	filter
	events chan Event
	stop   func() bool // stops waiting for the end of the watch's context
}

// NewMemory returns an empty store that keeps the last history changes for watches; history ≥ 1.
func NewMemory(history int) *Memory {
	if history < 1 {
		panic("store: a memory store keeps at least one change")
	}
	return &Memory{
		objects:  map[Key]Object{},
		version:  1, // above 0, as etcd's revisions are, since a watch takes 0 to mean "from now"
		changes:  make([]change, history),
		watchers: map[*watcher]struct{}{},
	}
}

// Get implements Store.
func (m *Memory) Get(_ context.Context, key Key) (Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.objects[key]
	if !ok {
		return Object{}, ErrNotFound
	}
	return o.clone(), nil
}

// List implements Store.
func (m *Memory) List(_ context.Context, resource schema.GroupResource, opts ListOptions) (ListResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := ListResult{ResourceVersion: m.version}
	var after Key
	if opts.Continue != "" {
		var ok bool
		if res.ResourceVersion, after, ok = parseContinue(opts.Continue); !ok || res.ResourceVersion > m.version {
			return ListResult{}, ErrExpired
		}
	}
	f := filter{resource, opts.Namespace, opts.Selector}
	var all []Object
	for _, o := range m.objects {
		if f.has(&o) && (opts.Continue == "" || compare(o.Key, after) > 0) {
			all = append(all, o)
		}
	}
	slices.SortFunc(all, func(a, b Object) int { return compare(a.Key, b.Key) })
	n := len(all)
	if opts.Limit > 0 && int64(n) > opts.Limit {
		n = int(opts.Limit)
		res.Continue = continueAfter(res.ResourceVersion, all[n-1].Key)
	}
	res.Objects = make([]Object, n)
	for i := range res.Objects {
		res.Objects[i] = all[i].clone()
	}
	return res, nil
}

// Create implements Store.
func (m *Memory) Create(_ context.Context, obj Object) (Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.objects[obj.Key]; ok {
		return Object{}, ErrAlreadyExists
	}
	o := obj.clone()
	m.commit(nil, &o)
	return o.clone(), nil
}

// Update implements Store.
func (m *Memory) Update(_ context.Context, obj Object) (Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, err := m.stored(obj.Key, obj.ResourceVersion)
	if err != nil {
		return Object{}, err
	}
	o := obj.clone()
	m.commit(&old, &o)
	return o.clone(), nil
}

// Delete implements Store.
func (m *Memory) Delete(_ context.Context, key Key, resourceVersion uint64) (Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, err := m.stored(key, resourceVersion)
	if err != nil {
		return Object{}, err
	}
	m.commit(&old, nil)
	gone := old.clone()
	gone.ResourceVersion = m.version
	return gone, nil
}

// Watch implements Store.
func (m *Memory) Watch(ctx context.Context, resource schema.GroupResource, opts WatchOptions) (<-chan Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	from := opts.ResourceVersion
	if from != 0 && (from < m.oldest || from > m.version) {
		return nil, ErrExpired
	}
	// The buffer holds the whole ring, so the replay below always fits.
	w := &watcher{filter: filter{resource, opts.Namespace, opts.Selector}, events: make(chan Event, len(m.changes)+1024)}
	w.stop = context.AfterFunc(ctx, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.closeWatch(w)
	})
	m.watchers[w] = struct{}{}
	if from != 0 {
		// From next on, the ring runs from the oldest change to the newest; a slot not yet written has version 0.
		for i := range m.changes {
			if c := m.changes[(m.next+i)%len(m.changes)]; c.version > from {
				m.send(w, c)
			}
		}
	}
	return w.events, nil
}

// stored returns the stored object of key, if resourceVersion is its version or 0.
func (m *Memory) stored(key Key, resourceVersion uint64) (Object, error) {
	o, ok := m.objects[key]
	if !ok {
		return Object{}, ErrNotFound
	}
	if resourceVersion != 0 && resourceVersion != o.ResourceVersion {
		return Object{}, ErrConflict
	}
	return o, nil
}

// commit makes the change from before to after, of which one may be nil, at the next version, keeps it in the ring,
// and sends it to the watchers.
func (m *Memory) commit(before, after *Object) {
	m.version++
	if after != nil {
		after.ResourceVersion = m.version
		m.objects[after.Key] = *after
	} else {
		delete(m.objects, before.Key)
	}
	c := change{version: m.version, before: before, after: after}
	if left := m.changes[m.next]; left.version != 0 {
		m.oldest = left.version
	}
	m.changes[m.next] = c
	m.next = (m.next + 1) % len(m.changes)
	for w := range m.watchers {
		m.send(w, c)
	}
}

// send sends w what it sees of c, if anything: a change that moves an object out of w's selection is a deletion, of
// its last state in the selection at the change's version, and one that moves it in is an addition.
func (m *Memory) send(w *watcher, c change) {
	var e Event
	switch was, is := w.has(c.before), w.has(c.after); {
	case was && is:
		e = Event{Type: watch.Modified, Object: c.after.clone()}
	case is:
		e = Event{Type: watch.Added, Object: c.after.clone()}
	case was:
		e = Event{Type: watch.Deleted, Object: c.before.clone()}
		e.Object.ResourceVersion = c.version
	default:
		return
	}
	select {
	case w.events <- e:
	default:
		// shortcut: a slow watcher is closed and watches again, upgrade to a queue per watcher if clients complain
		m.closeWatch(w)
	}
}

// closeWatch forgets w and closes its channel, once.
func (m *Memory) closeWatch(w *watcher) {
	if _, ok := m.watchers[w]; ok {
		delete(m.watchers, w)
		w.stop()
		close(w.events)
	}
}

// has says whether o, which may be nil, is one of the objects that f takes.
func (f filter) has(o *Object) bool {
	return o != nil && o.Resource == f.resource && (f.namespace == "" || o.Namespace == f.namespace) &&
		(f.selector == nil || f.selector.Matches(labels.Set(o.Labels)))
}

// clone returns a copy of o that shares nothing with it.
func (o Object) clone() Object {
	o.Labels = maps.Clone(o.Labels)
	o.Data = bytes.Clone(o.Data)
	return o
}

// compare orders keys as a list returns them: by namespace, then name.
func compare(a, b Key) int {
	return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}

// token is what a continue token holds: the version of the first page, and the last key of the page before, as
// "namespace/name". A namespace has no slash, so the first slash ends it.
type token struct {
	V uint64 `json:"v"`
	K string `json:"k"`
}

// continueAfter returns the continue token of a list at version whose page ended with last.
func continueAfter(version uint64, last Key) string {
	b, _ := json.Marshal(token{V: version, K: last.Namespace + "/" + last.Name}) // a number and a string always marshal
	return base64.RawURLEncoding.EncodeToString(b)
}

// parseContinue returns the version and the last key of a continue token, and whether the token holds both.
func parseContinue(s string) (uint64, Key, bool) {
	var tok token
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || json.Unmarshal(b, &tok) != nil {
		return 0, Key{}, false
	}
	namespace, name, ok := strings.Cut(tok.K, "/")
	return tok.V, Key{Namespace: namespace, Name: name}, ok && tok.V != 0 && name != ""
}
