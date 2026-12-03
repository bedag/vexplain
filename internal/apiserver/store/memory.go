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
	"slices"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Memory is a Store that keeps everything in memory, and loses it with the process. One mutex guards its objects and
// orders its writes, each of which it publishes to its feed before it lets go of the mutex.
type Memory struct {
	mu      sync.Mutex
	objects map[Key]Object
	start   uint64 // the version before the first write
	feed    *Feed
}

// NewMemory returns an empty store that keeps what opts say for its watches. It panics when opts.History or
// opts.Buffer is below 1.
func NewMemory(opts Options) *Memory {
	start := NextVersion(0, time.Now()) // its data is new
	return &Memory{objects: map[Key]Object{}, start: start, feed: NewFeed(opts, start)}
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
	version := m.feed.Version()
	res := ListResult{ResourceVersion: version}
	var after Key
	if opts.Continue != "" {
		var ok bool
		res.ResourceVersion, after, ok = ParseContinueToken(opts.Continue)
		if !ok || res.ResourceVersion < m.start || res.ResourceVersion > version {
			return ListResult{}, ErrExpired
		}
	}
	var all []Object
	for _, o := range m.objects {
		if o.Resource == resource && Match(o, opts.Namespace, opts.Selector) &&
			(opts.Continue == "" || Compare(o.Key, after) > 0) {
			all = append(all, o)
		}
	}
	slices.SortFunc(all, func(a, b Object) int { return Compare(a.Key, b.Key) })
	n, size := 0, int64(0)
	for n < len(all) && (opts.Limit <= 0 || int64(n) < opts.Limit) && !opts.Full(n, size, int64(len(all[n].Data))) {
		size += int64(len(all[n].Data))
		n++
	}
	if n < len(all) {
		res.Continue = ContinueToken(res.ResourceVersion, all[n-1].Key)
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
	gone := old.clone()
	gone.ResourceVersion = m.commit(&old, nil)
	return gone, nil
}

// Watch implements Store.
func (m *Memory) Watch(ctx context.Context, resource schema.GroupResource, opts WatchOptions) (<-chan Event, error) {
	return m.feed.Watch(ctx, resource, opts)
}

// CurrentVersion implements Store.
func (m *Memory) CurrentVersion(context.Context) (uint64, error) {
	return m.feed.Version(), nil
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

// commit makes the change from before to after, of which one may be nil, at the next version, publishes it, and
// returns the version.
func (m *Memory) commit(before, after *Object) uint64 {
	v := NextVersion(m.feed.Version(), time.Now())
	if after != nil {
		after.ResourceVersion = v
		m.objects[after.Key] = *after
	} else {
		delete(m.objects, before.Key)
	}
	m.feed.Publish(v, before, after)
	return v
}
