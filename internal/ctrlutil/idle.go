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

package ctrlutil

import (
	"sync"
	"time"

	"k8s.io/client-go/util/workqueue"
)

// IdleQueue is a rate-limited queue that knows when it was last empty: nothing waited, nothing was worked on, nothing
// that had failed was still to be tried again, and nothing was held. What comes back later by AddAfter doesn't wait.
type IdleQueue[T comparable] struct {
	workqueue.TypedRateLimitingInterface[T]

	mu     sync.Mutex
	left   int            // the rounds of items that wait or are worked on
	failed map[T]struct{} // what failed or is held, until it is forgotten
	empty  time.Time      // when the queue was last seen empty
}

// NewIdleQueue returns an empty queue whose work-queue metrics carry name.
func NewIdleQueue[T comparable](name string, limiter workqueue.TypedRateLimiter[T]) *IdleQueue[T] {
	q := &IdleQueue[T]{failed: map[T]struct{}{}, empty: time.Now()}
	items := workqueue.NewTypedWithConfig(workqueue.TypedQueueConfig[T]{Name: name,
		Queue: counted[T]{Queue: workqueue.DefaultQueue[T](), q: q}})
	delaying := workqueue.NewTypedDelayingQueueWithConfig(workqueue.TypedDelayingQueueConfig[T]{Name: name,
		Queue: items})
	q.TypedRateLimitingInterface = workqueue.NewTypedRateLimitingQueueWithConfig(limiter,
		workqueue.TypedRateLimitingQueueConfig[T]{Name: name, DelayingQueue: delaying})
	return q
}

// counted counts each round of an item that the queue takes in. The queue pushes an item under its own lock, once for
// each round, as it is added or, when it was added again while it was worked on, as it is done, so that an item is
// counted from its add until its last Done, and never between waiting and being worked on.
type counted[T comparable] struct {
	workqueue.Queue[T]
	q *IdleQueue[T]
}

func (c counted[T]) Push(item T) {
	c.q.change(func() { c.q.left++ })
	c.Queue.Push(item)
}

// AddRateLimited holds item as failed until it is forgotten, and adds it after the rate limiter's wait.
func (q *IdleQueue[T]) AddRateLimited(item T) {
	q.change(func() { q.failed[item] = struct{}{} })
	q.TypedRateLimitingInterface.AddRateLimited(item)
}

// Hold holds item as failed until it is forgotten, and leaves it to the caller to add it again once it can pass.
func (q *IdleQueue[T]) Hold(item T) {
	q.change(func() { q.failed[item] = struct{}{} })
}

// Forget drops item from what failed or is held, and from the rate limiter.
func (q *IdleQueue[T]) Forget(item T) {
	q.change(func() { delete(q.failed, item) })
	q.TypedRateLimitingInterface.Forget(item)
}

// Done ends a round of item. The queue pushes it again first when it was added meanwhile.
func (q *IdleQueue[T]) Done(item T) {
	q.TypedRateLimitingInterface.Done(item)
	q.change(func() { q.left-- })
}

// LastEmpty returns when the queue was last empty: now, while it is.
func (q *IdleQueue[T]) LastEmpty() time.Time {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.note()
	return q.empty
}

// change notes the time if the queue is empty, and then changes it by f.
func (q *IdleQueue[T]) change(f func()) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.note()
	f()
}

// note takes now as the time at which the queue was last empty, while it is. Called with mu held.
func (q *IdleQueue[T]) note() {
	if q.left == 0 && len(q.failed) == 0 {
		q.empty = time.Now()
	}
}
