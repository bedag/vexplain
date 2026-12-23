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

package triage

import (
	"sync"
	"time"

	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/bedag/vexplain/internal/ctrlutil"
)

// The names of the three controllers, which their queues and the queues' metrics carry too.
const (
	investigationController = "triage-investigation"
	assessmentController    = "triage-assessment"
	verdictController       = "triage-verdict"
)

// queues are the work queues of the triage controllers, each of which knows when it was last empty. controller-runtime
// would give each a queue with priorities, which puts the objects of a controller's first list behind what changes;
// with these, what changes right after a start waits behind them. A reconcile that ends in a TerminalError after one
// that failed would leave its object counted as failed until it next succeeds, since controller-runtime then neither
// forgets nor adds it again; no triage reconciler returns one.
type queues struct {
	mu    sync.Mutex
	built map[string]*ctrlutil.IdleQueue[reconcile.Request] // by controller, nil until it starts
}

// newQueues returns the queues of the controllers, none of them built yet.
func newQueues(controllers ...string) *queues {
	q := &queues{built: map[string]*ctrlutil.IdleQueue[reconcile.Request]{}}
	for _, c := range controllers {
		q.built[c] = nil
	}
	return q
}

// newQueue builds the queue of the controller, as it starts.
func (q *queues) newQueue(controller string,
	limiter workqueue.TypedRateLimiter[reconcile.Request]) workqueue.TypedRateLimitingInterface[reconcile.Request] {
	queue := ctrlutil.NewIdleQueue(controller, limiter)
	q.mu.Lock()
	defer q.mu.Unlock()
	q.built[controller] = queue
	return queue
}

// upToDate returns when the decisions were last up to date: the earliest time at which a queue was last empty, and
// zero until every controller runs.
func (q *queues) upToDate() time.Time {
	q.mu.Lock()
	defer q.mu.Unlock()
	var earliest time.Time
	for _, queue := range q.built {
		if queue == nil {
			return time.Time{}
		}
		if t := queue.LastEmpty(); earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}
	return earliest
}
