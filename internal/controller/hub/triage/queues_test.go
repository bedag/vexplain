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
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
)

// The decisions are up to date once no Investigation, Assessment or Verdict is left to take up: the earliest time of
// the three controllers' queues, and none until each of them runs. A reconcile that fails again and again holds the
// time, and one that asks to come back later doesn't.
func TestTheDecisionsAreUpToDateOnceNothingIsLeft(t *testing.T) {
	q := newQueues(investigationController, assessmentController, verdictController)
	var broken atomic.Bool
	var failures, later atomic.Int32
	r := reconcile.Func(func(_ context.Context, req reconcile.Request) (reconcile.Result, error) {
		switch req.Name {
		case "failing":
			if broken.Load() {
				failures.Add(1)
				return reconcile.Result{}, errors.New("refused")
			}
		case "later":
			later.Add(1)
			return reconcile.Result{RequeueAfter: time.Hour}, nil
		}
		return reconcile.Result{}, nil
	})
	events := map[string]chan event.GenericEvent{}
	var running sync.WaitGroup
	t.Cleanup(running.Wait) // the test's context ends before
	start := func(name string) {
		events[name] = make(chan event.GenericEvent)
		c, err := controller.NewUnmanaged(name, controller.Options{Reconciler: r, NewQueue: q.newQueue,
			SkipNameValidation: ptr.To(true)})
		require.NoError(t, err)
		require.NoError(t, c.Watch(source.Channel(events[name], &handler.EnqueueRequestForObject{})))
		running.Go(func() { assert.NoError(t, c.Start(t.Context())) })
		require.Eventually(t, func() bool { return q.has(name) }, 10*time.Second, 10*time.Millisecond, name)
	}
	send := func(to, name string) {
		events[to] <- event.GenericEvent{Object: &triagev1alpha1.Investigation{
			ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: name}}}
	}

	start(investigationController)
	start(assessmentController)
	require.True(t, q.upToDate().IsZero(), "a time before the Verdict controller runs")
	start(verdictController)
	requireNow(t, q, "nothing is left")

	send(investigationController, "later")
	require.Eventually(t, func() bool { return later.Load() > 0 }, 10*time.Second, 10*time.Millisecond)
	requireNow(t, q, "what comes back in an hour")

	broken.Store(true)
	changed := time.Now()
	send(assessmentController, "failing")
	require.Eventually(t, func() bool { return failures.Load() > 1 }, 10*time.Second, 10*time.Millisecond)
	now := time.Now()
	require.Never(t, func() bool {
		at := q.upToDate()
		return at.Before(changed) || !at.Before(now)
	}, 300*time.Millisecond, 10*time.Millisecond, "the time moves on while a reconcile fails")
	broken.Store(false)
	requireNow(t, q, "the reconcile passes")
}

// A wake that nothing reads any more, since the controller has stopped, ends with the manager and doesn't hold its stop.
func TestAWakeEndsWithTheManager(t *testing.T) {
	events := make(chan event.GenericEvent)
	wake, untilStopped := wakeOver(events)
	ctx, stop := context.WithCancel(t.Context())
	var running sync.WaitGroup
	running.Go(func() { assert.NoError(t, untilStopped.Start(ctx)) })
	running.Go(func() { wake("read") })
	require.Equal(t, "read", (<-events).Object.GetName())

	woken := make(chan struct{})
	running.Go(func() {
		wake("unread")
		close(woken)
	})
	stop()
	select {
	case <-woken:
	case <-time.After(10 * time.Second):
		require.Fail(t, "the wake still waits")
	}
	running.Wait()
}

// requireNow waits until q's time is now, for why.
func requireNow(t *testing.T, q *queues, why string) {
	t.Helper()
	require.Eventually(t, func() bool {
		now := time.Now()
		return !q.upToDate().Before(now)
	}, 10*time.Second, 10*time.Millisecond, why)
}

// has says whether the controller of name has built its queue.
func (q *queues) has(name string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.built[name] != nil
}

// A look at a case that is repeated, because the write of its status failed, counts the hand-out that failed once.
func TestAFailedHandOutCountsOnceWhenItsWriteIsRepeated(t *testing.T) {
	r := &assessments{}
	read := &triagev1alpha1.Assessment{ObjectMeta: metav1.ObjectMeta{Name: "a"},
		Status: triagev1alpha1.AssessmentStatus{Attempt: ptr.To(int32(1))}}
	for range 2 {
		require.EqualValues(t, 1, r.failed(read.DeepCopy(), failedRunner))
	}
	require.Equal(t, "1 hand-out failed: 1 runner error", r.howTheyEnded("a", 1))
}
