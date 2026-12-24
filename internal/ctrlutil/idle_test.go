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

package ctrlutil_test

import (
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"k8s.io/client-go/util/workqueue"

	"github.com/bedag/vexplain/internal/ctrlutil"
)

// work hands the items of q to do, as the hub's workers do: one that fails comes back after the rate limiter's wait.
func work(q workqueue.TypedRateLimitingInterface[string], do func(string) error) {
	for {
		item, shutdown := q.Get()
		if shutdown {
			return
		}
		if err := do(item); err != nil {
			q.AddRateLimited(item)
		} else {
			q.Forget(item)
		}
		q.Done(item)
	}
}

// passing returns a do that runs f, and passes.
func passing(f func()) func(string) error {
	return func(string) error { f(); return nil }
}

// bubble runs f with an empty queue in a bubble of its own, where time passes at once.
func bubble(t *testing.T, f func(t *testing.T, q *ctrlutil.IdleQueue[string])) {
	synctest.Test(t, func(t *testing.T) {
		q := ctrlutil.NewIdleQueue("test", workqueue.DefaultTypedControllerRateLimiter[string]())
		defer q.ShutDown()
		f(t, q)
	})
}

// at requires that q was last empty at want, for what.
func at(t *testing.T, q *ctrlutil.IdleQueue[string], want time.Time, what string) {
	t.Helper()
	if got := q.LastEmpty(); !got.Equal(want) {
		t.Fatalf("%s: last empty %v before now, want %v", what, time.Since(got), time.Since(want))
	}
}

func TestAQuietQueueIsEmptyNow(t *testing.T) {
	bubble(t, func(t *testing.T, q *ctrlutil.IdleQueue[string]) {
		time.Sleep(time.Hour)
		at(t, q, time.Now(), "quiet")
	})
}

func TestAnItemThatHangsStopsTheTime(t *testing.T) {
	bubble(t, func(t *testing.T, q *ctrlutil.IdleQueue[string]) {
		release := make(chan struct{})
		go work(q, passing(func() { <-release }))
		time.Sleep(time.Hour) // nobody looks meanwhile
		start := time.Now()
		q.Add("stuck")
		time.Sleep(3 * time.Hour)
		at(t, q, start, "hangs")
		close(release)
		synctest.Wait()
		at(t, q, time.Now(), "released")
	})
}

func TestAnItemThatFailsStopsTheTime(t *testing.T) {
	bubble(t, func(t *testing.T, q *ctrlutil.IdleQueue[string]) {
		var broken atomic.Bool
		broken.Store(true)
		go work(q, func(i string) error {
			if i == "bad" && broken.Load() {
				return errors.New("refused")
			}
			return nil
		})
		start := time.Now()
		q.Add("bad")
		for range 100 {
			q.Add("good")
			time.Sleep(time.Minute)
		}
		at(t, q, start, "fails")
		broken.Store(false)
		time.Sleep(20 * time.Minute)
		at(t, q, time.Now(), "passes")
	})
}

func TestAHeldItemStopsTheTimeUntilItPasses(t *testing.T) {
	bubble(t, func(t *testing.T, q *ctrlutil.IdleQueue[string]) {
		start := time.Now()
		q.Add("x")
		item, _ := q.Get()
		q.Hold(item)
		q.Done(item)
		rounds := 0
		go work(q, passing(func() { rounds++ }))
		time.Sleep(24 * time.Hour)
		at(t, q, start, "held")
		if rounds != 0 {
			t.Fatalf("a held item came back %d times by itself", rounds)
		}
		q.Add("x")
		synctest.Wait()
		at(t, q, time.Now(), "passes")
	})
}

func TestABusyQueueIsEmptyNowAndThen(t *testing.T) {
	bubble(t, func(t *testing.T, q *ctrlutil.IdleQueue[string]) {
		go work(q, passing(func() { time.Sleep(2 * time.Second) }))
		for range 1000 {
			q.Add("x")
			time.Sleep(time.Second)
			if age := time.Since(q.LastEmpty()); age > 5*time.Second {
				t.Fatal(age)
			}
			time.Sleep(4 * time.Second)
		}
	})
}

func TestWhatComesBackLaterDoesntWait(t *testing.T) {
	bubble(t, func(t *testing.T, q *ctrlutil.IdleQueue[string]) {
		go work(q, passing(func() {}))
		q.AddAfter("x", time.Hour)
		time.Sleep(time.Minute)
		at(t, q, time.Now(), "later")
	})
}

// An item that is added while it is worked on is worked on once more.
func TestAnItemAddedWhileItIsWorkedOn(t *testing.T) {
	bubble(t, func(t *testing.T, q *ctrlutil.IdleQueue[string]) {
		go work(q, passing(func() { time.Sleep(time.Minute) }))
		start := time.Now()
		q.Add("x")
		time.Sleep(time.Second)
		q.Add("x")
		time.Sleep(90 * time.Second)
		at(t, q, start, "the second round")
		time.Sleep(time.Minute)
		at(t, q, time.Now(), "done")
	})
}

// The reader's race: whoever sees the queue empty after the items were added sees their work done.
func TestNoItemIsForgottenBetweenWaitingAndWork(t *testing.T) {
	q := ctrlutil.NewIdleQueue("test", workqueue.DefaultTypedControllerRateLimiter[string]())
	defer q.ShutDown()
	var count atomic.Int64
	for range 2 {
		go work(q, passing(func() { time.Sleep(20 * time.Microsecond); count.Add(1) }))
	}
	wrong, looks := 0, 0
	for round := range int64(2000) {
		want := (round + 1) * 3
		for _, i := range []string{"a", "b", "c"} {
			q.Add(i)
		}
		added := time.Now()
		for {
			looks++
			if q.LastEmpty().After(added) {
				if count.Load() != want {
					wrong++
				}
				break
			}
		}
		for count.Load() != want {
			time.Sleep(time.Microsecond)
		}
		for !q.LastEmpty().After(added) {
			time.Sleep(time.Microsecond)
		}
	}
	if wrong > 0 {
		t.Fatalf("%d of 2000 rounds looked done before they were", wrong)
	}
	t.Log(looks, "looks")
}
