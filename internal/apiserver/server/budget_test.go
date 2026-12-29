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

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/authentication/user"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	genericapiserver "k8s.io/apiserver/pkg/server"
)

const (
	mib = 1 << 20
	// wait is the default wait, long beside a test's second.
	wait = 5 * time.Second
)

// held is a handler that counts the requests in it, and holds each until release is closed.
type held struct {
	in, most atomic.Int32
	release  chan struct{}
}

func newHeld() *held { return &held{release: make(chan struct{})} }

func (h *held) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	n := h.in.Add(1)
	for m := h.most.Load(); n > m && !h.most.CompareAndSwap(m, n); m = h.most.Load() {
	}
	<-h.release
	h.in.Add(-1)
	w.WriteHeader(http.StatusOK)
}

// write sends a request of the method whose Content-Length is size, and returns its status.
func write(t *testing.T, h http.Handler, method string, size int64) int {
	t.Helper()
	req := httptest.NewRequest(method, "/apis/fleet.vexplain.bedag.ch/v1alpha1/hubevidences", strings.NewReader(""))
	req.ContentLength = size
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// eventually waits until cond holds, for at most a second.
func eventually(t *testing.T, cond func() bool) {
	t.Helper()
	require.Eventually(t, cond, time.Second, 5*time.Millisecond)
}

// Two large writes that don't fit the budget together run one after the other, and both succeed.
func TestLargeWritesThatDontFitTogetherRunInTurn(t *testing.T) {
	h := newHeld()
	budget := writeBudget(h, 50*mib, wait)
	codes := make(chan int, 2)
	for range 2 {
		go func() { codes <- write(t, budget, http.MethodPost, 40*mib) }()
	}
	eventually(t, func() bool { return h.in.Load() == 1 })
	time.Sleep(50 * time.Millisecond)
	require.EqualValues(t, 1, h.in.Load(), "the second large write runs beside the first")
	close(h.release)
	require.Equal(t, http.StatusOK, <-codes)
	require.Equal(t, http.StatusOK, <-codes)
	require.EqualValues(t, 1, h.most.Load())
}

// Large writes that fit the budget together run at once.
func TestLargeWritesThatFitTogetherRunAtOnce(t *testing.T) {
	h := newHeld()
	budget := writeBudget(h, 50*mib, wait)
	for range 2 {
		go func() { write(t, budget, http.MethodPut, 20*mib) }()
	}
	eventually(t, func() bool { return h.in.Load() == 2 })
	close(h.release)
}

// A large write that finds no room within the wait gets 429 with Retry-After, and never reaches the handler.
func TestALargeWriteWithoutRoomGets429(t *testing.T) {
	h := newHeld()
	budget := writeBudget(h, 50*mib, 50*time.Millisecond)
	go write(t, budget, http.MethodPost, 40*mib)
	eventually(t, func() bool { return h.in.Load() == 1 })

	req := httptest.NewRequest(http.MethodPatch, "/apis/fleet.vexplain.bedag.ch/v1alpha1/hubevidences/a", strings.NewReader(""))
	req.ContentLength = 30 * mib
	rec := httptest.NewRecorder()
	budget.ServeHTTP(rec, req)

	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))
	require.EqualValues(t, 1, h.in.Load())
	close(h.release)
}

// A write of unknown length counts the whole budget, and one larger than the budget runs alone rather than never.
func TestAWriteOfUnknownOrOversizedLengthTakesTheWholeBudget(t *testing.T) {
	for _, size := range []int64{-1, 80 * mib} {
		h := newHeld()
		budget := writeBudget(h, 50*mib, wait)
		codes := make(chan int, 2)
		go func() { codes <- write(t, budget, http.MethodPost, size) }()
		eventually(t, func() bool { return h.in.Load() == 1 })
		go func() { codes <- write(t, budget, http.MethodPost, 2*mib) }()
		time.Sleep(50 * time.Millisecond)
		require.EqualValues(t, 1, h.in.Load(), "size %d", size)
		close(h.release)
		require.Equal(t, http.StatusOK, <-codes)
		require.Equal(t, http.StatusOK, <-codes)
	}
}

// Small writes and reads don't count: they run while a large write holds the whole budget.
func TestSmallWritesAndReadsDontWait(t *testing.T) {
	h := newHeld()
	budget := writeBudget(h, 50*mib, wait)
	go write(t, budget, http.MethodPost, 50*mib)
	eventually(t, func() bool { return h.in.Load() == 1 })
	go write(t, budget, http.MethodPost, mib)
	go write(t, budget, http.MethodGet, -1)
	go write(t, budget, http.MethodDelete, 0)
	eventually(t, func() bool { return h.in.Load() == 4 })
	close(h.release)
}

// A budget of 0 sets no bound: the handler is the one passed.
func TestABudgetOfZeroSetsNoBound(t *testing.T) {
	h := newHeld()
	require.Same(t, http.Handler(h), writeBudget(h, 0, wait))
	require.Same(t, http.Handler(h), readBudget(h, 0, 0, wait))
}

// reading returns a request that its RequestInfo calls verb, of an object unless resource is false, as for the
// server's health checks.
func reading(verb string, resource bool) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/apis/fleet.vexplain.bedag.ch/v1alpha1/results", nil)
	return req.WithContext(genericapirequest.WithRequestInfo(req.Context(),
		&genericapirequest.RequestInfo{IsResourceRequest: resource, Verb: verb}))
}

// counting returns a request for a list of rows that searches by a part of a value, which takes a place of its own.
func counting() *http.Request {
	req := httptest.NewRequest(http.MethodGet,
		"/apis/fleet.vexplain.bedag.ch/v1alpha1/evidencerows?fieldSelector=type%3Da,contains.c%3Dx", nil)
	info, err := genericapiserver.NewRequestInfoResolver(&genericapiserver.Config{}).NewRequestInfo(req)
	if err != nil {
		panic(err)
	}
	return req.WithContext(genericapirequest.WithRequestInfo(req.Context(), info))
}

// serve sends req to h, and returns the answer.
func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// Reads beyond the budget wait for room, rather than get 429 at once, and run in turn.
func TestReadsBeyondTheBudgetWaitAndRunInTurn(t *testing.T) {
	h := newHeld()
	budget := readBudget(h, 2, 1, wait)
	codes := make(chan int, 3)
	for _, verb := range []string{verbList, verbGet, verbList} {
		go func() { codes <- serve(budget, reading(verb, true)).Code }()
	}
	eventually(t, func() bool { return h.in.Load() == 2 })
	time.Sleep(50 * time.Millisecond)
	require.EqualValues(t, 2, h.in.Load(), "a third read runs beside two")
	close(h.release)
	for range 3 {
		require.Equal(t, http.StatusOK, <-codes)
	}
	require.EqualValues(t, 2, h.most.Load())
}

// A read that finds no room within the wait gets 429 with Retry-After, and never reaches the handler.
func TestAReadWithoutRoomGets429(t *testing.T) {
	h := newHeld()
	budget := readBudget(h, 1, 1, 50*time.Millisecond)
	go serve(budget, reading(verbList, true))
	eventually(t, func() bool { return h.in.Load() == 1 })

	rec := serve(budget, reading(verbGet, true))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.Equal(t, "1", rec.Header().Get("Retry-After"))
	require.EqualValues(t, 1, h.in.Load())
	close(h.release)
}

// Watches, writes and the server's own paths don't count: they run while the reads take the whole budget.
func TestWatchesWritesAndTheServersOwnPathsDontWait(t *testing.T) {
	h := newHeld()
	budget := readBudget(h, 1, 1, wait)
	go serve(budget, reading(verbList, true))
	eventually(t, func() bool { return h.in.Load() == 1 })
	go serve(budget, reading("watch", true))
	go serve(budget, reading("create", true))
	go serve(budget, reading(verbGet, false))
	eventually(t, func() bool { return h.in.Load() == 4 })
	close(h.release)
}

// A read whose client leaves while it waits returns, and takes no room, neither for its read nor for its place: once
// the read before it ends, the next runs without waiting.
func TestAReadWhoseClientLeavesWhileItWaitsTakesNoRoom(t *testing.T) {
	h := newHeld()
	budget := readBudget(h, 1, 1, wait)
	first := make(chan int, 1)
	go func() { first <- serve(budget, reading(verbList, true)).Code }()
	eventually(t, func() bool { return h.in.Load() == 1 })

	// The first count holds the place while it waits for its read, so the second waits for the place.
	leave := make([]func(), 0, 3)
	for _, req := range []*http.Request{reading(verbGet, true), counting(), counting()} {
		ctx, cancel := context.WithCancel(req.Context())
		left := make(chan struct{})
		go func() {
			defer close(left)
			serve(budget, req.WithContext(ctx))
		}()
		// The semaphore tells no one who waits, so give the read time to reach its queue before its client leaves.
		time.Sleep(50 * time.Millisecond)
		leave = append(leave, func() {
			cancel()
			select {
			case <-left:
			case <-time.After(time.Second):
				t.Fatal("a read whose client left still waits")
			}
		})
	}
	// The last leaves first, so that it leaves while it still waits for the place.
	for _, l := range slices.Backward(leave) {
		l()
	}
	require.EqualValues(t, 1, h.in.Load())

	close(h.release)
	require.Equal(t, http.StatusOK, <-first)
	start := time.Now()
	require.Equal(t, http.StatusOK, serve(budget, counting()).Code)
	require.Less(t, time.Since(start), time.Second)
}

// A wait of 0 answers 429 at once, as the generic server does, to a read, to a count without a place and to a large
// write, and a request that finds room still runs.
func TestAWaitOfZeroAnswers429AtOnce(t *testing.T) {
	h := newHeld()
	reads, writes := readBudget(h, 2, 1, 0), writeBudget(h, 50*mib, 0)
	go serve(reads, counting())
	go write(t, writes, http.MethodPost, 40*mib)
	eventually(t, func() bool { return h.in.Load() == 2 })

	start := time.Now()
	require.Equal(t, http.StatusTooManyRequests, serve(reads, counting()).Code, "a read is free, and no place")
	go serve(reads, reading(verbList, true))
	eventually(t, func() bool { return h.in.Load() == 3 })
	require.Equal(t, http.StatusTooManyRequests, serve(reads, reading(verbGet, true)).Code)
	require.Equal(t, http.StatusTooManyRequests, write(t, writes, http.MethodPost, 40*mib))
	require.Less(t, time.Since(start), time.Second)
	close(h.release)
}

// asMaster returns req as sent by a member of system:masters, after authentication.
func asMaster(req *http.Request) *http.Request {
	admin := &user.DefaultInfo{Name: "admin", Groups: []string{user.SystemPrivilegedGroup, user.AllAuthenticated}}
	return req.WithContext(genericapirequest.WithUser(req.Context(), admin))
}

// A member of system:masters passes a full budget at once, as the generic server lets it, for a count's place too, and
// takes room when there is some.
func TestAMemberOfSystemMastersPassesAFullBudgetAtOnce(t *testing.T) {
	h := newHeld()
	reads := readBudget(h, 1, 1, wait)
	codes := make(chan int, 3)
	go func() { codes <- serve(reads, counting()).Code }()
	eventually(t, func() bool { return h.in.Load() == 1 })
	go func() { codes <- serve(reads, asMaster(reading(verbList, true))).Code }()
	eventually(t, func() bool { return h.in.Load() == 2 })
	go func() { codes <- serve(reads, asMaster(counting())).Code }()
	eventually(t, func() bool { return h.in.Load() == 3 })
	close(h.release)
	for range 3 {
		require.Equal(t, http.StatusOK, <-codes)
	}

	h = newHeld()
	writes := writeBudget(h, 50*mib, wait)
	go func() { codes <- write(t, writes, http.MethodPost, 40*mib) }()
	eventually(t, func() bool { return h.in.Load() == 1 })
	req := asMaster(httptest.NewRequest(http.MethodPost, "/apis/fleet.vexplain.bedag.ch/v1alpha1/hubevidences",
		strings.NewReader("")))
	req.ContentLength = 40 * mib
	go func() { codes <- serve(writes, req).Code }()
	eventually(t, func() bool { return h.in.Load() == 2 })
	close(h.release)
	require.Equal(t, http.StatusOK, <-codes)
	require.Equal(t, http.StatusOK, <-codes)

	h = newHeld()
	reads = readBudget(h, 1, 1, 0)
	go func() { codes <- serve(reads, asMaster(reading(verbList, true))).Code }()
	eventually(t, func() bool { return h.in.Load() == 1 })
	require.Equal(t, http.StatusTooManyRequests, serve(reads, reading(verbGet, true)).Code)
	close(h.release)
	require.Equal(t, http.StatusOK, <-codes)
}

// The lists that wait for the rows and those that count or search leave a read for the others, from 3 reads on, and
// each kind has a place whatever the number of reads.
func TestThePlacesFollowTheReads(t *testing.T) {
	for reads, want := range map[int][2]int{0: {0, 0}, 1: {1, 1}, 2: {1, 1}, 3: {1, 1}, 4: {2, 1}, 8: {4, 3}, 16: {8, 6}} {
		waiting, counting := places(reads)
		require.Equal(t, want, [2]int{waiting, counting}, "%d reads", reads)
	}
	for reads := 3; reads <= 64; reads++ {
		waiting, counting := places(reads)
		require.Less(t, waiting+counting, reads, "neither may take the last read of %d", reads)
		require.Positive(t, waiting, "%d reads", reads)
		require.Positive(t, counting, "%d reads", reads)
	}
}

// A list that counts takes its place before its read, so those that wait for a place leave the reads to the others.
func TestACountThatWaitsForItsPlaceHoldsNoRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, codes := newHeld(), make(chan int, 3)
		budget := readBudget(h, 2, 1, wait)
		for _, next := range []struct {
			req *http.Request
			in  int32
			why string
		}{
			{counting(), 1, "one counts"},
			{counting(), 1, "one more waits for its place"},
			{reading(verbList, true), 2, "the plain list is answered beside them"},
		} {
			go func() { codes <- serve(budget, next.req).Code }()
			synctest.Wait()
			require.Equal(t, next.in, h.in.Load(), next.why)
		}
		close(h.release)
		for range 3 {
			require.Equal(t, http.StatusOK, <-codes)
		}
	})
}

// What a list that counts has waited for its place, it waits less for its read.
func TestACountWaitsOnceForItsPlaceAndItsRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHeld()
		budget := readBudget(h, 1, 1, wait)
		go serve(budget, reading(verbList, true)) // holds the only read
		synctest.Wait()
		go serve(budget, counting()) // holds the place, and gives it back after wait
		synctest.Wait()
		time.Sleep(wait / 2)
		began := time.Now()
		rec := serve(budget, counting())
		require.Equal(t, http.StatusTooManyRequests, rec.Code)
		require.Equal(t, "1", rec.Header().Get("Retry-After"))
		require.Equal(t, wait, time.Since(began), "half of it for the place, and half for the read")
		close(h.release)
	})
}

// A count whose handler panics gives its place and its read back: with a wait of 0, the second would get 429 instead.
func TestACountThatPanicsGivesItsPlaceAndItsReadBack(t *testing.T) {
	budget := readBudget(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}), 1, 1, 0)
	for range 2 {
		require.PanicsWithError(t, http.ErrAbortHandler.Error(), func() { serve(budget, counting()) })
	}
}
