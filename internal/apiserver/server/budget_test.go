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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const mib = 1 << 20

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
	budget := writeBudget(h, 50*mib)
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
	budget := writeBudget(h, 50*mib)
	for range 2 {
		go func() { write(t, budget, http.MethodPut, 20*mib) }()
	}
	eventually(t, func() bool { return h.in.Load() == 2 })
	close(h.release)
}

// A large write that finds no room within the wait gets 429 with Retry-After, and never reaches the handler.
func TestALargeWriteWithoutRoomGets429(t *testing.T) {
	budgetWait = 50 * time.Millisecond
	t.Cleanup(func() { budgetWait = 5 * time.Second })
	h := newHeld()
	budget := writeBudget(h, 50*mib)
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
		budget := writeBudget(h, 50*mib)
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
	budget := writeBudget(h, 50*mib)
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
	require.Same(t, http.Handler(h), writeBudget(h, 0))
}
