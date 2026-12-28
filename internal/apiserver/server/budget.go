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
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"golang.org/x/sync/semaphore"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"

	"github.com/bedag/vexplain/internal/apiserver/fleet/rows"
)

const (
	// smallWrite is the body size below which a write doesn't count against the budget: it holds little memory, and
	// it shouldn't wait behind a large one.
	smallWrite = 1 << 20
	// budgetRetryAfter is the Retry-After of the answer 429, in seconds; client-go waits it out and retries.
	budgetRetryAfter = 1
)

// The verbs of the reads that the read budget counts.
const (
	verbGet  = "get"
	verbList = "list"
)

// writeBudget lets the large writes in flight carry at most budget bytes of body together. A server holds a few
// copies of a write's object while it decodes, converts, compresses and stores it, so the count of writes in flight
// bounds its memory only for writes of one size: four near the request limit pass what one server can hold. A write
// counts its Content-Length, or the whole budget when its length isn't known; one of 1 MiB or less doesn't count. A
// large write that finds no room within wait gets 429 with Retry-After. A budget of 0 sets no bound.
func writeBudget(next http.Handler, budget int64, wait time.Duration) http.Handler {
	if budget <= 0 {
		return next
	}
	room := semaphore.NewWeighted(budget)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		size := req.ContentLength
		if !writes(req.Method) || (size >= 0 && size <= smallWrite) {
			next.ServeHTTP(w, req)
			return
		}
		if size < 0 || size > budget {
			size = budget
		}
		release := acquire(w, req, room, size, wait, "the server is writing other large objects")
		if release == nil {
			return
		}
		defer release()
		next.ServeHTTP(w, req)
	})
}

// readBudget lets budget reads of objects run at once. One more waits up to wait for room, since some clients, such
// as Grafana's Infinity, send each request once and show a 429 as an error, and then gets 429 with Retry-After.
// Watches, writes and the server's own paths, such as its health checks, don't count. A budget of 0 sets no bound.
//
// A list of rows that counts or searches by a part of a value takes one of counting places before it takes its read,
// so that those that wait for a place leave the reads to the others. It waits for both together no longer than wait.
func readBudget(next http.Handler, budget, counting int64, wait time.Duration) http.Handler {
	if budget <= 0 {
		return next
	}
	room, countingRoom := semaphore.NewWeighted(budget), semaphore.NewWeighted(counting)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		info, ok := genericapirequest.RequestInfoFrom(req.Context())
		if !ok || !info.IsResourceRequest || (info.Verb != verbGet && info.Verb != verbList) {
			next.ServeHTTP(w, req)
			return
		}
		began := time.Now()
		if rows.Counts(info) {
			release := acquire(w, req, countingRoom, 1, wait, "as many lists count or search by a part as may")
			if release == nil {
				return
			}
			defer release()
		}
		release := acquire(w, req, room, 1, wait-time.Since(began), "the server is serving as many reads as it may")
		if release == nil {
			return
		}
		defer release()
		next.ServeHTTP(w, req)
	})
}

// places returns how many of the reads that the server serves at once may be lists that wait on for the rows, and how
// many may be lists that count or search by a part of a value: half of them, and three eighths. From 3 reads on,
// that leaves some to the others, such as the engine's. 0 reads set no bound, on these lists either.
func places(reads int) (waiting, counting int) {
	if reads == 0 {
		return 0, 0
	}
	// shortcut: a server that takes 1 or 2 reads at once lets such lists take them all, since 0 means no bound; refuse
	// them there if anyone runs the hub so.
	return max(reads/2, 1), max(reads*3/8, 1)
}

// acquire takes n of room for req, waiting up to wait, and returns what gives it back, or nil once it has answered
// 429 with Retry-After and why. A member of system:masters takes room if there is some, and passes at once without
// if there is none.
func acquire(w http.ResponseWriter, req *http.Request, room *semaphore.Weighted, n int64, wait time.Duration,
	why string) (release func()) {
	release = func() { room.Release(n) }
	// A wait of 0 would end the wait before the room is tried at all.
	if room.TryAcquire(n) {
		return release
	}
	// The generic server lets the cluster's admins pass its bound, so that they can always reach a busy server. One
	// that finds room while others wait passes uncounted too, as only they may, since they pass a full budget anyway.
	if u, ok := genericapirequest.UserFrom(req.Context()); ok &&
		slices.Contains(u.GetGroups(), user.SystemPrivilegedGroup) {
		return func() {}
	}
	if wait > 0 {
		ctx, cancel := context.WithTimeout(req.Context(), wait)
		err := room.Acquire(ctx, n)
		cancel()
		if err == nil {
			return release
		}
	}
	w.Header().Set("Retry-After", strconv.Itoa(budgetRetryAfter))
	tooMany := apierrors.NewTooManyRequests(fmt.Sprintf("%s; retry in %d s", why, budgetRetryAfter), budgetRetryAfter)
	gv := schema.GroupVersion{}
	if info, ok := genericapirequest.RequestInfoFrom(req.Context()); ok {
		gv = schema.GroupVersion{Group: info.APIGroup, Version: info.APIVersion}
	}
	responsewriters.ErrorNegotiated(tooMany, Codecs, gv, w, req)
	return nil
}

// writes reports whether a request of the method carries an object to store.
func writes(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
}
