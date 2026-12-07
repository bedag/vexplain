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
	"strconv"
	"time"

	"golang.org/x/sync/semaphore"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
)

const (
	// smallWrite is the body size below which a write doesn't count against the budget: it holds little memory, and
	// it shouldn't wait behind a large one.
	smallWrite = 1 << 20
	// budgetRetryAfter is the Retry-After of the answer 429, in seconds; client-go waits it out and retries.
	budgetRetryAfter = 1
)

// budgetWait is how long a large write waits for room in the budget before the server answers 429. A test shortens it.
var budgetWait = 5 * time.Second

// writeBudget lets the large writes in flight carry at most budget bytes of body together. A server holds a few
// copies of a write's object while it decodes, converts, compresses and stores it, so the count of writes in flight
// bounds its memory only for writes of one size: four near the request limit pass what one server can hold. A write
// counts its Content-Length, or the whole budget when its length isn't known; one of 1 MiB or less doesn't count. A
// large write that finds no room within budgetWait gets 429 with Retry-After. A budget of 0 sets no bound.
func writeBudget(next http.Handler, budget int64) http.Handler {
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
		ctx, cancel := context.WithTimeout(req.Context(), budgetWait)
		err := room.Acquire(ctx, size)
		cancel()
		if err != nil {
			w.Header().Set("Retry-After", strconv.Itoa(budgetRetryAfter))
			tooMany := apierrors.NewTooManyRequests(fmt.Sprintf(
				"the server is writing other large objects; retry in %d s", budgetRetryAfter), budgetRetryAfter)
			gv := schema.GroupVersion{}
			if info, ok := genericapirequest.RequestInfoFrom(req.Context()); ok {
				gv = schema.GroupVersion{Group: info.APIGroup, Version: info.APIVersion}
			}
			responsewriters.ErrorNegotiated(tooMany, Codecs, gv, w, req)
			return
		}
		defer room.Release(size)
		next.ServeHTTP(w, req)
	})
}

// writes reports whether a request of the method carries an object to store.
func writes(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
}
