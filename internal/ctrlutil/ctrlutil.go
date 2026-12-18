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

// Package ctrlutil holds what the controllers of both managers share: the bound on a call to another server, the
// retry back-off, and a work queue that knows when it was last empty.
package ctrlutil

import (
	"context"
	"time"

	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// callTimeout bounds each call to another server, a collector or a cluster, so that one that doesn't answer holds the
// controller up no longer.
const callTimeout = 10 * time.Second

// Within runs call with a context that ends after callTimeout.
func Within[T any](ctx context.Context, call func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	return call(ctx)
}

// firstRetry is how long a controller waits before it tries a failed reconcile again, the first time, as
// controller-runtime does: a conflict with another write passes at once.
const firstRetry = 5 * time.Millisecond

// Limiter returns how long a controller that resyncs, such as the deployer, waits before it tries a failed
// reconcile again: controller-runtime's back-off, which doubles from firstRetry, but never longer than resync. A failed
// reconcile schedules no resync, and the back-off alone grows to 16 minutes, so a run of errors that turns a collector
// failing, and the end of it, would show late. Without a resync, it is controller-runtime's own back-off.
func Limiter(resync time.Duration) workqueue.TypedRateLimiter[reconcile.Request] {
	if resync <= 0 {
		return workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]()
	}
	return workqueue.NewTypedItemExponentialFailureRateLimiter[reconcile.Request](firstRetry, resync)
}
