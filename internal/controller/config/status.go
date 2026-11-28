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

package config

import (
	"context"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/bedag/vexplain/internal/conditions"
)

// writeReady sets ready, with progress, and generation as observed, in conds and observed, which are obj's, and writes
// obj's status when that, or changed, changed it: writing only a change, a retry of an unchanged object costs no API
// call. A NotFound means the object went since it was read, and is no error. Any other error, a conflict included, is
// returned, and controller-runtime retries with a back-off.
func writeReady(ctx context.Context, c client.Client, obj client.Object, conds *[]metav1.Condition, observed **int64,
	generation int64, ready metav1.Condition, progress conditions.Progress, changed bool) error {
	changed = conditions.SetReady(conds, ready, progress) || changed
	changed = conditions.Observe(observed, generation) || changed
	if !changed {
		return nil
	}
	if err := c.Status().Update(ctx, obj); err != nil {
		return client.IgnoreNotFound(err)
	}
	logf.FromContext(ctx).Info("Updated the Ready condition", "status", ready.Status, "reason", ready.Reason)
	return nil
}
