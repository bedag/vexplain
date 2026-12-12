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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/bedag/vexplain/internal/ctrlutil"
)

// A reconcile that fails isn't tried again later than the resync, whatever controller-runtime's back-off would wait,
// up to 16 minutes: a run of errors that turns a collector failing shows within the grace and a resync, and so does
// its end.
func TestAnErrorIsTriedAgainAtLeastAsOftenAsTheControllerResyncs(t *testing.T) {
	limiter := ctrlutil.Limiter(30 * time.Second)
	request := reconcile.Request{NamespacedName: types.NamespacedName{Name: "a"}}

	require.Equal(t, 5*time.Millisecond, limiter.When(request), "a conflict is tried again at once")
	var last time.Duration
	for range 30 {
		last = limiter.When(request)
	}

	require.Equal(t, 30*time.Second, last)
}
