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

package mcpserver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// A run's lock goes with its last call: a server that has served many runs holds no lock of an ended one.
func TestARunsLockGoesWithItsLastCall(t *testing.T) {
	var locks runLocks
	first, err := locks.lock(t.Context(), "case-a.1")
	require.NoError(t, err)
	other, err := locks.lock(t.Context(), "case-b.1")
	require.NoError(t, err, "another run is not kept waiting")
	require.Len(t, locks.held, 2)

	// A call that waits for the run gives up when its own context ends, and leaves nothing behind.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = locks.lock(ctx, "case-a.1")
	require.Error(t, err)
	require.Equal(t, 1, locks.held["case-a.1"].calls)

	// A call that waits gets the run once the call before it is done.
	got := make(chan func())
	go func() {
		unlock, err := locks.lock(context.Background(), "case-a.1")
		if err != nil {
			panic(err)
		}
		got <- unlock
	}()
	select {
	case <-got:
		t.Fatal("two calls of one run were served at once")
	default:
	}
	first()
	(<-got)()
	other()
	require.Empty(t, locks.held)
}
