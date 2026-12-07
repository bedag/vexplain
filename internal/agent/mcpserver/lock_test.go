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

// A run's lock goes with its last call: a server that has served many runs holds no lock of an ended one. That two
// calls of one run are never served at once is the concurrency tests' to show, through the server.
func TestARunsLockGoesWithItsLastCall(t *testing.T) {
	var locks runLocks
	a, b := runKey{caller: "runner", handle: "case-a.1"}, runKey{caller: "runner", handle: "case-b.1"}
	first, err := locks.lock(t.Context(), a)
	require.NoError(t, err)
	other, err := locks.lock(t.Context(), b)
	require.NoError(t, err, "another run is not kept waiting")
	another, err := locks.lock(t.Context(), runKey{caller: "another", handle: a.handle})
	require.NoError(t, err, "another caller is not kept waiting, whatever handle it names")
	require.Len(t, locks.held, 3)
	another()
	require.Len(t, locks.held, 2)

	// A call that waits for the run gives up when its own context ends, leaves nothing behind, and its error says
	// nothing of whose call it waited for.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = locks.lock(ctx, a)
	require.EqualError(t, err, "the call ended while it waited for an earlier call of the caller's to be done")
	require.Equal(t, 1, locks.held[a].calls)

	// A call that waits gets the run once the call before it is done.
	got := make(chan func())
	go func() {
		unlock, err := locks.lock(context.Background(), a)
		if err != nil {
			panic(err)
		}
		got <- unlock
	}()
	first()
	(<-got)()
	other()
	require.Empty(t, locks.held)
}
