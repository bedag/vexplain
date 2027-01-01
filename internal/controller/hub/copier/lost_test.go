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

package copier_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
)

// loses has the reply lost to the next write of a copy that has the digest of the record of, or to its delete: it lands,
// and answers an error once the channel closes.
func (e *env) loses(of *clusterv1alpha1.SpokeEvidence) chan struct{} {
	e.hubSpy.mu.Lock()
	defer e.hubSpy.mu.Unlock()
	e.hubSpy.loses, e.hubSpy.lost = of.Annotations[records.AnnotationDigest], make(chan struct{})
	return e.hubSpy.lost
}

// Whatever a write whose reply is lost did, the hub's copy says what the record says once the copier has tried again,
// without a sweep.
func TestARecordChangesAfterAReplyWasLost(t *testing.T) {
	t.Run("back to what the copy said before", func(t *testing.T) {
		e := newEnv(t)
		e.heartbeat(workloads, fleetImage)
		one := e.put(workloads, presence(`{"v":1}`))
		e.run()
		e.settled()
		uid := e.copyOf(imageAName).UID
		two, err := records.ClusterEvidence(presence(`{"v":2}`), workloads)
		require.NoError(t, err)
		lost := e.loses(two)
		e.store(two)
		e.says(two, uid)
		changed := time.Now()
		e.put(workloads, presence(`{"v":1}`))
		require.True(t, e.copier.UpToDate().Before(changed), "up to date while the write isn't answered")
		close(lost)
		e.says(one, uid)
		require.Eventually(t, func() bool { return e.copier.UpToDate().After(changed) }, 10*time.Second,
			10*time.Millisecond)
		e.says(one, uid)
	})
	t.Run("gone after its first copy", func(t *testing.T) {
		e := newEnv(t)
		e.heartbeat(workloads, fleetImage)
		one := e.put(workloads, presence(`{"v":1}`))
		lost := e.loses(one)
		e.run()
		e.copyOf(imageAName)
		require.NoError(t, e.spoke.Delete(t.Context(), one))
		close(lost)
		e.gone(imageAName)
	})
	t.Run("there again after its copy was deleted", func(t *testing.T) {
		e := newEnv(t)
		e.heartbeat(workloads, fleetImage)
		one := e.put(workloads, presence(`{"v":1}`))
		e.run()
		e.settled()
		e.copyOf(imageAName)
		lost := e.loses(one)
		require.NoError(t, e.spoke.Delete(t.Context(), one))
		e.gone(imageAName)
		one = e.put(workloads, presence(`{"v":1}`))
		close(lost)
		e.says(one, e.copyOf(imageAName).UID)
	})
}

// The new record goes, and the reply is lost to the update that gives its copy to the former one.
func TestAHandOverWhoseReplyIsLost(t *testing.T) {
	// handedOver returns once the update has landed.
	handedOver := func(t *testing.T) (e *env, former *clusterv1alpha1.SpokeEvidence, uid types.UID, lost chan struct{}) {
		e = newEnv(t)
		e.heartbeat(workloads, fleetImage)
		former = e.put(workloads, formerPresence())
		current := e.put(workloads, presence(`{"v":2}`))
		e.run()
		e.settled()
		uid = e.copyOf(imageAName).UID
		e.says(current, uid)
		lost = e.loses(current)
		require.NoError(t, e.spoke.Delete(t.Context(), current))
		e.handedTo(former)
		return e, former, uid, lost
	}
	t.Run("the former one stays", func(t *testing.T) {
		e, former, uid, lost := handedOver(t)
		close(lost)
		e.says(former, uid)
	})
	t.Run("the former one goes too", func(t *testing.T) {
		e, former, _, lost := handedOver(t)
		gets := e.spokeSpy.gets.Load()
		require.NoError(t, e.spoke.Delete(t.Context(), former))
		e.looked(gets) // the copier has seen that it is gone
		close(lost)
		e.gone(imageAName)
	})
	t.Run("the new one comes again", func(t *testing.T) {
		e, _, uid, lost := handedOver(t)
		current := e.put(workloads, presence(`{"v":2}`))
		close(lost)
		e.says(current, uid)
	})
	// Until the watch tells of the new record, the copier takes the former one for the only one, and lets it write.
	t.Run("the new one comes again before the watch tells it", func(t *testing.T) {
		e, former, uid, lost := handedOver(t)
		hang, back := make(chan struct{}), make(chan struct{})
		e.spokeSpy.hangWatch.Store(&hang)
		e.spokeSpy.hangGet.Store(&hangingGet{of: former.Name, until: back})
		current := e.put(workloads, presence(`{"v":2}`))
		gets := e.spokeSpy.gets.Load()
		close(lost)
		e.looked(gets + 1) // at both records
		close(back)
		e.says(former, uid)
		close(hang)
		e.says(current, uid)
	})
}

// The former record's write lands over the new one's copy, and its reply is lost.
func TestAFormerRecordThatIsWrittenLateWithoutAReply(t *testing.T) {
	e := newEnv(t)
	hang := make(chan struct{})
	e.heartbeat(workloads, fleetImage)
	former := e.put(workloads, formerPresence())
	e.hubSpy.hang, e.hubSpy.hangOf = hang, former.Name
	e.run()
	require.Eventually(t, func() bool { return e.hubSpy.wasCreated(imageAName) }, 10*time.Second, 10*time.Millisecond)
	current := e.put(workloads, presence(`{"v":2}`))
	uid := e.copyOf(imageAName).UID
	e.says(current, uid)
	lost := e.loses(former)
	close(hang)
	e.says(former, uid)
	close(lost)
	e.says(current, uid)
}
