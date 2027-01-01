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
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub/copier"
)

// loses has the reply lost to the next write of a copy that has the digest of the record of, or to its delete: it lands,
// and answers an error once the channel closes.
func (e *env) loses(of *clusterv1alpha1.SpokeEvidence) chan struct{} {
	e.hubSpy.mu.Lock()
	defer e.hubSpy.mu.Unlock()
	e.hubSpy.loses, e.hubSpy.lost = of.Annotations[records.AnnotationDigest], make(chan struct{})
	return e.hubSpy.lost
}

// says waits until the copy of image A's presence copies the record of, with what it says, and requires that it is still
// the one with uid.
func (e *env) says(of *clusterv1alpha1.SpokeEvidence, uid types.UID) {
	e.t.Helper()
	var got fleetv1alpha1.HubEvidence
	require.Eventually(e.t, func() bool {
		return e.hub.Get(e.t.Context(), client.ObjectKey{Name: imageAName}, &got) == nil &&
			got.Annotations[copier.AnnotationCopyOf] == of.Name &&
			got.Annotations[records.AnnotationDigest] == of.Annotations[records.AnnotationDigest]
	}, 10*time.Second, 10*time.Millisecond, "the copy isn't that of %s", of.Name)
	require.Equal(e.t, uid, got.UID, "the copy went and came back")
	require.JSONEq(e.t, string(of.Data.Raw), string(got.Data.Raw))
}

// settled waits until the copier has nothing left to do since it started.
func (e *env) settled() {
	e.t.Helper()
	require.Eventually(e.t, func() bool { return !e.copier.UpToDate().IsZero() }, 10*time.Second, 10*time.Millisecond)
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
