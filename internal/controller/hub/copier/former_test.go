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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/controller/hub/copier"
	"github.com/bedag/vexplain/sdk/collector"
)

// formerPresenceType is the name that presenceType had before.
const formerPresenceType = "ch.bedag.vexplain.presence.v1alpha1"

// formerPresence is a presence record as a cluster behind the hub delivers it.
func formerPresence() collector.Record {
	r := presence(`{"v":1}`)
	r.Type = formerPresenceType
	return r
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

// stays requires that the copy of image A's presence is the one with uid, now and for a while.
func (e *env) stays(uid types.UID) {
	e.t.Helper()
	require.Never(e.t, func() bool {
		var got fleetv1alpha1.HubEvidence
		return e.hub.Get(e.t.Context(), client.ObjectKey{Name: imageAName}, &got) != nil || got.UID != uid
	}, 300*time.Millisecond, 10*time.Millisecond, "the copy went")
}

// settled waits until the copier has nothing left to do since it started.
func (e *env) settled() {
	e.t.Helper()
	require.Eventually(e.t, func() bool { return !e.copier.UpToDate().IsZero() }, 10*time.Second, 10*time.Millisecond)
}

// swept waits until the copier has listed the copies n times more.
func (e *env) swept(n int64) {
	e.t.Helper()
	want := e.hubSpy.lists.Load() + n
	require.Eventually(e.t, func() bool { return e.hubSpy.lists.Load() >= want }, 10*time.Second, 10*time.Millisecond)
}

// handedTo waits until the copy of image A's presence is the record of's, whatever it says.
func (e *env) handedTo(of *clusterv1alpha1.SpokeEvidence) {
	e.t.Helper()
	require.Eventually(e.t, func() bool {
		var got fleetv1alpha1.HubEvidence
		return e.hub.Get(e.t.Context(), client.ObjectKey{Name: imageAName}, &got) == nil &&
			got.Annotations[copier.AnnotationCopyOf] == of.Name
	}, 10*time.Second, 10*time.Millisecond, "the copy wasn't handed over")
}

// putGarbled writes r into the spoke with data that never decodes.
func (e *env) putGarbled(r collector.Record) *clusterv1alpha1.SpokeEvidence {
	e.t.Helper()
	ev, err := records.ClusterEvidence(r, workloads)
	require.NoError(e.t, err)
	ev.Annotations, ev.Data = nil, runtime.RawExtension{}
	ev.BinaryData, ev.DataContentEncoding = []byte("not gzip"), ptr.To(clusterv1alpha1.DataContentEncodingGzip)
	return e.store(ev)
}

func TestAClusterBehindTheHub(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	former := e.put(workloads, formerPresence())
	e.run()
	got := e.copyOf(imageAName)
	require.Equal(t, presenceType, got.Type)
	require.Equal(t, fleetv1alpha1.TypeLabelValue(presenceType), got.Labels[fleetv1alpha1.LabelType])
	require.Equal(t, former.Name, got.Annotations[copier.AnnotationCopyOf])

	current := e.put(workloads, presence(`{"v":2}`))
	e.says(current, got.UID)
	gets := e.spokeSpy.gets.Load()
	require.NoError(t, e.spoke.Delete(t.Context(), former))
	e.looked(gets)
	e.stays(got.UID)
	e.says(current, got.UID)

	require.NoError(t, e.spoke.Delete(t.Context(), current))
	e.gone(imageAName)
}

// While the cluster holds both records, the copy is the one's under the name of now, sweep after sweep: the former one
// says something older. When the one under the name of now goes, as when the cluster goes back, the former one has it.
func TestASweepWhileAClusterHoldsBothNames(t *testing.T) {
	e := newEnv(t)
	e.sweep = 100 * time.Millisecond
	e.heartbeat(workloads, fleetImage)
	former, current := e.put(workloads, formerPresence()), e.put(workloads, presence(`{"v":2}`))
	e.run()
	e.settled()
	got := e.copyOf(imageAName)
	e.says(current, got.UID)
	for range 5 {
		e.swept(1)
		require.Equal(t, got.ResourceVersion, e.copyOf(imageAName).ResourceVersion, "a sweep had the copy written again")
	}

	require.NoError(t, e.spoke.Delete(t.Context(), current))
	e.says(former, got.UID)
	e.stays(got.UID)
	require.NoError(t, e.spoke.Delete(t.Context(), former))
	e.gone(imageAName)
}

// A record under the name of now that the hub can't read leaves the fact without evidence: what the former record says
// is older, and would stand for as long as the cluster holds it.
func TestTheFormerRecordDoesNotFillInForOneThatNeverDecodes(t *testing.T) {
	t.Run("from the start", func(t *testing.T) {
		e := newEnv(t)
		e.sweep = 100 * time.Millisecond
		e.heartbeat(workloads, fleetImage)
		former, current := e.put(workloads, formerPresence()), e.putGarbled(presence(`{"v":2}`))
		e.refused = make(chan string, 1000) // each sweep refuses it again
		e.run()
		e.settled()
		e.swept(5)
		e.keepsTo(0, "the former record filled in")

		require.NoError(t, e.spoke.Delete(t.Context(), current))
		e.says(former, e.copyOf(imageAName).UID)
	})
	t.Run("when it comes", func(t *testing.T) {
		e := newEnv(t)
		e.heartbeat(workloads, fleetImage)
		e.put(workloads, formerPresence())
		e.run()
		e.settled()
		e.copyOf(imageAName)
		e.putGarbled(presence(`{"v":2}`))
		e.gone(imageAName)
		e.keepsTo(1, "the former record filled in")
	})
}

// The former record's write can still be on its way when the one under the name of now comes and is copied.
func TestAFormerRecordThatIsWrittenLateGivesTheCopyBack(t *testing.T) {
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
	close(hang)
	e.settled()
	e.says(current, uid)
}

func TestAChangeOfNamesThatTheHubMissed(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	former := e.put(workloads, formerPresence())
	stop := e.run()
	uid := e.copyOf(imageAName).UID
	stop()
	current := e.put(workloads, presence(`{"v":2}`))
	require.NoError(t, e.spoke.Delete(t.Context(), former))

	hang := make(chan struct{})
	e.hubSpy.mu.Lock()
	e.hubSpy.hang = hang // the new record's write, which finds no copy of its own and so creates one
	e.hubSpy.mu.Unlock()
	e.run()
	e.handedTo(current)
	close(hang)
	e.settled()
	e.says(current, uid)
}

// The former record has the copy back while the new one is gone, and the reply to its write is lost. When the new one
// comes again, saying what it said before, the copy that it gets says what the former one does, whatever the copier
// remembers.
func TestTheNewRecordComesAgainAfterAReplyWasLost(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	former, current := e.put(workloads, formerPresence()), e.put(workloads, presence(`{"v":2}`))
	e.run()
	e.settled()
	uid := e.copyOf(imageAName).UID
	e.says(current, uid)

	lost, back := make(chan struct{}), make(chan struct{})
	e.hubSpy.mu.Lock()
	e.hubSpy.loses, e.hubSpy.lost = former.Annotations[records.AnnotationDigest], lost
	e.hubSpy.mu.Unlock()
	require.NoError(t, e.spoke.Delete(t.Context(), current))
	e.says(former, uid)

	e.spokeSpy.hangGet.Store(&hangingGet{of: current.Name, until: back})
	gets := e.spokeSpy.gets.Load()
	current = e.put(workloads, presence(`{"v":2}`))
	e.looked(gets)
	close(lost)
	e.handedTo(current)
	close(back)
	e.says(current, uid)
}

// A former record that stops decoding while the one under the name of now is there says nothing that the hub wants: it
// isn't refused, and the copy that it had goes to the new one.
func TestAFormerRecordThatStopsDecodingLeavesTheCopyToTheNewOne(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	e.put(workloads, formerPresence())
	stop := e.run()
	uid := e.copyOf(imageAName).UID
	stop()
	e.putGarbled(formerPresence())
	current := e.put(workloads, presence(`{"v":2}`))

	hang := make(chan struct{})
	e.hubSpy.mu.Lock()
	e.hubSpy.hang, e.hubSpy.hangOf = hang, current.Name
	e.hubSpy.mu.Unlock()
	e.run()
	e.handedTo(current)
	close(hang)
	e.settled()
	e.says(current, uid)
	e.stays(uid)
	require.Empty(t, e.refused)
}

func TestAChangeOfNamesToARecordThatTheHubRefuses(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	former := e.put(workloads, formerPresence())
	stop := e.run()
	e.copyOf(imageAName)
	stop()
	e.putGarbled(presence(`{"v":2}`))
	require.NoError(t, e.spoke.Delete(t.Context(), former))

	e.run()
	require.Equal(t, workloads, recv(t, e.refused))
	e.gone(imageAName)
}

func TestACopyUnderTheFormerNameIsReplaced(t *testing.T) {
	for name, both := range map[string]bool{"by the former record": false, "by the new one, while both are there": true} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.heartbeat(workloads, fleetImage)
			former := e.put(workloads, formerPresence())
			before, err := records.FleetEvidence(formerPresence(), workloads, cluster)
			require.NoError(t, err)
			before.Subject.Cluster = nil
			before.Resources[0].Cluster = ptr.To(cluster)
			before.Identify()
			before.Annotations[copier.AnnotationCopyOf] = former.Name
			require.NoError(t, e.hub.Create(t.Context(), before))
			want := former
			if both {
				want = e.put(workloads, presence(`{"v":2}`))
			}

			e.run()
			e.gone(before.Name)
			e.settled()
			e.says(want, e.copyOf(imageAName).UID)
		})
	}
}

// The copier can find a record gone before its watch tells it, and then doesn't know yet of the one under the new name,
// which came before.
func TestARecordThatIsGoneBeforeTheWatchTellsIt(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	former := e.put(workloads, formerPresence())
	e.run()
	e.settled()
	uid := e.copyOf(imageAName).UID

	hang := make(chan struct{})
	e.spokeSpy.hangWatch.Store(&hang)
	current := e.put(workloads, presence(`{"v":2}`))
	require.NoError(t, e.spoke.Delete(t.Context(), former))
	gets := e.spokeSpy.gets.Load()
	e.heartbeat(configSecrets) // has every record looked at again
	e.looked(gets)
	e.stays(uid)
	close(hang)
	e.says(current, uid)
	e.stays(uid)
}

// The new record is written while the former one, which is gone, is being looked at: whoever read the copy before leaves
// it to the new record.
func TestTheNewRecordIsWrittenWhileTheFormerOneGoes(t *testing.T) {
	for name, metadata := range map[string]bool{"before the copy is handed over": false, "before the copy is deleted": true} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.heartbeat(workloads, fleetImage)
			former := e.put(workloads, formerPresence())
			e.run()
			e.settled()
			uid := e.copyOf(imageAName).UID

			hang := make(chan struct{})
			e.hubSpy.mu.Lock()
			e.hubSpy.hangGet, e.hubSpy.hangMetadata = hang, metadata
			e.hubSpy.mu.Unlock()
			require.NoError(t, e.spoke.Delete(t.Context(), former))
			require.Eventually(t, func() bool { return e.hubSpy.gets.Load() > 0 }, 10*time.Second, 10*time.Millisecond)
			current := e.put(workloads, presence(`{"v":2}`))
			e.says(current, uid)
			written := e.copyOf(imageAName).ResourceVersion
			close(hang)
			e.stays(uid)
			require.Equal(t, written, e.copyOf(imageAName).ResourceVersion, "the former record wrote over the new one's copy")
		})
	}
}
