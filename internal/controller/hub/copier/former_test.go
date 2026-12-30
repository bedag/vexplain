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

// garble has the spoke's record hold data that doesn't decode.
func (e *env) garble(ev *clusterv1alpha1.SpokeEvidence) {
	e.t.Helper()
	ev.Annotations, ev.Data = nil, runtime.RawExtension{}
	ev.BinaryData, ev.DataContentEncoding = []byte("not gzip"), ptr.To(clusterv1alpha1.DataContentEncodingGzip)
	ev.ResourceVersion = ""
	require.NoError(e.t, e.spoke.Update(e.t.Context(), ev))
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
	require.NoError(t, e.spoke.Delete(t.Context(), former))
	e.stays(got.UID)
	e.says(current, got.UID)

	require.NoError(t, e.spoke.Delete(t.Context(), current))
	e.gone(imageAName)
}

// Both records write the copy in the first sweep, in either order, so the copy can name the one that goes.
func TestASweepWhileAClusterHoldsBothNames(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	first, second := e.put(workloads, formerPresence()), e.put(workloads, presence(`{"v":2}`))
	e.run()
	e.settled()
	got := e.copyOf(imageAName)
	if got.Annotations[copier.AnnotationCopyOf] == second.Name {
		first, second = second, first
	}
	require.Equal(t, first.Name, got.Annotations[copier.AnnotationCopyOf])

	require.NoError(t, e.spoke.Delete(t.Context(), first))
	e.says(second, got.UID)
	e.stays(got.UID)

	require.NoError(t, e.spoke.Delete(t.Context(), second))
	e.gone(imageAName)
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
	require.Eventually(t, func() bool {
		var got fleetv1alpha1.HubEvidence
		return e.hub.Get(t.Context(), client.ObjectKey{Name: imageAName}, &got) == nil &&
			got.Annotations[copier.AnnotationCopyOf] == current.Name
	}, 10*time.Second, 10*time.Millisecond, "the copy wasn't handed over")
	close(hang)
	e.settled()
	e.says(current, uid)
}

func TestAChangeOfNamesToARecordThatTheHubRefuses(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	former := e.put(workloads, formerPresence())
	stop := e.run()
	e.copyOf(imageAName)
	stop()
	e.garble(e.put(workloads, presence(`{"v":2}`)))
	require.NoError(t, e.spoke.Delete(t.Context(), former))

	e.run()
	require.Equal(t, workloads, recv(t, e.refused))
	e.gone(imageAName)
}

func TestACopyUnderTheFormerNameIsReplaced(t *testing.T) {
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

	e.run()
	require.Equal(t, former.Name, e.copyOf(imageAName).Annotations[copier.AnnotationCopyOf])
	e.gone(before.Name)
	e.settled()
	e.copyOf(imageAName)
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
