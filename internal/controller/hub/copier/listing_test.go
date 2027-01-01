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
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
)

// listing has the copier list its copies, and returns once it has read them. The copier goes on with that list when end
// is called, which returns once it has taken it; it looks at the record about image A only when look is called.
func (e *env) listing() (hold, end, look func()) {
	e.t.Helper()
	other := presence(`{}`)
	other.Subject.Name = imageB
	e.put(workloads, other)
	e.run()
	e.settled()
	hang, back := make(chan struct{}), make(chan struct{})
	lists := e.hubSpy.lists.Load()
	e.hubSpy.mu.Lock()
	e.hubSpy.hangList = hang
	e.hubSpy.mu.Unlock()
	e.heartbeat(workloads, fleetImage, configv1alpha1.IntroducedKind{Group: "example.com", Kind: "Host", Key: "name",
		Scope: configv1alpha1.KindScopeFleet})
	require.Eventually(e.t, func() bool { return e.hubSpy.lists.Load() > lists }, 10*time.Second, 10*time.Millisecond)
	record, err := records.ClusterEvidence(presence(`{}`), workloads)
	require.NoError(e.t, err)
	hold = func() { e.spokeSpy.hangGet.Store(&hangingGet{of: record.Name, until: back}) }
	end = func() {
		gets := e.spokeSpy.gets.Load()
		close(hang)
		e.looked(gets) // at the record about image B, which the copier looks at again after the listing
	}
	return hold, end, func() { close(back) }
}

// A record that changes while the copier lists its copies, and changes back as the listing ends.
func TestARecordThatChangesDuringAListingAndBack(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	e.put(workloads, presence(`{"v":1}`))
	hold, end, look := e.listing()
	uid := e.copyOf(imageAName).UID
	e.says(e.put(workloads, presence(`{"v":2}`)), uid)

	hold()
	gets := e.spokeSpy.gets.Load()
	one := e.put(workloads, presence(`{"v":1}`))
	e.looked(gets)
	end()
	look()
	e.says(one, uid)
}

// A record that goes while the copier lists its copies, and comes back as it was as the listing ends.
func TestARecordThatGoesDuringAListingAndComesBack(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	one := e.put(workloads, presence(`{"v":1}`))
	hold, end, look := e.listing()
	e.copyOf(imageAName)
	require.NoError(t, e.spoke.Delete(t.Context(), one))
	e.gone(imageAName)

	hold()
	gets := e.spokeSpy.gets.Load()
	one = e.put(workloads, presence(`{"v":1}`))
	e.looked(gets)
	end()
	look()
	e.says(one, e.copyOf(imageAName).UID)
}

// A record that comes while the copier lists its copies, and goes as the listing ends.
func TestARecordThatComesDuringAListingAndGoes(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	hold, end, look := e.listing()
	one := e.put(workloads, presence(`{"v":1}`))
	e.copyOf(imageAName)

	hold()
	gets := e.spokeSpy.gets.Load()
	require.NoError(t, e.spoke.Delete(t.Context(), one))
	e.looked(gets)
	end()
	look()
	e.gone(imageAName)
}

// A record that carries no digest, as one written by hand, gets back a copy that went without the copier's doing.
func TestASweepRepairsTheMissingCopyOfARecordWithoutADigest(t *testing.T) {
	e := newEnv(t)
	e.sweep = 100 * time.Millisecond
	e.heartbeat(workloads, fleetImage)
	ev, err := records.ClusterEvidence(presence(`{"v":1}`), workloads)
	require.NoError(t, err)
	ev.Annotations = nil
	e.store(ev)
	e.run()
	e.settled()
	was := e.copyOf(imageAName)
	require.NoError(t, e.hub.Delete(t.Context(), was))
	require.Eventually(t, func() bool {
		var got fleetv1alpha1.HubEvidence
		return e.hub.Get(t.Context(), client.ObjectKey{Name: imageAName}, &got) == nil && got.UID != was.UID
	}, 10*time.Second, 10*time.Millisecond, "the copy isn't there again")
}

// The first listing after a restart finds what no worker has noted yet, and leaves it as it is.
func TestARestartWritesNoCopyAgain(t *testing.T) {
	e := newEnv(t)
	e.heartbeat(workloads, fleetImage)
	e.put(workloads, presence(`{"v":1}`))
	stop := e.run()
	e.copyOf(imageAName)
	stop()
	e.run()
	e.settled()
	e.keepsTo(1, "the copier wrote the copy again")
}
