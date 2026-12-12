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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

func TestSummarize(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 31, 0, 0, time.UTC)
	beat := func(name string, age time.Duration, state configv1alpha1.CollectorStreamState) fleetv1alpha1.CollectorHeartbeat {
		return fleetv1alpha1.CollectorHeartbeat{Collector: name, GraceSeconds: 300,
			Streams: []configv1alpha1.CollectorStream{{Role: configv1alpha1.CollectorRoleSpoke, State: state,
				RenewTime: metav1.NewTime(now.Add(-age))}}}
	}
	fresh := []fleetv1alpha1.CollectorHeartbeat{beat("workloads", time.Minute, "Live"), beat("rbac", time.Minute, "Live")}
	stale := []fleetv1alpha1.CollectorHeartbeat{beat("workloads", 19*time.Minute, "Live"), beat("rbac", time.Minute, "Live")}

	for name, tc := range map[string]struct {
		beats                      []fleetv1alpha1.CollectorHeartbeat
		ready                      bool
		status                     metav1.ConditionStatus
		reason, available, message string
	}{
		"all fresh": {fresh, true, metav1.ConditionTrue, "Available", "2/2", ""},
		"one late": {stale, true, metav1.ConditionFalse, "Unavailable", "1/2",
			"workloads: no heartbeat for 19m (grace 5m), stream was Live"},
		"not ready": {append(fresh, beat("x", 0, "Live")), false, metav1.ConditionUnknown, "Unknown", "0/3",
			"The hub can't reach the cluster, so it can't know its collectors; Ready says why."},
		"none": {nil, true, metav1.ConditionFalse, "None", "0/0", "The cluster runs no Collector."},
	} {
		t.Run(name, func(t *testing.T) {
			cond, available, collectors := summarize(tc.beats, tc.ready, now)
			require.Equal(t, "CollectorsAvailable", cond.Type)
			require.Equal(t, tc.status, cond.Status)
			require.Equal(t, tc.reason, cond.Reason)
			require.Equal(t, tc.message, cond.Message)
			require.Equal(t, tc.available, available)
			require.Len(t, collectors, len(tc.beats))
		})
	}

	_, _, collectors := summarize(stale, true, now)
	require.Equal(t, "rbac", collectors[0].Name, "sorted by name")
	require.Equal(t, metav1.ConditionTrue, collectors[0].Roles[0].Available)
	require.Equal(t, metav1.ConditionFalse, collectors[1].Roles[0].Available)
	_, _, collectors = summarize(stale, false, now)
	require.Equal(t, metav1.ConditionUnknown, collectors[0].Roles[0].Available)
}
