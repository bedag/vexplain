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

package triage_test

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/apitest"
	"github.com/bedag/vexplain/internal/fleetclient"
)

// peakOfGrouping returns the most live heap that grouping a playbook's results into cases held at once, as an
// Investigation's pass reads and groups them, and how many cases they made. Each of images has 250 findings, and the
// workloads of three clusters run the images in turn.
func peakOfGrouping(t testing.TB, images int, workloads ...int) (peak uint64, made int) {
	t.Helper()
	fleet := apitest.Fleet{Playbook: "container-cves", Images: images, FindingsPerImage: 250}
	for i, n := range workloads {
		fleet.Clusters = append(fleet.Clusters, apitest.FleetCluster{Name: string(rune('a'+i)) + "-cluster", Workloads: n})
	}
	var all []cases.Case
	peak = apitest.LivePeak(func() {
		groups := cases.NewGroups(fleet.Playbook)
		require.NoError(t, fleetclient.ListResults(t.Context(), &apitest.FleetReader{Fleet: fleet}, groups.Add,
			client.MatchingLabels{fleetv1alpha1.LabelPlaybook: fleet.Playbook}))
		all = groups.Cases()
		runtime.KeepAlive(groups)
	})
	return peak, len(all)
}

// An Investigation groups a playbook's results into cases, of which it keeps the counts, and each distinct cluster,
// namespace, resource and property value in a sorted list, every value one copy that all the cases share: a set of each
// in every case took twice as much, 4.6 KiB a case here, where the lists take 2.4 KiB with a page's garbage.
func TestGroupingKeepsEachValueOnce(t *testing.T) {
	peak, made := peakOfGrouping(t, 40, 94, 66, 17)
	require.Equal(t, 40*250, made)
	require.Less(t, peak/uint64(made), uint64(3<<10), "bytes held at once per case")
}

// BenchmarkGrouping reports what an Investigation's grouping holds at once of a large fleet's playbook: 330,000 results
// of 300 images on 1,320 workloads in three clusters, in 75,000 cases.
func BenchmarkGrouping(b *testing.B) {
	for b.Loop() {
		peak, _ := peakOfGrouping(b, 300, 700, 490, 130)
		b.ReportMetric(float64(peak)/(1<<20), "peak-MiB")
	}
}
