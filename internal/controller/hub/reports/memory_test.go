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

package reports

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	"github.com/bedag/vexplain/internal/apitest"
)

// peakOfComparison returns the most live heap that one comparison of a cluster with workloads held at once, each
// workload with 250 results, and how many results it read. The cluster has no reports yet, and its spoke takes each
// one without keeping it, so that the peak is the builder's alone.
func peakOfComparison(t testing.TB, workloads int) (peak uint64, results int) {
	t.Helper()
	fleet := apitest.Fleet{Playbook: "container-cves", Images: 300, FindingsPerImage: 250,
		Clusters: []apitest.FleetCluster{{Name: clusterA, Workloads: workloads}}}
	scheme := runtime.NewScheme()
	require.NoError(t, clusterv1alpha1.AddToScheme(scheme))
	spoke := interceptor.NewClient(fake.NewClientBuilder().WithScheme(scheme).WithRESTMapper(mapper()).Build(),
		interceptor.Funcs{Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
			return nil
		}})
	live := apitest.NewLive()
	b := New(Options{Results: &apitest.FleetReader{Fleet: fleet, Live: live}, Cluster: clusterA, Client: spoke})
	defer b.queue.ShutDown()
	require.NoError(t, b.compare(t.Context()))
	return live.Peak(), fleet.Results()
}

// A comparison keeps of each result its report's row, made as the result's page comes, and never the result, whose
// metadata, managed fields and maps take about three times the row: what it holds at once grows with its reports.
func TestAComparisonHoldsRowsNotResults(t *testing.T) {
	peak, results := peakOfComparison(t, 80)
	require.Less(t, peak/uint64(results), uint64(2<<10), "bytes held at once per result of the cluster")
}

// BenchmarkComparison reports what one comparison holds at once of a large cluster: 175,000 results of 700 workloads.
func BenchmarkComparison(b *testing.B) {
	for b.Loop() {
		peak, _ := peakOfComparison(b, 700)
		b.ReportMetric(float64(peak)/(1<<20), "peak-MiB")
	}
}
