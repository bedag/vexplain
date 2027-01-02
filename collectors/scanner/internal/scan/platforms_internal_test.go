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

package scan

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

// These tests cover what a scan takes from the presence records that are its inputs: the repositories, the pods of its
// own cluster, and the platforms of the pods of every cluster.

const (
	localCluster  = "local"
	remoteCluster = "cluster-b"
	repositoryA   = "artifacts.example/a"
	teamA         = "team-a"
)

// presenceInput returns an input of the presence type from a cluster, whose workload in namespace team-a has a pod on
// each of the platforms, named pod-0, pod-1 and on. An empty platform is a pod that says none.
func presenceInput(t *testing.T, cluster string, repositories []string, platforms ...string) collector.Input {
	t.Helper()
	workload := evidence.PresenceWorkload{Kind: "Deployment", Namespace: teamA, Name: "app"}
	for i, platform := range platforms {
		workload.Pods = append(workload.Pods, evidence.PresencePod{Name: "pod-" + string(rune('0'+i)), Platform: platform})
	}
	data, err := json.Marshal(evidence.Presence{
		DigestKind: evidence.DigestKindRepoDigest, Repositories: repositories, Workloads: []evidence.PresenceWorkload{workload},
	})
	require.NoError(t, err)
	return collector.Input{Record: collector.Record{Type: evidence.TypePresence, Data: data}, Source: "workloads", Cluster: cluster}
}

func TestThePlatformsAndRepositoriesComeFromThePresenceOfEveryCluster(t *testing.T) {
	got, err := readPresence([]collector.Input{
		presenceInput(t, localCluster, []string{"artifacts.example/b", repositoryA},
			"linux/amd64"),
		presenceInput(t, remoteCluster, []string{repositoryA}, "linux/arm64",
			"linux/amd64"),
	}, localCluster)

	require.NoError(t, err)
	require.Equal(t, []string{"linux/amd64", "linux/arm64"}, got.platforms)
	require.Equal(t, []string{repositoryA, "artifacts.example/b"}, got.repositories)
	require.Equal(t, []podRef{{"team-a", "pod-0"}}, got.pods, "the pods of the collector's own cluster alone")
}

func TestAPodThatSaysNoPlatformOrOneTheAPICantHoldAddsNone(t *testing.T) {
	got, err := readPresence([]collector.Input{
		presenceInput(t, localCluster, []string{repositoryA}, "", "linux", "Linux/AMD64",
			"linux/arm64/v8"),
	}, localCluster)

	require.NoError(t, err)
	require.Equal(t, []string{"linux/arm64/v8"}, got.platforms)
	require.Len(t, got.pods, 4, "such a pod still has pull secrets")
}

func TestAScanTakesNoMoreThanItsMostPodsAndRepositories(t *testing.T) {
	repositories, platforms := make([]string, 0, maxRepositories+5), make([]string, 0, maxPods+5)
	for i := range maxRepositories + 5 {
		repositories = append(repositories, "artifacts.example/r"+string(rune('a'+i/26))+string(rune('a'+i%26)))
	}
	for range maxPods + 5 {
		platforms = append(platforms, "linux/amd64")
	}
	got, err := readPresence([]collector.Input{
		presenceInput(t, localCluster, repositories, platforms...),
	}, localCluster)

	require.NoError(t, err)
	require.Len(t, got.repositories, maxRepositories)
	require.Len(t, got.own, maxRepositories)
	require.Len(t, got.pods, maxPods)
}

// The repositories of the scanner's own cluster are kept apart, sorted, also where those of other clusters take every
// place among the repositories of all.
func TestThePresenceKeepsTheOwnClustersRepositories(t *testing.T) {
	remote := make([]string, 0, maxRepositories)
	for i := range maxRepositories {
		remote = append(remote, "artifacts.example/r"+string(rune('a'+i/26))+string(rune('a'+i%26)))
	}
	got, err := readPresence([]collector.Input{
		presenceInput(t, remoteCluster, remote, "linux/amd64"),
		presenceInput(t, localCluster, []string{"z.example/b", "z.example/a"}, "linux/amd64"),
	}, localCluster)

	require.NoError(t, err)
	require.Equal(t, []string{"z.example/a", "z.example/b"}, got.own)
	require.Equal(t, remote, got.repositories)
}

// The presence keeps the last pod of each CronJob also once that pod is gone, so those pods must not take the places of
// pods that exist.
func TestAScanTakesThePodsOfCronJobsAfterAllOthers(t *testing.T) {
	workloads := make([]evidence.PresenceWorkload, 0, maxPods+1)
	for i := range maxPods {
		workloads = append(workloads, evidence.PresenceWorkload{
			APIGroup: "batch", Kind: "CronJob", Namespace: teamA, Name: "job",
			Pods: []evidence.PresencePod{{Name: "job-" + string(rune('a'+i))}},
		})
	}
	workloads = append(workloads, evidence.PresenceWorkload{
		APIGroup: "apps", Kind: "Deployment", Namespace: "team-b", Name: "app",
		Pods: []evidence.PresencePod{{Name: "app-0"}},
	})
	data, err := json.Marshal(evidence.Presence{DigestKind: evidence.DigestKindRepoDigest, Workloads: workloads})
	require.NoError(t, err)

	got, err := readPresence([]collector.Input{
		{Record: collector.Record{Type: evidence.TypePresence, Data: data}, Cluster: localCluster},
	}, localCluster)

	require.NoError(t, err)
	require.Len(t, got.pods, maxPods)
	require.Equal(t, podRef{"team-b", "app-0"}, got.pods[0], "the pod that isn't a CronJob's comes first")
	require.Equal(t, podRef{teamA, "job-a"}, got.pods[1])
}

func TestPresenceThatIsNoPresenceFails(t *testing.T) {
	_, err := readPresence([]collector.Input{
		{Record: collector.Record{Type: evidence.TypePresence, Data: json.RawMessage(`[1]`)}, Cluster: localCluster},
	}, localCluster)

	require.Error(t, err)
}

func TestAPresenceOfAnUnknownDigestKindIsScanned(t *testing.T) {
	later := presenceInput(t, remoteCluster, []string{repositoryA}, "linux/arm64")
	later.Data = bytes.Replace(later.Data, []byte(evidence.DigestKindRepoDigest), []byte("LaterKind"), 1)

	got, err := readPresence([]collector.Input{
		presenceInput(t, localCluster, []string{repositoryA}, "linux/amd64"), later,
	}, localCluster)

	require.NoError(t, err)
	require.Equal(t, []string{"linux/amd64", "linux/arm64"}, got.platforms, "a pull that fails shows; a platform left out doesn't")
}
