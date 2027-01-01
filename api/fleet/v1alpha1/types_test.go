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

package v1alpha1_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"k8s.io/apimachinery/pkg/runtime"

	v1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apitest"
)

func TestALedgerEntryKeepsItsShape(t *testing.T) {
	apitest.RequireRoundTrip(t, `
apiVersion: fleet.vexplain.bedag.ch/v1alpha1
kind: LedgerEntry
metadata:
  name: container-cves-0123456789abcdef0123456789abcdef01234567-001-0001
assessment: container-cves-0123456789abcdef0123456789abcdef01234567
attempt: 1
id: ev-1
entryKind: Evidence
tool: query_evidence
arguments: '{"type":"ch.bedag.vexplain.presence.v1"}'
callResult: Succeeded
durationMilliseconds: 12
record:
  type: ch.bedag.vexplain.presence.v1
  source: workloads
  cluster: cluster-a
  subject: {cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}
  resources:
  - {cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}
  time: "2026-11-27T10:00:00Z"
  coveragePercent: 100
  staleSince: "2026-11-28T10:00:00Z"
output: H4sIAAAAAAAAA6uuBQBDv6ajAgAAAA==
outputContentEncoding: gzip
time: "2026-11-28T12:00:00Z"
`, &v1alpha1.LedgerEntry{})
}

func TestAddToSchemeRegistersEveryKind(t *testing.T) {
	apitest.RequireKinds(t, v1alpha1.SchemeGroupVersion, v1alpha1.AddToScheme, map[string]runtime.Object{
		"LedgerEntry":            &v1alpha1.LedgerEntry{},
		"LedgerEntryList":        &v1alpha1.LedgerEntryList{},
		"CollectorHeartbeat":     &v1alpha1.CollectorHeartbeat{},
		"CollectorHeartbeatList": &v1alpha1.CollectorHeartbeatList{},
	})
}

// An entry's name follows its Assessment, its attempt and its number, and its labels its case, so that one query
// lists a run, and a watch of the submission label sees how each run ended.
func TestALedgerEntrysNameIsItsAssessmentAttemptAndNumber(t *testing.T) {
	const digest = "0123456789abcdef0123456789abcdef01234567"
	e := v1alpha1.LedgerEntry{
		Assessment: "container-cves-" + digest, Attempt: 2, ID: "ev-3", EntryKind: v1alpha1.LedgerEntryToolResult,
	}
	require.Equal(t, "container-cves-"+digest+"-002-0003", v1alpha1.LedgerEntryName(e.Assessment, 2, 3))
	e.Identify()
	require.Equal(t, "container-cves-"+digest+"-002-0003", e.Name)
	require.Equal(t, map[string]string{
		"fleet.vexplain.bedag.ch/assessment": digest,
		"fleet.vexplain.bedag.ch/attempt":    "2",
	}, e.Labels)

	e.EntryKind = v1alpha1.LedgerEntrySubmission
	e.Identify()
	require.Equal(t, "true", e.Labels["fleet.vexplain.bedag.ch/submission"])
}

// Names sort as strings in the order of the run, so that kubectl lists a run in order.
func TestLedgerEntryNamesSortInTheOrderOfTheRun(t *testing.T) {
	const assessment = "container-cves-0123456789abcdef0123456789abcdef01234567"
	entries, attempts := make([]string, 0, 12), make([]string, 0, 3)
	for n := range int32(12) {
		entries = append(entries, v1alpha1.LedgerEntryName(assessment, 1, n+1))
	}
	for _, attempt := range []int32{2, 3, 10} {
		attempts = append(attempts, v1alpha1.LedgerEntryName(assessment, attempt, 1))
	}
	require.True(t, slices.IsSorted(entries))
	require.True(t, slices.IsSorted(attempts))
}
