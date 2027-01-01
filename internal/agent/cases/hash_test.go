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

package cases_test

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
)

const (
	sbom     = "ch.bedag.vexplain.sbom.v1"
	presence = "ch.bedag.vexplain.presence.v1"
)

// sbomOf returns an SBOM of the design's image from cluster, with data.
func sbomOf(cluster, data string) evidence.Record {
	return evidence.Record{
		Name: "sbom-" + cluster, Type: sbom, Source: "syft", Cluster: ptr.To(cluster), Subject: image,
		Time: start, CoveragePercent: ptr.To[int32](95), Data: json.RawMessage(data),
		Resources: []fleetv1alpha1.ObjectRef{{Kind: kindPod, Namespace: ptr.To("team-a"), Name: "shop-1"}},
	}
}

func hash(t *testing.T, findingKey map[string]string, include map[string][]evidence.Record) string {
	t.Helper()
	h, err := cases.InputHash(findingKey, include)
	require.NoError(t, err)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), h)
	return h
}

func TestTheHashIgnoresTimeAndResources(t *testing.T) {
	before := sbomOf("cluster-a", `{"packages": ["libbrotli1"]}`)
	again := before
	again.Name, again.Time = "sbom-again", start.Add(time.Hour)
	again.Resources = append(again.Resources, fleetv1alpha1.ObjectRef{Kind: kindPod, Namespace: ptr.To("team-b"), Name: "shop-2"})
	require.Equal(t,
		hash(t, key, map[string][]evidence.Record{sbom: {before}}),
		hash(t, key, map[string][]evidence.Record{sbom: {again}}))
}

func TestTheHashFollowsDataCoverageAndSource(t *testing.T) {
	r := sbomOf("cluster-a", `{"packages": ["libbrotli1"]}`)
	base := hash(t, key, map[string][]evidence.Record{sbom: {r}})

	data, coverage, source, cluster := r, r, r, r
	data.Data = json.RawMessage(`{"packages": ["zlib"]}`)
	coverage.CoveragePercent = ptr.To[int32](50)
	source.Source = "trivy"
	cluster.Cluster = ptr.To("cluster-b")
	for name, changed := range map[string]evidence.Record{
		"data": data, "coverage": coverage, "source": source, "cluster": cluster,
	} {
		require.NotEqual(t, base, hash(t, key, map[string][]evidence.Record{sbom: {changed}}), name)
	}
	require.NotEqual(t, base, hash(t, other, map[string][]evidence.Record{sbom: {r}}), "the finding's key")
	require.NotEqual(t, base, hash(t, key, map[string][]evidence.Record{sbom: {r, sbomOf("cluster-b", `{}`)}}),
		"another record")
}

// A case is given its records without their details, so a change inside a detail alone changes nothing of its input.
func TestTheHashIgnoresAChangeInsideADetail(t *testing.T) {
	const was = `{"packages": ["libbrotli1"], "platforms": [{"platform": "linux/amd64", "document": {"content": 1}}]}`
	hashOf := func(data string) string {
		include, err := cases.Included(t.Context(), detailed(data), []configv1alpha1.TriageEvidenceType{{Type: sbom}},
			caseOfImage())
		require.NoError(t, err)
		return hash(t, key, include)
	}

	require.Equal(t, hashOf(was), hashOf(strings.Replace(was, `"content": 1`, `"content": 2`, 1)), "inside a detail")
	require.NotEqual(t, hashOf(was), hashOf(strings.Replace(was, "libbrotli1", "zlib", 1)), "outside one")
}

func TestTheHashIgnoresTheOrderOfRecords(t *testing.T) {
	a, b := sbomOf("cluster-a", `{"packages": ["libbrotli1"]}`), sbomOf("cluster-b", `{"packages": ["zlib"]}`)
	p := a
	p.Type, p.Source, p.Data = presence, "presence", json.RawMessage(`{"running": true}`)
	require.Equal(t,
		hash(t, key, map[string][]evidence.Record{sbom: {a, b}, presence: {p}}),
		hash(t, key, map[string][]evidence.Record{presence: {p}, sbom: {b, a}}))
}

func TestAStaleOrMissingIncludedRecordIsIncomplete(t *testing.T) {
	_, err := cases.InputHash(key, map[string][]evidence.Record{sbom: nil})
	require.ErrorIs(t, err, cases.ErrIncomplete)
	require.ErrorContains(t, err, sbom)

	stale := sbomOf("cluster-a", `{}`)
	stale.StaleSince = ptr.To(start)
	_, err = cases.InputHash(key, map[string][]evidence.Record{sbom: {stale}})
	require.ErrorIs(t, err, cases.ErrIncomplete)

	_, err = cases.InputHash(key, map[string][]evidence.Record{sbom: {sbomOf("cluster-b", `{}`), stale}})
	require.ErrorIs(t, err, cases.ErrIncomplete, "one of its records is stale")

	_, err = cases.InputHash(key, nil)
	require.NoError(t, err, "a playbook that includes nothing")
}

// A decision counts while its hash stands, so the new name of a type must not change it. The value is that of the
// release before the evidence types were renamed.
func TestTheHashOutlivesATypesFormerName(t *testing.T) {
	require.Equal(t, "sha256:4a668d812a4186757b1f23fa2b08f43d0fcc764770a4a912ac73b5f8006e1dd9",
		hash(t, map[string]string{"packageID": "5f2b", vulnerabilityID: "CVE-2026-0001"}, map[string][]evidence.Record{
			"ch.bedag.vexplain.presence.v1": {{Source: "workloads", Cluster: ptr.To("cluster-a"),
				Data: []byte(`{"running":true}`)}},
			"ch.bedag.vexplain.vulnerable-packages.v1": {{Source: "vulnerabilities",
				CoveragePercent: ptr.To[int32](97), Data: []byte(`{"packages":[]}`)}},
		}))
}

// A handle holds the Assessment's name, the first eight hex digits of its UID and the attempt, so that a recreated
// Assessment of the same name never takes an earlier one's handle. It parses from the right, since a name may hold dots.
func TestAHandleRoundTrips(t *testing.T) {
	const uid = "5B0C-1f8e-0000-4000-8000-000000000001"
	for _, assessment := range []string{"container-cves-3f9c8a12", "a.b.c"} {
		handle := cases.Handle(assessment, uid, 2)
		require.Equal(t, assessment+".5b0c1f8e.2", handle)
		gotAssessment, gotUID, attempt, err := cases.ParseHandle(handle)
		require.NoError(t, err)
		require.Equal(t, assessment, gotAssessment)
		require.Equal(t, "5b0c1f8e", gotUID)
		require.Equal(t, int32(2), attempt)
	}

	for _, bad := range []string{
		"container-cves-3f9c8a12.2", "container-cves-3f9c8a12", "container-cves-3f9c8a12.5b0c1f8e.",
		"container-cves-3f9c8a12.5b0c1f8e.0", "container-cves-3f9c8a12.5b0c1f8e.2x", "container-cves-3f9c8a12.5b0c1f8e.2.",
		"container-cves-3f9c8a12.5b0c1f8e.-2", "container-cves-3f9c8a12.5b0c1f8e.+2", "container-cves-3f9c8a12.5b0c1f8e.02",
		".5b0c1f8e.2", "5b0c1f8e.2", "container-cves-3f9c8a12.5b0c1f8e.99999999999",
		"container-cves-3f9c8a12..2", "container-cves-3f9c8a12.5b0c1f8.2", "container-cves-3f9c8a12.5b0c1f8e0.2",
		"container-cves-3f9c8a12.5B0C1F8E.2", "container-cves-3f9c8a12.5b0c1f8g.2",
	} {
		_, _, _, err := cases.ParseHandle(bad)
		require.Error(t, err, bad)
	}
	require.Equal(t, "a..1", cases.Handle("a", "", 1), "an object without a UID has a handle that never parses")
}
