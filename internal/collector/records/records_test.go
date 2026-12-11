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

package records_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/cluster"
	"github.com/bedag/vexplain/internal/apiserver/fleet"
	"github.com/bedag/vexplain/internal/apiserver/registry"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	presenceType = "ch.bedag.vexplain.presence.v1alpha1"
	plainType    = "ch.bedag.vexplain.plain.v1alpha1"
	imageKind    = "Image"
	exampleGroup = "vexplain.example"
)

func presence() collector.Record {
	return collector.Record{
		Type:      presenceType,
		Subject:   collector.Ref{Group: "vexplain.bedag.ch", Kind: imageKind, Name: "sha256:aa11"},
		Resources: []collector.Ref{{Group: "apps", Kind: "Deployment", Namespace: "team-a", Name: "web"}},
		Time:      time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
		Data:      json.RawMessage(`{"running":true}`),
	}
}

func evidenceKind(t *testing.T, kinds []registry.Kind) registry.Kind {
	t.Helper()
	for _, k := range kinds {
		if strings.HasSuffix(k.Resource.Resource, "evidences") {
			return k
		}
	}
	t.Fatal("no evidences kind")
	return registry.Kind{}
}

func TestClusterEvidenceIsIdentifiedAndDigested(t *testing.T) {
	e, err := records.ClusterEvidence(presence(), "workloads")
	require.NoError(t, err)
	require.Equal(t, "workloads-fe72dfbdee4b4a63c548c1f8ba58bad2ba917ce1", e.Name)
	require.Equal(t, "workloads", e.Labels[clusterv1alpha1.LabelSource])
	require.Regexp(t, "^[0-9a-f]{64}$", e.Annotations[records.AnnotationDigest])
	require.Empty(t, registry.Validate(evidenceKind(t, cluster.Kinds()), e))

	r := presence()
	r.Resources[0].Cluster = "cluster-a"
	_, err = records.ClusterEvidence(r, "workloads")
	var refusal *collector.Refusal
	require.True(t, errors.As(err, &refusal))
	require.Equal(t, collector.ReasonMalformed, refusal.Reason)
	r = presence()
	r.Subject.Cluster = "cluster-a"
	_, err = records.ClusterEvidence(r, "workloads")
	require.True(t, errors.As(err, &refusal))
}

func TestFleetEvidenceNamesItsCluster(t *testing.T) {
	e, err := records.FleetEvidence(presence(), "workloads", "local")
	require.NoError(t, err)
	require.Equal(t, "workloads-dcb1d4897f0dc1063f70dffdfab3ea157206eb15", e.Name)
	require.Equal(t, "local", e.Labels["fleet.vexplain.bedag.ch/cluster"])
	require.Equal(t, "workloads", e.Labels["fleet.vexplain.bedag.ch/source"])
	require.Empty(t, registry.Validate(evidenceKind(t, fleet.Kinds()), e))

	e, err = records.FleetEvidence(presence(), "workloads", "")
	require.NoError(t, err)
	require.NotContains(t, e.Labels, "fleet.vexplain.bedag.ch/cluster")
	require.Empty(t, registry.Validate(evidenceKind(t, fleet.Kinds()), e))
}

func TestDataAboveTheThresholdIsGzipped(t *testing.T) {
	r := presence()
	r.Data = append(append([]byte(`"`), bytes.Repeat([]byte("a"), collector.CompressAbove-1)...), '"') // 64 KiB + 1
	require.Len(t, r.Data, collector.CompressAbove+1)
	e, err := records.ClusterEvidence(r, "workloads")
	require.NoError(t, err)
	require.Empty(t, e.Data.Raw)
	require.NotEmpty(t, e.BinaryData)
	require.Equal(t, clusterv1alpha1.DataContentEncodingGzip, *e.DataContentEncoding)
	got, err := records.Data(e.Data, e.BinaryData, string(*e.DataContentEncoding))
	require.NoError(t, err)
	require.Equal(t, []byte(r.Data), got)

	r.Data = r.Data[:collector.CompressAbove] // at the threshold stays plain
	r.Data[len(r.Data)-1] = '"'
	e, err = records.ClusterEvidence(r, "workloads")
	require.NoError(t, err)
	require.Empty(t, e.BinaryData)
	require.Nil(t, e.DataContentEncoding)
	require.Equal(t, runtime.RawExtension{Raw: r.Data}, e.Data)
}

func TestTheDigestCoversEverythingButTime(t *testing.T) {
	digest := func(r collector.Record) string {
		e, err := records.ClusterEvidence(r, "workloads")
		require.NoError(t, err)
		return e.Annotations[records.AnnotationDigest]
	}
	base := digest(presence())
	require.Equal(t, base, digest(presence()))

	r := presence()
	r.Time = r.Time.Add(time.Hour)
	require.Equal(t, base, digest(r))

	pct := int32(50)
	r = presence()
	r.CoveragePercent = &pct
	require.NotEqual(t, base, digest(r))
	r = presence()
	r.Resources[0].Name = "api"
	require.NotEqual(t, base, digest(r))
	r = presence()
	r.Resources = nil
	require.NotEqual(t, base, digest(r))
	r = presence()
	r.Data = json.RawMessage(`{"running":false}`)
	require.NotEqual(t, base, digest(r))
	r = presence()
	r.Subject.Name = "sha256:def"
	require.NotEqual(t, base, digest(r))
	r = presence()
	r.Type = "ch.bedag.vexplain.other.v1alpha1"
	require.NotEqual(t, base, digest(r))
	r = presence()
	r.Data = json.RawMessage("{\"running\": true}") // the bytes as received, not re-encoded
	require.NotEqual(t, base, digest(r))
}
