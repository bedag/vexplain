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

package hub

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
)

const (
	sbomType  = "example.sbom.v1alpha1"
	workloads = "workloads"
)

func TestRecordReadsTheRecordWhole(t *testing.T) {
	c := newHub(t)
	raw, data := sbom(t, 5<<20)
	e := createEvidence(t, c, raw)
	got, found, err := NewBodies(c).Record(t.Context(), e.Name)
	require.NoError(t, err)
	require.True(t, found)
	decoded, ok := got.Data.(map[string]any)
	require.True(t, ok, "%T", got.Data)
	// An integer is an int64, as Kubernetes decodes an unstructured object. The whole is compared without a diff, which
	// testify would take minutes to make of 5 MiB.
	require.Equal(t, data["count"], decoded["count"])
	require.True(t, reflect.DeepEqual(data, got.Data), "the data differs")
	got.Data = nil
	require.Equal(t, playbook.Record{
		Name: e.Name, Source: workloads, ResourceVersion: e.ResourceVersion, Type: sbomType, Cluster: clusterA,
		Time: e.Time.Time, CoveragePercent: ptr.To[int32](90), Subject: image, Resources: []playbook.Ref{shop},
	}, got)
}

// The run drops a record whose body differs from its envelope in its type or its subject, as a record that moved since
// the index took it: an envelope that read either otherwise than the body would drop every record.
func TestEnvelopeReadsNoData(t *testing.T) {
	c := newHub(t)
	raw, _ := sbom(t, 5<<20)
	e := createEvidence(t, c, raw)
	b := NewBodies(c)
	whole, _, err := b.Record(t.Context(), e.Name)
	require.NoError(t, err)
	bare, found, err := b.Envelope(t.Context(), e.Name)
	require.NoError(t, err)
	require.True(t, found)
	require.Nil(t, bare.Data)
	whole.Data = nil
	require.Equal(t, whole, bare)
}

// An envelope carries the record's digest and an answer's stamps, which the operations read, and no other annotation:
// kubectl's last applied configuration of a record written by hand holds its whole data.
func TestAnEnvelopeCarriesTheDigestAndTheStampsAlone(t *testing.T) {
	c := newHub(t)
	stamps := map[string]string{
		records.AnnotationDigest: "0a1b", records.AnnotationInputs: "2c3d", records.AnnotationFeeds: "vulnerability-db=1",
		records.AnnotationFeedsBuilt: "2026-12-01T00:00:00Z",
	}
	e := &fleetv1alpha1.HubEvidence{Type: sbomType, Source: workloads, Time: metav1.NewTime(made), Subject: image.ObjectRef(),
		Data: runtime.RawExtension{Raw: []byte(`{}`)}}
	e.Identify()
	e.Annotations = maps.Clone(stamps)
	e.Annotations["kubectl.kubernetes.io/last-applied-configuration"] = `{"data": {}}`
	require.NoError(t, c.Create(t.Context(), e))
	for method, read := range reads(NewBodies(c)) {
		t.Run(method, func(t *testing.T) {
			got, _, err := read(t.Context(), e.Name)
			require.NoError(t, err)
			require.Equal(t, stamps, got.Annotations)
		})
	}
}

func TestRecordDecodesGzippedData(t *testing.T) {
	c := newHub(t)
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, err := zw.Write([]byte(`{"a":1}`))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	e := &fleetv1alpha1.HubEvidence{
		Cluster: ptr.To(clusterA), Type: sbomType, Source: workloads, Time: metav1.NewTime(made), Subject: image.ObjectRef(),
		DataContentEncoding: ptr.To(fleetv1alpha1.DataContentEncodingGzip), BinaryData: zipped.Bytes(),
	}
	e.Identify()
	require.NoError(t, c.Create(t.Context(), e))
	b := NewBodies(c)
	got, found, err := b.Record(t.Context(), e.Name)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, map[string]any{"a": int64(1)}, got.Data)
	bare, _, err := b.Envelope(t.Context(), e.Name)
	require.NoError(t, err)
	require.Nil(t, bare.Data)
}

func TestTheRecordOfAGoneEvidenceIsNotFound(t *testing.T) {
	c := newHub(t)
	e := createEvidence(t, c, []byte(`{}`))
	require.NoError(t, c.Delete(t.Context(), e))
	for method, read := range reads(NewBodies(c)) {
		t.Run(method, func(t *testing.T) {
			_, found, err := read(t.Context(), e.Name)
			require.NoError(t, err)
			require.False(t, found)
		})
	}
}

// A read that fails fails the run: a record read as gone could leave out what fails a finding.
func TestAReadThatFailsIsAnError(t *testing.T) {
	unavailable := errors.New("the hub API server is unavailable")
	c := interceptor.NewClient(fake.NewClientBuilder().Build(), interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return unavailable
		},
	})
	for method, read := range reads(NewBodies(c)) {
		t.Run(method, func(t *testing.T) {
			_, found, err := read(t.Context(), "shop-sbom")
			require.ErrorIs(t, err, unavailable)
			require.False(t, found)
		})
	}
}

// reads returns the two reads of b, by name.
func reads(b engine.Bodies) map[string]func(context.Context, string) (playbook.Record, bool, error) {
	return map[string]func(context.Context, string) (playbook.Record, bool, error){"Record": b.Record, "Envelope": b.Envelope}
}

// createEvidence creates the Evidence shop-sbom with data in the hub of c: from cluster-a, about the image sha256:aa11,
// which shop runs there. It returns the Evidence as the hub returned it.
func createEvidence(t *testing.T, c client.Client, data []byte) *fleetv1alpha1.HubEvidence {
	t.Helper()
	e := &fleetv1alpha1.HubEvidence{
		Cluster:         ptr.To(clusterA),
		Type:            sbomType,
		Source:          "workloads",
		Time:            metav1.NewTime(made),
		CoveragePercent: ptr.To[int32](90),
		Subject:         image.ObjectRef(),
		Resources:       []fleetv1alpha1.ObjectRef{shop.ObjectRef()},
		Data:            runtime.RawExtension{Raw: data},
	}
	e.Identify()
	require.NoError(t, c.Create(t.Context(), e))
	return e
}

// sbom returns the data of an SBOM of more than size bytes, as JSON and as the hub decodes it, its integers int64: a
// list of packages, and their count.
func sbom(t *testing.T, size int) ([]byte, map[string]any) {
	t.Helper()
	packages := make([]any, size/100+1)
	for i := range packages {
		packages[i] = map[string]any{"name": fmt.Sprintf("package-%07d", i), "sha256": strings.Repeat("a", 64)}
	}
	data := map[string]any{"count": int64(len(packages)), "packages": packages}
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	require.Greater(t, len(raw), size)
	return raw, data
}
