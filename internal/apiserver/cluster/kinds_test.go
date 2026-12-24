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

package cluster_test

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/cluster"
	"github.com/bedag/vexplain/internal/apiserver/registry"
)

const (
	teamA, teamB = "team-a", "team-b"
	scopeNS      = "scope.namespace"
)

// validate validates obj as the kind of the cluster group that it is.
func validate(t *testing.T, obj runtime.Object) field.ErrorList {
	t.Helper()
	for _, k := range cluster.Kinds() {
		if reflect.TypeOf(k.New()) == reflect.TypeOf(obj) {
			return registry.Validate(k, obj)
		}
	}
	t.Fatalf("the cluster group has no kind %T", obj)
	return nil
}

// requireOne checks that errs holds one error, of type at path with detail.
func requireOne(t *testing.T, errs field.ErrorList, errType field.ErrorType, path, detail string) {
	t.Helper()
	require.Len(t, errs, 1, errs)
	require.Equal(t, errType, errs[0].Type, errs[0].Error())
	require.Equal(t, path, errs[0].Field, errs[0].Error())
	require.Equal(t, detail, errs[0].Detail)
}

var summary = clusterv1alpha1.ReportSummary{
	Pass: ptr.To[int32](0), Fail: ptr.To[int32](0), Warn: ptr.To[int32](0), Error: ptr.To[int32](0), Skip: ptr.To[int32](0),
}

func TestAReportStaysInTheNamespaceOfItsResource(t *testing.T) {
	for name, scope := range map[string]*string{"of team-b": ptr.To(teamB), "with no namespace": nil, "of team-a": ptr.To(teamA)} {
		t.Run("a report in team-a about a resource "+name, func(t *testing.T) {
			errs := validate(t, &clusterv1alpha1.ResourceReport{
				ObjectMeta: metav1.ObjectMeta{Name: "deployment-shop", Namespace: teamA},
				Scope:      clusterv1alpha1.ReportScope{APIVersion: "apps/v1", Kind: "Deployment", Namespace: scope, Name: "shop"},
				Summary:    summary,
			})
			if scope != nil && *scope == teamA {
				require.Empty(t, errs)
				return
			}
			requireOne(t, errs, field.ErrorTypeInvalid, scopeNS, "must be the report's own namespace")
		})
	}
}

func TestAClusterReportIsAboutAClusterScopedResource(t *testing.T) {
	r := &clusterv1alpha1.ClusterResourceReport{
		ObjectMeta: metav1.ObjectMeta{Name: "clusterrole-admin"},
		Scope:      clusterv1alpha1.ReportScope{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: "admin"},
		Summary:    summary,
	}
	require.Empty(t, validate(t, r))
	r.Scope.Namespace = ptr.To(teamA)
	requireOne(t, validate(t, r), field.ErrorTypeForbidden, scopeNS, "a ClusterResourceReport is about a cluster-scoped resource")
}

// The examples of the data plane's design, as the tests of api/cluster/v1alpha1 hold them.
const evidenceExample = `
apiVersion: cluster.vexplain.bedag.ch/v1alpha1
kind: SpokeEvidence
metadata:
  name: 3f9c
type: ch.bedag.vexplain.presence.v1alpha1
source: workloads
time: "2026-11-27T10:00:00Z"
coveragePercent: 100
subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11"}
resources:
- {group: apps, kind: Deployment, namespace: team-a, name: shop}
- {group: apps, kind: Deployment, namespace: team-a, name: shop-canary}
data: {}
`

const reportExample = `
apiVersion: cluster.vexplain.bedag.ch/v1alpha1
kind: ResourceReport
metadata:
  name: deployment-shop-821af51496
  namespace: team-a
  labels:
    app.kubernetes.io/managed-by: vexplain
scope: {apiVersion: apps/v1, kind: Deployment, namespace: team-a, name: shop}
summary: {pass: 31, fail: 4, warn: 2, error: 0, skip: 1}
results:
- source: vexplain
  policy: container-cves
  rule: mitigated-by-config
  result: pass
  message: the vulnerable feature is turned off in this workload's configuration
  properties:
    subject: Image.vexplain.bedag.ch/sha256:aa11
    vulnerabilityID: CVE-2026-1111
    packageID: pkg:deb/debian/openssl@3.0.13
    vex.status: not_affected
    vex.justification: inline_mitigations_already_exist
    urgency: high
`

func TestTheDesignsExamplesPass(t *testing.T) {
	for manifest, obj := range map[string]runtime.Object{
		evidenceExample: &clusterv1alpha1.SpokeEvidence{}, reportExample: &clusterv1alpha1.ResourceReport{},
	} {
		require.NoError(t, yaml.UnmarshalStrict([]byte(manifest), obj))
		if e, ok := obj.(*clusterv1alpha1.SpokeEvidence); ok {
			e.Identify()
		}
		require.Empty(t, validate(t, obj), "%T", obj)
	}
}

func TestAReportRowTakesWhatTheBuilderWritesAndNoMore(t *testing.T) {
	// reports returns a namespaced and a cluster-scoped report whose first row holds props.
	reports := func(props map[string]string) map[string]runtime.Object {
		rows := []clusterv1alpha1.ReportResult{{Source: "vexplain", Policy: "container-cves", Result: clusterv1alpha1.ResultPass, Properties: props}}
		return map[string]runtime.Object{
			"ResourceReport": &clusterv1alpha1.ResourceReport{
				ObjectMeta: metav1.ObjectMeta{Name: "deployment-shop", Namespace: teamA},
				Scope:      clusterv1alpha1.ReportScope{APIVersion: "apps/v1", Kind: "Deployment", Namespace: ptr.To(teamA), Name: "shop"},
				Summary:    summary, Results: rows,
			},
			"ClusterResourceReport": &clusterv1alpha1.ClusterResourceReport{
				ObjectMeta: metav1.ObjectMeta{Name: "clusterrole-admin"},
				Scope:      clusterv1alpha1.ReportScope{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole", Name: "admin"},
				Summary:    summary, Results: rows,
			},
		}
	}
	// full returns the properties at the bounds: 521 of 1024 characters.
	full := func() map[string]string {
		props := map[string]string{}
		for i := range 521 {
			props[fmt.Sprintf("p%d", i)] = strings.Repeat("v", 1024)
		}
		return props
	}
	// refused wants an error of typ at results[0].properties; the schema's allOf adds a second one about a too long value.
	refused := func(t *testing.T, errs field.ErrorList, typ field.ErrorType) {
		t.Helper()
		for _, err := range errs {
			if err.Type == typ && strings.HasPrefix(err.Field, "results[0].properties") {
				return
			}
		}
		t.Fatalf("want %s at results[0].properties, got %v", typ, errs)
	}
	cases := map[string]struct {
		change func(map[string]string)
		typ    field.ErrorType
	}{
		"a 522nd property":           {func(p map[string]string) { p["extra"] = "v" }, field.ErrorTypeTooMany},
		"a value of 1025 characters": {func(p map[string]string) { p["p0"] = strings.Repeat("v", 1025) }, field.ErrorTypeTooLong},
		"a key of 64 characters":     {func(p map[string]string) { p[strings.Repeat("k", 64)] = "v" }, field.ErrorTypeTooLong},
	}
	for kind, obj := range reports(full()) {
		require.Empty(t, validate(t, obj), kind)
	}
	for name, c := range cases {
		props := full()
		if name == "a key of 64 characters" {
			delete(props, "p0")
		}
		c.change(props)
		for kind, obj := range reports(props) {
			t.Run(name+" in a "+kind, func(t *testing.T) { refused(t, validate(t, obj), c.typ) })
		}
	}
}

// Both kinds of report show their resource, their urgency and their counts, the passes and the skips only when wide; a
// report without the label of an urgency, or a count, shows none.
func TestTheReportsTablesShowTheResourceTheUrgencyAndTheCounts(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	metadata := func() metav1.ObjectMeta {
		return metav1.ObjectMeta{CreationTimestamp: metav1.NewTime(now.Add(-5 * time.Minute)),
			Labels: map[string]string{clusterv1alpha1.LabelUrgency: "OutOfCycle", "team": "a"}}
	}
	counts := func() clusterv1alpha1.ReportSummary {
		return clusterv1alpha1.ReportSummary{Pass: ptr.To[int32](31), Fail: ptr.To[int32](4), Warn: ptr.To[int32](2),
			Error: ptr.To[int32](1), Skip: ptr.To[int32](3)}
	}
	backup := &clusterv1alpha1.ResourceReport{ObjectMeta: metadata(), Summary: counts(),
		Scope: clusterv1alpha1.ReportScope{APIVersion: "batch/v1", Kind: "CronJob", Namespace: ptr.To(teamA), Name: "backup"}}
	ns := &clusterv1alpha1.ClusterResourceReport{ObjectMeta: metadata(), Summary: counts(),
		Scope: clusterv1alpha1.ReportScope{APIVersion: "v1", Kind: "Namespace", Name: teamA}}
	for _, tc := range []struct {
		resource string
		report   runtime.Object
		metadata *metav1.ObjectMeta
		scope    clusterv1alpha1.ReportScope
		summary  *clusterv1alpha1.ReportSummary
	}{
		{"resourcereports", backup, &backup.ObjectMeta, backup.Scope, &backup.Summary},
		{"clusterresourcereports", ns, &ns.ObjectMeta, ns.Scope, &ns.Summary},
	} {
		t.Run(tc.resource, func(t *testing.T) {
			var columns []registry.Column
			for _, k := range cluster.Kinds() {
				if k.Resource.Resource == tc.resource {
					columns = k.Columns
				}
			}
			names, priorities := make([]string, 0, len(columns)), make([]int32, 0, len(columns))
			byType := map[string][]string{}
			for _, c := range columns {
				names, priorities = append(names, c.Definition.Name), append(priorities, c.Definition.Priority)
				byType[c.Definition.Type] = append(byType[c.Definition.Type], c.Definition.Name)
			}
			require.Equal(t, []string{"Kind", "Resource", "Urgency", "Failed", "Open", "Not checked", "Age", "Passed",
				"Skipped"}, names)
			require.Equal(t, []int32{0, 0, 0, 0, 0, 0, 0, 1, 1}, priorities)
			require.Equal(t, map[string][]string{
				"string": {"Kind", "Resource", "Urgency", "Age"}, "integer": {"Failed", "Open", "Not checked", "Passed", "Skipped"},
			}, byType)
			cells := func() []any {
				cells := make([]any, 0, len(columns))
				for _, c := range columns {
					cells = append(cells, c.Cell(tc.report, now))
				}
				return cells
			}
			require.Equal(t, []any{tc.scope.Kind, tc.scope.Name, "OutOfCycle", int64(4), int64(2), int64(1), "5m", int64(31),
				int64(3)}, cells())
			delete(tc.metadata.Labels, clusterv1alpha1.LabelUrgency)
			tc.summary.Skip = nil
			require.Equal(t, []any{tc.scope.Kind, tc.scope.Name, nil, int64(4), int64(2), int64(1), "5m", int64(31), nil},
				cells())
		})
	}
}

// record returns a valid Evidence with data, named and labelled by its fields.
func record() *clusterv1alpha1.SpokeEvidence {
	e := &clusterv1alpha1.SpokeEvidence{
		Type:    "example.sbom.v1alpha1",
		Source:  "workloads",
		Time:    metav1.NewTime(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
		Subject: clusterv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"},
		Data:    runtime.RawExtension{Raw: []byte(`{}`)},
	}
	e.Identify()
	return e
}

func TestEvidenceHoldsDataOrBinaryData(t *testing.T) {
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, err := zw.Write([]byte(`{}`))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	gz := ptr.To(clusterv1alpha1.DataContentEncodingGzip)
	for name, tc := range map[string]struct {
		data     []byte
		binary   []byte
		encoding *clusterv1alpha1.DataContentEncoding
		typ      field.ErrorType // empty when the record passes
		path     string
	}{
		"data":                           {[]byte(`{}`), nil, nil, "", ""},
		"binaryData with gzip":           {nil, zipped.Bytes(), gz, "", ""},
		"both":                           {[]byte(`{}`), zipped.Bytes(), gz, field.ErrorTypeForbidden, "binaryData"},
		"neither":                        {nil, nil, nil, field.ErrorTypeRequired, "data"},
		"binaryData without an encoding": {nil, zipped.Bytes(), nil, field.ErrorTypeRequired, "dataContentEncoding"},
		"data with an encoding":          {[]byte(`{}`), nil, gz, field.ErrorTypeForbidden, "dataContentEncoding"},
	} {
		t.Run(name, func(t *testing.T) {
			e := record()
			e.Data.Raw, e.BinaryData, e.DataContentEncoding = tc.data, tc.binary, tc.encoding
			errs := validate(t, e)
			if tc.typ == "" {
				require.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1, errs)
			require.Equal(t, tc.typ, errs[0].Type, errs[0].Error())
			require.Equal(t, tc.path, errs[0].Field)
		})
	}
}

func TestEvidenceIsNamedAndLabelledByItsFields(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*clusterv1alpha1.SpokeEvidence)
		typ    field.ErrorType // empty when the record passes
		path   string
	}{
		"a wrong name": {func(e *clusterv1alpha1.SpokeEvidence) { e.Name = "workloads-sbom" },
			field.ErrorTypeInvalid, "metadata.name"},
		"a missing label": {func(e *clusterv1alpha1.SpokeEvidence) { e.Labels = nil },
			field.ErrorTypeRequired, "metadata.labels[cluster.vexplain.bedag.ch/source]"},
		"another label's value": {func(e *clusterv1alpha1.SpokeEvidence) { e.Labels[clusterv1alpha1.LabelSource] = "other" },
			field.ErrorTypeInvalid, "metadata.labels[cluster.vexplain.bedag.ch/source]"},
		"an extra label": {func(e *clusterv1alpha1.SpokeEvidence) { e.Labels["team"] = "a" }, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := record()
			tc.mutate(e)
			errs := validate(t, e)
			if tc.typ == "" {
				require.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1, errs)
			require.Equal(t, tc.typ, errs[0].Type, errs[0].Error())
			require.Equal(t, tc.path, errs[0].Field)
		})
	}
}

func TestASourceIsADNSLabel(t *testing.T) {
	for _, source := range []string{"E2E", "a_b"} {
		e := record()
		e.Source = source
		e.Identify()
		errs := validate(t, e) // the name that the source gives is no subdomain either
		require.NotEmpty(t, errs)
		require.Equal(t, "source", errs[0].Field, errs)
	}
}
