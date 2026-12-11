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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"

	v1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	"github.com/bedag/vexplain/internal/apitest"
)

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

func TestEvidenceKeepsTheDesignsExample(t *testing.T) {
	apitest.RequireRoundTrip(t, evidenceExample, &v1alpha1.SpokeEvidence{})
}

func TestReportKeepsTheDesignsExample(t *testing.T) {
	apitest.RequireRoundTrip(t, reportExample, &v1alpha1.ResourceReport{})
}

func TestReportResultKeepsItsTimestamp(t *testing.T) {
	apitest.RequireRoundTrip(t, `
apiVersion: cluster.vexplain.bedag.ch/v1alpha1
kind: ClusterResourceReport
scope: {apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole, name: admin}
summary: {pass: 1, fail: 0, warn: 0, error: 0, skip: 0}
results:
- {source: vexplain, policy: container-cves, result: pass, timestamp: {seconds: 1795773600, nanos: 5}}
`, &v1alpha1.ClusterResourceReport{})
}

func TestAddToSchemeRegistersEveryKind(t *testing.T) {
	apitest.RequireKinds(t, v1alpha1.SchemeGroupVersion, v1alpha1.AddToScheme, map[string]runtime.Object{
		"SpokeEvidence":             &v1alpha1.SpokeEvidence{},
		"SpokeEvidenceList":         &v1alpha1.SpokeEvidenceList{},
		"ResourceReport":            &v1alpha1.ResourceReport{},
		"ResourceReportList":        &v1alpha1.ResourceReportList{},
		"ClusterResourceReport":     &v1alpha1.ClusterResourceReport{},
		"ClusterResourceReportList": &v1alpha1.ClusterResourceReportList{},
	})
}

func TestDeepCopySharesNothing(t *testing.T) {
	ev := &v1alpha1.SpokeEvidence{
		Time:      metav1.Now(),
		Resources: []v1alpha1.ObjectRef{{Kind: "Deployment", Name: "shop"}},
		Data:      runtime.RawExtension{Raw: []byte(`{"a":1}`)},
	}
	apitest.RequireDeepCopySharesNothing(t, ev, func(c runtime.Object) {
		cp := c.(*v1alpha1.SpokeEvidence)
		cp.Data.Raw[2] = 'b'
		cp.Resources[0].Name = "other"
	})
	rr := &v1alpha1.ResourceReport{Results: []v1alpha1.ReportResult{{
		Source: "vexplain", Properties: map[string]string{"urgency": "high"}, Message: ptr.To("m"),
	}}}
	apitest.RequireDeepCopySharesNothing(t, rr, func(c runtime.Object) {
		c.(*v1alpha1.ResourceReport).Results[0].Properties["urgency"] = "low"
	})
}

func TestEvidenceNameIsAStableDigestOfItsIdentity(t *testing.T) {
	image := v1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	name := v1alpha1.EvidenceName("ch.bedag.vexplain.presence.v1alpha1", image, "workloads")
	require.Equal(t, "workloads-fe72dfbdee4b4a63c548c1f8ba58bad2ba917ce1", name)
	long := strings.Repeat("a", 63)
	require.Empty(t, validation.IsDNS1123Subdomain(v1alpha1.EvidenceName("ch.bedag.vexplain.presence.v1alpha1", image, long)))
}

func TestEvidenceIsLabelledWithItsSource(t *testing.T) {
	e := v1alpha1.SpokeEvidence{Type: "ch.bedag.vexplain.presence.v1alpha1", Source: "workloads"}
	e.Labels = map[string]string{"team": "kept"}
	e.Identify()
	require.Equal(t, map[string]string{v1alpha1.LabelSource: "workloads", "team": "kept"}, e.Labels)
	require.Equal(t, v1alpha1.EvidenceName(e.Type, e.Subject, e.Source), e.Name)
}
