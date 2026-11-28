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
	"testing"

	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/utils/ptr"

	v1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apitest"
)

func TestResultKeepsItsShape(t *testing.T) {
	apitest.RequireRoundTrip(t, `
apiVersion: fleet.vexplain.bedag.ch/v1alpha1
kind: Result
metadata:
  name: r1
playbook: container-cves
subject: {group: vexplain.bedag.ch, kind: Image, name: "sha256:aa11"}
finding:
  vulnerabilityID: CVE-2026-1111
  packageID: pkg:deb/debian/openssl@3.0.13
resource: {cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}
outcome: pass
rule: mitigated-by-config
message: the vulnerable feature is turned off in this workload's configuration
properties:
  vulnerabilityID: CVE-2026-1111
  vex.status: not_affected
  urgency: high
time: "2026-11-27T10:00:00Z"
`, &v1alpha1.Result{})
}

func TestEvidenceKeepsItsCluster(t *testing.T) {
	apitest.RequireRoundTrip(t, `
apiVersion: fleet.vexplain.bedag.ch/v1alpha1
kind: Evidence
metadata:
  name: 3f9c
cluster: cluster-a
type: ch.bedag.vexplain.presence.v1alpha1
source: workloads
time: "2026-11-27T10:00:00Z"
subject: {cluster: cluster-a, group: apps, kind: Deployment, namespace: team-a, name: shop}
data: {}
`, &v1alpha1.Evidence{})
}

func TestAddToSchemeRegistersEveryKind(t *testing.T) {
	apitest.RequireKinds(t, v1alpha1.SchemeGroupVersion, v1alpha1.AddToScheme, map[string]runtime.Object{
		"Evidence":     &v1alpha1.Evidence{},
		"EvidenceList": &v1alpha1.EvidenceList{},
		"Result":       &v1alpha1.Result{},
		"ResultList":   &v1alpha1.ResultList{},
	})
}

func TestDeepCopySharesNothing(t *testing.T) {
	ev := &v1alpha1.Evidence{
		Time:      metav1.Now(),
		Resources: []v1alpha1.ObjectRef{{Kind: "Deployment", Name: "shop"}},
		Data:      runtime.RawExtension{Raw: []byte(`{"a":1}`)},
	}
	apitest.RequireDeepCopySharesNothing(t, ev, func(c runtime.Object) {
		cp := c.(*v1alpha1.Evidence)
		cp.Data.Raw[2] = 'b'
		cp.Resources[0].Name = "other"
	})
	r := &v1alpha1.Result{
		Time:       metav1.Now(),
		Finding:    map[string]string{"vulnerabilityID": "CVE-2026-1111"},
		Properties: map[string]string{"urgency": "high"},
	}
	apitest.RequireDeepCopySharesNothing(t, r, func(c runtime.Object) {
		cp := c.(*v1alpha1.Result)
		cp.Properties["urgency"] = "low"
		cp.Finding["vulnerabilityID"] = "x"
	})
}

func TestLabelValueIsAStableDigestOfTheRef(t *testing.T) {
	a := v1alpha1.ObjectRef{
		Cluster: ptr.To("cluster-a"), Group: ptr.To("apps"), Kind: "Deployment", Namespace: ptr.To("team-a"), Name: "shop",
	}
	image := v1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	b := a
	b.Cluster = ptr.To("cluster-b")

	require.Equal(t, "00cbd79fcd9f0b70a5d3c88fe7726eb6dbe0af10", a.LabelValue())
	require.Equal(t, "5284d4bcb9029d3664c1c7977a51496609b8725a", image.LabelValue())
	require.NotEqual(t, a.LabelValue(), b.LabelValue())
	for _, r := range []v1alpha1.ObjectRef{a, b, image} {
		require.Empty(t, validation.IsValidLabelValue(r.LabelValue()))
	}
}
