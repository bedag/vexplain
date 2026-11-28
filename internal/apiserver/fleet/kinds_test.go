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

package fleet_test

import (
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

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/fleet"
	"github.com/bedag/vexplain/internal/apiserver/registry"
)

const clusterA, clusterB = "cluster-a", "cluster-b"

// validate validates obj as the kind of the fleet group that it is.
func validate(t *testing.T, obj runtime.Object) field.ErrorList {
	t.Helper()
	for _, k := range fleet.Kinds() {
		if reflect.TypeOf(k.New()) == reflect.TypeOf(obj) {
			return registry.Validate(k, obj)
		}
	}
	t.Fatalf("the fleet group has no kind %T", obj)
	return nil
}

// shop returns the Deployment shop in team-a of cluster.
func shop(cluster string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{
		Cluster: ptr.To(cluster), Group: ptr.To("apps"), Kind: "Deployment", Namespace: ptr.To("team-a"), Name: "shop",
	}
}

func TestAnEvidenceHoldsOneClustersRecord(t *testing.T) {
	image := fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	for name, tc := range map[string]struct {
		cluster   *string
		subject   fleetv1alpha1.ObjectRef
		resources []fleetv1alpha1.ObjectRef
		refused   string // the field refused; empty when the record passes
	}{
		"a subject of another cluster":           {ptr.To(clusterA), shop(clusterB), nil, "subject.cluster"},
		"a resource of another cluster":          {ptr.To(clusterA), image, []fleetv1alpha1.ObjectRef{shop(clusterA), shop(clusterB)}, "resources[1].cluster"},
		"a subject of a cluster, in no cluster":  {nil, shop(clusterA), nil, "subject.cluster"},
		"a resource of a cluster, in no cluster": {nil, image, []fleetv1alpha1.ObjectRef{shop(clusterA)}, "resources[0].cluster"},
		"an image and resources of its cluster":  {ptr.To(clusterA), image, []fleetv1alpha1.ObjectRef{shop(clusterA), shop(clusterA)}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			errs := validate(t, &fleetv1alpha1.Evidence{
				ObjectMeta: metav1.ObjectMeta{Name: "shop-sbom"},
				Cluster:    tc.cluster,
				Type:       "example.sbom.v1alpha1",
				Source:     "workloads",
				Time:       metav1.NewTime(time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)),
				Subject:    tc.subject,
				Resources:  tc.resources,
				Data:       runtime.RawExtension{Raw: []byte(`{}`)},
			})
			if tc.refused == "" {
				require.Empty(t, errs)
				return
			}
			require.Len(t, errs, 1, errs)
			require.Equal(t, field.ErrorTypeInvalid, errs[0].Type, errs[0].Error())
			require.Equal(t, tc.refused, errs[0].Field)
			require.Equal(t, "must be the record's cluster", errs[0].Detail)
		})
	}
}

// resultExample is the Result of the test of its shape in api/fleet/v1alpha1.
const resultExample = `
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
`

func TestAResultReachesAResourceInACluster(t *testing.T) {
	r := &fleetv1alpha1.Result{}
	require.NoError(t, yaml.UnmarshalStrict([]byte(resultExample), r))
	require.Empty(t, validate(t, r))

	r.Resource.Cluster = nil
	errs := validate(t, r)
	require.Len(t, errs, 1, errs)
	require.Equal(t, field.ErrorTypeRequired, errs[0].Type, errs[0].Error())
	require.Equal(t, "resource.cluster", errs[0].Field)
	require.Equal(t, "a result reaches a resource in one cluster", errs[0].Detail)
}

func TestAResultTakesWhatTheEngineWritesAndNoMore(t *testing.T) {
	// full returns a result at the bounds: 512 properties and 8 finding fields, each value of 1024 characters.
	full := func() *fleetv1alpha1.Result {
		r := &fleetv1alpha1.Result{}
		require.NoError(t, yaml.UnmarshalStrict([]byte(resultExample), r))
		r.Properties, r.Finding = map[string]string{}, map[string]string{}
		for i := range 512 {
			r.Properties[fmt.Sprintf("p%d", i)] = strings.Repeat("v", 1024)
		}
		for i := range 8 {
			r.Finding[fmt.Sprintf("f%d", i)] = strings.Repeat("v", 1024)
		}
		return r
	}
	require.Empty(t, validate(t, full()))

	// refused wants an error of typ at path; the schema's allOf adds a second one about a too long value.
	refused := func(t *testing.T, r *fleetv1alpha1.Result, typ field.ErrorType, path string) {
		t.Helper()
		errs := validate(t, r)
		for _, err := range errs {
			if err.Type == typ && strings.HasPrefix(err.Field, path) {
				return
			}
		}
		t.Fatalf("want %s at %s, got %v", typ, path, errs)
	}
	t.Run("a 513th property", func(t *testing.T) {
		r := full()
		r.Properties["extra"] = "v"
		refused(t, r, field.ErrorTypeTooMany, "properties")
	})
	t.Run("a ninth finding field", func(t *testing.T) {
		r := full()
		r.Finding["extra"] = "v"
		refused(t, r, field.ErrorTypeTooMany, "finding")
	})
	t.Run("a property value of 1025 characters", func(t *testing.T) {
		r := full()
		r.Properties["p0"] = strings.Repeat("v", 1025)
		refused(t, r, field.ErrorTypeTooLong, "properties")
	})
	t.Run("a finding value of 1025 characters", func(t *testing.T) {
		r := full()
		r.Finding["f0"] = strings.Repeat("v", 1025)
		refused(t, r, field.ErrorTypeTooLong, "finding")
	})
	for _, m := range []string{"properties", "finding"} {
		t.Run("a key of 64 characters in "+m, func(t *testing.T) {
			r := &fleetv1alpha1.Result{}
			require.NoError(t, yaml.UnmarshalStrict([]byte(resultExample), r))
			key := strings.Repeat("k", 64)
			if m == "properties" {
				r.Properties = map[string]string{key: "v"}
			} else {
				r.Finding = map[string]string{key: "v"}
			}
			refused(t, r, field.ErrorTypeTooLong, m)
		})
	}
}
