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
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

func TestClusterLabelsComeFromTheSpokes(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	places := newSpokes(fake.NewClientBuilder().WithScheme(scheme).WithObjects(&configv1alpha1.Spoke{
		ObjectMeta: metav1.ObjectMeta{Name: clusterA},
		Spec:       configv1alpha1.SpokeSpec{Labels: map[string]configv1alpha1.LabelValue{"env": "prod"}},
	}).Build())

	set, known := places.ClusterLabels(clusterA)
	require.True(t, known)
	require.Equal(t, labels.Set{"env": "prod"}, set)
	_, known = places.ClusterLabels("cluster-b")
	require.False(t, known, "a cluster without a Spoke")
	_, known = places.NamespaceLabels(clusterA, "team-a")
	require.False(t, known, "the hub knows no namespace's labels yet")
}
