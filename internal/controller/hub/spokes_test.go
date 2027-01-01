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
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	"github.com/bedag/vexplain/internal/settings"
)

// prod is the label of the places' cluster-a and team-a.
var prod = labels.Set{"env": "prod"}

// Every cluster takes its labels from its Spoke, the hub's own too, under the name that its OperatorConfig gives it: a
// cluster without a Spoke isn't known.
func TestTheHubsOwnClusterTakesItsSpokesLabels(t *testing.T) {
	places := newSpokes(cacheOf(t, operatorConfigOf(clusterA), &configv1beta1.Spoke{
		ObjectMeta: metav1.ObjectMeta{Name: clusterA},
		Spec:       configv1beta1.SpokeSpec{Labels: map[string]configv1beta1.LabelValue{"env": "prod"}},
	}), clusters.NewRegistry())

	set, known := places.ClusterLabels(clusterA)
	require.True(t, known)
	require.Equal(t, prod, set)
	_, known = places.ClusterLabels("cluster-b")
	require.False(t, known, "a cluster without a Spoke")
	_, known = newSpokes(cacheOf(t, operatorConfigOf(clusterA)), clusters.NewRegistry()).ClusterLabels(clusterA)
	require.False(t, known, "the hub's own cluster without a Spoke")

	failing := interceptor.NewClient(cacheOf(t), interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return errors.New("the cache can't be read")
		},
	})
	_, known = newSpokes(failing, clusters.NewRegistry()).ClusterLabels(clusterA)
	require.False(t, known, "a Spoke that can't be read")
}

// cacheOf returns a reader of objs, as the manager's cache holds them, with client-go's kinds and the config group's.
func cacheOf(t *testing.T, objs ...client.Object) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	require.NoError(t, configv1beta1.AddToScheme(scheme))
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

// operatorConfigOf returns the OperatorConfig that names the hub's own cluster cluster.
func operatorConfigOf(cluster string) *configv1beta1.OperatorConfig {
	return &configv1beta1.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName},
		Spec:       configv1beta1.OperatorConfigSpec{ClusterName: ptr.To(cluster)},
	}
}
