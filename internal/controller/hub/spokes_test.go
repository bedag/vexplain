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
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/settings"
)

// prod is the label of the places' cluster-a and team-a.
var prod = labels.Set{"env": "prod"}

func TestClusterLabelsComeFromTheSpokes(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	places := newSpokes(fake.NewClientBuilder().WithScheme(scheme).WithObjects(&configv1alpha1.Spoke{
		ObjectMeta: metav1.ObjectMeta{Name: clusterA},
		Spec:       configv1alpha1.SpokeSpec{Labels: map[string]configv1alpha1.LabelValue{"env": "prod"}},
	}).Build())

	set, known := places.ClusterLabels(clusterA)
	require.True(t, known)
	require.Equal(t, prod, set)
	_, known = places.ClusterLabels("cluster-b")
	require.False(t, known, "a cluster without a Spoke")
}

// The hub's places know the labels of the Namespaces of the hub's own cluster, under the name that its OperatorConfig
// gives it, from the manager's cache; no other cluster's, until the hub watches the spokes' Namespaces.
func TestPlacesKnowTheHubsOwnNamespaces(t *testing.T) {
	inProd := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: teamA, Labels: prod}}
	places := newSpokes(cacheOf(t, inProd, operatorConfigOf(clusterA)))

	set, known := places.NamespaceLabels(clusterA, teamA)
	require.True(t, known)
	require.Equal(t, prod, set)
	_, known = places.NamespaceLabels("cluster-b", teamA)
	require.False(t, known, "another cluster")
	_, known = places.NamespaceLabels(clusterA, "gone")
	require.False(t, known, "a Namespace that the cache lacks")

	_, known = newSpokes(cacheOf(t, inProd)).NamespaceLabels(settings.DefaultClusterName, teamA)
	require.True(t, known, "no OperatorConfig: the default name")

	failing := interceptor.NewClient(cacheOf(t, inProd), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, operatorConfig := obj.(*configv1alpha1.OperatorConfig); operatorConfig {
				return errors.New("the cache can't be read")
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	_, known = newSpokes(failing).NamespaceLabels(settings.DefaultClusterName, teamA)
	require.False(t, known, "an OperatorConfig that can't be read names no cluster, the default neither")
}

// The hub's own cluster, under the name that its OperatorConfig gives it, has no Spoke, and no labels: match.clusters
// {} covers it, and a selector that requires a label doesn't. Another cluster without a Spoke isn't known.
func TestTheHubsOwnClusterHasNoLabels(t *testing.T) {
	places := newSpokes(cacheOf(t, operatorConfigOf("cluster-b")))

	set, known := places.ClusterLabels("cluster-b")
	require.True(t, known)
	require.Empty(t, set)
	_, known = places.ClusterLabels(clusterA)
	require.False(t, known, "another cluster without a Spoke")

	_, known = newSpokes(cacheOf(t)).ClusterLabels(settings.DefaultClusterName)
	require.True(t, known, "no OperatorConfig: the default name")

	failing := interceptor.NewClient(cacheOf(t), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, operatorConfig := obj.(*configv1alpha1.OperatorConfig); operatorConfig {
				return errors.New("the cache can't be read")
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	_, known = newSpokes(failing).ClusterLabels(settings.DefaultClusterName)
	require.False(t, known, "an OperatorConfig that can't be read names no cluster, the default neither")
}

// cacheOf returns a reader of objs, as the manager's cache holds them, with client-go's kinds and the config group's.
func cacheOf(t *testing.T, objs ...client.Object) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
}

// operatorConfigOf returns the OperatorConfig that names the hub's own cluster cluster.
func operatorConfigOf(cluster string) *configv1alpha1.OperatorConfig {
	return &configv1alpha1.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName},
		Spec:       configv1alpha1.OperatorConfigSpec{ClusterName: ptr.To(cluster)},
	}
}
