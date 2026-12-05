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

package clusters

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/settings"
)

const (
	clusterA = "cluster-a"
	clusterB = "cluster-b"
)

var (
	// role and deployment are kinds of the fixtures' clusters, both namespaced; widget is a kind that none of them
	// serves.
	role       = schema.GroupVersionKind{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "Role"}
	deployment = schema.GroupVersionKind{Group: "apps", Version: "v1", Kind: "Deployment"}
	widget     = schema.GroupKind{Group: "example.com", Kind: "Widget"}

	// errDiscovery is the error of a cluster whose discovery of its API fails.
	errDiscovery = errors.New("the discovery of the API failed")
)

func TestLocalIsTheOperatorConfigsCluster(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	c := fake.NewClientBuilder().Build() // the cluster's API, which Local only hands on

	clients, err := Local{Settings: fake.NewClientBuilder().WithScheme(scheme).Build(), Client: c}.Clients(t.Context())
	require.NoError(t, err)
	require.Equal(t, map[string]client.Client{"local": c}, clients, "no OperatorConfig")

	named := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&configv1alpha1.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: settings.ConfigName},
		Spec:       configv1alpha1.OperatorConfigSpec{ClusterName: ptr.To(clusterA)},
	}).Build()
	clients, err = Local{Settings: named, Client: c}.Clients(t.Context())
	require.NoError(t, err)
	require.Equal(t, map[string]client.Client{clusterA: c}, clients)

	name, err := Local{Settings: named, Client: c}.Name(t.Context())
	require.NoError(t, err)
	require.Equal(t, clusterA, name)
	name, err = Local{Settings: fake.NewClientBuilder().WithScheme(scheme).Build()}.Name(t.Context())
	require.NoError(t, err)
	require.Equal(t, "local", name)

	failure := errors.New("the API server is gone")
	failing := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return failure
		},
	}).Build()
	_, err = Local{Settings: failing, Client: c}.Clients(t.Context())
	require.ErrorIs(t, err, failure)
	_, err = Local{Settings: failing}.Name(t.Context())
	require.ErrorIs(t, err, failure)
}

// fixed is a Clusters of a fixed map.
type fixed map[string]client.Client

func (f fixed) Clients(context.Context) (map[string]client.Client, error) { return f, nil }

// serving returns a cluster whose discovery maps kinds, as namespaced kinds, and no other.
func serving(kinds ...schema.GroupVersionKind) client.Client {
	versions := make([]schema.GroupVersion, len(kinds))
	for i, kind := range kinds {
		versions[i] = kind.GroupVersion()
	}
	m := meta.NewDefaultRESTMapper(versions)
	for _, kind := range kinds {
		m.Add(kind, meta.RESTScopeNamespace)
	}
	return fake.NewClientBuilder().WithRESTMapper(m).Build()
}

// failingMapper is a RESTMapper whose every mapping fails with err.
type failingMapper struct {
	meta.RESTMapper
	err error
}

func (f failingMapper) RESTMapping(schema.GroupKind, ...string) (*meta.RESTMapping, error) {
	return nil, f.err
}

// A kind is a Kubernetes kind when the API of at least one of the hub's clusters serves it, not necessarily the hub's
// own. A cluster whose discovery fails says nothing of a kind: the kind is one all the same when another cluster serves
// it, and else Kubernetes returns the error, since the kind isn't known to be missing. A failed discovery can unwrap to
// a NoMatch, as for an aggregated API that is restarting: it says nothing either.
func TestAKindIsAKubernetesKindWhenOneOfTheClustersServesIt(t *testing.T) {
	roles, deployments := serving(role), serving(deployment)
	kinds := Kinds(fixed{clusterA: roles, clusterB: deployments})
	for _, gvk := range []schema.GroupVersionKind{role, deployment} {
		ok, err := kinds.Kubernetes(gvk.GroupKind())
		require.NoError(t, err)
		require.True(t, ok, "one cluster serves %s", gvk.Kind)
	}
	ok, err := kinds.Kubernetes(widget)
	require.NoError(t, err)
	require.False(t, ok, "no cluster serves it")

	notFound := apierrors.NewNotFound(schema.GroupResource{Group: widget.Group}, "")
	for _, failure := range []error{
		errDiscovery, &apiutil.ErrResourceDiscoveryFailed{{Group: widget.Group, Version: "v1"}: notFound},
	} {
		down := fake.NewClientBuilder().WithRESTMapper(failingMapper{err: failure}).Build()
		kinds := Kinds(fixed{clusterA: roles, clusterB: down})

		ok, err := kinds.Kubernetes(role.GroupKind())
		require.NoError(t, err)
		require.True(t, ok, "a cluster serves it, whatever the other's discovery")

		_, err = kinds.Kubernetes(widget)
		require.ErrorIs(t, err, failure, "no cluster serves it, and one can't say")
	}
}

// With Local, the hub's own cluster alone, a kind is one that the hub's discovery maps. Kinds reads the clusters at
// each call, and a failed read, as of the OperatorConfig, says nothing of a kind.
func TestKindsOfLocalAreTheHubsOwn(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	kinds := Kinds(Local{Settings: fake.NewClientBuilder().WithScheme(scheme).Build(), Client: serving(role)})

	ok, err := kinds.Kubernetes(role.GroupKind())
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = kinds.Kubernetes(widget)
	require.NoError(t, err)
	require.False(t, ok)

	failure := errors.New("the API server is gone")
	failing := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return failure
		},
	}).Build()
	_, err = Kinds(Local{Settings: failing, Client: serving(role)}).Kubernetes(role.GroupKind())
	require.ErrorIs(t, err, failure)
}

// A hub with no cluster to ask can't say that a kind doesn't exist: Kubernetes returns an error, so that a playbook
// waits as it does for a discovery that can't answer, and isn't marked as naming a kind that doesn't exist.
func TestKindsWithoutAClusterSayNothingOfAKind(t *testing.T) {
	for _, none := range []fixed{nil, {}} {
		ok, err := Kinds(none).Kubernetes(role.GroupKind())
		require.ErrorContains(t, err, "no cluster")
		require.False(t, ok)
	}
}
