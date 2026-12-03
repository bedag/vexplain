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

package setup_test

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/bedag/vexplain/internal/collector/certs"
	"github.com/bedag/vexplain/internal/setup"
)

var apiServiceKind = schema.GroupVersionKind{Group: "apiregistration.k8s.io", Version: "v1", Kind: kindAPIService}

// apiServers is a fake API server that knows APIServices as unstructured objects, as the manager reads them, with
// the APIServices of the names, none of which has a caBundle.
func apiServers(t *testing.T, names ...string) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, clientgoscheme.AddToScheme(scheme))
	scheme.AddKnownTypeWithName(apiServiceKind, &unstructured.Unstructured{})
	scheme.AddKnownTypeWithName(apiServiceKind.GroupVersion().WithKind("APIServiceList"), &unstructured.UnstructuredList{})
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(apiServiceKind, meta.RESTScopeRoot)
	objs := make([]client.Object, 0, len(names))
	for _, name := range names {
		o := &unstructured.Unstructured{}
		o.SetGroupVersionKind(apiServiceKind)
		o.SetName(name)
		require.NoError(t, unstructured.SetNestedField(o.Object, "vexplain-system", "spec", "service", "namespace"))
		objs = append(objs, o)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithRESTMapper(mapper).WithObjects(objs...).Build()
}

func apiService(t *testing.T, c client.Client, name string) *unstructured.Unstructured {
	t.Helper()
	o := &unstructured.Unstructured{}
	o.SetGroupVersionKind(apiServiceKind)
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: name}, o))
	return o
}

func bundleOf(t *testing.T, o *unstructured.Unstructured) []byte {
	t.Helper()
	s, _, err := unstructured.NestedString(o.Object, "spec", "caBundle")
	require.NoError(t, err)
	b, err := base64.StdEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

var bothServers = []setup.APIServer{setup.SpokeAPIServer, setup.HubAPIServer}

func TestEnsureAPIServersSetsTheBundleOfEachAPIService(t *testing.T) {
	c := apiServers(t, setup.SpokeAPIServer.APIService, setup.HubAPIServer.APIService)
	authority := certs.NewAuthority(c, c, operatorNamespace, time.Now)
	require.NoError(t, setup.EnsureAPIServers(t.Context(), c, c, authority, bothServers))

	bundle, err := authority.CABundle(t.Context())
	require.NoError(t, err)
	for _, s := range bothServers {
		require.Equal(t, bundle, bundleOf(t, apiService(t, c, s.APIService)), s.APIService)
		var secret corev1.Secret
		require.NoError(t, c.Get(t.Context(), client.ObjectKey{Namespace: operatorNamespace, Name: s.Service + "-tls"}, &secret))
		require.Equal(t, bundle, secret.Data["ca.crt"])
	}
}

func TestEnsureAPIServersSetsARemovedBundleBack(t *testing.T) {
	c := apiServers(t, setup.SpokeAPIServer.APIService, setup.HubAPIServer.APIService)
	authority := certs.NewAuthority(c, c, operatorNamespace, time.Now)
	require.NoError(t, setup.EnsureAPIServers(t.Context(), c, c, authority, bothServers))
	spoke, hub := apiService(t, c, setup.SpokeAPIServer.APIService), apiService(t, c, setup.HubAPIServer.APIService)

	// Nothing changed: nothing is patched.
	require.NoError(t, setup.EnsureAPIServers(t.Context(), c, c, authority, bothServers))
	require.Equal(t, spoke.GetResourceVersion(), apiService(t, c, setup.SpokeAPIServer.APIService).GetResourceVersion())
	require.Equal(t, hub.GetResourceVersion(), apiService(t, c, setup.HubAPIServer.APIService).GetResourceVersion())

	// Applied again without its bundle, an APIService gets it back.
	unstructured.RemoveNestedField(hub.Object, "spec", "caBundle")
	require.NoError(t, c.Update(t.Context(), hub))
	require.NoError(t, setup.EnsureAPIServers(t.Context(), c, c, authority, bothServers))
	bundle, err := authority.CABundle(t.Context())
	require.NoError(t, err)
	require.Equal(t, bundle, bundleOf(t, apiService(t, c, setup.HubAPIServer.APIService)))
}

func TestEnsureAPIServersSkipsAnAPIServiceThatIsNotInstalled(t *testing.T) {
	c := apiServers(t, setup.SpokeAPIServer.APIService)
	authority := certs.NewAuthority(c, c, operatorNamespace, time.Now)
	require.NoError(t, setup.EnsureAPIServers(t.Context(), c, c, authority, bothServers))
	bundle, err := authority.CABundle(t.Context())
	require.NoError(t, err)
	require.Equal(t, bundle, bundleOf(t, apiService(t, c, setup.SpokeAPIServer.APIService)))
}
