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
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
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

// leafOf returns the certificate that the Secret of the name holds.
func leafOf(t *testing.T, c client.Client, name string) (*x509.Certificate, corev1.Secret) {
	t.Helper()
	var secret corev1.Secret
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Namespace: operatorNamespace, Name: name}, &secret))
	block, _ := pem.Decode(secret.Data[corev1.TLSCertKey])
	require.NotNil(t, block, "the Secret %s holds no certificate", name)
	leaf, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return leaf, secret
}

// A caller of the triage plane's servers checks the server's certificate against the bundle that the manager
// publishes, under the name of the server's Service.
func TestEnsureServingIssuesACertificateForTheServicesNames(t *testing.T) {
	c := apiServers(t)
	authority := certs.NewAuthority(c, c, operatorNamespace, time.Now)
	require.NoError(t, setup.EnsureServing(t.Context(), c, c, authority, operatorNamespace, setup.TriageServing))

	// The names under which a caller finds the bundle.
	require.Equal(t, "vexplain-ca", setup.CAConfigMap)
	require.Equal(t, "ca.crt", setup.CAKey)
	var published corev1.ConfigMap
	bundleKey := client.ObjectKey{Namespace: operatorNamespace, Name: setup.CAConfigMap}
	require.NoError(t, c.Get(t.Context(), bundleKey, &published))
	bundle, err := authority.CABundle(t.Context())
	require.NoError(t, err)
	require.Equal(t, map[string]string{setup.CAKey: string(bundle)}, published.Data)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM([]byte(published.Data[setup.CAKey])))

	issued := map[string]string{}
	for _, service := range []string{"vexplain-mcp", "vexplain-agent", "vexplain-advisories"} {
		leaf, secret := leafOf(t, c, service+"-tls")
		for _, name := range []string{service + "." + operatorNamespace + ".svc",
			service + "." + operatorNamespace + ".svc.cluster.local"} {
			_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			require.NoError(t, err, name)
		}
		// A server's certificate is no client's, and names no other server.
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		require.Error(t, err, service)
		require.Error(t, leaf.VerifyHostname(setup.HubAPIServer.Service+"."+operatorNamespace+".svc"), service)
		issued[service] = secret.ResourceVersion
	}

	// Nothing changed: nothing is written.
	require.NoError(t, setup.EnsureServing(t.Context(), c, c, authority, operatorNamespace, setup.TriageServing))
	for service, version := range issued {
		_, secret := leafOf(t, c, service+"-tls")
		require.Equal(t, version, secret.ResourceVersion, service)
	}
	var again corev1.ConfigMap
	require.NoError(t, c.Get(t.Context(), bundleKey, &again))
	require.Equal(t, published.ResourceVersion, again.ResourceVersion)

	// A bundle that somebody changed is the authority's again, and what else the ConfigMap holds stays.
	again.Data = map[string]string{setup.CAKey: "another", "note": "kept"}
	require.NoError(t, c.Update(t.Context(), &again))
	require.NoError(t, setup.EnsureServing(t.Context(), c, c, authority, operatorNamespace, setup.TriageServing))
	require.NoError(t, c.Get(t.Context(), bundleKey, &again))
	require.Equal(t, map[string]string{setup.CAKey: string(bundle), "note": "kept"}, again.Data)
}

// The triage plane runs beside the hub alone: a spoke's manager issues none of its certificates, publishes no bundle
// and doesn't so much as create an authority for them.
func TestASpokeIssuesNoTriageCertificates(t *testing.T) {
	require.Equal(t, setup.TriageServing, setup.ServingOf(setup.ModeHub))
	require.Equal(t, setup.TriageServing, setup.ServingOf(setup.ModeHubAndSpoke))
	require.Empty(t, setup.ServingOf(setup.ModeSpoke))

	c := apiServers(t)
	authority := certs.NewAuthority(c, c, operatorNamespace, time.Now)
	require.NoError(t, setup.EnsureServing(t.Context(), c, c, authority, operatorNamespace, setup.ServingOf(setup.ModeSpoke)))
	var secrets corev1.SecretList
	require.NoError(t, c.List(t.Context(), &secrets))
	require.Empty(t, secrets.Items)
	var configMaps corev1.ConfigMapList
	require.NoError(t, c.List(t.Context(), &configMaps))
	require.Empty(t, configMaps.Items)
}

func TestEnsureAPIServersSkipsAnAPIServiceThatIsNotInstalled(t *testing.T) {
	c := apiServers(t, setup.SpokeAPIServer.APIService)
	authority := certs.NewAuthority(c, c, operatorNamespace, time.Now)
	require.NoError(t, setup.EnsureAPIServers(t.Context(), c, c, authority, bothServers))
	bundle, err := authority.CABundle(t.Context())
	require.NoError(t, err)
	require.Equal(t, bundle, bundleOf(t, apiService(t, c, setup.SpokeAPIServer.APIService)))
}
