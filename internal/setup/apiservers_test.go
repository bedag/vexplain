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
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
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
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/bedag/vexplain/internal/collector/certs"
	"github.com/bedag/vexplain/internal/controller/hub/cabundle"
	"github.com/bedag/vexplain/internal/setup"
)

var apiServiceKind = schema.GroupVersionKind{Group: "apiregistration.k8s.io", Version: "v1", Kind: kindAPIService}

// apiServers is a fake API server that knows APIServices as unstructured objects, as the manager reads them, with
// the APIServices of the names, none of which has a caBundle.
func apiServers(t *testing.T, names ...string) client.WithWatch {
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

var (
	bothServers = []setup.APIServer{setup.SpokeAPIServer, setup.HubAPIServer}
	// allAPIServices are the names of both servers' APIServices, one for each version of a group.
	allAPIServices = []string{"v1beta1.cluster.vexplain.bedag.ch",
		"v1alpha1.fleet.vexplain.bedag.ch", "v1beta1.fleet.vexplain.bedag.ch"}
)

func TestEnsureAPIServersSetsTheBundleOfEachAPIService(t *testing.T) {
	c := apiServers(t, allAPIServices...)
	authority := certs.NewAuthority(c, c, operatorNamespace, certs.CASecretName, time.Now)
	require.NoError(t, setup.EnsureAPIServers(t.Context(), c, c, authority, bothServers))

	bundle, err := authority.CABundle(t.Context())
	require.NoError(t, err)
	for _, name := range allAPIServices {
		require.Equal(t, bundle, bundleOf(t, apiService(t, c, name)), name)
	}
	for _, s := range bothServers {
		var secret corev1.Secret
		require.NoError(t, c.Get(t.Context(), client.ObjectKey{Namespace: operatorNamespace, Name: s.Service + "-tls"}, &secret))
		require.Equal(t, bundle, secret.Data["ca.crt"])
	}
}

func TestEnsureAPIServersSetsARemovedBundleBack(t *testing.T) {
	c := apiServers(t, allAPIServices...)
	authority := certs.NewAuthority(c, c, operatorNamespace, certs.CASecretName, time.Now)
	require.NoError(t, setup.EnsureAPIServers(t.Context(), c, c, authority, bothServers))
	versions := map[string]string{}
	for _, name := range allAPIServices {
		versions[name] = apiService(t, c, name).GetResourceVersion()
	}

	// Nothing changed: nothing is patched.
	require.NoError(t, setup.EnsureAPIServers(t.Context(), c, c, authority, bothServers))
	for name, version := range versions {
		require.Equal(t, version, apiService(t, c, name).GetResourceVersion(), name)
	}

	// Applied again without its bundle, an APIService gets it back, whichever version it is of.
	bundle, err := authority.CABundle(t.Context())
	require.NoError(t, err)
	for _, name := range allAPIServices {
		applied := apiService(t, c, name)
		unstructured.RemoveNestedField(applied.Object, "spec", "caBundle")
		require.NoError(t, c.Update(t.Context(), applied))
		require.NoError(t, setup.EnsureAPIServers(t.Context(), c, c, authority, bothServers))
		require.Equal(t, bundle, bundleOf(t, apiService(t, c, name)), name)
	}
}

// leafOf returns the certificate that the Secret of the name holds in the triage plane's namespace.
func leafOf(t *testing.T, c client.Client, name string) (*x509.Certificate, corev1.Secret) {
	t.Helper()
	var secret corev1.Secret
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Namespace: triageNamespace, Name: name}, &secret))
	block, _ := pem.Decode(secret.Data[corev1.TLSCertKey])
	require.NotNil(t, block, "the Secret %s holds no certificate", name)
	leaf, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return leaf, secret
}

// A caller of the triage plane's servers checks the server's certificate against the bundle that the manager
// publishes, under the name of the server's Service. Both are in the servers' namespace, and the authority's key stays
// in the hub's.
func TestEnsureServingIssuesACertificateForTheServicesNames(t *testing.T) {
	c := apiServers(t)
	authority := certs.NewAuthority(c, c, hubNamespace, certs.HubCASecretName, time.Now)
	require.NoError(t, setup.EnsureServing(t.Context(), c, c, authority, triageNamespace, setup.TriageServing))

	var published corev1.ConfigMap
	bundleKey := client.ObjectKey{Namespace: triageNamespace, Name: cabundle.ConfigMap}
	require.NoError(t, c.Get(t.Context(), bundleKey, &published))
	bundle, err := authority.CABundle(t.Context())
	require.NoError(t, err)
	require.Equal(t, map[string]string{cabundle.Key: string(bundle)}, published.Data)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM([]byte(published.Data[cabundle.Key])))

	issued := map[string]string{}
	for _, service := range []string{"vexplain-mcp", "vexplain-agent", "vexplain-advisories"} {
		leaf, secret := leafOf(t, c, service+"-tls")
		for _, name := range []string{service + "." + triageNamespace + ".svc",
			service + "." + triageNamespace + ".svc.cluster.local"} {
			_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			require.NoError(t, err, name)
		}
		// A server's certificate is no client's, and names no other server.
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		require.Error(t, err, service)
		require.Error(t, leaf.VerifyHostname(setup.HubAPIServer.Service+"."+hubNamespace+".svc"), service)
		issued[service] = secret.ResourceVersion
	}
	var hubs corev1.SecretList
	require.NoError(t, c.List(t.Context(), &hubs, client.InNamespace(hubNamespace)))
	require.Len(t, hubs.Items, 1)
	require.Equal(t, certs.HubCASecretName, hubs.Items[0].Name)
	var hubsConfigMaps corev1.ConfigMapList
	require.NoError(t, c.List(t.Context(), &hubsConfigMaps, client.InNamespace(hubNamespace)))
	require.Empty(t, hubsConfigMaps.Items)

	// Nothing changed: nothing is written.
	require.NoError(t, setup.EnsureServing(t.Context(), c, c, authority, triageNamespace, setup.TriageServing))
	for service, version := range issued {
		_, secret := leafOf(t, c, service+"-tls")
		require.Equal(t, version, secret.ResourceVersion, service)
	}
	var again corev1.ConfigMap
	require.NoError(t, c.Get(t.Context(), bundleKey, &again))
	require.Equal(t, published.ResourceVersion, again.ResourceVersion)
}

// The triage plane runs beside the hub alone, and a hub may run without it: a spoke's manager, and a hub's that isn't
// told the servers' namespace, issue none of their certificates, publish no bundle and don't so much as create an
// authority for them.
func TestOnlyAHubThatIsToldTheirNamespaceIssuesTheServersCertificates(t *testing.T) {
	require.Equal(t, setup.TriageServing, setup.ServingOf(setup.ModeHub, triageNamespace))

	for _, m := range []struct {
		mode      setup.Mode
		namespace string
	}{{setup.ModeSpoke, triageNamespace}, {setup.ModeSpoke, ""}, {setup.ModeHub, ""}} {
		servings := setup.ServingOf(m.mode, m.namespace)
		require.Empty(t, servings, "%+v", m)

		c := apiServers(t)
		authority := certs.NewAuthority(c, c, hubNamespace, certs.HubCASecretName, time.Now)
		require.NoError(t, setup.EnsureServing(t.Context(), c, c, authority, m.namespace, servings), "%+v", m)
		var secrets corev1.SecretList
		require.NoError(t, c.List(t.Context(), &secrets))
		require.Empty(t, secrets.Items, "%+v", m)
		var configMaps corev1.ConfigMapList
		require.NoError(t, c.List(t.Context(), &configMaps))
		require.Empty(t, configMaps.Items, "%+v", m)
	}
}

func TestEachModeEnsuresOnlyItsOwnAPIServer(t *testing.T) {
	require.Equal(t, []setup.APIServer{setup.HubAPIServer}, setup.APIServersOf(setup.ModeHub))
	require.Equal(t, []setup.APIServer{setup.SpokeAPIServer}, setup.APIServersOf(setup.ModeSpoke))
}

func TestEnsureAPIServersSkipsAnAPIServiceThatIsNotInstalled(t *testing.T) {
	for _, installed := range allAPIServices {
		c := apiServers(t, installed)
		authority := certs.NewAuthority(c, c, operatorNamespace, certs.CASecretName, time.Now)
		require.NoError(t, setup.EnsureAPIServers(t.Context(), c, c, authority, bothServers), installed)
		bundle, err := authority.CABundle(t.Context())
		require.NoError(t, err)
		require.Equal(t, bundle, bundleOf(t, apiService(t, c, installed)), installed)
	}
}

// An APIService that can't be read keeps no other from its bundle, and the error names it.
func TestEnsureAPIServersSetsTheOtherBundlesWhenOneFails(t *testing.T) {
	for _, failing := range allAPIServices {
		c := apiServers(t, allAPIServices...)
		reader := interceptor.NewClient(c, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, o client.Object,
				opts ...client.GetOption) error {
				if key.Name == failing {
					return errors.New("the aggregator is away")
				}
				return c.Get(ctx, key, o, opts...)
			}})
		authority := certs.NewAuthority(c, c, operatorNamespace, certs.CASecretName, time.Now)
		require.ErrorContains(t, setup.EnsureAPIServers(t.Context(), c, reader, authority, bothServers), failing)
		bundle, err := authority.CABundle(t.Context())
		require.NoError(t, err)
		for _, name := range allAPIServices {
			if name != failing {
				require.Equal(t, bundle, bundleOf(t, apiService(t, c, name)), "%s, while %s fails", name, failing)
			}
		}
	}
}
