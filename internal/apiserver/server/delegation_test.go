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

package server_test

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	genericoptions "k8s.io/apiserver/pkg/server/options"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
)

// The hub reaches a spoke's API server directly with the bearer token of a ServiceAccount, which the server checks and
// authorizes through the cluster's own API server.
func TestTheSpokeServerTakesABearerTokenDirectly(t *testing.T) {
	env := &envtest.Environment{}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		env.BinaryAssetsDirectory = firstAssets(t)
	}
	admin, err := env.Start()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, env.Stop()) })
	kube, err := kubernetes.NewForConfig(admin)
	require.NoError(t, err)

	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, clientcmd.WriteToFile(*kubeconfigOf(admin), kubeconfig))

	ctx := t.Context()
	token := func(name string, bound bool) string {
		sa, err := kube.CoreV1().ServiceAccounts("default").Create(ctx,
			&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: name}}, metav1.CreateOptions{})
		require.NoError(t, err)
		if bound {
			_, err = kube.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Rules: []rbacv1.PolicyRule{{APIGroups: []string{"cluster.vexplain.bedag.ch"},
					Resources: []string{"spokeevidences"}, Verbs: []string{"list"}}},
			}, metav1.CreateOptions{})
			require.NoError(t, err)
			_, err = kube.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name},
				Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: sa.Name, Namespace: "default"}},
			}, metav1.CreateOptions{})
			require.NoError(t, err)
		}
		tr, err := kube.CoreV1().ServiceAccounts("default").CreateToken(ctx, name,
			&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: ptr.To(int64(3600))}},
			metav1.CreateOptions{})
		require.NoError(t, err)
		return tr.Status.Token
	}
	hub, other := token("vexplain-hub", true), token("other", false)

	loopback := servertest.Start(t, server.ModeSpoke, store.NewMemory(server.StoreOptions), func(o *server.Options) {
		r := o.Recommended
		r.Authentication = genericoptions.NewDelegatingAuthenticationOptions()
		r.Authentication.RemoteKubeConfigFile = kubeconfig
		r.Authorization = genericoptions.NewDelegatingAuthorizationOptions()
		r.Authorization.RemoteKubeConfigFile = kubeconfig
	})

	// The test server's certificate is self-signed in a directory that the test doesn't see, on the loopback address.
	client, err := rest.HTTPClientFor(&rest.Config{TLSClientConfig: rest.TLSClientConfig{Insecure: true}})
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		token  string
		status int
	}{
		"the hub's token":              {hub, http.StatusOK},
		"a token that nobody issued":   {"not-a-token", http.StatusUnauthorized},
		"an account without a binding": {other, http.StatusForbidden},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			loopback.Host+"/apis/cluster.vexplain.bedag.ch/v1alpha1/spokeevidences", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		resp, err := client.Do(req)
		require.NoError(t, err, name)
		_ = resp.Body.Close()
		require.Equal(t, tc.status, resp.StatusCode, name)
	}
}

// kubeconfigOf returns a kubeconfig that reaches the cluster of cfg as cfg does.
func kubeconfigOf(cfg *rest.Config) *clientcmdapi.Config {
	c := clientcmdapi.NewConfig()
	c.Clusters["envtest"] = &clientcmdapi.Cluster{Server: cfg.Host, CertificateAuthorityData: cfg.CAData}
	c.AuthInfos["admin"] = &clientcmdapi.AuthInfo{ClientCertificateData: cfg.CertData, ClientKeyData: cfg.KeyData}
	c.Contexts["envtest"] = &clientcmdapi.Context{Cluster: "envtest", AuthInfo: "admin"}
	c.CurrentContext = "envtest"
	return c
}

// firstAssets is the repository's bin/k8s binaries directory, which `make setup-envtest` fills, for a run without
// KUBEBUILDER_ASSETS.
func firstAssets(t *testing.T) string {
	entries, err := os.ReadDir(filepath.Join("..", "..", "..", "bin", "k8s"))
	require.NoError(t, err, "KUBEBUILDER_ASSETS names the API server's binaries, which `make setup-envtest` fetches")
	require.NotEmpty(t, entries)
	return filepath.Join("..", "..", "..", "bin", "k8s", entries[0].Name())
}
