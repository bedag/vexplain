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
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	genericoptions "k8s.io/apiserver/pkg/server/options"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

// serviceAccount is the kind of a binding's subject that is a ServiceAccount, and defaultNamespace the namespace of
// most accounts.
const serviceAccount, defaultNamespace = "ServiceAccount", "default"

// The hub reaches a spoke's API server directly with the bearer token of a ServiceAccount, which the server checks and
// authorizes through the cluster's own API server.
func TestTheSpokeServerTakesABearerTokenDirectly(t *testing.T) {
	kube, kubeconfig := cluster(t)
	hub, other := tokenOf(t, kube, defaultNamespace, "vexplain-hub"), tokenOf(t, kube, defaultNamespace, "other")
	grant(t, kube, "vexplain-hub", []rbacv1.PolicyRule{{APIGroups: []string{"cluster.vexplain.bedag.ch"},
		Resources: []string{"spokeevidences"}, Verbs: []string{verbList}}},
		rbacv1.Subject{Kind: serviceAccount, Name: "vexplain-hub", Namespace: defaultNamespace})

	loopback := servertest.Start(t, server.ModeSpoke, store.NewMemory(server.StoreOptions), delegating(kubeconfig))
	for name, tc := range map[string]struct {
		token  string
		status int
	}{
		"the hub's token":              {hub, http.StatusOK},
		"a token that nobody issued":   {"not-a-token", http.StatusUnauthorized},
		"an account without a binding": {other, http.StatusForbidden},
	} {
		status, _, _ := getAs(t, loopback, tc.token, "/apis/cluster.vexplain.bedag.ch/v1alpha1/spokeevidences")
		require.Equal(t, tc.status, status, name)
	}
}

// The hub asks the cluster for the right to each type, for whoever lists the rows, by their name and their groups.
func TestTheHubAsksForTheRightToEachType(t *testing.T) {
	const presenceType = "example.presence.v1alpha1"
	kube, kubeconfig := cluster(t)
	_, err := kube.CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: teamA}},
		metav1.CreateOptions{})
	require.NoError(t, err)
	group := fleetv1alpha1.SchemeGroupVersion.Group
	list := rbacv1.PolicyRule{APIGroups: []string{group}, Resources: []string{evidenceRows}, Verbs: []string{verbList}}
	get := func(evidenceType string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{APIGroups: []string{group}, Resources: []string{evidenceRows}, Verbs: []string{verbGet},
			ResourceNames: []string{evidenceType}}
	}
	withheld := rbacv1.PolicyRule{APIGroups: []string{group}, Resources: []string{evidenceRows + "/withheld"},
		Verbs: []string{verbGet}, ResourceNames: []string{presenceType}}
	plain := tokenOf(t, kube, defaultNamespace, "plain")
	grant(t, kube, "plain", []rbacv1.PolicyRule{get(presenceType)},
		rbacv1.Subject{Kind: serviceAccount, Name: "plain", Namespace: defaultNamespace})
	named, grouped := tokenOf(t, kube, defaultNamespace, "named"), tokenOf(t, kube, teamA, "grouped")
	lister, nobody := tokenOf(t, kube, defaultNamespace, "lister"), tokenOf(t, kube, defaultNamespace, "nobody")
	grant(t, kube, "named", []rbacv1.PolicyRule{list, get(presenceType)},
		rbacv1.Subject{Kind: serviceAccount, Name: "named", Namespace: defaultNamespace})
	grant(t, kube, "keeper", []rbacv1.PolicyRule{withheld},
		rbacv1.Subject{Kind: serviceAccount, Name: "named", Namespace: defaultNamespace})
	grant(t, kube, "grouped", []rbacv1.PolicyRule{list, get(exampleType)},
		rbacv1.Subject{Kind: "Group", Name: "system:serviceaccounts:" + teamA, APIGroup: rbacv1.GroupName})
	grant(t, kube, "lister", []rbacv1.PolicyRule{list},
		rbacv1.Subject{Kind: serviceAccount, Name: "lister", Namespace: defaultNamespace})

	s := store.NewMemory(server.StoreOptions)
	h := heartbeat()
	h.Declaration.Produces = append(h.Declaration.Produces, configv1alpha1.ProducedType{Type: presenceType,
		Subjects: h.Declaration.Produces[0].Subjects})
	presence, ok := sdkevidence.Schema(sdkevidence.TypePresence)
	require.True(t, ok)
	h.Declaration.Produces[len(h.Declaration.Produces)-1].Schema = ptr.To(string(presence))
	data, err := json.Marshal(h)
	require.NoError(t, err)
	_, err = s.Create(t.Context(), store.Object{Data: data,
		Key: store.Key{Resource: schema.GroupResource{Group: group, Resource: heartbeats}, Name: h.Name}})
	require.NoError(t, err)
	loopback := servertest.Start(t, server.ModeHub, s, delegating(kubeconfig))

	path := "/apis/" + fleetv1alpha1.SchemeGroupVersion.String() + "/" + evidenceRows
	for name, tc := range map[string]struct {
		token  string
		status int
		types  []string
	}{
		"an account bound by its name":  {named, http.StatusOK, []string{presenceType}},
		"an account bound by its group": {grouped, http.StatusOK, []string{exampleType}},
		"an account that may list":      {lister, http.StatusOK, []string{}},
		"an account without a role":     {nobody, http.StatusForbidden, nil},
	} {
		status, body, warning := getAs(t, loopback, tc.token, path)
		require.Equal(t, tc.status, status, "%s: %s", name, body)
		if tc.status != http.StatusOK {
			continue
		}
		var rows fleetv1alpha1.EvidenceRowList
		require.NoError(t, json.Unmarshal(body, &rows))
		types := make([]string, 0, len(rows.Items))
		for _, row := range rows.Items {
			types = append(types, row.Name)
		}
		require.Equal(t, tc.types, types, name)
		if len(tc.types) == 0 {
			require.Contains(t, warning, "get on evidencerows/<type>", name)
		}
	}

	// The same right opens the rows of a type, and a type without it is forbidden, whether it exists or not.
	rowsOf := func(token, evidenceType string) (int, []byte) {
		status, body, _ := getAs(t, loopback, token, path+"?fieldSelector=type%3D"+evidenceType)
		return status, body
	}
	for name, tc := range map[string]struct{ token, allowed, forbidden string }{
		"an account bound by its name":  {named, presenceType, exampleType},
		"an account bound by its group": {grouped, exampleType, presenceType},
	} {
		status, body := rowsOf(tc.token, tc.allowed)
		require.Equal(t, http.StatusOK, status, "%s: %s", name, body)
		var rows fleetv1alpha1.EvidenceRowList
		require.NoError(t, json.Unmarshal(body, &rows))
		require.NotNil(t, rows.Summary, name)
		status, body = rowsOf(tc.token, tc.forbidden)
		require.Equal(t, http.StatusForbidden, status, "%s: %s", name, body)
	}

	// The right to a type's withheld fields is get on evidencerows/withheld, named by the type, and is its own.
	for name, tc := range map[string]struct {
		token string
		seen  bool
	}{"with the right": {named, true}, "without it": {plain, false}} {
		status, body, _ := getAs(t, loopback, tc.token, path+"/"+presenceType)
		require.Equal(t, http.StatusOK, status, "%s: %s", name, body)
		require.Equal(t, tc.seen, strings.Contains(string(body), "workloads.labels"), "%s: %s", name, body)
	}
}

// cluster starts envtest's kube-apiserver until the test ends, and returns a client of it as its admin, and a
// kubeconfig file that reaches it so.
func cluster(t *testing.T) (*kubernetes.Clientset, string) {
	t.Helper()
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
	return kube, kubeconfig
}

// tokenOf creates the ServiceAccount name in namespace, and returns a token of it.
func tokenOf(t *testing.T, kube *kubernetes.Clientset, namespace, name string) string {
	t.Helper()
	ctx := t.Context()
	_, err := kube.CoreV1().ServiceAccounts(namespace).Create(ctx,
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: name}}, metav1.CreateOptions{})
	require.NoError(t, err)
	tr, err := kube.CoreV1().ServiceAccounts(namespace).CreateToken(ctx, name,
		&authenticationv1.TokenRequest{Spec: authenticationv1.TokenRequestSpec{ExpirationSeconds: ptr.To(int64(3600))}},
		metav1.CreateOptions{})
	require.NoError(t, err)
	return tr.Status.Token
}

// grant binds a ClusterRole of rules to subject, both called name.
func grant(t *testing.T, kube *kubernetes.Clientset, name string, rules []rbacv1.PolicyRule, subject rbacv1.Subject) {
	t.Helper()
	ctx := t.Context()
	_, err := kube.RbacV1().ClusterRoles().Create(ctx,
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: rules}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = kube.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name},
		Subjects:   []rbacv1.Subject{subject},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
}

// delegating has a server authenticate and authorize each request through the cluster of kubeconfig.
func delegating(kubeconfig string) func(*server.Options) {
	return func(o *server.Options) {
		r := o.Recommended
		r.Authentication = genericoptions.NewDelegatingAuthenticationOptions()
		r.Authentication.RemoteKubeConfigFile = kubeconfig
		r.Authorization = genericoptions.NewDelegatingAuthorizationOptions()
		r.Authorization.RemoteKubeConfigFile = kubeconfig
	}
}

// getAs sends GET path with token to the server of loopback, and returns the response's status, body and warning.
func getAs(t *testing.T, loopback *rest.Config, token, path string) (int, []byte, string) {
	t.Helper()
	// The test server's certificate is self-signed in a directory that the test doesn't see, on the loopback address.
	client, err := rest.HTTPClientFor(&rest.Config{TLSClientConfig: rest.TLSClientConfig{Insecure: true}})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, loopback.Host+path, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, body, resp.Header.Get("Warning")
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
