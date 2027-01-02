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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/internal/collector/certs"
	"github.com/bedag/vexplain/internal/controller/hub/cabundle"
	"github.com/bedag/vexplain/internal/setup"
)

// With the Roles and RoleBindings of the hub's install, the account of the hub's manager issues the certificates of the
// triage plane's servers and publishes its authority's certificate in their namespace, and renews all of them. Every
// other Secret there is out of its reach. The ClusterRoles of the install stay out: the Roles have to do on their own,
// and a rule on every Secret of the cluster would hide a name that is missing in the Role.
func TestTheHubsManagerIssuesAndRenewsWithTheRolesOfTheInstall(t *testing.T) {
	apiServer(t)
	ctx := t.Context()
	admin := clientOf(t, cluster.admin, "")
	objects := render(t, installHub)
	for _, kind := range []string{kindNamespace, kindRole, kindRoleBinding} {
		for _, name := range kinds(objects, kind) {
			create(t, admin, &unstructured.Unstructured{Object: objects[kind+"/"+name]})
		}
	}

	manager := clientOf(t, cluster.admin, "system:serviceaccount:"+hubNamespace+":"+hubManager)
	// issued returns the resource versions of the three certificates and of the bundle, once the manager has ensured
	// them at the time now. A new process of the manager has an authority of its own, which loads the one of the
	// Secret.
	issued := func(now time.Time) map[string]string {
		authority := certs.NewAuthority(manager, manager, hubNamespace, certs.HubCASecretName,
			func() time.Time { return now })
		// The API server takes a moment to know new Roles.
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			require.NoError(c, setup.EnsureServing(ctx, manager, manager, authority, triageNamespace, setup.TriageServing))
		}, 20*time.Second, 100*time.Millisecond)
		var bundle corev1.ConfigMap
		require.NoError(t, admin.Get(ctx, client.ObjectKey{Namespace: triageNamespace, Name: cabundle.ConfigMap}, &bundle))
		versions := map[string]string{cabundle.ConfigMap: bundle.ResourceVersion}
		for _, serving := range setup.TriageServing {
			leaf, secret := leafOf(t, admin, serving.Service+"-tls")
			require.True(t, now.Before(leaf.NotAfter), serving.Service)
			versions[secret.Name] = secret.ResourceVersion
		}
		return versions
	}
	first := issued(time.Now())

	// Two years later the authority is still valid, so the bundle is out of date only once somebody has changed it.
	bundle := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: triageNamespace, Name: cabundle.ConfigMap}}
	require.NoError(t, admin.Patch(ctx, bundle, merge(`{"data":{"`+cabundle.Key+`":"another"}}`)))
	first[cabundle.ConfigMap] = bundle.ResourceVersion
	second := issued(time.Now().AddDate(2, 0, 0))
	require.Len(t, second, 4)
	for name, version := range second {
		require.NotEqual(t, first[name], version, "%s is not renewed", name)
	}

	key := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: triageNamespace, Name: "model-key"}}
	create(t, admin, key)
	for request, err := range map[string]error{
		"get":    manager.Get(ctx, client.ObjectKeyFromObject(key), key.DeepCopy()),
		"update": manager.Update(ctx, key.DeepCopy()),
		"delete": manager.Delete(ctx, key.DeepCopy()),
		"list":   manager.List(ctx, &corev1.SecretList{}, client.InNamespace(triageNamespace)),
	} {
		require.True(t, apierrors.IsForbidden(err), "%s: %v", request, err)
	}
}
