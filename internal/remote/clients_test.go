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

package remote_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"

	clusterv1beta1 "github.com/bedag/vexplain/api/cluster/v1beta1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/remote"
)

func TestNewClientsShareOneConnectionAndOneDiscovery(t *testing.T) {
	clients, err := remote.NewClients(spoke.cfg)
	require.NoError(t, err)

	require.NoError(t, clients.Kube.List(ctx, &corev1.NamespaceList{}))
	require.True(t, clients.Kube.Scheme().Recognizes(configv1beta1.GroupVersion.WithKind("Collector")))
	// The envtest API server serves no cluster group: the cluster client is checked by its scheme.
	require.True(t, clients.Cluster.Scheme().Recognizes(clusterv1beta1.SchemeGroupVersion.WithKind("SpokeEvidence")))
	require.False(t, clients.Cluster.Scheme().Recognizes(corev1.SchemeGroupVersion.WithKind("Namespace")))
	require.Same(t, clients.Kube.RESTMapper(), clients.Cluster.RESTMapper())

	groups, err := clients.Discovery.ServerGroups()
	require.NoError(t, err)
	require.NotEmpty(t, groups.Groups)
}
