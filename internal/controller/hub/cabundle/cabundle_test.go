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

package cabundle_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/bedag/vexplain/internal/controller/hub/cabundle"
)

const namespace = "vexplain-system"

func TestPublishKeepsTheBundleInItsConfigMap(t *testing.T) {
	// The names under which a caller finds the bundle.
	require.Equal(t, "vexplain-ca", cabundle.ConfigMap)
	require.Equal(t, "ca.crt", cabundle.Key)
	c := fake.NewClientBuilder().Build()
	key := client.ObjectKey{Namespace: namespace, Name: cabundle.ConfigMap}
	published := func() corev1.ConfigMap {
		var configMap corev1.ConfigMap
		require.NoError(t, c.Get(t.Context(), key, &configMap))
		return configMap
	}

	require.NoError(t, cabundle.Publish(t.Context(), c, c, namespace, []byte("first")))
	created := published()
	require.Equal(t, map[string]string{cabundle.Key: "first"}, created.Data)

	// Nothing changed: nothing is written.
	require.NoError(t, cabundle.Publish(t.Context(), c, c, namespace, []byte("first")))
	require.Equal(t, created.ResourceVersion, published().ResourceVersion)

	// A bundle that somebody changed, or a new authority's, replaces the key, and what else the ConfigMap holds stays.
	changed := published()
	changed.Data = map[string]string{cabundle.Key: "another", "note": "kept"}
	require.NoError(t, c.Update(t.Context(), &changed))
	require.NoError(t, cabundle.Publish(t.Context(), c, c, namespace, []byte("second")))
	require.Equal(t, map[string]string{cabundle.Key: "second", "note": "kept"}, published().Data)

	// A ConfigMap that somebody emptied gets the bundle back.
	emptied := published()
	emptied.Data = nil
	require.NoError(t, c.Update(t.Context(), &emptied))
	require.NoError(t, cabundle.Publish(t.Context(), c, c, namespace, []byte("second")))
	require.Equal(t, map[string]string{cabundle.Key: "second"}, published().Data)
}
