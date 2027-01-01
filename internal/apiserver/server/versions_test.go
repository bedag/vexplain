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
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/store"
)

// An object is stored in its kind's one version, also in the group that has kinds of both.
func TestEachKindIsStoredInItsVersion(t *testing.T) {
	s := newSQLite(t)
	c, _ := start(t, server.ModeHub, s)
	for resource, tc := range map[string]struct {
		obj    client.Object
		stored string
	}{
		hubEvidences:          {fleetEvidence(shop, []byte(`{}`)), "fleet.vexplain.bedag.ch/v1beta1"},
		"collectorheartbeats": {heartbeat(), "fleet.vexplain.bedag.ch/v1alpha1"},
	} {
		require.NoError(t, c.Create(t.Context(), tc.obj))
		got, err := s.Get(t.Context(), store.Key{
			Resource: schema.GroupResource{Group: "fleet.vexplain.bedag.ch", Resource: resource}, Name: tc.obj.GetName(),
		})
		require.NoError(t, err)
		require.Contains(t, string(got.Data), `"apiVersion":"`+tc.stored+`"`)
	}
}

// What an older release stored in another version fails each read of its kind. An empty list would say that there is no
// evidence, and a list without it that there is less.
func TestAnObjectOfAnotherVersionFailsItsList(t *testing.T) {
	for _, m := range modes {
		t.Run(string(m.mode), func(t *testing.T) {
			s := newSQLite(t)
			c, config := start(t, m.mode, s)
			e := m.evidence(shop, []byte(`{}`))
			require.NoError(t, c.Create(t.Context(), e))
			old, err := s.Get(t.Context(), store.Key{Resource: m.resource, Name: e.GetName()})
			require.NoError(t, err)
			old.Data = bytes.ReplaceAll(old.Data, []byte("bedag.ch/v1beta1"), []byte("bedag.ch/v1alpha1"))
			_, err = s.Update(t.Context(), old)
			require.NoError(t, err)

			d, err := dynamic.NewForConfig(config)
			require.NoError(t, err)
			_, err = d.Resource(m.resource.WithVersion("v1beta1")).List(t.Context(), metav1.ListOptions{})
			require.ErrorContains(t, err, "corrupt object")
		})
	}
}

// kubectl shows the version that a group prefers, and asks for it.
func TestEachGroupPrefersItsBeta(t *testing.T) {
	const alpha, beta = "v1alpha1", "v1beta1"
	want := map[server.Mode][]string{server.ModeSpoke: {beta}, server.ModeHub: {beta, alpha}}
	for _, m := range modes {
		t.Run(string(m.mode), func(t *testing.T) {
			_, config := start(t, m.mode, newSQLite(t))
			d, err := discovery.NewDiscoveryClientForConfig(config)
			require.NoError(t, err)
			// The aggregated form sorts the versions itself; the older one has them as the group prefers them.
			for _, form := range []discovery.DiscoveryInterface{d, d.WithLegacy()} {
				groups, err := form.ServerGroups()
				require.NoError(t, err)
				require.Len(t, groups.Groups, 1)
				group := groups.Groups[0]
				require.Equal(t, m.resource.Group, group.Name)
				served := make([]string, 0, len(group.Versions))
				for _, v := range group.Versions {
					served = append(served, v.Version)
				}
				require.Equal(t, want[m.mode], served)
				require.Equal(t, beta, group.PreferredVersion.Version)
			}
		})
	}
}
