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
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/store"
)

// alpha is the version that is stored and that vexplain's own programs ask for, and beta the one for people.
const alpha, beta = "v1alpha1", "v1beta1"

// What is written in one version is read in the other, as one object, and every answer names the version that was
// asked for.
func TestAKindOfBothVersionsIsOneObject(t *testing.T) {
	for _, m := range modes {
		t.Run(string(m.mode), func(t *testing.T) {
			s := newSQLite(t)
			c, config := start(t, m.mode, s)
			d, err := dynamic.NewForConfig(config)
			require.NoError(t, err)
			in := func(version string) dynamic.ResourceInterface { return d.Resource(m.resource.WithVersion(version)) }
			named := func(version string) string {
				return schema.GroupVersion{Group: m.resource.Group, Version: version}.String()
			}
			e := m.evidence(shop, []byte(`{"a":1}`))
			require.NoError(t, c.Create(t.Context(), e))

			w, err := in(beta).Watch(t.Context(), metav1.ListOptions{})
			require.NoError(t, err)
			defer w.Stop()
			patched, err := in(beta).Patch(t.Context(), e.GetName(), types.MergePatchType, []byte(`{"data":{"b":2}}`),
				metav1.PatchOptions{})
			require.NoError(t, err)
			require.Equal(t, named(beta), patched.GetAPIVersion())
			for _, change := range []watch.EventType{watch.Added, watch.Modified} {
				event := next(t, w)
				require.Equal(t, change, event.Type)
				require.Equal(t, named(beta), event.Object.(*unstructured.Unstructured).GetAPIVersion())
			}
			// A server of the release before, which knows no beta, has to read what is stored.
			stored, err := s.Get(t.Context(), store.Key{Resource: m.resource, Name: e.GetName()})
			require.NoError(t, err)
			require.Contains(t, string(stored.Data), named(alpha))

			objects := map[string]*unstructured.Unstructured{}
			for _, version := range []string{alpha, beta} {
				got, err := in(version).Get(t.Context(), e.GetName(), metav1.GetOptions{})
				require.NoError(t, err)
				require.Equal(t, named(version), got.GetAPIVersion())
				list, err := in(version).List(t.Context(), metav1.ListOptions{})
				require.NoError(t, err)
				require.Equal(t, named(version), list.GetAPIVersion())
				require.Equal(t, []unstructured.Unstructured{*got}, list.Items)
				require.Equal(t, map[string]any{"a": int64(1), "b": int64(2)}, got.Object["data"])
				got.SetAPIVersion("")
				objects[version] = got
			}
			require.Equal(t, objects[alpha], objects[beta])
		})
	}
}

// One field manager applies a report in one version and then in the other, as kubectl does after an upgrade and after
// the way back: each apply takes back what the one before it set, and the report stays the same object. Only the
// reports keep managed fields.
func TestAReportIsAppliedInEitherVersion(t *testing.T) {
	_, config := start(t, server.ModeSpoke, newSQLite(t))
	d, err := dynamic.NewForConfig(config)
	require.NoError(t, err)
	var uid types.UID
	for i, version := range []string{alpha, beta, alpha} {
		r := report(teamA, shop)
		r.Annotations = map[string]string{fmt.Sprintf("apply-%d", i): version}
		fields, err := runtime.DefaultUnstructuredConverter.ToUnstructured(r)
		require.NoError(t, err)
		gv := schema.GroupVersion{Group: clusterv1alpha1.SchemeGroupVersion.Group, Version: version}
		u := &unstructured.Unstructured{Object: fields}
		u.SetGroupVersionKind(gv.WithKind("ResourceReport"))
		got, err := d.Resource(gv.WithResource(resourceReports)).Namespace(teamA).Apply(t.Context(), r.Name, u,
			metav1.ApplyOptions{FieldManager: "test"})
		require.NoError(t, err, "apply %d, in %s", i, version)
		require.Equal(t, r.Annotations, got.GetAnnotations())
		if i == 0 {
			uid = got.GetUID()
		}
		require.Equal(t, uid, got.GetUID())
	}
}

// Either version takes the fields that a kind is selected by. Those of the rows go to their storage as they are.
func TestEitherVersionTakesTheSameFieldSelectors(t *testing.T) {
	cluster, fleet := clusterv1alpha1.SchemeGroupVersion.Group, fleetv1alpha1.SchemeGroupVersion.Group
	for _, tc := range []struct {
		mode     server.Mode
		resource schema.GroupResource
		selector string
		objects  []client.Object
	}{
		{server.ModeSpoke, schema.GroupResource{Group: cluster, Resource: resourceReports}, "scope.kind=" + deployment,
			[]client.Object{report(teamA, shop)}},
		{server.ModeHub, schema.GroupResource{Group: fleet, Resource: evidenceRows}, "type=" + exampleType,
			[]client.Object{heartbeat(), fleetEvidence(shop, []byte("{}"))}},
	} {
		t.Run(tc.resource.Resource, func(t *testing.T) {
			c, config := start(t, tc.mode, newSQLite(t))
			for _, obj := range tc.objects {
				require.NoError(t, c.Create(t.Context(), obj))
			}
			d, err := dynamic.NewForConfig(config)
			require.NoError(t, err)
			for _, version := range []string{alpha, beta} {
				list, err := d.Resource(tc.resource.WithVersion(version)).List(t.Context(),
					metav1.ListOptions{FieldSelector: tc.selector})
				require.NoError(t, err, version)
				require.Len(t, list.Items, 1, version)
			}
		})
	}
}

// kubectl shows the version that a group prefers, and asks for it.
func TestEachGroupPrefersItsBeta(t *testing.T) {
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
				require.Equal(t, []string{beta, alpha}, served)
				require.Equal(t, beta, group.PreferredVersion.Version)
			}
		})
	}
}
