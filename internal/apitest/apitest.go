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

// Package apitest holds the checks that the tests of the API groups share, over runtime.Object values, a client that
// checks that the hub's lists are paged, and a hub's results at scale with a measure of the live heap.
package apitest

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"
)

// RequireKinds checks that the scheme, after add, knows each object as the kind of the same name in gv.
func RequireKinds(t *testing.T, gv schema.GroupVersion, add func(*runtime.Scheme) error, objs map[string]runtime.Object) {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, add(scheme))
	for kind, obj := range objs {
		gvks, _, err := scheme.ObjectKinds(obj)
		require.NoError(t, err, kind)
		require.Equal(t, []schema.GroupVersionKind{gv.WithKind(kind)}, gvks, kind)
	}
}

// RequireRoundTrip strict-unmarshals the YAML into obj and checks that its JSON is the YAML's JSON.
func RequireRoundTrip(t *testing.T, manifest string, obj runtime.Object) {
	t.Helper()
	require.NoError(t, yaml.UnmarshalStrict([]byte(manifest), obj))
	want, err := yaml.YAMLToJSON([]byte(manifest))
	require.NoError(t, err)
	got, err := json.Marshal(obj)
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(got))
}

// RequireDeepCopySharesNothing checks that a change to the copy, made by mutate, leaves obj as it was.
func RequireDeepCopySharesNothing(t *testing.T, obj runtime.Object, mutate func(copy runtime.Object)) {
	t.Helper()
	before, err := json.Marshal(obj)
	require.NoError(t, err)
	cp := obj.DeepCopyObject()
	mutate(cp)
	after, err := json.Marshal(obj)
	require.NoError(t, err)
	require.JSONEq(t, string(before), string(after))
	changed, err := json.Marshal(cp)
	require.NoError(t, err)
	require.NotEqual(t, string(before), string(changed), "mutate changed nothing")
}
