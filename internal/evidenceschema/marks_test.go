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

package evidenceschema_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/internal/evidenceschema"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

const marking = `{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "properties": {
	"owner": {"x-vexplain-withheld": true}, "bulk": {"x-vexplain-detail": true}}}`

// An SDK type keeps the marks of its own schema, with or without a declared one, and what the schemas mark together
// is sorted, each pointer once.
func TestMarksOfMergesTheSDKAndTheDeclaredSchemas(t *testing.T) {
	own := evidenceschema.MarksOf(sdkevidence.TypePresence)
	require.NotEmpty(t, own.Withheld, "the SDK's schema marks fields")

	declared := evidenceschema.MarksOf(sdkevidence.TypePresence, []byte(marking), []byte(marking))
	require.Equal(t, []string{"/bulk"}, declared.Details[:len(declared.Details)-len(own.Details)])
	require.Contains(t, declared.Withheld, "/owner")
	require.Subset(t, declared.Withheld, own.Withheld)
	require.IsNonDecreasing(t, declared.Withheld)
	require.Len(t, declared.Withheld, len(own.Withheld)+1, "a pointer that two schemas mark counts once")
}

// A type that the SDK doesn't define has the marks of its declared schemas alone, and none without one.
func TestMarksOfAForeignType(t *testing.T) {
	require.Equal(t, evidenceschema.Marks{}, evidenceschema.MarksOf("example.v1alpha1"))
	require.Equal(t, evidenceschema.Marks{Withheld: []string{"/owner"}, Details: []string{"/bulk"}},
		evidenceschema.MarksOf("example.v1alpha1", []byte(marking)))
}

// The pointers of an entry are those into its list, and a pointer that covers the entry withholds all of it.
func TestInEntries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		pointers []string
		want     []string
	}{
		{"a field of each entry, of an entry by its index, and of every list", []string{"/list/*/a", "/list/0/b/c", "/*/*/d"},
			[]string{"/a", "/b/c", "/d"}},
		{"a field elsewhere", []string{"/other/*/a", "/a"}, nil},
		{"the data", []string{"/list/*/a", ""}, []string{""}},
		{"the list", []string{"/list"}, []string{""}},
		{"a whole entry", []string{"/list/*"}, []string{""}},
		{"no pointer", []string{"list"}, []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, evidenceschema.InEntries(tc.pointers, "list"))
		})
	}
}

// A reference that comes round, or one that names no definition, can't be followed.
func TestFollowGuardsACycle(t *testing.T) {
	root := map[string]any{"$defs": map[string]any{"a": map[string]any{}}}
	refs := evidenceschema.NewRefs(root)
	got, err := evidenceschema.Follow(refs, "#/$defs/a", func(name string, _ any, at string) (string, error) {
		_, again := evidenceschema.Follow(refs, "#/$defs/a", func(string, any, string) (int, error) { return 0, nil })
		require.Error(t, again)
		return name + at, nil
	})
	require.NoError(t, err)
	require.Equal(t, "a/$defs/a", got)
	_, err = evidenceschema.Follow(refs, "#/$defs/b", func(string, any, string) (int, error) { return 0, nil })
	require.Error(t, err)
}
