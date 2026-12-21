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

package evidence_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/sdk/evidence"
)

const workloadName = "web"

// compiled returns the compiled schema of a built-in type.
func compiled(t *testing.T, evidenceType string) *jsonschema.Schema {
	t.Helper()
	raw, ok := evidence.Schema(evidenceType)
	require.True(t, ok, "%s has a schema", evidenceType)
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	require.NoError(t, err)
	compiler := jsonschema.NewCompiler()
	require.NoError(t, compiler.AddResource("urn:test:schema", doc))
	schema, err := compiler.Compile("urn:test:schema")
	require.NoError(t, err)
	return schema
}

// valid checks data against the schema, as the SDK's checker does.
func valid(t *testing.T, schema *jsonschema.Schema, data []byte) error {
	t.Helper()
	instance, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	require.NoError(t, err)
	return schema.Validate(instance)
}

func TestTheBuiltInTypesHaveSchemas(t *testing.T) {
	schema := compiled(t, evidence.TypePresence)
	data := evidence.Presence{
		DigestKind:   evidence.DigestKindRepoDigest,
		Repositories: []string{"artifacts.example/team-a/app"},
		References:   []string{"artifacts.example/team-a/app:1.0"},
		Workloads: []evidence.PresenceWorkload{{
			APIGroup: "apps", Kind: "Deployment", Namespace: "team-a", Name: workloadName, UID: "6f9619ff",
			Pods: []evidence.PresencePod{{
				Name: "web-0", Node: "node-1", Platform: "linux/amd64",
				Containers: []evidence.PresenceContainer{{Name: "web", Kind: "Container"}},
			}},
			Labels:               []evidence.KeyValue{{Key: "app", Value: workloadName}},
			NamespaceLabels:      []evidence.KeyValue{{Key: "team", Value: "a"}},
			NamespaceAnnotations: []evidence.KeyValue{{Key: "owner", Value: "team-a"}},
		}},
	}
	raw, err := json.Marshal(data)
	require.NoError(t, err)

	require.NoError(t, valid(t, schema, raw))
	require.Contains(t, string(raw), `"references":["artifacts.example/team-a/app:1.0"]`)
	data.References = nil
	raw, err = json.Marshal(data)
	require.NoError(t, err)
	require.NoError(t, valid(t, schema, raw), "and without references")
	require.NotContains(t, string(raw), "references")
	require.NotContains(t, string(raw), "subject", "the record's resources name the workloads")

	_, ok := evidence.Schema("com.example.other.v1alpha1")
	require.False(t, ok, "a type that isn't built in has none")
}

func TestAnEmptyListOfWorkloadsIsAnEmptyArray(t *testing.T) {
	raw, err := json.Marshal(evidence.Presence{DigestKind: evidence.DigestKindImageID})
	require.NoError(t, err)

	require.JSONEq(t, `{"digestKind": "ImageID", "workloads": []}`, string(raw))
	require.NoError(t, valid(t, compiled(t, evidence.TypePresence), raw))
}

func TestPresenceDataThatBreaksTheSchemaIsRefused(t *testing.T) {
	schema := compiled(t, evidence.TypePresence)
	// workload is a workload that the schema takes, with a part of its own to break.
	workload := func(extra string) string {
		return `{"digestKind": "ImageID", "workloads": [{"apiGroup": "", "kind": "Pod", "namespace": "a", "name": "b", ` +
			extra + `}]}`
	}

	for name, data := range map[string]string{
		"an unknown digest kind":   `{"digestKind": "Tag", "workloads": []}`,
		"a workload without a uid": `{"digestKind": "ImageID", "workloads": [{"apiGroup": "", "kind": "Pod"}]}`,
		"a platform of one part":   workload(`"uid": "u", "pods": [{"name": "p", "platform": "linux"}]`),
	} {
		t.Run(name, func(t *testing.T) { require.Error(t, valid(t, schema, []byte(data))) })
	}
	require.NoError(t, valid(t, schema, []byte(workload(`"uid": "u"`))), "the same workload with its uid")
}
