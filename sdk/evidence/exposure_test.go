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
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	"github.com/bedag/vexplain/sdk/evidence"
)

const teamA = "team-a"

func TestExposureDataPassesTheSchema(t *testing.T) {
	schema := compiled(t, evidence.TypeExposure)
	data := evidence.Exposure{
		External: evidence.ExternalExposure{
			Exposed: true,
			EntryPoints: []evidence.EntryPoint{{
				Addresses: []string{"shop.app.example"}, Port: ptr.To[int32](443), Protocol: "TCP",
				ObjectRef: evidence.ObjectRef{APIGroup: "networking.k8s.io", Kind: "Ingress", Namespace: teamA, Name: "shop"},
				ParentRef: &evidence.ObjectRef{APIGroup: "gateway.networking.k8s.io", Kind: "Gateway", Namespace: teamA,
					Name: "shared"},
			}},
			Unchecked: []string{evidence.UncheckedNotASubject},
		},
		InternalReach: "Peers",
		Indirect:      true,
		WidenedBy: []evidence.Widening{{Kind: "NetworkPolicy", Namespace: teamA, Name: "web", Rule: ptr.To[int32](0),
			Reason: "a peer"}},
		Unseen: []string{evidence.UnseenIPBlock},
	}
	raw, err := json.Marshal(data)
	require.NoError(t, err)

	require.NoError(t, valid(t, schema, raw))
	require.NotContains(t, string(raw), "subjects", "a rule builds its keys from the addresses")
}

func TestEmptyListsOfAnExposureAreEmptyArrays(t *testing.T) {
	raw, err := json.Marshal(evidence.Exposure{InternalReach: "Namespace"})
	require.NoError(t, err)

	require.JSONEq(t, `{"external": {"exposed": false, "entryPoints": [], "unchecked": []},
		"internalReach": "Namespace", "indirect": false}`, string(raw))
	require.NoError(t, valid(t, compiled(t, evidence.TypeExposure), raw))
}

func TestExposureDataThatBreaksTheSchemaIsRefused(t *testing.T) {
	schema := compiled(t, evidence.TypeExposure)

	for name, data := range map[string]string{
		"an unknown reach": `{"external": {"exposed": false, "entryPoints": [], "unchecked": []},
			"internalReach": "Everywhere", "indirect": false}`,
		"null entry points": `{"external": {"exposed": false, "entryPoints": null, "unchecked": []},
			"internalReach": "Namespace", "indirect": false}`,
		"an entry point without addresses": `{"external": {"exposed": true, "unchecked": [], "entryPoints": [
			{"addresses": [], "objectRef": {"apiGroup": "", "kind": "Service", "namespace": "a", "name": "b"}}]},
			"internalReach": "Namespace", "indirect": false}`,
	} {
		t.Run(name, func(t *testing.T) { require.Error(t, valid(t, schema, []byte(data))) })
	}
}
