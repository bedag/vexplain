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

package mcpserver_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// The ledger keeps what a run read before a type was renamed, under the type's former name. It is shown and searched
// as the type of now withholds it.
func TestAnEntryUnderATypesFormerNameIsShown(t *testing.T) {
	const former = "ch.bedag.vexplain.presence.v1alpha1"
	s := mcpservertest.Serve(t)
	before := record(t, mcpservertest.PresenceType)
	before.Type = former
	_, err := s.Ledger.Append(t.Context(), s.Assessment.Name, ptr.Deref(s.Assessment.Status.Attempt, 0), ledger.Entry{
		Kind: fleetv1alpha1.LedgerEntryEvidence, Tool: queryEvidence, OK: true, Record: &before, Output: before.Data,
		Time: mcpservertest.Start})
	require.NoError(t, err)
	session := s.Session(t, mcpservertest.BuiltinRunner)

	text := answer(t, session, readEvidence, map[string]any{argCase: s.Handle, fieldID: ev1})[argText].(string)
	require.Contains(t, text, `"name": "web"`)
	require.NotContains(t, text, "team-a", "the type withholds the labels")

	found, isError := call(t, session, searchEvidence,
		map[string]any{argCase: s.Handle, argType: mcpservertest.PresenceType, argQuery: "web|team-a"})
	require.False(t, isError, found)
	var got matches
	require.NoError(t, json.Unmarshal([]byte(found), &got))
	require.Equal(t, 1, got.Total)
	require.Equal(t, ev1, got.Matches[0].ID)

	// A new query keeps the record under the type's name of now too, which is what a playbook's validation compares.
	require.Equal(t, mcpservertest.PresenceType, records(t, session, arguments(s.Handle)[queryEvidence])[0].Record["type"])
}
