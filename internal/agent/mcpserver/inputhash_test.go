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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// The triage controller decides that an Assessment counts again by comparing its stored hash with the hash of the case's
// current records, which it computes as cases.InputHash over cases.Included. get_case hashes what it wrote into the
// ledger, and a submission stores that hash, so what the controller computes from the same reader must be equal to both,
// or the controller would reuse a judgement that no longer counts, or judge again one that does.
func TestTheHashOfGetCaseAndOfASubmissionIsTheControllersComputation(t *testing.T) {
	s := mcpservertest.Serve(t)
	session := s.Session(t, mcpservertest.BuiltinRunner)

	setup := mcpservertest.Default()
	c := cases.Case{Playbook: mcpservertest.Playbook, Subject: mcpservertest.Subject(), FindingKey: mcpservertest.FindingKey()}
	records, err := cases.Included(t.Context(), s.Evidence, setup.Playbook.Spec.Triage.Evidence.Include, c)
	require.NoError(t, err)
	require.Len(t, records[mcpservertest.SBOMType], 1)
	want, err := cases.InputHash(c.FindingKey, records)
	require.NoError(t, err)

	file := readCase(t, s, session)
	require.Equal(t, want, file.InputHash)

	require.Equal(t, ended, answer(t, session, submitProposal, proposal(s.Handle, "Fail", ev1)))
	require.Equal(t, want, submission(t, s).InputHash)
}
