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

package cases_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
)

// A record that the ledger can't take can't be given to a case, however it is read: the run would fail at its first call
// of get_case, on each hand-out. The refusal says so, and is an incomplete case; the records that a tool reads on its
// own are not held to it.
func TestARecordTooLargeForTheLedgerIsRefused(t *testing.T) {
	large := func(size int) *evidence.Fake {
		f := served()
		r := sbomOf("cluster-b", "")
		r.Data = json.RawMessage(strings.Repeat("x", size))
		f.Put(r)
		return f
	}
	include := []configv1alpha1.TriageEvidenceType{{Type: sbom}}

	_, err := cases.Included(t.Context(), large(ledger.MaxOutputBytes+1), include, caseOfImage())
	var refusal *cases.Refusal
	require.ErrorAs(t, err, &refusal)
	require.ErrorIs(t, err, cases.ErrIncomplete)
	require.Equal(t, cases.RefusedTooLarge, refusal.Reason)
	require.Equal(t, sbom, refusal.Type)
	require.ErrorContains(t, err, "larger than the ledger takes")

	// The largest record that the ledger takes is no refusal.
	_, err = cases.Included(t.Context(), large(ledger.MaxOutputBytes), include, caseOfImage())
	require.NoError(t, err)

	// The records that a tool asks for are read as they were.
	got, err := cases.Records(t.Context(), large(ledger.MaxOutputBytes+1), caseOfImage(), include[0], "")
	require.NoError(t, err)
	require.Len(t, got, 2)
}

// A case is given a record without its details, and the ledger takes it so: a record whose details alone pass what an
// entry holds is handed over.
func TestARecordThatFitsWithoutItsDetailsIsHandedOver(t *testing.T) {
	f := detailed(`{"packages": [], "platforms": [{"platform": "linux/amd64", "document": "` +
		strings.Repeat("x", ledger.MaxOutputBytes) + `"}]}`)

	got, err := cases.Included(t.Context(), f, []configv1alpha1.TriageEvidenceType{{Type: sbom}}, caseOfImage())
	require.NoError(t, err)
	require.Len(t, got[sbom], 1)
	require.JSONEq(t, `{"packages": [], "platforms": [{"platform": "linux/amd64"}]}`, string(got[sbom][0].Data))
}

func TestEachRefusalHasItsReason(t *testing.T) {
	two := &evidence.Fake{}
	two.Serve(advisory, evidence.Type{Subjects: []schema.GroupKind{{Kind: "A"}, {Kind: "B"}}})
	byFinding := func(expression string) configv1alpha1.TriageEvidenceType {
		return configv1alpha1.TriageEvidenceType{Type: advisory, Key: keyOf(expression)}
	}
	for name, tc := range map[string]struct {
		reader evidence.Reader
		typ    configv1alpha1.TriageEvidenceType
		want   cases.RefusalReason
	}{
		"a type that nothing serves": {&evidence.Fake{}, configv1alpha1.TriageEvidenceType{Type: sbom}, cases.RefusedNotServed},
		"a type about two kinds":     {two, byFinding("case.finding.vulnerabilityID"), cases.RefusedKey},
		"a key that doesn't compile": {served(), byFinding("case.finding."), cases.RefusedKey},
		"a key that errs":            {served(), byFinding("case.finding.missing"), cases.RefusedKey},
		"a key that gives no name":   {served(), byFinding(`""`), cases.RefusedKey},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := cases.Records(t.Context(), tc.reader, caseOfImage(), tc.typ, "")
			var refusal *cases.Refusal
			require.ErrorAs(t, err, &refusal)
			require.Equal(t, tc.want, refusal.Reason)
		})
	}
}
