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
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
)

const (
	advisory     = "ch.bedag.vexplain.advisory.v1alpha1"
	advisoryName = "advisory"
)

// vulnerability is the kind that the records of advisory are about.
var vulnerability = fleetv1beta1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Vulnerability", Name: cve}

// served is a catalog that serves sbom, about the image, and advisory, about vulnerabilities, which holds a record of
// each.
func served() *evidence.Fake {
	f := &evidence.Fake{}
	f.Serve(sbom, evidence.Type{Subjects: []schema.GroupKind{{Group: group, Kind: kindImage}}})
	f.Serve(advisory, evidence.Type{Subjects: []schema.GroupKind{{Group: "vexplain.bedag.ch", Kind: "Vulnerability"}}})
	f.Put(sbomOf("cluster-a", `{"packages":[]}`))
	f.Put(evidence.Record{Name: advisoryName, Type: advisory, Source: "feed", Subject: vulnerability, Time: start,
		Data: json.RawMessage(`{"fixed":"1.0.9-2"}`)})
	return f
}

// detailed is a catalog that serves sbom with each platform's document as a detail, and holds one record of it, of
// data.
func detailed(data string) *evidence.Fake {
	f := &evidence.Fake{}
	f.Serve(sbom, evidence.Type{Subjects: []schema.GroupKind{{Group: group, Kind: kindImage}},
		Details: []string{"/platforms/*/document"}})
	f.Put(sbomOf("cluster-a", data))
	return f
}

// caseOfImage is the design's case, about the image and a finding, with its finding set.
func caseOfImage() cases.Case {
	c := cases.Group(playbook, designs(map[string]string{"vulnerabilityID": cve}))[0]
	c.Finding = map[string]any{"vulnerabilityID": cve}
	return c
}

func keyOf(expression string) *string { return &expression }

func TestIncludedHasAKeyForEveryType(t *testing.T) {
	f := served()
	got, err := cases.Included(t.Context(), f, []configv1beta1.TriageEvidenceType{
		{Name: sbomName, Type: sbom}, {Name: advisoryName, Type: advisory, Key: keyOf("case.finding.vulnerabilityID")},
	}, caseOfImage())
	require.NoError(t, err)
	require.Len(t, got[sbom], 1)
	require.Len(t, got[advisory], 1)
	require.Equal(t, "advisory", got[advisory][0].Name)

	// A type without a record has its key, with none, which InputHash calls incomplete.
	bare := &evidence.Fake{}
	bare.Serve(sbom, evidence.Type{Subjects: []schema.GroupKind{{Group: group, Kind: kindImage}}})
	got, err = cases.Included(t.Context(), bare,
		[]configv1beta1.TriageEvidenceType{{Name: sbomName, Type: sbom}}, caseOfImage())
	require.NoError(t, err)
	require.Contains(t, got, sbom)
	require.Empty(t, got[sbom])
	_, err = cases.InputHash(nil, got)
	require.ErrorIs(t, err, cases.ErrIncomplete)
}

func TestRecordsOfATypeWithoutAKeyAreThoseAboutTheSubject(t *testing.T) {
	got, err := cases.Records(t.Context(), served(), caseOfImage(),
		configv1beta1.TriageEvidenceType{Name: sbomName, Type: sbom}, "")
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, sbom, got[0].Type)

	_, err = cases.Records(t.Context(), served(), caseOfImage(),
		configv1beta1.TriageEvidenceType{Name: sbomName, Type: sbom}, "other")
	var refusal *cases.Refusal
	require.ErrorAs(t, err, &refusal)
	require.ErrorContains(t, err, "has no key")
}

func TestAKeyNamesTheSubjectOfTheRecords(t *testing.T) {
	typ := configv1beta1.TriageEvidenceType{Name: advisoryName, Type: advisory, Key: keyOf("case.finding.vulnerabilityID")}
	got, err := cases.Records(t.Context(), served(), caseOfImage(), typ, "")
	require.NoError(t, err)
	require.Len(t, got, 1)

	// A caller's name must be the one that the key gives.
	_, err = cases.Records(t.Context(), served(), caseOfImage(), typ, cve)
	require.NoError(t, err)
	_, err = cases.Records(t.Context(), served(), caseOfImage(), typ, "CVE-2026-0002")
	require.ErrorContains(t, err, "names another subject")
}

func TestWhatCantBeReadForTheCaseIsARefusalAndAnIncompleteCase(t *testing.T) {
	two := &evidence.Fake{}
	two.Serve(advisory, evidence.Type{Subjects: []schema.GroupKind{{Kind: "A"}, {Kind: "B"}}})
	for name, tc := range map[string]struct {
		reader evidence.Reader
		typ    configv1beta1.TriageEvidenceType
		want   string
		reason cases.RefusalReason
		log    bool
		cause  bool
	}{
		"a type that nothing serves": {&evidence.Fake{}, configv1beta1.TriageEvidenceType{Name: sbomName, Type: sbom},
			"nothing serves the type", cases.RefusedNotServed, false, false},
		"a type about two kinds": {two, configv1beta1.TriageEvidenceType{Name: advisoryName, Type: advisory,
			Key: keyOf("case.finding.vulnerabilityID")},
			"is about 2 kinds", cases.RefusedKey, false, false},
		"a key that doesn't compile": {served(), configv1beta1.TriageEvidenceType{Name: advisoryName, Type: advisory,
			Key: keyOf("case.finding.")},
			"gives no name for the case", cases.RefusedKey, true, true},
		"a key that errs": {served(), configv1beta1.TriageEvidenceType{Name: advisoryName, Type: advisory,
			Key: keyOf("case.finding.missing")},
			"gives no name for the case", cases.RefusedKey, true, false},
		"a key that gives no name": {served(), configv1beta1.TriageEvidenceType{Name: advisoryName, Type: advisory,
			Key: keyOf(`""`)},
			"names another subject", cases.RefusedKey, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := cases.Records(t.Context(), tc.reader, caseOfImage(), tc.typ, "")
			var refusal *cases.Refusal
			require.ErrorAs(t, err, &refusal)
			require.ErrorIs(t, err, cases.ErrIncomplete)
			require.ErrorContains(t, err, tc.want)
			require.Equal(t, tc.typ.Type, refusal.Type)
			require.Equal(t, tc.reason, refusal.Reason)
			require.Equal(t, tc.log, refusal.Log != "")
			require.Equal(t, tc.cause, refusal.Cause != nil)
		})
	}
}

// failing is a reader whose records can't be read.
type failing struct{ evidence.Reader }

func (failing) Records(context.Context, string, fleetv1beta1.ObjectRef) ([]evidence.Record, error) {
	return nil, errors.New("the hub is away")
}

func TestAFailedReadSaysNothingOfTheCase(t *testing.T) {
	_, err := cases.Included(t.Context(), failing{served()},
		[]configv1beta1.TriageEvidenceType{{Name: sbomName, Type: sbom}}, caseOfImage())
	var read *cases.ReadError
	require.ErrorAs(t, err, &read)
	require.Equal(t, sbom, read.Type)
	require.NotErrorIs(t, err, cases.ErrIncomplete)
	require.ErrorContains(t, err, "the hub is away")
}
