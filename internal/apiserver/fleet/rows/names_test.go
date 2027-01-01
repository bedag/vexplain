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

package rows

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

const shop1 = "artifacts.example/shop:1.0"

func TestEveryRowSaysWhatItsSubjectIsCalled(t *testing.T) {
	now := time.Now()
	records, beats := fixture(t, now)
	_, st := served(t, records, beats, nil)
	for _, evidenceType := range []string{sdkevidence.TypeSBOM, sdkevidence.TypeVulnerablePackages,
		sdkevidence.TypePresence, sdkevidence.TypeExposure} {
		selector := "type=" + evidenceType
		got, _, err := listed(t, st, selector, 0, "")
		require.NoError(t, err)
		want, err := walk(records, beats, selector, now)
		require.NoError(t, err)
		require.Equal(t, want, got, selector)
		for _, row := range got.Items {
			if row.Subject == nil {
				continue
			}
			if row.Subject.Name == aa11 && row.Subject.Kind == imageGK.Kind {
				require.Equal(t, ptr.To(shop1), row.SubjectName, row.Name) // of cluster-a's 2.0 and cluster-b's 1.0
			} else {
				require.Nil(t, row.SubjectName, row.Name) // nobody names it: as before
			}
		}
	}
	// A subject without a record is named too, and so is each entry.
	for _, selector := range []string{"type=" + sdkevidence.TypeVulnerablePackages + ",state=Missing",
		"type=" + sdkevidence.TypeSBOM + ",each=packages"} {
		got, _, err := listed(t, st, selector, 0, "")
		require.NoError(t, err)
		want, err := walk(records, beats, selector, now)
		require.NoError(t, err)
		require.Equal(t, want, got, selector)
	}
	all, _, err := listed(t, st, "type="+sdkevidence.TypeSBOM+",subject.name="+aa11, 0, "")
	require.NoError(t, err)
	require.Len(t, all.Items, 1)

	// The table reads the reference and the digest's first 12 digits.
	tbl, err := st.(rest.Lister).ConvertToTable(t.Context(), all, nil)
	require.NoError(t, err)
	require.Equal(t, shop1+"@"+aa11, tbl.Rows[0].Cells[1])
	row := fleetv1beta1.EvidenceRow{Subject: &fleetv1beta1.ObjectRef{Kind: "Image", Name: "sha256:" +
		strings.Repeat("0123456789abcdef", 4)}, SubjectName: ptr.To(shop1)}
	tbl, err = st.(rest.Lister).ConvertToTable(t.Context(), &fleetv1beta1.EvidenceRowList{
		Summary: all.Summary, Items: []fleetv1beta1.EvidenceRow{row}}, nil)
	require.NoError(t, err)
	require.Equal(t, shop1+"@sha256:0123456789ab", tbl.Rows[0].Cells[1])

	// A name with a colon that is no digest stays whole.
	role := fleetv1beta1.EvidenceRow{
		Subject:     &fleetv1beta1.ObjectRef{Kind: "ClusterRole", Name: "system:aggregate-to-admin"},
		SubjectName: ptr.To("system:aggregate-to-admin")}
	tbl, err = st.(rest.Lister).ConvertToTable(t.Context(), &fleetv1beta1.EvidenceRowList{
		Summary: all.Summary, Items: []fleetv1beta1.EvidenceRow{role}}, nil)
	require.NoError(t, err)
	require.NotContains(t, tbl.Rows[0].Cells[1], "@")
}

// listWithin lists selector's rows, giving up after d.
func listWithin(t *testing.T, st rest.Storage, selector string,
	d time.Duration) (*fleetv1beta1.EvidenceRowList, error) {
	t.Helper()
	sel, err := fields.ParseSelector(selector)
	require.NoError(t, err)
	var w warnings
	ctx, cancel := context.WithTimeout(asked(t, &w), d)
	defer cancel()
	list, err := st.(rest.Lister).List(ctx, &metainternalversion.ListOptions{FieldSelector: sel})
	if err != nil {
		return nil, err
	}
	return list.(*fleetv1beta1.EvidenceRowList), nil
}

func TestAListWaitsForNames(t *testing.T) {
	records, beats := fixture(t, time.Now())
	s := gated(seeded(t, records, beats))
	st := following(t, s, filepath.Join(t.TempDir(), rowsFile)).REST(nil)
	_, err := listWithin(t, st, "type="+sdkevidence.TypeSBOM, time.Minute)
	require.NoError(t, err)

	// Presence has a field more, so its rows are made again, and the store holds every Get meanwhile.
	s.shut()
	i := indexOfBeat(t, beats, fleetv1alpha1.HeartbeatName(clusterA, workloads))
	h := beats[i].DeepCopy()
	schema := builtIn(t, sdkevidence.TypePresence)
	at := strings.Index(schema, `"properties": {`) + len(`"properties": {`)
	h.Declaration.Produces[0].Schema = ptr.To(schema[:at] + `"extraField": {"type": "string"}, ` + schema[at:])
	setBeat(t, s, h)

	// A list of SBOMs, whose subjects presence names, waits; one of another kind of subject doesn't.
	require.Eventually(t, func() bool {
		_, err := listWithin(t, st, "type="+sdkevidence.TypeSBOM, 200*time.Millisecond)
		return err != nil
	}, 10*time.Second, 10*time.Millisecond)
	_, err = listWithin(t, st, "type="+sdkevidence.TypeSBOM, 300*time.Millisecond)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	list, err := listWithin(t, st, "type="+sdkevidence.TypeExposure, 10*time.Second)
	require.NoError(t, err)
	require.NotEmpty(t, list.Items)

	s.open()
	list, err = listWithin(t, st, "type="+sdkevidence.TypeSBOM, testPatience)
	require.NoError(t, err)
	for _, row := range list.Items {
		if row.Subject.Name == aa11 {
			require.Equal(t, ptr.To(shop1), row.SubjectName)
		}
	}
}

func indexOfBeat(t *testing.T, beats []fleetv1alpha1.CollectorHeartbeat, name string) int {
	t.Helper()
	for i := range beats {
		if beats[i].Name == name {
			return i
		}
	}
	require.FailNow(t, "no heartbeat", name)
	return -1
}

func TestANewNameMakesNoRowAgain(t *testing.T) {
	records, beats := fixture(t, time.Now())
	sboms := sbomNames(records)
	s := gated(seeded(t, records, beats))
	st := following(t, s, filepath.Join(t.TempDir(), rowsFile)).REST(nil)
	nameOf := func() *string {
		list, err := listWithin(t, st, "type="+sdkevidence.TypeSBOM+",subject.name="+aa11, testPatience)
		require.NoError(t, err)
		require.Len(t, list.Items, 1)
		return list.Items[0].SubjectName
	}
	require.Equal(t, ptr.To(shop1), nameOf())
	gets := func() int {
		n := 0
		for _, name := range sboms {
			n += s.counted()[name]
		}
		return n
	}
	made := gets()
	require.Positive(t, made)

	// A third cluster tags the image lower: the SBOM's row says it, and nothing of the SBOM is read or written again.
	added := hubRecord(t, clusterC, sdkevidence.TypePresence, workloads, imageRef(aa11), sdkevidence.Presence{
		DigestKind: sdkevidence.DigestKindRepoDigest, References: []string{"artifacts.example/shop:0.9"}})
	_, err := s.Create(t.Context(), objectOf(t, &added))
	require.NoError(t, err)
	require.Equal(t, ptr.To("artifacts.example/shop:0.9"), nameOf())
	require.Equal(t, made, gets())
}

func TestAMissingSubjectIsNamedAndALongNameIsNot(t *testing.T) {
	now := time.Now()
	records, beats := fixture(t, now)
	const named, long = "sha256:ff66", "sha256:ff77"
	presence := func(digest string, refs ...string) fleetv1beta1.HubEvidence {
		return hubRecord(t, clusterA, sdkevidence.TypePresence, workloads, imageRef(digest), sdkevidence.Presence{
			DigestKind: sdkevidence.DigestKindRepoDigest, References: refs})
	}
	records = append(records, presence(named, "artifacts.example/new:1"),
		presence(long, strings.Repeat("a", maxSubjectName+1)))
	_, st := served(t, records, beats, nil)
	selector := "type=" + sdkevidence.TypeVulnerablePackages + ",state=Missing"
	got, _, err := listed(t, st, selector, 0, "")
	require.NoError(t, err)
	want, err := walk(records, beats, selector, now)
	require.NoError(t, err)
	require.Equal(t, want, got)
	byName := map[string]*string{}
	for _, row := range got.Items {
		byName[row.Subject.Name] = row.SubjectName
	}
	require.Equal(t, ptr.To("artifacts.example/new:1"), byName[named])
	require.Contains(t, byName, long)
	require.Nil(t, byName[long], "a name over the schema's bound names nothing")
}
