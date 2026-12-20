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
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

func names(list *fleetv1alpha1.EvidenceRowList) []string {
	out := make([]string, 0, len(list.Items))
	for _, row := range list.Items {
		out = append(out, row.Name)
	}
	return out
}

func TestARowForEachRecordIsWhatAPlainWalkFinds(t *testing.T) {
	now := time.Now()
	records, beats := fixture(t, now)
	_, st := served(t, records, beats, nil)
	for _, selector := range []string{"type=" + sdkevidence.TypeSBOM, "type=" + sdkevidence.TypePresence,
		"type=" + sdkevidence.TypeExposure + ",resource.cluster=cluster-a", "type=" + pullsType + ",state=Missing",
		"type=" + sdkevidence.TypeSBOM + ",state!=Missing", "type=" + advisoryType} {
		got, w, err := listed(t, st, selector, 0, "")
		require.NoError(t, err, selector)
		require.Empty(t, w, selector)
		want, err := walk(records, beats, selector, now)
		require.NoError(t, err, selector)
		require.Equal(t, want, got, selector)
	}
}

func TestARowShowsTheResourcesThatWereChosen(t *testing.T) {
	w := theWorld(t)
	sbom := w.recordOf(sdkevidence.TypeSBOM, aa11, "")
	rowOf := func(selector string) fleetv1alpha1.EvidenceRow {
		for _, row := range w.list(w.choose(selector)).Items {
			if row.Name == sbom {
				return row
			}
		}
		require.Failf(t, "no row", "of %s for %s", sbom, selector)
		return fleetv1alpha1.EvidenceRow{}
	}
	chosen := rowOf("type=" + sdkevidence.TypeSBOM + ",resource.cluster=cluster-b")
	require.Equal(t, ptr.To[int32](1), chosen.ResourceCount)
	require.Equal(t, []fleetv1alpha1.ObjectRef{deploymentRef(clusterB, teamA, "shop")}, chosen.Resources)
	all := rowOf("type=" + sdkevidence.TypeSBOM)
	require.Equal(t, ptr.To[int32](3), all.ResourceCount)
	require.Len(t, all.Resources, 3)
}

func TestTheRowOfAMissingSubject(t *testing.T) {
	w := theWorld(t)
	cart := deploymentRef(clusterA, teamB, "cart")
	var found []fleetv1alpha1.EvidenceRow
	for _, row := range w.list(w.choose("type=" + sdkevidence.TypeExposure + ",resource.cluster=cluster-a")).Items {
		if row.Subject != nil && assert.ObjectsAreEqual(*row.Subject, cart) {
			found = append(found, row)
		}
	}
	require.Equal(t, []fleetv1alpha1.EvidenceRow{{ObjectMeta: found[0].ObjectMeta, Type: sdkevidence.TypeExposure,
		Subject: &cart, State: ptr.To(fleetv1alpha1.EvidenceMissing), ResourceCount: ptr.To[int32](1),
		Resources: []fleetv1alpha1.ObjectRef{cart}}}, found)
	require.Equal(t, "missing-"+cart.LabelValue(), found[0].Name)
}

func TestTheOverviewOfOneNamespace(t *testing.T) {
	now := time.Now()
	records, beats := fixture(t, now)
	_, st := served(t, records, beats, nil)
	got, w, err := listed(t, st, "resource.namespace="+teamB, 0, "")
	require.NoError(t, err)
	require.Empty(t, w)
	want, err := walk(records, beats, "resource.namespace="+teamB, now)
	require.NoError(t, err)
	require.Equal(t, want, got)
	// aa11, bb22 and ee55 run there.
	require.Equal(t, int32(3), *itemOf(t, got, sdkevidence.TypePresence).Summary.Current)
}

func TestTheRightToATypeIncludesWhereItsSubjectsRun(t *testing.T) {
	records, beats := fixture(t, time.Now())
	_, st := served(t, records, beats, allowing(sdkevidence.TypeSBOM))
	list, w, err := listed(t, st, "type="+sdkevidence.TypeSBOM+",resource.namespace="+teamB, 0, "")
	require.NoError(t, err)
	require.Empty(t, w)
	require.NotEmpty(t, list.Items)
	for _, row := range list.Items {
		require.NotEmpty(t, row.Resources, row.Name)
		require.Equal(t, teamB, ptr.Deref(row.Resources[0].Namespace, ""))
	}
	_, _, err = listed(t, st, "type="+sdkevidence.TypePresence, 0, "")
	require.True(t, apierrors.IsForbidden(err), "%v", err)
}

// pagesOf lists selector in pages of limit, and calls between with the names of the first page after it.
func pagesOf(t *testing.T, st rest.Storage, selector string, limit int64, between func(first []string)) []string {
	t.Helper()
	var out []string
	token := ""
	for page := 0; ; page++ {
		list, _, err := listed(t, st, selector, limit, token)
		require.NoError(t, err)
		require.LessOrEqual(t, int64(len(list.Items)), limit)
		out = append(out, names(list)...)
		if list.Continue == "" {
			return out
		}
		token = list.Continue
		if page == 0 && between != nil {
			between(slices.Clone(out))
		}
	}
}

func TestPagesAddUpToTheWhole(t *testing.T) {
	now := time.Now()
	records, beats := fixture(t, now)
	_, st := served(t, records, beats, nil)
	selector := "type=" + sdkevidence.TypeSBOM
	whole, _, err := listed(t, st, selector, 0, "")
	require.NoError(t, err)
	require.Len(t, whole.Items, 5) // three records and two subjects without one
	for _, limit := range []int64{1, 2, 3} {
		require.Equal(t, names(whole), pagesOf(t, st, selector, limit, nil), limit)
	}

	// Between two pages cc33's record is replaced, aa11's is deleted and another is added.
	for _, limit := range []int64{1, 2, 3} {
		s, _, st := servedOver(t, records, beats, nil)
		w := &world{t: t, records: records}
		keptCC33, keptDD44 := w.recordOf(sdkevidence.TypeSBOM, cc33, ""), w.recordOf(sdkevidence.TypeSBOM, dd44, "")
		replaced, added, deleted := sbomOf(t, cc33, 100), sbomOf(t, "sha256:ff66", 100), sbomOf(t, aa11, 100)
		var first []string
		got := pagesOf(t, st, selector, limit, func(page []string) {
			first = page
			_, err := s.Update(t.Context(), objectOf(t, &replaced))
			require.NoError(t, err)
			_, err = s.Create(t.Context(), objectOf(t, &added))
			require.NoError(t, err)
			_, err = s.Delete(t.Context(), objectOf(t, &deleted).Key, 0)
			require.NoError(t, err)
		})
		require.NotContains(t, got[len(first):], deleted.Name, limit)
		if added.Name > first[len(first)-1] && !strings.HasPrefix(first[len(first)-1], "missing-") {
			require.Contains(t, got, added.Name, limit)
		}
		require.Contains(t, got, keptCC33, limit)
		require.Contains(t, got, keptDD44, limit)
		require.Len(t, got, len(slices.Compact(slices.Sorted(slices.Values(got)))), "a row came twice")
	}
}

func TestAPageOutlivesARestart(t *testing.T) {
	records, beats := fixture(t, time.Now())
	s, path, st := servedOver(t, records, beats, nil)
	selector := "type=" + sdkevidence.TypeSBOM
	whole, _, err := listed(t, st, selector, 0, "")
	require.NoError(t, err)
	first, _, err := listed(t, st, selector, 2, "")
	require.NoError(t, err)
	require.NotEmpty(t, first.Continue)

	require.NoError(t, st.(*storage).rows.Close())
	require.NoError(t, os.Remove(path))
	second, _, err := listed(t, following(t, s, path).REST(nil), selector, 2, first.Continue)
	require.NoError(t, err)
	together := append(names(first), names(second)...)
	require.Equal(t, names(whole)[:len(together)], together)
}

func TestAnAnswerIsWholeOrAnError(t *testing.T) {
	w := theWorld(t)
	c := w.choose("type=" + sdkevidence.TypeSBOM) // five rows
	answerOf := func(limit int64, b bounds) (*fleetv1alpha1.EvidenceRowList, error) {
		return answer(t.Context(), w.tx, c, w.decl, w.now, limit, "", b)
	}
	list, err := answerOf(0, bounds{rows: 5, bytes: maxAnswerBytes})
	require.NoError(t, err)
	require.Len(t, list.Items, 5)
	require.Empty(t, list.Continue)

	for _, b := range []bounds{{rows: 4, bytes: maxAnswerBytes}, {rows: maxRows, bytes: 10}} {
		_, err = answerOf(0, b)
		require.True(t, apierrors.IsBadRequest(err), "%v", err)
		require.ErrorContains(t, err, "resource.namespace")
		require.ErrorContains(t, err, "limit")
	}
	// With a limit, a page ends early instead, with at least one row.
	list, err = answerOf(4, bounds{rows: maxRows, bytes: 10})
	require.NoError(t, err)
	require.Len(t, list.Items, 1)
	require.NotEmpty(t, list.Continue)
}

func TestWhatTheHubKnowsNothingOf(t *testing.T) {
	records, beats := fixture(t, time.Now())
	_, st := served(t, records, beats, nil)
	list, w, err := listed(t, st, "type="+sdkevidence.TypeSBOM+",resource.namespace=nowhere", 0, "")
	require.NoError(t, err)
	require.Empty(t, list.Items)
	require.Len(t, w, 1)
	require.Contains(t, w[0], "knows nothing")
}

func TestTheTableOfRecords(t *testing.T) {
	records, beats := fixture(t, time.Now())
	_, st := served(t, records, beats, nil)
	table := func(selector string) ([]string, [][]any) {
		list, _, err := listed(t, st, selector, 0, "")
		require.NoError(t, err)
		tbl, err := st.(rest.Lister).ConvertToTable(t.Context(), list, nil)
		require.NoError(t, err)
		heads := make([]string, 0, len(tbl.ColumnDefinitions))
		for _, c := range tbl.ColumnDefinitions {
			heads = append(heads, c.Name)
			require.Equal(t, c.Name == "Coverage" || c.Name == "Age", c.Priority == 1, c.Name)
		}
		cells := make([][]any, 0, len(tbl.Rows))
		for _, row := range tbl.Rows {
			cells = append(cells, row.Cells)
		}
		return heads, cells
	}
	heads, cells := table("type=" + sdkevidence.TypeExposure + ",resource.cluster=cluster-a,resource.namespace=" +
		teamA + ",subject.name=shop")
	require.Equal(t, []string{"Name", "Subject", "Resources", "State", "Coverage", "Age"}, heads)
	require.Len(t, cells, 1)
	require.Equal(t, []any{"Deployment.apps/team-a/shop", "cluster-a/team-a/Deployment/shop",
		string(fleetv1alpha1.EvidenceCurrent)}, cells[0][1:4])

	_, cells = table("type=" + sdkevidence.TypeSBOM + ",subject.name=" + aa11 + ",resource.cluster=cluster-a")
	require.Len(t, cells, 1)
	require.Equal(t, []any{"Image.vexplain.bedag.ch/" + aa11, "cluster-a/team-a/Deployment/shop +1"}, cells[0][1:3])
}

func TestABadContinueTokenIsABadRequest(t *testing.T) {
	records, beats := fixture(t, time.Now())
	_, st := served(t, records, beats, nil)
	_, _, err := listed(t, st, "type="+sdkevidence.TypeSBOM, 1, "!!")
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
}

func TestANegativeLimitIsNoLimit(t *testing.T) {
	w := theWorld(t)
	_, err := answer(t.Context(), w.tx, w.choose("type="+sdkevidence.TypeSBOM), w.decl, w.now, -1, "",
		bounds{rows: 2, bytes: maxAnswerBytes})
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
}
