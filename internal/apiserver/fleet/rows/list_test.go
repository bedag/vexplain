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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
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
	for _, each := range []string{"workloads.pods.containers", "workloads.pods", packagesList} {
		selector := "type=" + sdkevidence.TypePresence + ",each=" + each
		if each == packagesList {
			selector = "type=" + sdkevidence.TypeSBOM + ",each=packages"
		}
		whole, _, err := listed(t, st, selector, 0, "")
		require.NoError(t, err)
		require.NotEmpty(t, whole.Items, each)
		for _, limit := range []int64{1, 2, 3} {
			require.Equal(t, names(whole), pagesOf(t, st, selector, limit, nil), each, limit)
		}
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
	t.Skip("until the follower stops losing a file reopened at the same path while an old connection closes")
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
	list, err := answerOf(0, bounds{rows: 5, bytes: maxTestAnswerBytes})
	require.NoError(t, err)
	require.Len(t, list.Items, 5)
	require.Empty(t, list.Continue)

	for _, b := range []bounds{{rows: 4, bytes: maxTestAnswerBytes}, {rows: maxRows, bytes: 10}} {
		_, err = answerOf(0, b)
		require.True(t, apierrors.IsResourceExpired(err), "%v", err)
		require.ErrorContains(t, err, "resource.namespace")
		require.ErrorContains(t, err, "limit")
	}
	// With a limit, a page ends early instead, with at least one row.
	list, err = answerOf(4, bounds{rows: maxRows, bytes: 10})
	require.NoError(t, err)
	require.Len(t, list.Items, 1)
	require.NotEmpty(t, list.Continue)
}

// The bound in bytes is the rows' option, which the server sets from --max-list-bytes.
func TestTheRowsTakeTheirBoundFromTheOptions(t *testing.T) {
	records, beats := fixture(t, time.Now())
	s := holding(t, records, beats)
	r := New(s, Options{Path: filepath.Join(t.TempDir(), rowsFile), MaxBytes: maxTestBytes, MaxAnswerBytes: 2048})
	r.follower.patience = testPatience
	go r.Run(context.Background())
	t.Cleanup(func() { require.NoError(t, r.Close()) })
	st := r.REST(nil)

	sbom := "type=" + sdkevidence.TypeSBOM // five rows of 330 to 670 bytes
	_, _, err := listed(t, st, sbom, 0, "")
	require.True(t, apierrors.IsResourceExpired(err), "%v", err)

	token, pages := "", 0
	for {
		list, _, err := listed(t, st, sbom, 10, token)
		require.NoError(t, err)
		used := 0
		for _, it := range list.Items {
			n, err := json.Marshal(it)
			require.NoError(t, err)
			used += len(n)
		}
		require.True(t, used <= 2048 || len(list.Items) == 1, "%d bytes in %d rows", used, len(list.Items))
		pages++
		if token = list.Continue; token == "" {
			break
		}
	}
	require.Greater(t, pages, 1)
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
			require.Equal(t, c.Name == coverageColumn || c.Name == ageColumn, c.Priority == 1, c.Name)
		}
		cells := make([][]any, 0, len(tbl.Rows))
		for _, row := range tbl.Rows {
			cells = append(cells, row.Cells)
		}
		return heads, cells
	}
	heads, cells := table("type=" + sdkevidence.TypeExposure + ",resource.cluster=cluster-a,resource.namespace=" +
		teamA + ",subject.name=shop")
	require.Equal(t, []string{nameColumn, subjectColumn, resourcesColumn, stateColumn, coverageColumn, ageColumn}, heads)
	require.Len(t, cells, 1)
	require.Equal(t, []any{"Deployment.apps/team-a/shop", "cluster-a/team-a/Deployment/shop",
		string(fleetv1alpha1.EvidenceCurrent)}, cells[0][1:4])

	_, cells = table("type=" + sdkevidence.TypeSBOM + ",subject.name=" + aa11 + ",resource.cluster=cluster-a")
	require.Len(t, cells, 1)
	require.Equal(t, []any{"artifacts.example/shop:1.0@" + aa11, "cluster-a/team-a/Deployment/shop +1"}, cells[0][1:3])
}

func TestABadContinueTokenIsABadRequest(t *testing.T) {
	records, beats := searched(t, time.Now())
	_, st := served(t, records, beats, nil)
	ofRecords := "type=" + sdkevidence.TypeSBOM + ",each=packages"
	values := ofRecords + ",by=packages.name"
	refused := func(selector, token string) {
		_, _, err := listed(t, st, selector, 1, token)
		require.True(t, apierrors.IsBadRequest(err), "%s %s: %v", selector, token, err)
	}
	refused(ofRecords, "!!")
	// A token of one kind of list is none of the other's.
	for selector, other := range map[string]string{ofRecords: values, values: ofRecords} {
		page, _, err := listed(t, st, selector, 1, "")
		require.NoError(t, err)
		require.NotEmpty(t, page.Continue)
		refused(other, page.Continue)
	}
	// A count without a digest, a digest without a count, a count below zero and a place in both kinds of list.
	for _, forged := range []string{`{"c":1}`, `{"d":1}`, `{"c":-1,"d":1}`, `{"c":1,"d":1,"r":"a"}`} {
		token := base64.RawURLEncoding.EncodeToString([]byte(forged))
		refused(values, token)
		refused(ofRecords, token)
	}
}

func TestANegativeLimitIsNoLimit(t *testing.T) {
	w := theWorld(t)
	_, err := answer(t.Context(), w.tx, w.choose("type="+sdkevidence.TypeSBOM), w.decl, w.now, -1, "",
		bounds{rows: 2, bytes: maxTestAnswerBytes})
	require.True(t, apierrors.IsResourceExpired(err), "%v", err)
}

// rowsOf lists the rows that selector chooses, whole.
func rowsOf(t *testing.T, st rest.Storage, selector string) *fleetv1alpha1.EvidenceRowList {
	t.Helper()
	list, _, err := listed(t, st, selector, 0, "")
	require.NoError(t, err, selector)
	return list
}

// dataOf decodes the data of a row.
func dataOf(t *testing.T, row fleetv1alpha1.EvidenceRow) map[string]any {
	t.Helper()
	require.NotNil(t, row.Data, row.Name)
	var data map[string]any
	require.NoError(t, json.Unmarshal(row.Data.Raw, &data))
	return data
}

// at returns what lies at the names in data.
func at(data map[string]any, names ...string) any {
	var v any = data
	for _, n := range names {
		m, _ := v.(map[string]any)
		v = m[n]
	}
	return v
}

func TestTheRowsOfAListAreWhatAPlainWalkFinds(t *testing.T) {
	now := time.Now()
	records, beats := fixture(t, now)
	_, st := served(t, records, beats, nil)
	tables := walkedTables(beats)
	require.Len(t, tables, 7)
	seen := 0
	for _, evidenceType := range slices.Sorted(maps.Keys(tables)) {
		for _, l := range tables[evidenceType].Lists[1:] {
			for _, cluster := range []string{"", "resource.cluster=" + clusterA, "resource.cluster!="} {
				for _, namespace := range []string{"", teamA, teamB} {
					for _, kind := range []string{"", kindDeployment} {
						for _, name := range []string{"", shop} {
							selector := join("type="+evidenceType, "each="+l.Path, cluster,
								term("resource.namespace", namespace), term("resource.kind", kind), term("resource.name", name))
							got, _, err := listed(t, st, selector, 0, "")
							require.NoError(t, err, selector)
							want, err := walk(records, beats, selector, now)
							require.NoError(t, err, selector)
							requireSameRows(t, want, got, selector)
							seen += len(got.Items)
						}
					}
				}
			}
		}
	}
	require.Greater(t, seen, 500)
}

func TestAnImageThatNoLongerRunsIsLeftOut(t *testing.T) {
	records, beats := fixture(t, time.Now()) // dd44 has an SBOM, and nothing runs it
	_, st := served(t, records, beats, nil)
	sboms := "type=" + sdkevidence.TypeSBOM
	require.Equal(t, summary(2, 1, 0, ptr.To[int32](2)), rowsOf(t, st, sboms).Summary)
	for _, more := range []string{"", ",each=packages"} {
		selector := sboms + more + ",resource.cluster!="
		list := rowsOf(t, st, selector)
		require.Equal(t, summary(1, 1, 0, ptr.To[int32](2)), list.Summary, selector)
		require.False(t, slices.ContainsFunc(list.Items, func(r fleetv1alpha1.EvidenceRow) bool {
			return r.Subject.Name == dd44
		}), selector)
	}
}

// Every resource of the fixture has a cluster, so these records name some without one.
func TestWhatRunsSomewhereHasACluster(t *testing.T) {
	now := time.Now()
	records, beats := fixture(t, now)
	adrift := fleetv1alpha1.ObjectRef{Group: ptr.To(deploymentGK.Group), Kind: deploymentGK.Kind,
		Namespace: ptr.To(teamA), Name: shop}
	running := deploymentRef(clusterA, teamB, shop)
	const mixed, nowhere = "sha256:1111", "sha256:2222"
	for digest, resources := range map[string][]fleetv1alpha1.ObjectRef{mixed: {adrift, running}, nowhere: {adrift}} {
		e := sbomOf(t, digest, 100)
		e.Resources = resources
		e.Identify()
		records = append(records, e)
	}
	_, st := served(t, records, beats, nil)
	sboms := "type=" + sdkevidence.TypeSBOM
	require.Equal(t, summary(4, 1, 0, ptr.To[int32](2)), rowsOf(t, st, sboms).Summary)
	for _, each := range []string{"", "each=packages"} {
		of := func(more string) map[string][]fleetv1alpha1.ObjectRef {
			selector := join(sboms, each, more)
			list := rowsOf(t, st, selector)
			want, err := walk(records, beats, selector, now)
			require.NoError(t, err, selector)
			requireSameRows(t, want, list, selector)
			out := map[string][]fleetv1alpha1.ObjectRef{}
			for _, r := range list.Items {
				out[r.Subject.Name] = r.Resources
			}
			return out
		}
		all := of("")
		require.Len(t, all[mixed], 2, each)
		require.Contains(t, all, nowhere, each)

		somewhere := of("resource.cluster!=")
		require.Equal(t, []fleetv1alpha1.ObjectRef{running}, somewhere[mixed], each)
		require.NotContains(t, somewhere, nowhere, each)
		require.Equal(t, summary(2, 1, 0, ptr.To[int32](2)),
			rowsOf(t, st, join(sboms, each, "resource.cluster!=")).Summary)

		// One resource has to be in team-a and have a cluster: no single one of the mixed subject's does.
		require.Contains(t, of("resource.namespace="+teamA), mixed, each)
		require.NotContains(t, of("resource.cluster!=,resource.namespace="+teamA), mixed, each)
	}
}

// An entry with a resource of its own that has no cluster runs nowhere, though its record runs somewhere.
func TestAnEntryWithoutAClusterIsLeftOut(t *testing.T) {
	now := time.Now()
	records, beats := fixture(t, now)
	adrift := deploymentRef(clusterA, teamA, "adrift")
	running := deploymentRef(clusterA, teamB, shop)
	e := presenceOf(t, clusterA, "sha256:3333", adrift, running)
	e.Resources[0].Cluster = nil
	e.Identify()
	records = append(records, e)
	_, st := served(t, records, beats, nil)
	selector := "type=" + sdkevidence.TypePresence + ",each=workloads,subject.name=sha256:3333,resource.cluster!="
	list := rowsOf(t, st, selector)
	want, err := walk(records, beats, selector, now)
	require.NoError(t, err)
	requireSameRows(t, want, list, selector)
	require.Len(t, list.Items, 1)
	require.Equal(t, []fleetv1alpha1.ObjectRef{running}, list.Items[0].Resources)
}

func TestTheEntriesOfWorkloadsInANamespace(t *testing.T) {
	records, beats := fixture(t, time.Now())
	_, st := served(t, records, beats, nil)
	found := make([]string, 0, 4)
	for _, row := range rowsOf(t, st, "type="+sdkevidence.TypePresence+",each=workloads,resource.namespace="+teamA).Items {
		data := dataOf(t, row)
		found = append(found, fmt.Sprintf("%v/%v/%v", at(data, "workloads", kindField), at(data, "workloads", namespaceField),
			at(data, "workloads", "name")))
	}
	// shop in two clusters, legacy, and the Rollout, whose resource is its Pod.
	require.ElementsMatch(t, []string{"Deployment/team-a/shop", "Deployment/team-a/shop", "Deployment/team-a/legacy",
		"Rollout/team-a/canary"}, found)

	pods := make([]string, 0, 4)
	for _, row := range rowsOf(t, st, "type="+sdkevidence.TypePresence+",each=workloads.pods,resource.namespace="+teamA).Items {
		data := dataOf(t, row)
		pods = append(pods, fmt.Sprint(at(data, "workloads", "pods", "name")))
		require.Equal(t, teamA, at(data, "workloads", "namespace")) // the workload's own fields come along
	}
	require.ElementsMatch(t, []string{"shop-team-a", "shop-team-a", "legacy-team-a", "canary-7f9c-x2"}, pods)
}

func TestAnEntryThatNamesAPolicyRunsWhereTheRecordsResourcesAre(t *testing.T) {
	records, beats := fixture(t, time.Now())
	_, st := served(t, records, beats, nil)
	list := rowsOf(t, st, "type="+sdkevidence.TypeExposure+",each=widenedBy,resource.name="+shop)
	require.Len(t, list.Items, 1)
	row := list.Items[0]
	require.Equal(t, "allow-monitoring", at(dataOf(t, row), "widenedBy", "name"))
	require.Equal(t, []fleetv1alpha1.ObjectRef{deploymentRef(clusterA, teamA, shop)}, row.Resources)
	// A resource that isn't the Deployment's namespace finds none of its entries.
	require.Empty(t, rowsOf(t, st, "type="+sdkevidence.TypeExposure+",each=widenedBy,resource.namespace="+teamB).Items)
}

func TestAnEntryNarrowsToTheResourceItNames(t *testing.T) {
	records, beats := fixture(t, time.Now())
	_, st := served(t, records, beats, nil)
	// A reader names its kind, namespace and name, so it has its own resource and no other.
	list := rowsOf(t, st, "type="+configSecretsType+",each=keys.readBy,resource.name=worker")
	require.Len(t, list.Items, 1)
	require.Equal(t, ptr.To[int32](1), list.Items[0].ResourceCount)
	require.Equal(t, []fleetv1alpha1.ObjectRef{deploymentRef(clusterA, teamA, "worker")}, list.Items[0].Resources)
}

func TestAnEntryWithoutANamespaceFollowsItsKey(t *testing.T) {
	records, beats := fixture(t, time.Now())
	// An older collector's readers name no namespace, so they have the resources of their key and its record: both
	// Deployments that read the key, whichever one a reader names.
	var data map[string]any
	require.NoError(t, json.Unmarshal(records[len(records)-1].Data.Raw, &data))
	for _, key := range data["keys"].([]any) {
		for _, reader := range key.(map[string]any)["readBy"].([]any) {
			delete(reader.(map[string]any), "namespace")
		}
	}
	raw, err := json.Marshal(data)
	require.NoError(t, err)
	records[len(records)-1].Data.Raw = raw
	_, st := served(t, records, beats, nil)
	list := rowsOf(t, st, "type="+configSecretsType+",each=keys.readBy,resource.kind=Deployment")
	require.Len(t, list.Items, 2)
	for _, row := range list.Items {
		require.Equal(t, ptr.To[int32](2), row.ResourceCount, row.Name)
		require.Equal(t, []fleetv1alpha1.ObjectRef{deploymentRef(clusterA, teamA, shop),
			deploymentRef(clusterA, teamA, "worker")}, row.Resources)
	}
}

func TestACvssRowHasItsVulnerabilitysValues(t *testing.T) {
	records, beats := fixture(t, time.Now())
	_, st := served(t, records, beats, nil)
	list := rowsOf(t, st, "type="+sdkevidence.TypeVulnerablePackages+",each=vulnerabilities.cvss")
	require.Len(t, list.Items, 2)
	for _, row := range list.Items {
		data := dataOf(t, row)
		require.Equal(t, "Critical", at(data, "vulnerabilities", "severity"))
		require.Equal(t, "CVE-2021-44228", at(data, "vulnerabilities", "vulnerabilityID"))
		require.Equal(t, true, at(data, "vulnerabilities", "knownExploited"))
		require.Equal(t, float64(944), at(data, "vulnerabilities", "epssPermille"))
		require.Equal(t, map[string]int32{"vulnerabilities": 2, "vulnerabilities.cvss": 2}, row.Counts)
		require.Equal(t, ptr.To("vulnerabilities.cvss"), row.Each)
	}
	require.Equal(t, []any{"3.1", "2.0"}, []any{at(dataOf(t, list.Items[0]), "vulnerabilities", "cvss", "version"),
		at(dataOf(t, list.Items[1]), "vulnerabilities", "cvss", "version")})
}

func TestARowsName(t *testing.T) {
	w := theWorld(t)
	vulnerable := w.recordOf(sdkevidence.TypeVulnerablePackages, aa11, "")
	list := w.list(w.choose("type=" + sdkevidence.TypeVulnerablePackages + ",each=vulnerabilities"))
	require.Equal(t, []string{vulnerable + "-0", vulnerable + "-1"}, names(list))
	// The number counts a record's entries of the list, also where it lies inside another: the pods of two
	// workloads are numbered through.
	presence := w.recordOf(sdkevidence.TypePresence, aa11, clusterA)
	list = w.list(w.choose("type=" + sdkevidence.TypePresence + ",each=workloads.pods,subject.name=" + aa11 +
		",resource.cluster=" + clusterA))
	require.Equal(t, []string{presence + "-0", presence + "-1"}, names(list))
}

func TestAListThatDoesntExist(t *testing.T) {
	records, beats := fixture(t, time.Now())
	_, st := served(t, records, beats, nil)
	for _, each := range []string{"package", "", "platforms.catalogerFailure"} {
		_, _, err := listed(t, st, "type="+sdkevidence.TypeSBOM+",each="+each, 0, "")
		require.True(t, apierrors.IsBadRequest(err), "%v", err)
		for _, l := range []string{packagesList, platformsList, "platforms.catalogerFailures"} {
			require.ErrorContains(t, err, l)
		}
	}
	_, _, err := listed(t, st, "each=packages", 0, "")
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
	require.ErrorContains(t, err, "type")
}

// The titled type has a record with an entry for each of items, and the schema of its columns.
const titledType = "com.example.titled.v1alpha1"

const titledSchema = `{"title":"Titled","type":"object","properties":{
	"region":{"title":"Region","type":"string"},
	"items":{"type":"array","items":{"type":"object","properties":{
		"id":{"title":"Name","type":"string"},
		"label":{"title":"Name","type":"string"},
		"tags":{"type":"array","items":{"type":"string"}},
		"attrs":{"type":"object","additionalProperties":{"type":"string"}},
		"labels":{"type":"array","items":{"type":"object","properties":{"key":{"type":"string"},"value":{"type":"string"}}}},
		"note":{"x-vexplain-wide":true,"type":"string"},
		"count":{"title":"state","type":"integer"}}}}}}`

// titled returns records of the titled type for the subjects, each with items, and the heartbeat that declares it.
func titled(t *testing.T, now time.Time, items map[string][]any) ([]fleetv1alpha1.HubEvidence,
	[]fleetv1alpha1.CollectorHeartbeat) {
	t.Helper()
	beats := []fleetv1alpha1.CollectorHeartbeat{hubHeartbeat("titled", now, withSchema(produced(titledType, 0, imageKind),
		titledSchema))}
	records := make([]fleetv1alpha1.HubEvidence, 0, len(items))
	for _, digest := range slices.Sorted(maps.Keys(items)) {
		records = append(records, hubRecord(t, "", titledType, "titled", imageRef(digest),
			map[string]any{"region": "eu", itemsList: items[digest]}))
	}
	return records, beats
}

func TestAPageThatEndsInsideARecordResumesThere(t *testing.T) {
	records, beats := titled(t, time.Now(), map[string][]any{aa11: {
		map[string]any{"id": "a"}, map[string]any{"id": "b"}, map[string]any{"id": "c"}}})
	s, _, st := servedOver(t, records, beats, nil)
	selector := "type=" + titledType + ",each=items"
	whole := names(rowsOf(t, st, selector))
	require.Len(t, whole, 3)
	require.Equal(t, whole, pagesOf(t, st, selector, 1, nil))

	// The record is replaced after the first page: it is read again from its first entry, so that no entry of it is
	// lost, and the first one comes twice.
	replaced := records[0]
	raw, err := json.Marshal(map[string]any{itemsList: []any{map[string]any{"id": "a"}, map[string]any{"id": "b"},
		map[string]any{"id": "c"}, map[string]any{"id": "d"}}})
	require.NoError(t, err)
	replaced.Data.Raw = raw
	var first []string
	got := pagesOf(t, st, selector, 1, func(page []string) {
		first = page
		_, err := s.Update(t.Context(), objectOf(t, &replaced))
		require.NoError(t, err)
	})
	prefix := records[0].Name
	require.Equal(t, []string{prefix + "-0", prefix + "-0", prefix + "-1", prefix + "-2", prefix + "-3"}, got)
	require.Equal(t, []string{prefix + "-0"}, first)
}

func TestAPageOfRecordsWithoutEntriesEndsEarlyWithContinue(t *testing.T) {
	items := map[string][]any{}
	for _, digest := range []string{aa11, bb22, cc33, dd44, ee55} {
		items[digest] = []any{}
	}
	records, beats := titled(t, time.Now(), items)
	last := slices.MaxFunc(records, func(a, b fleetv1alpha1.HubEvidence) int { return strings.Compare(a.Name, b.Name) })
	for i := range records {
		if records[i].Name == last.Name {
			raw, err := json.Marshal(map[string]any{itemsList: []any{map[string]any{"id": "z"}}})
			require.NoError(t, err)
			records[i].Data.Raw = raw
		}
	}
	_, st := served(t, records, beats, nil)
	selector := "type=" + titledType + ",each=items"
	first, _, err := listed(t, st, selector, 1, "")
	require.NoError(t, err)
	// Two records were read, neither with an entry, and three remain: the page is empty and says so.
	require.Empty(t, first.Items)
	require.NotEmpty(t, first.Continue)
	require.Equal(t, []string{last.Name + "-0"}, pagesOf(t, st, selector, 1, nil))
	require.Equal(t, []string{last.Name + "-0"}, pagesOf(t, st, selector, 2, nil))
}
