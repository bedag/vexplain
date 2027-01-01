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
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apiserver/pkg/registry/rest"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/evidenceschema"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

const (
	labelField   = "label"
	ampersand    = "a&b"
	byID         = "type=" + titledType + ",each=items,by=items.id"
	byPackage    = "type=" + sdkevidence.TypeSBOM + ",each=packages,by=packages.name"
	itemsID      = "items.id"
	itemsLabel   = "items.label"
	somewhere    = "resource.cluster!="
	inTeamA      = "resource.namespace=" + teamA
	namesObjects = "objects of their own"
)

// requireSameValues checks that got holds the rows of values of want, in their order, their data compared by what it
// means. Only their names aren't compared: each is 16 hex digits and another than the names before it.
func requireSameValues(t *testing.T, want, got *fleetv1beta1.EvidenceRowList, msg string) {
	t.Helper()
	got = got.DeepCopy()
	seen := map[string]bool{}
	for i := range got.Items {
		name := got.Items[i].Name
		require.Regexp(t, "^[0-9a-f]{16}$", name, msg)
		require.False(t, seen[name], "%s: two rows are named %s", msg, name)
		seen[name] = true
		got.Items[i].Name = ""
	}
	requireSameRows(t, want, got, msg)
}

func TestASubjectCountsOnceForEachValueThatItHolds(t *testing.T) {
	item := func(id, label any) map[string]any { return map[string]any{"id": id, labelField: label} }
	records, beats := titled(t, time.Now(), map[string][]any{
		aa11: {item("log4j", "1"), item("log4j", "2"), item("zlib", "1"), item("zlib", "")},
		cc33: {item("log4j", "2"), item("", "3"), item(nil, "4"), map[string]any{labelField: "5"}}})
	_, st := served(t, records, beats, nil)
	list := rowsOf(t, st, byID)
	got := make([][3]any, 0, len(list.Items))
	for _, r := range list.Items {
		var id any
		if r.Data != nil {
			id = at(dataOf(t, r), itemsList, "id")
		}
		got = append(got, [3]any{*r.SubjectCount, id, r.ValueCounts[itemsLabel]})
	}
	require.Equal(t, [][3]any{{int32(2), "log4j", int32(2)}, {int32(1), nil, int32(3)}, {int32(1), "zlib", int32(1)}},
		got)
	require.Nil(t, list.Items[1].Data)
	// Lists, maps and what the schema moves to -o wide aren't counted; a field that nothing has is.
	require.Equal(t, map[string]int32{itemsLabel: 2, "items." + countField: 0}, list.Items[0].ValueCounts)
}

// Three clusters say something of four images, two of them of aa11.
func TestASubjectOfSeveralRecordsCountsOnce(t *testing.T) {
	records, beats := fixture(t, time.Now())
	_, st := served(t, records, beats, nil)
	presence := "type=" + sdkevidence.TypePresence
	require.Len(t, rowsOf(t, st, presence).Items, 5)
	list := rowsOf(t, st, presence+",by=digestKind")
	require.Len(t, list.Items, 1)
	require.Equal(t, int32(4), *list.Items[0].SubjectCount)
	require.Nil(t, list.Items[0].Each)

	list = rowsOf(t, st, presence+",each=workloads,by=workloads.name,data.workloads.name="+shop)
	require.Len(t, list.Items, 1)
	require.Equal(t, int32(1), *list.Items[0].SubjectCount)
}

func TestCountsAreWhatAPlainWalkCounts(t *testing.T) {
	now := time.Now()
	records, beats := searched(t, now)
	// As in the search's sweep: the fresh collectors stay fresh while it runs, and the race detector gets a part of it.
	for i := range beats {
		beats[i].GraceSeconds = int32((10 * time.Minute).Seconds())
	}
	_, st := served(t, records, beats, nil)
	tables := walkedTables(beats)
	require.Len(t, tables, 7)
	stride := 1
	if underRace {
		stride = 7
	}
	selectors, seen, refused := 0, 0, 0
	check := func(selector string) {
		if selectors++; selectors%stride != 0 {
			return
		}
		got, _, err := listed(t, st, selector, 0, "")
		want, refusal := walk(records, beats, selector, now)
		if refusal != nil {
			require.True(t, apierrors.IsBadRequest(err), "%s: %v", selector, err)
			refused++
			return
		}
		require.NoError(t, err, selector)
		requireSameValues(t, want, got, selector)
		seen += len(got.Items)
	}
	for _, evidenceType := range slices.Sorted(maps.Keys(tables)) {
		table := tables[evidenceType]
		searches := searchesOf(records, evidenceType, table)
		for each, l := range table.Lists {
			var paths []string // what by takes in l: the fields of the lists around it that hold one value, and its own
			first := ""        // l's own first one
			for j, around := range table.Lists {
				for _, f := range around.Fields {
					if inside(table, each, j) && f.Form == evidenceschema.One {
						paths = append(paths, f.Path)
						if j == each && first == "" {
							first = f.Path
						}
					}
				}
			}
			eachTerm := ""
			if each > 0 {
				eachTerm = "each=" + l.Path
			}
			for _, path := range paths {
				value := nothingHas // or the last that records hold there
				for _, v := range slices.Sorted(maps.Keys(searches[path].values)) {
					if v != "" && v != nothingHas {
						value = v
					}
				}
				for _, more := range []string{"", first} {
					if more == path || more == "" && first == "" {
						continue
					}
					for _, narrowed := range []string{"", somewhere, fieldState + "=Current", fieldState + "!=Current",
						"subject.name=" + aa11, inTeamA, "data." + path + "!=" + fields.EscapeValue(value),
						"contains." + path + "=" + fields.EscapeValue(partOf(value))} {
						check(join("type="+evidenceType, eachTerm, "by="+path, term("by", more), narrowed))
					}
				}
			}
		}
	}
	require.Greater(t, selectors, 1000)
	require.Greater(t, seen*stride, 1000)
	require.Greater(t, refused*stride, 50)
}

// The two spellings are in the store's bytes: encoding/json would write both images' data alike.
func TestTwoSpellingsAreOneValue(t *testing.T) {
	records, beats := titled(t, time.Now(), map[string][]any{aa11: {map[string]any{"id": ampersand}},
		cc33: {map[string]any{"id": ampersand}}})
	s, _, st := servedOver(t, nil, beats, nil)
	for i, spelling := range []string{ampersand, `a\u0026b`} {
		o := objectOf(t, &records[i])
		o.Data = bytes.ReplaceAll(o.Data, []byte(`a\u0026b`), []byte(spelling))
		require.Contains(t, string(o.Data), `"id":"`+spelling+`"`)
		_, err := s.Create(t.Context(), o)
		require.NoError(t, err)
	}
	list := rowsOf(t, st, byID)
	require.Len(t, list.Items, 1)
	require.Equal(t, int32(2), *list.Items[0].SubjectCount)

	// One text in two fields makes two rows, and two names.
	records, beats = titled(t, time.Now(), map[string][]any{aa11: {map[string]any{"id": "a"},
		map[string]any{labelField: "a"}}})
	_, st = served(t, records, beats, nil)
	list = rowsOf(t, st, byID+",by="+itemsLabel)
	require.Len(t, list.Items, 2)
	require.NotEqual(t, list.Items[0].Name, list.Items[1].Name)
	require.Equal(t, map[string]any{itemsList: map[string]any{labelField: "a"}}, dataOf(t, list.Items[0]))
	require.Equal(t, map[string]any{itemsList: map[string]any{"id": "a"}}, dataOf(t, list.Items[1]))
	// The fields stand in the order of their paths, however the selector writes them.
	for _, terms := range []string{"by=" + itemsLabel + ",by=" + itemsID, "by==" + itemsLabel + ",by=" + itemsID} {
		require.Equal(t, list.Items, rowsOf(t, st, "type="+titledType+",each=items,"+terms).Items, terms)
	}
}

func TestAnImageThatNoLongerRunsIsntCounted(t *testing.T) {
	records, beats := fixture(t, time.Now()) // dd44 has an SBOM, and nothing runs it
	_, st := served(t, records, beats, nil)
	for terms, count := range map[string]int32{"": 3, somewhere: 2} {
		list := rowsOf(t, st, join(byPackage, terms))
		require.Len(t, list.Items, 1, terms)
		require.Equal(t, log4jCore, at(dataOf(t, list.Items[0]), packagesList, "name"), terms)
		require.Equal(t, count, *list.Items[0].SubjectCount, terms)
	}
}

// No search finds a record whose data can't be read, and it holds no value either: not even none.
func TestARecordThatCantBeReadIsntCounted(t *testing.T) {
	records, beats := titled(t, time.Now(), map[string][]any{aa11: {}, cc33: {}})
	records[1].Data.Raw = []byte(`{"region":"eu","items":3}`)
	_, st := served(t, records, beats, nil)
	list, w, err := listed(t, st, "type="+titledType+",by=region", 0, "")
	require.NoError(t, err)
	require.Len(t, list.Items, 1)
	require.Equal(t, int32(1), *list.Items[0].SubjectCount)
	require.Nil(t, list.Items[0].ValueCounts)
	require.Equal(t, int32(1), *list.Summary.Partial)
	require.Len(t, w, 1)
}

func TestAChoiceOfValuesThatMakesNoSense(t *testing.T) {
	records, beats := searched(t, time.Now())
	_, st := served(t, records, beats, nil)
	sbom, presence := "type="+sdkevidence.TypeSBOM, "type="+sdkevidence.TypePresence
	for selector, says := range map[string][]string{
		byPackage + ",state=Missing":                                     {fieldState + "=Missing", "by,"},
		presence + ",by=digestKind,state=Missing":                        {fieldState + "=Missing", "by,"},
		presence + ",each=workloads,by=workloads.kind," + inTeamA:        {namesObjects, fieldNamespace},
		presence + ",each=workloads,by=digestKind,resource.name=" + shop: {namesObjects, fieldName},
		presence + ",each=workloads.pods.containers,by=workloads.pods.containers.name,resource.cluster=" +
			clusterA: {namesObjects, fieldCluster},
		sbom + ",each=packages,by=packages.platforms":                {"holds several values"},
		"type=" + triageType + ",each=cases,by=cases.findingKey.cve": {"holds several values"},
		sbom + ",each=packages,by=packages.nam":                      {packageName},
		sbom + ",each=packages,by=":                                  {packageName},
		sbom + ",each=packages,by=platforms.platform":                {"each=platforms"},
		sbom + ",by=packages.name":                                   {"ask with each=packages"},
		byPackage + ",by=packages.name":                              {"given twice", packageName},
		sbom + ",each=packages,by!=packages.name":                    {"takes = alone"},
		"by=packages.name":                                           {"needs a type"},
		"type=" + pullsType + ",by=pulls":                            {"declares no schema"},
	} {
		_, _, err := listed(t, st, selector, 0, "")
		require.True(t, apierrors.IsBadRequest(err), "%s: %v", selector, err)
		for _, text := range says {
			require.ErrorContains(t, err, text, selector)
		}
	}
	require.NotEmpty(t, rowsOf(t, st, presence+",each=workloads,by=workloads.kind,"+somewhere).Items)
	// Without each it counts whole records, which name no object.
	require.NotEmpty(t, rowsOf(t, st, presence+",by=digestKind,"+inTeamA).Items)
}

func TestAWithheldFieldIsntCounted(t *testing.T) {
	const (
		tokenType   = "com.example.token.v1alpha1"
		tokenSchema = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{
			"items":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},
				"token":{"x-vexplain-withheld":true,"type":"string"},"namespace":{"type":"string"},
				"name":{"type":"string"},"kind":{"x-vexplain-withheld":true,"type":"string"}}}}}}`
		ofToken = "type=" + tokenType + ",each=items,by=items.token"
		ofID    = "type=" + tokenType + ",each=items,by=items.id"
	)
	beats := []fleetv1alpha1.CollectorHeartbeat{hubHeartbeat("token", time.Now(),
		withSchema(produced(tokenType, 0, imageKind), tokenSchema))}
	records := []fleetv1beta1.HubEvidence{hubRecord(t, "", tokenType, "token", imageRef(aa11), map[string]any{
		itemsList: []any{map[string]any{"id": "a", "token": owner}}}, deploymentRef(clusterA, teamA, shop))}

	_, st := served(t, records, beats, allowingRights(tokenType))
	_, _, err := listed(t, st, ofToken, 0, "")
	require.True(t, apierrors.IsForbidden(err), "%v", err)
	require.ErrorContains(t, err, "get on evidencerows/withheld")
	_, _, err = listed(t, st, "type="+tokenType+",each=items,by=items.tokn", 0, "")
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
	require.ErrorContains(t, err, itemsID)
	require.NotContains(t, err.Error(), "items.token")
	list := rowsOf(t, st, ofID)
	require.Equal(t, map[string]int32{"items.name": 0, "items.namespace": 0}, list.Items[0].ValueCounts)
	// An entry's kind is withheld from this caller, for whom the entry names no object and runs where its record does.
	require.Len(t, rowsOf(t, st, ofID+","+inTeamA).Items, 1)

	_, st = served(t, records, beats, allowingRights(tokenType, tokenType+"/withheld"))
	require.Equal(t, owner, at(dataOf(t, rowsOf(t, st, ofToken).Items[0]), itemsList, "token"))
	require.Equal(t, int32(1), rowsOf(t, st, ofID).Items[0].ValueCounts["items.token"])
	_, _, err = listed(t, st, ofID+","+inTeamA, 0, "")
	require.ErrorContains(t, err, namesObjects)
}

func TestAnAnswerOfValuesIsWholeOrAnError(t *testing.T) {
	w := theWorld(t)
	c := w.choose("type=" + sdkevidence.TypePresence + ",each=workloads,by=workloads.name,contains.workloads.name=a")
	answerOf := func(limit int64, token string, b bounds) (*fleetv1beta1.EvidenceRowList, error) {
		return answer(t.Context(), w.tx, c, w.decl, w.now, limit, token, b)
	}
	list, err := answerOf(0, "", bounds{rows: 3, bytes: maxTestAnswerBytes})
	require.NoError(t, err)
	require.Len(t, list.Items, 3) // canary, cart and legacy
	require.Empty(t, list.Continue)
	list, err = answerOf(3, "", bounds{rows: maxRows, bytes: maxTestAnswerBytes})
	require.NoError(t, err)
	require.Len(t, list.Items, 3)
	require.Empty(t, list.Continue)

	for rows, b := range map[int]bounds{2: {rows: 2, bytes: maxTestAnswerBytes}, 1: {rows: maxRows, bytes: 10}} {
		_, err = answerOf(0, "", b)
		require.True(t, apierrors.IsResourceExpired(err), "%v", err)
		require.ErrorContains(t, err, "contains.<path>")
		require.ErrorContains(t, err, "limit")
		// With a limit, a page ends early instead, with at least one row.
		list, err = answerOf(3, "", b)
		require.NoError(t, err)
		require.Len(t, list.Items, rows)
		require.NotEmpty(t, list.Continue)
	}
	// A page that ends at the byte bound is followed by the row after the last one that was sent.
	whole, err := answerOf(0, "", bounds{rows: maxRows, bytes: maxTestAnswerBytes})
	require.NoError(t, err)
	var got []string
	for token := ""; ; {
		list, err = answerOf(3, token, bounds{rows: maxRows, bytes: 10})
		require.NoError(t, err)
		got = append(got, names(list)...)
		if token = list.Continue; token == "" {
			break
		}
	}
	require.Equal(t, names(whole), got)
}

func TestPagesOfValuesAddUpToTheWhole(t *testing.T) {
	records, beats := searched(t, time.Now())
	_, st := served(t, records, beats, nil)
	selector := "type=" + sdkevidence.TypeSBOM + ",each=packages,by=packages.name,by=packages.type"
	whole := names(rowsOf(t, st, selector))
	require.Greater(t, len(whole), 2)
	for _, limit := range []int64{1, 2, 3} {
		require.Equal(t, whole, pagesOf(t, st, selector, limit, nil), limit)
	}
}

func TestAPageOfValuesAfterAChange(t *testing.T) {
	// a in three images, b in two and c in one: the first page of two holds a and b.
	first := map[string][]string{aa11: {"a", "b", "c"}, bb22: {"a", "b"}, cc33: {"a"}}
	data := func(ids []string) []byte {
		items := make([]any, 0, len(ids))
		for _, id := range ids {
			items = append(items, map[string]any{"id": id})
		}
		raw, err := json.Marshal(map[string]any{itemsList: items})
		require.NoError(t, err)
		return raw
	}
	for name, tc := range map[string]struct {
		then map[string][]string // what the images hold before the second page
		rest []any               // what it holds; nil: 410
	}{
		"nothing changes":           {first, []any{"c"}},
		"a and b change places":     {map[string][]string{aa11: {"a", "b", "c"}, bb22: {"b"}, cc33: {"b"}}, []any{"c"}},
		"c passes b":                {map[string][]string{aa11: {"a", "c"}, bb22: {"a", "c"}, cc33: {"a", "b"}}, nil},
		"c is gone":                 {map[string][]string{aa11: {"a", "b"}, bb22: {"a", "b"}, cc33: {"a"}}, []any{}},
		"fewer values than it held": {map[string][]string{aa11: {"a"}, bb22: {"a"}, cc33: {"a"}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			records, beats := titled(t, time.Now(), map[string][]any{aa11: {}, bb22: {}, cc33: {}})
			for i := range records {
				records[i].Data.Raw = data(first[records[i].Subject.Name])
			}
			s, _, st := servedOver(t, records, beats, nil)
			page, _, err := listed(t, st, byID, 2, "")
			require.NoError(t, err)
			require.Len(t, page.Items, 2)
			for i := range records {
				records[i].Data.Raw = data(tc.then[records[i].Subject.Name])
				_, err := s.Update(t.Context(), objectOf(t, &records[i]))
				require.NoError(t, err)
			}
			next, _, err := listed(t, st, byID, 2, page.Continue)
			if tc.rest == nil {
				require.True(t, apierrors.IsResourceExpired(err), "%v", err)
				require.ErrorContains(t, err, "--chunk-size=10000")
				return
			}
			require.NoError(t, err)
			got := []any{}
			for _, r := range next.Items {
				got = append(got, at(dataOf(t, r), itemsList, "id"))
			}
			require.Equal(t, tc.rest, got)
			require.Empty(t, next.Continue)
		})
	}
}

func TestACountEndsWithItsCaller(t *testing.T) {
	n := 100000
	if underRace {
		n = 20000
	}
	items := make([]any, 0, n)
	for i := range n {
		items = append(items, map[string]any{"id": "p" + strconv.Itoa(i%(n/2)), labelField: strconv.Itoa(i)})
	}
	records, beats := titled(t, time.Now(), map[string][]any{aa11: items})
	_, st := served(t, records, beats, nil)
	sel, err := fields.ParseSelector(byID)
	require.NoError(t, err)
	count := func(ctx context.Context) (time.Duration, error) {
		began := time.Now()
		_, err := st.(rest.Lister).List(ctx, &metainternalversion.ListOptions{FieldSelector: sel, Limit: 10})
		return time.Since(began), err
	}
	ctx := asked(t, new(warnings))
	_, err = count(ctx) // the first one waits for the rows
	require.NoError(t, err)
	whole := time.Hour
	for range 3 {
		took, err := count(ctx)
		require.NoError(t, err)
		whole = min(whole, took)
	}
	// A busy machine only makes a count longer, so one that ends in half the time of the quickest whole one was cut.
	quickest := time.Hour
	for range 20 {
		short, cancel := context.WithTimeout(ctx, whole/10)
		took, err := count(short)
		cancel()
		// The caller's own error: the interrupted query isn't taken for a broken file.
		require.ErrorIs(t, err, context.DeadlineExceeded)
		if quickest = min(quickest, took); quickest < whole/2 {
			return
		}
	}
	require.Less(t, quickest, whole/2)
}
