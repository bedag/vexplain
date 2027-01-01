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
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/evidenceschema"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

const (
	arm64        = "linux/arm64"
	nothingHas   = "nothing-has-this"
	twoPlatform  = "zlib"
	noVersion    = "busybox"
	exploited    = "CVE-2021-44228"
	notExploited = "CVE-2021-45046"
	quoted       = `a"b`
	apostrophe   = `a'b`
	mixedCase    = "Log4j-Core"
	attrPath     = "attrs.k"
	labelPath    = "labels.k"
	commaed      = "a,b"
	equated      = "a=b"
	backslashed  = `a\b`
	underscored  = "a_b"
	libstdcpp    = "libstdc++6"
	spaced       = "sp ace"
	yes          = "true"
	attrsField   = "attrs"
	labelsField  = "labels"
	countField   = "count"
	tagsField    = "tags"
	valueField   = "value"
)

// searched returns the fixture with an SBOM of ff66 besides, whose package zlib has two platforms and busybox no
// version.
func searched(t *testing.T, now time.Time) ([]fleetv1beta1.HubEvidence, []fleetv1alpha1.CollectorHeartbeat) {
	t.Helper()
	records, beats := fixture(t, now)
	e := hubRecord(t, "", sdkevidence.TypeSBOM, scanner, imageRef(ff66), sdkevidence.SBOM{
		Packages: []sdkevidence.SBOMPackage{
			{ID: pkg1, Name: twoPlatform, Version: "1.3", Type: "deb", Platforms: []string{amd64, arm64}},
			{ID: "pkg-2", Name: noVersion, Type: "binary", Platforms: []string{arm64}}},
		Platforms: []sdkevidence.SBOMPlatform{{Platform: amd64, CoveragePercent: 100},
			{Platform: arm64, CoveragePercent: 100}}})
	e.CoveragePercent = ptr.To[int32](100)
	return append(records, e), beats
}

// idsOf returns the ids of the items of the titled type that a list with terms returns.
func idsOf(t *testing.T, st rest.Storage, terms string) []any {
	t.Helper()
	list, _, err := listed(t, st, "type="+titledType+",each=items,"+terms, 0, "")
	require.NoError(t, err, terms)
	out := make([]any, 0, len(list.Items))
	for _, row := range list.Items {
		out = append(out, at(dataOf(t, row), itemsList, "id"))
	}
	return out
}

// meaning is list with each row's data written anew from what it means, so that two lists compare by their values and
// not by how their JSON is written.
func meaning(t *testing.T, list *fleetv1beta1.EvidenceRowList) *fleetv1beta1.EvidenceRowList {
	t.Helper()
	out := list.DeepCopy()
	for _, row := range out.Items {
		if row.Data == nil {
			continue
		}
		var v any
		require.NoError(t, json.Unmarshal(row.Data.Raw, &v))
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		row.Data.Raw = raw
	}
	return out
}

// requireSameRows checks that got holds the rows of want, their data compared by what it means.
func requireSameRows(t *testing.T, want, got *fleetv1beta1.EvidenceRowList, msg string) {
	t.Helper()
	require.Equal(t, meaning(t, want), meaning(t, got), msg)
}

// plainText writes a plain value of decoded JSON as a selector asks for it; ok is false for anything else.
func plainText(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		return v, true
	case json.Number:
		return v.String(), true
	case bool:
		return strconv.FormatBool(v), true
	}
	return "", false
}

// search is what data.<path> can ask of a type: the path, the list of its field, and the values to ask for.
type search struct {
	list   int
	values map[string]bool
}

// searchesOf returns what data.<path> can ask of table, by path: each field that isn't JSON, with each key of a map,
// and for each the values that records hold there, an empty one and one that nothing has.
func searchesOf(records []fleetv1beta1.HubEvidence, evidenceType string, table evidenceschema.Table) map[string]search {
	out := map[string]search{}
	add := func(path string, list int, v any) {
		s, ok := out[path]
		if !ok {
			s = search{list: list, values: map[string]bool{"": true, nothingHas: true}}
			out[path] = s
		}
		if text, ok := plainText(v); ok {
			s.values[text] = true
		}
	}
	for j, l := range table.Lists {
		for _, f := range l.Fields {
			if f.Form == evidenceschema.One || f.Form == evidenceschema.Many {
				add(f.Path, j, nil)
			}
		}
	}
	for _, e := range records {
		if e.Type != evidenceType {
			continue
		}
		for j, l := range table.Lists {
			for _, we := range walkedEntries(e, table, j) {
				for _, f := range l.Fields {
					v, _ := walkedValue(we.chain[len(we.chain)-1], f.Segs[len(l.Segs):])
					switch f.Form {
					case evidenceschema.One:
						add(f.Path, j, v)
					case evidenceschema.Many:
						values, _ := v.([]any)
						for _, x := range values {
							add(f.Path, j, x)
						}
					case evidenceschema.Map:
						m, _ := v.(map[string]any)
						for k, x := range m {
							add(f.Path+"."+k, j, x)
						}
					case evidenceschema.Pairs:
						pairs, _ := v.([]any)
						for _, p := range pairs {
							if p, ok := p.(map[string]any); ok {
								add(f.Path+"."+p[keyField].(string), j, p[valueField])
							}
						}
					}
				}
			}
		}
	}
	return out
}

// inside says whether list j of table is list within or lies in it.
func inside(table evidenceschema.Table, j, within int) bool {
	for ; j >= 0; j = table.Lists[j].Within {
		if j == within {
			return true
		}
	}
	return false
}

// partOf is the middle half of value, with its letters in the other case.
func partOf(value string) string {
	r := []rune(value)
	return strings.Map(func(c rune) rune {
		if unicode.IsUpper(c) {
			return unicode.ToLower(c)
		}
		return unicode.ToUpper(c)
	}, string(r[len(r)/4:len(r)-len(r)/4]))
}

// writings are the texts that JSON writes in different ways, and the values that aren't texts, as items of the titled
// type: a search by a part reads some of them where they lie and others by what they mean.
func writings() []any {
	return []any{
		map[string]any{"id": "newline", labelField: "c\nd"}, map[string]any{"id": "backslash", labelField: `a\nb`},
		map[string]any{"id": "quote", labelField: quoted}, map[string]any{"id": "letters", labelField: "anb"},
		map[string]any{"id": "signs", labelField: "a%b_c"}, map[string]any{"id": "separator", labelField: "a\u2028b"},
		map[string]any{"id": "zero", labelField: "a\x00b"}, map[string]any{"id": "none"},
		map[string]any{"id": "empty", labelField: ""}, map[string]any{"id": "markup", labelField: "x<y"},
		map[string]any{"id": "umlaut", labelField: "Äh"}, map[string]any{"id": "kelvin", labelField: "5\u212a"},
		map[string]any{"id": "replaced", labelField: "o\ufffd"}, map[string]any{"id": "last", labelField: "o\uffff"},
		map[string]any{"id": "space", labelField: "o\u00a0"},
		map[string]any{"id": yes, labelField: true}, map[string]any{"id": "number", labelField: 120},
	}
}

func TestASearchFindsWhatAPlainWalkFinds(t *testing.T) {
	now := time.Now()
	records, beats := searched(t, now)
	written, beat := titled(t, now, map[string][]any{aa11: writings()})
	records, beats = append(records, written...), append(beats, beat...)
	// The hub judges freshness when it answers and the walk at now: a grace of ten minutes, not one, keeps the fresh
	// collectors fresh while the sweep runs on a slow runner under the race detector, and cluster-c's silent.
	for i := range beats {
		beats[i].GraceSeconds = int32((10 * time.Minute).Seconds())
	}
	_, st := served(t, records, beats, nil)
	tables := walkedTables(beats)
	// The sweep runs in one goroutine, where the race detector finds nothing and only slows SQLite: under it, every
	// 7th selector is checked, which walks through every value, operator and namespace as the others change, and the
	// whole sweep runs without it.
	stride := 1
	if underRace {
		stride = 7
	}
	seen, asked, selectors := 0, 0, 0
	for _, evidenceType := range slices.Sorted(maps.Keys(tables)) {
		table := tables[evidenceType]
		searches := searchesOf(records, evidenceType, table)
		for _, path := range slices.Sorted(maps.Keys(searches)) {
			s := searches[path]
			for each := range table.Lists {
				if !inside(table, each, s.list) {
					continue
				}
				for _, value := range slices.Sorted(maps.Keys(s.values)) {
					for _, asks := range []string{"data." + path, "contains." + path} {
						want := value
						if strings.HasPrefix(asks, "contains.") {
							want = partOf(value)
						}
						for _, op := range []string{"=", "!="} {
							for _, namespace := range []string{"", teamA} {
								if selectors++; selectors%stride != 0 {
									continue
								}
								eachTerm := ""
								if each > 0 {
									eachTerm = "each=" + table.Lists[each].Path
								}
								selector := join("type="+evidenceType, eachTerm, asks+op+fields.EscapeValue(want),
									term("resource.namespace", namespace))
								got, _, err := listed(t, st, selector, 0, "")
								require.NoError(t, err, selector)
								expected, err := walk(records, beats, selector, now)
								require.NoError(t, err, selector)
								requireSameRows(t, expected, got, selector)
								seen += len(got.Items)
								asked++
							}
						}
					}
				}
			}
		}
	}
	require.Greater(t, asked*stride, 1000)
	require.Greater(t, seen*stride, 1000)

	vulnerabilities := "type=" + sdkevidence.TypeVulnerablePackages + ",each=vulnerabilities,data.vulnerabilities."
	cvesOf := func(selector string) []any {
		list := rowsOf(t, st, selector)
		out := make([]any, 0, len(list.Items))
		for _, row := range list.Items {
			out = append(out, at(dataOf(t, row), "vulnerabilities", "vulnerabilityID"))
		}
		return out
	}
	// true and 944 find a boolean and a number, and an empty value what has none.
	require.Equal(t, []any{exploited}, cvesOf(vulnerabilities+"knownExploited=true"))
	require.Equal(t, []any{exploited}, cvesOf(vulnerabilities+"epssPermille=944"))
	require.Equal(t, []any{notExploited}, cvesOf(vulnerabilities+"epssPermille="))
	require.Equal(t, []any{notExploited}, cvesOf(vulnerabilities+"epssPermille!=944"))

	packagesOf := func(selector string) []any {
		list := rowsOf(t, st, "type="+sdkevidence.TypeSBOM+",each=packages,"+selector)
		out := make([]any, 0, len(list.Items))
		for _, row := range list.Items {
			out = append(out, at(dataOf(t, row), "packages", "name"))
		}
		return out
	}
	// A package of two platforms is found by either, and != of one doesn't find it.
	require.Contains(t, packagesOf("data.packages.platforms="+amd64), twoPlatform)
	require.Equal(t, []any{twoPlatform, noVersion}, packagesOf("data.packages.platforms="+arm64))
	require.Equal(t, []any{noVersion}, packagesOf("data.packages.platforms!="+amd64))
	// != finds a package without a version.
	require.Equal(t, []any{twoPlatform, noVersion}, packagesOf("data.packages.version!="+log4jVersion))

	// A map's key holds dots and a slash.
	list := rowsOf(t, st, "type="+sdkevidence.TypePresence+
		",each=workloads,data.workloads.namespaceLabels.app.kubernetes.io/name="+shop)
	require.Len(t, list.Items, 1)
	require.Equal(t, shop, at(dataOf(t, list.Items[0]), "workloads", "name"))
	require.Equal(t, teamA, at(dataOf(t, list.Items[0]), "workloads", "namespace"))
	require.Equal(t, clusterA, ptr.Deref(list.Items[0].Cluster, ""))
}

func TestValuesArentReadAsAnythingElse(t *testing.T) {
	values := []string{apostrophe, quoted, `a%b`, underscored, backslashed, commaed, equated, "a\nb", "ab", "aXb",
		`a\\b`, `a''b`, `a<b`, `a>b`, `a&b`}
	items := make([]any, 0, len(values))
	for _, v := range values {
		items = append(items, map[string]any{"id": v, tagsField: []string{v}, attrsField: map[string]string{"k": v, v: "x"},
			labelsField: []any{map[string]string{keyField: "k", valueField: v}, map[string]string{keyField: v, valueField: "x"}}})
	}
	records, beats := titled(t, time.Now(), map[string][]any{aa11: items})
	_, st := served(t, records, beats, nil)
	for _, v := range values {
		escaped := fields.EscapeValue(v)
		for _, path := range []string{"id", tagsField, attrPath, labelPath} {
			require.Equal(t, []any{v}, idsOf(t, st, "data.items."+path+"="+escaped), "%s=%q", path, v)
			require.Len(t, idsOf(t, st, "data.items."+path+"!="+escaped), len(values)-1, "%s!=%q", path, v)
		}
	}
	// A key holds them too, where a selector can write it: a comma or an equals sign can't be in its key.
	for _, v := range []string{apostrophe, quoted, `a%b`, underscored, "a\nb", "ab", "aXb"} {
		for _, path := range []string{"attrs.", "labels."} {
			require.Equal(t, []any{v}, idsOf(t, st, "data.items."+path+v+"=x"), "%s%q", path, v)
		}
	}

	// A value is found by its JSON meaning: a number by any way of writing it, a boolean by true or false, and neither
	// by the other, though SQLite holds a boolean as 1 or 0.
	typed := map[string]any{"n1": 1, "n0": 0, "s1": "1", "b-true": true, "b-false": false, "s-true": yes}
	items = items[:0]
	for _, id := range slices.Sorted(maps.Keys(typed)) {
		items = append(items, map[string]any{"id": id, countField: typed[id], tagsField: []any{typed[id]},
			attrsField: map[string]any{"k": typed[id]}, labelsField: []any{map[string]any{keyField: "k", valueField: typed[id]}}})
	}
	records, beats = titled(t, time.Now(), map[string][]any{aa11: items})
	_, st = served(t, records, beats, nil)
	for value, ids := range map[string][]any{"1": {"n1", "s1"}, "1.0": {"n1"}, "1e0": {"n1"}, "0": {"n0"},
		yes: {"b-true", "s-true"}, "false": {"b-false"}, "": {}} {
		for _, path := range []string{countField, tagsField, attrPath, labelPath} {
			got := idsOf(t, st, "data.items."+path+"="+value)
			if len(ids) == 0 {
				require.Empty(t, got, "%s=%s", path, value)
				continue
			}
			require.ElementsMatch(t, ids, got, "%s=%s", path, value)
		}
	}
}

// A part is taken as it is written: no character in it is a pattern or ends a term.
func TestAPartIsFoundAsItIsWritten(t *testing.T) {
	ids := []any{"100%", underscored, "a*b", backslashed, quoted, commaed, equated, apostrophe, libstdcpp, mixedCase,
		"ÄRGER", spaced}
	items := make([]any, 0, len(ids))
	for _, v := range ids {
		items = append(items, map[string]any{"id": v, tagsField: []any{v}, attrsField: map[string]any{"k": v},
			labelsField: []any{map[string]any{keyField: "k", valueField: v}}})
	}
	records, beats := titled(t, time.Now(), map[string][]any{aa11: items})
	_, st := served(t, records, beats, nil)
	for part, found := range map[string][]any{
		"%": {"100%"}, "_": {underscored}, "*": {"a*b"}, `\`: {backslashed}, `"`: {quoted}, ",": {commaed},
		"=": {equated}, "'": {apostrophe},
		"C++": {libstdcpp}, " ": {spaced}, "LOG4J": {mixedCase}, "log4j-c": {mixedCase},
		"Ärger": {"ÄRGER"}, "ärger": {}, // the letters a to z alone match in either case
	} {
		for _, path := range []string{"id", tagsField, attrPath, labelPath} {
			term := "contains.items." + path
			require.ElementsMatch(t, found, idsOf(t, st, term+"="+fields.EscapeValue(part)), "%s=%q", path, part)
			require.Len(t, idsOf(t, st, term+"!="+fields.EscapeValue(part)), len(ids)-len(found), "%s!=%q", path, part)
		}
	}
	// Two parts of one field narrow together.
	two := "contains.items.id=LOG4J,contains.items.id="
	require.Equal(t, []any{mixedCase}, idsOf(t, st, two+"core"))
	require.Empty(t, idsOf(t, st, two+"api"))
	// Of items whose count is 944, 9.8 and true, the part 94 finds the first, .8 the second and RU the third.
	records, beats = titled(t, time.Now(), map[string][]any{aa11: {map[string]any{"id": "n", countField: 944},
		map[string]any{"id": "r", countField: 9.8}, map[string]any{"id": "b", countField: true}}})
	_, st = served(t, records, beats, nil)
	for part, id := range map[string]string{"94": "n", ".8": "r", "RU": "b"} {
		require.Equal(t, []any{id}, idsOf(t, st, "contains.items.count="+part), part)
	}
}

// Grafana puts what somebody types into the dropdown's selector as it is. Whatever part of a name that is, the hub
// finds the name or refuses the selector, so that the dropdown never says that no name holds it.
func TestWhatSomebodyTypesIsFoundOrRefused(t *testing.T) {
	names := []string{libstdcpp, "com,ma", "equ=al", "a!=b", `back\slash`, `quote"d`, spaced, "per%cent",
		"@scope/pkg", "ünicode"}
	items := make([]any, 0, len(names))
	for _, n := range names {
		items = append(items, map[string]any{"id": n})
	}
	records, beats := fixture(t, time.Now())
	more, beat := titled(t, time.Now(), map[string][]any{aa11: items})
	_, st := served(t, append(records, more...), append(beats, beat...), nil)
	refused := 0
	for _, name := range names {
		typed := []rune(name)
		for i := range typed {
			for j := i + 1; j <= len(typed); j++ {
				terms := "contains.items.id=" + string(typed[i:j]) + ",resource.cluster!="
				if _, err := fields.ParseSelector(terms); err != nil {
					refused++ // the server answers it 400 before it reaches the rows
					continue
				}
				require.Contains(t, idsOf(t, st, terms), name, "typed %q", string(typed[i:j]))
			}
		}
	}
	require.NotZero(t, refused)
	require.Contains(t, idsOf(t, st, "contains.items.id=c++,resource.cluster!="), libstdcpp)
}

// What isn't a plain value holds no part, and leaves its entry to !=.
func TestAPartIsOfAPlainValue(t *testing.T) {
	const needle = "needle"
	nested := map[string]any{"x": needle}
	records, beats := titled(t, time.Now(), map[string][]any{aa11: {
		map[string]any{"id": "nested", tagsField: []any{"a", nested}, attrsField: map[string]any{"k": nested},
			labelsField: []any{map[string]any{keyField: "k", valueField: nested}}},
		map[string]any{"id": "nil", tagsField: []any{nil}, attrsField: map[string]any{"k": nil},
			labelsField: []any{map[string]any{keyField: "k", valueField: nil}}},
		map[string]any{"id": "plain", tagsField: []any{needle}, attrsField: map[string]any{"k": needle},
			labelsField: []any{map[string]any{keyField: "k", valueField: needle}}},
	}})
	_, st := served(t, records, beats, nil)
	for _, path := range []string{tagsField, attrPath, labelPath} {
		require.Equal(t, []any{"plain"}, idsOf(t, st, "contains.items."+path+"="+needle), path)
		require.ElementsMatch(t, []any{"nested", "nil"}, idsOf(t, st, "contains.items."+path+"!="+needle), path)
	}
}

// A dashboard whose box is empty shows everything, and a misspelt field still says so.
func TestAnEmptyPartNarrowsNothing(t *testing.T) {
	records, beats := fixture(t, time.Now())
	_, st := served(t, records, beats, nil)
	packages := "type=" + sdkevidence.TypeSBOM + ",each=packages"
	missing := "type=" + sdkevidence.TypeExposure + ",state=Missing"
	for _, op := range []string{"=", "!="} {
		require.Equal(t, rowsOf(t, st, packages), rowsOf(t, st, packages+",contains.packages.name"+op))
		require.Equal(t, rowsOf(t, st, missing), rowsOf(t, st, missing+",contains.internalReach"+op))
		_, _, err := listed(t, st, packages+",contains.packages.nam"+op, 0, "")
		require.True(t, apierrors.IsBadRequest(err), "a misspelt field: %v", err)
	}
	require.NotEmpty(t, rowsOf(t, st, missing).Items)
	require.Len(t, rowsOf(t, st, "type="+sdkevidence.TypeExposure+",contains.internalReach=names").Items, 1)
}

func TestASearchReturnsHitsAlone(t *testing.T) {
	records, beats := searched(t, time.Now())
	_, st := served(t, records, beats, nil)
	exposure := "type=" + sdkevidence.TypeExposure
	// cluster-a's Deployment team-b/cart is a missing subject of exposure, and has no entry.
	require.True(t, slices.ContainsFunc(rowsOf(t, st, exposure).Items, func(row fleetv1beta1.EvidenceRow) bool {
		return *row.State == fleetv1beta1.EvidenceMissing
	}))
	for _, search := range []string{"each=widenedBy", "each=widenedBy,data.widenedBy.kind=NetworkPolicy",
		"data.internalReach!=Nowhere", "data.internalReach=", "contains.internalReach=names"} {
		for _, state := range []string{"", "state=Current", "state!=Current", "state!=Missing", "state=Stale"} {
			selector := join(exposure, search, state)
			list := rowsOf(t, st, selector)
			for _, row := range list.Items {
				require.NotEqual(t, fleetv1beta1.EvidenceMissing, *row.State, selector)
			}
			require.NotNil(t, list.Summary.Missing, selector)
			require.Positive(t, *list.Summary.Missing, selector)
		}
		_, _, err := listed(t, st, join(exposure, search, "state=Missing"), 0, "")
		require.True(t, apierrors.IsBadRequest(err), "%v", err)
		require.ErrorContains(t, err, "state=Missing")
		require.ErrorContains(t, err, "without by, each, data.<path> and contains.<path>")
	}
	// Pages of a search add up to the whole, also where records that don't match end a page early: ee55's presence
	// alone has no repositories.
	for _, search := range []string{"data.repositories=", "data.repositories=artifacts.example/team-a/app",
		"contains.repositories=TEAM-A"} {
		selector := "type=" + sdkevidence.TypePresence + "," + search
		whole := names(rowsOf(t, st, selector))
		require.NotEmpty(t, whole)
		for _, limit := range []int64{1, 2} {
			require.Equal(t, whole, pagesOf(t, st, selector, limit, nil), limit)
		}
	}
	for _, search := range []string{"data.packages.name=" + noVersion,
		"contains.packages.name=LOG4J,resource.cluster!="} {
		selector := "type=" + sdkevidence.TypeSBOM + ",each=packages," + search
		whole := names(rowsOf(t, st, selector))
		require.NotEmpty(t, whole, search)
		require.Equal(t, whole, pagesOf(t, st, selector, 1, nil), search)
	}
}

func TestAFieldThatDoesntExist(t *testing.T) {
	records, beats := searched(t, time.Now())
	_, st := served(t, records, beats, nil)
	sbom := "type=" + sdkevidence.TypeSBOM
	_, _, err := listed(t, st, sbom+",each=packages,data.packages.nam=x", 0, "")
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
	for _, there := range []string{"packages.name", "packages.version", "platforms.platform"} {
		require.ErrorContains(t, err, there)
	}
	_, _, err = listed(t, st, sbom+",data.packages.name=x", 0, "")
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
	require.ErrorContains(t, err, "each=packages")
	_, _, err = listed(t, st, sbom+",each=platforms,data.packages.name=x", 0, "")
	require.ErrorContains(t, err, "each=packages")
	_, _, err = listed(t, st, "type="+pullsType+",data.pulls=3", 0, "")
	require.True(t, apierrors.IsBadRequest(err), "%v", err)

	_, _, err = listed(t, st, sbom+",each=packages,contains.packages.nam=x", 0, "")
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
	require.ErrorContains(t, err, "packages.name")
	_, _, err = listed(t, st, sbom+",contains.packages.name=x", 0, "")
	require.ErrorContains(t, err, "each=packages")
	_, _, err = listed(t, st, "type="+triageType+",each=cases,contains.cases.findingKey=x", 0, "")
	require.ErrorContains(t, err, "contains.cases.findingKey.<key>")
	missed, warned, err := listed(t, st, "type="+triageType+",each=cases,contains.cases.findingKey.nokey=x", 0, "")
	require.NoError(t, err)
	require.Empty(t, missed.Items)
	require.Contains(t, strings.Join(warned, "\n"), `"nokey"`)
	missed, warned, err = listed(t, st, "type="+triageType+
		",each=cases,by=cases.state,data.cases.findingKey.nokey=x", 0, "")
	require.NoError(t, err)
	require.Empty(t, missed.Items)
	require.Contains(t, strings.Join(warned, "\n"), `"nokey"`)

	cases := "type=" + triageType + ",each=cases,data.cases."
	_, _, err = listed(t, st, cases+"findingKey=x", 0, "")
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
	require.ErrorContains(t, err, "data.cases.findingKey.<key>")
	// A map's key that no row has gives an empty list, and says so.
	list, w, err := listed(t, st, cases+"findingKey.nokey=x", 0, "")
	require.NoError(t, err)
	require.Empty(t, list.Items)
	require.Len(t, w, 2, "the key, and the subjects that the search can't speak for")
	require.Contains(t, w[0], `"nokey"`)
	require.Contains(t, w[0], "cases.findingKey")
	// One that a row has doesn't, though it holds a dot.
	list, w, err = listed(t, st, cases+"properties.triage.state=AwaitingVerdict", 0, "")
	require.NoError(t, err)
	require.Len(t, list.Items, 1)
	require.NotContains(t, strings.Join(w, "\n"), "has the key")
	list, w, err = listed(t, st, cases+"findingKey.cve=CVE-0000-0000", 0, "")
	require.NoError(t, err)
	require.Empty(t, list.Items)
	require.NotContains(t, strings.Join(w, "\n"), "has the key")
}

func TestAWithheldFieldCantBeSearched(t *testing.T) {
	records, beats := fixture(t, time.Now())
	presence := sdkevidence.TypePresence
	selector := "type=" + presence + ",each=workloads,data.workloads.namespaceLabels.app.kubernetes.io/name=" + shop
	_, st := served(t, records, beats, allowingRights(presence))
	_, _, err := listed(t, st, selector, 0, "")
	require.True(t, apierrors.IsForbidden(err), "%v", err)
	require.ErrorContains(t, err, "get on evidencerows/withheld")
	// What there is to search names no withheld field.
	_, _, err = listed(t, st, "type="+presence+",each=workloads,data.workloads.nam=x", 0, "")
	require.True(t, apierrors.IsBadRequest(err), "%v", err)
	require.ErrorContains(t, err, "workloads.name")
	require.NotContains(t, err.Error(), "labels")
	part := strings.Replace(selector, "data.", "contains.", 1)
	_, _, err = listed(t, st, part, 0, "")
	require.True(t, apierrors.IsForbidden(err), "%v", err)
	// An empty part is dropped only after its field was read.
	_, _, err = listed(t, st, strings.TrimSuffix(part, shop), 0, "")
	require.True(t, apierrors.IsForbidden(err), "%v", err)

	_, st = served(t, records, beats, allowingRights(presence, presence+"/withheld"))
	require.Len(t, rowsOf(t, st, selector).Items, 1)
	require.Len(t, rowsOf(t, st, part).Items, 1)
}

// A search finds what records hold, so it says for how many subjects it can't speak: those without a record, and those
// whose record is only partly there. It says so once, on the first page.
func TestASearchSaysWhatItCantSpeakFor(t *testing.T) {
	now := time.Now()
	records, beats := fixture(t, now)
	// A sixth image, whose SBOM covers half of it, besides the fixture's: 2 missing, and 2 partial.
	_, st := served(t, append(records, sbomOf(t, ff66, 50)), beats, nil)
	const search = "type=" + sdkevidence.TypeSBOM + ",each=packages,data.packages.name=" + log4jCore
	list, w, err := listed(t, st, search, 1, "")
	require.NoError(t, err)
	require.Equal(t, warnings{"this search can't speak for all 6 Images: 2 have no such record (state=Missing lists " +
		"them), 2 are covered only in part (state=Partial)"}, w)
	require.NotEmpty(t, list.Continue)

	_, w, err = listed(t, st, search, 1, list.Continue)
	require.NoError(t, err)
	require.Empty(t, w, "a later page says nothing more")

	_, w, err = listed(t, st, "type="+sdkevidence.TypeSBOM+",each=packages,contains.packages.name=LOG4J", 0, "")
	require.NoError(t, err)
	require.Len(t, w, 1, "a search by a part says it too")

	list, counted, err := listed(t, st, byPackage+",data.packages.name="+log4jCore, 0, "")
	require.NoError(t, err)
	require.Equal(t, w, counted, "and so does a count")
	require.Equal(t, summary(2, 2, 0, ptr.To[int32](2)), list.Summary)

	// Without each or data the list is of records, which say what they are.
	_, w, err = listed(t, st, "type="+sdkevidence.TypeSBOM, 0, "")
	require.NoError(t, err)
	require.Empty(t, w)

	// Nothing is missing or partial where every subject is current.
	_, st = served(t, []fleetv1beta1.HubEvidence{sbomOf(t, aa11, 100)}, beats, nil)
	_, w, err = listed(t, st, search, 0, "")
	require.NoError(t, err)
	require.Empty(t, w)
}

// A text is searched as it is and not as JSON writes it, and what isn't a text by its value. A part may be longer than
// SQLite's own limit for LIKE, 50,000 bytes, hold a zero byte, where LIKE stops reading, or bytes that aren't UTF-8,
// which LIKE takes for others.
func TestAPartIsFoundHoweverTheTextIsWritten(t *testing.T) {
	long := strings.Repeat("x", 60_000)
	edge := long[:longestPattern-len(`"%%"`)] // its pattern is as long as LIKE is asked for
	require.Contains(t, oneHasPart("c", edge, &sqlArgs{}), "LIKE")
	require.NotContains(t, oneHasPart("c", edge+"x", &sqlArgs{}), "LIKE")
	items := append(writings(), map[string]any{"id": "power", labelField: json.RawMessage(`1e3`)},
		map[string]any{"id": "long", labelField: long})
	records, beats := titled(t, time.Now(), map[string][]any{aa11: items})
	_, st := served(t, records, beats, nil)
	// Each part by the ids of the items that hold it, "" for none.
	for ids, parts := range map[string][]string{
		"backslash letters": {"NB"}, "backslash": {`\`}, "quote": {`"`, `a"`, `"b`}, "signs": {"%", "_", "%b", "B_C"},
		"newline": {"\n"}, "separator": {"\u2028"}, "markup": {"<Y"}, yes: {"TRU"}, "number": {"12"}, "power": {"1000"},
		"umlaut": {"ÄH", "\xc3"}, "kelvin": {"\u212a"}, "zero": {"\x00", "a\x00"}, "replaced": {"\ufffd"},
		"last": {"\uffff"}, "space": {"\u00a0"}, "long": {edge, edge + "x", long[:50_001], long},
		"": {`b"`, "a_b", "u2028", "u0000", "u003c", "1e3", "äh", "k", "\"\x00", "b\x00", "\ufffe", "\xff", "o\xff",
			"\xa0", long + "x"},
	} {
		want := strings.Fields(ids)
		for _, part := range parts {
			term := "contains.items.label"
			require.ElementsMatch(t, want, idsOf(t, st, term+"="+fields.EscapeValue(part)), "%.20q", part)
			require.Len(t, idsOf(t, st, term+"!="+fields.EscapeValue(part)), len(items)-len(want), "%.20q", part)
		}
	}
}
