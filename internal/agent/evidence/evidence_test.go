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
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
)

const (
	vulnerablePackages = "ch.bedag.vexplain.vulnerable-packages.v1alpha1"
	vulnerabilityID    = "vulnerabilityID"
	packageID          = "packageID"
	everyLabels        = "/workloads/*/labels"
	everyDocument      = "/platforms/*/document"
	topDocument        = "/document"
)

var (
	findings = configv1alpha1.PlaybookFindings{
		Type: vulnerablePackages, Each: "vulnerabilities", Key: []string{vulnerabilityID, packageID},
	}
	image = fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	key   = map[string]string{vulnerabilityID: "CVE-2026-0001", packageID: "pkg:deb/debian/libbrotli1@1.0.9"}
)

// record returns a findings record of cluster with data.
func record(cluster, data string) evidence.Record {
	return evidence.Record{
		Name: "vp-" + cluster, Type: vulnerablePackages, Source: "scanner", Cluster: ptr.To(cluster), Subject: image,
		Time: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC), Data: json.RawMessage(data),
	}
}

const listed = `{"vulnerabilities": [
	{"vulnerabilityID": "CVE-2026-0002", "packageID": "pkg:deb/debian/libbrotli1@1.0.9", "knownExploited": true},
	{"vulnerabilityID": "CVE-2026-0001", "packageID": "pkg:deb/debian/zlib@1.3", "knownExploited": true},
	{"vulnerabilityID": "CVE-2026-0001", "packageID": "pkg:deb/debian/libbrotli1@1.0.9", "knownExploited": false, "score": 7}
]}`

func TestFindingReadsTheEntryWithTheKey(t *testing.T) {
	records := []evidence.Record{record("cluster-a", `{"vulnerabilities": []}`), record("cluster-b", listed)}

	entry, in := evidence.Finding(findings, records, key)
	require.Equal(t, map[string]any{
		vulnerabilityID: "CVE-2026-0001", packageID: "pkg:deb/debian/libbrotli1@1.0.9", "knownExploited": false,
		"score": int64(7),
	}, entry)
	require.Same(t, &records[1], in)

	entry, in = evidence.Finding(findings, records, map[string]string{vulnerabilityID: "CVE-2026-0003", packageID: "x"})
	require.Nil(t, entry)
	require.Nil(t, in)

	stale := record("cluster-b", listed)
	stale.StaleSince = ptr.To(time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC))
	entry, in = evidence.Finding(findings, []evidence.Record{record("cluster-a", `{"vulnerabilities": []}`), stale}, key)
	require.Nil(t, entry, "the only record with it is stale")
	require.Nil(t, in)
}

func TestWithholdRemovesMarkedFields(t *testing.T) {
	data := json.RawMessage(`{"workloads": [
		{"name": "shop", "labels": {"team": "team-a"}, "replicas": 3},
		{"name": "admin", "labels": {"team": "team-b"}}
	], "size": 12345678901234567}`)

	require.JSONEq(t, `{"workloads": [
		{"name": "shop", "replicas": 3},
		{"name": "admin", "labels": {"team": "team-b"}}
	], "size": 12345678901234567}`, string(evidence.Withhold(data, []string{"/workloads/0/labels"})))

	require.JSONEq(t, `{"workloads": [{"name": "shop", "replicas": 3}, {"name": "admin"}], "size": 12345678901234567}`,
		string(evidence.Withhold(data, []string{everyLabels})), "* stands for every element")
	require.JSONEq(t, `{"workloads": [{"name": "shop"}, {"name": "admin"}], "size": 12345678901234567}`,
		string(evidence.Withhold(data, []string{"/workloads/*/labels/*", everyLabels, "/workloads/0/replicas"})),
		"* stands for every member, and pointers apply one after the other")
	require.JSONEq(t, `{"workloads": [{"name": "shop", "replicas": 3}, {"name": "admin"}]}`,
		string(evidence.Withhold(data, []string{"/size", everyLabels})))

	for _, nothing := range []string{"/nope", "/workloads/7/labels", "/workloads/x", "/size/x"} {
		require.Equal(t, string(data), string(evidence.Withhold(data, []string{nothing})), nothing)
	}
	require.JSONEq(t, `{"a/b": 1}`, string(evidence.Withhold(json.RawMessage(`{"a/b": 1, "c~d": 2}`), []string{"/c~0d"})))
	require.JSONEq(t, `{"c~d": 2}`, string(evidence.Withhold(json.RawMessage(`{"a/b": 1, "c~d": 2}`), []string{"/a~1b"})))
}

func TestTheFakeServesItsRecordsAndTypes(t *testing.T) {
	var f evidence.Fake
	other := image
	other.Name = "sha256:bb22"
	b, a := record("cluster-b", listed), record("cluster-a", listed)
	f.Put(b)
	f.Put(a)
	f.Put(evidence.Record{Name: "other", Type: vulnerablePackages, Subject: other})
	f.Serve(vulnerablePackages, evidence.Type{Subjects: []schema.GroupKind{{Group: "vexplain.bedag.ch", Kind: "Image"}}})

	got, err := f.Records(t.Context(), vulnerablePackages, image)
	require.NoError(t, err)
	require.Equal(t, []evidence.Record{a, b}, got, "sorted by cluster")
	_, served, _ := f.Type(vulnerablePackages)
	require.True(t, served)
	_, served, _ = f.Type("ch.bedag.vexplain.sbom.v1alpha1")
	require.False(t, served)
}

// The Fake reads records as the Hub does: without the details of their type, and with the fields that the type
// withholds, which its callers withhold from what is left. Data that is no JSON stays whole. A key held twice outside
// the details stays, so what withholds data whole for it still does, and one inside a detail goes out with it, as does
// a key held twice whose every copy is a detail.
func TestTheFakeLeavesOutTheDetailsOfItsType(t *testing.T) {
	var f evidence.Fake
	withheld := []string{"/contact", "/team"}
	f.Serve(vulnerablePackages, evidence.Type{Withheld: withheld, Details: []string{"/blob", "/contact"}})
	const broken = `{"blob": `
	f.Put(record("cluster-a", `{"blob": "bulky", "contact": "team-a", "team": "team-a", "name": "web"}`))
	f.Put(record("cluster-b", `{"blob": "bulky", "team": "team-a", "team": "team-b"}`))
	f.Put(record("cluster-c", `{"blob": {"team": "team-a", "team": "team-b"}, "blob": "bulky", "name": "web"}`))
	f.Put(record("cluster-d", broken))

	got, err := f.Records(t.Context(), vulnerablePackages, image)
	require.NoError(t, err)
	require.Len(t, got, 4)
	require.JSONEq(t, `{"team": "team-a", "name": "web"}`, string(got[0].Data), "a field that both mark is left out")
	require.JSONEq(t, `{"name": "web"}`, string(evidence.Withhold(got[0].Data, withheld)))
	require.Equal(t, `{"team":"team-a","team":"team-b"}`, string(got[1].Data), "a key held twice outside the details")
	require.Nil(t, evidence.Withhold(got[1].Data, withheld), "is still withheld whole")
	require.JSONEq(t, `{"name": "web"}`, string(evidence.Withhold(got[2].Data, withheld)), "a key held twice in details")
	require.Equal(t, broken, string(got[3].Data), "data that is no JSON")
}

// A withheld field inside a detail goes out with the detail, and a detail inside a withheld field leaves the rest of
// that field to be withheld: neither shows what is withheld.
func TestDetailsAndWithheldFieldsInsideEachOther(t *testing.T) {
	var f evidence.Fake
	withheld := []string{"/blob/owner", "/labels"}
	f.Serve(vulnerablePackages, evidence.Type{Withheld: withheld, Details: []string{"/blob", "/labels/document"}})
	f.Put(record("cluster-a", `{"blob": {"owner": "team-a", "size": 1},
		"labels": {"team": "team-b", "document": "bulky"}, "name": "web"}`))

	got, err := f.Records(t.Context(), vulnerablePackages, image)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.JSONEq(t, `{"labels": {"team": "team-b"}, "name": "web"}`, string(got[0].Data))
	require.JSONEq(t, `{"name": "web"}`, string(evidence.Withhold(got[0].Data, withheld)))
}

// The details are left out in a copy that keeps every other value as its bytes. It gives what withholding them gives,
// up to the form of the JSON, for each shape of data and pointer below, and the data whole, byte for byte, where
// nothing is left out or withholding them would withhold all of it.
func TestLeavingOutTheDetailsGivesWhatWithholdingThemGives(t *testing.T) {
	for name, c := range map[string]struct {
		data    string
		details []string
	}{
		"every element of an array": {`{"platforms": [{"platform": "a", "document": {"x": [1, 2]}}, {"platform": "b"}, 3]}`,
			[]string{everyDocument}},
		"every member of an object": {`{"byPlatform": {"a": {"document": 1, "digest": "x"}, "b": {"digest": "y"}}}`,
			[]string{"/byPlatform/*/document"}},
		"every element":           {`{"list": [1, {"a": 2}], "n": 1}`, []string{"/list/*"}},
		"every member":            {`{"map": {"a": 1, "b": [2]}, "n": 1}`, []string{"/map/*"}},
		"every member of the top": {`{"a": 1, "b": {"c": 2}}`, []string{"/*"}},
		"an array at the top":     {`[{"document": 1, "platform": "a"}, {}]`, []string{"/*/document"}},
		"a missing member": {`{"platforms": [{"platform": "a", "document": 1}]}`,
			[]string{"/nope/x", everyDocument}},
		"a scalar for an object": {`{"platforms": "none", "list": [1, "x", null, true, {"document": 2}]}`,
			[]string{everyDocument, "/list/*/document"}},
		"a scalar at the top": {`"text"`, []string{topDocument}},
		"an element by its index": {`{"platforms": [{"document": 1}, {"document": 2, "platform": "b"}]}`,
			[]string{"/platforms/1/document", "/platforms/7/document"}},
		"a member named as an index": {`{"labels": {"0": "a", "1": "b"}}`, []string{"/labels/0"}},
		"escaped keys":               {`{"a/b": 1, "c~d": 2, "e": 3}`, []string{"/a~1b", "/c~0d"}},
		"arrays in arrays":           {`{"m": [[{"x": 1, "y": 2}], [], [3]]}`, []string{"/m/*/*/x"}},
		"pointers into what one leaves out": {`{"a": [{"x": 1}], "b": {"c": 2, "d": 3}}`,
			[]string{"/a", "/a/0", "/b/c", "/b/c/x"}},
		"spaces, escapes and numbers": {"{ \"s\" : \"<a href=\\\"x\\\">\\u00e9</a>\" ,\n\t\"document\" : [ 1 ] , " +
			"\"n\" : -1.5e3 , \"i\" : 12345678901234567890 , \"b\": [ true , false , null ] }", []string{topDocument}},
		"nothing to leave out": {"{\"platforms\": [ {\"platform\": \"a\"} ], \"n\": 1.0}",
			[]string{everyDocument}},
		"an element":                     {`{"platforms": [{"document": 1}], "n": 1}`, []string{"/n", "/platforms/0"}},
		"the element past the last":      {`{"platforms": [], "n": 1}`, []string{"/n", "/platforms/-"}},
		"no JSON":                        {`{"document": 1, "n": `, []string{topDocument}},
		"more than one value":            {`{"document": 1} {"document": 2}`, []string{topDocument}},
		"a pointer that doesn't parse":   {`{"document": 1}`, []string{topDocument, "/a~2"}},
		"a pointer to the whole of data": {`{"document": 1}`, []string{topDocument, ""}},
	} {
		var f evidence.Fake
		f.Serve(vulnerablePackages, evidence.Type{Details: c.details})
		f.Put(record("cluster-a", c.data))
		got, err := f.Records(t.Context(), vulnerablePackages, image)
		require.NoError(t, err)
		require.Len(t, got, 1)

		want := evidence.Withhold(json.RawMessage(c.data), c.details)
		if want == nil || string(want) == c.data {
			require.Equal(t, c.data, string(got[0].Data), name)
			continue
		}
		require.True(t, json.Valid(got[0].Data), name)
		require.JSONEq(t, string(want), string(got[0].Data), name)
	}
}

// The details are left out in a copy that decodes only what leads to them, so reading a record with large details
// takes less memory than the record, where decoding it whole would take several times its size.
func TestLeavingOutLargeDetailsTakesLessThanTheRecord(t *testing.T) {
	document := `{"format": "syft-json", "content": {"artifacts": [` + strings.Repeat(
		`{"name": "libbrotli1", "version": "1.0.9-2+deb12u2", "purl": "pkg:deb/debian/libbrotli1@1.0.9-2+deb12u2"},`,
		4000) + `{}]}}`
	platforms, without := make([]string, 0, 8), make([]string, 0, 8)
	for i := range 8 {
		platforms = append(platforms, fmt.Sprintf(`{"platform": "linux/arch%d", "document": %s}`, i, document))
		without = append(without, fmt.Sprintf(`{"platform": "linux/arch%d"}`, i))
	}
	data := `{"packages": [{"name": "libbrotli1"}], "platforms": [` + strings.Join(platforms, ", ") + `]}`
	var f evidence.Fake
	f.Serve(vulnerablePackages, evidence.Type{Details: []string{everyDocument}})
	f.Put(record("cluster-a", data))

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := f.Records(t.Context(), vulnerablePackages, image)
	runtime.ReadMemStats(&after)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.JSONEq(t, `{"packages": [{"name": "libbrotli1"}], "platforms": [`+strings.Join(without, ", ")+`]}`,
		string(got[0].Data))
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(len(data)), "allocated for a record of %d bytes",
		len(data))
}

// What a pointer names can't be told when it doesn't parse, nor when it names an element of an array, whose removal
// would shift the elements after it: either withholds the whole data.
func TestAPointerThatNamesNothingSureWithholdsAll(t *testing.T) {
	data := json.RawMessage(`{"workloads": [{"name": "shop", "labels": {"0": "team-a"}}], "a~b": 1}`)
	for _, unparsed := range []string{"nope", "/a~2b", "/a~", "/workloads/0/labels/~"} {
		require.Nil(t, evidence.Withhold(data, []string{unparsed}), "a pointer that doesn't parse: %s", unparsed)
	}
	for _, element := range []string{"/workloads/0", "/workloads/7", "/workloads/-"} {
		require.Nil(t, evidence.Withhold(data, []string{everyLabels, element}), "a pointer to an element: %s", element)
	}
	require.JSONEq(t, `{"workloads": [{"name": "shop", "labels": {}}], "a~b": 1}`,
		string(evidence.Withhold(data, []string{"/workloads/0/labels/0"})), "a member named 0 is no element")
}

// A decoder keeps one of two values of a key, so data that holds a key twice in an object is withheld whole, whether the
// key is at a withheld pointer or elsewhere.
func TestDataThatHoldsAKeyTwiceIsWithheldWhole(t *testing.T) {
	for name, data := range map[string]string{
		"at a withheld pointer": `{"workloads": [{"name": "shop", "labels": {"team": "team-a"}, "labels": {}}]}`,
		"elsewhere":             `{"workloads": [{"name": "shop", "name": "admin"}], "size": 1}`,
		"in a removed member":   `{"workloads": [{"labels": {"team": "team-a", "team": "team-b"}}]}`,
	} {
		require.Nil(t, evidence.Withhold(json.RawMessage(data), []string{everyLabels}), name)
	}
}
