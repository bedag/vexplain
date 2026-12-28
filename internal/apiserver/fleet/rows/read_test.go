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
	"errors"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/evidenceschema"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

// tablesOf returns the table of each type that the heartbeats declare with a schema.
func tablesOf(t *testing.T, beats []fleetv1alpha1.CollectorHeartbeat) map[string]evidenceschema.Table {
	t.Helper()
	out := map[string]evidenceschema.Table{}
	for _, b := range beats {
		for _, p := range b.Declaration.Produces {
			if p.Schema == nil {
				continue
			}
			raw := []byte(*p.Schema)
			tb, err := evidenceschema.TableOf([][]byte{raw}, evidenceschema.MarksOf(p.Type, raw))
			require.NoError(t, err, p.Type)
			out[p.Type] = tb
		}
	}
	return out
}

// tableOf returns the table of one schema.
func tableOf(t *testing.T, schema string) evidenceschema.Table {
	t.Helper()
	tb, err := evidenceschema.TableOf([][]byte{[]byte(schema)}, evidenceschema.MarksIn([]byte(schema)))
	require.NoError(t, err)
	return tb
}

// read returns the rows of data in the order that readRows hands them over.
func read(t *testing.T, data io.Reader, tb evidenceschema.Table) []row {
	t.Helper()
	var out []row
	require.NoError(t, readRows(data, tb, func(r row) error {
		out = append(out, r)
		return nil
	}))
	return out
}

// cell returns r's value of the field at path.
func cell(t *testing.T, tb evidenceschema.Table, r row, path string) string {
	t.Helper()
	i := slices.IndexFunc(tb.Lists[r.list].Fields, func(f evidenceschema.Field) bool { return f.Path == path })
	require.GreaterOrEqual(t, i, 0, path)
	return r.cells[i]
}

// ofList returns the rows of the list at path, in their order.
func ofList(tb evidenceschema.Table, rows []row, path string) []row {
	var out []row
	for _, r := range rows {
		if tb.Lists[r.list].Path == path {
			out = append(out, r)
		}
	}
	return out
}

// requireWhole checks what holds for the rows of every record: the record's own row comes last, each list's entries
// are numbered from 0 through the whole record, each entry comes before the row that it lies in, and each row counts
// the entries of its own lists.
func requireWhole(t *testing.T, tb evidenceschema.Table, rows []row) {
	t.Helper()
	require.NotEmpty(t, rows)
	require.Equal(t, row{list: 0, number: 0, within: -1}, row{list: rows[len(rows)-1].list,
		number: rows[len(rows)-1].number, within: rows[len(rows)-1].within})
	next := make([]int, len(tb.Lists))
	for i, r := range rows {
		require.Len(t, r.cells, len(tb.Lists[r.list].Fields))
		if r.list == 0 {
			continue
		}
		require.Equal(t, next[r.list], r.number, tb.Lists[r.list].Path)
		next[r.list]++
		up := tb.Lists[r.list].Within
		require.True(t, slices.ContainsFunc(rows[i+1:], func(p row) bool { return p.list == up && p.number == r.within }),
			"the row that %s %d lies in comes after it", tb.Lists[r.list].Path, r.number)
	}
	for _, r := range rows {
		var want []int
		for k, l := range tb.Lists {
			if l.Within == r.list {
				want = append(want, len(slices.DeleteFunc(slices.Clone(rows), func(c row) bool {
					return c.list != k || c.within != r.number
				})))
			}
		}
		require.Equal(t, want, append([]int(nil), r.counts...), tb.Lists[r.list].Path)
	}
}

func TestTheRowsOfARecord(t *testing.T) {
	all, beats := fixture(t, time.Now())
	tables := tablesOf(t, beats)
	seen := map[string]bool{}
	for _, e := range all {
		tb, ok := tables[e.Type]
		if !ok {
			continue
		}
		data, err := records.Open(e.Data, e.BinaryData, string(ptr.Deref(e.DataContentEncoding, "")))
		require.NoError(t, err)
		rows := read(t, data, tb)
		requireWhole(t, tb, rows)
		seen[e.Type] = true

		switch {
		case e.Type == sdkevidence.TypePresence && ptr.Deref(e.Cluster, "") == clusterA && e.Subject.Name == aa11:
			pods := ofList(tb, rows, "workloads.pods")
			var got []string
			for _, c := range ofList(tb, rows, "workloads.pods.containers") {
				pod := pods[slices.IndexFunc(pods, func(p row) bool { return p.number == c.within })]
				got = append(got, cell(t, tb, pod, "workloads.pods.name")+"/"+cell(t, tb, c, "workloads.pods.containers.name"))
				require.Len(t, got, c.number+1, "the containers are numbered through the record")
			}
			require.Equal(t, []string{`"shop-team-a"/"app"`, `"shop-team-a"/"proxy"`, `"shop-team-b"/"app"`,
				`"shop-team-b"/"proxy"`}, got)
			workloads := ofList(tb, rows, "workloads")
			require.Equal(t, `[{"key":"team","value":"payments"},{"key":"tier","value":"web"}]`,
				cell(t, tb, workloads[0], "workloads.labels"))
			require.Empty(t, cell(t, tb, workloads[1], "workloads.labels"))
		case e.Type == sdkevidence.TypeVulnerablePackages:
			vulns := ofList(tb, rows, "vulnerabilities")
			require.Len(t, vulns, 2)
			require.Equal(t, `944`, cell(t, tb, vulns[0], "vulnerabilities.epssPermille"))
			require.Equal(t, `true`, cell(t, tb, vulns[0], "vulnerabilities.knownExploited"))
			require.Equal(t, `["2.15.0"]`, cell(t, tb, vulns[0], "vulnerabilities.fixedVersions"))
			require.Equal(t, []int{2}, vulns[0].counts)
			require.Equal(t, []int{0}, vulns[1].counts)
			require.Equal(t, []int{2}, rows[len(rows)-1].counts)
		}
	}
	require.Len(t, seen, 7, "a record of every type that ships: %v", seen)
}

func TestTheOrderOfKeysDoesntMatter(t *testing.T) {
	raw, ok := sdkevidence.Schema(sdkevidence.TypePresence)
	require.True(t, ok)
	tb := tableOf(t, string(raw))
	namesFirst := `{"digestKind":"RepoDigest","workloads":[{"apiGroup":"apps","kind":"Deployment","namespace":"team-a",
		"name":"shop","uid":"u-shop","pods":[
			{"name":"shop-0","containers":[{"name":"app","kind":"Container"},{"name":"proxy","kind":"Sidecar"}]},
			{"name":"shop-1","containers":[{"name":"app","kind":"Container"}]}]}]}`
	listsFirst := `{"workloads":[{"pods":[
			{"containers":[{"kind":"Container","name":"app"},{"kind":"Sidecar","name":"proxy"}],"name":"shop-0"},
			{"containers":[{"kind":"Container","name":"app"}],"name":"shop-1"}],
		"uid":"u-shop","name":"shop","namespace":"team-a","kind":"Deployment","apiGroup":"apps"}],"digestKind":"RepoDigest"}`
	rows := read(t, strings.NewReader(namesFirst), tb)
	requireWhole(t, tb, rows)
	require.Equal(t, rows, read(t, strings.NewReader(listsFirst), tb))
	containers := ofList(tb, rows, "workloads.pods.containers")
	require.Equal(t, []int{0, 0, 1}, []int{containers[0].within, containers[1].within, containers[2].within})
}

func TestWhatTheSchemaDoesntNameIsLeftOut(t *testing.T) {
	tb := tableOf(t, `{"type":"object","properties":{"name":{"type":"string"},
		"items":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},
			"at":{"type":"object","properties":{"x":{"type":"string"}}}}}}}}`)
	// The entry's name and items, and the record's id, are fields elsewhere; extra and y are nowhere.
	rows := read(t, strings.NewReader(`{"extra":{"deep":[1,{"name":"no"},[2]]},"id":"not the record's","name":"a",
		"items":[{"name":"not the entry's","items":[{"id":"nested"}],"id":"1","at":{"x":"in","y":"out"}}]}`), tb)
	require.Equal(t, []row{
		{list: 1, number: 0, within: 0, cells: []string{`"1"`, `"in"`}, counts: []int{}},
		{list: 0, number: 0, within: -1, cells: []string{`"a"`}, counts: []int{1}},
	}, rows)
}

func TestOneTextHasOneSpelling(t *testing.T) {
	tb := tableOf(t, `{"type":"object","properties":{"a":{"type":"string"},"n":{"type":"number"}}}`)
	for want, spellings := range map[string][]string{`"a&b"`: {`"a&b"`, `"a\u0026b"`}, `"a/b"`: {`"a/b"`, `"a\/b"`},
		`"é"`: {`"é"`, `"\u00e9"`}, `"a\"b"`: {`"a\"b"`, `"a\u0022b"`}, `"\u2028"`: {"\"\u2028\"", `"\u2028"`},
		`"\u2029"`: {"\"\u2029\"", `"\u2029"`}, "\"a\ufffd\"": {"\"a\xff\"", "\"a\ufffd\"", `"a\ufffd"`}} {
		for _, s := range spellings {
			require.Equal(t, want, cell(t, tb, read(t, strings.NewReader(`{"a":`+s+`}`), tb)[0], "a"), s)
		}
	}
	for _, n := range []string{"12345678901234567890", "1.10"} { // as they are written: no digit gets lost
		require.Equal(t, n, cell(t, tb, read(t, strings.NewReader(`{"n":`+n+`}`), tb)[0], "n"))
	}
}

func TestDataThatCantBeRead(t *testing.T) {
	tb := tableOf(t, `{"type":"object","properties":{"name":{"type":"string"},
		"items":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"}}}}}}`)
	whole := `{"name":"a","items":[{"id":"1"},{"id":"2"}]}`
	none := func(row) error { return nil }
	for name, data := range map[string]string{
		"cut in half":                  whole[:len(whole)/2],
		"a list where a string is":     `{"name":["a"],"items":[]}`,
		"a string where a list is":     `{"items":"x"}`,
		"an entry that isn't object":   `{"items":["x"]}`,
		"no object":                    `[]`,
		"more after the record":        whole + `{}`,
		"a broken value in what's out": `{"other":[1,}],"name":"a"}`,
	} {
		err := readRows(strings.NewReader(data), tb, none)
		require.ErrorIs(t, err, errUnreadable, name)
	}

	// A record whose data is fine and whose rows can't be kept fails with the error of keeping them.
	full := errors.New("the file is full")
	err := readRows(strings.NewReader(whole), tb, func(row) error { return full })
	require.ErrorIs(t, err, full)
	require.NotErrorIs(t, err, errUnreadable)
}

// copies reads n times item, with a comma before each, without holding them.
type copies struct {
	item string
	n    int
	off  int
}

func (c *copies) Read(p []byte) (int, error) {
	written := 0
	for written < len(p) && c.n > 0 {
		k := copy(p[written:], c.item[c.off:])
		written, c.off = written+k, c.off+k
		if c.off == len(c.item) {
			c.off, c.n = 0, c.n-1
		}
	}
	if written == 0 {
		return 0, io.EOF
	}
	return written, nil
}

// jsonList reads as a JSON list of n items between head and tail.
func jsonList(head, item, tail string, n int) io.Reader {
	return io.MultiReader(strings.NewReader(head+item), &copies{item: "," + item, n: n - 1}, strings.NewReader(tail))
}

// heapNoting collects garbage every 8 MiB that it reads, and notes the most that the heap holds then.
type heapNoting struct {
	r          io.Reader
	read, next int64
	most       uint64
}

func (h *heapNoting) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if h.read += int64(n); h.read >= h.next {
		h.next += 8 << 20
		h.most = max(h.most, liveHeap())
	}
	return n, err
}

func liveHeap() uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

func TestALargeRecordTakesLittleMemory(t *testing.T) {
	if underRace {
		t.Skip("one goroutine streams 64 MiB, in which the race detector finds nothing; the run without it checks the heap")
	}
	raw, ok := sdkevidence.Schema(sdkevidence.TypeSBOM)
	require.True(t, ok)
	tb := tableOf(t, string(raw))
	pkg := `{"id":"pkg","name":"libexample","version":"1.2.3","type":"deb","platforms":["linux/amd64"]}`
	artifact := `{"id":"0123456789abcdef","name":"libexample","version":"1.2.3","type":"deb","locations":["/x"]}`
	packages, artifacts := (4<<20)/(len(pkg)+1), (60<<20)/(len(artifact)+1)
	// 60 MiB are the platform's document, which no row shows, as many small values.
	data := &heapNoting{r: io.MultiReader(
		jsonList(`{"packages":[`, pkg, `],`, packages),
		jsonList(`"platforms":[{"platform":"linux/amd64","coveragePercent":100,`+
			`"document":{"format":"syft-json","content":{"artifacts":[`, artifact, `]}}}]}`, artifacts))}

	before := liveHeap()
	counted := make([]int, len(tb.Lists))
	require.NoError(t, readRows(data, tb, func(r row) error {
		counted[r.list]++
		return nil
	}))
	require.Greater(t, data.read, int64(63<<20))
	require.Equal(t, []int{1, packages, 1, 0}, counted)
	grew := int64(data.most) - int64(before)
	t.Logf("read %d MiB, the heap grew by %d KiB at most", data.read>>20, grew>>10)
	require.Less(t, grew, int64(16<<20))
}
