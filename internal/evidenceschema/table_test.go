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

package evidenceschema_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/internal/evidenceschema"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

func tableOf(t *testing.T, schemas ...string) (evidenceschema.Table, error) {
	t.Helper()
	raw := make([][]byte, len(schemas))
	var marks evidenceschema.Marks
	for i, s := range schemas {
		raw[i] = []byte(s)
		marks = marks.Union(evidenceschema.MarksIn(raw[i]))
	}
	return evidenceschema.TableOf(raw, marks)
}

func listPaths(tb evidenceschema.Table) []string {
	out := make([]string, 0, len(tb.Lists))
	for _, l := range tb.Lists {
		out = append(out, l.Path)
	}
	return out
}

func fieldsOf(tb evidenceschema.Table, list string) map[string]evidenceschema.Field {
	out := map[string]evidenceschema.Field{}
	for _, l := range tb.Lists {
		if l.Path == list {
			for _, f := range l.Fields {
				out[f.Path] = f
			}
		}
	}
	return out
}

func TestTheBuiltInSchemasReadAsTables(t *testing.T) {
	const platforms = "platforms"
	for file, want := range map[string][]string{
		"../../sdk/evidence/schemas/ch.bedag.vexplain.presence.v1alpha1.json": {
			"", "workloads", "workloads.pods", "workloads.pods.containers"},
		"../../sdk/evidence/schemas/ch.bedag.vexplain.exposure.v1alpha1.json": {"", "external.entryPoints", "widenedBy"},
		"../../sdk/evidence/schemas/ch.bedag.vexplain.sbom.v1alpha1.json": {
			"", "packages", platforms, platforms + ".catalogerFailures"},
		"../../sdk/evidence/schemas/ch.bedag.vexplain.vulnerable-packages.v1alpha1.json": {
			"", "vulnerabilities", "vulnerabilities.cvss"},
		"../../collectors/config-secrets/internal/secrets/schema/ch.bedag.vexplain.config-secrets.v1alpha1.json": {
			"", "keys", "keys.readBy"},
		"../../collectors/scanner/internal/result/schema/ch.bedag.vexplain.scanner.image-contents.v1alpha1.json": {
			"", platforms, platforms + ".packages", platforms + ".libraries"},
		"../../collectors/triage/internal/server/schema/ch.bedag.vexplain.triage.v1alpha1.json": {"", "cases"},
	} {
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		tb, err := evidenceschema.TableOf([][]byte{raw}, evidenceschema.MarksIn(raw))
		require.NoError(t, err, file)
		require.Equal(t, want, listPaths(tb), file)
		for _, l := range tb.Lists[1:] {
			require.GreaterOrEqual(t, l.Within, 0)
		}
		for _, l := range tb.Lists {
			for _, f := range l.Fields {
				require.False(t, strings.HasPrefix(f.Path, "platforms.document"), f.Path)
			}
		}
		if strings.Contains(file, "sbom") {
			require.Equal(t, "SBOM", tb.Title)
			pk := fieldsOf(tb, "packages")
			for name, form := range map[string]evidenceschema.Form{"id": evidenceschema.One, "name": evidenceschema.One,
				"version": evidenceschema.One, "type": evidenceschema.One, "purl": evidenceschema.One,
				"cpes": evidenceschema.Many, "modularityLabel": evidenceschema.One, "platforms": evidenceschema.Many} {
				require.Equal(t, form, pk["packages."+name].Form, name)
			}
			require.Len(t, pk, 8)
		}
		if strings.Contains(file, "presence") {
			labels := fieldsOf(tb, "workloads")["workloads.labels"]
			require.Equal(t, evidenceschema.Pairs, labels.Form)
			require.True(t, labels.Withheld)
		}
	}
}

func TestTheFormsOfFields(t *testing.T) {
	for name, tc := range map[string]struct {
		field string
		form  evidenceschema.Form
	}{
		"string":        {`{"type":"string"}`, evidenceschema.One},
		"number":        {`{"type":"number"}`, evidenceschema.One},
		"boolean":       {`{"type":"boolean"}`, evidenceschema.One},
		"enum":          {`{"enum":["a","b"]}`, evidenceschema.One},
		"many":          {`{"type":"array","items":{"type":"string"}}`, evidenceschema.Many},
		"nullable list": {`{"type":["array","null"],"items":{"type":"string"}}`, evidenceschema.Many},
		"map":           {`{"type":"object","additionalProperties":{"type":"string"}}`, evidenceschema.Map},
		"pairs": {`{"type":"array","items":{"type":"object","properties":{"key":{"type":"string"},
			"value":{"type":"string"}}}}`, evidenceschema.Pairs},
		"oneOf":     {`{"oneOf":[{"type":"string"},{"type":"number"}]}`, evidenceschema.JSON},
		"any":       {`{}`, evidenceschema.JSON},
		"nested":    {`{"type":"array","items":{"type":"array","items":{"type":"string"}}}`, evidenceschema.JSON},
		"cycle":     {`{"$ref":"#/$defs/a"}`, evidenceschema.JSON},
		"other ref": {`{"$ref":"https://example.com/x.json"}`, evidenceschema.JSON},
		"no def":    {`{"$ref":"#/$defs/missing"}`, evidenceschema.JSON},
		"deep ref":  {`{"$ref":"#/properties/x"}`, evidenceschema.JSON},
	} {
		t.Run(name, func(t *testing.T) {
			tb, err := tableOf(t, fmt.Sprintf(`{"type":"object","properties":{"f":%s},
				"$defs":{"a":{"type":"object","properties":{"self":{"$ref":"#/$defs/a"}}}}}`, tc.field))
			require.NoError(t, err)
			if name == "cycle" {
				require.Equal(t, evidenceschema.JSON, fieldsOf(tb, "")["f.self"].Form)
				return
			}
			require.Equal(t, tc.form, fieldsOf(tb, "")["f"].Form)
		})
	}
}

func TestATitleAndWideComeFromTheFieldOrItsDefinition(t *testing.T) {
	tb, err := tableOf(t, `{"type":"object","properties":{
		"a":{"$ref":"#/$defs/cve","title":"Own"},
		"b":{"$ref":"#/$defs/cve"},
		"c":{"$ref":"#/$defs/cve","x-vexplain-wide":true}},
		"$defs":{"cve":{"title":"CVE","type":"string"}}}`)
	require.NoError(t, err)
	f := fieldsOf(tb, "")
	require.Equal(t, "Own", f["a"].Title)
	require.Equal(t, "CVE", f["b"].Title)
	require.True(t, f["c"].Wide)
	require.False(t, f["b"].Wide)
}

func TestTwoSchemasReadAsOne(t *testing.T) {
	tb, err := tableOf(t,
		`{"title":"T","type":"object","properties":{"a":{"type":"string"},"x":{"type":"string"}}}`,
		`{"type":"object","properties":{"b":{"type":"string"},"x":{"type":"array","items":{"type":"object",
			"properties":{"y":{"type":"string"}}}}}}`)
	require.NoError(t, err)
	require.Equal(t, "T", tb.Title)
	require.Equal(t, []string{""}, listPaths(tb))
	f := fieldsOf(tb, "")
	require.Len(t, f, 3)
	require.Equal(t, evidenceschema.One, f["a"].Form)
	require.Equal(t, evidenceschema.One, f["b"].Form)
	require.Equal(t, evidenceschema.JSON, f["x"].Form)
}

func TestAFieldTakesTheMarksInsideIt(t *testing.T) {
	const head = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{
		"w":{"oneOf":[{"type":"string"},{"type":"object","properties":{"s":{"x-vexplain-withheld":true}}}]},
		"d":{"oneOf":[{"type":"string"},{"type":"object","properties":{"s":{"x-vexplain-detail":true}}}]},
		"p":{"type":"string"}}}`
	tb, err := tableOf(t, head)
	require.NoError(t, err)
	f := fieldsOf(tb, "")
	require.True(t, f["w"].Withheld)
	require.False(t, f["p"].Withheld)
	require.NotContains(t, f, "d")
}

func TestATypeWithoutATable(t *testing.T) {
	_, err := evidenceschema.TableOf(nil, evidenceschema.Marks{})
	require.EqualError(t, err, "it declares no schema")
	_, err = tableOf(t, `{`)
	require.EqualError(t, err, "its schema isn't valid JSON")
	_, err = tableOf(t, `{"type":"object","properties":{"a":{"x-vexplain-withheld":true}}}`)
	require.EqualError(t, err, "a mark in its schema can't be placed")

	props := make([]string, 0, 1001)
	for i := range 1001 {
		props = append(props, fmt.Sprintf(`"f%d":{"type":"string"}`, i))
	}
	_, err = tableOf(t, `{"type":"object","properties":{`+strings.Join(props, ",")+`}}`)
	require.EqualError(t, err, "it has 1001 fields, and a table takes 1000")
}

// A list of objects that only details fill has no list of its own to ask for.
func TestAListOfDetailsHasNoList(t *testing.T) {
	tb, err := tableOf(t, `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{
		"a":{"type":"array","items":{"type":"object","properties":{"x":{"x-vexplain-detail":true}}}},
		"b":{"x-vexplain-detail":true,"type":"array","items":{"type":"object","properties":{"y":{"type":"string"}}}},
		"c":{"type":"string"}}}`)
	require.NoError(t, err)
	require.Equal(t, []string{""}, listPaths(tb))
}

func TestARootThatIsNoObjectIsRefusedWithoutAPanic(t *testing.T) {
	for _, s := range []string{`true`, `[]`, `1`, `"x"`, `{"type":"string"}`} {
		_, err := tableOf(t, s)
		require.EqualError(t, err, "its schema doesn't describe an object", s)
	}
	for _, s := range []string{`{"type":"object"}`, `{"type":"object","properties":{}}`} {
		_, err := tableOf(t, s)
		require.EqualError(t, err, "its schema names no properties", s)
	}
}

func TestEmptyPropertiesStillLeaveAMap(t *testing.T) {
	tb, err := tableOf(t, `{"type":"object","properties":{"m":{"type":"object","properties":{},
		"additionalProperties":{"type":"string"}}}}`)
	require.NoError(t, err)
	require.Equal(t, evidenceschema.Map, fieldsOf(tb, "")["m"].Form)
}

func TestAReferenceThatFansOutStopsEarly(t *testing.T) {
	defs := make([]string, 0, 21)
	defs = append(defs, `"d20":{"type":"string"}`)
	for i := range 20 {
		defs = append(defs, fmt.Sprintf(`"d%d":{"type":"object","properties":{"a":{"$ref":"#/$defs/d%d"},
			"b":{"$ref":"#/$defs/d%d"}}}`, i, i+1, i+1))
	}
	_, err := tableOf(t, `{"$ref":"#/$defs/d0","$defs":{`+strings.Join(defs, ",")+`}}`)
	require.EqualError(t, err, "it has more than 1000 fields, and a table takes 1000")
}

func TestAnObjectWithPatternPropertiesReadsAsJSON(t *testing.T) {
	tb, err := tableOf(t, `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","properties":{
		"obj":{"type":"object","properties":{"a":{"type":"object","properties":{"token":{"type":"string"}}}},
			"patternProperties":{"^a$":{"type":"object","properties":{"token":{"x-vexplain-withheld":true}}}}}}}`)
	require.NoError(t, err)
	obj := fieldsOf(tb, "")["obj"]
	require.Equal(t, evidenceschema.JSON, obj.Form)
	require.True(t, obj.Withheld)
}

func TestListsSayWhichListTheyLieIn(t *testing.T) {
	tb, err := tableOf(t, `{"type":"object","properties":{"id":{"type":"string"},
		"a":{"type":"array","items":{"type":"object","properties":{"x":{"type":"string"},
			"b":{"type":"array","items":{"type":"object","properties":{"y":{"type":"string"}}}}}}}}}`)
	require.NoError(t, err)
	require.Equal(t, []string{"", "a", "a.b"}, listPaths(tb))
	require.Equal(t, []int{-1, 0, 1}, []int{tb.Lists[0].Within, tb.Lists[1].Within, tb.Lists[2].Within})
}

// A property's name may hold dots: its segments keep it apart from the objects around it.
func TestADottedNameIsOneSegment(t *testing.T) {
	tb, err := tableOf(t, `{"type":"object","properties":{"app.kubernetes.io/name":{"type":"string"},
		"a":{"type":"array","items":{"type":"object","properties":{
			"b":{"type":"object","properties":{"c":{"type":"string"}}}}}}}}`)
	require.NoError(t, err)
	require.Equal(t, []string{"app.kubernetes.io/name"}, fieldsOf(tb, "")["app.kubernetes.io/name"].Segs)
	require.Empty(t, tb.Lists[0].Segs)
	require.Equal(t, []string{"a"}, tb.Lists[1].Segs)
	require.Equal(t, []string{"a", "b", "c"}, fieldsOf(tb, "a")["a.b.c"].Segs)
}

// Two places whose paths join the same would share a column or an each: the type has no table.
func TestTwoPathsThatJoinTheSameAreRefused(t *testing.T) {
	_, err := tableOf(t, `{"type":"object","properties":{"a.b":{"type":"string"},
		"a":{"type":"object","properties":{"b":{"type":"string"}}}}}`)
	require.EqualError(t, err, `two fields have the path "a.b"`)
	_, err = tableOf(t, `{"type":"object","properties":{
		"a.b":{"type":"array","items":{"type":"object","properties":{"x":{"type":"string"}}}},
		"a":{"type":"object","properties":{
			"b":{"type":"array","items":{"type":"object","properties":{"y":{"type":"string"}}}}}}}}`)
	require.EqualError(t, err, `two lists have the path "a.b"`)
}

func TestWhichFieldNamesASubject(t *testing.T) {
	named := func(schema string) string {
		t.Helper()
		const draft = `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"`
		schema = strings.Replace(schema, `{"type":"object"`, draft, 1)
		tb, err := tableOf(t, schema)
		require.NoError(t, err)
		return tb.SubjectName
	}
	const mark = `"x-vexplain-subject-name":true`
	require.Equal(t, "refs", named(`{"type":"object","properties":{"refs":{"type":"array","items":{"type":"string"},`+
		mark+`},"b":{"type":"string"}}}`), "a Many")
	require.Equal(t, "in.name", named(`{"type":"object","properties":{"in":{"type":"object","properties":{
		"name":{"type":"string",`+mark+`},"b":{"type":"string"}}},"c":{"type":"string"}}}`), "an object of the record")
	require.Empty(t, named(`{"type":"object","properties":{"a":{"type":"string"}}}`), "no mark")
	require.Empty(t, named(`{"type":"object","properties":{"a":{"type":"string","x-vexplain-subject-name":false}}}`))
	require.Empty(t, named(`{"type":"object","properties":{"a":{"type":"string",`+mark+`,"x-vexplain-withheld":true},
		"b":{"type":"string"}}}`), "withheld")
	require.Empty(t, named(`{"type":"object","properties":{"w":{"x-vexplain-withheld":true,"type":"object","properties":{
		"n":{"type":"string",`+mark+`},"m":{"type":"string"}}},"b":{"type":"string"}}}`), "inside a withheld field")
	require.Empty(t, named(`{"type":"object","properties":{"a":{"type":"string",`+mark+`,"x-vexplain-detail":true},
		"b":{"type":"string"}}}`), "a detail")
	require.Empty(t, named(`{"type":"object","properties":{"m":{"type":"object","additionalProperties":{"type":"string"},
		`+mark+`},"b":{"type":"string"}}}`), "a Map")
	require.Empty(t, named(`{"type":"object","properties":{"l":{"type":"array","items":{"type":"object","properties":{
		"n":{"type":"string",`+mark+`},"m":{"type":"string"}}}},"b":{"type":"string"}}}`), "inside a list")
	require.Empty(t, named(`{"type":"object","properties":{"a":{"oneOf":[{"type":"string"},{"type":"integer"}],`+mark+`},
		"b":{"type":"string"}}}`), "JSON")
	// Two schemas of one type: the mark of either counts.
	tb, err := tableOf(t, `{"type":"object","properties":{"a":{"type":"string"}}}`,
		`{"type":"object","properties":{"a":{"type":"string",`+mark+`}}}`)
	require.NoError(t, err)
	require.Equal(t, "a", tb.SubjectName)
}

func TestTheBuiltInPresenceNamesItsSubjectByItsReferences(t *testing.T) {
	raw, ok := sdkevidence.Schema(sdkevidence.TypePresence)
	require.True(t, ok)
	tb, err := evidenceschema.TableOf([][]byte{raw}, evidenceschema.MarksIn(raw))
	require.NoError(t, err)
	require.Equal(t, "references", tb.SubjectName)
}
