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

package hack

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// The SOC's dashboards are JSON that a site provisions, and that is changed by hand. Grafana takes a panel that breaks
// a rule of their design without a word, so these tests hold each dashboard to them.

// dashboardUIDs are the six dashboards, by the file that holds each.
var dashboardUIDs = map[string]string{
	"needs-action.json": "vexplain-needs-action", "vulnerability.json": "vexplain-vulnerability",
	packagePage: "vexplain-package", "images.json": "vexplain-images", sbomPage: "vexplain-sbom",
	"health.json": "vexplain-health",
}

// infinity is the type of the data source through which a dashboard asks the hub.
const infinity = "yesoreyeram-infinity-datasource"

// busy is what every panel that asks the hub says of the statuses that Grafana shows alone.
const busy = "If it shows 429 Too Many Requests, the hub was busy: Grafana doesn't ask again by itself, so refresh " +
	"in a moment. 403 Forbidden: your groups may not read this. 410 Gone: the answer would be more than the hub gives " +
	"at once, so narrow the page, such as to one namespace."

// The key that a result and the presence row of its workload and image share, and a workload's owner in its row, as
// the requests make them: the two keys join the rows, so they name the same five parts in the same order.
const (
	resultKey = `resource.cluster & "/" & resource.namespace & "/" & resource.kind & "/" & resource.name & "/" & ` +
		`subject.name`
	presenceKey = `cluster & "/" & data.workloads.namespace & "/" & data.workloads.kind & "/" & ` +
		`data.workloads.name & "/" & subject.name`
	ownerOf = `[data.workloads.labels[key = "${owner}"].value, ` +
		`data.workloads.namespaceLabels[key = "${owner}"].value, ` +
		`data.workloads.namespaceAnnotations[key = "${owner}"].value][0]`
)

// The selections by which a dashboard may list results: each picks few, as the hub's bound on an answer asks.
var resultSelections = []string{
	"fleet.vexplain.bedag.ch/needs-action=Immediate", "fleet.vexplain.bedag.ch/needs-action=OutOfCycle",
	"finding.vexplain.bedag.ch/vulnerabilityID=${vulnerability}", "fleet.vexplain.bedag.ch/finding=none${playbookLabel}",
}

// The names of the dropdown of namespaces, of the images' and of the packages'.
const (
	namespaceDropdown = "namespace"
	imageDropdown     = "image"
	packageDropdown   = "package"
)

// searchFilter is what Grafana replaces, in a dropdown's request, with what somebody types into it: no variable of a
// page.
const searchFilter = "__searchFilter"

// otherName is what the two pages of packages say where a search finds nothing, and behind their fields' (i).
const otherName = "A product's package can have another name: OpenSSL's library is libssl3 on Alpine."

const packagesOf = "type=ch.bedag.vexplain.sbom.v1alpha1,each=packages"

// The two pages of packages, by file, and the title of their tile and table of images.
const (
	packagePage = "package.json"
	sbomPage    = "sbom.json"
	imagesTitle = "Images"
)

// The two roots that take a list's answer as it is: its rows, or its summary.
const (
	itemsRoot   = "items"
	summaryRoot = "summary"
)

// offered is the expression of the dropdown of packages, which makes its entries from the names that the hub found.
const offered = `($typed := $decodeUrlComponent("${__searchFilter:percentencode}"); ` +
	`$names := $append([], $.items.{"__text": data.packages.name, "__value": data.packages.name}); ` +
	`$count($names) = 0 ` +
	`? [{"__text": $contains($typed, "__search" & "Filter") ? "Type a part of a name" ` +
	`: "\"" & $typed & "\": no name holds it", "__value": "*"}] ` +
	`: $exists($.metadata.continue) ` +
	`? $append($append([$names[0]], [{"__text": $typed & " … more names hold it, type more of it", ` +
	`"__value": "?="}]), $filter($names, function($v, $i) { $i > 0 })) ` +
	`: $names)`

// packageRequests are the requests of the two pages of packages, by file and by the panel or the variable that sends
// each: its selector, its limit and its root.
var packageRequests = map[string]map[string][3]string{packagePage: {
	packageDropdown: {packagesOf + ",by=packages.name,contains.packages.name=${__searchFilter},resource.cluster!=",
		"1000", offered},
	"The SBOMs searched": {packagesOf + ",data.packages.name${packageIs},resource.cluster!=${namespaceField}",
		"1", summaryRoot},
	"Images that hold it": {packagesOf + ",data.packages.name${packageIs},resource.cluster!=${namespaceField}",
		"", itemsRoot},
}, sbomPage: {
	"Images that run, by their SBOM": {
		"type=ch.bedag.vexplain.sbom.v1alpha1,resource.cluster!=${namespaceField}", "1", summaryRoot},
	"Packages by type": {packagesOf +
		",by=packages.type,contains.packages.name${partIs},resource.cluster!=${namespaceField}", "", itemsRoot},
	"Find a package: the 1,000 in the most images": {packagesOf + ",by=packages.name,by=packages.type," +
		"contains.packages.name${partIs},resource.cluster!=${typeField}${namespaceField}", "1000", itemsRoot},
	"What is in the chosen image": {packagesOf +
		",subject.name=${image},contains.packages.name${partIs}${typeField}${namespaceField}", "",
		"$exists($.items) ? $append([], $.items)"},
}}

// ownExpressions are the hidden variables that no dropdown's rule makes: the data and the root of each.
var ownExpressions = map[string][2]string{"packageIs": {`{"chosen": "${package:percentencode}"}`,
	`($name := $decodeUrlComponent($.chosen); ` +
		`[{"value": $name in ["", "?="] ? "=?=" : "=" & $replace($name, /[\\,=]/, "\\$0")}])`},
	"partIs": {`{"typed": "${part:percentencode}"}`,
		`($text := $replace($decodeUrlComponent($.typed), /^\s+|\s+$/, ""); ` +
			`[{"value": "=" & $replace($text, /[\\,=]/, "\\$0")}])`}}

// hiddenRequirements are the hidden variables that turn a dropdown's choice into a requirement of a selector: the key
// that each requires, and its dropdown.
var hiddenRequirements = map[string]struct{ key, chosen string }{
	"clusterLabel":   {"fleet.vexplain.bedag.ch/cluster", "cluster"},
	"namespaceLabel": {"fleet.vexplain.bedag.ch/namespace", namespaceDropdown},
	"playbookLabel":  {"fleet.vexplain.bedag.ch/playbook", "playbook"},
	"clusterField":   {"resource.cluster", "cluster"},
	"namespaceField": {"resource.namespace", namespaceDropdown},
	"imageField":     {"subject.name", imageDropdown},
	"typeField":      {"data.packages.type", "type"},
}

// variableName finds the variables that a string names.
var variableName = regexp.MustCompile(`\$\{(\w+)`)

type dashboard = map[string]any

// readDashboards returns the dashboards of config/grafana, by file.
func readDashboards(t *testing.T) map[string]dashboard {
	t.Helper()
	files, err := filepath.Glob("../config/grafana/*.json")
	require.NoError(t, err)
	out := map[string]dashboard{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		var d dashboard
		require.NoError(t, json.Unmarshal(raw, &d), file)
		out[filepath.Base(file)] = d
	}
	return out
}

// hubRequest is a request that a dashboard sends to the hub, from a panel or a variable.
type hubRequest struct {
	where, path, root, parser string
	params                    map[string]string
}

// hubRequests returns every request of d to the hub, the variables' among them: every query with a URL of the hub's
// API group.
func hubRequests(d dashboard) []hubRequest {
	var out []hubRequest
	visit(d, "", func(o map[string]any, where string) {
		path, ok := o["url"].(string)
		if !ok || !strings.HasPrefix(path, "/apis/fleet.vexplain.bedag.ch/") {
			return
		}
		r := hubRequest{where: where, path: path, params: map[string]string{}}
		r.root, _ = o["root_selector"].(string)
		r.parser, _ = o["parser"].(string)
		if opts, ok := o["url_options"].(map[string]any); ok {
			for _, p := range opts["params"].([]any) {
				r.params[p.(map[string]any)["key"].(string)] = p.(map[string]any)["value"].(string)
			}
		}
		out = append(out, r)
	})
	return out
}

// visit calls f with every object within v, and the title or the name of the panel or variable that it lies in.
func visit(v any, where string, f func(map[string]any, string)) {
	switch v := v.(type) {
	case map[string]any:
		for _, key := range []string{"title", "name"} {
			if s, ok := v[key].(string); ok && (v["type"] != nil || v["gridPos"] != nil) {
				where = s
				break
			}
		}
		f(v, where)
		for _, child := range v {
			visit(child, where, f)
		}
	case []any:
		for _, child := range v {
			visit(child, where, f)
		}
	}
}

// variables returns the names of d's variables.
func variables(d dashboard) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, v := range d["templating"].(map[string]any)["list"].([]any) {
		out[v.(map[string]any)["name"].(string)] = v.(map[string]any)
	}
	return out
}

func TestTheDashboardsAreTheSix(t *testing.T) {
	dashboards := readDashboards(t)
	require.Len(t, dashboards, len(dashboardUIDs))
	for file, d := range dashboards {
		require.Equal(t, dashboardUIDs[file], d["uid"], file)
		require.Equal(t, []any{"vexplain"}, d["tags"], file)
		require.Equal(t, false, d["editable"], "%s: people change a provisioned dashboard in its file", file)
		vars := variables(d)
		require.Equal(t, infinity, vars["hub"]["query"], "%s: the hub is a data source variable", file)
		require.Equal(t, "prometheus", vars["prometheus"]["query"], file)
		for _, r := range hubRequests(d) {
			require.Equal(t, "backend", r.parser, "%s, %s: only Infinity's backend parser reads JSONata", file, r.where)
		}
	}
}

func TestEveryRequestNamesTheBetaVersion(t *testing.T) {
	asked := 0
	for file, d := range readDashboards(t) {
		for _, r := range hubRequests(d) {
			asked++
			require.True(t, strings.HasPrefix(r.path, "/apis/fleet.vexplain.bedag.ch/v1beta1/"),
				"%s, %s asks %s", file, r.where, r.path)
		}
	}
	require.NotZero(t, asked, "no request was found, and the test would pass for nothing")
}

func TestNoPanelListsResultsWithoutALabelSelector(t *testing.T) {
	lists := 0
	for file, d := range readDashboards(t) {
		for _, r := range hubRequests(d) {
			require.NotContains(t, r.params, "continue", "%s, %s: a list comes whole, or is refused", file, r.where)
			if limit, ok := r.params["limit"]; ok {
				summary := limit == "1" && r.root == summaryRoot
				counted := limit == "1000" && strings.Contains(r.params["fieldSelector"], ",by=")
				require.True(t, summary || counted, "%s, %s: only a summary asks for a page, of one row, and only a "+
					"count for the 1,000 in the most images", file, r.where)
			}
			if !strings.HasSuffix(r.path, "/results") {
				continue
			}
			lists++
			selector := r.params["labelSelector"]
			narrow := "${namespaceLabel}"
			if _, ok := variables(d)["cluster"]; ok {
				narrow = "${clusterLabel}" + narrow
			}
			// The whole selector: one that merely starts and ends well may pick another value, or add a requirement.
			require.True(t, slices.ContainsFunc(resultSelections, func(s string) bool { return selector == s+narrow }),
				"%s, %s: results are listed by a label that picks few, not by %q", file, r.where, selector)
		}
	}
	require.NotZero(t, lists, "no list of results was found, and the test would pass for nothing")
}

func TestEveryListIsNarrowedOnItsPage(t *testing.T) {
	for file, d := range readDashboards(t) {
		vars := variables(d)
		require.NotContains(t, vars, searchFilter, file)
		for _, r := range hubRequests(d) {
			for _, s := range append([]string{r.path, r.root}, slices.Collect(maps.Values(r.params))...) {
				for _, m := range variableName.FindAllStringSubmatch(s, -1) {
					if m[1] == searchFilter {
						require.Equal(t, packageDropdown, r.where, "%s: Grafana fills ${%s} in a dropdown alone",
							file, m[1])
						continue
					}
					require.Contains(t, vars, m[1], "%s, %s names ${%s}, which the page doesn't have", file, r.where, m[1])
				}
			}
			// A package's name is required through the hidden variable alone, which no choice of none or comma breaks.
			if s := r.params["fieldSelector"]; strings.Contains(s, "data.packages.name") {
				require.Contains(t, s, "data.packages.name${packageIs}", "%s, %s", file, r.where)
			}
			if _, ok := vars[namespaceDropdown]; !ok || r.where == namespaceDropdown || r.where == imageDropdown ||
				r.where == packageDropdown {
				continue // the values of these three dropdowns come from the whole fleet
			}
			if s, ok := r.params["labelSelector"]; ok {
				narrow := "${namespaceLabel}"
				if _, ok := vars["cluster"]; ok {
					narrow = "${clusterLabel}${namespaceLabel}"
				}
				require.True(t, strings.HasSuffix(s, narrow), "%s, %s: %s isn't narrowed by %s", file, r.where, s, narrow)
			}
			if s, ok := r.params["fieldSelector"]; ok {
				narrow := "${namespaceField}"
				if _, ok := vars["cluster"]; ok {
					narrow = "${clusterField}${namespaceField}"
				}
				if _, ok := vars["imageField"]; ok {
					narrow = "${imageField}" + narrow
				}
				require.True(t, strings.HasSuffix(s, narrow), "%s, %s: %s isn't narrowed by %s", file, r.where, s, narrow)
			}
		}
	}
}

func TestAnImageIsChosenByItsName(t *testing.T) {
	pages := 0
	for file, d := range readDashboards(t) {
		image, ok := variables(d)[imageDropdown]
		if !ok {
			continue
		}
		pages++
		require.Equal(t, "query", image["type"], "%s: nobody knows a digest by heart", file)
		require.Equal(t, true, image["includeAll"], file)
		require.Equal(t, "*", image["allValue"], file)
	}
	require.Equal(t, 2, pages, "the images' page and the SBOMs'")
}

func TestThePackagePagesSendTheirRequests(t *testing.T) {
	dashboards := readDashboards(t)
	for file, requests := range packageRequests {
		for where, want := range requests {
			var got [][3]string
			for _, r := range hubRequests(dashboards[file]) {
				if r.where == where {
					got = append(got, [3]string{r.params["fieldSelector"], r.params["limit"], r.root})
				}
			}
			require.Equal(t, [][3]string{want}, got, "%s, %s", file, where)
		}
	}
}

// Grafana puts a variable's value in place of its name in an expression too, a function's or the expression's own.
func TestAnExpressionsNamesArentThePagesVariables(t *testing.T) {
	name := regexp.MustCompile(`\$(\w+)`)
	names := 0
	for file, d := range readDashboards(t) {
		vars := variables(d)
		visit(d, "", func(o map[string]any, where string) {
			root, _ := o["root_selector"].(string)
			for _, m := range name.FindAllStringSubmatch(root, -1) {
				names++
				require.NotContains(t, vars, m[1], "%s, %s: Grafana would put ${%s} in place of $%s", file, where,
					m[1], m[1])
			}
		})
	}
	require.NotZero(t, names, "no name was found, and the test would pass for nothing")
}

func TestAPackageIsFoundByAPartOfItsName(t *testing.T) {
	d := readDashboards(t)[packagePage]
	chosen := variables(d)[packageDropdown]
	require.Equal(t, "query", chosen["type"], "nobody has to know a package's name in full")
	require.Equal(t, false, chosen["includeAll"])
	require.Equal(t, float64(0), chosen["sort"], "the names in the most images come first")
	require.Equal(t, float64(1), chosen["refresh"])
	require.Contains(t, chosen["description"], otherName)
	// Grafana sorts the entries by how well they match: one that begins with a quote was out of sight.
	require.Contains(t, chosen["query"].(map[string]any)["infinityQuery"].(map[string]any)["root_selector"],
		`[{"__text": $typed & " … more names hold it`)
	said := map[any]any{}
	for _, p := range panels(d) {
		said[p["title"]] = p["fieldConfig"].(map[string]any)["defaults"].(map[string]any)["noValue"]
	}
	require.Contains(t, said["Images that hold it"], otherName)
	for _, tile := range []string{imagesTitle, "Versions", "Workloads"} {
		require.Equal(t, "–", said[tile], "%s: no package may be chosen yet", tile)
	}

	d = readDashboards(t)[sbomPage]
	part := variables(d)["part"]
	require.NotNil(t, part)
	require.Equal(t, "textbox", part["type"], "a part of a name is typed, not chosen")
	require.Contains(t, part["description"], otherName)
	for _, p := range panels(d) {
		said[p["title"]] = p["fieldConfig"].(map[string]any)["defaults"].(map[string]any)["noValue"]
	}
	require.Contains(t, said["Find a package: the 1,000 in the most images"], otherName)

	byTitle := map[any]map[string]any{}
	for _, p := range panels(d) {
		byTitle[p["title"]] = p
	}
	byType, different := byTitle["Packages by type"], byTitle["Different packages"]
	require.NotNil(t, different)
	targets := orNone(different["targets"])
	require.Len(t, targets, 1)
	target := targets[0].(map[string]any)
	require.Equal(t, "-- Dashboard --", target["datasource"].(map[string]any)["uid"], "no request of its own")
	require.Equal(t, byType["id"], target["panelId"], "the number is the sum of the types")
	reduce := different["options"].(map[string]any)["reduceOptions"].(map[string]any)
	require.Equal(t, []any{"sum"}, reduce["calcs"])
	require.Equal(t, "/^Packages$/", reduce["fields"])

	find := byTitle["Find a package: the 1,000 in the most images"]
	require.Equal(t, []string{"data.packages.type as Type", `valueCounts.packages\.name as Packages`}, columns(byType))
	require.Equal(t, []string{"data.packages.name as Package", "data.packages.type as Type", "subjectCount as Images",
		`valueCounts.packages\.version as Versions`}, columns(find))
	// Infinity sorts the columns by name, so the table puts them back.
	transformations := orNone(find["transformations"])
	require.Len(t, transformations, 1)
	require.Equal(t, map[string]any{"Package": 0.0, "Type": 1.0, imagesTitle: 2.0, "Versions": 3.0},
		transformations[0].(map[string]any)["options"].(map[string]any)["indexByName"])
}

func TestAChoiceThatIsNoneIsAQueryTheHubRefuses(t *testing.T) {
	requirements := 0
	for file, d := range readDashboards(t) {
		for name, v := range variables(d) {
			if v["type"] == "query" && v["hide"] == float64(2) {
				require.Equal(t, true, v["skipUrlSync"], "%s, %s: a page's address would set it apart from the choice "+
					"that the page shows", file, name)
			}
			q, _ := v["query"].(map[string]any)
			query, _ := q["infinityQuery"].(map[string]any)
			if own, ok := ownExpressions[name]; ok {
				require.Equal(t, float64(2), v["hide"], "%s, %s", file, name)
				require.Equal(t, []any{own[0], own[1]}, []any{query["data"], query["root_selector"]},
					"%s, %s", file, name)
				continue
			}
			want, ok := hiddenRequirements[name]
			if !ok {
				require.False(t, v["type"] == "query" && v["hide"] == float64(2), "%s, %s: a requirement this test "+
					"doesn't know", file, name)
				continue
			}
			requirements++
			require.Equal(t, float64(2), v["hide"], "%s, %s", file, name)
			// All is nothing, and no choice a value that no selector takes, so that its panels show the red mark. The
			// whole expression, since a wrong key or an empty value would show a false "none listed".
			require.Equal(t, `$.chosen = "*" ? [{"value": ""}] : ($.chosen = "" ? [{"value": ",`+want.key+`=?"}] : `+
				`[{"value": ",`+want.key+`=" & $.chosen}])`, query["root_selector"], "%s, %s", file, name)
			require.Equal(t, `{"chosen": "${`+want.chosen+`}"}`, query["data"], "%s, %s", file, name)
		}
	}
	require.NotZero(t, requirements, "no hidden requirement was found, and the test would pass for nothing")
}

func TestEveryPanelThatAsksTheHubSaysWhatItsErrorsMean(t *testing.T) {
	for file, d := range readDashboards(t) {
		for _, p := range panels(d) {
			if len(hubRequests(p)) == 0 {
				continue
			}
			description, _ := p["description"].(string)
			require.Contains(t, description, busy, "%s, %s", file, p["title"])
		}
	}
}

// Grafana shows a refused request as an empty answer, so a text must take back what it says before it says it.
func TestAnEmptyTableNamesTheRedMarkFirst(t *testing.T) {
	tables := map[string][]string{packagePage: {"Images that hold it"}, sbomPage: {
		"Find a package: the 1,000 in the most images", imagesTitle, "What is in the chosen image",
		"Images without an SBOM"}}
	dashboards := readDashboards(t)
	for file, titles := range tables {
		said := map[any]any{}
		for _, p := range panels(dashboards[file]) {
			said[p["title"]] = p["fieldConfig"].(map[string]any)["defaults"].(map[string]any)["noValue"]
		}
		for _, title := range titles {
			require.Regexp(t, `^No \w+( with(out)? an SBOM)? is listed\. With a red mark in the corner, that says nothing`,
				said[title], "%s, %s", file, title)
		}
	}
}

// Grafana leaves a single bar's name out unless it is told to show it.
func TestEveryBarIsNamed(t *testing.T) {
	bars := 0
	for file := range packageRequests {
		for _, p := range panels(readDashboards(t)[file]) {
			if p["type"] == "bargauge" {
				bars++
				require.Equal(t, "value_and_name", p["options"].(map[string]any)["textMode"], "%s, %s", file, p["title"])
			}
		}
	}
	require.NotZero(t, bars, "no bar gauge was found, and the test would pass for nothing")
}

// columns returns the selector and the text of each column that p's first request reads.
func columns(p map[string]any) []string {
	list := orNone(orNone(p["targets"])[0].(map[string]any)["columns"])
	out := make([]string, len(list))
	for i, c := range list {
		column := c.(map[string]any)
		out[i] = column["selector"].(string) + " as " + column["text"].(string)
	}
	return out
}

// panels returns d's panels, those of its rows among them.
func panels(d dashboard) []map[string]any {
	var out []map[string]any
	for _, p := range d["panels"].([]any) {
		panel := p.(map[string]any)
		out = append(out, panel)
		for _, inner := range orNone(panel["panels"]) {
			out = append(out, inner.(map[string]any))
		}
	}
	return out
}

func orNone(v any) []any {
	l, _ := v.([]any)
	return l
}

func TestAPanelWithoutRowsClaimsNoMoreThanThatNothingIsListed(t *testing.T) {
	for file, d := range readDashboards(t) {
		for _, p := range panels(d) {
			config, _ := p["fieldConfig"].(map[string]any)
			defaults, _ := config["defaults"].(map[string]any)
			text, ok := defaults["noValue"].(string)
			if !ok {
				require.Equal(t, "row", p["type"], "%s, %s says nothing where it has no data", file, p["title"])
				continue
			}
			require.True(t, text == "not known" || text == "–" || strings.Contains(text, "listed"), "%s, %s: a missing "+
				"series or a failed request looks the same as none, so it can't say %q", file, p["title"], text)
		}
	}
}

func TestEveryLinkKeepsTheDataSourcesAndTheDropdowns(t *testing.T) {
	dashboards := readDashboards(t)
	byUID := map[string]dashboard{}
	for _, d := range dashboards {
		byUID[d["uid"].(string)] = d
	}
	address := regexp.MustCompile(`^/d/([\w-]+)\?(.*)$`)
	field := regexp.MustCompile(`\$\{__data\.fields\["([^"]+)"\]\}`)
	links := 0
	for file, d := range dashboards {
		for _, l := range d["links"].([]any) {
			require.Equal(t, true, l.(map[string]any)["includeVars"], "%s: the links between the pages", file)
		}
		for _, p := range panels(d) {
			where := p["title"]
			visit(p, "", func(o map[string]any, _ string) {
				link, _ := o["url"].(string)
				if !strings.HasPrefix(link, "/d/") {
					return
				}
				links++
				m := address.FindStringSubmatch(link)
				require.NotNil(t, m, "%s, %s: %s carries nothing", file, where, link)
				require.Contains(t, byUID, m[1], "%s, %s: %s", file, where, link)
				require.NotContains(t, m[2], "var-package=${__value.raw}",
					"%s, %s: libstdc++6 would arrive as another name, and be found nowhere", file, where)
				theirs, params := variables(byUID[m[1]]), strings.Split(m[2], "&")
				for name, v := range variables(d) {
					if _, ok := theirs[name]; !ok || v["hide"] != nil || strings.Contains(m[2], "var-"+name+"=") {
						continue // the other page lacks it, makes it itself, or gets the value that was clicked
					}
					require.Contains(t, params, "${"+name+":queryparam}", "%s, %s: %s loses %s", file, where, link, name)
				}
				if f := field.FindStringSubmatch(link); f != nil {
					require.True(t, keeps(p, f[1]), "%s, %s: %s reads a field that the panel drops", file, where, link)
				}
			})
		}
	}
	require.NotZero(t, links, "no link was found, and the test would pass for nothing")
}

// keeps says whether field is still there after p's transformations, for a link to read.
func keeps(p map[string]any, field string) bool {
	for _, tr := range orNone(p["transformations"]) {
		options := tr.(map[string]any)["options"].(map[string]any)
		if excluded, _ := options["excludeByName"].(map[string]any); excluded[field] == true {
			return false
		}
		if fields, ok := options["fields"].(map[string]any); ok {
			if by, _ := fields[field].(map[string]any); by["operation"] != "groupby" {
				return false
			}
		}
	}
	return true
}

func TestTheOwnerIsReadByTheSettingAlone(t *testing.T) {
	owners := 0
	for file, d := range readDashboards(t) {
		for _, r := range hubRequests(d) {
			if !strings.Contains(r.root, `"Owner"`) {
				continue
			}
			owners++
			require.Contains(t, r.root, ownerOf, "%s, %s: the owner is the setting's key, on the workload, its "+
				"namespace's labels and its namespace's annotations, in that order", file, r.where)
			setting := variables(d)["owner"]
			require.NotNil(t, setting, "%s reads the owner without the setting", file)
			require.Equal(t, "constant", setting["type"], file)
			require.Equal(t, "team", setting["query"], file)
		}
	}
	require.NotZero(t, owners, "no request reads an owner, and the test would pass for nothing")
}

func TestEveryJoinOfResultsAndTheirPresenceRowsHasOneKey(t *testing.T) {
	joins := 0
	for file, d := range readDashboards(t) {
		for _, p := range panels(d) {
			requests := hubRequests(p)
			if !slices.ContainsFunc(requests, func(r hubRequest) bool { return strings.Contains(r.root, `"Key"`) }) {
				continue
			}
			joins++
			// Without the results' fields, as after a refusal, a filter that only excludes keeps every presence row.
			for i, f := range outcomeFilters(p) {
				require.True(t, i > 0 || f == "include isNotNull", "%s, %s: %s", file, p["title"], f)
			}
			for _, r := range requests {
				switch {
				case strings.HasSuffix(r.path, "/results"):
					require.Equal(t,
						`$exists($.items) ? $append([], $.items.$merge([$, {"Key": `+resultKey+`}]))`, r.root, "%s, %s", file, r.where)
				case strings.Contains(r.params["fieldSelector"], "each=workloads"):
					require.Equal(t,
						`$exists($.items) ? $append([], $.items.{"Key": `+presenceKey+`, "Image": subjectName, "Owner": `+ownerOf+`})`,
						r.root, "%s, %s", file, r.where)
				}
			}
		}
	}
	require.NotZero(t, joins, "no panel joins results to presence rows, and the test would pass for nothing")
}

// outcomeFilters returns what p's transformations do by the field Outcome, in order: include or exclude, and the match.
func outcomeFilters(p map[string]any) []string {
	var out []string
	for _, tr := range orNone(p["transformations"]) {
		if tr.(map[string]any)["id"] != "filterByValue" {
			continue
		}
		options := tr.(map[string]any)["options"].(map[string]any)
		for _, f := range options["filters"].([]any) {
			if f := f.(map[string]any); f["fieldName"] == "Outcome" {
				out = append(out, options["type"].(string)+" "+f["config"].(map[string]any)["id"].(string))
			}
		}
	}
	return out
}

func TestTheDashboardsReadOnlySeriesThatVexplainTells(t *testing.T) {
	known := codeSeries(t)
	file, err := os.ReadFile("../config/prometheus-hub/alerts.yaml")
	require.NoError(t, err)
	var rules struct {
		Spec struct {
			Groups []struct {
				Rules []struct {
					Record string `json:"record"`
				} `json:"rules"`
			} `json:"groups"`
		} `json:"spec"`
	}
	require.NoError(t, yaml.Unmarshal(file, &rules))
	for _, g := range rules.Spec.Groups {
		for _, r := range g.Rules {
			if r.Record != "" {
				known = append(known, r.Record)
			}
		}
	}
	series := regexp.MustCompile(`vexplain_[a-z0-9_]+`)
	read := 0
	for name, d := range readDashboards(t) {
		visit(d, "", func(o map[string]any, where string) {
			for _, key := range []string{"expr", "definition"} {
				expr, _ := o[key].(string)
				require.NotContains(t, expr, "vector(", "%s, %s: a missing series reads \"not known\", never 0",
					name, where)
				for _, s := range series.FindAllString(expr, -1) {
					read++
					require.Contains(t, known, s, "%s, %s reads %s, which vexplain doesn't tell", name, where, s)
				}
			}
		})
	}
	require.NotZero(t, read, "no series was found, and the test would pass for nothing")
}
