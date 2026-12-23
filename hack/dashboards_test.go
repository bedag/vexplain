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

// dashboardUIDs are the five dashboards, by the file that holds each.
var dashboardUIDs = map[string]string{
	"needs-action.json": "vexplain-needs-action", "vulnerability.json": "vexplain-vulnerability",
	"package.json": "vexplain-package", "images.json": "vexplain-images", "health.json": "vexplain-health",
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

// namespaceDropdown is the name of the dropdown of namespaces.
const namespaceDropdown = "namespace"

// hiddenRequirements are the hidden variables that turn a dropdown's choice into a requirement of a selector: the key
// that each requires, and its dropdown.
var hiddenRequirements = map[string]struct{ key, chosen string }{
	"clusterLabel":   {"fleet.vexplain.bedag.ch/cluster", "cluster"},
	"namespaceLabel": {"fleet.vexplain.bedag.ch/namespace", namespaceDropdown},
	"playbookLabel":  {"fleet.vexplain.bedag.ch/playbook", "playbook"},
	"namespaceField": {"resource.namespace", namespaceDropdown},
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

func TestTheDashboardsAreTheFive(t *testing.T) {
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

func TestNoPanelListsResultsWithoutALabelSelector(t *testing.T) {
	lists := 0
	for file, d := range readDashboards(t) {
		for _, r := range hubRequests(d) {
			require.NotContains(t, r.params, "continue", "%s, %s: a list comes whole, or is refused", file, r.where)
			if limit, ok := r.params["limit"]; ok {
				require.Equal(t, "1", limit, "%s, %s: only a summary asks for a page, of one row", file, r.where)
				require.Equal(t, "summary", r.root, "%s, %s: a list would be cut to one row", file, r.where)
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
		for _, r := range hubRequests(d) {
			for _, s := range append([]string{r.path, r.root}, slices.Collect(maps.Values(r.params))...) {
				for _, m := range variableName.FindAllStringSubmatch(s, -1) {
					require.Contains(t, vars, m[1], "%s, %s names ${%s}, which the page doesn't have", file, r.where, m[1])
				}
			}
			if _, ok := vars[namespaceDropdown]; !ok || r.where == namespaceDropdown {
				continue // the namespace dropdown's own values come from the whole fleet
			}
			if s, ok := r.params["labelSelector"]; ok {
				narrow := "${namespaceLabel}"
				if _, ok := vars["cluster"]; ok {
					narrow = "${clusterLabel}${namespaceLabel}"
				}
				require.True(t, strings.HasSuffix(s, narrow), "%s, %s: %s isn't narrowed by %s", file, r.where, s, narrow)
			}
			if s, ok := r.params["fieldSelector"]; ok {
				require.True(t, strings.HasSuffix(s, "${namespaceField}"), "%s, %s: %s isn't narrowed by the namespace",
					file, r.where, s)
			}
		}
	}
}

func TestAChoiceThatIsNoneIsAQueryTheHubRefuses(t *testing.T) {
	requirements := 0
	for file, d := range readDashboards(t) {
		for name, v := range variables(d) {
			want, ok := hiddenRequirements[name]
			if !ok {
				require.False(t, v["type"] == "query" && v["hide"] == float64(2), "%s, %s: a requirement this test "+
					"doesn't know", file, name)
				continue
			}
			requirements++
			require.Equal(t, float64(2), v["hide"], "%s, %s", file, name)
			q, _ := v["query"].(map[string]any)
			query, _ := q["infinityQuery"].(map[string]any)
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
			for _, r := range requests {
				switch {
				case strings.HasSuffix(r.path, "/results"):
					require.Equal(t, `$.items.$merge([$, {"Key": `+resultKey+`}])`, r.root, "%s, %s", file, r.where)
				case strings.Contains(r.params["fieldSelector"], "each=workloads"):
					require.Equal(t, `$.items.{"Key": `+presenceKey+`, "Image": subjectName, "Owner": `+ownerOf+`}`,
						r.root, "%s, %s", file, r.where)
				}
			}
		}
	}
	require.NotZero(t, joins, "no panel joins results to presence rows, and the test would pass for nothing")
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
