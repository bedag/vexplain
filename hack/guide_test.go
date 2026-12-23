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
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// seriesName finds the name of a series in a string literal of the Go code.
var seriesName = regexp.MustCompile(`"(vexplain_[a-z0-9_]+)"`)

// comingSeries are the series that no Go file names yet: the fleet view's, which its pull requests bring.
var comingSeries = []string{"vexplain_up_to_date_timestamp_seconds", "vexplain_rows_missing_records"}

// TestTheGuideNamesEverySeries checks that docs/metrics.md names every series that the Go code of the repository
// registers, the collectors' modules included, and those that come later.
func TestTheGuideNamesEverySeries(t *testing.T) {
	guide, err := os.ReadFile("../docs/metrics.md")
	require.NoError(t, err)

	series := slices.Clone(comingSeries)
	require.NoError(t, filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".claude", ".superpowers", "bin", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		code, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, found := range seriesName.FindAllSubmatch(code, -1) {
			series = append(series, string(found[1]))
		}
		return nil
	}))
	// A walk that finds the code's series and none of these has gone wrong, and the guide would pass for nothing.
	require.Contains(t, series, "vexplain_llm_requests_total")
	require.Contains(t, series, "vexplain_scanner_scans_total")

	for _, name := range series {
		require.Contains(t, string(guide), "`"+name+"`", "docs/metrics.md doesn't name %s", name)
	}
}

// TestTheGuideHasASectionForEachAlert checks that each alert of the hub's rules has a heading of its name in
// docs/metrics.md, where its runbook_url leads, and that each recorded series is named in it.
func TestTheGuideHasASectionForEachAlert(t *testing.T) {
	guide, err := os.ReadFile("../docs/metrics.md")
	require.NoError(t, err)
	file, err := os.ReadFile("../config/prometheus-hub/alerts.yaml")
	require.NoError(t, err)
	var rule struct {
		Spec struct {
			Groups []struct {
				Rules []struct {
					Alert       string            `json:"alert"`
					Record      string            `json:"record"`
					Annotations map[string]string `json:"annotations"`
				} `json:"rules"`
			} `json:"groups"`
		} `json:"spec"`
	}
	require.NoError(t, yaml.Unmarshal(file, &rule))

	alerts := 0
	for _, group := range rule.Spec.Groups {
		for _, r := range group.Rules {
			if r.Record != "" {
				require.Contains(t, string(guide), "`"+r.Record+"`", "docs/metrics.md doesn't name %s", r.Record)
				continue
			}
			alerts++
			require.Contains(t, string(guide), "\n### "+r.Alert+"\n", "docs/metrics.md has no section for %s", r.Alert)
			require.Equal(t, "https://github.com/bedag/vexplain/blob/main/docs/metrics.md#"+strings.ToLower(r.Alert),
				r.Annotations["runbook_url"], "%s's runbook_url doesn't lead to its section", r.Alert)
		}
	}
	require.NotZero(t, alerts, "no alert was found, and the guide would pass for nothing")
}
