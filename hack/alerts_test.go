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
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// TestTheAlerts runs promtool over the rules that the hub's install ships, taken from the render rather than from the
// file, against the situations in testdata.
func TestTheAlerts(t *testing.T) {
	promtool := os.Getenv("PROMTOOL")
	if promtool == "" {
		promtool = filepath.Join("..", "bin", "promtool")
	}
	promtool, err := filepath.Abs(promtool)
	require.NoError(t, err)
	_, err = os.Stat(promtool)
	require.NoError(t, err, "make promtool installs the pinned promtool")

	rule := renderMonitoring(t, defaultLines)["PrometheusRule/vexplain-hub-alerts"]
	require.NotNil(t, rule, "the hub's install ships the PrometheusRule vexplain-hub-alerts")
	rules, err := yaml.Marshal(at(t, rule, "spec"))
	require.NoError(t, err)

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "rules.yaml"), rules, 0o644))
	tests, err := filepath.Glob(filepath.Join("testdata", "alerts*.test.yaml"))
	require.NoError(t, err)
	require.Len(t, tests, 2)
	names := make([]string, 0, len(tests))
	for _, file := range tests {
		content, err := os.ReadFile(file)
		require.NoError(t, err)
		name := filepath.Base(file)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0o644))
		names = append(names, name)
	}

	for _, args := range [][]string{
		{"check", "rules", "--lint=all", "--lint-fatal", "rules.yaml"},
		append([]string{"test", "rules"}, names...),
	} {
		cmd := exec.Command(promtool, args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "promtool %v:\n%s", args, out)
	}
}
