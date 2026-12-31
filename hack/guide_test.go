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
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	apiserverapi "k8s.io/apiserver/pkg/apis/apiserver"
	"k8s.io/apiserver/pkg/apis/apiserver/install"
	"k8s.io/apiserver/pkg/apis/apiserver/validation"
	authenticationcel "k8s.io/apiserver/pkg/authentication/cel"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/sdk/evidence"
)

// seriesName finds the name of a series in a string literal of the Go code.
var seriesName = regexp.MustCompile(`"(vexplain_[a-z0-9_]+)"`)

// TestTheGuideNamesEverySeries checks that docs/metrics.md names every series that the Go code of the repository
// registers, the collectors' modules included.
func TestTheGuideNamesEverySeries(t *testing.T) {
	guide, err := os.ReadFile("../docs/metrics.md")
	require.NoError(t, err)
	for _, name := range codeSeries(t) {
		require.Contains(t, string(guide), "`"+name+"`", "docs/metrics.md doesn't name %s", name)
	}
}

// codeSeries returns the series that the Go code of the repository registers, the collectors' modules included.
func codeSeries(t *testing.T) []string {
	t.Helper()
	var series []string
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
	return series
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

// yamlBlock finds a fenced YAML block of a guide.
var yamlBlock = regexp.MustCompile("(?s)```yaml\n(.*?)```")

// yamlDocument finds the line between two documents of a block, which a list indents.
var yamlDocument = regexp.MustCompile("(?m)^ *---\n")

// TestTheGuidesAuthenticationFilesLoad checks that every AuthenticationConfiguration that a guide shows is one that the
// kube-apiserver loads: one that it refuses, such as for a CEL expression that doesn't compile, it only logs, and it
// keeps the file that it had.
func TestTheGuidesAuthenticationFilesLoad(t *testing.T) {
	scheme := runtime.NewScheme()
	install.Install(scheme)
	decoder := serializer.NewCodecFactory(scheme, serializer.EnableStrict).UniversalDecoder()
	for _, guide := range []string{"../docs/fleet-view.md", "../docs/dashboards.md"} {
		text, err := os.ReadFile(guide)
		require.NoError(t, err)
		files := 0
		for _, block := range yamlBlock.FindAllStringSubmatch(string(text), -1) {
			for _, doc := range yamlDocument.Split(block[1], -1) {
				if !strings.Contains(doc, "kind: AuthenticationConfiguration") {
					continue
				}
				files++
				var c apiserverapi.AuthenticationConfiguration
				_, _, err := decoder.Decode([]byte(doc), nil, &c)
				require.NoError(t, err, "%s:\n%s", guide, doc)
				require.Empty(t, validation.ValidateAuthenticationConfiguration(authenticationcel.NewDefaultCompiler(), &c,
					nil), "%s:\n%s", guide, doc)
				if guide != "../docs/dashboards.md" {
					continue
				}
				// Without the prefix, a dashboard's request holds all that the person may do in the cluster.
				for _, entry := range c.JWT {
					if slices.Contains(entry.Issuer.Audiences, "grafana") {
						require.Equal(t, "grafana:", ptr.Deref(entry.ClaimMappings.Username.Prefix, ""), "%s:\n%s", guide, doc)
						require.Equal(t, "grafana:", ptr.Deref(entry.ClaimMappings.Groups.Prefix, ""), "%s:\n%s", guide, doc)
					}
				}
			}
		}
		require.NotZero(t, files, "%s shows no AuthenticationConfiguration, and would pass for nothing", guide)
	}
}

// TestTheDashboardsGuideBindsTheDashboardRoleAlone checks the bindings that the admins' guide of the dashboards
// shows: each binds vexplain-hub-dashboard-reader, to a group with Grafana's prefix or to the fallback's account,
// and never to system:authenticated, which every prefixed token holds too.
func TestTheDashboardsGuideBindsTheDashboardRoleAlone(t *testing.T) {
	guide, err := os.ReadFile("../docs/dashboards.md")
	require.NoError(t, err)
	bindings := 0
	for _, block := range yamlBlock.FindAllStringSubmatch(string(guide), -1) {
		for _, doc := range yamlDocument.Split(block[1], -1) {
			// The guide's other files, such as Grafana's, write fields of the same names in other types, so the kind
			// is read first.
			var file struct {
				Kind string `json:"kind"`
			}
			require.NoError(t, yaml.Unmarshal([]byte(doc), &file), "%s", doc)
			if file.Kind != "ClusterRoleBinding" && file.Kind != "RoleBinding" {
				continue
			}
			// A RoleBinding has the same roleRef and subjects, so it is read as one too.
			var binding rbacv1.ClusterRoleBinding
			require.NoError(t, yaml.UnmarshalStrict([]byte(doc), &binding), "%s", doc)
			bindings++
			require.Equal(t, "vexplain-hub-dashboard-reader", binding.RoleRef.Name, "%s", doc)
			require.NotEmpty(t, binding.Subjects, "%s", doc)
			for _, subject := range binding.Subjects {
				switch subject.Kind {
				case rbacv1.GroupKind:
					require.True(t, strings.HasPrefix(subject.Name, "grafana:"), "%s is bound without the prefix:\n%s",
						subject.Name, doc)
				case rbacv1.ServiceAccountKind:
					require.Equal(t, "vexplain-hub/vexplain-dashboards", subject.Namespace+"/"+subject.Name, "%s", doc)
				default:
					require.Fail(t, "a subject that is neither a group nor an account", "%s %s:\n%s", subject.Kind,
						subject.Name, doc)
				}
			}
		}
	}
	require.NotZero(t, bindings, "no binding was found, and the test would pass for nothing")
}

// typeLabel finds a value of the label that holds a record's type.
var typeLabel = regexp.MustCompile(`\b[0-9a-f]{40}\b`)

// TestTheUpgradeNotesNameTheFormerAnswers checks the labels by which docs/upgrading.md deletes the answers of the hub's
// collectors: the former types' at the end of the upgrade, and the new types' on the way back. A label of another type
// would delete evidence that is in use.
func TestTheUpgradeNotesNameTheFormerAnswers(t *testing.T) {
	guide, err := os.ReadFile("../docs/upgrading.md")
	require.NoError(t, err)
	upgrade, wayBack, found := strings.Cut(string(guide), "\n### The way back\n")
	require.True(t, found, "docs/upgrading.md has no section on the way back")

	answers := []string{evidence.TypeSBOM, evidence.TypeVulnerablePackages, "ch.bedag.vexplain.scanner.image-contents.v1"}
	former, current := make([]string, len(answers)), make([]string, len(answers))
	for i, answer := range answers {
		require.NotEqual(t, answer, evidenceschema.FormerType(answer), "%s has no former name", answer)
		former[i] = fleetv1alpha1.TypeLabelValue(evidenceschema.FormerType(answer))
		current[i] = fleetv1alpha1.TypeLabelValue(answer)
	}
	require.Equal(t, former, typeLabel.FindAllString(upgrade, -1))
	require.Equal(t, current, typeLabel.FindAllString(wayBack, -1))
}

// renamedType finds a former name of a type and the name of now, in the table of internal/evidenceschema.
var renamedType = regexp.MustCompile(`(?m)^\t"(ch\.[^"]+)": +"(ch\.[^"]+)",$`)

// renamedTypeRow finds the same pair in a row of a guide's table.
var renamedTypeRow = regexp.MustCompile("(?m)^\\| `(ch\\.[^`]+)` \\| `(ch\\.[^`]+)` \\|$")

// formerNamesGrep finds the pattern by which docs/upgrading.md searches manifests for former names.
var formerNamesGrep = regexp.MustCompile(`(?m)^grep -rnE '([^']+)' <folder>$`)

// renamed returns the types that were renamed, the former name and then the name of now.
func renamed(t *testing.T) [][]string {
	t.Helper()
	code, err := os.ReadFile("../internal/evidenceschema/former.go")
	require.NoError(t, err)
	pairs := renamedType.FindAllStringSubmatch(string(code), -1)
	require.NotEmpty(t, pairs, "no renamed type was found, and the page would pass for nothing")
	for i, pair := range pairs {
		require.Equal(t, pair[2], evidenceschema.CurrentType(pair[1]))
		pairs[i] = pair[1:]
	}
	return pairs
}

// TestTheUpgradeNotesNameTheRenamedTypes checks that the table of docs/upgrading.md has each type that was renamed,
// with both names, and no other.
func TestTheUpgradeNotesNameTheRenamedTypes(t *testing.T) {
	guide, err := os.ReadFile("../docs/upgrading.md")
	require.NoError(t, err)
	rows := renamedTypeRow.FindAllStringSubmatch(string(guide), -1)
	for i, row := range rows {
		rows[i] = row[1:]
	}
	require.ElementsMatch(t, renamed(t), rows)
}

// TestTheUpgradeNotesFindTheFormerNames checks the pattern by which docs/upgrading.md finds former names: a name that
// it missed would stay in a condition or a validation, which then decides wrongly without a sign.
func TestTheUpgradeNotesFindTheFormerNames(t *testing.T) {
	guide, err := os.ReadFile("../docs/upgrading.md")
	require.NoError(t, err)
	command := formerNamesGrep.FindStringSubmatch(string(guide))
	require.NotNil(t, command, "docs/upgrading.md has no command that finds the former names")
	pattern, err := regexp.CompilePOSIX(command[1])
	require.NoError(t, err)
	for _, pair := range renamed(t) {
		require.Equal(t, pair[0], pattern.FindString("type: "+pair[0]+" # the type"))
		require.False(t, pattern.MatchString(pair[1]), "the pattern finds %s", pair[1])
	}
	require.False(t, pattern.MatchString("ch.bedag.vexplain.triage.v1alpha1"), "the triage type keeps its name")
}
