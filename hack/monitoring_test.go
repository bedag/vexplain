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
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/yaml"
)

// defaultLines are the [PROMETHEUS] lines to switch on, by part: the hub's names a directory of its own, which adds
// what the hub's triage servers need to what every manager gets.
var defaultLines = map[string]string{"hub": "../../../prometheus-hub", "spoke": "../../../prometheus"}

const httpsPort = "https"

// renderMonitoring renders the default install with the [PROMETHEUS] line of each manager in lines switched on, with
// the kustomize that the Makefile pins, on a copy of config/ so that the working tree stays as it is. It returns the
// rendered objects by kind and name.
func renderMonitoring(t *testing.T, lines map[string]string) map[string]map[string]any {
	t.Helper()
	return renderConfig(t, "default", lines)
}

// renderConfig renders a directory of config/ the same way, with the same lines switched on.
func renderConfig(t *testing.T, dir string, lines map[string]string) map[string]map[string]any {
	t.Helper()
	kustomize := os.Getenv("KUSTOMIZE")
	if kustomize == "" {
		kustomize = filepath.Join("..", "bin", "kustomize")
	}
	kustomize, err := filepath.Abs(kustomize)
	require.NoError(t, err)
	_, err = os.Stat(kustomize)
	require.NoError(t, err, "make kustomize installs the pinned kustomize")

	tmp := t.TempDir()
	require.NoError(t, os.CopyFS(tmp, os.DirFS("../config")))
	for part, line := range lines {
		file := filepath.Join(tmp, part, "part", "manager", "kustomization.yaml")
		content, err := os.ReadFile(file)
		require.NoError(t, err)
		off := "#- " + line + "\n"
		require.Contains(t, string(content), off, "the [PROMETHEUS] line is commented out in the repository")
		on := strings.Replace(string(content), off, "- "+line+"\n", 1)
		require.NoError(t, os.WriteFile(file, []byte(on), 0o644))
	}

	out, err := exec.Command(kustomize, "build", filepath.Join(tmp, dir)).CombinedOutput()
	require.NoError(t, err, string(out))

	objects := map[string]map[string]any{}
	for doc := range strings.SplitSeq(string(out), "\n---\n") {
		var object map[string]any
		require.NoError(t, yaml.Unmarshal([]byte(doc), &object))
		metadata, _ := object["metadata"].(map[string]any)
		objects[object["kind"].(string)+"/"+metadata["name"].(string)] = object
	}
	return objects
}

// at reads the value at a path of keys and indexes, and fails the test when the path leads nowhere.
func at(t *testing.T, object any, path ...any) any {
	t.Helper()
	for _, step := range path {
		switch key := step.(type) {
		case string:
			m, ok := object.(map[string]any)
			require.True(t, ok, "no map at %v", step)
			object = m[key]
		case int:
			l, ok := object.([]any)
			require.True(t, ok && key < len(l), "no item %d", key)
			object = l[key]
		}
	}
	return object
}

// TestTheMonitoringRendersWithoutAFile checks that what config/prometheus ships reads its token from a Secret rather
// than from a file of the scraper's pod, which managed Prometheus setups refuse, and that every reference between the
// objects names the prefixed objects that each manager's part makes, in its own namespace.
func TestTheMonitoringRendersWithoutAFile(t *testing.T) {
	objects := renderMonitoring(t, defaultLines)
	kinds := slices.Sorted(maps.Keys(objects))
	require.Contains(t, kinds, "ClusterRole/vexplain-metrics-reader")

	for prefix, part := range map[string]struct{ namespace, component string }{
		"vexplain-hub-": {"vexplain-hub", "hub"}, "vexplain-": {"vexplain-system", "spoke"},
	} {
		namespace := part.namespace
		for _, name := range []string{"controller-manager", "collectors"} {
			require.Contains(t, kinds, "ServiceMonitor/"+prefix+name)
			require.Equal(t, namespace, at(t, objects["ServiceMonitor/"+prefix+name], "metadata", "namespace"))
		}
		monitor := objects["ServiceMonitor/"+prefix+"controller-manager"]
		// Its part's manager alone, should the parts share a namespace.
		require.Equal(t, part.component, at(t, monitor, "spec", "selector", "matchLabels", "app.kubernetes.io/component"))
		require.Equal(t, "https", at(t, monitor, "spec", "endpoints", 0, "scheme"))
		require.Equal(t, prefix+"metrics-scraper-token",
			at(t, monitor, "spec", "endpoints", 0, "authorization", "credentials", "name"))
		require.Equal(t, "http", at(t, objects["ServiceMonitor/"+prefix+"collectors"], "spec", "endpoints", 0, "port"))

		binding := objects["ClusterRoleBinding/"+prefix+"metrics-scraper"]
		require.Equal(t, "vexplain-metrics-reader", at(t, binding, "roleRef", "name"))
		require.Equal(t, prefix+"metrics-scraper", at(t, binding, "subjects", 0, "name"))
		require.Equal(t, namespace, at(t, binding, "subjects", 0, "namespace"))

		secret := objects["Secret/"+prefix+"metrics-scraper-token"]
		require.Equal(t, prefix+"metrics-scraper",
			at(t, secret, "metadata", "annotations", "kubernetes.io/service-account.name"))
		require.Contains(t, kinds, "ServiceAccount/"+prefix+"metrics-scraper")

		// Only the kubebuilder labels: no label that belongs to one platform's Prometheus.
		for _, key := range []string{"ServiceMonitor/" + prefix + "controller-manager",
			"ServiceMonitor/" + prefix + "collectors", "Secret/" + prefix + "metrics-scraper-token",
			"ServiceAccount/" + prefix + "metrics-scraper", "ClusterRoleBinding/" + prefix + "metrics-scraper"} {
			have, _ := at(t, objects[key], "metadata").(map[string]any)["labels"].(map[string]any)
			for label := range have {
				require.True(t, strings.HasPrefix(label, "app.kubernetes.io/") || label == "control-plane",
					"%s carries the label %s", key, label)
			}
		}
	}
	for key, object := range objects {
		if strings.HasPrefix(key, "ServiceMonitor/") {
			require.NotContains(t, mustMarshal(t, object), "bearerTokenFile", key)
		}
	}
}

// TestTheHubsTriageServersAreScrapedWithTheHubsToken checks that one ServiceMonitor covers vexplain-mcp and
// vexplain-agent, which the triage plane's part ships, with the token of the hub's scraper and no matchLabels, to which
// the part would add its own component.
func TestTheHubsTriageServersAreScrapedWithTheHubsToken(t *testing.T) {
	objects := renderMonitoring(t, defaultLines)
	monitor := objects["ServiceMonitor/vexplain-hub-triage"]
	require.NotNil(t, monitor)
	require.Equal(t, "vexplain-hub", at(t, monitor, "metadata", "namespace"))
	require.Nil(t, at(t, monitor, "spec", "selector", "matchLabels"))
	require.Equal(t, "metrics", at(t, monitor, "spec", "endpoints", 0, "port"))
	require.Equal(t, "https", at(t, monitor, "spec", "endpoints", 0, "scheme"))
	require.Equal(t, "vexplain-hub-metrics-scraper-token",
		at(t, monitor, "spec", "endpoints", 0, "authorization", "credentials", "name"))
	require.Contains(t, objects, "Secret/vexplain-hub-metrics-scraper-token")
	// The spoke's part has no such servers, and so no such monitor.
	require.NotContains(t, objects, "ServiceMonitor/vexplain-triage")
}

// TestEachServiceMonitorFindsItsServices checks, over the same render, that the selector and the port of each
// ServiceMonitor match exactly the Services that it is for, in the namespaces that it names, and else in its own.
func TestEachServiceMonitorFindsItsServices(t *testing.T) {
	objects := renderMonitoring(t, defaultLines)
	for monitorName, want := range map[string]struct {
		port     string
		services []string
	}{
		"vexplain-hub-controller-manager": {httpsPort, []string{"vexplain-hub-controller-manager-metrics-service"}},
		"vexplain-controller-manager":     {httpsPort, []string{"vexplain-controller-manager-metrics-service"}},
		"vexplain-hub-triage":             {"metrics", []string{"vexplain-agent", "vexplain-mcp"}},
		"vexplain-hub-apiserver":          {httpsPort, []string{"vexplain-hub-apiserver"}},
	} {
		monitor := objects["ServiceMonitor/"+monitorName]
		var spec struct {
			Selector          metav1.LabelSelector `json:"selector"`
			NamespaceSelector struct {
				MatchNames []string `json:"matchNames"`
			} `json:"namespaceSelector"`
			Endpoints []struct {
				Port string `json:"port"`
			} `json:"endpoints"`
		}
		raw, err := yaml.Marshal(monitor["spec"])
		require.NoError(t, err)
		require.NoError(t, yaml.Unmarshal(raw, &spec))
		selector, err := metav1.LabelSelectorAsSelector(&spec.Selector)
		require.NoError(t, err)
		namespaces := spec.NamespaceSelector.MatchNames
		if len(namespaces) == 0 {
			namespaces = []string{at(t, monitor, "metadata", "namespace").(string)}
		}

		var found []string
		for key, object := range objects {
			name, isService := strings.CutPrefix(key, "Service/")
			if !isService || !slices.Contains(namespaces, at(t, object, "metadata", "namespace").(string)) {
				continue
			}
			var service corev1.Service
			raw, err := yaml.Marshal(object)
			require.NoError(t, err)
			require.NoError(t, yaml.Unmarshal(raw, &service))
			if !selector.Matches(labels.Set(service.Labels)) {
				continue
			}
			found = append(found, name)
			require.True(t, slices.ContainsFunc(service.Spec.Ports, func(p corev1.ServicePort) bool {
				return p.Name == spec.Endpoints[0].Port
			}), "%s has no port %s", name, spec.Endpoints[0].Port)
		}
		require.ElementsMatch(t, want.services, found, monitorName)
		require.Equal(t, want.port, spec.Endpoints[0].Port, monitorName)
	}
}

// TestTheMonitoringFileAddsWhatTheLinesAdd checks that what kustomize builds of config/monitoring, which a release
// carries as monitoring.yaml, is, object by object, what the install with the [PROMETHEUS] lines switched on has and
// the install without them lacks, and that the hub API server's ServiceMonitor keeps only vexplain's own series.
func TestTheMonitoringFileAddsWhatTheLinesAdd(t *testing.T) {
	off := renderConfig(t, "default", nil)
	on := renderConfig(t, "default", defaultLines)
	file := renderConfig(t, "monitoring", nil)

	added := map[string]map[string]any{}
	for key, object := range on {
		if _, ok := off[key]; !ok {
			added[key] = object
		}
	}
	require.NotEmpty(t, added)
	require.ElementsMatch(t, slices.Collect(maps.Keys(added)), slices.Collect(maps.Keys(file)))
	for key, object := range added {
		require.Equal(t, mustMarshal(t, object), mustMarshal(t, file[key]), key)
	}
	for key := range file {
		require.NotContains(t, off, key, "install.yaml has it already")
	}

	monitor := file["ServiceMonitor/vexplain-hub-apiserver"]
	require.Equal(t, "keep", at(t, monitor, "spec", "endpoints", 0, "metricRelabelings", 0, "action"))
	require.Equal(t, "vexplain_.*", at(t, monitor, "spec", "endpoints", 0, "metricRelabelings", 0, "regex"))
	require.Nil(t, at(t, monitor, "spec", "selector", "matchLabels"))
}

func mustMarshal(t *testing.T, object any) string {
	t.Helper()
	out, err := yaml.Marshal(object)
	require.NoError(t, err)
	return string(out)
}
