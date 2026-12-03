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

package setup_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/setup"
)

// operatorNamespace is the namespace the manager of these tests runs in.
const operatorNamespace = "vexplain-system"

// No cache of the manager selects its label.
func TestTheManagersCacheHoldsNoLLMKey(t *testing.T) {
	key := labels.Set{configv1alpha1.LLMAPIKeyLabel: "true"}
	for obj, by := range setup.CacheOptions(operatorNamespace).ByObject {
		_, secret := obj.(*corev1.Secret)
		require.False(t, secret, "the manager's cache holds Secrets")
		require.False(t, by.Label != nil && by.Label.Matches(key), "the cache of %T selects the LLM key's label", obj)
	}
}

// The manager links none of the model code, so that a scan of its image reports no model client and its libraries,
// and not the AgentProfile controller, which no binary runs until the triage plane returns.
func TestTheManagerLinksNoModelCode(t *testing.T) {
	list := exec.Command("go", "list", "-deps", "./cmd")
	list.Dir = filepath.Join("..", "..")
	out, err := list.Output()
	require.NoError(t, err, "go list -deps ./cmd")
	const module = "github.com/bedag/vexplain/"
	var own []string
	for pkg := range strings.FieldsSeq(string(out)) {
		if name, ok := strings.CutPrefix(pkg, module); ok {
			own = append(own, name)
		}
	}
	require.Contains(t, own, "internal/controller/config")
	for _, pkg := range own {
		require.NotContains(t, []string{"internal/agent/models", "internal/agent/profile", "internal/llm"}, pkg,
			"the manager links %s", pkg)
	}
}
