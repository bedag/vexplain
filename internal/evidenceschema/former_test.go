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
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/internal/evidenceschema"
)

func TestCurrentType(t *testing.T) {
	for former, current := range map[string]string{
		"ch.bedag.vexplain.config-secrets.v1alpha1":         "ch.bedag.vexplain.config-secrets.v1",
		"ch.bedag.vexplain.exposure.v1alpha1":               "ch.bedag.vexplain.exposure.v1",
		"ch.bedag.vexplain.presence.v1alpha1":               "ch.bedag.vexplain.presence.v1",
		"ch.bedag.vexplain.sbom.v1alpha1":                   "ch.bedag.vexplain.sbom.v1",
		"ch.bedag.vexplain.scanner.image-contents.v1alpha1": "ch.bedag.vexplain.scanner.image-contents.v1",
		"ch.bedag.vexplain.vulnerable-packages.v1alpha1":    "ch.bedag.vexplain.vulnerable-packages.v1",
	} {
		require.Equal(t, current, evidenceschema.CurrentType(former))
		require.Equal(t, former, evidenceschema.FormerType(current))
	}
	for _, other := range []string{"ch.bedag.vexplain.triage.v1alpha1", "com.example.sbom.v1alpha1", ""} {
		require.Equal(t, other, evidenceschema.CurrentType(other))
		require.Equal(t, other, evidenceschema.FormerType(other))
	}
}
