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

package check_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/check"
	"github.com/bedag/vexplain/internal/agent/ledger"
)

// sampleTriage returns the triage section of the sample playbook container-cves in config/samples, which an admin
// copies: the sample is read as the API server reads a manifest, with no field that the type doesn't know.
func sampleTriage(t *testing.T) *configv1beta1.PlaybookTriage {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "samples", "config_v1beta1_playbook.yaml"))
	require.NoError(t, err)
	for doc := range strings.SplitSeq(string(data), "\n---\n") {
		var playbook configv1beta1.Playbook
		require.NoError(t, yaml.UnmarshalStrict([]byte(doc), &playbook))
		if playbook.Name == "container-cves" {
			require.NotNil(t, playbook.Spec.Triage, "the sample playbook has a triage section")
			return playbook.Spec.Triage
		}
	}
	require.FailNow(t, "config/samples holds no playbook container-cves")
	return nil
}

// The conditions and the validations of the sample compile, and hold what the sample says: only open cases, and a pass
// or a skip that rests on a fresh SBOM that covers the image and on an advisory page that was fetched.
func TestTheSamplePlaybooksTriageSection(t *testing.T) {
	triage := sampleTriage(t)

	conditions, err := cases.CompileConditions(triage.MatchConditions)
	require.NoError(t, err)
	open, err := conditions.Match(theCase)
	require.NoError(t, err)
	require.True(t, open)
	settled := theCase
	settled.Results = cases.Results{Pass: 2, Clusters: 1, Namespaces: 1, Resources: 2}
	open, err = conditions.Match(settled)
	require.NoError(t, err)
	require.False(t, open, "a case without a result that warns is no case")

	v, err := check.Compile(triage)
	require.NoError(t, err)
	names := make([]string, len(triage.Validations))
	for i, validation := range triage.Validations {
		names[i] = validation.Name
	}
	covered := []ledger.Entry{sbom(ev1, 95), given(ev2), call(ev3, true)}
	require.Empty(t, check.Check(citing(pass, ev1, ev3), theCase, covered, "", v))
	require.Empty(t, check.Check(citing(skip, ev1, ev3), theCase, covered, "", v))

	// Without an advisory page, and with an SBOM that covers too little, a pass is refused, and a fail is not.
	require.Equal(t, []string{names[1]}, checks(check.Check(citing(pass, ev1), theCase, covered, "", v)))
	sparse := []ledger.Entry{sbom(ev1, 80), given(ev2), call(ev3, true)}
	require.Equal(t, []string{names[0]}, checks(check.Check(citing(pass, ev1, ev3), theCase, sparse, "", v)))
	require.Empty(t, check.Check(citing(fail, ev1), theCase, sparse, "", v))

	// A stale SBOM that a pass cites counts as nothing, even where a fresh one is in the ledger: the validations ask for
	// fresh records.
	both := []ledger.Entry{sbom(ev1, 95), stale(sbom(ev2, 95)), call(ev3, true)}
	require.Equal(t, []string{names[1]}, checks(check.Check(citing(pass, ev2, ev3), theCase, both, "", v)))
	allStale := []ledger.Entry{stale(sbom(ev1, 95)), call(ev3, true)}
	require.Equal(t, names, checks(check.Check(citing(pass, ev1, ev3), theCase, allStale, "", v)))
}
