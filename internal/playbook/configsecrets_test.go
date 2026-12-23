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

package playbook_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
	"github.com/bedag/vexplain/sdk/evidence"
)

// The use case of the config-secrets collector ships beside it, for an admin to apply: its Rules and its Playbook, in
// use-case, which read the collector's type, whose schema types their CEL.
const (
	configSecretsDir  = "../../collectors/config-secrets"
	configSecretsType = "ch.bedag.vexplain.config-secrets.v1alpha1"
)

// documents decodes each YAML document of the file at path.
func documents[T any](t *testing.T, path string) []*T {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	decoder := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(raw), 4096)
	var docs []*T
	for {
		doc := new(T)
		err := decoder.Decode(doc)
		if errors.Is(err, io.EOF) {
			return docs
		}
		require.NoError(t, err)
		docs = append(docs, doc)
	}
}

// configSecretsPlan compiles the use case's Playbook with its Rules, and a catalog in which the collector declares its
// type, about ConfigMaps, with its schema.
func configSecretsPlan(t *testing.T) (*playbook.Plan, *playbooktest.Catalog) {
	t.Helper()
	rules := map[string]*configv1alpha1.Rule{}
	for _, rule := range documents[configv1alpha1.Rule](t, filepath.Join(configSecretsDir, "use-case", "rules.yaml")) {
		rules[rule.Name] = rule
	}
	playbooks := documents[configv1alpha1.Playbook](t, filepath.Join(configSecretsDir, "use-case", "playbook.yaml"))
	require.Len(t, playbooks, 1)
	raw, err := os.ReadFile(filepath.Join(configSecretsDir, "internal", "secrets", "schema", configSecretsType+".json"))
	require.NoError(t, err)
	typed := catalog.Schema(raw)
	require.NotNil(t, typed, "the schema reads as the type of the rules' input")
	configMaps := schema.GroupKind{Kind: "ConfigMap"}
	c := playbooktest.NewCatalog()
	c.SetType(configSecretsType, playbook.Type{Subjects: []schema.GroupKind{configMaps}, Schema: typed,
		Withheld: evidenceschema.MarksIn(raw).Withheld})
	// The playbook reports on the ConfigMap, and on every kind of workload that the built-in collectors name but pods.
	kinds := playbooktest.Kinds{configMaps: true}
	report := []configv1alpha1.GroupKind{playbooktest.APIKind(configMaps)}
	for _, kind := range evidence.WorkloadKinds {
		if kind.Kind != "Pod" {
			kinds[kind] = true
			report = append(report, playbooktest.APIKind(kind))
		}
	}
	require.Equal(t, report, playbooks[0].Spec.Report)

	plan, err := playbook.Compile(playbooks[0], rules, c, 0, kinds)
	require.NoError(t, err)
	require.True(t, plan.Readiness().Ready, plan.Readiness().Message)
	require.Equal(t, []string{"config-secret-known-format", "config-secret-suspicious-name", "config-secret-clean"},
		plan.Order())
	return plan, c
}

// The use case judges a ConfigMap by what the collector found in it: a value in a known credential format fails it,
// whatever else its keys hold; a key named like a credential alone warns; a ConfigMap whose every key the collector
// read, and none of which looks like a credential, passes; and one that the collector read in part is left open, since
// what it didn't read could hold one.
func TestTheConfigSecretsPlaybookJudgesAConfigMap(t *testing.T) {
	plan, c := configSecretsPlan(t)
	cm := playbook.Ref{Cluster: clusterA, Kind: "ConfigMap", Namespace: teamA, Name: "app-config"}
	for name, tc := range map[string]struct {
		data     string
		coverage int32
		want     playbook.Verdict
	}{
		"a key with a detector": {`{"keys": [
			{"key": "AWS_KEY", "detectors": ["aws-access-token"], "suspiciousName": false, "readBy": []},
			{"key": "DB_PASSWORD", "detectors": [], "suspiciousName": true,
				"readBy": [{"group": "apps", "kind": "Deployment", "name": "web", "via": ["envFrom"]}]}]}`, 100,
			playbook.Verdict{Resource: cm, Outcome: fail, Rule: "config-secret-known-format",
				Message:    "a value matches a known credential format: AWS_KEY (aws-access-token)",
				Properties: by(immediate, "config-secret-known-format")}},
		"a suspicious name alone": {`{"keys": [
			{"key": "DB_PASSWORD", "detectors": [], "suspiciousName": true, "readBy": []}]}`, 100,
			playbook.Verdict{Resource: cm, Outcome: warn, Rule: "config-secret-suspicious-name",
				Message: "a key is named like a credential: DB_PASSWORD"}},
		"no key, every one read": {`{"keys": []}`, 100,
			playbook.Verdict{Resource: cm, Outcome: pass, Rule: "config-secret-clean",
				Message: "no value or key name looks like a credential"}},
		"no key, some unread": {`{"keys": []}`, 75,
			playbook.Verdict{Resource: cm, Outcome: warn, Message: unsettled}},
	} {
		t.Run(name, func(t *testing.T) {
			r := record(t, cm, "config-secrets", tc.data)
			r.CoveragePercent = ptr.To(tc.coverage)
			r.Resources = []playbook.Ref{cm}
			ev := &playbooktest.Evidence{}
			ev.Set(configSecretsType, r)

			got, err := plan.Judge(t.Context(), playbook.Input{
				Subject: cm, Resources: []playbook.Ref{cm}, Evidence: ev, Now: now, MaxAge: c.MaxAge,
				Fresh:  func(source, cluster string) bool { return c.Fresh(source, cluster, now) },
				Expiry: c.Expiry,
			})

			require.NoError(t, err)
			require.Equal(t, []playbook.Verdict{tc.want}, got.Verdicts)
		})
	}
}
