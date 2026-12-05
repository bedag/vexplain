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

package records_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/cluster"
	"github.com/bedag/vexplain/internal/apiserver/registry"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

func TestAHeartbeatIsAboutItsCollectorAndValidates(t *testing.T) {
	c := &configv1alpha1.Collector{}
	c.Name = "workloads"
	grace := int32(600)
	c.Spec.GraceSeconds = &grace
	c.Spec.Produces = []configv1alpha1.ProducedTypeOverride{{Type: presenceType, MaxAgeSeconds: 7200}}
	d := &records.Declared{
		Version: "1.2.3",
		Feeds:   []collector.Feed{{Name: "db", Version: "v1", BuiltTime: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}},
		Capabilities: collector.Capabilities{
			Kinds: []collector.Kind{{
				GroupKind: schema.GroupKind{Group: exampleGroup, Kind: imageKind}, Key: "digest", Scope: collector.KindScopeFleet,
			}},
			Produces: []collector.EvidenceType{
				{
					Type: presenceType, Subjects: []schema.GroupKind{{Group: exampleGroup, Kind: imageKind}},
					Resources: []schema.GroupKind{{Group: "apps", Kind: "Deployment"}}, MaxAge: time.Hour,
					Schema: []byte(`{"type":"object"}`),
				},
				{Type: plainType, Subjects: []schema.GroupKind{{Kind: "Namespace"}}},
			},
			Operations: []collector.Operation{{
				Name: "scan", Subject: schema.GroupKind{Group: exampleGroup, Kind: imageKind},
				Produces: []string{plainType}, When: collector.WhenOnRequest,
				Consumes: []collector.Consumed{{Type: presenceType, OnChange: collector.OnChangeIgnore}},
			}},
		},
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	stream := records.Stream{State: "Live", Since: now.Add(-time.Hour)}
	decl := records.DeclarationOf(c, d, stream)
	require.Equal(t, int32(600), decl.GraceSeconds)
	require.Equal(t, int64(7200), *decl.Types[1].MaxAgeSeconds, "spec.produces overrides the declared age")
	require.Nil(t, decl.Types[0].MaxAgeSeconds)
	require.Equal(t, int64(600), decl.Operations[0].TimeoutSeconds)

	rec, err := records.Heartbeat("workloads", decl, now)
	require.NoError(t, err)
	require.Equal(t, evidence.TypeCollector, rec.Type)
	require.Equal(t, collector.Ref{Group: "config.vexplain.bedag.ch", Kind: "Collector", Name: "workloads"}, rec.Subject)
	require.Empty(t, rec.Resources)
	require.Nil(t, rec.CoveragePercent)

	e, err := records.ClusterEvidence(rec, "workloads")
	require.NoError(t, err)
	require.Equal(t, "workloads-c4b05162fde0a343f391d3b687369090c3a94af1", e.Name)
	require.Empty(t, registry.Validate(evidenceKind(t, cluster.Kinds()), e))

	requireValid(t, rec)

	// The schema is a JSON value, not base64, and an untyped type has none.
	var raw struct{ Types []map[string]json.RawMessage }
	require.NoError(t, json.Unmarshal(rec.Data, &raw))
	require.JSONEq(t, `{"type":"object"}`, string(raw.Types[1]["schema"]))
	require.NotContains(t, raw.Types[0], "schema")

	back, err := records.DeclarationFrom(rec.Data)
	require.NoError(t, err)
	want := decl
	want.Stream.RenewTime = now
	require.Equal(t, want, back)

	// Another renewal changes the data, so that it is written.
	again, err := records.Heartbeat("workloads", decl, now.Add(time.Minute))
	require.NoError(t, err)
	require.NotEqual(t, records.Digest(rec), records.Digest(again))
}

// An input whose OnChange the collector leaves unset asks again, as the API says: the heartbeat names it Ask, which
// its schema takes.
func TestAnUnsetOnChangeIsAskInTheHeartbeat(t *testing.T) {
	d := &records.Declared{Version: "1.0.0", Capabilities: collector.Capabilities{
		Produces: []collector.EvidenceType{{Type: plainType,
			Subjects: []schema.GroupKind{{Group: exampleGroup, Kind: imageKind}}}},
		Operations: []collector.Operation{{
			Name: "scan", Subject: schema.GroupKind{Group: exampleGroup, Kind: imageKind},
			Produces: []string{plainType}, When: collector.WhenOnRequest,
			Consumes: []collector.Consumed{{Type: presenceType}},
		}},
	}}

	decl := records.DeclarationOf(&configv1alpha1.Collector{}, d, records.Stream{State: "None"})

	require.Equal(t, configv1alpha1.OnChangeAsk, decl.Operations[0].Consumes[0].OnChange)
	rec, err := records.Heartbeat("scanner", decl, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	requireValid(t, rec)
}

// requireValid requires that the data of rec, a heartbeat, validates against records.Schema.
func requireValid(t *testing.T, rec collector.Record) {
	t.Helper()
	var doc any
	require.NoError(t, json.Unmarshal(rec.Data, &doc))
	var schemaDoc any
	require.NoError(t, json.Unmarshal(records.Schema(), &schemaDoc))
	compiler := jsonschema.NewCompiler()
	require.NoError(t, compiler.AddResource("declaration.json", schemaDoc))
	sch, err := compiler.Compile("declaration.json")
	require.NoError(t, err)
	require.NoError(t, sch.Validate(doc))
}
