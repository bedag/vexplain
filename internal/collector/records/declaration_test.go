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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/sdk/collector"
)

func TestADeclarationHoldsWhatTheCollectorDeclaresAndTheSpecOverrides(t *testing.T) {
	c := &configv1alpha1.Collector{}
	c.Name = "workloads"
	grace := int32(600)
	c.Spec.GraceSeconds = &grace
	const agedType, ageless = "com.example.aged.v1alpha1", "com.example.ageless.v1alpha1"
	c.Spec.Produces = []configv1alpha1.ProducedTypeOverride{
		{Type: presenceType, MaxAgeSeconds: 7200}, // longer than declared
		{Type: agedType, MaxAgeSeconds: 1800},     // shorter
		{Type: plainType, MaxAgeSeconds: 900},     // none declared
	}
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
				{Type: agedType, Subjects: []schema.GroupKind{{Kind: "Namespace"}}, MaxAge: time.Hour},
				{Type: ageless, Subjects: []schema.GroupKind{{Kind: "Namespace"}}},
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
	ages := map[string]*int64{}
	for _, declared := range decl.Types {
		ages[declared.Type] = declared.MaxAgeSeconds
	}
	require.Equal(t, map[string]*int64{
		presenceType: ptr.To[int64](3600), // a longer one leaves the declared age
		agedType:     ptr.To[int64](1800),
		plainType:    ptr.To[int64](900),
		ageless:      nil,
	}, ages)
	require.Equal(t, int64(600), decl.Operations[0].TimeoutSeconds)

}

// An input whose OnChange the collector leaves unset asks again, as the API says: the declaration names it Ask.
func TestAnUnsetOnChangeIsAskInTheDeclaration(t *testing.T) {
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
}
