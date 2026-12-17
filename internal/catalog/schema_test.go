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

package catalog_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apiserver/pkg/cel/common"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/rules"
	"github.com/bedag/vexplain/sdk/evidence"
)

// A declaration's schema that keeps its types and operations under $defs is read by a rule through the refs.
func TestASchemaWithDefsTypesARule(t *testing.T) {
	s := catalog.Schema([]byte(`{"type": "object", "properties": {
		"types": {"type": "array", "items": {"$ref": "#/$defs/type"}},
		"operations": {"type": "array", "items": {"$ref": "#/$defs/operation"}}},
	"$defs": {
		"groupKind": {"type": "object", "properties": {"kind": {"type": "string"}}},
		"type": {"type": "object", "properties": {"type": {"type": "string"}}},
		"operation": {"type": "object", "properties": {"subject": {"$ref": "#/$defs/groupKind"},
			"timeoutSeconds": {"type": "integer"}}}}}`))
	require.NotNil(t, s)
	compile := func(condition string) error {
		_, err := rules.Compile(configv1alpha1.RuleSpec{
			Inputs:    []configv1alpha1.RuleInput{{Name: "d", Type: "example.declaration.v1alpha1"}},
			Condition: condition,
		}, rules.Declarations{Schemas: map[string]common.Schema{"d": s}})
		return err
	}
	require.NoError(t, compile("d.types.exists(t, t.type == 'x')"))
	require.NoError(t, compile("d.operations.exists(o, o.subject.kind == 'Image' && o.timeoutSeconds > 60)"))
	require.ErrorContains(t, compile("d.typez.size() > 0"), "undefined field 'typez'")
}

func TestASchemaThatDoesntReadIsUntyped(t *testing.T) {
	// multiplying refers to each definition twice from the one before it, so that inlining it would take 2^40 copies.
	var multiplying strings.Builder
	multiplying.WriteString(`{"$ref": "#/$defs/d0", "$defs": {`)
	for i := range 40 {
		fmt.Fprintf(&multiplying, `"d%d": {"type": "object", "properties": {"a": {"$ref": "#/$defs/d%d"}, `+
			`"b": {"$ref": "#/$defs/d%d"}}}, `, i, i+1, i+1)
	}
	multiplying.WriteString(`"d40": {"type": "string"}}}`)
	for name, raw := range map[string]string{
		"a remote $ref": `{"type": "object", "properties": {"a": {"$ref": "https://schemas.example/a.json"}}}`,
		"a cycle of refs": `{"$ref": "#/$defs/node", "$defs": {"node": {"type": "object", "properties": {` +
			`"children": {"type": "array", "items": {"$ref": "#/$defs/node"}}}}}}`,
		"a ref to no definition":      `{"type": "object", "properties": {"a": {"$ref": "#/$defs/missing"}}}`,
		"not JSON":                    `{"type": `,
		"a keyword that doesn't read": `{"type": "object", "properties": {"n": {"type": "integer", "exclusiveMinimum": 0}}}`,
		"refs past the most copies":   multiplying.String(),
	} {
		t.Run(name, func(t *testing.T) {
			require.Nil(t, catalog.Schema([]byte(raw)))
		})
	}
}

// JSON Schema needs no type beside a list of allowed values, so collectors leave it out.
func TestAListOfTextsReadsAsText(t *testing.T) {
	s := catalog.Schema([]byte(`{"type": "object", "properties": {
		"state": {"enum": ["On", "Off"]},
		"gaps": {"type": "array", "items": {"enum": ["NoAddress"]}},
		"way": {"$ref": "#/$defs/way", "description": "how"},
		"mixed": {"enum": ["On", 1]}},
	"$defs": {"way": {"enum": ["In", "Out"]}}}`))
	require.NotNil(t, s)
	compile := func(condition string) error {
		_, err := rules.Compile(configv1alpha1.RuleSpec{
			Inputs:    []configv1alpha1.RuleInput{{Name: "d", Type: "example.gaps.v1alpha1"}},
			Condition: condition,
		}, rules.Declarations{Schemas: map[string]common.Schema{"d": s}})
		return err
	}
	require.NoError(t, compile("d.state == 'On' && 'NoAddress' in d.gaps && d.way.startsWith('I')"))
	require.ErrorContains(t, compile("d.state == 1"), "no matching overload")
	require.ErrorContains(t, compile("d.mixed == 'On'"), "undefined field 'mixed'")
}

// The fields of the built-in types that list their texts without a type.
func TestARuleReadsEveryListOfTextsOfTheBuiltInTypes(t *testing.T) {
	secrets, err := os.ReadFile("../../collectors/config-secrets/internal/secrets/schema/" +
		"ch.bedag.vexplain.config-secrets.v1alpha1.json")
	require.NoError(t, err)
	of := func(evidenceType string) []byte {
		raw, ok := evidence.Schema(evidenceType)
		require.True(t, ok)
		return raw
	}
	for condition, raw := range map[string][]byte{
		"d.external.unchecked.exists(u, u == 'NoAddress')":                                     of(evidence.TypeExposure),
		"d.external.entryPoints.exists(e, e.protocol == 'TCP')":                                of(evidence.TypeExposure),
		"d.internalReach == 'Cluster'":                                                         of(evidence.TypeExposure),
		"d.unseen.exists(u, u == 'IPBlock')":                                                   of(evidence.TypeExposure),
		"d.digestKind == 'RepoDigest'":                                                         of(evidence.TypePresence),
		"d.workloads.exists(w, w.pods.exists(p, p.containers.exists(c, c.kind == 'Sidecar')))": of(evidence.TypePresence),
		"d.platforms.exists(p, p.document.format == 'syft-json')":                              of(evidence.TypeSBOM),
		"d.keys.exists(k, k.readBy.exists(r, 'env' in r.via))":                                 secrets,
	} {
		_, err := rules.Compile(configv1alpha1.RuleSpec{
			Inputs:    []configv1alpha1.RuleInput{{Name: "d", Type: "example.built-in.v1alpha1"}},
			Condition: condition,
		}, rules.Declarations{Schemas: map[string]common.Schema{"d": catalog.Schema(raw)}})
		require.NoError(t, err, condition)
	}
}
