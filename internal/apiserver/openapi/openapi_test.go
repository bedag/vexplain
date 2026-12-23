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

package openapi_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	openapinamer "k8s.io/apiserver/pkg/endpoints/openapi"
	"k8s.io/kube-openapi/pkg/common"
	"k8s.io/kube-openapi/pkg/validation/spec"

	clusterv1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/openapi"
	"github.com/bedag/vexplain/sdk/evidence"
)

const (
	fKind, fName, fSource, fSubject, fTime = "kind", "name", "source", "subject", "time"
	clusterPkg                             = "ch.bedag.vexplain.cluster.v1alpha1."
	fleetPkg                               = "ch.bedag.vexplain.fleet.v1alpha1."
)

func definitions() map[string]common.OpenAPIDefinition {
	return openapi.GetOpenAPIDefinitions(func(path string) spec.Ref { return spec.MustCreateRef(path) })
}

// evidenceKinds are the kind of the evidence of each group's package.
var evidenceKinds = map[string]string{clusterPkg: "SpokeEvidence", fleetPkg: "HubEvidence"}

var evidenceRequired = []string{"type", fSource, fTime, fSubject}

// requiredFields are the fields that each kind's schema requires; the API servers' strategies enforce the rest of the bounds.
var requiredFields = map[string][]string{
	clusterPkg + "ObjectRef":             {fKind, fName},
	clusterPkg + "SpokeEvidence":         evidenceRequired,
	clusterPkg + "ReportScope":           {"apiVersion", fKind, fName},
	clusterPkg + "ReportSummary":         {"pass", "fail", "warn", "error", "skip"},
	clusterPkg + "ReportResult":          {fSource, "policy", "result"},
	clusterPkg + "ResourceReport":        {"scope", "summary"},
	clusterPkg + "ClusterResourceReport": {"scope", "summary"},
	fleetPkg + "ObjectRef":               {fKind, fName},
	fleetPkg + "HubEvidence":             evidenceRequired,
	fleetPkg + "Result":                  {"playbook", fSubject, "resource", "outcome", fTime},
	fleetPkg + "LedgerEntry":             {"assessment", "attempt", "id", "entryKind", "callResult", fTime},
	fleetPkg + "LedgerRecord":            evidenceRequired,
	fleetPkg + "CollectorHeartbeat":      {"cluster", "collector", "graceSeconds"},
	fleetPkg + "EvidenceRow":             {"type"},
}

func TestEveryKindHasADefinition(t *testing.T) {
	defs := definitions()
	for _, k := range []string{"SpokeEvidence", "SpokeEvidenceList", "ResourceReport", "ResourceReportList", "ClusterResourceReport", "ClusterResourceReportList"} {
		require.Contains(t, defs, clusterPkg+k)
	}
	for _, k := range []string{"HubEvidence", "HubEvidenceList", "Result", "ResultList", "LedgerEntry", "LedgerEntryList", "CollectorHeartbeat", "CollectorHeartbeatList", "EvidenceRow", "EvidenceRowList"} {
		require.Contains(t, defs, fleetPkg+k)
	}
}

func TestEveryDependencyHasADefinition(t *testing.T) {
	defs := definitions()
	for name, def := range defs {
		for _, dep := range def.Dependencies {
			require.Contains(t, defs, dep, "dependency of %s", name)
		}
	}
}

func TestEachKindRequiresItsFields(t *testing.T) {
	defs := definitions()
	for name, want := range requiredFields {
		require.Contains(t, defs, name)
		require.ElementsMatch(t, want, defs[name].Schema.Required, name)
	}
}

func TestTheTypeOfEvidenceFollowsTheSDKsPattern(t *testing.T) {
	defs := definitions()
	for pkg, kind := range evidenceKinds {
		require.Equal(t, evidence.TypePattern, defs[pkg+kind].Schema.Properties["type"].Pattern, pkg)
	}
	require.Equal(t, evidence.TypePattern, defs[fleetPkg+"LedgerRecord"].Schema.Properties["type"].Pattern)
}

func TestEveryStringListAndMapOfTheGroupsHasABound(t *testing.T) {
	for name, def := range definitions() {
		if !strings.HasPrefix(name, clusterPkg) && !strings.HasPrefix(name, fleetPkg) {
			continue
		}
		_, hasMeta := def.Schema.Properties["metadata"]
		for prop, s := range def.Schema.Properties {
			switch {
			case hasMeta && (prop == "apiVersion" || prop == "kind"), strings.HasSuffix(name, "List") && prop == "items":
			case prop == "binaryData":
				// The request limit bounds it: no schema bound could stop a request before the body is read.
			case name == fleetPkg+"LedgerEntry" && prop == "output":
				// The kind's invariants bound it, by its bytes, where a schema would count its characters in base64.
			case s.Type.Contains("string"):
				require.True(t, s.MaxLength != nil || len(s.Enum) > 0, "%s.%s needs maxLength or enum", name, prop)
			case s.Type.Contains("array"):
				require.NotNil(t, s.MaxItems, "%s.%s needs maxItems", name, prop)
			case s.Type.Contains("object") && s.AdditionalProperties != nil && s.AdditionalProperties.Schema != nil:
				require.NotNil(t, s.MaxProperties, "%s.%s needs maxProperties", name, prop)
				// openapi-gen writes the values' bound in an allOf entry of the property. Only strings need one.
				values := []*spec.Schema{s.AdditionalProperties.Schema}
				for _, entry := range s.AllOf {
					if ap := entry.AdditionalProperties; ap != nil && ap.Schema != nil {
						values = append(values, ap.Schema)
					}
				}
				isString, bounded := false, false
				for _, v := range values {
					isString = isString || v.Type.Contains("string")
					bounded = bounded || v.MaxLength != nil
				}
				require.True(t, bounded || !isString, "%s.%s needs its values' maxLength", name, prop)
			}
		}
	}
}

// The server's definition namer looks definitions up by the scheme's model name, so each kind must resolve through it.
func TestTheServersNamerFindsEveryKind(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, clusterv1.AddToScheme(scheme))
	require.NoError(t, fleetv1.AddToScheme(scheme))
	defs := definitions()
	namer := openapinamer.NewDefinitionNamer(scheme)
	for gvk := range scheme.AllKnownTypes() {
		if gvk.Group == "" || !strings.HasSuffix(gvk.Group, "vexplain.bedag.ch") {
			continue
		}
		model, err := scheme.ToOpenAPIDefinitionName(gvk)
		require.NoError(t, err)
		name, ext := namer.GetDefinitionName(model)
		require.Contains(t, defs, name, gvk.String())
		require.NotNil(t, ext["x-kubernetes-group-version-kind"], gvk.String())
	}
}

func TestEvidenceDataIsAtomicForMerge(t *testing.T) {
	for pkg, kind := range evidenceKinds {
		data := definitions()[pkg+kind].Schema.Properties["data"]
		require.Equal(t, "atomic", data.Extensions["x-kubernetes-map-type"], pkg)
	}
}
