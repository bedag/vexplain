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
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/kube-openapi/pkg/common"
	"k8s.io/kube-openapi/pkg/validation/spec"

	"github.com/bedag/vexplain/internal/apiserver/openapi"
)

const (
	fKind, fName, fSource, fSubject = "kind", "name", "source", "subject"
	clusterPkg                      = "github.com/bedag/vexplain/api/cluster/v1alpha1."
	fleetPkg                        = "github.com/bedag/vexplain/api/fleet/v1alpha1."
)

func definitions() map[string]common.OpenAPIDefinition {
	return openapi.GetOpenAPIDefinitions(func(path string) spec.Ref { return spec.MustCreateRef(path) })
}

var evidenceRequired = []string{"type", fSource, "time", fSubject, "data"}

// requiredFields are the fields that each kind's schema requires; phase 2's strategies enforce the rest of the bounds.
var requiredFields = map[string][]string{
	clusterPkg + "ObjectRef":             {fKind, fName},
	clusterPkg + "Evidence":              evidenceRequired,
	clusterPkg + "ReportScope":           {"apiVersion", fKind, fName},
	clusterPkg + "ReportSummary":         {"pass", "fail", "warn", "error", "skip"},
	clusterPkg + "ReportResult":          {fSource, "policy", "result"},
	clusterPkg + "ResourceReport":        {"scope", "summary"},
	clusterPkg + "ClusterResourceReport": {"scope", "summary"},
	fleetPkg + "ObjectRef":               {fKind, fName},
	fleetPkg + "Evidence":                evidenceRequired,
	fleetPkg + "Result":                  {"playbook", fSubject, "resource", "outcome", "time"},
}

func TestEveryKindHasADefinition(t *testing.T) {
	defs := definitions()
	for _, k := range []string{"Evidence", "EvidenceList", "ResourceReport", "ResourceReportList", "ClusterResourceReport", "ClusterResourceReportList"} {
		require.Contains(t, defs, clusterPkg+k)
	}
	for _, k := range []string{"Evidence", "EvidenceList", "Result", "ResultList"} {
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
