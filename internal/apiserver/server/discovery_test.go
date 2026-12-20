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

package server_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/client-go/discovery"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/server"
)

// served is what discovery says of a resource.
type served struct {
	Singular string
	Short    []string
	Kind     string
}

// TestDiscoveryNamesEachKindOnce checks that each server's resources carry the names that say whose server holds
// them, so that kubectl get evidence finds nothing to confuse with another server's records.
func TestDiscoveryNamesEachKindOnce(t *testing.T) {
	for _, tc := range []struct {
		mode server.Mode
		gv   string
		want map[string]served
	}{
		{server.ModeSpoke, clusterv1alpha1.SchemeGroupVersion.String(), map[string]served{
			"spokeevidences":       {"spokeevidence", []string{"sev"}, "SpokeEvidence"},
			resourceReports:        {"resourcereport", []string{"rr"}, "ResourceReport"},
			clusterResourceReports: {"clusterresourcereport", []string{"crr"}, "ClusterResourceReport"},
		}},
		{server.ModeHub, fleetv1alpha1.SchemeGroupVersion.String(), map[string]served{
			"hubevidences":  {"hubevidence", []string{"hev"}, "HubEvidence"},
			results:         {"result", nil, "Result"},
			"ledgerentries": {"ledgerentry", nil, "LedgerEntry"},
			heartbeats:      {"collectorheartbeat", nil, "CollectorHeartbeat"},
			evidenceRows:    {"evidencerow", []string{"er"}, "EvidenceRow"},
		}},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			_, config := start(t, tc.mode, newSQLite(t))
			list, err := discovery.NewDiscoveryClientForConfigOrDie(config).ServerResourcesForGroupVersion(tc.gv)
			require.NoError(t, err)
			got := map[string]served{}
			for _, r := range list.APIResources {
				got[r.Name] = served{r.SingularName, r.ShortNames, r.Kind}
			}
			require.Equal(t, tc.want, got)
		})
	}
}
