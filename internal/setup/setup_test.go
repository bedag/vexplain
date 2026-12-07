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
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/bedag/vexplain/internal/setup"
)

// An empty namespace means every namespace to the manager's cache, so the cache of Secrets would
// span the cluster. Register checks its options before it uses the manager, so the test needs
// none.
func TestRegisterRefusesAnEmptyOperatorNamespace(t *testing.T) {
	err := setup.Register(nil, setup.Options{})

	require.ErrorContains(t, err, "operator namespace")
}

func TestTheSchemeKnowsNoGroupOfTheOldPlanes(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, setup.AddToScheme(scheme))
	require.True(t, scheme.IsGroupRegistered("config.vexplain.bedag.ch"))
	require.False(t, scheme.IsGroupRegistered("inventory.vexplain.bedag.ch"))
}

// The triage plane's records are the triage group's, which the triage controller reads and writes.
func TestTheSchemeKnowsTheTriageGroup(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, setup.AddToScheme(scheme))
	require.True(t, scheme.IsGroupRegistered("triage.vexplain.bedag.ch"))
}

// The engine reads the hub's evidence and writes its results, of the fleet group, and the collectors' streams write their
// records into the spoke API server, of the cluster group: the manager's client knows both.
func TestTheSchemeKnowsBothGroups(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, setup.AddToScheme(scheme))
	require.True(t, scheme.IsGroupRegistered("fleet.vexplain.bedag.ch"))
	require.True(t, scheme.IsGroupRegistered("cluster.vexplain.bedag.ch"))
}
