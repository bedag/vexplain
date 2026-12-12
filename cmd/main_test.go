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

package main

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/internal/setup"
)

func TestOptionsComeFromTheEnvironmentOfTheManager(t *testing.T) {
	environment := map[string]string{
		"POD_NAMESPACE": "vexplain-ops",
		// The vulnerabilities collector is a collector of its own, which its Collector configures: this says nothing to
		// the manager any more.
		"VEXPLAIN_VULNERABILITIES_URL": "http://vulnerabilities.vexplain-ops.svc:8080",
		// The scanner is a collector of its own, which its Collector configures: these say nothing to the
		// manager any more.
		"VEXPLAIN_SCANNER_IMAGE":         "scanner.example/vexplain-scanner:1.0",
		"VEXPLAIN_SCAN_REGISTRY_MIRRORS": "localhost:5001=http://registry.example:5000",
		// The manager's proxy is its own: no collector gets it.
		"HTTPS_PROXY": "http://proxy.example:3128",
		"no_proxy":    "10.0.0.0/8,.cluster.local",
	}

	opts, err := optionsFromEnvironment(func(name string) string { return environment[name] }, "Spoke",
		setup.DefaultSpokeTokenLifetime, "", "")

	require.NoError(t, err)
	require.Equal(t, setup.Options{OperatorNamespace: "vexplain-ops", Mode: setup.ModeSpoke,
		SpokeTokenLifetime: setup.DefaultSpokeTokenLifetime}, opts)
}

// Outside the cluster, nothing is set: the operator runs in its default namespace.
func TestOptionsOfAnEmptyEnvironment(t *testing.T) {
	opts, err := optionsFromEnvironment(func(string) string { return "" }, "Hub", setup.DefaultSpokeTokenLifetime, "", "")

	require.NoError(t, err)
	require.Equal(t, setup.Options{OperatorNamespace: "vexplain-system", Mode: setup.ModeHub,
		SpokeTokenLifetime: setup.DefaultSpokeTokenLifetime}, opts)
}

// --mode picks the roles that the manager runs, and a name that isn't a mode stops the start.
func TestTheModeFlagPicksTheRoles(t *testing.T) {
	opts, err := optionsFromEnvironment(func(string) string { return "" }, "Spoke", setup.DefaultSpokeTokenLifetime,
		"", "")

	require.NoError(t, err)
	require.Equal(t, setup.Options{OperatorNamespace: "vexplain-system", Mode: setup.ModeSpoke,
		SpokeTokenLifetime: setup.DefaultSpokeTokenLifetime}, opts)

	_, err = optionsFromEnvironment(func(string) string { return "" }, "", setup.DefaultSpokeTokenLifetime, "", "")
	require.EqualError(t, err, "the mode is required: Hub or Spoke")
}

// --spoke-token-lifetime sets how long the hub's tokens for its spokes live, from 10 minutes, the least that
// TokenRequest gives: a shorter one stops the start.
func TestTheSpokeTokenLifetimeFlagTakesTenMinutesAtLeast(t *testing.T) {
	opts, err := optionsFromEnvironment(func(string) string { return "" }, "Spoke", 10*time.Minute, "", "")

	require.NoError(t, err)
	require.Equal(t, 10*time.Minute, opts.SpokeTokenLifetime)

	_, err = optionsFromEnvironment(func(string) string { return "" }, "Spoke", 10*time.Minute-time.Second, "", "")
	require.ErrorContains(t, err, "--spoke-token-lifetime")
}

// --mcp-url and --agent-url give the addresses that the hub's triage controller hands cases out with.
func TestTheAddressesOfTheTriagePlaneComeFromFlags(t *testing.T) {
	opts, err := optionsFromEnvironment(func(string) string { return "" }, "Spoke", setup.DefaultSpokeTokenLifetime,
		"https://vexplain-mcp.vexplain-ops.svc/mcp", "https://vexplain-agent.vexplain-ops.svc")

	require.NoError(t, err)
	require.Equal(t, "https://vexplain-mcp.vexplain-ops.svc/mcp", opts.MCPURL)
	require.Equal(t, "https://vexplain-agent.vexplain-ops.svc", opts.AgentURL)
}

// The hub's and the spoke's managers may share a namespace, and each leads on a Lease of its own.
func TestEachModeLeadsWithALeaseOfItsOwn(t *testing.T) {
	require.Equal(t, "hub.vexplain.bedag.ch", leaderElectionID(setup.ModeHub))
	require.Equal(t, "spoke.vexplain.bedag.ch", leaderElectionID(setup.ModeSpoke))
}
