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

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/setup"
)

func TestParseModeRequiresHubOrSpoke(t *testing.T) {
	for in, want := range map[string]setup.Mode{"Hub": setup.ModeHub, "Spoke": setup.ModeSpoke} {
		got, err := setup.ParseMode(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}
	for _, in := range []string{"", "HubAndSpoke", "hub"} {
		_, err := setup.ParseMode(in)
		require.EqualError(t, err, "the mode is required: Hub or Spoke", in)
	}
}

func TestEachModeRunsTheRoleOfItsOwn(t *testing.T) {
	require.Equal(t, configv1alpha1.CollectorRoleHub, setup.ModeHub.Role())
	require.Equal(t, configv1alpha1.CollectorRoleSpoke, setup.ModeSpoke.Role())
}

// Two managers in one namespace rotate no CA together: each keeps the Secret of its own.
func TestEachModeKeepsItsAuthorityInASecretOfItsOwn(t *testing.T) {
	require.Equal(t, "vexplain-hub-collector-ca", setup.AuthoritySecretName(setup.ModeHub))
	require.Equal(t, "vexplain-collector-ca", setup.AuthoritySecretName(setup.ModeSpoke))
}
