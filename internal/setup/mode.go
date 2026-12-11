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

package setup

import (
	"errors"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/certs"
)

// Mode says which role one manager runs: the hub's or the spoke's. A cluster that is both runs two managers.
type Mode string

const (
	// ModeHub runs the controllers that only the hub runs, which hold the role manager-hub, and the collectors that take
	// the hub role.
	ModeHub Mode = "Hub"
	// ModeSpoke runs the collectors that take the spoke role, and none of the hub's controllers, so its install binds
	// no manager-hub.
	ModeSpoke Mode = "Spoke"
)

// ParseMode returns the mode that s names. There is no default: the empty string fails, as does anything but the two
// names. Case matters, as it does for the values of the API's enums.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case ModeHub, ModeSpoke:
		return m, nil
	}
	return "", errors.New("the mode is required: Hub or Spoke")
}

// Role returns the role of the Collectors that a manager of the mode deploys.
func (m Mode) Role() configv1alpha1.CollectorRole {
	if m == ModeHub {
		return configv1alpha1.CollectorRoleHub
	}
	return configv1alpha1.CollectorRoleSpoke
}

// AuthoritySecretName returns the name of the Secret of the collectors' authority that a manager of the mode keeps: a
// hub's and a spoke's managers may share a namespace, and must not rotate one CA.
func AuthoritySecretName(m Mode) string {
	if m == ModeHub {
		return certs.HubCASecretName
	}
	return certs.CASecretName
}
