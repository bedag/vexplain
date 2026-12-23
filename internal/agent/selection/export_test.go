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

package selection

import (
	"context"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
)

// SelectCases is selectCases over the results, as if the hub held them alone.
func SelectCases(ctx context.Context, reader evidence.Reader, pb *configv1alpha1.Playbook,
	inv *triagev1alpha1.Investigation, results []fleetv1alpha1.Result) (Selection, error) {
	groups := cases.NewGroups(pb.Name)
	groups.Add(results)
	return selectCases(ctx, reader, pb, inv, groups)
}
