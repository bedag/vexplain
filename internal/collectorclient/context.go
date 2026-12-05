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

package collectorclient

import (
	"context"
	"encoding/json"
	"fmt"

	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/settings"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/workloads"
)

// ClusterContext reads the OperatorConfig through the manager's cache, which lists and watches it.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=operatorconfigs,verbs=get;list;watch

// ClusterContext returns the function that builds the context that the calls of the collectors carry, as a Fire does:
// what vexplain tells its collectors about the cluster, so that a collector keeps no configuration of its own. It reads the OperatorConfig
// through r at each call, with the defaults of settings.Load, and gives
//   - the cluster's name
//   - operatorNamespace, the namespace of the operator
//   - the label that marks vexplain's own pods, workloads.TaskLabel, which counts only in the operator's namespace
//   - the scope, as JSON, or {} without one, which selects every pod
//   - the allowlists of owner attribution, as JSON, or {} without any, which copies nothing
func ClusterContext(r client.Reader, operatorNamespace string) func(context.Context) (*collectorv1alpha2.Context, error) {
	return func(ctx context.Context) (*collectorv1alpha2.Context, error) {
		effective, err := settings.Load(ctx, r)
		if err != nil {
			return nil, err
		}
		scope := effective.Scope
		if scope == nil {
			scope = &configv1alpha1.Scope{}
		}
		scopeJSON, err := json.Marshal(scope)
		if err != nil {
			return nil, fmt.Errorf("encode the scope: %w", err)
		}
		attribution, err := json.Marshal(effective.OwnerAttribution)
		if err != nil {
			return nil, fmt.Errorf("encode the allowlists of owner attribution: %w", err)
		}
		return &collectorv1alpha2.Context{
			Cluster:           effective.ClusterName,
			OperatorNamespace: operatorNamespace,
			OwnPodLabel:       workloads.TaskLabel,
			Scope:             scopeJSON,
			OwnerAttribution:  attribution,
		}, nil
	}
}
