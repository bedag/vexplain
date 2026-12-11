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

package config

import (
	"context"

	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

// WithRuleIndex adds to b the field index of the playbooks by the Rules that they name, which the Playbook controller
// adds to the manager's cache, and through which a Rule's change reaches the playbooks that name it.
func WithRuleIndex(b *fake.ClientBuilder) *fake.ClientBuilder {
	return b.WithIndex(&configv1alpha1.Playbook{}, ruleIndex, rulesNamed)
}

// PlaybooksNaming is the map function of the Playbook controller's watch of Rules: the requests of the playbooks that
// name the Rule.
func (r *PlaybookReconciler) PlaybooksNaming(ctx context.Context, rule client.Object) []reconcile.Request {
	return r.playbooksNaming(ctx, rule)
}

// WatchClusters is the Playbook controller's source of the changes of the clusters whose discovery the hub knows: it
// queues every playbook into q at each.
func (r *PlaybookReconciler) WatchClusters(ctx context.Context,
	q workqueue.TypedRateLimitingInterface[reconcile.Request]) error {
	return r.watchClusters(ctx, q)
}
