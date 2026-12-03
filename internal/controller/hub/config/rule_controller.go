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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/conditions"
	configcontroller "github.com/bedag/vexplain/internal/controller/config"
	"github.com/bedag/vexplain/internal/rules"
)

// RuleReconciler checks that a Rule compiles, and records it in the Rule's Ready condition.
type RuleReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// The controller reads a Rule and writes only its status, so it holds no write access to the object itself.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=rules,verbs=get;list;watch
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=rules/status,verbs=get;update;patch

// Reconcile compiles the Rule alone, and records the result in its Ready condition: True with reason Valid, or False
// with reason Invalid and the compile error as its message, cut to the length of the package's other messages, since
// CEL shows each error with the expression. A Rule alone knows neither its inputs' types nor whether its playbook has a
// findings line, so it compiles with untyped inputs and a finding; each playbook that names it compiles it again with
// its own, and reports what fails there.
//
// A deleted Rule needs no work: the playbooks that name it report it missing.
func (r *RuleReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var rule configv1alpha1.Rule
	if err := r.Get(ctx, req.NamespacedName, &rule); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	ready := metav1.Condition{
		Status: metav1.ConditionTrue, Reason: configv1alpha1.ReasonValid, Message: "The rule compiles.",
		ObservedGeneration: rule.Generation,
	}
	if _, err := rules.Compile(rule.Spec, rules.Declarations{Finding: true}); err != nil {
		ready.Status, ready.Reason = metav1.ConditionFalse, configv1alpha1.ReasonInvalid
		ready.Message = configcontroller.Truncate(err.Error())
	}
	// Ready is False only for a rule that doesn't compile, which needs a change of the spec: the controller is stalled.
	return ctrl.Result{}, configcontroller.WriteReady(ctx, r.Client, &rule, &rule.Status.Conditions,
		&rule.Status.ObservedGeneration, rule.Generation, ready, conditions.Stalled, false)
}

// SetupWithManager sets up the controller with the Manager.
func (r *RuleReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		// Only a new object or a changed spec needs a reconcile. The controller's own status writes must not start
		// another one.
		For(&configv1alpha1.Rule{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("config-rule").
		Complete(r)
}
