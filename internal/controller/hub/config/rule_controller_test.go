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

package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/cli-utils/pkg/kstatus/status"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/yaml"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	hubconfig "github.com/bedag/vexplain/internal/controller/hub/config"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
	"github.com/bedag/vexplain/internal/rules"
)

// messageLimit is where the controllers of the package cut a condition message: in bytes, but a Playbook's in
// characters.
const messageLimit = 1024

// newFakeClient returns a fake client that holds objs, with the status subresource of Rules and Playbooks, and the
// field index of the playbooks by the Rules that they name, as the manager's cache holds it.
func newFakeClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	require.NoError(t, configv1beta1.AddToScheme(scheme))
	builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).
		WithStatusSubresource(&configv1beta1.Rule{}, &configv1beta1.Playbook{})
	return hubconfig.WithRuleIndex(builder).Build()
}

// kstatus computes the status that kstatus gives obj, as Flux and kpt compute it.
func kstatus(t *testing.T, obj client.Object) status.Status {
	t.Helper()
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	require.NoError(t, err)
	result, err := status.Compute(&unstructured.Unstructured{Object: content})
	require.NoError(t, err)
	return result.Status
}

// requestFor is the request of the cluster-scoped object name.
func requestFor(name string) ctrl.Request {
	return ctrl.Request{NamespacedName: client.ObjectKey{Name: name}}
}

// readyIn returns the Ready condition of conds, which must hold one.
func readyIn(t *testing.T, conds []metav1.Condition) *metav1.Condition {
	t.Helper()
	ready := meta.FindStatusCondition(conds, configv1beta1.ConditionReady)
	require.NotNil(t, ready, "a Ready condition")
	return ready
}

// newRule returns the Rule name of the fixtures at generation 1, as the API server holds a new object.
func newRule(name string) *configv1beta1.Rule {
	rule := playbooktest.Rules()[name]
	rule.Generation = 1
	return rule
}

// reconcileRule reconciles the Rule name, and returns it as c holds it then.
func reconcileRule(t *testing.T, c client.Client, name string) *configv1beta1.Rule {
	t.Helper()
	r := &hubconfig.RuleReconciler{Client: c, Scheme: c.Scheme()}
	result, err := r.Reconcile(t.Context(), requestFor(name))
	require.NoError(t, err)
	require.Zero(t, result)
	var got configv1beta1.Rule
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: name}, &got))
	return &got
}

// Every Rule of the fixtures compiles alone, affected too, which reads the finding: a Rule alone knows neither its
// inputs' types nor whether its playbook has a findings line.
func TestARuleThatCompilesIsReady(t *testing.T) {
	for name := range playbooktest.Rules() {
		t.Run(name, func(t *testing.T) {
			got := reconcileRule(t, newFakeClient(t, newRule(name)), name)

			ready := readyIn(t, got.Status.Conditions)
			require.Equal(t, metav1.ConditionTrue, ready.Status)
			require.Equal(t, configv1beta1.ReasonValid, ready.Reason)
			require.Equal(t, "The rule compiles.", ready.Message)
			require.Equal(t, int64(1), ready.ObservedGeneration)
			require.Equal(t, ptr.To[int64](1), got.Status.ObservedGeneration)
			require.Equal(t, status.CurrentStatus, kstatus(t, got))
		})
	}
}

func TestARuleThatDoesntCompileIsStalled(t *testing.T) {
	rule := newRule(playbooktest.ReadOnly)
	rule.Spec.Condition = "missing == 1"

	got := reconcileRule(t, newFakeClient(t, rule), rule.Name)

	ready := readyIn(t, got.Status.Conditions)
	require.Equal(t, metav1.ConditionFalse, ready.Status)
	require.Equal(t, configv1beta1.ReasonInvalid, ready.Reason)
	require.Contains(t, ready.Message, "spec.condition: ")
	require.Contains(t, ready.Message, "undeclared reference to 'missing'")
	require.NotContains(t, ready.Message, "\n", "a condition's message is read on one line")
	require.True(t, meta.IsStatusConditionTrue(got.Status.Conditions, configv1beta1.ConditionStalled))
	require.Equal(t, status.FailedStatus, kstatus(t, got))

	// CEL shows each error with the expression, so an expression that fails all along gives a long error.
	t.Run("with an error past the limit of a message", func(t *testing.T) {
		rule := newRule(playbooktest.ReadOnly)
		rule.Spec.Condition = strings.Repeat("missing || ", 100) + "missing"
		_, compiled := rules.Compile(rule.Spec, rules.Declarations{Finding: true})
		require.Greater(t, len(compiled.Error()), messageLimit, "the fixture must be too long")

		got := reconcileRule(t, newFakeClient(t, rule), rule.Name)

		ready := readyIn(t, got.Status.Conditions)
		require.Equal(t, configv1beta1.ReasonInvalid, ready.Reason)
		require.LessOrEqual(t, len(ready.Message), messageLimit)
		require.True(t, strings.HasSuffix(ready.Message, "..."), ready.Message)
		require.True(t, strings.HasPrefix(compiled.Error(), strings.TrimSuffix(ready.Message, "...")))
	})
}

func TestAnUnchangedRuleIsNotWrittenAgain(t *testing.T) {
	c := newFakeClient(t, newRule(playbooktest.ReadOnly))
	var before configv1beta1.Rule
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: playbooktest.ReadOnly}, &before))

	first := reconcileRule(t, c, playbooktest.ReadOnly)
	second := reconcileRule(t, c, playbooktest.ReadOnly)

	require.NotEqual(t, before.ResourceVersion, first.ResourceVersion, "the first reconcile writes the status")
	require.Equal(t, first.ResourceVersion, second.ResourceVersion, "the second has nothing to write")
}

// The playbooks that name a deleted Rule report it missing, through their own watch of Rules.
func TestADeletedRuleNeedsNoWork(t *testing.T) {
	c := newFakeClient(t)
	r := &hubconfig.RuleReconciler{Client: c, Scheme: c.Scheme()}

	result, err := r.Reconcile(t.Context(), requestFor(playbooktest.ReadOnly))

	require.NoError(t, err)
	require.Zero(t, result)
}

// The Rules that ship, the samples and the config-secrets use case, compile: a Rule that still states a static outcome
// or properties doesn't, and turns its playbooks not Ready.
func TestTheShippedRulesAreReady(t *testing.T) {
	for _, file := range []string{
		filepath.Join("..", "..", "..", "..", "config", "samples", "config_v1beta1_rule.yaml"),
		filepath.Join("..", "..", "..", "..", "collectors", "config-secrets", "use-case", "rules.yaml"),
	} {
		data, err := os.ReadFile(file)
		require.NoError(t, err)
		for doc := range strings.SplitSeq(string(data), "\n---\n") {
			var rule configv1beta1.Rule
			require.NoError(t, yaml.UnmarshalStrict([]byte(doc), &rule))
			t.Run(rule.Name, func(t *testing.T) {
				rule.Generation = 1
				got := reconcileRule(t, newFakeClient(t, &rule), rule.Name)

				ready := readyIn(t, got.Status.Conditions)
				require.Equal(t, metav1.ConditionTrue, ready.Status, ready.Message)
			})
		}
	}
}
