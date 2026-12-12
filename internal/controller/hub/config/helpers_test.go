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
	"fmt"
	"sync/atomic"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/cli-utils/pkg/kstatus/status"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/controller/hub/workers"
)

// The specs share these helpers, as those of internal/controller/config do. A Spoke is cluster-scoped and its Secrets
// are in the operator's namespace, so the specs' objects share one namespace, and the manager of the suite reconciles
// whatever the specs create. A spec names its objects with apiName and deletes them when it ends, so that no spec sees
// another's.

// nameCounter numbers the objects that the specs create.
var nameCounter atomic.Int64

// apiName returns a name that no other spec of the suite uses, and that every kind accepts: a DNS-1123
// label that starts with prefix.
func apiName(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, nameCounter.Add(1))
}

// createObject creates obj, and deletes it when the spec ends.
func createObject(obj client.Object) {
	GinkgoHelper()
	Expect(k8sClient.Create(ctx, obj)).To(Succeed())
	DeferCleanup(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed())
		if _, spoke := obj.(*configv1alpha1.Spoke); spoke {
			letGo(obj.GetName())
		}
	})
}

// letGo removes the workers' finalizer from the deleted Spoke of the name, as their clean-up does once it has deleted
// the cluster's copies in the hub API server, which the suite doesn't run: what holds the Spoke then is the Spoke
// controller's.
func letGo(name string) {
	GinkgoHelper()
	Eventually(func() error {
		var held configv1alpha1.Spoke
		if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, &held); err != nil {
			return client.IgnoreNotFound(err)
		}
		if !controllerutil.RemoveFinalizer(&held, workers.Finalizer) {
			return nil
		}
		return k8sClient.Update(ctx, &held)
	}, waitTimeout, waitPoll).Should(Succeed())
}

// kstatusOf computes the status that kstatus gives obj, as Flux, kpt and Config Sync compute it.
func kstatusOf(obj client.Object) status.Status {
	GinkgoHelper()
	content, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	Expect(err).NotTo(HaveOccurred())
	result, err := status.Compute(&unstructured.Unstructured{Object: content})
	Expect(err).NotTo(HaveOccurred())
	return result.Status
}

// expectConsistentConditions checks that the conditions of a status follow what kstatus reads: the status is at
// the object's generation, Ready=True has neither Reconciling nor Stalled, and either of them gives the
// reason and message of Ready.
func expectConsistentConditions(generation, observed int64, conditions []metav1.Condition) {
	GinkgoHelper()
	Expect(observed).To(Equal(generation), "status.observedGeneration")
	ready := meta.FindStatusCondition(conditions, configv1alpha1.ConditionReady)
	Expect(ready).NotTo(BeNil())
	reconciling := meta.FindStatusCondition(conditions, configv1alpha1.ConditionReconciling)
	stalled := meta.FindStatusCondition(conditions, configv1alpha1.ConditionStalled)
	Expect(reconciling == nil || stalled == nil).To(BeTrue(), "never both Reconciling and Stalled")
	for _, c := range []*metav1.Condition{reconciling, stalled} {
		if c == nil {
			continue
		}
		Expect(ready.Status).NotTo(Equal(metav1.ConditionTrue), "%s comes with a Ready that isn't True", c.Type)
		Expect(c.Status).To(Equal(metav1.ConditionTrue), "%s is present only while True", c.Type)
		Expect(c.Reason).To(Equal(ready.Reason), c.Type)
		Expect(c.Message).To(Equal(ready.Message), c.Type)
	}
	if stalled != nil {
		Expect(ready.Status).To(Equal(metav1.ConditionFalse), "Stalled comes with Ready=False")
	}
}

// badSelector is a selector that the CRD schema accepts and a label selector cannot parse: the
// schema types the operator as a plain string.
func badSelector() *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
		{Key: "team", Operator: "Bogus", Values: []string{"team-a"}},
	}}
}
