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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

const inClusterField = "inCluster"

// These specs check the schema of the Spoke against the API server. Its name is the cluster's name, so the name is
// checked too.
var _ = Describe("Spoke API", func() {
	// spokeNamed returns a Spoke that the schema accepts.
	spokeNamed := func(name string) *configv1alpha1.Spoke {
		return &configv1alpha1.Spoke{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: configv1alpha1.SpokeSpec{
				CredentialsSecretRef: configv1alpha1.SecretReference{Name: "spoke-credentials"},
			},
		}
	}

	It("takes a Spoke with inCluster alone, and refuses none or both credentials", func() {
		inCluster := map[string]any{"serviceAccountRef": map[string]any{"namespace": "vexplain-system", nameField: "vexplain-hub"}}
		secret := map[string]any{nameField: "spoke-credentials"}
		const message = "exactly one credential"

		createObject(rawObject("Spoke", apiName("cluster-a"), map[string]any{inClusterField: inCluster}))
		Expect(k8sClient.Create(ctx, rawObject("Spoke", apiName("cluster-a"), map[string]any{}))).To(refusedWith(message))
		Expect(k8sClient.Create(ctx, rawObject("Spoke", apiName("cluster-a"),
			map[string]any{inClusterField: inCluster, "credentialsSecretRef": secret}))).To(refusedWith(message))
	})

	It("refuses an inCluster account whose namespace is no DNS label", func() {
		err := k8sClient.Create(ctx, rawObject("Spoke", apiName("cluster-a"), map[string]any{
			inClusterField: map[string]any{"serviceAccountRef": map[string]any{"namespace": "Team_A", nameField: "vexplain-hub"}}}))

		Expect(err).To(refusedWith("spec.inCluster.serviceAccountRef.namespace"))
	})

	It("prints the Spoke's collectors", func() {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "crd", "bases", "config.vexplain.bedag.ch_spokes.yaml"))
		Expect(err).NotTo(HaveOccurred())
		var crd struct {
			Spec struct {
				Versions []struct {
					Columns []struct {
						Name     string `json:"name"`
						JSONPath string `json:"jsonPath"`
						Priority int    `json:"priority"`
					} `json:"additionalPrinterColumns"`
				} `json:"versions"`
			} `json:"spec"`
		}
		Expect(yaml.Unmarshal(data, &crd)).To(Succeed())

		type column struct {
			Name, JSONPath string
			Priority       int
		}
		got := make([]column, 0, len(crd.Spec.Versions[0].Columns))
		for _, c := range crd.Spec.Versions[0].Columns {
			got = append(got, column{c.Name, c.JSONPath, c.Priority})
		}
		const collectors = `.status.conditions[?(@.type=="CollectorsAvailable")]`
		Expect(got).To(Equal([]column{
			{"Ready", `.status.conditions[?(@.type=="Ready")].status`, 0},
			{"Reason", `.status.conditions[?(@.type=="Ready")].reason`, 0},
			{"Collectors", collectors + ".reason", 0},
			{"Available", ".status.availableCollectors", 0},
			{"Message", collectors + ".message", 1},
			{"Age", ".metadata.creationTimestamp", 0},
		}))
	})

	It("keeps the status that summarises the Spoke's collectors", func() {
		obj := spokeNamed(apiName("cluster-a"))
		createObject(obj)
		renewed := metav1.NewTime(time.Date(2026, 12, 10, 9, 12, 0, 0, time.Local))
		want := []configv1alpha1.SpokeCollector{{Name: "workloads", Version: ptr.To("0.3.1"),
			Roles: []configv1alpha1.SpokeCollectorRole{{Role: configv1alpha1.CollectorRoleSpoke,
				State: configv1alpha1.CollectorStreamLive, RenewTime: &renewed, Available: metav1.ConditionFalse}}}}

		// The API server's answer to the update holds what it stored, so a pruned field is missing from it. The
		// retry is for the Spoke controller's own status writes, which this suite's manager runs.
		var got configv1alpha1.Spoke
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), &got)).To(Succeed())
			got.Status.AvailableCollectors = ptr.To("3/4")
			got.Status.Collectors = want
			got.Status.Conditions = []metav1.Condition{{Type: configv1alpha1.ConditionCollectorsAvailable,
				Status: metav1.ConditionFalse, Reason: configv1alpha1.ReasonCollectorsUnavailable,
				Message: "workloads: late", LastTransitionTime: renewed}}
			g.Expect(k8sClient.Status().Update(ctx, &got)).To(Succeed())
		}).Should(Succeed())

		Expect(got.Status.AvailableCollectors).To(HaveValue(Equal("3/4")))
		Expect(got.Status.Collectors).To(Equal(want))
		Expect(got.Status.Conditions).To(HaveLen(1))
		Expect(got.Status.Conditions[0].Reason).To(Equal(configv1alpha1.ReasonCollectorsUnavailable))
	})

	It("accepts a Spoke with labels", func() {
		obj := spokeNamed(apiName("cluster-a"))
		obj.Spec.Labels = map[string]configv1alpha1.LabelValue{"example.com/env": "stage", "region": ""}

		Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
	})

	DescribeTable("refuses a label that is no Kubernetes label, with",
		func(labels map[string]configv1alpha1.LabelValue, message string) {
			obj := spokeNamed(apiName("cluster-a"))
			obj.Spec.Labels = labels

			Expect(k8sClient.Create(ctx, obj)).To(refusedWith("spec.labels", message))
		},
		Entry("a key that is no label key", map[string]configv1alpha1.LabelValue{"env name": "v"}, "every key must be a valid label key"),
		Entry("a value that is no label value", map[string]configv1alpha1.LabelValue{"env": "-a"}, "every value must be a valid label value"),
		Entry("33 labels", func() map[string]configv1alpha1.LabelValue {
			labels := map[string]configv1alpha1.LabelValue{}
			for i := range 33 {
				labels["k"+strings.Repeat("a", i)] = "v"
			}
			return labels
		}(), "Too many"),
	)

	DescribeTable("refuses a name that is no cluster name, with",
		func(name string) {
			Expect(k8sClient.Create(ctx, spokeNamed(name))).To(Not(Succeed()))
		},
		Entry("64 characters", strings.Repeat("a", 64)),
		Entry("a dot", "cluster.a"),
	)

	It("accepts a name of 63 characters", func() {
		obj := spokeNamed(strings.Repeat("a", 63))

		Expect(k8sClient.Create(ctx, obj)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
	})

	Describe("status.clusterID", func() {
		patchID := func(obj *configv1alpha1.Spoke, id *string) error {
			base := obj.DeepCopy()
			obj.Status.ClusterID = id
			return k8sClient.Status().Patch(ctx, obj, client.MergeFrom(base))
		}

		It("may be set and cleared, but not changed to another value", func() {
			obj := spokeNamed(apiName("cluster-a"))
			createObject(obj)

			Expect(patchID(obj, ptr.To("id-a"))).To(Succeed())
			Expect(patchID(obj, ptr.To("id-b"))).To(refusedWith("clusterID"))
			Expect(patchID(obj, ptr.To("id-a"))).To(Succeed())
			Expect(patchID(obj, nil)).To(Succeed())
			Expect(patchID(obj, ptr.To("id-b"))).To(Succeed())
		})
	})
})
