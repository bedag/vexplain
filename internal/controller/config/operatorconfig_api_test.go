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
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

// These specs check the schema of two fields of the OperatorConfig: the allowlists of owner attribution, and the
// policy on the collectors' permissions. The other fields have their own specs.
var _ = Describe("OperatorConfig API of owner attribution and collector permissions", func() {
	const (
		timeout  = 30 * time.Second
		interval = 100 * time.Millisecond
	)
	const (
		// singletonName is the only name that the CRD accepts.
		singletonName = "default"
		// collectorsField is the field of the spec that holds the policy on collectors.
		collectorsField = "collectors"
		// secretsResource and verbList are parts of the permission rules of the specs.
		secretsResource = "secrets"
		verbList        = "list"
		verbWatch       = "watch"
		// ownerKey is a key of a label or an annotation that the allowlists name.
		ownerKey = "owner"
	)
	singleton := client.ObjectKey{Name: singletonName}

	// The singleton is cluster-scoped, and the specs of the OperatorConfig share it. Each spec starts
	// without it, and leaves without it.
	AfterEach(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, &configv1alpha1.OperatorConfig{
			ObjectMeta: metav1.ObjectMeta{Name: singleton.Name},
		}))).To(Succeed())
		Eventually(func() error {
			return k8sClient.Get(ctx, singleton, &configv1alpha1.OperatorConfig{})
		}, timeout, interval).Should(Satisfy(apierrors.IsNotFound))
	})

	// configWith returns the singleton with spec.
	configWith := func(spec configv1alpha1.OperatorConfigSpec) *configv1alpha1.OperatorConfig {
		return &configv1alpha1.OperatorConfig{ObjectMeta: metav1.ObjectMeta{Name: singleton.Name}, Spec: spec}
	}

	Describe("owner attribution", func() {
		// longestPrefix is the longest prefix of a key that Kubernetes accepts: a DNS name of 253
		// characters, of labels of 63 at most.
		longestPrefix := strings.Join([]string{
			strings.Repeat("a", 63), strings.Repeat("a", 63), strings.Repeat("a", 63), strings.Repeat("a", 61),
		}, ".")

		withAttribution := func(a configv1alpha1.OwnerAttribution) *configv1alpha1.OperatorConfig {
			return configWith(configv1alpha1.OperatorConfigSpec{OwnerAttribution: &a})
		}

		It("keeps the three allowlists", func() {
			want := configv1alpha1.OwnerAttribution{
				NamespaceLabels:      []string{ownerKey, "example.com/contact"},
				NamespaceAnnotations: []string{"contact"},
				WorkloadLabels:       []string{"app.kubernetes.io/part-of"},
			}
			Expect(k8sClient.Create(ctx, withAttribution(want))).To(Succeed())

			var got configv1alpha1.OperatorConfig
			Expect(k8sClient.Get(ctx, singleton, &got)).To(Succeed())
			Expect(got.Spec.OwnerAttribution).To(Equal(&want))
		})

		It("is optional, since nothing is copied unless an admin says so", func() {
			Expect(k8sClient.Create(ctx, configWith(configv1alpha1.OperatorConfigSpec{}))).To(Succeed())

			var got configv1alpha1.OperatorConfig
			Expect(k8sClient.Get(ctx, singleton, &got)).To(Succeed())
			Expect(got.Spec.OwnerAttribution).To(BeNil())
		})

		// Labels and annotations share the syntax of their keys: an optional DNS prefix and a slash, and
		// then a name.
		DescribeTable("refuses a key that is no qualified name, with",
			func(key string) {
				for field, attribution := range map[string]configv1alpha1.OwnerAttribution{
					"namespaceLabels":      {NamespaceLabels: []string{key}},
					"namespaceAnnotations": {NamespaceAnnotations: []string{key}},
					"workloadLabels":       {WorkloadLabels: []string{key}},
				} {
					err := k8sClient.Create(ctx, withAttribution(attribution))

					Expect(err).To(refusedWith("spec.ownerAttribution." + field + "[0]"))
				}
			},
			Entry("a space", "owner label"),
			Entry("a dash first", "-owner"),
			Entry("a dash last", "owner-"),
			Entry("two slashes", "example.com/owner/contact"),
			Entry("a capital in the prefix", "Example.com/owner"),
			Entry("an empty name after the prefix", "example.com/"),
			Entry("no characters at all", ""),
			Entry("318 characters, a name of 64 after the longest prefix", longestPrefix+"/"+strings.Repeat("b", 64)),
		)

		DescribeTable("accepts a key that is a qualified name, with",
			func(key string) {
				Expect(k8sClient.Create(ctx, withAttribution(configv1alpha1.OwnerAttribution{
					NamespaceLabels: []string{key},
				}))).To(Succeed())
			},
			Entry("a name only", ownerKey),
			Entry("capitals, dots, dashes and underscores in the name", "Team.Name_1-a"),
			Entry("a prefix", "kubernetes.io/metadata.name"),
		)

		DescribeTable("refuses an allowlist that",
			func(attribution configv1alpha1.OwnerAttribution, field string) {
				Expect(k8sClient.Create(ctx, withAttribution(attribution))).To(refusedWith(field))
			},
			Entry("lists a key twice",
				configv1alpha1.OwnerAttribution{NamespaceLabels: []string{ownerKey, ownerKey}}, "Duplicate value"),
			Entry("holds 17 keys",
				configv1alpha1.OwnerAttribution{NamespaceLabels: keysNamed(17)},
				"spec.ownerAttribution.namespaceLabels: Too many"),
			Entry("holds 17 annotation keys",
				configv1alpha1.OwnerAttribution{NamespaceAnnotations: keysNamed(17)},
				"spec.ownerAttribution.namespaceAnnotations: Too many"),
			Entry("holds 17 workload label keys",
				configv1alpha1.OwnerAttribution{WorkloadLabels: keysNamed(17)},
				"spec.ownerAttribution.workloadLabels: Too many"),
		)

		It("accepts 16 keys in each allowlist, and the longest key of 317 characters", func() {
			Expect(k8sClient.Create(ctx, withAttribution(configv1alpha1.OwnerAttribution{
				NamespaceLabels:      keysNamed(16),
				NamespaceAnnotations: keysNamed(16),
				WorkloadLabels:       append(keysNamed(15), longestPrefix+"/"+strings.Repeat("b", 63)),
			}))).To(Succeed())
		})
	})

	Describe("collector permissions", func() {
		denyRule := func(groups, resources, verbs []string) configv1alpha1.PermissionRule {
			return configv1alpha1.PermissionRule{APIGroups: groups, Resources: resources, Verbs: verbs}
		}
		withCollectors := func(c configv1alpha1.CollectorPolicy) *configv1alpha1.OperatorConfig {
			return configWith(configv1alpha1.OperatorConfigSpec{Collectors: &c})
		}

		// denyListSpec is the raw spec of a deny list with rules, which is empty without any.
		denyListSpec := func(rules ...any) map[string]any {
			return map[string]any{collectorsField: map[string]any{"deniedPermissions": append([]any{}, rules...)}}
		}

		It("keeps a full config", func() {
			spec := configv1alpha1.OperatorConfigSpec{
				Collectors: &configv1alpha1.CollectorPolicy{
					Permissions: ptr.To(configv1alpha1.PermissionsModeCheck),
					DeniedPermissions: []configv1alpha1.PermissionRule{
						denyRule([]string{""}, []string{secretsResource}, []string{verbList, verbWatch}),
						denyRule([]string{"*"}, []string{"*"}, []string{"*"}),
					},
				},
			}
			Expect(k8sClient.Create(ctx, configWith(spec))).To(Succeed())

			var got configv1alpha1.OperatorConfig
			Expect(k8sClient.Get(ctx, singleton, &got)).To(Succeed())
			Expect(got.Spec.Collectors).To(Equal(spec.Collectors))
		})

		It("is optional", func() {
			Expect(k8sClient.Create(ctx, configWith(configv1alpha1.OperatorConfigSpec{}))).To(Succeed())

			var got configv1alpha1.OperatorConfig
			Expect(k8sClient.Get(ctx, singleton, &got)).To(Succeed())
			Expect(got.Spec.Collectors).To(BeNil())
		})

		It("keeps an empty deny list apart from an absent one", func() {
			spec := denyListSpec()
			Expect(k8sClient.Create(ctx, rawObject("OperatorConfig", singleton.Name, spec))).To(Succeed())

			var got configv1alpha1.OperatorConfig
			Expect(k8sClient.Get(ctx, singleton, &got)).To(Succeed())
			Expect(got.Spec.Collectors).NotTo(BeNil())
			Expect(got.Spec.Collectors.DeniedPermissions).NotTo(BeNil())
			Expect(got.Spec.Collectors.DeniedPermissions).To(BeEmpty())
		})

		It("accepts 32 deny rules", func() {
			rules := make([]configv1alpha1.PermissionRule, 32)
			for i := range rules {
				rules[i] = denyRule([]string{""}, []string{secretsResource}, []string{verbGet})
			}
			Expect(k8sClient.Create(ctx, withCollectors(configv1alpha1.CollectorPolicy{DeniedPermissions: rules}))).
				To(Succeed())
		})

		It("refuses 33 deny rules", func() {
			rules := make([]configv1alpha1.PermissionRule, 33)
			for i := range rules {
				rules[i] = denyRule([]string{""}, []string{secretsResource}, []string{verbGet})
			}
			err := k8sClient.Create(ctx, withCollectors(configv1alpha1.CollectorPolicy{DeniedPermissions: rules}))

			Expect(err).To(refusedWith("spec.collectors.deniedPermissions: Too many"))
		})

		It("refuses an unknown mode", func() {
			err := k8sClient.Create(ctx, withCollectors(configv1alpha1.CollectorPolicy{Permissions: ptr.To(configv1alpha1.PermissionsMode("Allow"))}))

			Expect(err).To(refusedWith("spec.collectors.permissions"))
		})

		DescribeTable("refuses a deny rule that lacks",
			func(field string) {
				rule := map[string]any{"apiGroups": []any{""}, "resources": []any{secretsResource}, "verbs": []any{verbGet}}
				delete(rule, field)
				spec := denyListSpec(rule)

				err := k8sClient.Create(ctx, rawObject("OperatorConfig", singleton.Name, spec))

				Expect(err).To(refusedWith("spec.collectors.deniedPermissions[0]." + field + ": Required value"))
			},
			Entry("api groups", "apiGroups"),
			Entry("resources", "resources"),
			Entry("a verb", "verbs"),
		)

		DescribeTable("refuses a deny rule with an empty list of",
			func(field string) {
				rule := map[string]any{"apiGroups": []any{""}, "resources": []any{secretsResource}, "verbs": []any{verbGet}}
				rule[field] = []any{}
				spec := denyListSpec(rule)

				err := k8sClient.Create(ctx, rawObject("OperatorConfig", singleton.Name, spec))

				Expect(err).To(refusedWith("spec.collectors.deniedPermissions[0]." + field))
			},
			Entry("api groups", "apiGroups"),
			Entry("resources", "resources"),
			Entry("verbs", "verbs"),
		)
	})
})

// keysNamed returns n different keys that are qualified names.
func keysNamed(n int) []string {
	keys := make([]string, n)
	for i := range keys {
		keys[i] = "example.com/key" + strings.Repeat("x", i)
	}
	return keys
}
