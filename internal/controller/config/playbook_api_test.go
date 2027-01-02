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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
)

// The kinds that the specs' playbooks judge and report on.
const (
	kindRole        = "Role"
	kindClusterRole = "ClusterRole"
)

// These specs check the schema of the Playbook against the API server.
var _ = Describe("Playbook API", func() {
	// playbookNamed returns a playbook that the schema accepts.
	playbookNamed := func(name string) *configv1beta1.Playbook {
		return &configv1beta1.Playbook{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: configv1beta1.PlaybookSpec{
				Subject: configv1beta1.GroupKind{Group: ptr.To("rbac.authorization.k8s.io"), Kind: kindRole},
				Report:  []configv1beta1.GroupKind{{Group: ptr.To("rbac.authorization.k8s.io"), Kind: kindRole}},
				Rules:   []configv1beta1.PlaybookRule{{Rule: "read-only"}},
			},
		}
	}

	It("accepts the sample playbook, as config/samples holds it", func() {
		samples := samplesOf[configv1beta1.Playbook]("config_v1beta1_playbook.yaml")
		Expect(samples).To(HaveLen(1))
		for _, sample := range samples {
			createObject(sample.DeepCopy())

			// The API server defaults the priority of an entry that gives none.
			want := sample.Spec.DeepCopy()
			for i := range want.Rules {
				if want.Rules[i].Priority == nil {
					want.Rules[i].Priority = ptr.To(int32(0))
				}
			}
			var got configv1beta1.Playbook
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(&sample), &got)).To(Succeed())
			Expect(got.Spec).To(Equal(*want))
		}
	})

	// The sample playbook sends its open findings to the agent, with the procedure of its use case in a ConfigMap of the
	// hub's namespace, which the sample of the instructions is.
	It("names, in its triage section, the ConfigMap of the instructions that the samples hold", func() {
		triage := samplesOf[configv1beta1.Playbook]("config_v1beta1_playbook.yaml")[0].Spec.Triage
		Expect(triage).NotTo(BeNil())
		Expect(triage.Instructions).NotTo(BeNil())
		ref := triage.Instructions.ConfigMapKeyRef
		Expect(ref).NotTo(BeNil())

		configMaps := samplesOf[corev1.ConfigMap]("config_v1beta1_playbook_instructions.yaml")
		Expect(configMaps).To(HaveLen(1))
		Expect(configMaps[0].Name).To(Equal(ref.Name))
		Expect(configMaps[0].Namespace).To(Equal(hubNamespace), "the hub's namespace, where the agent reads it")
		Expect(configMaps[0].Data).To(HaveKey(ref.Key))
		Expect(configMaps[0].Data[ref.Key]).NotTo(BeEmpty())

		configMaps[0].Namespace = metav1.NamespaceDefault
		createObject(&configMaps[0])
	})

	It("refuses a playbook that names a rule twice", func() {
		playbook := playbookNamed(apiName("twice"))
		playbook.Spec.Rules = append(playbook.Spec.Rules, playbook.Spec.Rules[0])
		Expect(k8sClient.Create(ctx, playbook)).To(refusedWith("a playbook names each rule once"))
	})

	It("refuses a playbook that names a report kind twice", func() {
		playbook := playbookNamed(apiName("kind-twice"))
		playbook.Spec.Report = append(playbook.Spec.Report, playbook.Spec.Report[0])
		Expect(k8sClient.Create(ctx, playbook)).To(refusedWith("a playbook names each report kind once"))
	})

	It("accepts one kind in two groups", func() {
		playbook := playbookNamed(apiName("two-groups"))
		playbook.Spec.Report = []configv1beta1.GroupKind{
			{Group: ptr.To("apps"), Kind: kindDeployment}, {Group: ptr.To("example.com"), Kind: kindDeployment},
		}
		createObject(playbook)
	})

	It("refuses a minCoveragePercent above 100", func() {
		playbook := playbookNamed(apiName("coverage"))
		playbook.Spec.Findings = &configv1beta1.PlaybookFindings{
			Type: findingsType, Each: vulnerabilitiesName, Key: []string{"id"}, MinCoveragePercent: ptr.To(int32(101)),
		}
		Expect(k8sClient.Create(ctx, playbook)).To(refusedWith("spec.findings.minCoveragePercent", "less than or equal to 100"))
	})

	It("refuses findings without a key", func() {
		// A Go struct drops an empty list, and the wire needs it.
		playbook := rawObject("Playbook", apiName("no-key"), map[string]any{
			"subject":  map[string]any{"kind": kindRole},
			"report":   []any{map[string]any{"kind": kindRole}},
			"rules":    []any{map[string]any{"rule": "read-only"}},
			"findings": map[string]any{"type": findingsType, "each": vulnerabilitiesName, "key": []any{}},
		})
		Expect(k8sClient.Create(ctx, playbook)).To(refusedWith("spec.findings.key", "should have at least 1 items"))
	})

	It("refuses a playbook without report", func() {
		playbook := playbookNamed(apiName("no-report"))
		playbook.Spec.Report = nil
		Expect(k8sClient.Create(ctx, playbook)).To(refusedWith("spec.report: Required value"))
	})

	It("refuses a change of the subject", func() {
		playbook := playbookNamed(apiName("subject"))
		createObject(playbook)
		base := playbook.DeepCopy()
		playbook.Spec.Subject.Kind = kindClusterRole

		// A patch carries no resource version: the manager may bump it first, and an Update would then get a 409.
		Expect(k8sClient.Patch(ctx, playbook, client.MergeFrom(base))).To(refusedWith(
			"subject is immutable: delete the playbook and create it again"))
	})

	It("accepts a change of the report kinds, and of the rules", func() {
		playbook := playbookNamed(apiName("changed"))
		createObject(playbook)
		base := playbook.DeepCopy()
		playbook.Spec.Report = append(playbook.Spec.Report,
			configv1beta1.GroupKind{Group: ptr.To("rbac.authorization.k8s.io"), Kind: kindClusterRole})
		Expect(k8sClient.Patch(ctx, playbook, client.MergeFrom(base))).To(Succeed())

		base = playbook.DeepCopy()
		playbook.Spec.Rules = append(playbook.Spec.Rules, configv1beta1.PlaybookRule{Rule: "platform-default"})
		Expect(k8sClient.Patch(ctx, playbook, client.MergeFrom(base))).To(Succeed())
	})

	It("defaults a rule's priority to 0", func() {
		playbook := playbookNamed(apiName("priority"))
		createObject(playbook)
		Expect(playbook.Spec.Rules[0].Priority).To(HaveValue(BeZero()))
	})
})
