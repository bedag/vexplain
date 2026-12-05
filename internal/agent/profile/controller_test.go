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

package profile_test

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/agent/prompt"
)

// These specs run against the manager that the suite starts for the controller from CacheOptions, so the controller,
// its watches and its cache of ConfigMaps are the real ones. Each spec names its profile, its ModelConfig and its
// ConfigMap on its own, so no spec sees another's.
var _ = Describe("AgentProfile", func() {
	const (
		timeout  = 30 * time.Second
		interval = 100 * time.Millisecond
		// agentProfileInvalid is the reason of the event that reports a profile that can't be used.
		agentProfileInvalid = "AgentProfileInvalid"
		// instructionsKey is the key of the specs' ConfigMaps that holds the instructions.
		instructionsKey = "instructions.md"
		// window is a context window that a ModelConfig states.
		window = int32(200000)
	)

	// createModel creates a ModelConfig with the context window tokens, or none for nil, and returns its name.
	createModel := func(tokens *int32) string {
		GinkgoHelper()
		obj := newModelConfig(apiName("agent-model"))
		obj.Spec.ContextWindowTokens = tokens
		createObject(obj)
		return obj.Name
	}

	// expectProfile waits until the controller has set the Ready condition of the profile named name, for its current
	// generation, to status and reason, and returns the profile and the condition. It reads through k8sClient, so it
	// never sees a stale cache.
	expectProfile := func(name string, status metav1.ConditionStatus, reason string) (
		*configv1alpha1.AgentProfile, *metav1.Condition) {
		GinkgoHelper()
		var (
			got   *configv1alpha1.AgentProfile
			ready *metav1.Condition
		)
		Eventually(func(g Gomega) {
			var obj configv1alpha1.AgentProfile
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &obj)).To(Succeed())
			ready = meta.FindStatusCondition(obj.Status.Conditions, configv1alpha1.ConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.ObservedGeneration).To(Equal(obj.Generation))
			g.Expect(ready.Status).To(Equal(status))
			g.Expect(ready.Reason).To(Equal(reason))
			got = &obj
		}, timeout, interval).Should(Succeed())
		return got, ready
	}

	// expectStalled checks that a profile that isn't Ready is Stalled, with the reason of Ready: each reason needs a
	// change of the profile, of its ModelConfig or of its ConfigMap.
	expectStalled := func(obj *configv1alpha1.AgentProfile, reason string) {
		GinkgoHelper()
		stalled := meta.FindStatusCondition(obj.Status.Conditions, configv1alpha1.ConditionStalled)
		Expect(stalled).NotTo(BeNil())
		Expect(stalled.Reason).To(Equal(reason))
		Expect(obj.Status.ObservedGeneration).To(Equal(ptr.To(obj.Generation)))
	}

	// invalidEvents lists the AgentProfileInvalid events about the profile named name. The events API files the events
	// of a cluster-scoped object in the namespace default.
	invalidEvents := func(name string) func(g Gomega) []eventsv1.Event {
		return func(g Gomega) []eventsv1.Event {
			var list eventsv1.EventList
			g.Expect(k8sClient.List(ctx, &list, client.InNamespace(metav1.NamespaceDefault),
				client.MatchingFields{eventRegardingField: name, eventReasonField: agentProfileInvalid})).To(Succeed())
			return list.Items
		}
	}

	// fromConfigMap is the instructions of the ConfigMap named name.
	fromConfigMap := func(name string) *configv1alpha1.Instructions {
		return &configv1alpha1.Instructions{
			ConfigMapKeyRef: &configv1alpha1.ConfigMapKeyRef{Name: name, Key: instructionsKey}}
	}

	// instructionsConfigMap is a ConfigMap in namespace, named name, that holds text under instructionsKey.
	instructionsConfigMap := func(namespace, name, text string) *corev1.ConfigMap {
		return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Data: map[string]string{instructionsKey: text}}
	}

	It("is created at start as default, with the embedded instructions, and an admin's edits stay", func() {
		key := client.ObjectKey{Name: profile.DefaultName}
		var created configv1alpha1.AgentProfile
		Eventually(func() error { return k8sClient.Get(ctx, key, &created) }, timeout, interval).Should(Succeed())
		Expect(created.Spec.Runner).To(Equal(configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerBuiltin,
			Builtin: &configv1alpha1.BuiltinRunner{ModelRef: configv1alpha1.ModelConfigReference{Name: profile.DefaultName}}}))
		Expect(created.Spec.Instructions).To(BeNil(), "absent instructions are the embedded ones")
		Expect(created.Spec.MCPServers).To(Equal([]configv1alpha1.AgentMCPServer{
			{Name: advisoriesName, ToolNames: []string{"fetch"}}}),
			"fetch, which reads the advisories that a finding links to")

		By("leaving a default that an admin changed as it is")
		// The controller writes the status of the profile meanwhile, so a write of the spec is tried again on a
		// conflict.
		setMaxSteps := func(n int32) {
			GinkgoHelper()
			Eventually(func() error {
				var changed configv1alpha1.AgentProfile
				if err := k8sClient.Get(ctx, key, &changed); err != nil {
					return err
				}
				changed.Spec.Limits.MaxSteps = ptr.To(n)
				return k8sClient.Update(ctx, &changed)
			}, timeout, interval).Should(Succeed())
		}
		setMaxSteps(20)
		DeferCleanup(func() { setMaxSteps(15) })
		Expect(profile.EnsureDefaultAgentProfile(ctx, k8sClient)).To(Succeed())
		var kept configv1alpha1.AgentProfile
		Expect(k8sClient.Get(ctx, key, &kept)).To(Succeed())
		Expect(kept.Spec.Limits.MaxSteps).To(Equal(ptr.To[int32](20)))

		By("creating it again when it is missing")
		Expect(k8sClient.Delete(ctx, &kept)).To(Succeed())
		Eventually(func() error {
			return profile.EnsureDefaultAgentProfile(ctx, k8sClient)
		}, timeout, interval).Should(Succeed())
		var again configv1alpha1.AgentProfile
		Expect(k8sClient.Get(ctx, key, &again)).To(Succeed())
		Expect(again.Spec.Limits.MaxSteps).To(Equal(ptr.To[int32](15)))
		Expect(again.Spec.Runner.Type).To(Equal(configv1alpha1.RunnerBuiltin))
	})

	It("is not Ready, with ContextWindowUnknown, while its model states no context window, and Ready once it does", func() {
		model := createModel(nil)
		obj := agentProfile(apiName("no-window"), model, configv1alpha1.AgentProfileSpec{})
		createObject(obj)

		got, ready := expectProfile(obj.Name, metav1.ConditionFalse, configv1alpha1.ReasonContextWindowUnknown)
		Expect(ready.Message).To(ContainSubstring(model))
		expectStalled(got, configv1alpha1.ReasonContextWindowUnknown)
		Eventually(invalidEvents(obj.Name), timeout, interval).Should(HaveLen(1))

		By("stating a window")
		var m configv1alpha1.ModelConfig
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: model}, &m)).To(Succeed())
		m.Spec.ContextWindowTokens = ptr.To(window)
		Expect(k8sClient.Update(ctx, &m)).To(Succeed())

		got, _ = expectProfile(obj.Name, metav1.ConditionTrue, configv1alpha1.ReasonValid)
		Expect(meta.FindStatusCondition(got.Status.Conditions, configv1alpha1.ConditionStalled)).To(BeNil())

		By("resolving the profile with its defaults and the embedded instructions")
		effective, err := profile.Resolve(ctx, k8sClient, operatorNamespace, obj.Name)
		Expect(err).NotTo(HaveOccurred())
		Expect(effective.Limits.MaxSteps).To(Equal(15))
		Expect(effective.Limits.MaxConcurrentCases).To(Equal(2))
		Expect(effective.Instructions).To(Equal(prompt.Guidance()))
		Expect(effective.InstructionsResourceVersion).To(BeEmpty())
		Expect(effective.Model.Name).To(Equal(model))
	})

	It("is not Ready while its instructions' ConfigMap is missing, with no fallback to the embedded text", func() {
		model := createModel(ptr.To(window))
		name := apiName("instructions")
		obj := agentProfile(apiName("instructions"), model, configv1alpha1.AgentProfileSpec{Instructions: fromConfigMap(name)})
		createObject(obj)

		got, ready := expectProfile(obj.Name, metav1.ConditionFalse, configv1alpha1.ReasonInstructionsMissing)
		Expect(ready.Message).To(ContainSubstring(operatorNamespace + "/" + name))
		expectStalled(got, configv1alpha1.ReasonInstructionsMissing)

		By("recording an AgentProfileInvalid event")
		Eventually(invalidEvents(obj.Name), timeout, interval).Should(HaveLen(1))
		event := invalidEvents(obj.Name)(Default)[0]
		Expect(event.Type).To(Equal(corev1.EventTypeWarning))
		Expect(event.Note).To(Equal(ready.Message))

		By("refusing to resolve it")
		_, err := profile.Resolve(ctx, k8sClient, operatorNamespace, obj.Name)
		Expect(err).To(HaveOccurred())

		By("taking the ConfigMap's text once it exists")
		const text = "Look at the image's SBOM first."
		configMap := instructionsConfigMap(operatorNamespace, name, text)
		createObject(configMap)
		expectProfile(obj.Name, metav1.ConditionTrue, configv1alpha1.ReasonValid)

		effective, err := profile.Resolve(ctx, k8sClient, operatorNamespace, obj.Name)
		Expect(err).NotTo(HaveOccurred())
		Expect(effective.Instructions).To(Equal(text))
		sum := sha256.Sum256([]byte(text))
		Expect(effective.InstructionsSHA256).To(Equal(hex.EncodeToString(sum[:])))
		Expect(effective.InstructionsResourceVersion).To(Equal(configMap.ResourceVersion))
	})

	It("refuses a ConfigMap outside the operator's namespace", func() {
		model := createModel(ptr.To(window))
		name := apiName("elsewhere")
		createObject(instructionsConfigMap(metav1.NamespaceDefault, name, "Text from another namespace."))
		obj := agentProfile(apiName("elsewhere"), model, configv1alpha1.AgentProfileSpec{Instructions: fromConfigMap(name)})
		createObject(obj)

		_, ready := expectProfile(obj.Name, metav1.ConditionFalse, configv1alpha1.ReasonInstructionsMissing)
		Expect(ready.Message).To(ContainSubstring(operatorNamespace + "/" + name))
	})

	It("is not Ready while its ModelConfig is missing", func() {
		obj := agentProfile(apiName("no-model"), "no-such-model", configv1alpha1.AgentProfileSpec{})
		createObject(obj)

		got, ready := expectProfile(obj.Name, metav1.ConditionFalse, configv1alpha1.ReasonModelConfigMissing)
		Expect(ready.Message).To(ContainSubstring("no-such-model"))
		expectStalled(got, configv1alpha1.ReasonModelConfigMissing)
	})
})
