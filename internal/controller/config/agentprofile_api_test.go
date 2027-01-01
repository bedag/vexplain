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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/profile"
)

// agentProfile returns an AgentProfile named name that runs on vexplain's runner with the ModelConfig named default,
// with spec as it is otherwise.
func agentProfile(name string, spec configv1alpha1.AgentProfileSpec) *configv1alpha1.AgentProfile {
	spec.Runner = configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerBuiltin,
		Builtin: &configv1alpha1.BuiltinRunner{ModelRef: configv1alpha1.ModelConfigReference{Name: profile.DefaultName}}}
	return &configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: spec}
}

// These specs check the schema of the AgentProfile, and the field that the ModelConfig gains with it: the model's
// context window.
var _ = Describe("AgentProfile API", func() {
	Describe("the limits", func() {
		It("default to the plan's values, and leave the instructions absent, which is the embedded text", func() {
			obj := agentProfile(apiName("defaults"), configv1alpha1.AgentProfileSpec{})
			createObject(obj)

			var got configv1alpha1.AgentProfile
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), &got)).To(Succeed())
			Expect(got.Spec.Instructions).To(BeNil())
			Expect(got.Spec.Limits).To(Equal(&configv1alpha1.AgentLimits{
				MaxConcurrentCases:  ptr.To[int32](2),
				MaxSteps:            ptr.To[int32](15),
				MaxTokens:           ptr.To[int32](300000),
				TimeoutSeconds:      ptr.To[int32](900),
				ToolTimeoutSeconds:  ptr.To[int32](120),
				ReservedTokens:      ptr.To[int32](4000),
				ToolResultMaxTokens: ptr.To[int32](4000),
				CaseFileMaxTokens:   ptr.To[int32](16000),
				Compaction: &configv1alpha1.AgentCompaction{
					TriggerPercent: ptr.To[int32](60), KeepRecentToolResults: ptr.To[int32](3)},
			}))
		})

		// limits returns limits with every field at the end of its range that end names.
		limits := func(least bool) *configv1alpha1.AgentLimits {
			pick := func(low, high int32) *int32 {
				if least {
					return ptr.To(low)
				}
				return ptr.To(high)
			}
			return &configv1alpha1.AgentLimits{
				MaxConcurrentCases:  pick(1, 64),
				MaxSteps:            pick(1, 50),
				MaxTokens:           pick(1000, 10000000),
				TimeoutSeconds:      pick(30, 7200),
				ToolTimeoutSeconds:  pick(1, 1800),
				ReservedTokens:      pick(0, 32768),
				ToolResultMaxTokens: pick(256, 32768),
				CaseFileMaxTokens:   pick(1000, 131072),
				Compaction: &configv1alpha1.AgentCompaction{
					TriggerPercent: pick(0, 90), KeepRecentToolResults: pick(1, 10)},
			}
		}

		DescribeTable("hold every limit at the ends of its range",
			func(least bool) {
				createObject(agentProfile(apiName("range"), configv1alpha1.AgentProfileSpec{Limits: limits(least)}))
			},
			Entry("the least", true),
			Entry("the most", false),
		)

		DescribeTable("refuse a limit outside its range",
			func(field string, change func(*configv1alpha1.AgentLimits)) {
				l := limits(true)
				change(l)
				obj := agentProfile(apiName("outside"), configv1alpha1.AgentProfileSpec{Limits: l})
				Expect(k8sClient.Create(ctx, obj)).To(refusedWith("spec.limits." + field))
			},
			Entry("maxConcurrentCases below", "maxConcurrentCases",
				func(l *configv1alpha1.AgentLimits) { l.MaxConcurrentCases = ptr.To[int32](0) }),
			Entry("maxConcurrentCases above", "maxConcurrentCases",
				func(l *configv1alpha1.AgentLimits) { l.MaxConcurrentCases = ptr.To[int32](65) }),
			Entry("triggerPercent above", "compaction.triggerPercent",
				func(l *configv1alpha1.AgentLimits) { l.Compaction.TriggerPercent = ptr.To[int32](91) }),
			Entry("keepRecentToolResults below", "compaction.keepRecentToolResults",
				func(l *configv1alpha1.AgentLimits) { l.Compaction.KeepRecentToolResults = ptr.To[int32](0) }),
			Entry("keepRecentToolResults above", "compaction.keepRecentToolResults",
				func(l *configv1alpha1.AgentLimits) { l.Compaction.KeepRecentToolResults = ptr.To[int32](11) }),
			Entry("maxSteps below", "maxSteps", func(l *configv1alpha1.AgentLimits) { l.MaxSteps = ptr.To[int32](0) }),
			Entry("maxSteps above", "maxSteps", func(l *configv1alpha1.AgentLimits) { l.MaxSteps = ptr.To[int32](51) }),
			Entry("maxTokens below", "maxTokens", func(l *configv1alpha1.AgentLimits) { l.MaxTokens = ptr.To[int32](999) }),
			Entry("maxTokens above", "maxTokens", func(l *configv1alpha1.AgentLimits) { l.MaxTokens = ptr.To[int32](10000001) }),
			Entry("timeoutSeconds below", "timeoutSeconds", func(l *configv1alpha1.AgentLimits) { l.TimeoutSeconds = ptr.To[int32](29) }),
			Entry("timeoutSeconds above", "timeoutSeconds", func(l *configv1alpha1.AgentLimits) { l.TimeoutSeconds = ptr.To[int32](7201) }),
			Entry("toolTimeoutSeconds below", "toolTimeoutSeconds",
				func(l *configv1alpha1.AgentLimits) { l.ToolTimeoutSeconds = ptr.To[int32](0) }),
			Entry("toolTimeoutSeconds above", "toolTimeoutSeconds",
				func(l *configv1alpha1.AgentLimits) { l.ToolTimeoutSeconds = ptr.To[int32](1801) }),
			Entry("reservedTokens below", "reservedTokens", func(l *configv1alpha1.AgentLimits) { l.ReservedTokens = ptr.To[int32](-1) }),
			Entry("reservedTokens above", "reservedTokens",
				func(l *configv1alpha1.AgentLimits) { l.ReservedTokens = ptr.To[int32](32769) }),
			Entry("toolResultMaxTokens below", "toolResultMaxTokens",
				func(l *configv1alpha1.AgentLimits) { l.ToolResultMaxTokens = ptr.To[int32](255) }),
			Entry("toolResultMaxTokens above", "toolResultMaxTokens",
				func(l *configv1alpha1.AgentLimits) { l.ToolResultMaxTokens = ptr.To[int32](32769) }),
			Entry("caseFileMaxTokens below", "caseFileMaxTokens",
				func(l *configv1alpha1.AgentLimits) { l.CaseFileMaxTokens = ptr.To[int32](999) }),
			Entry("caseFileMaxTokens above", "caseFileMaxTokens",
				func(l *configv1alpha1.AgentLimits) { l.CaseFileMaxTokens = ptr.To[int32](131073) }),
		)
	})

	Describe("the instructions", func() {
		It("take a ConfigMap with its reference, or inline text", func() {
			createObject(agentProfile(apiName("configmap"), configv1alpha1.AgentProfileSpec{
				Instructions: &configv1beta1.Instructions{
					ConfigMapKeyRef: &configv1beta1.ConfigMapKeyRef{Name: "agent-instructions", Key: "instructions.md"}}}))
			createObject(agentProfile(apiName("inline"), configv1alpha1.AgentProfileSpec{
				Instructions: &configv1beta1.Instructions{Inline: ptr.To("Name the advisory that you rely on.")}}))
		})
	})

	Describe("the MCP servers", func() {
		It("keeps the entries, with and without toolNames", func() {
			servers := []configv1alpha1.AgentMCPServer{
				{Name: advisoriesName, ToolNames: []string{"fetch"}},
				{Name: "docs"},
			}
			obj := agentProfile(apiName("servers"), configv1alpha1.AgentProfileSpec{MCPServers: servers})
			createObject(obj)

			var got configv1alpha1.AgentProfile
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), &got)).To(Succeed())
			Expect(got.Spec.MCPServers).To(Equal(servers))
		})

		It("refuses an entry without a name", func() {
			obj := rawObject("AgentProfile", apiName("server"), map[string]any{
				"runner":     map[string]any{typeField: "Builtin", "builtin": map[string]any{"modelRef": map[string]any{nameField: profile.DefaultName}}},
				"mcpServers": []any{map[string]any{}},
			})
			Expect(k8sClient.Create(ctx, obj)).To(refusedWith("spec.mcpServers[0].name"))
		})
	})

	It("refuses a profile without a runner", func() {
		obj := rawObject("AgentProfile", apiName("runner"), map[string]any{})
		Expect(k8sClient.Create(ctx, obj)).To(refusedWith("spec.runner"))
	})

	// The sample is what an admin copies, and it shows the profile that the operator creates.
	It("accepts the sample", func() {
		data, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "samples", "config_v1alpha1_agentprofile.yaml"))
		Expect(err).NotTo(HaveOccurred())
		sample := &configv1alpha1.AgentProfile{}
		Expect(yaml.UnmarshalStrict(data, sample)).To(Succeed())
		Expect(sample.Name).To(Equal(profile.DefaultName))
		Expect(sample.Spec.Runner.Builtin.ModelRef.Name).To(Equal(profile.DefaultName))

		sample.Name = apiName("sample")
		Expect(k8sClient.Create(ctx, sample, client.DryRunAll)).To(Succeed())
	})

	Describe("the model's context window", func() {
		withWindow := func(tokens int32) *configv1alpha1.ModelConfig {
			obj := newModelConfig(apiName("window"), listedModel, "window")
			obj.Spec.ContextWindowTokens = ptr.To(tokens)
			return obj
		}

		DescribeTable("holds a window from 1024 to 10000000 tokens",
			func(tokens int32) { Expect(k8sClient.Create(ctx, withWindow(tokens), client.DryRunAll)).To(Succeed()) },
			Entry("the least", int32(1024)),
			Entry("the most", int32(10000000)),
		)

		DescribeTable("refuses a window outside it",
			func(tokens int32) {
				Expect(k8sClient.Create(ctx, withWindow(tokens), client.DryRunAll)).To(refusedWith("spec.contextWindowTokens"))
			},
			Entry("one below", int32(1023)),
			Entry("one above", int32(10000001)),
		)

		It("is optional, with no default", func() {
			obj := newModelConfig(apiName("window"), listedModel, "window")
			Expect(k8sClient.Create(ctx, obj, client.DryRunAll)).To(Succeed())
			Expect(obj.Spec.ContextWindowTokens).To(BeNil())
		})
	})
})
