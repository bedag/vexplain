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

package v1alpha1_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/testenv"
)

// These specs check the schema of what an admin sets for the triage plane against an API server with the CRDs of
// config/crd/bases, as the API specs of internal/controller/config do. No controller runs: the specs read back what
// the API server stored and defaulted.

var (
	ctx = context.Background()
	// k8sClient reads and writes through the API server, without a cache.
	k8sClient client.Client
	// nameCounter numbers the objects that the specs create.
	nameCounter atomic.Int64
)

func TestTriageTypes(t *testing.T) {
	RegisterFailHandler(Fail)

	RunSpecs(t, "Triage Types Suite")
}

var _ = BeforeSuite(func() {
	cfg := testenv.StartAPIServer()
	scheme := runtime.NewScheme()
	Expect(configv1alpha1.AddToScheme(scheme)).To(Succeed())
	Expect(configv1beta1.AddToScheme(scheme)).To(Succeed())
	var err error
	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme})
	Expect(err).NotTo(HaveOccurred())
})

// apiName returns a name that no other spec uses, and that every kind accepts.
func apiName(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, nameCounter.Add(1))
}

// createObject creates obj, and deletes it when the spec ends.
func createObject(obj client.Object) {
	GinkgoHelper()
	Expect(k8sClient.Create(ctx, obj)).To(Succeed())
	DeferCleanup(func() {
		Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed())
	})
}

// refusedWith matches the error of a request that the API server refused as invalid, and whose message holds each of
// parts.
func refusedWith(parts ...string) types.GomegaMatcher {
	matchers := make([]types.GomegaMatcher, 0, 1+len(parts))
	matchers = append(matchers, Satisfy(apierrors.IsInvalid))
	for _, part := range parts {
		matchers = append(matchers, MatchError(ContainSubstring(part)))
	}
	return And(matchers...)
}

// playbook returns a playbook that the schema accepts, with triage as its triage section.
func playbook(triage *configv1beta1.PlaybookTriage) *configv1beta1.Playbook {
	return &configv1beta1.Playbook{
		ObjectMeta: metav1.ObjectMeta{Name: apiName("playbook")},
		Spec: configv1beta1.PlaybookSpec{
			Subject: configv1beta1.GroupKind{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image"},
			Report:  []configv1beta1.GroupKind{{Group: ptr.To("apps"), Kind: "Deployment"}},
			Rules:   []configv1beta1.PlaybookRule{{Rule: "fix-available"}},
			Triage:  triage,
		},
	}
}

// builtin is a runner of vexplain's own, with the model named default.
func builtin() configv1alpha1.AgentRunner {
	return configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerBuiltin,
		Builtin: &configv1alpha1.BuiltinRunner{ModelRef: configv1alpha1.ModelConfigReference{Name: defaultName}}}
}

// external is a runner that the agent at url serves.
func external(url string) *configv1alpha1.ExternalRunner {
	return &configv1alpha1.ExternalRunner{URL: url, Audience: "agent-a",
		ServiceAccountRef: configv1beta1.ServiceAccountReference{Namespace: "team-a", Name: "triage"}}
}

// agentProfile returns a profile with runner and spec as it is otherwise.
func agentProfile(runner configv1alpha1.AgentRunner, spec configv1alpha1.AgentProfileSpec) *configv1alpha1.AgentProfile {
	spec.Runner = runner
	return &configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: apiName("profile")}, Spec: spec}
}

// defaultName is the name of the AgentProfile and the ModelConfig that the specs refer to.
const defaultName = "default"

// designTriage is the triage section of the design's container-CVE playbook.
const designTriage = `
agentProfileRef: {name: default}
instructions:
  configMapKeyRef: {name: container-cves-instructions, key: instructions.md}
evidence:
  include:
  - {name: sbom, type: ch.bedag.vexplain.sbom.v1}
  onDemand:
  - {name: presence, type: ch.bedag.vexplain.presence.v1}
matchConditions:
- name: only-open
  expression: case.results.warn > 0
validations:
- name: sbom-covers-the-image
  expression: >-
    ledger.exists(e, e.kind == "Evidence" && !e.stale &&
      e.type == "ch.bedag.vexplain.sbom.v1" && e.coveragePercent >= 90)
  message: The SBOM covers less than 90% of the image, so a pass or a skip can't be proposed.
- name: pass-cites-the-sbom-and-an-advisory
  expression: >-
    proposal.cited.exists(e, e.kind == "Evidence" && e.type == "ch.bedag.vexplain.sbom.v1") &&
    proposal.cited.exists(e, e.kind == "ToolResult" && e.tool == "advisories__fetch")
  message: A pass must cite the SBOM and an advisory page.
`

var _ = Describe("What an admin sets for the triage plane", func() {
	It("takes a playbook with a triage section", func() {
		var triage configv1beta1.PlaybookTriage
		Expect(yaml.UnmarshalStrict([]byte(designTriage), &triage)).To(Succeed())
		obj := playbook(&triage)
		createObject(obj)

		var got configv1beta1.Playbook
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), &got)).To(Succeed())
		Expect(got.Spec.Triage).To(Equal(&triage))
	})

	It("refuses instructions that are both inline and from a ConfigMap", func() {
		obj := playbook(&configv1beta1.PlaybookTriage{
			AgentProfileRef: configv1beta1.AgentProfileReference{Name: defaultName},
			Instructions: &configv1beta1.Instructions{Inline: ptr.To("Read the SBOM first."),
				ConfigMapKeyRef: &configv1beta1.ConfigMapKeyRef{Name: "instructions", Key: "instructions.md"}},
		})
		Expect(k8sClient.Create(ctx, obj)).To(refusedWith("spec.triage.instructions",
			"instructions are inline or from a ConfigMap, not both"))
	})

	// named is an entry under evidence, of one of two types.
	named := func(name, typ string) configv1beta1.TriageEvidenceType {
		return configv1beta1.TriageEvidenceType{Name: name, Type: "ch.bedag.vexplain." + typ + ".v1"}
	}
	withEvidence := func(include, onDemand []configv1beta1.TriageEvidenceType) *configv1beta1.Playbook {
		return playbook(&configv1beta1.PlaybookTriage{
			AgentProfileRef: configv1beta1.AgentProfileReference{Name: defaultName},
			Evidence:        &configv1beta1.TriageEvidence{Include: include, OnDemand: onDemand},
		})
	}
	type types = []configv1beta1.TriageEvidenceType

	DescribeTable("refuses evidence that uses a type or a name twice, or has no good name",
		func(include, onDemand types, field, message string) {
			Expect(k8sClient.Create(ctx, withEvidence(include, onDemand))).To(refusedWith(field, message))
		},
		Entry("a type under include and onDemand", types{named("a", "sbom")}, types{named("b", "sbom")},
			"spec.triage.evidence", "a type and a name are used once across include and onDemand"),
		Entry("a name under include and onDemand", types{named("a", "sbom")}, types{named("a", "presence")},
			"spec.triage.evidence", "a type and a name are used once across include and onDemand"),
		Entry("a type twice under include", types{named("a", "sbom"), named("b", "sbom")}, nil,
			"spec.triage.evidence.include", "a type and a name are used once across include and onDemand"),
		Entry("a name twice under include", types{named("a", "sbom"), named("a", "presence")}, nil,
			"spec.triage.evidence.include[1]", "Duplicate value"),
		Entry("no name", types{named("", "sbom")}, nil,
			"spec.triage.evidence.include[0].name", "Required value"),
		Entry("a name in capitals", types{named("SBOM", "sbom")}, nil,
			"spec.triage.evidence.include[0].name", "should match"),
		Entry("a name with a hyphen", types{named("a-b", "sbom")}, nil,
			"spec.triage.evidence.include[0].name", "should match"),
	)

	DescribeTable("refuses a runner whose member doesn't match its type",
		func(runner configv1alpha1.AgentRunner) {
			Expect(k8sClient.Create(ctx, agentProfile(runner, configv1alpha1.AgentProfileSpec{}))).To(
				refusedWith("spec.runner", "the runner sets the member that its type names, and no other"))
		},
		Entry("Builtin with external set", func() configv1alpha1.AgentRunner {
			r := builtin()
			r.External = external("https://agent.example/a2a")
			return r
		}()),
		Entry("External with neither", configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerExternal}),
		Entry("Interactive with builtin", func() configv1alpha1.AgentRunner {
			r := builtin()
			r.Type = configv1alpha1.RunnerInteractive
			return r
		}()),
		Entry("Interactive with external", configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerInteractive,
			External: external("https://agent.example/a2a")}),
	)

	It("takes an interactive runner without settings", func() {
		runner := configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerInteractive}
		createObject(agentProfile(runner, configv1alpha1.AgentProfileSpec{}))
	})

	It("refuses an external runner over plain HTTP", func() {
		runner := configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerExternal,
			External: external("http://agent.example/a2a")}
		Expect(k8sClient.Create(ctx, agentProfile(runner, configv1alpha1.AgentProfileSpec{}))).To(
			refusedWith("spec.runner.external.url"))
	})

	It("takes the design's MCPServer, and defaults its timeout", func() {
		obj := &configv1alpha1.MCPServer{
			ObjectMeta: metav1.ObjectMeta{Name: apiName("advisories")},
			Spec: configv1alpha1.MCPServerSpec{
				Description: ptr.To("Fetches advisory pages from an allowlist of domains"),
				URL:         "https://advisories.example/mcp",
				HeadersFrom: []configv1alpha1.HeaderFrom{{Name: "Authorization", ValueFrom: configv1alpha1.HeaderValueSource{
					SecretKeyRef: &configv1beta1.SecretKeyRef{Name: "advisories-token", Key: "token"}}}},
				ToolNames:        []string{"fetch"},
				AddressArguments: []configv1alpha1.AddressArgument{{Tool: "fetch", Argument: "url"}},
			},
		}
		createObject(obj)
		Expect(obj.Spec.TimeoutSeconds).To(Equal(ptr.To[int32](30)))
	})

	It("refuses an MCPServer without toolNames", func() {
		obj := &configv1alpha1.MCPServer{
			ObjectMeta: metav1.ObjectMeta{Name: apiName("advisories")},
			Spec:       configv1alpha1.MCPServerSpec{URL: "https://advisories.example/mcp"},
		}
		Expect(k8sClient.Create(ctx, obj)).To(refusedWith("spec.toolNames"))
	})

	It("refuses an MCPServer whose URL could carry a credential", func() {
		for _, url := range []string{"https://advisories.example/mcp?key=abc", "https://user:abc@advisories.example/mcp"} {
			obj := &configv1alpha1.MCPServer{
				ObjectMeta: metav1.ObjectMeta{Name: apiName("advisories")},
				Spec:       configv1alpha1.MCPServerSpec{URL: url, ToolNames: []string{"lookup"}},
			}
			Expect(k8sClient.Create(ctx, obj)).To(refusedWith("spec.url", "headersFrom"), url)
		}
	})

	It("takes a triggerPercent of 0 and refuses 5", func() {
		withTrigger := func(percent int32) *configv1alpha1.AgentProfile {
			return agentProfile(builtin(), configv1alpha1.AgentProfileSpec{Limits: &configv1alpha1.AgentLimits{
				Compaction: &configv1alpha1.AgentCompaction{TriggerPercent: ptr.To(percent)}}})
		}
		createObject(withTrigger(0))
		Expect(k8sClient.Create(ctx, withTrigger(5))).To(refusedWith("spec.limits.compaction.triggerPercent"))
	})
})
