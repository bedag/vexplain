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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

// samplesOf reads the documents of a file of config/samples, each decoded strictly into into(), which
// returns a fresh object for one document.
func samplesOf[T any](file string) []T {
	GinkgoHelper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "samples", file))
	Expect(err).NotTo(HaveOccurred())
	var out []T
	for doc := range strings.SplitSeq(string(data), "\n---\n") {
		var obj T
		Expect(yaml.UnmarshalStrict([]byte(doc), &obj)).To(Succeed())
		out = append(out, obj)
	}
	return out
}

// These specs check the schema of the Rule against the API server: the shape of its inputs and the
// rules of its CEL fields.
var _ = Describe("Rule API", func() {
	// ruleNamed returns a rule that the schema accepts.
	ruleNamed := func(name string) *configv1alpha1.Rule {
		return &configv1alpha1.Rule{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: configv1alpha1.RuleSpec{
				Inputs:    []configv1alpha1.RuleInput{{Name: "contents", Type: contentsType}},
				Condition: "contents.removedPackages.exists(p, p == finding.packageName)",
			},
		}
	}

	It("accepts the sample rules, as config/samples holds them", func() {
		samples := samplesOf[configv1alpha1.Rule]("config_v1alpha1_rule.yaml")
		Expect(samples).To(HaveLen(7))
		for _, want := range samples {
			createObject(want.DeepCopy())

			var got configv1alpha1.Rule
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(&want), &got)).To(Succeed())
			Expect(got.Spec).To(Equal(want.Spec))
		}
	})

	It("accepts an input that names its records by keys", func() {
		rule := ruleNamed(apiName("keys"))
		rule.Spec.Inputs = []configv1alpha1.RuleInput{
			{Name: "exposure", Type: exposureType},
			{Name: "answers", Type: "example.reverse-proxy.answer.v1alpha1", Keys: ptr.To("exposure.external.entryPoints.map(e, e.host)")},
		}
		rule.Spec.Condition = "answers.exists(a, a.internet)"
		createObject(rule)
	})

	It("refuses an outcomeExpression of more than 4096 characters", func() {
		rule := ruleNamed(apiName("outcome"))
		rule.Spec.OutcomeExpression = ptr.To(strings.Repeat("a", 4097))
		rule.Spec.MessageExpression = ptr.To("'x'")
		Expect(k8sClient.Create(ctx, rule)).To(refusedWith("spec.outcomeExpression", "4096"))
	})

	It("takes a rule that only gives an urgency", func() {
		rule := ruleNamed(apiName("urgency"))
		rule.Spec.OutcomeExpression, rule.Spec.MessageExpression = nil, nil
		rule.Spec.UrgencyExpression = ptr.To("'Immediate'")
		createObject(rule)
	})

	It("refuses an urgencyExpression of more than 4096 characters", func() {
		rule := ruleNamed(apiName("long-urgency"))
		rule.Spec.UrgencyExpression = ptr.To(strings.Repeat("x", 4097))
		Expect(k8sClient.Create(ctx, rule)).To(refusedWith("spec.urgencyExpression", "4096"))
	})

	It("refuses an outcomeExpression without a messageExpression", func() {
		rule := ruleNamed(apiName("no-message"))
		rule.Spec.OutcomeExpression = ptr.To("'Pass'")
		Expect(k8sClient.Create(ctx, rule)).To(refusedWith("a rule with an outcomeExpression needs a messageExpression"))
	})

	It("refuses an input with both key and keys", func() {
		rule := ruleNamed(apiName("both"))
		rule.Spec.Inputs[0].Key = ptr.To("a")
		rule.Spec.Inputs[0].Keys = ptr.To("[a]")
		Expect(k8sClient.Create(ctx, rule)).To(refusedWith("an input takes key or keys, not both"))
	})

	DescribeTable("refuses an input named after what the CEL already sees",
		func(name string) {
			rule := ruleNamed(apiName("reserved"))
			rule.Spec.Inputs[0].Name = name
			Expect(k8sClient.Create(ctx, rule)).To(refusedWith("an input can't take the names finding, meta or variables"))
		},
		Entry("finding", "finding"),
		Entry("meta", "meta"),
		Entry("variables", "variables"),
	)

	It("refuses a variable named twice", func() {
		rule := ruleNamed(apiName("variables"))
		rule.Spec.Variables = []configv1alpha1.RuleVariable{{Name: "a", Expression: "1"}, {Name: "a", Expression: "2"}}
		Expect(k8sClient.Create(ctx, rule)).To(refusedWith("spec.variables[1]", "Duplicate value"))
	})
})
