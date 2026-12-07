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
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	v1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
)

// samplesFile reads a file of config/samples.
func samplesFile(name string) []byte {
	GinkgoHelper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "samples", name))
	Expect(err).NotTo(HaveOccurred())
	return data
}

// These specs check the samples of the triage plane's records against the API server, which an admin copies: each is
// read with no field that its type doesn't know. What `kubectl apply -k config/samples` applies spends nothing and
// decides nothing.
var _ = Describe("The samples of the triage plane's records", func() {
	It("holds an Investigation that is disabled, so that applying the samples hands out no case", func() {
		var sample v1alpha1.Investigation
		fromYAML(string(samplesFile("triage_v1alpha1_investigation.yaml")), &sample)
		Expect(sample.Spec.State).To(HaveValue(Equal(v1alpha1.InvestigationDisabled)))

		// The sample's own namespace needn't exist here, and the specs of this suite can't delete a namespace.
		sample.Namespace, sample.Name = "default", apiName("sample")
		want := sample.Spec.DeepCopy()
		createObject(&sample)
		var got v1alpha1.Investigation
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(&sample), &got)).To(Succeed())
		Expect(got.Spec).To(Equal(*want))
	})

	It("holds a Verdict that the API server accepts", func() {
		var sample v1alpha1.Verdict
		fromYAML(string(samplesFile("triage_v1alpha1_verdict.yaml")), &sample)

		sample.Name = apiName("sample")
		want := sample.Spec.DeepCopy()
		createObject(&sample)
		var got v1alpha1.Verdict
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(&sample), &got)).To(Succeed())
		Expect(got.Spec).To(Equal(*want))
	})

	// A Verdict decides the Assessments that it selects, and a Pass among them would count: applied by accident, it
	// would decide cases that no person looked at.
	It("applies the Investigation with the other samples, and the Verdict never", func() {
		var kustomization struct {
			Resources []string `json:"resources"`
		}
		Expect(yaml.UnmarshalStrict(samplesFile("kustomization.yaml"), &kustomization)).To(Succeed())
		Expect(kustomization.Resources).To(ContainElement("triage_v1alpha1_investigation.yaml"))
		Expect(kustomization.Resources).NotTo(ContainElement("triage_v1alpha1_verdict.yaml"))
	})
})
