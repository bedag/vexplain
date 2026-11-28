//go:build e2e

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

package e2e

import (
	"context"
	"os/exec"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/test/utils"
)

const (
	outcomeWithoutMessage = `apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: Rule
metadata:
  name: e2e-outcome-without-message
spec:
  condition: "true"
  outcome: Fail
`
	ruleNamedTwice = `apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: Playbook
metadata:
  name: e2e-rule-twice
spec:
  subject: {group: rbac.authorization.k8s.io, kind: Role}
  report:
  - {group: rbac.authorization.k8s.io, kind: Role}
  rules:
  - rule: read-only
  - rule: read-only
`
)

// managerPods are the labels of the manager's pods.
var managerPods = client.MatchingLabels{"control-plane": "controller-manager"}

// kubectl runs kubectl with the suite's kubeconfig, which the Makefile exports, and feeds it stdin.
func kubectl(stdin string, args ...string) (string, error) {
	cmd := exec.Command("kubectl", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	return utils.Run(cmd)
}

// requireNoRestarts fails if no pod in the namespace of the install has one of the sets of labels, or if a container of
// such a pod has restarted: a spec misses a crash that a restart recovered from, such as one out of memory.
func requireNoRestarts(sets ...client.MatchingLabels) {
	for _, labels := range sets {
		var pods corev1.PodList
		Expect(k8s.List(context.Background(), &pods, client.InNamespace(namespace), labels)).To(Succeed())
		Expect(pods.Items).NotTo(BeEmpty(), "no pod has the labels %v", labels)
		for _, p := range pods.Items {
			for _, c := range p.Status.ContainerStatuses {
				Expect(c.RestartCount).To(BeZero(), "container %s of pod %s, last terminated: %+v", c.Name, p.Name,
					c.LastTerminationState.Terminated)
			}
		}
	}
}

var _ = Describe("Phase 1", Ordered, func() {
	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			logs, _ := kubectl("", "logs", "-n", namespace, "-l", "control-plane=controller-manager", "--tail=200")
			AddReportEntry("manager logs", logs)
		}
	})

	It("starts the manager and reconciles the default AgentProfile", func() {
		Eventually(func(g Gomega) {
			var d appsv1.Deployment
			g.Expect(k8s.Get(context.Background(),
				client.ObjectKey{Namespace: namespace, Name: "vexplain-controller-manager"}, &d)).To(Succeed())
			g.Expect(d.Status.AvailableReplicas).To(BeEquivalentTo(1))

			var p configv1alpha1.AgentProfile
			g.Expect(k8s.Get(context.Background(), client.ObjectKey{Name: "default"}, &p)).To(Succeed())
			ready := meta.FindStatusCondition(p.Status.Conditions, "Ready")
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.ObservedGeneration).To(Equal(p.Generation))
		}).Should(Succeed())
	})

	It("accepts the design's rules and playbooks", func() {
		samples := []string{"config/samples/config_v1alpha1_rule.yaml", "config/samples/config_v1alpha1_playbook.yaml"}
		for _, f := range samples {
			DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "-f", f)
			out, err := kubectl("", "apply", "-f", f)
			Expect(err).NotTo(HaveOccurred(), out)
		}
	})

	It("refuses a Rule with an outcome and no messageExpression, with the CEL message", func() {
		out, err := kubectl(outcomeWithoutMessage, "apply", "-f", "-")
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("a rule with an outcome needs a messageExpression"))
	})

	It("refuses a Playbook that names a rule twice, with the CEL message", func() {
		out, err := kubectl(ruleNamedTwice, "apply", "-f", "-")
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("a playbook names each rule once"))
	})
})
