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
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/test/utils"
)

const (
	outcomeWithoutMessage = `apiVersion: config.vexplain.bedag.ch/v1alpha1
kind: Rule
metadata:
  name: e2e-outcome-without-message
spec:
  condition: "true"
  outcomeExpression: "'Fail'"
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

// hubManager and spokeManager are the Deployments of the hub's manager, in hubNamespace, and of the spoke's, in
// spokeNamespace, and hubManagerPods and spokeManagerPods the labels of their pods.
const (
	hubManager   = "vexplain-hub-controller-manager"
	spokeManager = "vexplain-controller-manager"
)

var (
	hubManagerPods   = client.MatchingLabels{componentLabel: "hub"}
	spokeManagerPods = client.MatchingLabels{componentLabel: "spoke"}
)

// managerLogs returns the last lines of both managers' logs, for the report of a spec that failed.
func managerLogs() string {
	hub, _ := kubectl("", "logs", "-n", hubNamespace, "deployment/"+hubManager, "--tail=200")
	spoke, _ := kubectl("", "logs", "-n", spokeNamespace, "deployment/"+spokeManager, "--tail=200")
	return "hub:\n" + hub + "\nspoke:\n" + spoke
}

// kubectl runs kubectl with the suite's kubeconfig, which the Makefile exports, and feeds it stdin.
func kubectl(stdin string, args ...string) (string, error) {
	cmd := exec.Command("kubectl", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	return utils.Run(cmd)
}

// requireNoRestarts fails if no pod of the hub's cluster has one of the sets of labels, or if a container of such a pod
// has restarted: a spec misses a crash that a restart recovered from, such as one out of memory.
func requireNoRestarts(sets ...client.MatchingLabels) {
	for _, labels := range sets {
		var pods corev1.PodList
		Expect(k8s.List(context.Background(), &pods, labels)).To(Succeed())
		Expect(pods.Items).NotTo(BeEmpty(), "no pod has the labels %v", labels)
		for _, p := range pods.Items {
			for _, c := range p.Status.ContainerStatuses {
				Expect(c.RestartCount).To(BeZero(), "container %s of pod %s, last terminated: %+v", c.Name, p.Name,
					c.LastTerminationState.Terminated)
			}
		}
	}
}

// requireNoFailedRestarts fails if no pod of the hub's cluster has the labels, or if a container of such a pod last
// stopped with an exit code other than 0.
func requireNoFailedRestarts(labels client.MatchingLabels) {
	var pods corev1.PodList
	Expect(k8s.List(context.Background(), &pods, labels)).To(Succeed())
	Expect(pods.Items).NotTo(BeEmpty(), "no pod has the labels %v", labels)
	for _, p := range pods.Items {
		for _, c := range p.Status.ContainerStatuses {
			if last := c.LastTerminationState.Terminated; last != nil {
				Expect(last.ExitCode).To(BeZero(), "container %s of pod %s, last terminated: %+v", c.Name, p.Name, last)
			}
		}
	}
}

var _ = Describe("Phase 1", Ordered, func() {
	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			AddReportEntry("manager logs", managerLogs())
		}
	})

	It("starts the hub's manager and the spoke's", func() {
		for _, key := range []client.ObjectKey{
			{Namespace: hubNamespace, Name: hubManager}, {Namespace: spokeNamespace, Name: spokeManager},
		} {
			Eventually(func(g Gomega) {
				var d appsv1.Deployment
				g.Expect(k8s.Get(context.Background(), key, &d)).To(Succeed())
				g.Expect(d.Status.AvailableReplicas).To(BeEquivalentTo(1), "the Deployment %s", key)
			}).Should(Succeed())
		}
	})

	It("serves no resource named evidence or report", func() {
		for _, resource := range []string{"evidence", "evidences", "reports.cluster.vexplain.bedag.ch"} {
			out, err := kubectl("", "get", resource)
			Expect(err).To(HaveOccurred(), resource)
			Expect(out).To(ContainSubstring("the server doesn't have a resource type"), resource)
		}
		out, err := kubectl("", "get", "sev")
		Expect(err).NotTo(HaveOccurred(), out)
	})

	It("refuses a Rule with an outcomeExpression and no messageExpression, with the CEL message", func() {
		out, err := kubectl(outcomeWithoutMessage, "apply", "-f", "-")
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("a rule with an outcomeExpression needs a messageExpression"))
	})

	It("refuses a Playbook that names a rule twice, with the CEL message", func() {
		out, err := kubectl(ruleNamedTwice, "apply", "-f", "-")
		Expect(err).To(HaveOccurred())
		Expect(out).To(ContainSubstring("a playbook names each rule once"))
	})
})
