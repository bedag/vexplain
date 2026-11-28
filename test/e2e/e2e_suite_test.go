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
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/test/internal/localcluster"
	"github.com/bedag/vexplain/test/utils"
)

const (
	managerImage = "example.com/vexplain-manager:e2e"
	namespace    = "vexplain-system"
)

// k8s talks to the kind cluster of the suite, which localcluster.Connect has checked.
var k8s client.WithWatch

// TestE2E runs the end-to-end suite on the kind cluster that the Makefile creates, with its own kubeconfig.
func TestE2E(t *testing.T) {
	RegisterFailHandler(Fail)
	SetDefaultEventuallyTimeout(2 * time.Minute)
	SetDefaultEventuallyPollingInterval(time.Second)
	_, _ = fmt.Fprintf(GinkgoWriter, "Starting vexplain end-to-end suite\n")
	RunSpecs(t, "e2e suite")
}

var _ = BeforeSuite(func() {
	scheme := runtime.NewScheme()
	Expect(clientgoscheme.AddToScheme(scheme)).To(Succeed())
	Expect(configv1alpha1.AddToScheme(scheme)).To(Succeed())
	var err error
	k8s, err = localcluster.Connect(scheme)
	Expect(err).NotTo(HaveOccurred(), "the suite runs only on a local kind cluster with its own kubeconfig")

	By("building and loading the manager's image")
	_, err = utils.Run(exec.Command("docker", "build", "--target", "manager", "-t", managerImage, "."))
	Expect(err).NotTo(HaveOccurred())
	Expect(utils.LoadImageToKindClusterWithName(managerImage)).To(Succeed())

	By("installing the CRDs and the manager")
	kustomize := os.Getenv("KUSTOMIZE")
	if kustomize == "" {
		kustomize = "bin/kustomize"
	}
	rendered, err := utils.RunStdout(exec.Command(kustomize, "build", "test/e2e/config"))
	Expect(err).NotTo(HaveOccurred())
	apply := exec.Command("kubectl", "apply", "-f", "-")
	apply.Stdin = strings.NewReader(rendered)
	_, err = utils.Run(apply)
	Expect(err).NotTo(HaveOccurred())
	_, err = utils.Run(exec.Command("kubectl", "wait", "--for=condition=Established", "crd", "--all", "--timeout=60s"))
	Expect(err).NotTo(HaveOccurred())
})
