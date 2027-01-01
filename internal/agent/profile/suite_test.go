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
	"context"
	"fmt"
	"sync/atomic"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/setup"
	"github.com/bedag/vexplain/internal/testenv"
)

// The specs are in the external package profile_test, as those of the other controller packages are.

const (
	// operatorNamespace is the namespace the controller under test runs in, where its instructions must be.
	operatorNamespace = "vexplain-system"
	// advisoriesName is the MCPServer that the default profile allows a tool of.
	advisoriesName = "advisories"
	// eventRegardingField and eventReasonField are the fields of an event that hold the name of its object and its
	// reason, which the specs select events by.
	eventRegardingField = "regarding.name"
	eventReasonField    = "reason"
)

var (
	ctx = context.Background()
	// k8sClient reads and writes through the API server, without a cache.
	k8sClient client.Client
)

func TestAgentProfileController(t *testing.T) {
	RegisterFailHandler(Fail)

	RunSpecs(t, "AgentProfile Controller Suite")
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))

	env := testenv.Start(setup.Options{OperatorNamespace: operatorNamespace, Mode: setup.ModeSpoke})
	k8sClient = env.Client
	// The hub's manager runs the controller, which a manager in Spoke mode doesn't, so that it runs once here, on a
	// manager of its own, from the cache options that it brings.
	env.StartManager(profile.CacheOptions(operatorNamespace), func(mgr ctrl.Manager) error {
		return (&profile.AgentProfileReconciler{
			Client:            mgr.GetClient(),
			Scheme:            mgr.GetScheme(),
			OperatorNamespace: operatorNamespace,
			Recorder:          mgr.GetEventRecorder("vexplain"),
		}).SetupWithManager(mgr)
	})

	By("creating the operator namespace")
	Expect(k8sClient.Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: operatorNamespace},
	})).To(Succeed())
})

// nameCounter numbers the objects that the specs create.
var nameCounter atomic.Int64

// apiName returns a name that no other spec of the suite uses, and that every kind accepts: a DNS-1123 label that
// starts with prefix.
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

// agentProfile returns an AgentProfile named name that runs on vexplain's runner with the ModelConfig model, with spec
// as it is otherwise.
func agentProfile(name, model string, spec configv1alpha1.AgentProfileSpec) *configv1alpha1.AgentProfile {
	spec.Runner = configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerBuiltin,
		Builtin: &configv1alpha1.BuiltinRunner{ModelRef: configv1alpha1.ModelConfigReference{Name: model}}}
	return &configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: spec}
}

// newModelConfig is a ModelConfig named name. No controller probes it, since the profile reads its spec alone.
func newModelConfig(name string) *configv1alpha1.ModelConfig {
	return &configv1alpha1.ModelConfig{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: configv1alpha1.ModelConfigSpec{
			Endpoint:        "https://llm.example.com/v1",
			Model:           "model-a",
			APIKeySecretRef: configv1beta1.SecretKeyRef{Name: "api-key", Key: "api-key"},
		},
	}
}
