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

package gateway_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/setup"
	"github.com/bedag/vexplain/internal/testenv"
)

var (
	ctx = context.Background()
	// k8sClient reads and writes through the API server, without a cache.
	k8sClient client.Client
	// nameCounter numbers the MCPServers that the specs create.
	nameCounter atomic.Int64
)

func TestMCPServerReconciler(t *testing.T) {
	RegisterFailHandler(Fail)

	RunSpecs(t, "MCPServer Reconciler Suite")
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))

	env := testenv.Start(setup.Options{OperatorNamespace: namespace, Mode: setup.ModeSpoke})
	k8sClient = env.Client
	// No binary runs the reconciler yet, so it runs on a manager of its own.
	env.StartManager(cache.Options{}, func(mgr ctrl.Manager) error {
		return (&gateway.MCPServerReconciler{
			Client:  mgr.GetClient(),
			Gateway: gateway.New(mgr.GetClient(), namespace),
		}).SetupWithManager(mgr)
	})

	By("creating the operator namespace")
	Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
})

// These specs run the reconciler on a manager against an upstream of their own, so each sees only its own server.
var _ = Describe("MCPServer", func() {
	const (
		timeout  = 30 * time.Second
		interval = 100 * time.Millisecond
	)

	var up *upstream

	BeforeEach(func() {
		var stop func()
		up, stop = startUpstream()
		DeferCleanup(stop)
	})

	// register creates the MCPServer under a name of its own, and deletes it when the spec ends.
	register := func(server *configv1alpha1.MCPServer) string {
		GinkgoHelper()
		server.Name = fmt.Sprintf("%s-%d", server.Name, nameCounter.Add(1))
		Expect(k8sClient.Create(ctx, server)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, server))).To(Succeed()) })
		return server.Name
	}

	// expectReady waits until the reconciler has set the Ready condition of the MCPServer, for its current
	// generation, to status and reason, and returns the MCPServer and the condition.
	expectReady := func(name string, status metav1.ConditionStatus, reason string) (*configv1alpha1.MCPServer, *metav1.Condition) {
		GinkgoHelper()
		var (
			got   *configv1alpha1.MCPServer
			ready *metav1.Condition
		)
		Eventually(func(g Gomega) {
			var obj configv1alpha1.MCPServer
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: name}, &obj)).To(Succeed())
			ready = meta.FindStatusCondition(obj.Status.Conditions, configv1beta1.ConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.ObservedGeneration).To(Equal(obj.Generation))
			g.Expect(ready.Status).To(Equal(status))
			g.Expect(ready.Reason).To(Equal(reason))
			g.Expect(obj.Status.ObservedGeneration).To(Equal(ptr.To(obj.Generation)))
			got = &obj
		}, timeout, interval).Should(Succeed())
		return got, ready
	}

	// offered returns the names of the tools in the MCPServer's status.
	offered := func(obj *configv1alpha1.MCPServer) []string {
		tools := make([]string, 0, len(obj.Status.Tools))
		for _, tool := range obj.Status.Tools {
			tools = append(tools, tool.Name)
		}
		return tools
	}

	// toolSeries returns the "tool/outcome" of the series of the MCPServer's tool calls.
	toolSeries := func(name string) []string {
		GinkgoHelper()
		families, err := ctrlmetrics.Registry.Gather()
		Expect(err).NotTo(HaveOccurred())
		series := []string{}
		for _, family := range families {
			if family.GetName() != "vexplain_tool_calls_total" {
				continue
			}
			for _, m := range family.GetMetric() {
				labels := map[string]string{}
				for _, pair := range m.GetLabel() {
					labels[pair.GetName()] = pair.GetValue()
				}
				if labels["name"] == name {
					series = append(series, labels["tool"]+"/"+labels["outcome"])
				}
			}
		}
		return series
	}

	It("starts the series of the tools that the MCPServer allows, also while its server is down, and ends them with it", func() {
		up.down.Store(true)
		server := up.registered(advisories, toolFetch, toolSearch)
		name := register(server)
		expectReady(name, metav1.ConditionFalse, configv1beta1.ReasonUnreachable)
		Eventually(func() []string { return toolSeries(name) }, timeout, interval).Should(ConsistOf(
			name+"__fetch/ok", name+"__fetch/error", name+"__fetch/refused",
			name+"__search/ok", name+"__search/error", name+"__search/refused"))

		Expect(k8sClient.Delete(ctx, server)).To(Succeed())
		Eventually(func() []string { return toolSeries(name) }, timeout, interval).Should(BeEmpty())
	})

	It("lists the tools of a server that answers", func() {
		name := register(up.registered(advisories, toolFetch, toolSearch))
		obj, _ := expectReady(name, metav1.ConditionTrue, configv1beta1.ReasonAvailable)
		Expect(offered(obj)).To(ConsistOf(toolFetch, toolSearch, toolDeletePage, toolEcho, toolFail, toolBig, toolSlow, toolTwice, toolPicture),
			"the status lists what the server offers, also what the MCPServer doesn't allow")
		Expect(obj.Status.Tools).To(ContainElement(
			configv1alpha1.MCPServerTool{Name: toolFetch, Description: ptr.To("Fetches a page.")}))
		Expect(meta.FindStatusCondition(obj.Status.Conditions, configv1beta1.ConditionStalled)).To(BeNil())
		Expect(meta.FindStatusCondition(obj.Status.Conditions, configv1beta1.ConditionReconciling)).To(BeNil())
	})

	It("names an allowed tool that the server lacks", func() {
		name := register(up.registered(advisories, toolFetch, "summarise", "translate"))
		obj, ready := expectReady(name, metav1.ConditionFalse, configv1beta1.ReasonToolNotOffered)
		Expect(ready.Message).To(And(ContainSubstring("summarise"), ContainSubstring("translate")))
		Expect(ready.Message).NotTo(ContainSubstring(toolFetch))
		Expect(offered(obj)).To(ContainElement(toolFetch))
		Expect(meta.FindStatusCondition(obj.Status.Conditions, configv1beta1.ConditionStalled)).NotTo(BeNil())
	})

	It("reports a server out of reach, and recovers", func() {
		up.down.Store(true)
		name := register(up.registered(advisories, toolFetch))
		obj, _ := expectReady(name, metav1.ConditionFalse, configv1beta1.ReasonUnreachable)
		Expect(obj.Status.Tools).To(BeEmpty())
		Expect(meta.FindStatusCondition(obj.Status.Conditions, configv1beta1.ConditionReconciling)).NotTo(BeNil(),
			"the reconciler asks again")

		By("answering again, with nothing changed on the MCPServer")
		up.down.Store(false)
		obj, _ = expectReady(name, metav1.ConditionTrue, configv1beta1.ReasonAvailable)
		Expect(offered(obj)).To(ContainElement(toolFetch))
	})

	It("reports a header whose Secret lacks the label, with no value of it", func() {
		raw := make([]byte, 24)
		_, err := rand.Read(raw)
		Expect(err).NotTo(HaveOccurred())
		value := hex.EncodeToString(raw)
		secret := secretOf(value, false)
		Expect(k8sClient.Create(ctx, secret)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, secret))).To(Succeed()) })

		name := register(withAuthorization(up.registered(advisories, toolFetch)))
		_, ready := expectReady(name, metav1.ConditionFalse, configv1beta1.ReasonHeaderSecretNotLabelled)
		Expect(ready.Message).To(And(ContainSubstring(headerSecret), ContainSubstring(configv1beta1.LabelMCPHeaders)))
		Expect(up.requests.Load()).To(BeZero(), "the server was asked nothing")

		By("labelling the Secret, and refusing the header that it holds")
		up.refuse.Store(true)
		secret.Labels = map[string]string{configv1beta1.LabelMCPHeaders: "true"}
		Expect(k8sClient.Update(ctx, secret)).To(Succeed())
		_, ready = expectReady(name, metav1.ConditionFalse, configv1beta1.ReasonUnreachable)
		Expect(ready.Message).To(ContainSubstring(redacted))
		Expect(ready.Message).NotTo(ContainSubstring(value))
	})
})
