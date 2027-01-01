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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	"k8s.io/apiserver/pkg/authentication/user"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/controller/hub/cabundle"
	"github.com/bedag/vexplain/internal/remote"
	"github.com/bedag/vexplain/test/utils"
)

// agentName is vexplain-agent's Deployment, Service and ServiceAccount, in the namespace of the agent's servers.
const agentName = "vexplain-agent"

// agentPods are the labels of vexplain-agent's pods.
var agentPods = client.MatchingLabels{componentLabel: "agent"}

// Phase 7 runs vexplain-agent from its install: with the certificate that the manager issues, its agent card open to
// all, and A2A to the hub's manager's ServiceAccount alone, which it tells by the cluster's review of a token.
var _ = Describe("Phase 7: vexplain-agent", func() {
	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			logs, _ := kubectl("", "logs", "-n", triageNamespace, "deployment/"+agentName, "--tail=200")
			AddReportEntry("vexplain-agent logs", logs)
		}
	})

	It("serves its agent card", func(ctx SpecContext) {
		By("waiting for vexplain-agent, whose pod starts once the manager has issued its certificate")
		out, err := kubectl("", "rollout", "status", "deployment/"+agentName, "-n", triageNamespace, "--timeout=300s")
		Expect(err).NotTo(HaveOccurred(), out)

		By("trusting the bundle that the manager publishes, for the name of vexplain-agent's Service")
		var published corev1.ConfigMap
		Expect(k8s.Get(ctx, client.ObjectKey{Namespace: triageNamespace, Name: cabundle.ConfigMap}, &published)).To(Succeed())
		roots := x509.NewCertPool()
		Expect(roots.AppendCertsFromPEM([]byte(published.Data[cabundle.Key]))).To(BeTrue())
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: roots, ServerName: agentName + "." + triageNamespace + ".svc", MinVersion: tls.VersionTLS12}}
		DeferCleanup(transport.CloseIdleConnections)
		// The port-forward reaches the pod from the node, which the NetworkPolicy doesn't hold back.
		address := "https://" + forwardTo(triageNamespace, agentName, 443)

		By("reading the card without a token")
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, address+"/.well-known/agent-card.json", nil)
		Expect(err).NotTo(HaveOccurred())
		response, err := (&http.Client{Transport: transport}).Do(request)
		Expect(err).NotTo(HaveOccurred())
		defer func() { _ = response.Body.Close() }()
		Expect(response.StatusCode).To(Equal(http.StatusOK))
		var card struct {
			Name                string `json:"name"`
			SupportedInterfaces []struct {
				URL             string `json:"url"`
				ProtocolBinding string `json:"protocolBinding"`
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"supportedInterfaces"`
		}
		Expect(json.NewDecoder(response.Body).Decode(&card)).To(Succeed())
		Expect(card.Name).To(Equal(agentName))
		Expect(card.SupportedInterfaces).To(HaveLen(1))
		Expect(card.SupportedInterfaces[0].URL).To(Equal("https://" + agentName + "." + triageNamespace + ".svc"))
		Expect(card.SupportedInterfaces[0].ProtocolBinding).To(Equal("JSONRPC"))
		Expect(card.SupportedInterfaces[0].ProtocolVersion).To(Equal("1.0"))

		// The cluster reviews a token with vexplain-agent's own role: a token of another ServiceAccount is refused as
		// that caller's, which takes a review that succeeded, and one without a token before any review.
		By("handing out a case without a token, and as a ServiceAccount that is not the manager's")
		status := func(token string) int {
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, address,
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"no-such-task"}}`))
			Expect(err).NotTo(HaveOccurred())
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("A2A-Version", "1.0")
			response, err := (&http.Client{Transport: bearer{token: token, next: transport}}).Do(request)
			Expect(err).NotTo(HaveOccurred())
			defer func() { _ = response.Body.Close() }()
			return response.StatusCode
		}
		// tokenOf asks the cluster for a token for vexplain-agent, of the ServiceAccount account in the manager's
		// namespace, the hub's. RunStdout logs the command and never its output.
		tokenOf := func(account string) string {
			token, err := utils.RunStdout(exec.Command("kubectl", "create", "token", account, "-n", hubNamespace,
				"--audience", identity.AudienceAgent))
			Expect(err).NotTo(HaveOccurred())
			return strings.TrimSpace(token)
		}
		Expect(status("")).To(Equal(http.StatusUnauthorized))
		Expect(status(tokenOf("default"))).To(Equal(http.StatusForbidden))

		By("asking as the hub's manager's ServiceAccount for a task that the runner doesn't have")
		// The answer is JSON-RPC's, which says that there is no such task, so the request passed.
		Expect(status(tokenOf(hubManager))).To(Equal(http.StatusOK))
	}, SpecTimeout(10*time.Minute))

	// The namespaces keep apart the Secrets of the agent's servers and the hub's, which hold the clusters' tokens.
	It("reads the Secrets of its own namespace alone", func(ctx SpecContext) {
		for _, name := range []string{agentName, mcpName} {
			server := types.NamespacedName{Namespace: triageNamespace, Name: name}
			Expect(may(ctx, server, "list", "secrets", triageNamespace, "")).To(BeTrue(), name)
			Expect(may(ctx, server, "list", "secrets", hubNamespace, "")).To(BeFalse(), name)
			Expect(may(ctx, server, "get", "secrets", hubNamespace, remote.TokenSecretName(hubCluster))).To(BeFalse(), name)
		}

		By("asking for the ConfigMaps of the instructions, all that vexplain-mcp reads in the hub's namespace")
		Expect(may(ctx, types.NamespacedName{Namespace: triageNamespace, Name: mcpName}, "list", "configmaps",
			hubNamespace, "")).To(BeTrue())

		By("asking for the hub's manager, which writes the servers' certificates by their names")
		manager := types.NamespacedName{Namespace: hubNamespace, Name: hubManager}
		Expect(may(ctx, manager, "get", "secrets", triageNamespace, mcpName+"-tls")).To(BeTrue())
		Expect(may(ctx, manager, "update", "secrets", triageNamespace, mcpName+"-tls")).To(BeTrue())
		Expect(may(ctx, manager, "list", "secrets", triageNamespace, "")).To(BeFalse())
	})
})

// may asks the cluster whether the ServiceAccount account may do verb on the core group's resource in namespace: on the
// object called name, or on all of them if it is empty.
func may(ctx context.Context, account types.NamespacedName, verb, resource, namespace, name string) bool {
	review := &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
		User:   serviceaccount.MakeUsername(account.Namespace, account.Name),
		Groups: append(serviceaccount.MakeGroupNames(account.Namespace), user.AllAuthenticated),
		ResourceAttributes: &authorizationv1.ResourceAttributes{
			Verb: verb, Resource: resource, Namespace: namespace, Name: name},
	}}
	Expect(k8s.Create(ctx, review)).To(Succeed())
	return review.Status.Allowed
}
