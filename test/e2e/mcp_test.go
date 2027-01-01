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
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/controller/hub/cabundle"
	"github.com/bedag/vexplain/test/utils"
)

const (
	// mcpName is vexplain-mcp's Deployment, Service and ServiceAccount, in the namespace of the agent's servers.
	mcpName = "vexplain-mcp"
	// builtinRunner is the ServiceAccount that vexplain-mcp takes for vexplain's own runner, which the install runs
	// vexplain-agent with.
	builtinRunner = agentName
	// advisoriesName is the advisories server's Deployment and its Service, in the same namespace, and
	// advisoriesServer the MCPServer that registers it.
	advisoriesName   = "vexplain-advisories"
	advisoriesServer = "advisories"
)

// mcpPods are the labels of vexplain-mcp's pods, and advisoriesPods those of the advisories server's.
var (
	mcpPods        = client.MatchingLabels{componentLabel: "mcp"}
	advisoriesPods = client.MatchingLabels{componentLabel: "advisories"}
)

// forwardedPort finds the local port in the first line of kubectl port-forward: "Forwarding from 127.0.0.1:<port> ->".
var forwardedPort = regexp.MustCompile(`127\.0\.0\.1:(\d+)`)

// forwardTo forwards a local port to a port of the Service in namespace until the spec ends, and returns its address.
func forwardTo(namespace, service string, port int) string {
	forward := exec.Command("kubectl", "port-forward", "-n", namespace, "service/"+service, ":"+strconv.Itoa(port))
	stdout, err := forward.StdoutPipe()
	Expect(err).NotTo(HaveOccurred())
	Expect(forward.Start()).To(Succeed())
	DeferCleanup(func() {
		_ = forward.Process.Kill()
		_ = forward.Wait()
	})
	lines := bufio.NewReader(stdout)
	line, err := lines.ReadString('\n')
	Expect(err).NotTo(HaveOccurred(), "kubectl port-forward ended before it forwarded a port")
	found := forwardedPort.FindStringSubmatch(line)
	Expect(found).NotTo(BeNil(), "kubectl port-forward names no local port: %s", line)
	// kubectl writes a line for every connection, which nobody reads.
	go func() { _, _ = io.Copy(io.Discard, lines) }()
	return "127.0.0.1:" + found[1]
}

// scrapeStatus reads /metrics of a port of the Service in namespace with the token, or without one if it is empty, and
// returns the status and the body. The metrics servers sign their certificate themselves, so it isn't verified, as a
// ServiceMonitor does not either.
func scrapeStatus(namespace, service string, port int, token string) (int, []byte) {
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}} //nolint:gosec // see above
	DeferCleanup(transport.CloseIdleConnections)
	response, err := (&http.Client{Transport: bearer{token: token, next: transport}}).Get(
		"https://" + forwardTo(namespace, service, port) + "/metrics")
	Expect(err).NotTo(HaveOccurred())
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	Expect(err).NotTo(HaveOccurred())
	return response.StatusCode, body
}

// scrape reads /metrics of a port of the Service in namespace as the ServiceAccount e2e-scraper, which the suite binds
// to vexplain-metrics-reader, and returns the families by name. Every call starts a port-forward: poll it every few
// seconds, not at Eventually's default.
func scrape(g Gomega, namespace, service string, port int) map[string]*dto.MetricFamily {
	token, err := utils.RunStdout(exec.Command("kubectl", "create", "token", "e2e-scraper", "-n", hubNamespace))
	g.Expect(err).NotTo(HaveOccurred())
	status, body := scrapeStatus(namespace, service, port, strings.TrimSpace(token))
	g.Expect(status).To(Equal(http.StatusOK), string(body))
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(bytes.NewReader(body))
	g.Expect(err).NotTo(HaveOccurred())
	return families
}

// getCaseTool is the tool of vexplain-mcp that hands a run its case.
const getCaseTool = "get_case"

// metricsPort is the port of vexplain-agent's and vexplain-mcp's Services that serves their metrics.
const metricsPort = 8444

// bearer adds a token to every request, unless it is empty.
type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	if b.token != "" {
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.next.RoundTrip(r)
}

// Phase 7 runs vexplain-mcp from its install: with the certificate that the manager issues, the review of every
// caller's token by the cluster, and its own role.
var _ = Describe("Phase 7: vexplain-mcp", func() {
	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			logs, _ := kubectl("", "logs", "-n", triageNamespace, "deployment/"+mcpName, "--tail=200")
			AddReportEntry("vexplain-mcp logs", logs)
			logs, _ = kubectl("", "logs", "-n", triageNamespace, "deployment/"+advisoriesName, "--tail=200")
			AddReportEntry("advisories server logs", logs)
		}
	})

	It("serves no tool without a token, and the case tools to the runner's ServiceAccount", func(ctx SpecContext) {
		By("waiting for vexplain-mcp, whose pod starts once the manager has issued its certificate")
		out, err := kubectl("", "rollout", "status", "deployment/"+mcpName, "-n", triageNamespace, "--timeout=300s")
		Expect(err).NotTo(HaveOccurred(), out)

		// The install runs the runner under the ServiceAccount that vexplain-mcp takes for it.
		// tokenOf asks the cluster for a token of the ServiceAccount, for the audience. RunStdout logs the command and
		// never its output.
		tokenOf := func(account, audience string) string {
			token, err := utils.RunStdout(exec.Command("kubectl", "create", "token", account, "-n", triageNamespace,
				"--audience", audience))
			Expect(err).NotTo(HaveOccurred())
			return strings.TrimSpace(token)
		}

		By("trusting the bundle that the manager publishes, for the name of vexplain-mcp's Service")
		var published corev1.ConfigMap
		Expect(k8s.Get(ctx, client.ObjectKey{Namespace: triageNamespace, Name: cabundle.ConfigMap}, &published)).To(Succeed())
		roots := x509.NewCertPool()
		Expect(roots.AppendCertsFromPEM([]byte(published.Data[cabundle.Key]))).To(BeTrue())
		transport := &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs: roots, ServerName: mcpName + "." + triageNamespace + ".svc", MinVersion: tls.VersionTLS12}}
		DeferCleanup(transport.CloseIdleConnections)
		endpoint := "https://" + forwardTo(triageNamespace, mcpName, 443) + "/mcp"
		// status is the answer to a request that lists the tools, with the token.
		status := func(token string) int {
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			Expect(err).NotTo(HaveOccurred())
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Accept", "application/json, text/event-stream")
			response, err := (&http.Client{Transport: bearer{token: token, next: transport}}).Do(request)
			Expect(err).NotTo(HaveOccurred())
			defer func() { _ = response.Body.Close() }()
			return response.StatusCode
		}
		// toolsOf connects as the caller of the token, and returns the session with the names of the tools it lists.
		toolsOf := func(token string) (*mcp.ClientSession, []string) {
			session, err := mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "v0"}, nil).Connect(ctx,
				&mcp.StreamableClientTransport{Endpoint: endpoint, DisableStandaloneSSE: true,
					HTTPClient: &http.Client{Transport: bearer{token: token, next: transport}}}, nil)
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() { _ = session.Close() })
			listed, err := session.ListTools(ctx, nil)
			Expect(err).NotTo(HaveOccurred())
			names := make([]string, 0, len(listed.Tools))
			for _, tool := range listed.Tools {
				names = append(names, tool.Name)
			}
			return session, names
		}

		By("calling without a token, and with the runner's token for another audience")
		Expect(status("")).To(Equal(http.StatusUnauthorized))
		Expect(status(tokenOf(builtinRunner, identity.AudienceAgent))).To(Equal(http.StatusUnauthorized))

		// A caller that is no runner is a person, who gets the people's tools, and no case tool. The list is exact
		// because no Interactive profile exists here: the triage specs delete e2e-people when they clean up, and
		// while one exists a person also gets the case tools, take_case and return_case.
		By("calling as a ServiceAccount that is no runner")
		_, tools := toolsOf(tokenOf("default", identity.AudienceMCP))
		Expect(tools).To(ConsistOf("find_cases", "get_assessment", "list_assessments", "list_verdicts",
			"get_ledger", "get_evidence", "start_investigation", "get_investigation", "stop_investigation",
			"record_verdict", "withdraw_verdict"))

		By("calling as the runner's ServiceAccount")
		session, tools := toolsOf(tokenOf(builtinRunner, identity.AudienceMCP))
		caseTools := []string{getCaseTool, "query_evidence", "search_evidence", "read_evidence", "submit_proposal",
			"submit_no_verdict"}
		Expect(tools).To(ContainElements(caseTools))
		// Besides, the tools of the MCP servers that the runner's profiles allow, once vexplain-mcp has listed them: the
		// default profile's advisories__fetch, and those of the profiles that other specs make. None, before then.
		Expect(slices.DeleteFunc(tools, func(t string) bool { return slices.Contains(caseTools, t) })).
			NotTo(ContainElement(Not(ContainSubstring("__"))))

		// vexplain-mcp looks the case up with its own role: a read that the cluster refused would be answered as one
		// to try again.
		By("asking for a case that nobody was handed")
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: getCaseTool,
			Arguments: map[string]any{argCase: "e2e-no-such-case.1"}})
		Expect(err).NotTo(HaveOccurred())
		Expect(result.IsError).To(BeTrue())
		Expect(result.Content).To(HaveLen(1))
		text, isText := result.Content[0].(*mcp.TextContent)
		Expect(isText).To(BeTrue())
		Expect(text.Text).To(ContainSubstring(`no case with the handle "e2e-no-such-case.1" is handed to the caller`))
		// A call that vexplain-mcp can't serve waits for its cache, so the spec is bounded.
	}, SpecTimeout(10*time.Minute))

	// The advisories server shows a certificate of vexplain's authority, and its MCPServer names no bundle. Ready
	// says that vexplain-mcp's pod trusted that certificate, passed the server's NetworkPolicy and listed its tools.
	It("lists the tool of the advisories server, which the install registers", func(ctx SpecContext) {
		By("waiting for the advisories server, whose pod starts once the manager has issued its certificate")
		out, err := kubectl("", "rollout", "status", "deployment/"+advisoriesName, "-n", triageNamespace, "--timeout=300s")
		Expect(err).NotTo(HaveOccurred(), out)

		By("waiting until vexplain-mcp has listed the server's tools")
		Eventually(func(g Gomega) {
			var server configv1alpha1.MCPServer
			g.Expect(k8s.Get(ctx, client.ObjectKey{Name: advisoriesServer}, &server)).To(Succeed())
			g.Expect(server.Spec.CABundle).To(BeEmpty())
			ready := meta.FindStatusCondition(server.Status.Conditions, configv1beta1.ConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Status).To(Equal(metav1.ConditionTrue), ready.Message)
			g.Expect(server.Status.Tools).To(HaveLen(1))
			g.Expect(server.Status.Tools[0].Name).To(Equal("fetch"))
		}).WithContext(ctx).WithTimeout(5 * time.Minute).Should(Succeed())
	}, SpecTimeout(10*time.Minute))

	// The advisories server asks its callers for nothing, so its NetworkPolicy is what keeps other callers out: kind's
	// network plugin enforces it. A pod of the same namespace without vexplain-mcp's labels finds the Service's address
	// and opens no connection to it.
	It("lets no pod but vexplain-mcp's reach the advisories server", func(ctx SpecContext) {
		By("waiting for the advisories server")
		out, err := kubectl("", "rollout", "status", "deployment/"+advisoriesName, "-n", triageNamespace, "--timeout=300s")
		Expect(err).NotTo(HaveOccurred(), out)

		By("connecting from a pod without vexplain-mcp's labels")
		// A refused connection times out, since the policy drops it.
		script := `import socket
socket.getaddrinfo("` + advisoriesName + `", 443)
print("resolved")
try:
    socket.create_connection(("` + advisoriesName + `", 443), timeout=10).close()
    print("connected")
except OSError:
    print("no connection")
`
		probe := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "e2e-advisories-probe", Namespace: triageNamespace},
			Spec: corev1.PodSpec{
				RestartPolicy: corev1.RestartPolicyNever,
				// The namespace enforces the restricted Pod Security Standard.
				SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: ptr.To(true), RunAsUser: ptr.To[int64](65532),
					SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
				Containers: []corev1.Container{{
					Name: "main", Image: registry + "/linked@" + linkedDigest, Command: []string{"python3", "-c", script},
					SecurityContext: &corev1.SecurityContext{AllowPrivilegeEscalation: ptr.To(false),
						Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}},
				}},
			},
		}
		Expect(k8s.Create(ctx, probe)).To(Succeed())
		DeferCleanup(func(ctx SpecContext) { Expect(client.IgnoreNotFound(k8s.Delete(ctx, probe))).To(Succeed()) })
		Eventually(func(g Gomega) {
			g.Expect(k8s.Get(ctx, client.ObjectKeyFromObject(probe), probe)).To(Succeed())
			g.Expect(probe.Status.Phase).To(Equal(corev1.PodSucceeded))
		}).WithContext(ctx).WithTimeout(3 * time.Minute).Should(Succeed())
		out, err = kubectl("", "logs", "-n", triageNamespace, probe.Name)
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(strings.Fields(out)).To(Equal([]string{"resolved", "no", "connection"}))
	}, SpecTimeout(10*time.Minute))
})
