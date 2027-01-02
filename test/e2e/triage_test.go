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
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	dto "github.com/prometheus/client_model/go"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/cert"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1beta1 "github.com/bedag/vexplain/api/cluster/v1beta1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/controller/hub/cabundle"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/test/utils"
)

const (
	// triageImage is the image of the triage specs' stand-ins, which the suite builds from test/e2e/triage.
	triageImage = "example.com/vexplain-e2e-triage:e2e"
	// triageConfig holds the stand-ins and the triage plane's configuration of the triage specs.
	triageConfig = "test/e2e/config/triage"
	// teamT holds the workloads of the triage specs, in the collectors' scope, with an owner's label on it.
	teamT      = "team-t"
	ownerLabel = "e2e.vexplain.bedag.ch/owner"
	// The playbooks of container CVEs, each worked by another profile, and the case tool fetch of the advisories
	// stand-in.
	triageCVEs    = "e2e-triage-cves"
	triageSteps   = "e2e-triage-steps"
	triageForeign = "e2e-triage-foreign"
	// triagePeople is the playbook whose cases people's own agents take, and peopleDecided its triage rule.
	triagePeople  = "e2e-triage-people"
	peopleDecided = "e2e-triage-people-decided"
	fetchTool     = "e2e-advisories__fetch"
	// triageSuspicious is the ConfigMap of the case of secrets in configuration.
	triageSuspicious = "e2e-triage-suspicious"
	// triageHeld is the ConfigMap whose random value config-secrets reads, and no request to the model may hold.
	triageHeld = "e2e-triage-held"
	// The scripts' ConfigMap, which the scripted model and the foreign agent read through the API, and the scripted
	// model's Service, whose kept requests and gate the suite reaches through the API server's service proxy.
	scriptsConfigMap = "e2e-triage-scripts"
	modelProxy       = "/api/v1/namespaces/" + triageNamespace + "/services/https:e2e-model:443/proxy/e2e/"
	// The identity provider's stand-in: its issuer, its Service, which vexplain-mcp finds its discovery at, and the
	// Service's proxy, through which the suite asks it for a token.
	idpIssuer  = "https://idp.example"
	idpService = "e2e-idp"
	idpProxy   = "/api/v1/namespaces/" + triageNamespace + "/services/https:" + idpService + ":443/proxy/"
	// triageTimeout bounds a case's way from its Investigation to its Assessment's outcome.
	triageTimeout = 5 * time.Minute
	// scripted is the ModelConfig of the scripted model and the AgentProfile of vexplain's runner against it, and
	// advisoriesStandIn the MCPServer of the advisories stand-in.
	scripted          = "e2e-scripted"
	advisoriesStandIn = "e2e-advisories"
	// labelOn is the value of a label that switches something on.
	labelOn = "true"
	// secretKey is the key of the suite's Secrets that hold one value.
	secretKey = "value"
	// The case tools and arguments that the scripts name.
	submitProposal = "submit_proposal"
	queryEvidence  = "query_evidence"
	argType        = "type"
	argMessage     = "message"
	argURL         = "url"
	argValue       = "value"
	argOutcome     = "outcome"
	argReason      = "reason"
	argName        = "name"
	argCase        = "case"
	argPlaybook    = "playbook"
	argNamespace   = "namespace"
	findCases      = "find_cases"
	recordVerdict  = "record_verdict"
	// The sample rules and playbook of container CVEs, as an admin applies them, the playbook's triage rule, and the
	// label of the namespaces that the playbook matches.
	sampleRules    = "config/samples/config_v1beta1_rule.yaml"
	samplePlaybook = "config/samples/config_v1beta1_playbook.yaml"
	sampleCVEs     = "container-cves"
	sampleTriage   = "container-cves-triage"
	scanLabel      = "vexplain.bedag.ch/scan"
	scanEnabled    = "enabled"
	// The triage collector, its Deployment in the hub's namespace, and the type that it produces.
	triageCollector = "triage"
	triageRunning   = "vexplain-collector-triage"
	triageType      = "ch.bedag.vexplain.triage.v1alpha1"
	// reported is the Deployment that runs linked in team-t, on the hub's cluster and on cluster-b, whose reports show
	// the triage plane's decisions.
	reported = "e2e-triage-a"
	// The properties that the triage collector gives each case, and the outcome of a proposal to pass.
	caseState      = "triage.state"
	caseAssessment = "triage.assessment"
	caseProposal   = "triage.proposal"
	caseDecidedBy  = "triage.decided-by"
	proposedPass   = string(triagev1alpha1.OutcomePass)
	stateDecided   = "Decided"
)

// scriptStep is a step of a stand-in's script, as test/e2e/triage reads it.
type scriptStep struct {
	Tool        string         `json:"tool,omitempty"`
	Arguments   map[string]any `json:"arguments,omitempty"`
	Text        string         `json:"text,omitempty"`
	WaitForGate bool           `json:"waitForGate,omitempty"`
}

// The triage plane runs from the install with stand-ins of its own: a scripted model behind vexplain's runner, a
// foreign agent that holds the call, and an MCP server with a tool fetch. Open cases of real findings, from the
// collectors, go from an Investigation to Assessments and Verdicts. Its specs run in the order written, on what the
// ones before them left: the second judges the first's vulnerability on two more images, and the last wipes the data
// plane and reads the first's ledger.
var _ = Describe("Phase 7: the triage plane end to end", Label("triage"), Ordered, func() {
	var (
		// owner is the value of the owner's label on team-t, and secret the value of a Secret that its workloads read:
		// neither may reach the model.
		owner, secret string
		// images are the digests of the three images of the planted image linked: linked itself, and two that
		// differ in a label alone and so hold the same vulnerable packages.
		images [3]string
		// vulns are the IDs of vulnerabilities that linked holds in one package each, one for each spec that needs a
		// case of its own.
		vulns []string
		// shared is the ID of a vulnerability that linked holds in several packages, and sharedIn their names. No spec
		// decides it.
		shared   string
		sharedIn []string
		// authority is the authority of the suite's certificate, which the stand-ins serve with.
		authority []byte
	)

	BeforeAll(func(ctx SpecContext) {
		owner, secret = rand.Text(), rand.Text()

		By("running linked and two variants of it in team-t, whose owner's label is random, with a random Secret")
		DeferCleanup(kubectl, "", "delete", "namespace", teamT, "--ignore-not-found", "--wait=false")
		Expect(k8s.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: teamT,
			Labels: map[string]string{collectLabel: labelOn, ownerLabel: owner}}})).To(Succeed())
		Expect(k8s.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "e2e-triage-secret", Namespace: teamT},
			StringData: map[string]string{secretKey: secret}})).To(Succeed())
		images[0] = linkedDigest
		for i, variant := range []string{"b", "c"} {
			reference := registry + "/linked:e2e-" + variant
			_, err := utils.Run(exec.Command("docker", "build", "--provenance=false", "--sbom=false",
				"--label", "e2e.vexplain.bedag.ch/variant="+variant, "-t", reference, "test/e2e/images/linked"))
			Expect(err).NotTo(HaveOccurred())
			images[i+1] = pushImage(reference)
		}
		for i, digest := range images {
			Expect(k8s.Create(ctx, triageDeployment(fmt.Sprintf("e2e-triage-%c", 'a'+i), digest))).To(Succeed())
		}

		By("writing the suite's certificate, the model's API key and the advisories stand-in's header")
		certPEM, keyPEM, err := cert.GenerateSelfSignedCertKey("e2e-model."+triageNamespace+".svc", nil,
			[]string{"e2e-foreign-agent." + triageNamespace + ".svc", "e2e-advisories." + triageNamespace + ".svc",
				idpService + "." + triageNamespace + ".svc"})
		Expect(err).NotTo(HaveOccurred())
		authority = lastPEMBlock(certPEM)
		for _, s := range []*corev1.Secret{
			{ObjectMeta: metav1.ObjectMeta{Name: "e2e-triage-tls"}, Type: corev1.SecretTypeTLS,
				Data: map[string][]byte{corev1.TLSCertKey: certPEM, corev1.TLSPrivateKeyKey: keyPEM}},
			{ObjectMeta: metav1.ObjectMeta{Name: "e2e-model-key",
				Labels: map[string]string{configv1alpha1.LLMAPIKeyLabel: labelOn}},
				StringData: map[string]string{"apiKey": rand.Text()}},
			{ObjectMeta: metav1.ObjectMeta{Name: "e2e-advisories-header",
				Labels: map[string]string{configv1beta1.LabelMCPHeaders: labelOn}},
				StringData: map[string]string{secretKey: "Bearer " + rand.Text()}},
		} {
			s.Namespace = triageNamespace
			DeferCleanup(func(ctx SpecContext) { Expect(client.IgnoreNotFound(k8s.Delete(ctx, s))).To(Succeed()) })
			Expect(k8s.Create(ctx, s)).To(Succeed())
		}
		scripts := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: scriptsConfigMap, Namespace: triageNamespace},
			Data: map[string]string{}}
		DeferCleanup(func(ctx SpecContext) { Expect(client.IgnoreNotFound(k8s.Delete(ctx, scripts))).To(Succeed()) })
		Expect(k8s.Create(ctx, scripts)).To(Succeed())

		By("installing the stand-ins and the triage plane's configuration, which trusts the certificate's authority")
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "-k", triageConfig)
		apply(triageConfig)
		for _, obj := range []client.Object{&configv1alpha1.ModelConfig{ObjectMeta: metav1.ObjectMeta{Name: scripted}},
			&configv1alpha1.MCPServer{ObjectMeta: metav1.ObjectMeta{Name: advisoriesStandIn}},
			&configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: "e2e-foreign"}}} {
			Expect(k8s.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
			before := obj.DeepCopyObject().(client.Object)
			switch o := obj.(type) {
			case *configv1alpha1.ModelConfig:
				o.Spec.CABundle = authority
			case *configv1alpha1.MCPServer:
				o.Spec.CABundle = authority
			case *configv1alpha1.AgentProfile:
				o.Spec.Runner.External.CABundle = authority
			}
			Expect(k8s.Patch(ctx, obj, client.MergeFrom(before))).To(Succeed())
		}
		for _, d := range []string{"e2e-model", "e2e-foreign-agent", "e2e-advisories", idpService} {
			out, err := kubectl("", "rollout", "status", "deployment/"+d, "-n", triageNamespace, "--timeout=300s")
			Expect(err).NotTo(HaveOccurred(), out)
		}

		By("waiting until the model answers vexplain-agent's probe, vexplain-mcp lists fetch, and the profiles are ready")
		Eventually(func(g Gomega) {
			for _, obj := range []client.Object{
				&configv1alpha1.ModelConfig{ObjectMeta: metav1.ObjectMeta{Name: scripted}},
				&configv1alpha1.MCPServer{ObjectMeta: metav1.ObjectMeta{Name: advisoriesStandIn}},
				&configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: scripted}},
				&configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: "e2e-steps"}},
				&configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: "e2e-foreign"}},
				&configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: "e2e-people"}},
			} {
				g.Expect(k8s.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
				g.Expect(readyOf(obj)).To(HaveField("Status", metav1.ConditionTrue), "%T %s", obj, obj.GetName())
			}
		}).WithTimeout(triageTimeout).Should(Succeed())

		By("waiting for the vulnerable packages of the three images, and picking vulnerabilities of one package each")
		Eventually(func(g Gomega) {
			held := make([]map[string][]string, len(images))
			for i, digest := range images {
				var packages evidence.VulnerablePackages
				g.Expect(json.Unmarshal(hubRecordOf(g, evidence.TypeVulnerablePackages, imageOf(digest), vulnerabilities,
					nil), &packages)).To(Succeed())
				held[i] = map[string][]string{}
				for _, m := range packages.Vulnerabilities {
					held[i][m.VulnerabilityID] = append(held[i][m.VulnerabilityID], m.PackageName)
				}
			}
			vulns, shared = nil, ""
			for id, in := range held[0] {
				if len(in) > 1 && (shared == "" || id < shared) {
					shared, sharedIn = id, in
				}
				// A script picks its case by the vulnerability's ID, which no other ID may hold.
				clash := false
				for other := range held[0] {
					clash = clash || other != id && strings.Contains(other, id)
				}
				if len(in) == 1 && len(held[1][id]) == 1 && len(held[2][id]) == 1 && !clash {
					vulns = append(vulns, id)
				}
			}
			g.Expect(len(vulns)).To(BeNumerically(">=", 8), "linked holds too few vulnerabilities of one package")
			g.Expect(shared).NotTo(BeEmpty(), "linked holds no vulnerability in several packages")
			slices.Sort(vulns)
		}).WithTimeout(collectTimeout).Should(Succeed())
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			for _, d := range []string{mcpName, agentName, "e2e-foreign-agent", "e2e-model", idpService} {
				logs, _ := kubectl("", "logs", "-n", triageNamespace, "deployment/"+d, "--tail=200")
				AddReportEntry(d+" logs", logs)
			}
			logs, _ := kubectl("", "logs", "-n", hubNamespace, "deployment/"+triageRunning, "--tail=200")
			AddReportEntry(triageRunning+" logs", logs)
			AddReportEntry("manager logs", managerLogs())
			out, _ := kubectl("", "get", "assessments.triage.vexplain.bedag.ch", "-o", "yaml")
			AddReportEntry("assessments", out)
		}
	})

	AfterAll(func() {
		// The Verdicts, which later specs read, and the Assessments go before the playbooks, profiles and stand-ins that
		// the cleanups of BeforeAll take away.
		for _, kind := range []string{"verdicts.triage.vexplain.bedag.ch", "assessments.triage.vexplain.bedag.ch"} {
			out, err := kubectl("", "delete", kind, "--all", "--wait=false")
			Expect(err).NotTo(HaveOccurred(), out)
		}
		requireNoForbidden()
	})

	It("takes an open CVE finding to an Assessment that counts once a Verdict confirms it", func(ctx SpecContext) {
		vuln := vulns[0]
		// A match of the vulnerabilities collector names no advisory's URL, so the address that the finding holds and
		// that the script fetches is the vulnerability's ID, which the advisories stand-in answers with its page.
		setScript("pass", []string{vuln},
			scriptStep{Tool: fetchTool, Arguments: map[string]any{argURL: vuln}},
			scriptStep{Tool: submitProposal, Arguments: passCiting("ev-1", "ev-2", "ev-3")})
		waitForOpen(triageCVEs, images[0], vuln)

		By("investigating the vulnerability on linked alone, with room for 5 cases")
		investigate("e2e-pass", triageCVEs, 5, vuln, images[0])
		var a *triagev1alpha1.Assessment
		Eventually(func(g Gomega) {
			a = judged(g, triageCVEs, images[0], vuln)
			g.Expect(a.Status.Proposal).NotTo(BeNil(), "no proposal: %+v", a.Status.NoVerdict)
			g.Expect(a.Status.Proposal.Outcome).To(Equal(triagev1alpha1.OutcomePass))
			g.Expect(inForce(a)).To(And(HaveField("Status", metav1.ConditionFalse),
				HaveField("Reason", triagev1alpha1.ReasonAwaitingVerdict)))
		}).WithTimeout(triageTimeout).Should(Succeed())

		By("reading the run's ledger: the finding, the SBOM, the fetch and the submission")
		entries := firstRunOf(ctx, a.Name)
		Expect(entries).To(HaveLen(4))
		Expect(entries[0].EntryKind).To(Equal(fleetv1alpha1.LedgerEntryEvidence))
		Expect(entries[0].Record).To(HaveField("Type", evidence.TypeVulnerablePackages))
		Expect(entries[1].EntryKind).To(Equal(fleetv1alpha1.LedgerEntryEvidence))
		Expect(entries[1].Record).To(HaveField("Type", evidence.TypeSBOM))
		Expect(entries[2].EntryKind).To(Equal(fleetv1alpha1.LedgerEntryToolResult))
		Expect(entries[2].Tool).To(HaveValue(Equal(fetchTool)))
		Expect(entries[2].CallResult).To(Equal(fleetv1alpha1.CallSucceeded))
		Expect(entries[3].EntryKind).To(Equal(fleetv1alpha1.LedgerEntrySubmission))

		By("reading the Assessment with vexplain-mcp's people's view, as a reviewer whom the suite lets read it")
		Expect(peopleRead(ctx, a.Name)).To(ContainSubstring(a.Name))

		By("applying a Verdict that confirms the vulnerability's passes")
		out, err := kubectl(passVerdict(vuln), "apply", "-f", "-")
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			a = judged(g, triageCVEs, images[0], vuln)
			g.Expect(inForce(a)).To(And(HaveField("Status", metav1.ConditionTrue),
				HaveField("Reason", triagev1alpha1.ReasonVerdict)))
			g.Expect(a.Status.Verdict).To(HaveValue(And(HaveField("Name", "e2e-triage-pass"),
				HaveField("Outcome", triagev1alpha1.OutcomePass),
				HaveField("Message", HavePrefix("Checked against the distribution's advisory")))))
		}).WithTimeout(triageTimeout).Should(Succeed())

		By("looking the vulnerability up with find_cases, as a reviewer who may read results and Assessments")
		var found struct {
			Playbooks []struct {
				Playbook string
				Groups   []struct{ State, Verdict string }
			}
		}
		answer := peopleCall(ctx, findCases, map[string]any{argValue: vuln})
		Expect(json.Unmarshal([]byte(answer), &found)).To(Succeed(), answer)
		Expect(answer).To(ContainSubstring(`"cannotTell"`))
		Expect(found.Playbooks).To(ContainElement(HaveField("Groups", ContainElement(
			And(HaveField("State", stateDecided), HaveField("Verdict", "e2e-triage-pass"))))), answer)

		By("refusing that reviewer a Verdict of their own, with the name of the role that they lack")
		refusal, err := reviewer(ctx).CallTool(ctx, &mcp.CallToolParams{Name: recordVerdict, Arguments: map[string]any{
			"assessments": []string{a.Name}, argOutcome: proposedPass, argReason: "Checked."}})
		Expect(err).NotTo(HaveOccurred())
		Expect(refusal.IsError).To(BeTrue(), textOf(refusal))
		Expect(textOf(refusal)).To(And(HavePrefix("You may not create verdicts.triage.vexplain.bedag.ch"),
			ContainSubstring("soc-decider (vexplain-soc-decider as vexplain installs it)")))
	})

	It("counts what a run used of its model, and the calls of its tools", func() {
		// byOutcome sums the series of a family, by their outcome, over those that pass keep.
		byOutcome := func(family *dto.MetricFamily, keep func(labels map[string]string) bool) map[string]float64 {
			sums := map[string]float64{}
			for _, metric := range family.GetMetric() {
				labels := map[string]string{}
				for _, pair := range metric.GetLabel() {
					labels[pair.GetName()] = pair.GetValue()
				}
				if keep(labels) {
					sums[labels["outcome"]] += metric.GetCounter().GetValue()
				}
			}
			return sums
		}
		anyOf := func(map[string]string) bool { return true }
		getCase := func(labels map[string]string) bool { return labels["tool"] == getCaseTool }

		By("reading what the earlier run used of its model, from vexplain-agent")
		Eventually(func(g Gomega) {
			requests := byOutcome(scrape(g, triageNamespace, agentName, metricsPort)["vexplain_llm_requests_total"], anyOf)
			g.Expect(requests).To(HaveKey("ok"))
			g.Expect(requests["ok"]).To(BeNumerically(">=", 1))
			g.Expect(requests).To(And(HaveKey("error"), HaveKey("unauthorized"), HaveKey("timeout")))
		}).WithTimeout(time.Minute).WithPolling(5 * time.Second).Should(Succeed())

		By("reading the calls of its tools, from vexplain-mcp")
		Eventually(func(g Gomega) {
			calls := byOutcome(scrape(g, triageNamespace, mcpName, metricsPort)["vexplain_tool_calls_total"], getCase)
			g.Expect(calls).To(HaveKey("ok"))
			g.Expect(calls["ok"]).To(BeNumerically(">=", 1))
			g.Expect(calls).To(And(HaveKey("error"), HaveKey("refused")))
		}).WithTimeout(time.Minute).WithPolling(5 * time.Second).Should(Succeed())

		By("asking for either without a token")
		for _, service := range []string{agentName, mcpName} {
			status, _ := scrapeStatus(triageNamespace, service, metricsPort, "")
			Expect(status).To(Equal(http.StatusUnauthorized), service)
		}
	})

	It("decides several images with one Verdict", func() {
		vuln := vulns[0]
		for _, digest := range images[1:] {
			waitForOpen(triageCVEs, digest, vuln)
		}

		By("investigating the vulnerability on every image, which judges the two variants and reuses linked's case")
		investigate("e2e-several", triageCVEs, 5, vuln, "")
		Eventually(func(g Gomega) {
			for _, digest := range images {
				a := judged(g, triageCVEs, digest, vuln)
				g.Expect(a.Status.Proposal).To(HaveField("Outcome", triagev1alpha1.OutcomePass))
				g.Expect(inForce(a)).To(HaveField("Reason", triagev1alpha1.ReasonVerdict))
			}
			var v triagev1alpha1.Verdict
			g.Expect(k8s.Get(context.Background(), client.ObjectKey{Name: "e2e-triage-pass"}, &v)).To(Succeed())
			g.Expect(v.Status.Assessments).NotTo(BeNil())
			g.Expect(v.Status.Assessments.Selected).To(HaveValue(BeEquivalentTo(3)))
			g.Expect(v.Status.Assessments.InForce).To(HaveValue(BeEquivalentTo(3)))
			g.Expect(v.Status.Assessments.Overruled).To(HaveValue(BeZero()))
		}).WithTimeout(triageTimeout).Should(Succeed())
	})

	It("lists a group's cases page by page, each with what its finding's row holds", func(ctx SpecContext) {
		for _, digest := range images {
			waitForOpen(triageCVEs, digest, shared)
		}
		var found struct {
			Playbooks []struct {
				Groups []struct{ State, Cursor string }
			}
		}
		answer := peopleCall(ctx, findCases, map[string]any{argValue: shared, argPlaybook: triageCVEs})
		Expect(json.Unmarshal([]byte(answer), &found)).To(Succeed(), answer)
		Expect(found.Playbooks).To(HaveLen(1), answer)
		Expect(found.Playbooks[0].Groups).To(HaveLen(1), answer)
		Expect(found.Playbooks[0].Groups[0].State).To(Equal("Open"), answer)

		packages := map[string][]string{}
		for cursor := found.Playbooks[0].Groups[0].Cursor; cursor != ""; {
			var page struct {
				Subjects []struct {
					Subject struct{ Name string }
					Cases   []struct {
						Finding struct{ Quoted struct{ PackageName string } }
					}
				}
				NextCursor string
			}
			answer = peopleCall(ctx, findCases, map[string]any{"cursor": cursor})
			Expect(json.Unmarshal([]byte(answer), &page)).To(Succeed(), answer)
			for _, s := range page.Subjects {
				for _, c := range s.Cases {
					packages[s.Subject.Name] = append(packages[s.Subject.Name], c.Finding.Quoted.PackageName)
				}
			}
			cursor = page.NextCursor
		}
		for _, digest := range images {
			Expect(packages[digest]).To(ConsistOf(sharedIn), "a package's name is in its row alone: %v", packages)
		}
	})

	It("rejects a pass that cites no advisory, once repaired and once for good", func() {
		vuln := vulns[1]
		setScript("reject", []string{vuln},
			scriptStep{Tool: submitProposal, Arguments: passCiting("ev-1", "ev-2")},
			scriptStep{Tool: submitProposal, Arguments: passCiting("ev-1", "ev-2")})
		waitForOpen(triageCVEs, images[0], vuln)
		investigate("e2e-reject", triageCVEs, 1, vuln, images[0])
		Eventually(func(g Gomega) {
			a := judged(g, triageCVEs, images[0], vuln)
			g.Expect(a.Status.Proposal).To(BeNil())
			g.Expect(a.Status.NoVerdict).To(HaveField("Reason", triagev1alpha1.NoVerdictValidatorRejected))
			g.Expect(a.Status.Repairs).To(HaveValue(BeEquivalentTo(1)))
			g.Expect(a.Labels).To(HaveKeyWithValue(triagev1alpha1.LabelOutcome, triagev1alpha1.OutcomeLabelNoVerdict))
		}).WithTimeout(triageTimeout).Should(Succeed())
	})

	It("counts a proposed fail at once, and lets a Verdict overrule it", func(ctx SpecContext) {
		setScript("secrets", []string{triageSuspicious},
			scriptStep{Tool: submitProposal, Arguments: failCiting("The key db_password holds a credential.")})
		By("writing a ConfigMap with a key named like a credential, which config-secrets holds open")
		Expect(k8s.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: teamT, Name: triageSuspicious},
			Data: map[string]string{"db_password": "not-set"}})).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, configSecrets))).To(ContainElement(And(
				HaveField("Subject.Name", triageSuspicious), HaveField("Outcome", fleetv1beta1.OutcomeWarn))))
		}).WithTimeout(collectTimeout).Should(Succeed())

		investigate("e2e-secrets", configSecrets, 1, "", "")
		var a *triagev1alpha1.Assessment
		Eventually(func(g Gomega) {
			a = judgedConfigMap(g)
			g.Expect(a.Status.Proposal).To(HaveField("Outcome", triagev1alpha1.OutcomeFail))
			g.Expect(inForce(a)).To(And(HaveField("Status", metav1.ConditionTrue),
				HaveField("Reason", triagev1alpha1.ReasonProposedFail)))
		}).WithTimeout(triageTimeout).Should(Succeed())

		By("applying a Verdict of Pass over the Assessment")
		out, err := kubectl(fmt.Sprintf(`apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Verdict
metadata:
  name: e2e-triage-overrule
spec:
  assessmentSelector:
    matchLabels:
      %s: %s
  outcome: Pass
  message: The key's value is a placeholder; its name only looks like a credential's.
`, triagev1alpha1.LabelCase, a.Labels[triagev1alpha1.LabelCase]), "apply", "-f", "-")
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			a = judgedConfigMap(g)
			g.Expect(inForce(a)).To(And(HaveField("Status", metav1.ConditionTrue),
				HaveField("Reason", triagev1alpha1.ReasonVerdict)))
			g.Expect(a.Status.Verdict).To(HaveField("Outcome", triagev1alpha1.OutcomePass))
			g.Expect(a.Status.Proposal).To(HaveField("Outcome", triagev1alpha1.OutcomeFail))
			var v triagev1alpha1.Verdict
			g.Expect(k8s.Get(context.Background(), client.ObjectKey{Name: "e2e-triage-overrule"}, &v)).To(Succeed())
			g.Expect(v.Status.Assessments).NotTo(BeNil())
			g.Expect(v.Status.Assessments.Overruled).To(HaveValue(BeEquivalentTo(1)))
		}).WithTimeout(triageTimeout).Should(Succeed())
	})

	// The sample playbook reads what the triage plane says with its triage rule, read first. Its two cases are findings
	// that no other rule of the sample settles, so that while the triage collector is away, the triage rule alone holds
	// the passed one open: a later guard or fail would settle it without the engine's mark.
	It("follows a decision into the reports: on hold, then passed, and the agent's fail at once", func(ctx SpecContext) {
		By("adding cluster-b to the hub, and running linked in team-t there as well")
		clusterB := connectClusterB()
		DeferCleanup(leaveClusterB, clusterB, teamT)
		joinClusterB()
		Expect(clusterB.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: teamT,
			Labels: map[string]string{collectLabel: labelOn, scanLabel: scanEnabled}}})).To(Succeed())
		running := linkedDeployment(reported)
		running.Namespace = teamT
		Expect(clusterB.Create(ctx, running)).To(Succeed())
		clusters := map[string]client.Client{hubCluster: k8s, remoteCluster: clusterB}

		By("labelling team-t for the sample playbook, and applying the sample rules and playbook, with the triage " +
			"section worked by the scripted model and the advisories stand-in")
		DeferCleanup(kubectl, "", "label", "namespace", teamT, scanLabel+"-")
		out, err := kubectl("", "label", "namespace", teamT, scanLabel+"="+scanEnabled)
		Expect(err).NotTo(HaveOccurred(), out)
		for _, f := range []string{sampleRules, samplePlaybook} {
			DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "-f", f)
			out, err := kubectl("", "apply", "-f", f)
			Expect(err).NotTo(HaveOccurred(), out)
		}
		playbook := &configv1beta1.Playbook{}
		Expect(k8s.Get(ctx, client.ObjectKey{Name: sampleCVEs}, playbook)).To(Succeed())
		before := playbook.DeepCopy()
		playbook.Spec.Triage.AgentProfileRef.Name = scripted
		playbook.Spec.Triage.Instructions.ConfigMapKeyRef.Name = "e2e-triage-instructions"
		for i := range playbook.Spec.Triage.Validations {
			v := &playbook.Spec.Triage.Validations[i]
			v.Expression = strings.ReplaceAll(v.Expression, strconv.Quote("advisories__fetch"), strconv.Quote(fetchTool))
		}
		// A rule of the suite's own in front of the sample's two, as a site puts one there, so that every finding is urgent.
		urgent := &configv1beta1.Rule{ObjectMeta: metav1.ObjectMeta{Name: "e2e-triage-urgent"},
			Spec: configv1beta1.RuleSpec{Condition: "true", UrgencyExpression: ptr.To("'Immediate'")}}
		DeferCleanup(func(ctx SpecContext) { Expect(client.IgnoreNotFound(k8s.Delete(ctx, urgent))).To(Succeed()) })
		Expect(k8s.Create(ctx, urgent)).To(Succeed())
		front := slices.IndexFunc(playbook.Spec.Rules,
			func(r configv1beta1.PlaybookRule) bool { return r.Rule == urgencyNotExposed })
		playbook.Spec.Rules = slices.Insert(playbook.Spec.Rules, front, configv1beta1.PlaybookRule{Rule: urgent.Name})
		Expect(k8s.Patch(ctx, playbook, client.MergeFrom(before))).To(Succeed())
		samples := []string{"-f", sampleRules, "-f", samplePlaybook}
		_, err = kubectl("", append([]string{"wait", "--for=condition=Ready", "--timeout=120s"}, samples...)...)
		Expect(err).NotTo(HaveOccurred(), func() string { return "not Ready:\n" + notReady(samples) })

		By("picking two vulnerabilities of linked that no rule of the sample settles, among those no other spec names")
		var pass, fail string
		Eventually(func(g Gomega) {
			// A warn of no rule is a finding that no rule settles; one held open for missing evidence names its rule.
			open := map[string]bool{}
			for _, v := range verdicts(resultsOf(g, sampleCVEs)) {
				if v.Subject.Name == images[0] && v.Outcome == fleetv1beta1.OutcomeWarn && v.Rule == "" {
					open[v.Finding["vulnerabilityID"]] = true
				}
			}
			// The specs before and after this one name vulns[0] to vulns[7] in their scripts.
			picked := slices.DeleteFunc(slices.Clone(vulns[8:]), func(id string) bool { return !open[id] })
			g.Expect(len(picked)).To(BeNumerically(">=", 2), "too few of %v are open in %s, which holds open %v",
				vulns[8:], sampleCVEs, slices.Sorted(maps.Keys(open)))
			pass, fail = picked[0], picked[1]
		}).WithTimeout(collectTimeout).Should(Succeed())

		By("investigating both, the agent proposing to pass the first and to fail the second")
		setScript("reported-pass", []string{pass},
			scriptStep{Tool: fetchTool, Arguments: map[string]any{argURL: pass}},
			scriptStep{Tool: submitProposal, Arguments: passCiting("ev-1", "ev-2", "ev-3")})
		setScript("reported-fail", []string{fail},
			scriptStep{Tool: submitProposal, Arguments: failCiting("The SBOM lists the vulnerable package.")})
		investigate("e2e-reported-pass", sampleCVEs, 1, pass, images[0])
		investigate("e2e-reported-fail", sampleCVEs, 1, fail, images[0])
		var passed, failed *triagev1alpha1.Assessment
		Eventually(func(g Gomega) {
			passed = judged(g, sampleCVEs, images[0], pass)
			g.Expect(passed.Status.Proposal).NotTo(BeNil(), "no proposal: %+v", passed.Status.NoVerdict)
			g.Expect(inForce(passed)).To(HaveField("Reason", triagev1alpha1.ReasonAwaitingVerdict))
			failed = judged(g, sampleCVEs, images[0], fail)
			g.Expect(inForce(failed)).To(HaveField("Reason", triagev1alpha1.ReasonProposedFail))
		}).WithTimeout(triageTimeout).Should(Succeed())

		By("finding the proposal to pass on hold, and the proposed fail counted, in linked's report on each cluster")
		onHold := reportsRow{Source: reports.Source, Policy: sampleCVEs,
			Result: clusterv1beta1.ResultWarn, Message: "no rule settled the finding",
			Properties: map[string]string{caseState: "AwaitingVerdict", caseProposal: proposedPass,
				caseAssessment: passed.Name}}
		Eventually(func(g Gomega) {
			for cluster, c := range clusters {
				g.Expect(sampleRow(g, c, pass)).To(Equal(onHold), "on %s", cluster)
				g.Expect(sampleRow(g, c, fail)).To(Equal(reportsRow{Source: reports.Source, Policy: sampleCVEs,
					Rule: sampleTriage, Result: clusterv1beta1.ResultFail, Message: "The finding stands.",
					Properties: map[string]string{caseState: stateDecided, caseDecidedBy: "Agent",
						caseAssessment: failed.Name}}), "on %s", cluster)
			}
		}).WithTimeout(collectTimeout).Should(Succeed())

		needAction := func(g Gomega) []string {
			var list fleetv1beta1.ResultList
			g.Expect(k8s.List(ctx, &list, client.MatchingLabels{fleetv1beta1.LabelPlaybook: sampleCVEs,
				fleetv1beta1.LabelNeedsAction: "Immediate"})).To(Succeed())
			var ids []string
			for _, r := range list.Items {
				if id := r.Finding["vulnerabilityID"]; r.Subject.Name == images[0] && (id == pass || id == fail) {
					ids = append(ids, id+" on "+*r.Resource.Cluster)
				}
			}
			return ids
		}
		Expect(needAction(Default)).To(ConsistOf(pass+" on "+hubCluster, pass+" on "+remoteCluster,
			fail+" on "+hubCluster, fail+" on "+remoteCluster))

		By("signing in as alice of the group soc, who confirms the proposal to pass in her client, and finding the " +
			"pass on each cluster")
		signInAtTheStandIn(ctx, authority)
		transport := mcpTransport(ctx)
		address := forwardTo(triageNamespace, mcpName, 443)
		session, asked := signedIn(ctx, transport, address, pass)
		fixed := "Checked against the distribution's advisory, which names the installed version as fixed."
		var recorded struct {
			Written bool
			Name    string
		}
		answer := calledIn(ctx, session, recordVerdict, map[string]any{argValue: pass, argPlaybook: sampleCVEs,
			"proposal": proposedPass, argOutcome: proposedPass, argReason: fixed})
		Expect(json.Unmarshal([]byte(answer), &recorded)).To(Succeed(), answer)
		Expect(recorded.Written).To(BeTrue(), answer)
		Expect(*asked).To(ConsistOf(HavePrefix("Confirm the agent's Pass for 1 case of " + pass + " on ")))
		recordedVerdict := &triagev1alpha1.Verdict{}
		Expect(k8s.Get(ctx, client.ObjectKey{Name: recorded.Name}, recordedVerdict)).To(Succeed())
		Expect(recordedVerdict.Annotations).To(HaveKeyWithValue(triagev1alpha1.AnnotationAuthor, "idp:alice"))
		passedRow := reportsRow{Source: reports.Source, Policy: sampleCVEs, Rule: sampleTriage,
			Result: clusterv1beta1.ResultPass, Message: fixed, Properties: map[string]string{caseState: stateDecided,
				caseDecidedBy: "Verdict", "triage.verdict": recorded.Name, caseProposal: proposedPass,
				caseAssessment: passed.Name}}
		Eventually(func(g Gomega) {
			for cluster, c := range clusters {
				g.Expect(sampleRow(g, c, pass)).To(Equal(passedRow), "on %s", cluster)
			}
			g.Expect(needAction(g)).To(ConsistOf(fail+" on "+hubCluster, fail+" on "+remoteCluster))
		}).WithTimeout(collectTimeout).Should(Succeed())

		By("giving the triage collector the least grace, 120 seconds, which its heartbeat on the hub then holds")
		collector := "collectors.config.vexplain.bedag.ch/" + triageCollector
		DeferCleanup(kubectl, "", "patch", collector, "--type=merge", "-p", `{"spec":{"graceSeconds":null}}`)
		out, err = kubectl("", "patch", collector, "--type=merge", "-p", `{"spec":{"graceSeconds":120}}`)
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			var beat fleetv1alpha1.CollectorHeartbeat
			g.Expect(k8s.Get(ctx, client.ObjectKey{Name: fleetv1alpha1.HeartbeatName(hubCluster, triageCollector)},
				&beat)).To(Succeed())
			g.Expect(beat.GraceSeconds).To(BeEquivalentTo(120))
		}).WithTimeout(collectTimeout).Should(Succeed())

		// The deployer writes the Deployment's spec only when what it wants changes, so a scale holds.
		By("scaling the triage collector to 0, and waiting past its grace for the pass to be held open, while no case " +
			"is handed out")
		judgedOnce := map[string]string{passed.Name: "Judged, attempt 1", failed.Name: "Judged, attempt 1"}
		DeferCleanup(kubectl, "", "scale", "deployment/"+triageRunning, "-n", hubNamespace, "--replicas=1")
		out, err = kubectl("", "scale", "deployment/"+triageRunning, "-n", hubNamespace, "--replicas=0")
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			g.Expect(assessmentStates(g, sampleCVEs)).To(Equal(judgedOnce))
			for cluster, c := range clusters {
				g.Expect(sampleRow(g, c, pass)).To(And(HaveField("Rule", sampleTriage),
					HaveField("Result", clusterv1beta1.ResultWarn),
					HaveField("Message", HavePrefix("held open: "+sampleTriage+" couldn't run: no fresh record of "+
						triageType)),
					HaveField("Properties", Equal(map[string]string{fleetv1beta1.PropertyMissingEvidence: triageType}))),
					"on %s", cluster)
			}
		}).WithTimeout(5 * time.Minute).Should(Succeed())

		By("scaling the triage collector back to 1, which returns the pass")
		out, err = kubectl("", "scale", "deployment/"+triageRunning, "-n", hubNamespace, "--replicas=1")
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			for cluster, c := range clusters {
				g.Expect(sampleRow(g, c, pass)).To(Equal(passedRow), "on %s", cluster)
			}
		}).WithTimeout(collectTimeout).Should(Succeed())
		Expect(assessmentStates(Default, sampleCVEs)).To(Equal(judgedOnce))

		By("taking the Verdict back in alice's client, which puts the pass on hold again on each cluster")
		session, asked = signedIn(ctx, transport, address, pass)
		answer = calledIn(ctx, session, "withdraw_verdict", map[string]any{argName: recorded.Name})
		Expect(answer).To(ContainSubstring(`"written":true`))
		Expect(*asked).To(ConsistOf(HavePrefix("Take back the Verdict " + recorded.Name + " of idp:alice, in the name " +
			"of idp:alice: it decides 1 case as Pass.\nThen 0 count as the agent's fail, 0 as another Verdict's, and 1 " +
			"waits for a decision again.")))
		Eventually(func(g Gomega) {
			g.Expect(apierrors.IsNotFound(k8s.Get(ctx, client.ObjectKey{Name: recorded.Name},
				&triagev1alpha1.Verdict{}))).To(BeTrue())
			for cluster, c := range clusters {
				g.Expect(sampleRow(g, c, pass)).To(Equal(onHold), "on %s", cluster)
			}
			g.Expect(needAction(g)).To(ConsistOf(pass+" on "+hubCluster, pass+" on "+remoteCluster,
				fail+" on "+hubCluster, fail+" on "+remoteCluster))
		}).WithTimeout(collectTimeout).Should(Succeed())
		Expect(assessmentStates(Default, sampleCVEs)).To(Equal(judgedOnce))
	})

	It("ends a run at its step limit with no verdict", func() {
		vuln := vulns[2]
		setScript("steps", []string{vuln},
			scriptStep{Tool: queryEvidence, Arguments: map[string]any{argType: evidence.TypeSBOM}})
		waitForOpen(triageSteps, images[0], vuln)
		investigate("e2e-steps", triageSteps, 1, vuln, images[0])
		Eventually(func(g Gomega) {
			a := judged(g, triageSteps, images[0], vuln)
			g.Expect(a.Status.NoVerdict).To(HaveField("Reason", triagev1alpha1.NoVerdictMaxSteps))
		}).WithTimeout(triageTimeout).Should(Succeed())
	})

	It("never shows the model an owner's label or a secret's value", func(ctx SpecContext) {
		vuln := vulns[3]
		setScript("shown", []string{vuln},
			scriptStep{Tool: queryEvidence, Arguments: map[string]any{argType: evidence.TypePresence}},
			scriptStep{Tool: "submit_no_verdict", Arguments: map[string]any{
				argMessage: "The records don't say whether the package is used.", "missingEvidence": []string{"its use"}}})
		By("writing a ConfigMap whose credential-like key holds a random value, which config-secrets reads")
		held := rand.Text()
		Expect(k8s.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: teamT, Name: triageHeld},
			Data: map[string]string{"api_token": held}})).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, configSecrets))).To(ContainElement(HaveField("Subject.Name", triageHeld)))
		}).WithTimeout(collectTimeout).Should(Succeed())
		By("checking that linked's presence in the hub holds the owner's label, which the model may not see")
		Eventually(func(g Gomega) {
			presence := hubRecordOf(g, evidence.TypePresence, imageOf(images[0]), workloads, ptr.To(hubCluster))
			g.Expect(string(presence)).To(ContainSubstring(owner))
		}).WithTimeout(collectTimeout).Should(Succeed())
		waitForOpen(triageCVEs, images[0], vuln)
		investigate("e2e-shown", triageCVEs, 1, vuln, images[0])
		Eventually(func(g Gomega) {
			a := judged(g, triageCVEs, images[0], vuln)
			g.Expect(a.Status.NoVerdict).To(HaveField("Reason", triagev1alpha1.NoVerdictGaveUp))
		}).WithTimeout(triageTimeout).Should(Succeed())

		By("reading every request that the model received, which it keeps")
		kept, err := utils.RunStdout(exec.Command("kubectl", "get", "--raw", modelProxy+"requests"))
		Expect(err).NotTo(HaveOccurred())
		Expect(kept).To(ContainSubstring(evidence.TypePresence), "the model was never sent a presence record")
		Expect(holdsAPartOf(kept, owner)).To(BeFalse(), "a request to the model holds a part of the owner's label")
		Expect(holdsAPartOf(kept, secret)).To(BeFalse(), "a request to the model holds a part of the Secret's value")
		Expect(holdsAPartOf(kept, held)).To(BeFalse(), "a request to the model holds a part of the ConfigMap's value")
	})

	It("hands a case to a foreign agent that holds the call", func() {
		vuln := vulns[4]
		setScript("foreign", []string{vuln},
			scriptStep{Tool: submitProposal, Arguments: failCiting("The SBOM lists the vulnerable package.")})
		waitForOpen(triageForeign, images[0], vuln)
		investigate("e2e-foreign", triageForeign, 1, vuln, images[0])
		Eventually(func(g Gomega) {
			a := judged(g, triageForeign, images[0], vuln)
			g.Expect(a.Status.Proposal).To(HaveField("Outcome", triagev1alpha1.OutcomeFail))
			g.Expect(a.Status.AgentProfile).To(HaveValue(Equal("e2e-foreign")))
			g.Expect(a.Status.Task).To(BeNil())
		}).WithTimeout(triageTimeout).Should(Succeed())
	})

	It("stops handing out when the agent is disabled", func(ctx SpecContext) {
		vuln := vulns[5]
		setScript("disabled", []string{vuln},
			scriptStep{Tool: submitProposal, Arguments: failCiting("The SBOM lists the vulnerable package.")})
		waitForOpen(triageCVEs, images[0], vuln)
		operatorConfig := "operatorconfigs.config.vexplain.bedag.ch/default"
		DeferCleanup(kubectl, "", "patch", operatorConfig, "--type=merge", "-p", `{"spec":{"agent":null}}`)
		out, err := kubectl("", "patch", operatorConfig, "--type=merge", "-p", `{"spec":{"agent":{"state":"Disabled"}}}`)
		Expect(err).NotTo(HaveOccurred(), out)

		inv := investigate("e2e-disabled", triageCVEs, 1, vuln, images[0])
		Eventually(func(g Gomega) {
			g.Expect(k8s.Get(ctx, client.ObjectKeyFromObject(inv), inv)).To(Succeed())
			ready := meta.FindStatusCondition(inv.Status.Conditions, configv1beta1.ConditionReady)
			g.Expect(ready).To(And(Not(BeNil()), HaveField("Reason", triagev1alpha1.ReasonAgentDisabled)))
			g.Expect(inv.Status.Cases).NotTo(BeNil())
			g.Expect(inv.Status.Cases.Matched).To(HaveValue(BeEquivalentTo(1)))
		}).WithTimeout(triageTimeout).Should(Succeed())
		Consistently(func(g Gomega) {
			g.Expect(assessmentsOf(g, triageCVEs, images[0], vuln)).To(BeEmpty())
		}).WithTimeout(30 * time.Second).Should(Succeed())

		By("enabling the agent again, which hands the case out")
		out, err = kubectl("", "patch", operatorConfig, "--type=merge", "-p", `{"spec":{"agent":null}}`)
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			a := judged(g, triageCVEs, images[0], vuln)
			g.Expect(a.Status.Proposal).To(HaveField("Outcome", triagev1alpha1.OutcomeFail))
		}).WithTimeout(triageTimeout).Should(Succeed())
	})

	It("ends a case once when the manager restarts in the middle of a run", func(ctx SpecContext) {
		vuln := vulns[6]
		setScript("restart", []string{vuln}, scriptStep{WaitForGate: true, Tool: submitProposal,
			Arguments: failCiting("The SBOM lists the vulnerable package.")})
		waitForOpen(triageCVEs, images[0], vuln)
		investigate("e2e-restart", triageCVEs, 1, vuln, images[0])

		By("waiting until the model holds the run's request at its gate")
		Eventually(func(g Gomega) {
			kept, err := utils.RunStdout(exec.Command("kubectl", "get", "--raw", modelProxy+"requests"))
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(kept).To(ContainSubstring(vuln))
		}).WithTimeout(triageTimeout).Should(Succeed())

		By("deleting the hub's manager's pod, whose logs go with it, so they are read first")
		requireNoForbidden()
		var old corev1.PodList
		Expect(k8s.List(ctx, &old, client.InNamespace(hubNamespace), hubManagerPods)).To(Succeed())
		out, err := kubectl("", "delete", "pod", "-n", hubNamespace, "-l", componentLabel+"=hub")
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			var pods corev1.PodList
			g.Expect(k8s.List(ctx, &pods, client.InNamespace(hubNamespace), hubManagerPods)).To(Succeed())
			g.Expect(pods.Items).To(HaveLen(1))
			g.Expect(old.Items).NotTo(ContainElement(HaveField("UID", pods.Items[0].UID)))
			g.Expect(pods.Items[0].Status.Conditions).To(ContainElement(And(
				HaveField("Type", corev1.PodReady), HaveField("Status", corev1.ConditionTrue))))
		}).WithTimeout(triageTimeout).Should(Succeed())

		By("opening the gate, and finding one submission of attempt 1")
		_, err = utils.RunStdout(exec.Command("kubectl", "get", "--raw", modelProxy+"release"))
		Expect(err).NotTo(HaveOccurred())
		var a *triagev1alpha1.Assessment
		Eventually(func(g Gomega) {
			a = judged(g, triageCVEs, images[0], vuln)
			g.Expect(a.Status.Attempt).To(HaveValue(BeEquivalentTo(1)))
			g.Expect(a.Status.Proposal).To(HaveField("Outcome", triagev1alpha1.OutcomeFail))
		}).WithTimeout(triageTimeout).Should(Succeed())
		var submissions fleetv1alpha1.LedgerEntryList
		Expect(k8s.List(ctx, &submissions, client.MatchingLabels{
			fleetv1alpha1.LabelAssessment: a.Labels[triagev1alpha1.LabelCase],
			fleetv1alpha1.LabelSubmission: labelOn})).To(Succeed())
		Expect(submissions.Items).To(HaveLen(1))
		Expect(submissions.Items[0].Attempt).To(BeEquivalentTo(1))
	})

	It("starts an Investigation for a person who signed in at an identity provider, in her name", func(ctx SpecContext) {
		vuln := vulns[7]
		setScript("signed-in", []string{vuln},
			scriptStep{Tool: submitProposal, Arguments: failCiting("The SBOM lists the vulnerable package.")})
		for _, digest := range images {
			waitForOpen(triageCVEs, digest, vuln)
		}

		By("letting vexplain-mcp sign people in at the identity provider's stand-in")
		signInAtTheStandIn(ctx, authority)
		transport := mcpTransport(ctx)
		address := forwardTo(triageNamespace, mcpName, 443)

		By("reading, without a token, where to sign in")
		response, err := (&http.Client{Transport: transport}).Get("https://" + address +
			"/.well-known/oauth-protected-resource/mcp")
		Expect(err).NotTo(HaveOccurred())
		var metadata struct {
			AuthorizationServers []string `json:"authorization_servers"`
		}
		Expect(json.NewDecoder(response.Body).Decode(&metadata)).To(Succeed())
		_ = response.Body.Close()
		Expect(metadata.AuthorizationServers).To(ConsistOf(idpIssuer))

		By("signing in as alice of the group soc, and looking the vulnerability up once vexplain-mcp has the keys")
		session, asked := signedIn(ctx, transport, address, vuln)

		By("starting the Investigation, which alice says yes to in her client")
		answer := calledIn(ctx, session, "start_investigation",
			map[string]any{argValue: vuln, argPlaybook: triageCVEs, argNamespace: teamT})
		Expect(*asked).To(ConsistOf(HavePrefix(fmt.Sprintf("Start an investigation in %s: up to %d open cases of %s "+
			"go to the model.", teamT, len(images), triageCVEs))))
		var started struct {
			Written        bool
			Investigations []struct{ Namespace, Name string }
		}
		Expect(json.Unmarshal([]byte(answer), &started)).To(Succeed(), answer)
		Expect(started.Written).To(BeTrue(), answer)
		Expect(started.Investigations).To(HaveLen(1), answer)
		inv := &triagev1alpha1.Investigation{}
		Expect(k8s.Get(ctx, client.ObjectKey{Namespace: started.Investigations[0].Namespace,
			Name: started.Investigations[0].Name}, inv)).To(Succeed())
		Expect(inv.Annotations).To(HaveKeyWithValue(triagev1alpha1.AnnotationAuthor, "idp:alice"))

		By("waiting until the scripted model has judged the case on each of the three images")
		Eventually(func(g Gomega) {
			for _, digest := range images {
				g.Expect(judged(g, triageCVEs, digest, vuln).Status.Proposal).To(
					HaveField("Outcome", triagev1alpha1.OutcomeFail))
			}
		}).WithTimeout(triageTimeout).Should(Succeed())
	})

	// No model of vexplain's works the people's playbook: alice's own client does, through vexplain-mcp. Its
	// vulnerability is the step limit's too, whose cases are another playbook's.
	It("lets a person's own agent take a case, give it back, take it again and pass it, which she then confirms",
		func(ctx SpecContext) {
			vuln := vulns[2]
			for _, digest := range images {
				waitForOpen(triagePeople, digest, vuln)
			}

			By("signing in as alice, whose client lists take_case, return_case and the case tools")
			signInAtTheStandIn(ctx, authority)
			session, asked := signedIn(ctx, mcpTransport(ctx), forwardTo(triageNamespace, mcpName, 443), vuln)
			listed, err := session.ListTools(ctx, nil)
			Expect(err).NotTo(HaveOccurred())
			tools := make([]string, 0, len(listed.Tools))
			for _, t := range listed.Tools {
				tools = append(tools, t.Name)
			}
			Expect(tools).To(ContainElements("take_case", "return_case", getCaseTool, queryEvidence, submitProposal,
				"submit_no_verdict"))

			By("starting an Investigation of the people's playbook, which alice says yes to, and whose cases then wait")
			answer := calledIn(ctx, session, "start_investigation",
				map[string]any{argValue: vuln, argPlaybook: triagePeople, argNamespace: teamT})
			var started struct {
				Written        bool
				Investigations []struct{ Namespace, Name string }
			}
			Expect(json.Unmarshal([]byte(answer), &started)).To(Succeed(), answer)
			Expect(started.Written).To(BeTrue(), answer)
			Expect(started.Investigations).To(HaveLen(1), answer)
			Expect(*asked).To(HaveLen(1))
			inv := started.Investigations[0]
			DeferCleanup(func(ctx SpecContext) {
				Expect(client.IgnoreNotFound(k8s.Delete(ctx, &triagev1alpha1.Investigation{
					ObjectMeta: metav1.ObjectMeta{Namespace: inv.Namespace, Name: inv.Name}}))).To(Succeed())
			})
			waits := func(g Gomega, a *triagev1alpha1.Assessment) {
				ready := meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady)
				g.Expect(ready).NotTo(BeNil(), "the Assessment %s has no Ready condition", a.Name)
				g.Expect(ready.Reason).To(Equal(triagev1alpha1.ReasonQueued), ready.Message)
				g.Expect(ready.Message).To(ContainSubstring("Waits for a person's agent."))
			}
			Eventually(func(g Gomega) {
				for _, digest := range images {
					found := assessmentsOf(g, triagePeople, digest, vuln)
					g.Expect(found).To(HaveLen(1))
					waits(g, &found[0])
				}
			}).WithTimeout(triageTimeout).Should(Succeed())

			By("taking the next case, whose evidence alice's agent reads, with what others wrote quoted")
			type entry struct {
				ID      string
				Excerpt map[string]any
				Record  struct{ Type string }
			}
			var file struct {
				Handle  string
				Finding entry
				Records []entry
			}
			answer = calledIn(ctx, session, "take_case",
				map[string]any{"investigation": map[string]any{argNamespace: inv.Namespace, argName: inv.Name}})
			Expect(json.Unmarshal([]byte(answer), &file)).To(Succeed(), answer)
			Expect(file.Handle).To(HaveSuffix(".1"), answer)
			Expect(file.Finding.Excerpt).To(HaveKey("quoted"), answer)
			name, _, _ := strings.Cut(file.Handle, ".")
			taken := &triagev1alpha1.Assessment{}
			Expect(k8s.Get(ctx, client.ObjectKey{Name: name}, taken)).To(Succeed())
			Expect(taken.Status.TakenBy).To(HaveValue(Equal("idp:alice")))
			Expect(calledIn(ctx, session, queryEvidence, map[string]any{argCase: file.Handle,
				argType: evidence.TypePresence})).To(ContainSubstring(`"quoted"`))

			By("giving it back, which puts it into its queue again, and taking it again by its name")
			Expect(calledIn(ctx, session, "return_case", map[string]any{argCase: file.Handle})).
				To(ContainSubstring(`"returned":true`))
			Eventually(func(g Gomega) {
				g.Expect(k8s.Get(ctx, client.ObjectKey{Name: name}, taken)).To(Succeed())
				waits(g, taken)
			}).WithTimeout(triageTimeout).Should(Succeed())
			answer = calledIn(ctx, session, "take_case", map[string]any{"assessment": name})
			Expect(json.Unmarshal([]byte(answer), &file)).To(Succeed(), answer)
			Expect(file.Handle).To(And(HavePrefix(name+"."), HaveSuffix(".2")), answer)

			By("submitting a pass that cites the finding and the SBOM, which waits for a Verdict")
			sbom := slices.IndexFunc(file.Records, func(e entry) bool { return e.Record.Type == evidence.TypeSBOM })
			Expect(sbom).NotTo(BeNumerically("<", 0), answer)
			proposed := passCiting(file.Finding.ID, file.Records[sbom].ID)
			proposed[argCase] = file.Handle
			calledIn(ctx, session, submitProposal, proposed)
			Eventually(func(g Gomega) {
				g.Expect(k8s.Get(ctx, client.ObjectKey{Name: name}, taken)).To(Succeed())
				judgedOne(g, taken)
				g.Expect(taken.Status.Proposal).To(HaveField("Outcome", triagev1alpha1.OutcomePass),
					"no proposal: %+v", taken.Status.NoVerdict)
				g.Expect(inForce(taken)).To(HaveField("Reason", triagev1alpha1.ReasonAwaitingVerdict))
				g.Expect(taken.Status.Attempt).To(HaveValue(BeEquivalentTo(2)))
			}).WithTimeout(triageTimeout).Should(Succeed())

			By("confirming the pass with record_verdict, which the report of the image's Deployment then shows")
			fixed := "Checked against the distribution's advisory, which names the installed version as fixed."
			answer = calledIn(ctx, session, recordVerdict, map[string]any{argValue: vuln, argPlaybook: triagePeople,
				"proposal": proposedPass, argOutcome: proposedPass, argReason: fixed})
			var recorded struct {
				Written bool
				Name    string
			}
			Expect(json.Unmarshal([]byte(answer), &recorded)).To(Succeed(), answer)
			Expect(recorded.Written).To(BeTrue(), answer)
			Expect((*asked)[1:]).To(ConsistOf(HavePrefix("Confirm the agent's Pass for 1 case of " + vuln + " on ")))
			deployment := fmt.Sprintf("e2e-triage-%c", 'a'+slices.Index(images[:], taken.Spec.Subject.Name))
			Eventually(func(g Gomega) {
				g.Expect(reportRow(g, k8s, deployment, triagePeople, vuln)).To(Equal(reportsRow{
					Source: reports.Source, Policy: triagePeople, Rule: peopleDecided, Result: clusterv1beta1.ResultPass,
					Message: fixed, Properties: map[string]string{caseState: stateDecided, caseDecidedBy: "Verdict",
						"triage.verdict": recorded.Name, caseProposal: proposedPass, caseAssessment: name}}))
			}).WithTimeout(collectTimeout).Should(Succeed())
		})

	It("keeps the ledger when the data plane is wiped", func(ctx SpecContext) {
		a := &triagev1alpha1.Assessment{}
		Eventually(func(g Gomega) { a = judged(g, triageCVEs, images[0], vulns[0]) }).Should(Succeed())
		before := firstRunOf(ctx, a.Name)

		By("stopping the hub API server, and removing its store.db with a Job that mounts its volume")
		hub := "deployment/" + hubServer.deployment
		DeferCleanup(kubectl, "", "scale", hub, "-n", hubNamespace, "--replicas=1")
		out, err := kubectl("", "scale", hub, "-n", hubNamespace, "--replicas=0")
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			var pods corev1.PodList
			g.Expect(k8s.List(ctx, &pods, client.InNamespace(hubNamespace), hubServer.pods)).To(Succeed())
			g.Expect(pods.Items).To(BeEmpty())
		}).WithTimeout(3 * time.Minute).Should(Succeed())
		wipe := wipeJob()
		DeferCleanup(func(ctx SpecContext) {
			Expect(client.IgnoreNotFound(k8s.Delete(ctx, wipe, client.PropagationPolicy(metav1.DeletePropagationBackground)))).
				To(Succeed())
		})
		Expect(k8s.Create(ctx, wipe)).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(k8s.Get(ctx, client.ObjectKeyFromObject(wipe), wipe)).To(Succeed())
			g.Expect(wipe.Status.Failed).To(BeZero(), "the Job found no kept.db, or couldn't remove store.db")
			g.Expect(wipe.Status.Succeeded).To(BeEquivalentTo(1))
		}).WithTimeout(3 * time.Minute).Should(Succeed())

		By("starting the hub API server again on its kept store alone")
		out, err = kubectl("", "scale", hub, "-n", hubNamespace, "--replicas=1")
		Expect(err).NotTo(HaveOccurred(), out)
		waitForTheAPIServices(hubServer.apiServices, hubServer.evidences)
		Expect(firstRunOf(ctx, a.Name)).To(HaveLen(len(before)))
		for i, e := range firstRunOf(ctx, a.Name) {
			Expect(e.Name).To(Equal(before[i].Name))
			Expect(e.EntryKind).To(Equal(before[i].EntryKind))
		}

		By("waiting for the collectors to deliver linked's evidence again")
		Eventually(func(g Gomega) {
			hubRecordOf(g, evidence.TypePresence, imageOf(images[0]), workloads, ptr.To(hubCluster))
			hubRecordOf(g, evidence.TypeSBOM, imageOf(images[0]), scanner, nil)
			hubRecordOf(g, evidence.TypeVulnerablePackages, imageOf(images[0]), vulnerabilities, nil)
		}).WithTimeout(15 * time.Minute).Should(Succeed())
	})
})

// triageDeployment returns the Deployment name in team-t, which runs the image of the digest and reads the Secret
// e2e-triage-secret into its environment.
func triageDeployment(name, digest string) *appsv1.Deployment {
	labels := map[string]string{labelApp: name}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: teamT, Name: name},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{
					Name: "workload", Image: registry + "/linked@" + digest, Command: []string{sleep, "86400"},
					Env: []corev1.EnvVar{{Name: "E2E_SECRET", ValueFrom: &corev1.EnvVarSource{
						SecretKeyRef: &corev1.SecretKeySelector{
							LocalObjectReference: corev1.LocalObjectReference{Name: "e2e-triage-secret"}, Key: secretKey}}}},
				}}},
			},
		},
	}
}

// imageOf returns the image of the digest, as the hub's records name it.
func imageOf(digest string) fleetv1beta1.ObjectRef {
	return fleetv1beta1.ObjectRef{Group: ptr.To(evidence.KindImage.Group), Kind: evidence.KindImage.Kind, Name: digest}
}

// lastPEMBlock returns the last certificate of a PEM chain: the authority of the chain that
// cert.GenerateSelfSignedCertKey writes after the certificate it signed.
func lastPEMBlock(chain []byte) []byte {
	var last *pem.Block
	for rest := chain; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		last = block
	}
	Expect(last).NotTo(BeNil())
	return pem.EncodeToMemory(last)
}

// readyOf returns the Ready condition of a ModelConfig, an MCPServer or an AgentProfile.
func readyOf(obj client.Object) *metav1.Condition {
	var conditions []metav1.Condition
	switch o := obj.(type) {
	case *configv1alpha1.ModelConfig:
		conditions = o.Status.Conditions
	case *configv1alpha1.MCPServer:
		conditions = o.Status.Conditions
	case *configv1alpha1.AgentProfile:
		conditions = o.Status.Conditions
	}
	return meta.FindStatusCondition(conditions, configv1beta1.ConditionReady)
}

// setScript writes the stand-ins' script name: the steps of the case whose first message holds every marker.
func setScript(name string, markers []string, steps ...scriptStep) {
	raw, err := json.Marshal(map[string]any{"markers": markers, "steps": steps})
	Expect(err).NotTo(HaveOccurred())
	Eventually(func(g Gomega) {
		var cm corev1.ConfigMap
		g.Expect(k8s.Get(context.Background(), client.ObjectKey{Namespace: triageNamespace, Name: scriptsConfigMap}, &cm)).
			To(Succeed())
		if cm.Data == nil {
			cm.Data = map[string]string{}
		}
		cm.Data[name] = string(raw)
		g.Expect(k8s.Update(context.Background(), &cm)).To(Succeed())
	}).Should(Succeed())
}

// passCiting returns a proposal of Pass whose one claim cites the entries cited.
func passCiting(cited ...string) map[string]any {
	return map[string]any{"outcome": "Pass", argMessage: "The installed version holds the fix.",
		"summary": "The SBOM lists the version that the advisory names as fixed.",
		"claims": []any{map[string]any{"text": "The SBOM and the advisory name the installed version as fixed.",
			"evidenceIDs": cited}}}
}

// failCiting returns a proposal of Fail whose one claim, the text, cites the case's first entry.
func failCiting(text string) map[string]any {
	return map[string]any{"outcome": "Fail", argMessage: "The finding stands.", "summary": text,
		"claims": []any{map[string]any{"text": text, "evidenceIDs": []string{"ev-1"}}}}
}

// passVerdict is the Verdict that confirms the vulnerability's proposed passes of e2e-triage-cves.
func passVerdict(vuln string) string {
	return fmt.Sprintf(`apiVersion: triage.vexplain.bedag.ch/v1alpha1
kind: Verdict
metadata:
  name: e2e-triage-pass
spec:
  assessmentSelector:
    matchLabels:
      %s: %s
      %s: Pass
      %svulnerabilityID: %s
  outcome: Pass
  message: Checked against the distribution's advisory, which names the installed version as fixed.
`, triagev1alpha1.LabelPlaybook, triageCVEs, triagev1alpha1.LabelOutcome, fleetv1beta1.FindingLabelPrefix, vuln)
}

// waitForOpen waits until the playbook holds the vulnerability open on the image of the digest: a result that warns.
func waitForOpen(playbook, digest, vuln string) {
	Eventually(func(g Gomega) {
		g.Expect(verdicts(resultsOf(g, playbook))).To(ContainElement(And(HaveField("Subject.Name", digest),
			HaveField("Outcome", fleetv1beta1.OutcomeWarn),
			HaveField("Finding", HaveKeyWithValue("vulnerabilityID", vuln)))))
	}).WithTimeout(collectTimeout).Should(Succeed())
}

// investigate creates the Investigation name in team-t of the playbook, which hands out at most maxCases of the cases
// of the vulnerability, on the image of the digest; "" for each, every case of the playbook or on every image.
func investigate(name, playbook string, maxCases int32, vuln, digest string) *triagev1alpha1.Investigation {
	inv := &triagev1alpha1.Investigation{ObjectMeta: metav1.ObjectMeta{Namespace: teamT, Name: name},
		Spec: triagev1alpha1.InvestigationSpec{PlaybookRef: triagev1alpha1.PlaybookReference{Name: playbook},
			MaxCases: maxCases}}
	if vuln != "" {
		inv.Spec.MatchConditions = append(inv.Spec.MatchConditions, configv1beta1.MatchCondition{Name: "this-vulnerability",
			Expression: strconv.Quote(vuln) + " == case.finding.vulnerabilityID"})
	}
	if digest != "" {
		inv.Spec.MatchConditions = append(inv.Spec.MatchConditions, configv1beta1.MatchCondition{Name: "this-image",
			Expression: strconv.Quote(digest) + " == case.subject.name"})
	}
	if playbook == configSecrets {
		inv.Spec.MatchConditions = []configv1beta1.MatchCondition{{Name: "this-configmap",
			Expression: strconv.Quote(triageSuspicious) + " == case.subject.name"}}
	}
	Expect(k8s.Create(context.Background(), inv)).To(Succeed())
	return inv
}

// assessmentsOf returns the Assessments of the playbook's cases of the vulnerability on the image of the digest.
func assessmentsOf(g Gomega, playbook, digest, vuln string) []triagev1alpha1.Assessment {
	var list triagev1alpha1.AssessmentList
	g.Expect(k8s.List(context.Background(), &list, client.MatchingLabels{triagev1alpha1.LabelPlaybook: playbook,
		fleetv1beta1.FindingLabelPrefix + "vulnerabilityID": vuln})).To(Succeed())
	return slices.DeleteFunc(list.Items, func(a triagev1alpha1.Assessment) bool { return a.Spec.Subject.Name != digest })
}

// judged returns the one Assessment of the playbook's case of the vulnerability on the image of the digest, once its
// run has ended.
func judged(g Gomega, playbook, digest, vuln string) *triagev1alpha1.Assessment {
	found := assessmentsOf(g, playbook, digest, vuln)
	g.Expect(found).To(HaveLen(1))
	return judgedOne(g, &found[0])
}

// judgedConfigMap returns the one Assessment of config-secrets' case of the ConfigMap e2e-triage-suspicious, once its
// run has ended.
func judgedConfigMap(g Gomega) *triagev1alpha1.Assessment {
	var list triagev1alpha1.AssessmentList
	g.Expect(k8s.List(context.Background(), &list, client.MatchingLabels{triagev1alpha1.LabelPlaybook: configSecrets})).
		To(Succeed())
	found := slices.DeleteFunc(list.Items, func(a triagev1alpha1.Assessment) bool {
		return a.Spec.Subject.Name != triageSuspicious
	})
	g.Expect(found).To(HaveLen(1))
	return judgedOne(g, &found[0])
}

func judgedOne(g Gomega, a *triagev1alpha1.Assessment) *triagev1alpha1.Assessment {
	ready := meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady)
	g.Expect(ready).NotTo(BeNil(), "the Assessment %s has no Ready condition", a.Name)
	g.Expect(ready.Reason).To(Equal(triagev1alpha1.ReasonJudged), "the Assessment %s: %s", a.Name, ready.Message)
	return a
}

// assessmentStates returns the Ready reason and the attempt of each Assessment of the playbook, by its name.
func assessmentStates(g Gomega, playbook string) map[string]string {
	var list triagev1alpha1.AssessmentList
	g.Expect(k8s.List(context.Background(), &list, client.MatchingLabels{triagev1alpha1.LabelPlaybook: playbook})).
		To(Succeed())
	states := make(map[string]string, len(list.Items))
	for _, a := range list.Items {
		reason := ""
		if ready := meta.FindStatusCondition(a.Status.Conditions, configv1beta1.ConditionReady); ready != nil {
			reason = ready.Reason
		}
		states[a.Name] = fmt.Sprintf("%s, attempt %d", reason, ptr.Deref(a.Status.Attempt, 0))
	}
	return states
}

// sampleRow returns the row of the sample playbook's result about the vulnerability on linked, in the report of the
// Deployment reported in team-t that c reads, as reportRow gives it.
func sampleRow(g Gomega, c client.Client, vuln string) reportsRow {
	return reportRow(g, c, reported, sampleCVEs, vuln)
}

// reportRow returns the row of the playbook's result about the vulnerability, in the report of the Deployment in
// team-t that c reads, with the properties of the triage plane, of VEX and the engine's missingEvidence alone: the
// others are the finding's and the playbook's notes.
func reportRow(g Gomega, c client.Client, deployment, playbook, vuln string) reportsRow {
	var r clusterv1beta1.ResourceReport
	g.ExpectWithOffset(2, c.Get(context.Background(), client.ObjectKey{Namespace: teamT,
		Name: reports.Name("apps", "Deployment", deployment)}, &r)).To(Succeed())
	_, view := reportsViewOf(r.ObjectMeta, r.Scope, r.Summary, r.Results)
	rows := slices.DeleteFunc(view.Rows, func(row reportsRow) bool {
		return row.Policy != playbook || row.Properties["vulnerabilityID"] != vuln
	})
	g.ExpectWithOffset(2, rows).To(HaveLen(1), "the rows of %s about %s", playbook, vuln)
	maps.DeleteFunc(rows[0].Properties, func(key, _ string) bool {
		return !strings.HasPrefix(key, "triage.") && !strings.HasPrefix(key, "vex.") &&
			key != fleetv1beta1.PropertyMissingEvidence
	})
	return rows[0]
}

// inForce returns the Assessment's condition InForce, or an empty one.
func inForce(a *triagev1alpha1.Assessment) metav1.Condition {
	if c := meta.FindStatusCondition(a.Status.Conditions, triagev1alpha1.ConditionInForce); c != nil {
		return *c
	}
	return metav1.Condition{}
}

// firstRunOf returns the entries of the Assessment's first run, its attempt 1, in their order.
func firstRunOf(ctx context.Context, assessment string) []fleetv1alpha1.LedgerEntry {
	var list fleetv1alpha1.LedgerEntryList
	Expect(k8s.List(ctx, &list, client.MatchingLabels{
		fleetv1alpha1.LabelAssessment: assessment[len(assessment)-40:],
		fleetv1alpha1.LabelAttempt:    "1"})).To(Succeed())
	number := func(e fleetv1alpha1.LedgerEntry) int {
		n, err := strconv.Atoi(strings.TrimPrefix(e.ID, "ev-"))
		Expect(err).NotTo(HaveOccurred())
		return n
	}
	slices.SortFunc(list.Items, func(a, b fleetv1alpha1.LedgerEntry) int { return number(a) - number(b) })
	return list.Items
}

// peopleRead reads the Assessment with vexplain-mcp's people's tool get_assessment, as the ServiceAccount e2e-reviewer,
// which the suite lets get Assessments, and returns the answer's text.
func peopleRead(ctx context.Context, name string) string {
	return peopleCall(ctx, "get_assessment", map[string]any{"name": name})
}

// peopleCall calls a people's tool of vexplain-mcp as the ServiceAccount e2e-reviewer and returns the answer's text.
func peopleCall(ctx context.Context, tool string, args map[string]any) string {
	return calledIn(ctx, reviewer(ctx), tool, args)
}

// reviewer connects to vexplain-mcp as the ServiceAccount e2e-reviewer, whom the suite gives soc-reader alone, until
// the spec ends.
func reviewer(ctx context.Context) *mcp.ClientSession {
	token, err := utils.RunStdout(exec.Command("kubectl", "create", "token", "e2e-reviewer", "-n", triageNamespace,
		"--audience", identity.AudienceMCP))
	Expect(err).NotTo(HaveOccurred())
	session, err := mcpConnect(ctx, mcpTransport(ctx), forwardTo(triageNamespace, mcpName, 443),
		strings.TrimSpace(token), nil)
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(func() { _ = session.Close() })
	return session
}

// mcpTransport returns a transport that checks vexplain-mcp's certificate against vexplain's authority, as the
// manager publishes it, and closes its connections when the spec ends.
func mcpTransport(ctx context.Context) *http.Transport {
	var published corev1.ConfigMap
	Expect(k8s.Get(ctx, client.ObjectKey{Namespace: triageNamespace, Name: cabundle.ConfigMap}, &published)).To(Succeed())
	roots := x509.NewCertPool()
	Expect(roots.AppendCertsFromPEM([]byte(published.Data[cabundle.Key]))).To(BeTrue())
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, ServerName: mcpName + "." + triageNamespace + ".svc", MinVersion: tls.VersionTLS12}}
	DeferCleanup(transport.CloseIdleConnections)
	return transport
}

// mcpConnect connects an MCP client with the options to vexplain-mcp at the address, a port forwarded to its Service,
// over the transport, with the token.
func mcpConnect(ctx context.Context, transport http.RoundTripper, address, token string,
	options *mcp.ClientOptions) (*mcp.ClientSession, error) {
	return mcp.NewClient(&mcp.Implementation{Name: "e2e", Version: "v0"}, options).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: "https://" + address + "/mcp", DisableStandaloneSSE: true,
			HTTPClient: &http.Client{Transport: bearer{token: token, next: transport}}}, nil)
}

// textOf returns the text of a tool's result.
func textOf(result *mcp.CallToolResult) string {
	var text bytes.Buffer
	for _, c := range result.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			text.WriteString(t.Text)
		}
	}
	return text.String()
}

// signedIn signs alice in at the identity provider's stand-in, of the group soc, and connects to vexplain-mcp at the
// address once it has the stand-in's keys, which a lookup of the value says, until the spec ends. The client says yes
// to every question, and keeps what it was asked.
func signedIn(ctx context.Context, transport http.RoundTripper, address, value string) (*mcp.ClientSession, *[]string) {
	token, err := utils.RunStdout(exec.Command("kubectl", "get", "--raw", idpProxy+"token?name=alice&group=soc"))
	Expect(err).NotTo(HaveOccurred())
	asked := &[]string{}
	yes := &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, request *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			*asked = append(*asked, request.Params.Message)
			return &mcp.ElicitResult{Action: "accept"}, nil
		}}
	var session *mcp.ClientSession
	Eventually(func(g Gomega) {
		s, err := mcpConnect(ctx, transport, address, strings.TrimSpace(token), yes)
		g.Expect(err).NotTo(HaveOccurred())
		result, err := s.CallTool(ctx, &mcp.CallToolParams{Name: findCases, Arguments: map[string]any{argValue: value}})
		if err != nil || result.IsError {
			_ = s.Close()
		}
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(result.IsError).To(BeFalse(), textOf(result))
		session = s
	}).Should(Succeed())
	DeferCleanup(func() { _ = session.Close() })
	return session, asked
}

// calledIn calls the tool in the session, which must answer without an error, and returns the answer's text.
func calledIn(ctx context.Context, session *mcp.ClientSession, tool string, args map[string]any) string {
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	Expect(err).NotTo(HaveOccurred())
	text := textOf(result)
	Expect(result.IsError).To(BeFalse(), text)
	return text
}

// signInAtTheStandIn lets vexplain-mcp sign people in at the identity provider's stand-in until the spec ends: it
// writes the sign-in file, which finds the stand-in's discovery at its Service and trusts the authority of its
// certificate, and gives vexplain-mcp's Deployment the file and the settings that read it. The file holds the
// authority that the suite draws at run time, so it is written here. The cleanup puts the Deployment back.
func signInAtTheStandIn(ctx context.Context, authority []byte) {
	file, err := json.Marshal(map[string]any{
		"apiVersion": "apiserver.config.k8s.io/v1", "kind": "AuthenticationConfiguration",
		"jwt": []map[string]any{{
			"issuer": map[string]any{"url": idpIssuer, "audiences": []string{identity.AudienceMCP},
				"discoveryURL":         "https://" + idpService + "." + triageNamespace + ".svc/.well-known/openid-configuration",
				"certificateAuthority": string(authority)},
			"claimMappings": map[string]any{
				"username": map[string]any{"claim": "preferred_username", "prefix": "idp:"},
				"groups":   map[string]any{"claim": "groups", "prefix": "idp:"}},
		}},
	})
	Expect(err).NotTo(HaveOccurred())
	signIn := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: triageNamespace, Name: "e2e-sign-in"},
		Data: map[string]string{"authentication.yaml": string(file)}}
	DeferCleanup(func(ctx SpecContext) { Expect(client.IgnoreNotFound(k8s.Delete(ctx, signIn))).To(Succeed()) })
	Expect(k8s.Create(ctx, signIn)).To(Succeed())

	key := client.ObjectKey{Namespace: triageNamespace, Name: mcpName}
	setTemplate := func(ctx context.Context, change func(*corev1.PodTemplateSpec)) {
		Eventually(func(g Gomega) {
			var d appsv1.Deployment
			g.Expect(k8s.Get(ctx, key, &d)).To(Succeed())
			change(&d.Spec.Template)
			g.Expect(k8s.Update(ctx, &d)).To(Succeed())
		}).Should(Succeed())
		out, err := kubectl("", "rollout", "status", "deployment/"+mcpName, "-n", triageNamespace, "--timeout=300s")
		Expect(err).NotTo(HaveOccurred(), out)
	}
	var before *corev1.PodTemplateSpec
	DeferCleanup(func(ctx SpecContext) {
		if before != nil {
			setTemplate(ctx, func(t *corev1.PodTemplateSpec) { before.DeepCopyInto(t) })
		}
	})
	setTemplate(ctx, func(t *corev1.PodTemplateSpec) {
		before = t.DeepCopy()
		server := &t.Spec.Containers[0]
		server.Args = append(server.Args, "--authentication-config=/etc/vexplain/sign-in/authentication.yaml",
			"--external-url=https://"+mcpName+"."+triageNamespace+".svc/mcp")
		server.VolumeMounts = append(server.VolumeMounts,
			corev1.VolumeMount{Name: "sign-in", MountPath: "/etc/vexplain/sign-in", ReadOnly: true})
		t.Spec.Volumes = append(t.Spec.Volumes, corev1.Volume{Name: "sign-in", VolumeSource: corev1.VolumeSource{
			ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: signIn.Name}}}})
	})
}

// requireNoForbidden reads the logs of vexplain-mcp, vexplain-agent and the hub's manager, and fails on a line that
// says that the cluster refused one of them something: each holds exactly the rights that its code uses.
func requireNoForbidden() {
	for _, from := range []client.ObjectKey{{Namespace: triageNamespace, Name: mcpName},
		{Namespace: triageNamespace, Name: agentName}, {Namespace: hubNamespace, Name: hubManager}} {
		logs, err := kubectl("", "logs", "-n", from.Namespace, "deployment/"+from.Name, "--tail=-1")
		Expect(err).NotTo(HaveOccurred())
		var refused []string
		for line := range strings.Lines(logs) {
			if strings.Contains(strings.ToLower(line), "forbidden") {
				refused = append(refused, line)
			}
		}
		Expect(refused).To(BeEmpty(), "the logs of %s say that the cluster refused a request", from)
	}
}

// wipeJob returns the Job that removes the hub API server's store.db, and its WAL files, from the server's volume,
// once it has checked that kept.db is beside it.
func wipeJob() *batchv1.Job {
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: hubNamespace, Name: "e2e-wipe-the-data-plane"},
		Spec: batchv1.JobSpec{
			BackoffLimit: ptr.To[int32](0),
			Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
				RestartPolicy: corev1.RestartPolicyNever,
				// The namespace enforces the restricted Pod Security Standard, and the server's files are its group's.
				SecurityContext: &corev1.PodSecurityContext{RunAsNonRoot: ptr.To(true), RunAsUser: ptr.To[int64](65532),
					FSGroup:        ptr.To[int64](65532),
					SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
				Containers: []corev1.Container{{
					Name: "wipe", Image: registry + "/linked@" + linkedDigest,
					Command: []string{"sh", "-c", "cd /var/lib/vexplain && test -f kept.db && test -f store.db && " +
						"rm -f store.db store.db-wal store.db-shm && ! test -e store.db"},
					SecurityContext: &corev1.SecurityContext{AllowPrivilegeEscalation: ptr.To(false),
						Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}},
					VolumeMounts: []corev1.VolumeMount{{Name: "store", MountPath: "/var/lib/vexplain"}},
				}},
				Volumes: []corev1.Volume{{Name: "store", VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: hubServer.deployment}}}},
			}},
		},
	}
}
