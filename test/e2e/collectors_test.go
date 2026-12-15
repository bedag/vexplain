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
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math/big"
	"os/exec"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	configcontroller "github.com/bedag/vexplain/internal/controller/config"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/test/utils"
)

const (
	// teamC holds what phase 3's specs run. The suite's OperatorConfig puts the namespaces labelled collectLabel in
	// the collectors' scope, and no other, so that the collectors read none of the other specs' namespaces.
	teamC        = "team-c"
	collectLabel = "e2e.vexplain.bedag.ch/collect"
	// collectTimeout is how long an assertion of phase 3 waits: the first scan of an image waits for its scan Job's
	// pod, and the first match for the vulnerability database to be copied from the collector's image.
	collectTimeout = 10 * time.Minute
	// The playbook of the container CVEs that the collectors deliver, and its Rule.
	collectedCVEs     = "e2e-collected-cves"
	collectedAffected = "e2e-collected-affected"
	// The built-in collectors that the specs read the records of, by their Collector's name.
	workloads       = "workloads"
	scanner         = "scanner"
	vulnerabilities = "vulnerabilities"
	configSecrets   = "config-secrets"
	// The use case of the config-secrets collector, which ships beside it: its playbook, named as the collector, the
	// rules that settle a ConfigMap, and the type that they read.
	configSecretsUseCase = "collectors/config-secrets/use-case"
	knownFormat          = "config-secret-known-format"
	suspiciousName       = "config-secret-suspicious-name"
	configSecretClean    = "config-secret-clean"
	configSecretsType    = "ch.bedag.vexplain.config-secrets.v1alpha1"
	// leakyFails is the message of leaky's fail: its key, and the ID of gitleaks' rule that the credential matched.
	leakyFails = "a value matches a known credential format: AWS_KEY (aws-access-token)"
)

// builtInCollectors are the Collectors that the install ships, in the hub's own cluster: the spoke collectors and the
// hub's, whose heartbeats the hub keeps alike.
var builtInCollectors = []string{workloads, "network-reach", configSecrets, scanner, vulnerabilities, triageCollector}

// The built-in collectors run from the install, each from its own image: the spoke collectors write their records into
// the spoke API server, whence the copier brings them into the hub, and the hub's operations ask the scanner to scan
// each image that runs, and the vulnerabilities collector to match its packages. Its specs run in the order written, on
// what the ones before them left: the SBOM's spec reads the image that the CVEs' spec runs, and the last spec takes
// config-secrets out of reach and back, and reads the results of the ConfigMaps that the spec before it writes.
var _ = Describe("Phase 3: collectors", Ordered, func() {
	BeforeAll(func() {
		// The cleanup doesn't wait for the namespace to go: what it holds goes with it, and the collectors' records
		// with them. The use case of config-secrets, which a spec applies, goes before it, once the last spec, which
		// reads its results, has run.
		DeferCleanup(kubectl, "", "delete", "namespace", teamC, "--ignore-not-found", "--wait=false")
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "-k", configSecretsUseCase)
		out, err := kubectl("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: "+teamC+"\n  labels:\n    "+
			collectLabel+": \"true\"\n", "apply", "-f", "-")
		Expect(err).NotTo(HaveOccurred(), out)
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			AddReportEntry("manager logs", managerLogs())
			for _, c := range builtInCollectors {
				// The hub's manager deploys its collectors in its namespace, and the spoke's in its own.
				ns := spokeNamespace
				if c == scanner || c == vulnerabilities || c == triageCollector {
					ns = hubNamespace
				}
				logs, _ := kubectl("", "logs", "-n", ns, "-l", configcontroller.CollectorLabel+"="+c, "--tail=200")
				AddReportEntry(c+" logs", logs)
			}
		}
	})

	It("deploys the built-in collectors, and the hub keeps each one's heartbeat, available", func() {
		ctx := context.Background()
		for _, c := range builtInCollectors {
			Eventually(func(g Gomega) {
				var collector configv1alpha1.Collector
				g.Expect(k8s.Get(ctx, client.ObjectKey{Name: c}, &collector)).To(Succeed())
				ready := meta.FindStatusCondition(collector.Status.Conditions, configv1alpha1.ConditionReady)
				g.Expect(ready).NotTo(BeNil(), "the Collector %s has no Ready condition", c)
				g.Expect(ready.Status).To(Equal(metav1.ConditionTrue), "the Collector %s: %s: %s", c, ready.Reason,
					ready.Message)
			}).WithTimeout(collectTimeout).Should(Succeed())
		}
		Eventually(func(g Gomega) {
			// NAME, CLUSTER, COLLECTOR, VERSION, STREAM, AVAILABLE and RENEWED, an empty cell showing <none>.
			out, err := kubectl("", "get", "collectorheartbeats", "--no-headers")
			g.Expect(err).NotTo(HaveOccurred(), out)
			rows := map[string][]string{}
			for line := range strings.Lines(out) {
				if fields := strings.Fields(line); len(fields) == 7 {
					rows[fields[0]] = fields
				}
			}
			for _, c := range builtInCollectors {
				row := rows[fleetv1alpha1.HeartbeatName(hubCluster, c)]
				g.Expect(row).To(HaveLen(7), "kubectl get collectorheartbeats shows none of %s:\n%s", c, out)
				g.Expect(row[1:3]).To(Equal([]string{hubCluster, c}))
				g.Expect(row[5]).To(Equal("True"), "the heartbeat of %s isn't available:\n%s", c, out)
			}
		}).WithTimeout(collectTimeout).Should(Succeed())
	})

	// The samples read only what the built-in collectors make, so on a plain install each one turns Ready.
	It("turns every sample rule and playbook Ready", func() {
		samples := []string{"config/samples/config_v1alpha1_rule.yaml", "config/samples/config_v1alpha1_playbook.yaml"}
		files := make([]string, 0, 2*len(samples))
		for _, f := range samples {
			DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "-f", f)
			out, err := kubectl("", "apply", "-f", f)
			Expect(err).NotTo(HaveOccurred(), out)
			files = append(files, "-f", f)
		}
		_, err := kubectl("", append([]string{"wait", "--for=condition=Ready", "--timeout=120s"}, files...)...)
		// kubectl wait names the objects that timed out, but not why.
		Expect(err).NotTo(HaveOccurred(), func() string { return "not Ready:\n" + notReady(files) })
	})

	It("scans an image that runs, matches its packages, and fails its Deployment on a vulnerable package", func() {
		ctx := context.Background()
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "rules.config.vexplain.bedag.ch", collectedAffected)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "playbooks.config.vexplain.bedag.ch", collectedCVEs)
		Expect(k8s.Create(ctx, &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: collectedAffected},
			Spec: ruleSpec(nil, "true", configv1alpha1.RuleOutcomeFail, "'the image holds ' + finding.packageID")})).
			To(Succeed())
		Expect(k8s.Create(ctx, &configv1alpha1.Playbook{
			ObjectMeta: metav1.ObjectMeta{Name: collectedCVEs},
			Spec: configv1alpha1.PlaybookSpec{
				Subject: groupKind(evidence.KindImage.Group, evidence.KindImage.Kind),
				Report:  []configv1alpha1.GroupKind{groupKind("apps", "Deployment")},
				Findings: &configv1alpha1.PlaybookFindings{
					Type: evidence.TypeVulnerablePackages, Each: reportsEach, Key: []string{reportsVulnerabilityID, reportsPackageID},
				},
				Rules: entries(collectedAffected),
			},
		})).To(Succeed())

		By("running the planted image linked in the Deployment linked")
		Expect(k8s.Create(ctx, linkedDeployment("linked"))).To(Succeed())

		By("waiting for the hub to hold the image's presence, copied from the hub's own cluster, its SBOM and its " +
			"vulnerable packages")
		image := linkedImage()
		var libxml2 []string
		Eventually(func(g Gomega) {
			hubRecordOf(g, evidence.TypePresence, image, workloads, ptr.To(hubCluster))
			hubRecordOf(g, evidence.TypeSBOM, image, scanner, nil)
			libxml2 = libxml2Of(g, image)
		}).WithTimeout(collectTimeout).Should(Succeed())

		By("waiting for the Deployment's fail by " + collectedAffected + " on a vulnerability of libxml2")
		var failed []verdict
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, collectedCVEs))).To(ContainElement(And(
				HaveField("Subject", image), HaveField("Resource", deploymentInTeamC("linked")),
				HaveField("Outcome", fleetv1alpha1.OutcomeFail), HaveField("Rule", collectedAffected),
				HaveField("Finding", HaveKeyWithValue(reportsPackageID, BeElementOf(libxml2))),
			), &failed))
		}).WithTimeout(collectTimeout).Should(Succeed())
		fail := failed[0]
		Expect(fail.Message).To(Equal("the image holds " + fail.Finding[reportsPackageID]))

		By("waiting for the Deployment's report to hold that result")
		Eventually(func(g Gomega) {
			_, view := reportsRead(g, client.ObjectKey{Namespace: teamC, Name: reports.Name("apps", "Deployment", "linked")})
			g.Expect(view.Rows).To(ContainElement(reportsRow{Source: reports.Source, Policy: collectedCVEs,
				Rule: collectedAffected, Result: clusterv1alpha1.ResultFail, Message: fail.Message,
				Properties: reportsProperties("Image.vexplain.bedag.ch/"+linkedDigest, fail.Finding)}))
		}).WithTimeout(collectTimeout).Should(Succeed())
	})

	It("stores an SBOM above 64 KiB gzipped, and kubectl shows its encoding", func() {
		name := fleetv1alpha1.EvidenceName(evidence.TypeSBOM, linkedImage(), scanner, nil)
		Eventually(func(g Gomega) {
			out, err := utils.RunStdout(exec.Command("kubectl", "get", hubServer.evidences, name, "-o", "json"))
			g.Expect(err).NotTo(HaveOccurred())
			var sbom map[string]any
			g.Expect(json.Unmarshal([]byte(out), &sbom)).To(Succeed())
			// The fields' names alone, so that a failure doesn't print the SBOM.
			fields := slices.Sorted(maps.Keys(sbom))
			g.Expect(fields).To(ContainElements("binaryData", "dataContentEncoding"))
			g.Expect(fields).NotTo(ContainElement("data"))
			g.Expect(sbom["dataContentEncoding"]).To(Equal("gzip"))
		}).WithTimeout(collectTimeout).Should(Succeed())
	})

	It("fails a ConfigMap that holds a credential, warns on a key named like one, and passes a clean one", func() {
		ctx := context.Background()
		By("applying the use case of the config-secrets collector")
		out, err := kubectl("", "apply", "-k", configSecretsUseCase)
		Expect(err).NotTo(HaveOccurred(), out)

		By("writing a ConfigMap with a credential, one with a key named like one, a clean one, and a Deployment that " +
			"reads the first")
		secret := credential()
		for name, data := range map[string]map[string]string{
			"leaky": {"AWS_KEY": secret}, "suspicious": {"db_password": "not-set"}, "clean": {"log_level": "info"},
		} {
			Expect(k8s.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: teamC, Name: name},
				Data: data})).To(Succeed())
		}
		Expect(k8s.Create(ctx, linkedDeployment("reader", corev1.EnvFromSource{
			ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "leaky"}},
		}))).To(Succeed())

		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, configSecrets))).To(ContainElements(append(leakyAs(fleetv1alpha1.OutcomeFail,
				knownFormat, leakyFails),
				onConfigMap("suspicious", fleetv1alpha1.OutcomeWarn, suspiciousName,
					"a key is named like a credential: db_password"),
				onConfigMap("clean", fleetv1alpha1.OutcomePass, configSecretClean,
					"no value or key name looks like a credential"))))
		}).WithTimeout(collectTimeout).Should(Succeed())
		// The builder writes the reports after the results: the check below reads them once they hold leaky's fail.
		for _, key := range []client.ObjectKey{
			{Namespace: teamC, Name: reports.Name("", "ConfigMap", "leaky")},
			{Namespace: teamC, Name: reports.Name("apps", "Deployment", "reader")},
		} {
			By("waiting for the report " + key.Name + " to hold leaky's fail")
			Eventually(func(g Gomega) {
				_, view := reportsRead(g, key)
				g.Expect(view.Rows).To(ContainElement(reportsRow{Source: reports.Source, Policy: configSecrets,
					Rule: knownFormat, Result: clusterv1alpha1.ResultFail, Message: leakyFails,
					Properties: reportsProperties("ConfigMap/"+teamC+"/leaky", nil)}))
			}).WithTimeout(collectTimeout).Should(Succeed())
		}

		By("reading every Evidence, Result and Report as JSON")
		for _, resource := range []string{spokeServer.evidences, hubServer.evidences, "results.fleet.vexplain.bedag.ch",
			"resourcereports.cluster.vexplain.bedag.ch", "clusterresourcereports.cluster.vexplain.bedag.ch"} {
			out, err := utils.RunStdout(exec.Command("kubectl", "get", resource, "--all-namespaces", "-o", "json"))
			Expect(err).NotTo(HaveOccurred())
			Expect(holdsAPartOf(out, secret)).To(BeFalse(), "kubectl get %s holds a part of the credential", resource)
		}
	})

	It("holds a collector's findings open while it is out of reach, and settles them again once it is back", func() {
		ctx := context.Background()
		collector := "collectors.config.vexplain.bedag.ch/" + configSecrets
		// The Collector takes the install's grace and no setting again, also when the spec fails on the way.
		DeferCleanup(kubectl, "", "patch", collector, "--type=merge", "-p",
			`{"spec":{"graceSeconds":null,"settings":null}}`)

		By("giving config-secrets the least grace, 120 seconds, which its heartbeat on the hub then holds")
		out, err := kubectl("", "patch", collector, "--type=merge", "-p", `{"spec":{"graceSeconds":120}}`)
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			var beat fleetv1alpha1.CollectorHeartbeat
			g.Expect(k8s.Get(ctx, client.ObjectKey{Name: fleetv1alpha1.HeartbeatName(hubCluster, configSecrets)},
				&beat)).To(Succeed())
			g.Expect(beat.GraceSeconds).To(BeEquivalentTo(120))
		}).WithTimeout(collectTimeout).Should(Succeed())

		By("giving it a setting that it doesn't take, which stops its stream and the renewals of its heartbeat")
		out, err = kubectl("", "patch", collector, "--type=merge", "-p", `{"spec":{"settings":{"e2eUnknown":true}}}`)
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			var c configv1alpha1.Collector
			g.Expect(k8s.Get(ctx, client.ObjectKey{Name: configSecrets}, &c)).To(Succeed())
			ready := meta.FindStatusCondition(c.Status.Conditions, configv1alpha1.ConditionReady)
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(ready.Reason).To(Equal(configv1alpha1.ReasonSettingsInvalid))
		}).WithTimeout(collectTimeout).Should(Succeed())

		By("waiting for leaky's results to be held open once its records' heartbeat is stale")
		Eventually(func(g Gomega) {
			held := leakyAs(fleetv1alpha1.OutcomeWarn, knownFormat,
				"held open: "+knownFormat+" couldn't run: no fresh record of "+configSecretsType)
			for i := range held {
				v := held[i].(verdict)
				v.Properties = map[string]string{fleetv1alpha1.PropertyMissingEvidence: configSecretsType}
				held[i] = v
			}
			g.Expect(verdicts(resultsOf(g, configSecrets))).To(ContainElements(held...))
		}).WithTimeout(4 * time.Minute).Should(Succeed())

		By("taking the setting away again")
		out, err = kubectl("", "patch", collector, "--type=merge", "-p", `{"spec":{"settings":null}}`)
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, configSecrets))).To(ContainElements(leakyAs(fleetv1alpha1.OutcomeFail,
				knownFormat, leakyFails)))
		}).WithTimeout(collectTimeout).Should(Succeed())
	})
})

// notReady returns a line for each object of the files, given as kubectl's -f arguments, whose Ready condition isn't
// True, with the condition's reason and message.
func notReady(files []string) string {
	out, err := utils.RunStdout(exec.Command("kubectl", append([]string{"get", "-o", "json"}, files...)...))
	if err != nil {
		return err.Error()
	}
	var list struct {
		Items []struct {
			Kind     string
			Metadata struct{ Name string }
			Status   struct{ Conditions []metav1.Condition }
		}
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return err.Error()
	}
	var lines []string
	for _, o := range list.Items {
		switch ready := meta.FindStatusCondition(o.Status.Conditions, configv1alpha1.ConditionReady); {
		case ready == nil:
			lines = append(lines, o.Kind+" "+o.Metadata.Name+": no Ready condition")
		case ready.Status != metav1.ConditionTrue:
			lines = append(lines, o.Kind+" "+o.Metadata.Name+": "+ready.Reason+": "+ready.Message)
		}
	}
	return strings.Join(lines, "\n")
}

// linkedImage is the planted image linked, as the presence of its digest names it: a kind that the workloads collector
// introduces, which belongs to no cluster.
func linkedImage() fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{Group: ptr.To(evidence.KindImage.Group), Kind: evidence.KindImage.Kind,
		Name: linkedDigest}
}

// linkedDeployment returns the Deployment name in team-c, which runs the planted image linked by its digest, and takes
// its environment from envFrom.
func linkedDeployment(name string, envFrom ...corev1.EnvFromSource) *appsv1.Deployment {
	labels := map[string]string{"app": name}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: teamC, Name: name},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{
					Name: "main", Image: registry + "/linked@" + linkedDigest, Command: []string{"sleep", "86400"},
					EnvFrom: envFrom,
				}}},
			},
		},
	}
}

// hubRecordOf returns the data of the hub's record of evidenceType about subject from source, and from cluster; nil
// for what the hub produces.
func hubRecordOf(g Gomega, evidenceType string, subject fleetv1alpha1.ObjectRef, source string,
	cluster *string) []byte {
	var e fleetv1alpha1.HubEvidence
	g.Expect(k8s.Get(context.Background(), client.ObjectKey{
		Name: fleetv1alpha1.EvidenceName(evidenceType, subject, source, cluster)}, &e)).To(Succeed(),
		"the hub's record of %s from %s", evidenceType, source)
	data, err := records.Data(e.Data, e.BinaryData, string(ptr.Deref(e.DataContentEncoding, "")))
	g.Expect(err).NotTo(HaveOccurred())
	return data
}

// libxml2Of returns the IDs of the package libxml2 in the SBOM of image, by which a match of the hub's vulnerable
// packages of image names its package, and fails g while they hold none.
func libxml2Of(g Gomega, image fleetv1alpha1.ObjectRef) []string {
	var packages evidence.VulnerablePackages
	g.ExpectWithOffset(1, json.Unmarshal(hubRecordOf(g, evidence.TypeVulnerablePackages, image, vulnerabilities, nil),
		&packages)).To(Succeed())
	var libxml2 []string
	for _, m := range packages.Vulnerabilities {
		if m.PackageName == "libxml2" {
			libxml2 = append(libxml2, m.PackageID)
		}
	}
	g.ExpectWithOffset(1, libxml2).NotTo(BeEmpty(), "the image's vulnerable packages hold no match of libxml2")
	return libxml2
}

// deploymentInTeamC returns the Deployment name in team-c of the hub's own cluster, as a result names it.
func deploymentInTeamC(name string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{Cluster: ptr.To(hubCluster), Group: ptr.To("apps"), Kind: "Deployment",
		Namespace: ptr.To(teamC), Name: name}
}

// configMapInTeamC returns the ConfigMap name in team-c of the hub's own cluster, as a result names it.
func configMapInTeamC(name string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{Cluster: ptr.To(hubCluster), Kind: "ConfigMap", Namespace: ptr.To(teamC), Name: name}
}

// onConfigMap returns what a result of config-secrets says about the ConfigMap name in team-c, on the ConfigMap itself:
// no properties, since the use case's rules set none.
func onConfigMap(name string, outcome fleetv1alpha1.Outcome, rule, message string) verdict {
	return verdict{Subject: configMapInTeamC(name), Resource: configMapInTeamC(name), Outcome: outcome, Rule: rule,
		Message: message}
}

// leakyAs returns what the results of config-secrets say about the ConfigMap leaky, on each resource that its record
// names: the ConfigMap, and the Deployment reader, which reads it.
func leakyAs(outcome fleetv1alpha1.Outcome, rule, message string) []any {
	onReader := onConfigMap("leaky", outcome, rule, message)
	onReader.Resource = deploymentInTeamC("reader")
	return []any{onConfigMap("leaky", outcome, rule, message), onReader}
}

// credential returns a value in the format of an AWS access key ID, built at run time from random characters, as the
// config-secrets collector's tests build it, so that no credential-like text sits in the repository: AKIA and 16
// distinct characters of A to Z and 2 to 7, in an order that crypto/rand shuffles. They are distinct, so that the
// value's entropy is above the threshold of gitleaks' rule whatever the draw.
func credential() string {
	alphabet := []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
	for i := len(alphabet) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		Expect(err).NotTo(HaveOccurred())
		alphabet[i], alphabet[j.Int64()] = alphabet[j.Int64()], alphabet[i]
	}
	return "AKIA" + string(alphabet[:16])
}

// holdsAPartOf says whether text holds value, a part of it of 8 characters or more, its SHA-256 in hex, or its base64,
// as the config-secrets collector's tests check. It never prints the value.
func holdsAPartOf(text, value string) bool {
	sum := sha256.Sum256([]byte(value))
	parts := []string{hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString([]byte(value))}
	for i := 0; i+8 <= len(value); i++ {
		parts = append(parts, value[i:i+8])
	}
	return slices.ContainsFunc(parts, func(part string) bool { return strings.Contains(text, part) })
}
