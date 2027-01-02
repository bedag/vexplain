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
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1beta1 "github.com/bedag/vexplain/api/cluster/v1beta1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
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
	// The label that the suite's Deployments select their pods by, and the vulnerability its findings are about.
	labelApp = "app"
	// sleep is the program that keeps a container of the planted image running.
	sleep            = "sleep"
	exploitedCVE     = "CVE-2026-1111"
	exploitedPackage = "pkg:deb/debian/openssl@3.0.13"
	// The use case of the config-secrets collector, which ships beside it: its playbook, named as the collector, the
	// rules that settle a ConfigMap, and the type that they read.
	configSecretsUseCase = "collectors/config-secrets/use-case"
	knownFormat          = "config-secret-known-format"
	suspiciousName       = "config-secret-suspicious-name"
	configSecretClean    = "config-secret-clean"
	// The playbook of what needs action, over the suite's own findings, and the sample Rules that it lists.
	needsAction       = "e2e-needs-action"
	knownExploited    = "known-exploited"
	urgencyNotExposed = "urgency-not-exposed"
	urgencyRated      = "urgency"
	configSecretsType = "ch.bedag.vexplain.config-secrets.v1"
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
		// The last spec also reads the results of what needs action: the playbook goes first, then its Rules and records.
		DeferCleanup(standInGone, e2eSource, hubCluster)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", hubServer.evidences, "-l",
			fleetv1beta1.LabelSource+"="+e2eSource)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", spokeServer.evidences, "-l",
			clusterv1beta1.LabelSource+"="+e2eSource)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "-f", sampleRules)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "playbooks.config.vexplain.bedag.ch", needsAction)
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
		builtInCollectorsReady(context.Background())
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

	// A team's namespace holds the pull secrets of its images, and no other part of vexplain needs them.
	It("lets the scanner alone read a team's Secret", func(ctx SpecContext) {
		const pullSecret = "pull-secret"
		scannerAccount := types.NamespacedName{Namespace: hubNamespace, Name: "vexplain-collector-" + scanner}
		Expect(may(ctx, scannerAccount, "get", "secrets", teamC, pullSecret)).To(BeTrue())
		Expect(may(ctx, scannerAccount, "list", "secrets", teamC, "")).To(BeFalse())

		manager := types.NamespacedName{Namespace: hubNamespace, Name: hubManager}
		for _, account := range []types.NamespacedName{manager, {Namespace: spokeNamespace, Name: spokeManager},
			{Namespace: triageNamespace, Name: mcpName}, {Namespace: triageNamespace, Name: agentName}} {
			Expect(may(ctx, account, "get", "secrets", teamC, pullSecret)).To(BeFalse(), account.String())
			Expect(may(ctx, account, "list", "secrets", teamC, "")).To(BeFalse(), account.String())
		}

		By("asking for the model's key, which vexplain-agent alone needs")
		Expect(may(ctx, manager, "get", "secrets", triageNamespace, "e2e-model-key")).To(BeFalse())

		By("finding every Collector Ready with what the install binds")
		builtInCollectorsReady(ctx)
	}, SpecTimeout(collectTimeout))

	// The samples read only what the built-in collectors make, so on a plain install each one turns Ready.
	It("turns every sample rule and playbook Ready", func() {
		samples := []string{"config/samples/config_v1beta1_rule.yaml", "config/samples/config_v1beta1_playbook.yaml"}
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
		Expect(k8s.Create(ctx, &configv1beta1.Rule{ObjectMeta: metav1.ObjectMeta{Name: collectedAffected},
			Spec: ruleSpec(nil, "true", configv1beta1.RuleOutcomeFail, "'the image holds ' + finding.packageID")})).
			To(Succeed())
		Expect(k8s.Create(ctx, &configv1beta1.Playbook{
			ObjectMeta: metav1.ObjectMeta{Name: collectedCVEs},
			Spec: configv1beta1.PlaybookSpec{
				Subject: groupKind(evidence.KindImage.Group, evidence.KindImage.Kind),
				Report:  []configv1beta1.GroupKind{groupKind("apps", "Deployment")},
				Findings: &configv1beta1.PlaybookFindings{
					Type: evidence.TypeVulnerablePackages, Each: reportsEach, Key: []string{reportsVulnerabilityID, reportsPackageID},
				},
				Rules: entries(collectedAffected),
			},
		})).To(Succeed())

		By("watching the Secrets of the scan Jobs, and deleting the SBOM of an earlier spec, so that the image is scanned")
		scanSecrets := func() *metav1.PartialObjectMetadataList {
			list := &metav1.PartialObjectMetadataList{}
			list.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("SecretList"))
			return list
		}
		ofTheScanner := []client.ListOption{client.InNamespace(hubNamespace),
			client.MatchingLabels{"vexplain.bedag.ch/scanner": scanner}}
		secrets, err := k8s.Watch(ctx, scanSecrets(), ofTheScanner...)
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(secrets.Stop)
		out, err := kubectl("", "delete", "--ignore-not-found", hubServer.evidences,
			fleetv1beta1.EvidenceName(evidence.TypeSBOM, linkedImage(), scanner, nil))
		Expect(err).NotTo(HaveOccurred(), out)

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

		// The scanner may not delete a Secret: Kubernetes does, once the scanner has deleted the Job that owns it.
		By("finding that a scan Job had its login in a Secret, and that none is left")
		Eventually(secrets.ResultChan()).Should(Receive(HaveField("Type", watch.Added)))
		Eventually(func(g Gomega) {
			left := scanSecrets()
			g.Expect(k8s.List(ctx, left, ofTheScanner...)).To(Succeed())
			g.Expect(left.Items).To(BeEmpty())
		}).WithTimeout(collectTimeout).Should(Succeed())

		By("waiting for the Deployment's fail by " + collectedAffected + " on a vulnerability of libxml2")
		var failed []verdict
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, collectedCVEs))).To(ContainElement(And(
				HaveField("Subject", image), HaveField("Resource", deploymentInTeamC("linked")),
				HaveField("Outcome", fleetv1beta1.OutcomeFail), HaveField("Rule", collectedAffected),
				HaveField("Finding", HaveKeyWithValue(reportsPackageID, BeElementOf(libxml2))),
			), &failed))
		}).WithTimeout(collectTimeout).Should(Succeed())
		fail := failed[0]
		Expect(fail.Message).To(Equal("the image holds " + fail.Finding[reportsPackageID]))

		By("waiting for the Deployment's report to hold that result")
		Eventually(func(g Gomega) {
			_, view := reportsRead(g, client.ObjectKey{Namespace: teamC, Name: reports.Name("apps", "Deployment", "linked")})
			g.Expect(view.Rows).To(ContainElement(reportsRow{Source: reports.Source, Policy: collectedCVEs,
				Rule: collectedAffected, Result: clusterv1beta1.ResultFail, Message: fail.Message,
				Properties: reportsProperties("Image.vexplain.bedag.ch/"+linkedDigest, fail.Finding)}))
		}).WithTimeout(collectTimeout).Should(Succeed())
	})

	It("keeps the results of a CronJob between its runs", func() {
		ctx := context.Background()
		const (
			cronJobAffected = "cronjob-affected"
			cronJobCVEs     = "cronjob-cves"
			nightly         = "nightly"
			manualJob       = "nightly-now"
		)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "rules.config.vexplain.bedag.ch", cronJobAffected)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "playbooks.config.vexplain.bedag.ch", cronJobCVEs)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "cronjobs.batch", nightly, "-n", teamC)
		Expect(k8s.Create(ctx, &configv1beta1.Rule{ObjectMeta: metav1.ObjectMeta{Name: cronJobAffected},
			Spec: ruleSpec(nil, "true", configv1beta1.RuleOutcomeFail, "'the image holds ' + finding.packageID")})).
			To(Succeed())
		Expect(k8s.Create(ctx, &configv1beta1.Playbook{
			ObjectMeta: metav1.ObjectMeta{Name: cronJobCVEs},
			Spec: configv1beta1.PlaybookSpec{
				Subject: groupKind(evidence.KindImage.Group, evidence.KindImage.Kind),
				Report:  []configv1beta1.GroupKind{groupKind("batch", "CronJob")},
				Findings: &configv1beta1.PlaybookFindings{
					Type: evidence.TypeVulnerablePackages, Each: reportsEach, Key: []string{reportsVulnerabilityID, reportsPackageID},
				},
				Rules: entries(cronJobAffected),
			},
		})).To(Succeed())

		By("running a Job of the suspended CronJob nightly, which goes with its pod as soon as it ends")
		Expect(k8s.Create(ctx, &batchv1.CronJob{
			ObjectMeta: metav1.ObjectMeta{Namespace: teamC, Name: nightly},
			Spec: batchv1.CronJobSpec{
				Schedule: "0 0 1 1 *", Suspend: ptr.To(true),
				JobTemplate: batchv1.JobTemplateSpec{Spec: batchv1.JobSpec{
					TTLSecondsAfterFinished: ptr.To[int32](0),
					Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
						RestartPolicy: corev1.RestartPolicyNever,
						Containers: []corev1.Container{{
							Name: nightly, Image: registry + "/linked@" + linkedDigest, Command: []string{sleep, "10"},
						}},
					}},
				}},
			},
		})).To(Succeed())
		out, err := kubectl("", "create", "job", "--from=cronjob/"+nightly, manualJob, "-n", teamC)
		Expect(err).NotTo(HaveOccurred(), out)

		By("waiting for the CronJob's fail by " + cronJobAffected + ", and its report")
		cronJob := fleetv1beta1.ObjectRef{Cluster: ptr.To(hubCluster), Group: ptr.To("batch"), Kind: "CronJob",
			Namespace: ptr.To(teamC), Name: nightly}
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, cronJobCVEs))).To(ContainElement(And(HaveField("Resource", cronJob),
				HaveField("Outcome", fleetv1beta1.OutcomeFail), HaveField("Rule", cronJobAffected))))
		}).WithTimeout(collectTimeout).Should(Succeed())
		// The report is written once the results have been unchanged for some seconds, so they are all there then.
		Eventually(func(g Gomega) {
			_, view := reportsRead(g, client.ObjectKey{Namespace: teamC, Name: reports.Name("batch", "CronJob", nightly)})
			g.Expect(view.Rows).To(ContainElement(And(HaveField("Policy", cronJobCVEs), HaveField("Rule", cronJobAffected),
				HaveField("Result", clusterv1beta1.ResultFail))))
		}).WithTimeout(collectTimeout).Should(Succeed())
		resultTimes := func(g Gomega) map[string]time.Time {
			times := map[string]time.Time{}
			for _, r := range resultsOf(g, cronJobCVEs) {
				times[r.Name] = r.Time.Time
			}
			return times
		}
		noted := resultTimes(Default)
		Expect(noted).NotTo(BeEmpty())

		By("waiting for the Job and its pod to be gone")
		Eventually(func(g Gomega) {
			err := k8s.Get(ctx, client.ObjectKey{Namespace: teamC, Name: manualJob}, &batchv1.Job{})
			g.Expect(apierrors.IsNotFound(err)).To(BeTrue(), "the Job is still there: %v", err)
			var pods corev1.PodList
			g.Expect(k8s.List(ctx, &pods, client.InNamespace(teamC), client.MatchingLabels{"job-name": manualJob})).
				To(Succeed())
			g.Expect(pods.Items).To(BeEmpty())
		}).Should(Succeed())

		By("deleting the pod of the collector workloads, and waiting for the stream of its new one")
		inWorkloads := []client.ListOption{client.InNamespace(spokeNamespace),
			client.MatchingLabels{configcontroller.CollectorLabel: workloads}}
		var old corev1.PodList
		Expect(k8s.List(ctx, &old, inWorkloads...)).To(Succeed())
		Expect(old.Items).To(HaveLen(1))
		// kubectl delete returns once the pod is gone.
		out, err = kubectl("", "delete", "pod", old.Items[0].Name, "-n", spokeNamespace)
		Expect(err).NotTo(HaveOccurred(), out)
		var started metav1.Time
		Eventually(func(g Gomega) {
			var pods corev1.PodList
			g.Expect(k8s.List(ctx, &pods, inWorkloads...)).To(Succeed())
			g.Expect(pods.Items).To(HaveLen(1))
			g.Expect(pods.Items[0].UID).NotTo(Equal(old.Items[0].UID))
			g.Expect(pods.Items[0].Status.Conditions).To(ContainElement(And(
				HaveField("Type", corev1.PodReady), HaveField("Status", corev1.ConditionTrue))))
			started = pods.Items[0].CreationTimestamp
		}).WithTimeout(collectTimeout).Should(Succeed())
		// A stream that became Live after the new pod's creation, and was renewed since, is the new pod's: it has sent
		// all its records, and vexplain has deleted what it left out.
		Eventually(func(g Gomega) {
			var beat fleetv1alpha1.CollectorHeartbeat
			g.Expect(k8s.Get(ctx, client.ObjectKey{Name: fleetv1alpha1.HeartbeatName(hubCluster, workloads)}, &beat)).
				To(Succeed())
			g.Expect(beat.Streams).To(HaveLen(1))
			stream := beat.Streams[0]
			g.Expect(stream.State).To(Equal(configv1beta1.CollectorStreamLive))
			g.Expect(stream.Since.Before(&started)).To(BeFalse(), "Live since %s, before the new pod", stream.Since)
			g.Expect(stream.RenewTime.Before(&started)).To(BeFalse(), "renewed at %s, before the new pod", stream.RenewTime)
		}).WithTimeout(collectTimeout).Should(Succeed())

		By("finding the same results for 60 seconds, and the CronJob's exposure")
		Consistently(func(g Gomega) {
			g.Expect(resultTimes(g)).To(Equal(noted))
			hubRecordOf(g, evidence.TypeExposure, cronJob, "network-reach", ptr.To(hubCluster))
		}).WithTimeout(time.Minute).WithPolling(5 * time.Second).Should(Succeed())
	})

	It("counts for each evidence type how many subjects are current", func() {
		Eventually(func(g Gomega) {
			out, err := kubectl("", "get", "evidencerows", "-o", "json")
			g.Expect(err).NotTo(HaveOccurred(), out)
			var rows fleetv1beta1.EvidenceRowList
			g.Expect(json.Unmarshal([]byte(out), &rows)).To(Succeed())
			current := map[string]int32{}
			for _, row := range rows.Items {
				if row.Summary != nil {
					current[row.Name] = ptr.Deref(row.Summary.Current, 0)
				}
			}
			g.Expect(current).To(HaveKeyWithValue(evidence.TypePresence, BeNumerically(">=", 1)), out)
			g.Expect(current).To(HaveKeyWithValue(evidence.TypeSBOM, BeNumerically(">=", 1)), out)
		}).WithTimeout(collectTimeout).Should(Succeed())
	})

	It("starts the row of the suite's image with the reference that its pod is written with", func() {
		Eventually(func(g Gomega) {
			out, err := kubectl("", "get", "evidencerows", "--field-selector",
				"type="+evidence.TypeSBOM+",each=packages,subject.name="+linkedDigest, "-o", "json")
			g.Expect(err).NotTo(HaveOccurred(), out)
			var rows fleetv1beta1.EvidenceRowList
			g.Expect(json.Unmarshal([]byte(out), &rows)).To(Succeed())
			g.Expect(rows.Items).NotTo(BeEmpty())
			g.Expect(rows.Items[0].SubjectName).To(HaveValue(HavePrefix(registry + "/linked")))
		}).WithTimeout(collectTimeout).Should(Succeed())
	})

	It("stores an SBOM above 64 KiB gzipped, and kubectl shows its encoding", func() {
		name := fleetv1beta1.EvidenceName(evidence.TypeSBOM, linkedImage(), scanner, nil)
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
			g.Expect(verdicts(resultsOf(g, configSecrets))).To(ContainElements(append(leakyAs(fleetv1beta1.OutcomeFail,
				knownFormat, leakyFails),
				onConfigMap("suspicious", fleetv1beta1.OutcomeWarn, suspiciousName,
					"a key is named like a credential: db_password"),
				onConfigMap("clean", fleetv1beta1.OutcomePass, configSecretClean,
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
					Rule: knownFormat, Result: clusterv1beta1.ResultFail, Message: leakyFails,
					Properties: reportsProperties("ConfigMap/"+teamC+"/leaky", ratedBy("Immediate", knownFormat))}))
			}).WithTimeout(collectTimeout).Should(Succeed())
		}

		By("listing what needs action: leaky on both its resources, and nothing else of the use case")
		Expect(listed(Default, configSecrets, "Immediate")).To(ConsistOf("leaky", "reader"))
		Expect(listed(Default, configSecrets, "OutOfCycle")).To(BeEmpty())

		By("reading every Evidence, Result and Report as JSON")
		for _, resource := range []string{spokeServer.evidences, hubServer.evidences, "results.fleet.vexplain.bedag.ch",
			"resourcereports.cluster.vexplain.bedag.ch", "clusterresourcereports.cluster.vexplain.bedag.ch"} {
			out, err := utils.RunStdout(exec.Command("kubectl", "get", resource, "--all-namespaces", "-o", "json"))
			Expect(err).NotTo(HaveOccurred())
			Expect(holdsAPartOf(out, secret)).To(BeFalse(), "kubectl get %s holds a part of the credential", resource)
		}
	})

	It("lists an exploited vulnerability where something outside reaches the workload first", func() {
		ctx := context.Background()
		By("giving linked a Service with a node port, and leaving reader without one")
		Expect(k8s.Create(ctx, &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: teamC, Name: "linked"},
			Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeNodePort, Selector: map[string]string{labelApp: "linked"},
				Ports: []corev1.ServicePort{{Port: 80}}}})).To(Succeed())

		By("playing a collector that finds an exploited vulnerability in an image that both run")
		standIn(e2eSource, hubCluster, configv1beta1.CollectorCapabilities{
			Kinds:    []configv1beta1.IntroducedKind{reportsImageKind},
			Produces: []configv1beta1.ProducedType{declaring(findingsType, groupKind("vexplain.bedag.ch", "Image"))}})
		found := record(findingsType, image, map[string]any{vulnerabilities: []any{map[string]any{
			reportsVulnerabilityID: exploitedCVE, reportsPackageID: exploitedPackage, "knownExploited": true,
			"cvss": []any{map[string]any{"version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		}}}, deploymentInTeamC("linked"), deploymentInTeamC("reader"))
		found.CoveragePercent = ptr.To[int32](100)
		Expect(k8s.Create(ctx, inSpoke(found))).To(Succeed())

		By("judging it with the sample's rules")
		out, err := kubectl("", "apply", "-f", sampleRules)
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(k8s.Create(ctx, &configv1beta1.Playbook{ObjectMeta: metav1.ObjectMeta{Name: needsAction},
			Spec: configv1beta1.PlaybookSpec{
				Subject: groupKind("vexplain.bedag.ch", "Image"),
				Report:  []configv1beta1.GroupKind{groupKind("apps", "Deployment")},
				Findings: &configv1beta1.PlaybookFindings{Type: findingsType, Each: "vulnerabilities",
					Key: []string{"vulnerabilityID", "packageID"}},
				Rules: entries(knownExploited, urgencyNotExposed, urgencyRated),
			}})).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(listed(g, needsAction, "Immediate")).To(ConsistOf("linked"))
			g.Expect(listed(g, needsAction, "OutOfCycle")).To(ConsistOf("reader"))
			g.Expect(verdicts(resultsOf(g, needsAction))).To(ContainElements(
				And(HaveField("Resource", deploymentInTeamC("linked")), HaveField("Rule", knownExploited),
					HaveField("Properties", Equal(ratedBy("Immediate", urgencyRated)))),
				And(HaveField("Resource", deploymentInTeamC("reader")), HaveField("Rule", knownExploited),
					HaveField("Properties", Equal(ratedBy("OutOfCycle", urgencyNotExposed))))))
		}).WithTimeout(collectTimeout).Should(Succeed())

		By("finding the hub's metrics as the selector and the hub's Results say")
		Eventually(func(g Gomega) {
			families := scrape(g, hubNamespace, hubManager+"-metrics-service", 8443)
			needing := needingActionTold(families, hubCluster)
			g.Expect(needing).To(HaveKeyWithValue(needsAction+"/Immediate", float64(len(listed(g, needsAction, "Immediate")))))
			g.Expect(needing).To(HaveKeyWithValue(needsAction+"/OutOfCycle",
				float64(len(listed(g, needsAction, "OutOfCycle")))))

			var held fleetv1beta1.ResultList
			g.Expect(k8s.List(ctx, &held, client.MatchingLabels{fleetv1beta1.LabelCluster: hubCluster})).To(Succeed())
			counted := map[string]float64{}
			for _, r := range held.Items {
				counted[string(r.Outcome)]++
			}
			told, _ := resultsTold(families, hubCluster)
			for outcome, n := range counted {
				g.Expect(told).To(HaveKeyWithValue(outcome, n), "the results told as %s", outcome)
			}
		}).WithTimeout(collectTimeout).WithPolling(5 * time.Second).Should(Succeed())
	})

	It("holds a collector's findings open while it is out of reach, and settles them again once it is back", func() {
		ctx := context.Background()
		away := []string{configSecrets, "network-reach"}
		patch := func(collector, spec string) {
			out, err := kubectl("", "patch", "collectors.config.vexplain.bedag.ch/"+collector, "--type=merge", "-p",
				`{"spec":`+spec+`}`)
			ExpectWithOffset(1, err).NotTo(HaveOccurred(), out)
		}
		// The Collectors take the install's grace and no setting again, also when the spec fails on the way.
		for _, c := range away {
			DeferCleanup(patch, c, `{"graceSeconds":null,"settings":null}`)
		}

		By("giving both the least grace, 120 seconds, which their heartbeats on the hub then hold")
		for _, c := range away {
			patch(c, `{"graceSeconds":120}`)
			Eventually(func(g Gomega) {
				var beat fleetv1alpha1.CollectorHeartbeat
				g.Expect(k8s.Get(ctx, client.ObjectKey{Name: fleetv1alpha1.HeartbeatName(hubCluster, c)}, &beat)).To(Succeed())
				g.Expect(beat.GraceSeconds).To(BeEquivalentTo(120))
			}).WithTimeout(collectTimeout).Should(Succeed())
		}

		By("giving them a setting that they don't take, which stops their streams and the renewals of their heartbeats")
		for _, c := range away {
			patch(c, `{"settings":{"e2eUnknown":true}}`)
			Eventually(func(g Gomega) {
				var collector configv1beta1.Collector
				g.Expect(k8s.Get(ctx, client.ObjectKey{Name: c}, &collector)).To(Succeed())
				ready := meta.FindStatusCondition(collector.Status.Conditions, configv1beta1.ConditionReady)
				g.Expect(ready).NotTo(BeNil())
				g.Expect(ready.Status).To(Equal(metav1.ConditionFalse))
				g.Expect(ready.Reason).To(Equal(configv1beta1.ReasonSettingsInvalid))
			}).WithTimeout(collectTimeout).Should(Succeed())
		}

		By("waiting for leaky's results to be held open once its records' heartbeat is stale")
		Eventually(func(g Gomega) {
			held := leakyAs(fleetv1beta1.OutcomeWarn, knownFormat,
				"held open: "+knownFormat+" couldn't run: no fresh record of "+configSecretsType)
			for i := range held {
				v := held[i].(verdict)
				v.Properties = map[string]string{fleetv1beta1.PropertyMissingEvidence: configSecretsType}
				held[i] = v
			}
			g.Expect(verdicts(resultsOf(g, configSecrets))).To(ContainElements(held...))
			// Nobody knows whether reader is reached, so it counts as reached, and both results say that it is assumed.
			assumed := ratedBy("Immediate", urgencyRated)
			assumed[fleetv1beta1.PropertyUrgencyMissingEvidence] = evidence.TypeExposure
			g.Expect(listed(g, needsAction, "Immediate")).To(ConsistOf("linked", "reader"))
			g.Expect(verdicts(resultsOf(g, needsAction))).To(ContainElements(
				And(HaveField("Resource", deploymentInTeamC("linked")), HaveField("Properties", Equal(assumed))),
				And(HaveField("Resource", deploymentInTeamC("reader")), HaveField("Properties", Equal(assumed)))))
		}).WithTimeout(4 * time.Minute).Should(Succeed())

		By("taking the settings away again")
		for _, c := range away {
			patch(c, `{"settings":null}`)
		}
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, configSecrets))).To(ContainElements(leakyAs(fleetv1beta1.OutcomeFail,
				knownFormat, leakyFails)))
			g.Expect(listed(g, needsAction, "Immediate")).To(ConsistOf("linked"))
			g.Expect(listed(g, needsAction, "OutOfCycle")).To(ConsistOf("reader"))
		}).WithTimeout(collectTimeout).Should(Succeed())
	})
})

// builtInCollectorsReady waits until each of the built-in Collectors is Ready.
func builtInCollectorsReady(ctx context.Context) {
	for _, c := range builtInCollectors {
		Eventually(func(g Gomega) {
			var collector configv1beta1.Collector
			g.Expect(k8s.Get(ctx, client.ObjectKey{Name: c}, &collector)).To(Succeed())
			ready := meta.FindStatusCondition(collector.Status.Conditions, configv1beta1.ConditionReady)
			g.Expect(ready).NotTo(BeNil(), "the Collector %s has no Ready condition", c)
			g.Expect(ready.Status).To(Equal(metav1.ConditionTrue), "the Collector %s: %s: %s", c, ready.Reason,
				ready.Message)
		}).WithContext(ctx).WithTimeout(collectTimeout).Should(Succeed())
	}
}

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
		switch ready := meta.FindStatusCondition(o.Status.Conditions, configv1beta1.ConditionReady); {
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
func linkedImage() fleetv1beta1.ObjectRef {
	return fleetv1beta1.ObjectRef{Group: ptr.To(evidence.KindImage.Group), Kind: evidence.KindImage.Kind,
		Name: linkedDigest}
}

// linkedDeployment returns the Deployment name in team-c, which runs the planted image linked by its digest, and takes
// its environment from envFrom.
func linkedDeployment(name string, envFrom ...corev1.EnvFromSource) *appsv1.Deployment {
	labels := map[string]string{labelApp: name}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: teamC, Name: name},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{
					Name: "main", Image: registry + "/linked@" + linkedDigest, Command: []string{sleep, "86400"},
					EnvFrom: envFrom,
				}}},
			},
		},
	}
}

// hubRecordOf returns the data of the hub's record of evidenceType about subject from source, and from cluster; nil
// for what the hub produces.
func hubRecordOf(g Gomega, evidenceType string, subject fleetv1beta1.ObjectRef, source string,
	cluster *string) []byte {
	var e fleetv1beta1.HubEvidence
	g.Expect(k8s.Get(context.Background(), client.ObjectKey{
		Name: fleetv1beta1.EvidenceName(evidenceType, subject, source, cluster)}, &e)).To(Succeed(),
		"the hub's record of %s from %s", evidenceType, source)
	data, err := records.Data(e.Data, e.BinaryData, string(ptr.Deref(e.DataContentEncoding, "")))
	g.Expect(err).NotTo(HaveOccurred())
	return data
}

// libxml2Of returns the IDs of the package libxml2 in the SBOM of image, by which a match of the hub's vulnerable
// packages of image names its package, and fails g while they hold none.
func libxml2Of(g Gomega, image fleetv1beta1.ObjectRef) []string {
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
func deploymentInTeamC(name string) fleetv1beta1.ObjectRef {
	return fleetv1beta1.ObjectRef{Cluster: ptr.To(hubCluster), Group: ptr.To("apps"), Kind: "Deployment",
		Namespace: ptr.To(teamC), Name: name}
}

// configMapInTeamC returns the ConfigMap name in team-c of the hub's own cluster, as a result names it.
func configMapInTeamC(name string) fleetv1beta1.ObjectRef {
	return fleetv1beta1.ObjectRef{Cluster: ptr.To(hubCluster), Kind: "ConfigMap", Namespace: ptr.To(teamC), Name: name}
}

// listed returns the names of the resources whose results of the playbook need action at the urgency, by the label
// alone.
func listed(g Gomega, playbook, urgency string) []string {
	var list fleetv1beta1.ResultList
	g.ExpectWithOffset(1, k8s.List(context.Background(), &list, client.MatchingLabels{
		fleetv1beta1.LabelPlaybook: playbook, fleetv1beta1.LabelNeedsAction: urgency})).To(Succeed())
	names := make([]string, len(list.Items))
	for i, r := range list.Items {
		names[i] = r.Resource.Name
	}
	return names
}

// ratedBy are the properties of a result that needs action at the urgency that the rule gave.
func ratedBy(urgency, rule string) map[string]string {
	return map[string]string{fleetv1beta1.PropertyUrgency: urgency, fleetv1beta1.PropertyUrgencyRule: rule}
}

// onConfigMap returns what a result of config-secrets says about the ConfigMap name in team-c, on the ConfigMap itself:
// no properties, but for how soon to act where the rule that settles it says so.
func onConfigMap(name string, outcome fleetv1beta1.Outcome, rule, message string) verdict {
	v := verdict{Subject: configMapInTeamC(name), Resource: configMapInTeamC(name), Outcome: outcome, Rule: rule,
		Message: message}
	if rule == knownFormat && outcome == fleetv1beta1.OutcomeFail {
		v.Properties = ratedBy("Immediate", knownFormat)
	}
	return v
}

// leakyAs returns what the results of config-secrets say about the ConfigMap leaky, on each resource that its record
// names: the ConfigMap, and the Deployment reader, which reads it.
func leakyAs(outcome fleetv1beta1.Outcome, rule, message string) []any {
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
