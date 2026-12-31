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
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"
	dto "github.com/prometheus/client_model/go"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/controller/hub/copier"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/remote"
	"github.com/bedag/vexplain/internal/remote/owntoken"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/test/internal/localcluster"
	"github.com/bedag/vexplain/test/utils"
)

// What the specs of remote spokes create and look for.
const (
	spokes = "spokes.config.vexplain.bedag.ch"
	// remoteCredentials is the admin's Secret of cluster-b on the hub, which its Spoke names.
	remoteCredentials = remoteCluster + "-credentials"
	// remoteTeam holds the Deployment shop on cluster-b, where deployment puts it, and hubTeam a ConfigMap on the hub's
	// own cluster: both are in the collectors' scope, and no other spec uses either on its cluster.
	remoteTeam = "team-a"
	hubTeam    = "team-h"
	// The playbooks of the specs, and their Rules: the CVEs of the images that run, whose fails the reports show; the
	// workloads that run an image, as its findings, so that its own result rests on the records of each cluster that
	// runs it; and the ConfigMaps of the clusters labelled env=hub.
	remoteCVEs     = "e2e-remote-cves"
	remoteAffected = "e2e-remote-affected"
	remoteRunning  = "e2e-remote-running"
	remoteJudged   = "e2e-remote-judged"
	remoteMatched  = "e2e-remote-matched"
	// remoteConfigMap is the ConfigMap that the spec of matching writes on each cluster.
	remoteConfigMap = "e2e-remote"
	// remoteType is the type of the record that a spec writes on cluster-b, which no playbook reads.
	remoteType = "example.remote.v1alpha1"
	// setStarted is the line that the hub's manager logs when it starts the set of a Spoke's cluster.
	setStarted = "Started the workers of the Spoke's cluster"
)

// The remote kind cluster and its kubeconfig, which make test-e2e sets up besides the hub's.
var (
	remoteKindCluster = os.Getenv("KIND_REMOTE_CLUSTER")
	remoteKubeconfig  = os.Getenv("E2E_REMOTE_KUBECONFIG")
)

// spokeCheckout is a checkout of an earlier version, whose spoke's part joinClusterB installs on cluster-b; empty for
// this checkout's.
var spokeCheckout = os.Getenv("E2E_SPOKE_CHECKOUT")

// earlierVersion is the version that the collectors of spokeCheckout are built with, and report.
const earlierVersion = "earlier"

// spokeImages are the variables of loadedImages whose images a spoke runs, each with the target of make that builds it.
var spokeImages = map[string]string{
	"IMG":                "docker-build-manager",
	"APISERVER_IMG":      "docker-build-apiserver",
	"WORKLOADS_IMG":      "docker-build-workloads",
	"NETWORK_REACH_IMG":  "docker-build-network-reach",
	"CONFIG_SECRETS_IMG": "docker-build-config-secrets",
}

// remoteShop is the Deployment shop in team-a on cluster-b, as a result names it.
var remoteShop = func() fleetv1alpha1.ObjectRef {
	d := deployment(shop)
	d.Cluster = ptr.To(remoteCluster)
	return d
}()

// The hub's own cluster is a Spoke that the install declares, and a remote cluster one that an admin adds, as
// docs/remote-spokes.md has it: the remote cluster runs config/spoke, and the hub reaches its kube-apiserver at its
// node's name on kind's Docker network. Its specs run in the order written, on what the ones before them left: the
// Deployment that the second starts runs until the end, and the last deletes the Spoke. With E2E_SPOKE_CHECKOUT,
// cluster-b runs an earlier version until the last but one upgrades it.
var _ = Describe("Phase 6: remote spokes", Label("remote"), Ordered, func() {
	var (
		// clusterB talks to the remote cluster, which localcluster.ConnectTo has checked; nil until it has.
		clusterB client.WithWatch
		// adminExpiry is when the admin's token of cluster-b expires, as the Spoke said once it was Ready, and
		// firstStart when the hub started cluster-b's set then.
		adminExpiry, firstStart time.Time
	)

	BeforeAll(func() {
		ctx := context.Background()
		clusterB = connectClusterB()
		joinClusterB()
		adminExpiry = getSpoke(Default, remoteCluster).Status.TokenExpirationTime.Time
		Eventually(func(g Gomega) {
			firstStart = lastSetStart(g, remoteCluster)
			g.Expect(firstStart).NotTo(BeZero(), "the hub's manager logged no start of cluster-b's set")
		}).Should(Succeed())

		By("labelling " + hubTeam + " on the hub's own cluster for the collectors")
		DeferCleanup(kubectl, "", "delete", "namespace", hubTeam, "--ignore-not-found", "--wait=false")
		Expect(k8s.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: hubTeam,
			Labels: map[string]string{collectLabel: labelOn}}})).To(Succeed())

		By("creating the Rules and the playbooks of the images that run")
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "rules.config.vexplain.bedag.ch", remoteAffected,
			remoteJudged)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "playbooks.config.vexplain.bedag.ch", remoteCVEs,
			remoteRunning)
		for name, spec := range map[string]configv1alpha1.RuleSpec{
			remoteAffected: ruleSpec(nil, "true", configv1alpha1.RuleOutcomeFail, "'the image holds ' + finding.packageID"),
			remoteJudged:   ruleSpec(nil, "true", configv1alpha1.RuleOutcomePass, "'judged'"),
		} {
			Expect(k8s.Create(ctx, &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: spec})).
				To(Succeed())
		}
		images := groupKind(evidence.KindImage.Group, evidence.KindImage.Kind)
		deployments := []configv1alpha1.GroupKind{groupKind("apps", "Deployment")}
		for _, pb := range []*configv1alpha1.Playbook{{
			ObjectMeta: metav1.ObjectMeta{Name: remoteCVEs},
			Spec: configv1alpha1.PlaybookSpec{Subject: images, Report: deployments,
				Findings: &configv1alpha1.PlaybookFindings{Type: evidence.TypeVulnerablePackages, Each: reportsEach,
					Key: []string{reportsVulnerabilityID, reportsPackageID}},
				Rules: entries(remoteAffected)},
		}, {
			// A workload is a finding by its UID. The workloads collector states no coverage of an image's workloads, so
			// the playbook asks for none.
			ObjectMeta: metav1.ObjectMeta{Name: remoteRunning},
			Spec: configv1alpha1.PlaybookSpec{Subject: images, Report: deployments,
				Findings: &configv1alpha1.PlaybookFindings{Type: evidence.TypePresence, Each: "workloads",
					Key: []string{"uid"}, MinCoveragePercent: ptr.To[int32](0)},
				Rules: entries(remoteJudged)},
		}} {
			Expect(k8s.Create(ctx, pb)).To(Succeed())
		}
		for _, name := range []string{remoteCVEs, remoteRunning} {
			out, err := kubectl("", "wait", "--for=condition=Ready", "playbook/"+name, "--timeout=120s")
			Expect(err).NotTo(HaveOccurred(), out)
		}
	})

	AfterAll(func() { leaveClusterB(clusterB, remoteTeam) })

	// Neither a Spoke, an event nor a manager's log holds a token, so the suite may print them.
	AfterEach(func() {
		if !CurrentSpecReport().Failed() {
			return
		}
		AddReportEntry("manager logs", managerLogs())
		dump := func(args ...string) {
			out, _ := kubectl("", args...)
			AddReportEntry("kubectl "+strings.Join(args, " "), out)
		}
		dump("get", spokes, "-o", "yaml")
		dump("get", "events", "-n", hubNamespace, "--sort-by=.lastTimestamp")
		if clusterB != nil {
			dump(onSpoke("get", "pods", "-A")...)
			dump(onSpoke("get", "collectors.config.vexplain.bedag.ch", "-o", "yaml")...)
			dump(onSpoke("logs", "-n", spokeNamespace, "deployment/"+spokeManager, "--tail=200")...)
		}
	})

	It("reaches the hub's own cluster through the Spoke that the install declares", func() {
		Eventually(func(g Gomega) {
			own := getSpoke(g, hubCluster)
			g.Expect(own.Spec.InCluster.ServiceAccountRef).To(Equal(configv1alpha1.ServiceAccountReference{
				Namespace: spokeNamespace, Name: owntoken.Account}))
			g.Expect(own.Status.Conditions).To(ContainElements(
				haveCondition(configv1alpha1.ConditionReady, metav1.ConditionTrue, configv1alpha1.ReasonConnected),
				haveCondition(configv1alpha1.ConditionCollectorsAvailable, metav1.ConditionTrue,
					configv1alpha1.ReasonCollectorsAvailable)))
		}).WithTimeout(collectTimeout).Should(Succeed())

		// A failure would print the token only if there were none.
		var held corev1.Secret
		Expect(k8s.Get(context.Background(), client.ObjectKey{Namespace: hubNamespace,
			Name: remote.TokenSecretName(hubCluster)}, &held)).To(Succeed())
		Expect(held.Data[remote.TokenKey]).NotTo(BeEmpty(), "the hub's own Secret of its cluster holds no token")
	})

	It("copies a remote cluster's records into the hub, and writes its reports there", func() {
		ctx := context.Background()
		By("running the planted image linked in the Deployment shop in team-a on cluster-b")
		Expect(clusterB.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: remoteTeam,
			Labels: map[string]string{collectLabel: labelOn}}})).To(Succeed())
		running := linkedDeployment(shop)
		running.Namespace = remoteTeam
		Expect(clusterB.Create(ctx, running)).To(Succeed())

		By("waiting for the hub's copy of cluster-b's presence of linked, and for the image's vulnerable packages")
		image := linkedImage()
		var libxml2 []string
		Eventually(func(g Gomega) {
			var presence evidence.Presence
			g.Expect(json.Unmarshal(hubRecordOf(g, evidence.TypePresence, image, workloads, ptr.To(remoteCluster)),
				&presence)).To(Succeed())
			g.Expect(presence.Workloads).To(ContainElement(And(HaveField("Namespace", remoteTeam),
				HaveField("Name", shop))))
			libxml2 = libxml2Of(g, image)
		}).WithTimeout(collectTimeout).Should(Succeed())

		By("waiting for shop's fail by " + remoteAffected + " on a vulnerability of libxml2")
		var failed []verdict
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, remoteCVEs))).To(ContainElement(And(
				HaveField("Subject", image), HaveField("Resource", remoteShop),
				HaveField("Outcome", fleetv1alpha1.OutcomeFail), HaveField("Rule", remoteAffected),
				HaveField("Finding", HaveKeyWithValue(reportsPackageID, BeElementOf(libxml2))),
			), &failed))
		}).WithTimeout(collectTimeout).Should(Succeed())
		fail := failed[0]

		By("finding that fail in shop's report on cluster-b, as its owner finds it, by the Deployment's kind and name")
		Eventually(func(g Gomega) {
			out, err := utils.RunStdout(exec.Command("kubectl", onSpoke("get", "rr", "-n", remoteTeam,
				"--field-selector", "scope.kind=Deployment,scope.name="+shop, "-o", "json")...))
			g.Expect(err).NotTo(HaveOccurred())
			var found clusterv1alpha1.ResourceReportList
			g.Expect(json.Unmarshal([]byte(out), &found)).To(Succeed())
			g.Expect(found.Items).To(HaveLen(1))
			_, view := reportsViewOf(found.Items[0].ObjectMeta, found.Items[0].Scope, found.Items[0].Summary,
				found.Items[0].Results)
			g.Expect(view.ManagedBy).To(Equal(reports.ManagedBy))
			g.Expect(view.Rows).To(ContainElement(reportsRow{Source: reports.Source, Policy: remoteCVEs,
				Rule: remoteAffected, Result: clusterv1alpha1.ResultFail, Message: fail.Message,
				Properties: reportsProperties("Image.vexplain.bedag.ch/"+linkedDigest, fail.Finding)}))
		}).WithTimeout(collectTimeout).Should(Succeed())
	})

	It("matches the hub's own cluster by its Spoke's labels", func() {
		ctx := context.Background()
		By("labelling the Spoke of the hub's own cluster env=hub")
		DeferCleanup(kubectl, "", "patch", spokes, hubCluster, "--type=merge", "-p", `{"spec":{"labels":{"env":null}}}`)
		out, err := kubectl("", "patch", spokes, hubCluster, "--type=merge", "-p", `{"spec":{"labels":{"env":"hub"}}}`)
		Expect(err).NotTo(HaveOccurred(), out)

		By("writing a ConfigMap in a namespace of each cluster that the collectors read")
		for _, c := range []struct {
			cluster client.Client
			ns      string
		}{{k8s, hubTeam}, {clusterB, remoteTeam}} {
			Expect(c.cluster.Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: c.ns, Name: remoteConfigMap},
				Data:       map[string]string{"log_level": "info"},
			})).To(Succeed())
		}

		By("creating a playbook of ConfigMaps that matches the clusters labelled env=hub")
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "playbooks.config.vexplain.bedag.ch", remoteMatched)
		configMaps := configv1alpha1.GroupKind{Kind: "ConfigMap"}
		Expect(k8s.Create(ctx, &configv1alpha1.Playbook{
			ObjectMeta: metav1.ObjectMeta{Name: remoteMatched},
			Spec: configv1alpha1.PlaybookSpec{Subject: configMaps, Report: []configv1alpha1.GroupKind{configMaps},
				Rules: entries(remoteJudged),
				Match: &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{
					MatchLabels: map[string]string{"env": "hub"}}}},
		})).To(Succeed())

		// The hub holds cluster-b's ConfigMap too, which the playbook would judge if it matched cluster-b.
		onlyTheHubs := HaveEach(HaveField("Resource.Cluster", HaveValue(Equal(hubCluster))))
		Eventually(func(g Gomega) {
			var copies fleetv1alpha1.HubEvidenceList
			g.Expect(k8s.List(ctx, &copies, client.MatchingLabels{fleetv1alpha1.LabelCluster: remoteCluster,
				fleetv1alpha1.LabelSource: configSecrets})).To(Succeed())
			g.Expect(copies.Items).To(ContainElement(HaveField("Subject", And(HaveField("Kind", "ConfigMap"),
				HaveField("Namespace", HaveValue(Equal(remoteTeam))), HaveField("Name", remoteConfigMap)))))
			results := resultsOf(g, remoteMatched)
			g.Expect(results).To(ContainElement(HaveField("Resource", And(HaveField("Cluster", HaveValue(Equal(hubCluster))),
				HaveField("Namespace", HaveValue(Equal(hubTeam))), HaveField("Name", remoteConfigMap)))))
			g.Expect(results).To(onlyTheHubs)
		}).WithTimeout(collectTimeout).Should(Succeed())
		Consistently(func(g Gomega) {
			g.Expect(resultsOf(g, remoteMatched)).To(onlyTheHubs)
		}).WithTimeout(15 * time.Second).WithPolling(time.Second).Should(Succeed())
	})

	It("shows each cluster's collectors with kubectl get spokes -o wide", func() {
		available := regexp.MustCompile(`^([1-9][0-9]*)/([0-9]+)$`)
		Eventually(func(g Gomega) {
			out, err := utils.RunStdout(exec.Command("kubectl", "get", spokes, "-o", "wide"))
			g.Expect(err).NotTo(HaveOccurred())
			lines := strings.Split(strings.TrimSpace(out), "\n")
			g.Expect(strings.Fields(lines[0])).To(Equal(strings.Fields("NAME READY REASON COLLECTORS AVAILABLE MESSAGE AGE")))
			rows := map[string][]string{}
			for _, line := range lines[1:] {
				fields := strings.Fields(line)
				rows[fields[0]] = fields
			}
			for _, name := range []string{hubCluster, remoteCluster} {
				g.Expect(rows).To(HaveKey(name), out)
				// MESSAGE, between AVAILABLE and AGE, may be empty or of several words; a status not written yet leaves
				// cells empty too.
				g.Expect(len(rows[name])).To(BeNumerically(">=", 6), out)
				g.Expect(rows[name][1:4]).To(Equal([]string{"True", "Connected", "Available"}), out)
				counts := available.FindStringSubmatch(rows[name][4])
				g.Expect(counts).NotTo(BeNil(), out)
				g.Expect(counts[1]).To(Equal(counts[2]), out)
			}
		}).WithTimeout(collectTimeout).Should(Succeed())
	})

	It("tells when each part of each cluster was last up to date, and how old the known vulnerabilities are", func() {
		ctx := context.Background()
		Eventually(func(g Gomega) {
			var matching configv1alpha1.Collector
			g.Expect(k8s.Get(ctx, client.ObjectKey{Name: vulnerabilities}, &matching)).To(Succeed())
			g.Expect(matching.Status.Feeds).To(HaveLen(1))
			built := matching.Status.Feeds[0].BuiltTime
			g.Expect(built).NotTo(BeNil(), "the vulnerability database doesn't say when it was built")
			told := upToDateOf(scrape(g, hubManager+"-metrics-service", 8443))
			now := time.Now()
			for _, cluster := range []string{hubCluster, remoteCluster} {
				for _, part := range []string{"evidence", "reports"} {
					g.Expect(told).To(HaveKeyWithValue(part+"/"+cluster+"/",
						BeTemporally(">", now.Add(-15*time.Minute))), "%s of %s", part, cluster)
				}
			}
			for _, part := range []string{"results", "decisions"} {
				g.Expect(told).To(HaveKeyWithValue(part+"//", BeTemporally(">", now.Add(-time.Hour))), part)
			}
			// The database never changes, as the suite's vulnerabilities runs with databaseUpdates: Offline (see
			// test/e2e/offline), so every answer rests on the one that the Collector reports.
			g.Expect(told).To(HaveKeyWithValue("answers/"+hubCluster+"/"+vulnerabilities,
				BeTemporally("==", built.Time)), "the answers aren't as old as the database")
			// The scanner has no feed, and the triage collector's doesn't say when it was built.
			g.Expect(told).NotTo(HaveKey("answers/" + hubCluster + "/" + scanner))
			g.Expect(told).NotTo(HaveKey("answers/" + hubCluster + "/" + triageCollector))
		}).WithTimeout(collectTimeout).WithPolling(5 * time.Second).Should(Succeed())
	})

	It("starts a remote cluster's set again when its token is renewed", func() {
		ctx := context.Background()
		By("waiting for the hub to renew the admin's token, of 10 minutes, into its own at half its lifetime")
		Eventually(func(g Gomega) {
			g.Expect(getSpoke(g, remoteCluster).Status.TokenExpirationTime).To(HaveValue(HaveField("Time",
				BeTemporally(">", adminExpiry))))
		}).WithTimeout(7 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())

		By("waiting for the hub's manager to log a start of cluster-b's set after the first")
		Eventually(func(g Gomega) {
			g.Expect(lastSetStart(g, remoteCluster)).To(BeTemporally(">", firstStart))
		}).Should(Succeed())

		By("writing a record of a collector that the suite plays on cluster-b, which the set that the new token started " +
			"copies into the hub")
		DeferCleanup(standInGone, e2eSource, remoteCluster)
		standIn(e2eSource, remoteCluster, configv1alpha1.CollectorCapabilities{})
		written := &clusterv1alpha1.SpokeEvidence{Type: remoteType, Source: e2eSource, Time: metav1.Now(),
			Subject: clusterv1alpha1.ObjectRef{Group: remoteShop.Group, Kind: remoteShop.Kind,
				Namespace: remoteShop.Namespace, Name: remoteShop.Name},
			Data: runtime.RawExtension{Raw: []byte(`{}`)}}
		written.Identify()
		DeferCleanup(func() { Expect(client.IgnoreNotFound(clusterB.Delete(ctx, written))).To(Succeed()) })
		Expect(clusterB.Create(ctx, written)).To(Succeed())
		Eventually(func(g Gomega) {
			var copies fleetv1alpha1.HubEvidenceList
			g.Expect(k8s.List(ctx, &copies, client.MatchingLabels{fleetv1alpha1.LabelCluster: remoteCluster,
				fleetv1alpha1.LabelSource: e2eSource})).To(Succeed())
			g.Expect(copies.Items).To(ContainElement(HaveField("Annotations",
				HaveKeyWithValue(copier.AnnotationCopyOf, written.Name))))
		}).Should(Succeed())
	})

	It("holds a remote cluster's findings open while its API server is down, and recovers once it is back", func() {
		ctx := context.Background()
		ownOnShop := And(HaveField("Resource", remoteShop), HaveField("Finding", BeNil()))
		By("waiting for shop's own result of " + remoteRunning + " to pass, and for its report to show it")
		var before verdict
		Eventually(func(g Gomega) {
			var own []verdict
			g.Expect(verdicts(resultsOf(g, remoteRunning))).To(ContainElement(ownOnShop, &own))
			g.Expect(own[0].Outcome).To(Equal(fleetv1alpha1.OutcomePass))
			before = own[0]
		}).WithTimeout(collectTimeout).Should(Succeed())
		report := client.ObjectKey{Namespace: remoteTeam, Name: reports.Name("apps", "Deployment", shop)}
		var shown clusterv1alpha1.ResourceReport
		Eventually(func(g Gomega) {
			g.Expect(clusterB.Get(ctx, report, &shown)).To(Succeed())
			g.Expect(shown.Results).To(ContainElement(And(HaveField("Policy", remoteRunning),
				HaveField("Rule", BeNil()), HaveField("Result", clusterv1alpha1.ResultPass))))
		}).Should(Succeed())

		By("reading the hub's readiness of the Spoke and of the collectors of both clusters")
		Eventually(func(g Gomega) {
			ready := metricsReadyOf(scrape(g, hubManager+"-metrics-service", 8443))
			g.Expect(ready).To(HaveKeyWithValue("Spoke/"+remoteCluster, 1.0))
			g.Expect(ready).To(HaveKeyWithValue("Collector/"+remoteCluster, 1.0))
			g.Expect(ready).To(HaveKeyWithValue("Collector/"+hubCluster, 1.0))
		}).WithTimeout(collectTimeout).WithPolling(5 * time.Second).Should(Succeed())

		By("reading what the hub counts of cluster-b's results, and what needs action there")
		var told, needing map[string]float64
		Eventually(func(g Gomega) {
			families := scrape(g, hubManager+"-metrics-service", 8443)
			told, _ = resultsTold(families, remoteCluster)
			needing = needingActionTold(families, remoteCluster)
			g.Expect(told).NotTo(BeEmpty())
			g.Expect(needing).To(HaveKeyWithValue(remoteRunning+"/Immediate", BeNumerically(">=", 0)))
		}).WithTimeout(collectTimeout).WithPolling(5 * time.Second).Should(Succeed())

		// The node starts again as the spec ends, whether it passes or not, so that no failure leaves it paused.
		nodes := remoteNodes()
		DeferCleanup(func() {
			for _, node := range nodes {
				_, _ = utils.Run(exec.Command("docker", "unpause", node))
			}
		})
		By("pausing cluster-b's node, and with it its API server")
		for _, node := range nodes {
			_, err := utils.Run(exec.Command("docker", "pause", node))
			Expect(err).NotTo(HaveOccurred())
		}

		By("waiting for the Spoke to turn Unreachable, its collectors Unknown")
		Eventually(func(g Gomega) {
			g.Expect(getSpoke(g, remoteCluster).Status.Conditions).To(ContainElements(
				haveCondition(configv1alpha1.ConditionReady, metav1.ConditionFalse, configv1alpha1.ReasonUnreachable),
				haveCondition(configv1alpha1.ConditionCollectorsAvailable, metav1.ConditionUnknown,
					configv1alpha1.ReasonCollectorsUnknown)))
		}).WithTimeout(2 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())

		By("seeing the Spoke at 0 and no Collector of cluster-b, while the hub's own are still there")
		Eventually(func(g Gomega) {
			ready := metricsReadyOf(scrape(g, hubManager+"-metrics-service", 8443))
			g.Expect(ready).To(HaveKeyWithValue("Spoke/"+remoteCluster, 0.0))
			g.Expect(ready).NotTo(HaveKey("Collector/" + remoteCluster))
			g.Expect(ready).To(HaveKeyWithValue("Collector/"+hubCluster, 1.0))
		}).WithTimeout(2 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())

		By("seeing what needs action on cluster-b go, while its results stay counted")
		Eventually(func(g Gomega) {
			families := scrape(g, hubManager+"-metrics-service", 8443)
			g.Expect(needingActionTold(families, remoteCluster)).To(BeEmpty())
			now, series := resultsTold(families, remoteCluster)
			g.Expect(series).To(BeNumerically(">", 0))
			g.Expect(now).To(HaveKey("pass"))
		}).WithTimeout(2 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())

		By("waiting for shop's own result to be held, once the grace of workloads, 120 seconds, has passed")
		Eventually(func(g Gomega) {
			var own []verdict
			g.Expect(verdicts(resultsOf(g, remoteRunning))).To(ContainElement(ownOnShop, &own))
			g.Expect(own[0].Outcome).NotTo(Equal(fleetv1alpha1.OutcomePass))
			g.Expect(own[0].Message).To(ContainSubstring(remoteCluster))
		}).WithTimeout(5 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())

		// The hub writes cluster-b's reports again only once its Spoke is Ready: a report read while the Spoke, read
		// after it, still isn't Ready is as the hub left it before the pause. A read after that tells nothing, and the
		// report's rows once the results have recovered say the rest.
		By("starting cluster-b's node again, and finding shop's report as the hub left it")
		for _, node := range nodes {
			_, err := utils.Run(exec.Command("docker", "unpause", node))
			Expect(err).NotTo(HaveOccurred())
		}
		Eventually(func(g Gomega) {
			var after clusterv1alpha1.ResourceReport
			g.Expect(clusterB.Get(ctx, report, &after)).To(Succeed())
			if meta.IsStatusConditionTrue(getSpoke(g, remoteCluster).Status.Conditions, configv1alpha1.ConditionReady) {
				return
			}
			g.Expect(after.ResourceVersion).To(Equal(shown.ResourceVersion), "the hub rewrote shop's report")
		}).WithTimeout(30 * time.Second).Should(Succeed())

		By("waiting for the Spoke to be Ready, and shop's own result to be what it was before the pause")
		Eventually(func(g Gomega) {
			g.Expect(getSpoke(g, remoteCluster).Status.Conditions).To(ContainElement(
				haveCondition(configv1alpha1.ConditionReady, metav1.ConditionTrue, configv1alpha1.ReasonConnected)))
		}).WithTimeout(3 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())
		Eventually(func(g Gomega) {
			ready := metricsReadyOf(scrape(g, hubManager+"-metrics-service", 8443))
			g.Expect(ready).To(HaveKeyWithValue("Spoke/"+remoteCluster, 1.0))
			g.Expect(ready).To(HaveKeyWithValue("Collector/"+remoteCluster, 1.0))
			g.Expect(ready).To(HaveKeyWithValue("Collector/"+hubCluster, 1.0))
		}).WithTimeout(2 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, remoteRunning))).To(ContainElement(before))
		}).WithTimeout(5 * time.Minute).Should(Succeed())
		By("finding what needs action on cluster-b back, as many as before the pause")
		Eventually(func(g Gomega) {
			g.Expect(needingActionTold(scrape(g, hubManager+"-metrics-service", 8443), remoteCluster)).To(Equal(needing))
		}).WithTimeout(5 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())
		_, was := reportsViewOf(shown.ObjectMeta, shown.Scope, shown.Summary, shown.Results)
		Eventually(func(g Gomega) {
			var after clusterv1alpha1.ResourceReport
			g.Expect(clusterB.Get(ctx, report, &after)).To(Succeed())
			_, is := reportsViewOf(after.ObjectMeta, after.Scope, after.Summary, after.Results)
			g.Expect(is).To(Equal(was), "shop's report after the recovery")
		}).Should(Succeed())
	})

	It("keeps a cluster's evidence when the cluster is upgraded after the hub", func() {
		if spokeCheckout == "" {
			Skip("E2E_SPOKE_CHECKOUT names no checkout of an earlier version")
		}
		ctx := context.Background()
		former := func(evidenceType string) bool { return evidenceschema.CurrentType(evidenceType) != evidenceType }
		// recorded returns the type of each record that cluster-b holds, by its name, but of those that the suite wrote.
		recorded := func(g Gomega) map[string]string {
			var list clusterv1alpha1.SpokeEvidenceList
			g.Expect(clusterB.List(ctx, &list)).To(Succeed())
			out := map[string]string{}
			for _, e := range list.Items {
				if e.Source != e2eSource {
					out[e.Name] = e.Type
				}
			}
			return out
		}
		// copied returns the type and the UID of each of the hub's copies of those records, by the copy's name, and the
		// type of each by the name of the record that it copies.
		type hubCopy struct{ Type, UID string }
		copied := func(g Gomega) (copies map[string]hubCopy, ofRecords map[string]string) {
			var list fleetv1alpha1.HubEvidenceList
			g.Expect(k8s.List(ctx, &list, client.MatchingLabels{fleetv1alpha1.LabelCluster: remoteCluster})).To(Succeed())
			copies, ofRecords = map[string]hubCopy{}, map[string]string{}
			for _, e := range list.Items {
				if e.Source != e2eSource {
					copies[e.Name] = hubCopy{Type: e.Type, UID: string(e.UID)}
					ofRecords[e.Annotations[copier.AnnotationCopyOf]] = e.Type
				}
			}
			return copies, ofRecords
		}
		// judged returns what the results of remoteRunning about cluster-b's workloads say, by their UID.
		judged := func(g Gomega) map[string]verdict {
			out := map[string]verdict{}
			for _, r := range resultsOf(g, remoteRunning) {
				if ptr.Deref(r.Resource.Cluster, "") == remoteCluster {
					out[string(r.UID)] = verdicts([]fleetv1alpha1.Result{r})[0]
				}
			}
			return out
		}

		// versions returns the version that each Collector of cluster-b reports, nil for none.
		versions := func(g Gomega) map[string]*string {
			var list configv1alpha1.CollectorList
			g.Expect(clusterB.List(ctx, &list)).To(Succeed())
			out := map[string]*string{}
			for _, c := range list.Items {
				out[c.Name] = c.Status.Version
			}
			return out
		}

		By("finding cluster-b's collectors at the earlier version, and the hub's copies under the types' names of now")
		var copies map[string]hubCopy
		var results map[string]verdict
		Eventually(func(g Gomega) {
			g.Expect(versions(g)).To(HaveEach(HaveValue(Equal(earlierVersion))))
			records := recorded(g)
			for name, evidenceType := range records {
				records[name] = evidenceschema.CurrentType(evidenceType)
			}
			g.Expect(records).To(ContainElement(evidence.TypePresence))
			var ofRecords map[string]string
			copies, ofRecords = copied(g)
			g.Expect(ofRecords).To(Equal(records))
			results = judged(g)
			g.Expect(results).To(HaveEach(HaveField("Outcome", fleetv1alpha1.OutcomePass)))
		}).Should(Succeed())

		By("upgrading cluster-b to this checkout")
		buildSpoke(".")
		installSpoke(".")
		// The images have the names of the earlier ones, so only a new pod runs them.
		out, err := kubectl("", onSpoke("delete", "pods", "--all", "-n", spokeNamespace, "--timeout=2m")...)
		Expect(err).NotTo(HaveOccurred(), out)
		waitForSpokeAPIServices()

		// Only the versions say that the new collectors run where the earlier ones have the names of now already.
		By("waiting until cluster-b's collectors have another version, and its records the types' names of now alone")
		Eventually(func(g Gomega) {
			g.Expect(versions(g)).To(HaveEach(HaveValue(Not(Equal(earlierVersion)))))
			held := slices.Collect(maps.Values(recorded(g)))
			g.Expect(held).To(ContainElement(evidence.TypePresence))
			g.Expect(held).NotTo(ContainElement(Satisfy(former)))
		}).WithTimeout(collectTimeout).WithPolling(5 * time.Second).Should(Succeed())

		// A copy or a result that went meanwhile has another UID now. The findings may have been held open for as long as
		// cluster-b's collectors were away.
		By("finding the same copies on the hub, now of the new records, and the same results")
		same := func(g Gomega) {
			now, _ := copied(g)
			g.Expect(now).To(Equal(copies))
			g.Expect(judged(g)).To(Equal(results))
		}
		Eventually(func(g Gomega) {
			_, ofRecords := copied(g)
			g.Expect(ofRecords).To(Equal(recorded(g)))
			same(g)
		}).Should(Succeed())
		By("finding them the same for 11 minutes, past the copier's next sweep, which comes every 10")
		Consistently(same).WithTimeout(11 * time.Minute).WithPolling(5 * time.Second).Should(Succeed())
	})

	It("deletes a Spoke's copies, heartbeats and reports with it", func() {
		ctx := context.Background()
		// left counts what the hub holds of cluster-b, and the reports that it wrote there.
		left := func(g Gomega) (copies, heartbeats, written int) {
			ofCluster := client.MatchingLabels{fleetv1alpha1.LabelCluster: remoteCluster}
			var e fleetv1alpha1.HubEvidenceList
			g.Expect(k8s.List(ctx, &e, ofCluster)).To(Succeed())
			var h fleetv1alpha1.CollectorHeartbeatList
			g.Expect(k8s.List(ctx, &h, ofCluster)).To(Succeed())
			var r clusterv1alpha1.ResourceReportList
			g.Expect(clusterB.List(ctx, &r, client.MatchingLabels{reports.ManagedByLabel: reports.ManagedBy})).
				To(Succeed())
			return len(e.Items), len(h.Items), len(r.Items)
		}
		By("checking that there are copies and heartbeats of cluster-b on the hub, and reports of the hub on cluster-b")
		copies, heartbeats, written := left(Default)
		Expect([]int{copies, heartbeats, written}).To(HaveEach(BeNumerically(">", 0)), "copies, heartbeats, reports")

		By("deleting the Spoke")
		out, err := kubectl("", "delete", spokes, remoteCluster, "--timeout=2m")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(apierrors.IsNotFound(k8s.Get(ctx, client.ObjectKey{Name: remoteCluster}, &configv1alpha1.Spoke{}))).
			To(BeTrue(), "the Spoke is still there")
		Eventually(func(g Gomega) {
			copies, heartbeats, written := left(g)
			g.Expect([]int{copies, heartbeats, written}).To(HaveEach(BeZero()), "copies, heartbeats, reports")
		}).WithTimeout(2 * time.Minute).Should(Succeed())
	})
})

// connectClusterB returns a client of cluster-b, once requireSpokeCluster and localcluster.ConnectTo have checked that
// it is the suite's remote kind cluster.
func connectClusterB() client.WithWatch {
	requireSpokeCluster()
	clusterB, err := localcluster.ConnectTo(remoteKubeconfig, k8s.Scheme())
	ExpectWithOffset(1, err).NotTo(HaveOccurred(), "the specs run only on a local kind cluster with its own kubeconfig")
	return clusterB
}

// buildSpoke builds the images of a spoke from checkout, under the names that installSpoke loads, with this checkout's
// Makefile, since an older one has no target for each image.
func buildSpoke(checkout string) {
	By("building the images of a spoke from " + checkout)
	dir, err := utils.GetProjectDir()
	Expect(err).NotTo(HaveOccurred())
	build := []string{"-j4", "-C", checkout, "-f", filepath.Join(dir, "Makefile")}
	build = slices.AppendSeq(build, maps.Values(spokeImages))
	for variable, image := range loadedImages {
		build = append(build, variable+"="+image)
	}
	if checkout != "." {
		// A folder without git names no version, and the collectors' has to differ from this checkout's.
		build = append(build, "VERSION="+earlierVersion)
	}
	_, err = utils.Run(exec.Command("make", build...))
	Expect(err).NotTo(HaveOccurred())
}

// installSpoke loads the images of a spoke, as built last, into cluster-b, and applies the spoke's install of checkout
// there, on top of an earlier one if there is one. It returns once the spoke API server serves v1alpha1, which every
// version has.
func installSpoke(checkout string) {
	for variable := range spokeImages {
		By("loading " + loadedImages[variable] + " into cluster-b")
		Expect(utils.LoadImageToNamedKindCluster(loadedImages[variable], remoteKindCluster)).To(Succeed())
	}
	// The install holds Collectors and an OperatorConfig, which kubectl can apply only once their CRDs are there.
	By("installing the CRDs, and then a spoke's install, on cluster-b")
	apply(filepath.Join(checkout, "config/crd"), onSpoke()...)
	out, err := kubectl("", onSpoke("wait", "--for=condition=Established", "crd", "--all", "--timeout=60s")...)
	Expect(err).NotTo(HaveOccurred(), out)
	apply(filepath.Join(checkout, "test/e2e/config-b"), onSpoke()...)
	out, err = kubectl("", onSpoke("wait", "--for=condition=Available",
		"apiservice/v1alpha1.cluster.vexplain.bedag.ch", "--timeout=300s")...)
	Expect(err).NotTo(HaveOccurred(), out)
}

// waitForSpokeAPIServices waits until cluster-b serves every version of the spoke API server's group. An earlier
// install may not have them all: its API server doesn't serve a newer one, and its manager puts no CA into the newer
// one's APIService.
func waitForSpokeAPIServices() {
	for _, apiService := range spokeServer.apiServices {
		out, err := kubectl("", onSpoke("wait", "--for=condition=Available", apiService, "--timeout=300s")...)
		Expect(err).NotTo(HaveOccurred(), out)
	}
}

// joinClusterB adds cluster-b to the hub as docs/remote-spokes.md has an admin add a cluster: a spoke's install on
// cluster-b, of the version in spokeCheckout if it names one, and on the hub the admin's Secret with cluster-b's
// credentials and the Spoke cluster-b, labelled env=test. It returns once the Spoke is Ready and states its token's
// expiry.
func joinClusterB() {
	if spokeCheckout == "" {
		installSpoke(".")
		waitForSpokeAPIServices()
	} else {
		buildSpoke(spokeCheckout)
		installSpoke(spokeCheckout)
	}

	By("putting cluster-b's address, CA bundle and a token of " + owntoken.Account + " there into the admin's " +
		"Secret on the hub")
	createRemoteCredentials()

	By("creating the Spoke of cluster-b, and waiting for it to be Ready")
	Expect(k8s.Create(context.Background(), &configv1alpha1.Spoke{
		ObjectMeta: metav1.ObjectMeta{Name: remoteCluster},
		Spec: configv1alpha1.SpokeSpec{Labels: map[string]configv1alpha1.LabelValue{"env": "test"},
			CredentialsSecretRef: configv1alpha1.SecretReference{Name: remoteCredentials}},
	})).To(Succeed())
	Eventually(func(g Gomega) {
		found := getSpoke(g, remoteCluster)
		g.Expect(found.Status.Conditions).To(ContainElement(haveCondition(configv1alpha1.ConditionReady,
			metav1.ConditionTrue, configv1alpha1.ReasonConnected)))
		g.Expect(found.Status.TokenExpirationTime).NotTo(BeNil())
	}).WithTimeout(5 * time.Minute).Should(Succeed())
}

// leaveClusterB takes cluster-b away from the hub as the guide removes a cluster: the Spoke goes first, while the hub's
// manager removes its finalizer, and then the admin's Secret, the namespace ns of cluster-b, and cluster-b's install. A
// Spoke that keeps its finalizer would hold the deletion of its CRD, so the finalizer goes when the manager can't
// remove it. Nothing touches cluster-b while clusterB is nil, before connectClusterB has checked it.
func leaveClusterB(clusterB client.Client, ns string) {
	if _, err := kubectl("", "delete", spokes, remoteCluster, "--ignore-not-found", "--timeout=2m"); err != nil {
		_, _ = kubectl("", "patch", spokes, remoteCluster, "--type=merge", "-p", `{"metadata":{"finalizers":null}}`)
	}
	_, _ = kubectl("", "delete", "secret", remoteCredentials, "-n", hubNamespace, "--ignore-not-found")
	if clusterB == nil {
		return
	}
	_, _ = kubectl("", onSpoke("delete", "namespace", ns, "--ignore-not-found", "--timeout=2m")...)
	// Bounded, so that an undeploy that hangs, as on a Collector that keeps its finalizer, can't hold the suite.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	undeploy := exec.CommandContext(ctx, "make", "undeploy", "DEPLOY_CONFIG=test/e2e/config-b",
		"KUBECONFIG="+remoteKubeconfig, "ignore-not-found=true")
	// The kubectl that make starts can hold the output open once make is killed.
	undeploy.WaitDelay = 10 * time.Second
	if _, err := utils.Run(undeploy); err != nil {
		_, _ = fmt.Fprintf(GinkgoWriter, "make undeploy on cluster-b: %v\n", err)
	}
}

// requireSpokeCluster stops the specs of remote spokes unless E2E_REMOTE_KUBECONFIG is set to the kind cluster
// KIND_REMOTE_CLUSTER, which isn't the hub's: the specs install vexplain there, and pause its node.
func requireSpokeCluster() {
	ExpectWithOffset(1, remoteKubeconfig).NotTo(BeEmpty(),
		"E2E_REMOTE_KUBECONFIG is not set: run the suite with make test-e2e, which sets up the remote kind cluster")
	ExpectWithOffset(1, remoteKindCluster).NotTo(BeElementOf("", utils.KindCluster()),
		"KIND_REMOTE_CLUSTER names no kind cluster of its own")
	current, err := utils.RunStdout(exec.Command("kubectl", onSpoke("config", "current-context")...))
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	ExpectWithOffset(1, strings.TrimSpace(current)).To(Equal("kind-"+remoteKindCluster),
		"E2E_REMOTE_KUBECONFIG is not set to the remote kind cluster")
}

// onSpoke returns the arguments of kubectl after the flag that points it at the remote cluster.
func onSpoke(args ...string) []string {
	return append([]string{"--kubeconfig", remoteKubeconfig}, args...)
}

// createRemoteCredentials creates the admin's Secret of cluster-b on the hub, as the guide has an admin create it: the
// address and the CA bundle of cluster-b's API server, as the hub's pods reach it on kind's network, and a token of
// vexplain-hub there. The token lives 10 minutes, the least that a token may, so that the hub renews it into its own
// within the specs. It goes from kubectl's output into a file, and from there into the Secret, so that it is in no
// process's arguments, and in no output of the suite.
func createRemoteCredentials() {
	internal, err := utils.RunStdout(exec.Command(utils.KindBinary(), "get", "kubeconfig", "--internal",
		"--name", remoteKindCluster))
	Expect(err).NotTo(HaveOccurred())
	config, err := clientcmd.Load([]byte(internal))
	Expect(err).NotTo(HaveOccurred())
	current := config.Contexts[config.CurrentContext]
	Expect(current).NotTo(BeNil(), "the internal kubeconfig of cluster-b has no current context")
	cluster := config.Clusters[current.Cluster]
	Expect(cluster).NotTo(BeNil(), "the internal kubeconfig of cluster-b has no cluster of its context")

	dir, err := os.MkdirTemp("", "vexplain-e2e-remote-")
	Expect(err).NotTo(HaveOccurred())
	defer func() { _ = os.RemoveAll(dir) }()
	caFile, tokenFile := filepath.Join(dir, remote.CAKey), filepath.Join(dir, remote.TokenKey)
	Expect(os.WriteFile(caFile, cluster.CertificateAuthorityData, 0o600)).To(Succeed())
	token, err := os.OpenFile(tokenFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	Expect(err).NotTo(HaveOccurred())
	create := exec.Command("kubectl", onSpoke("create", "token", owntoken.Account, "-n", spokeNamespace,
		"--duration=10m")...)
	var stderr bytes.Buffer
	create.Stdout, create.Stderr = token, &stderr
	err = create.Run()
	Expect(token.Close()).To(Succeed())
	Expect(err).NotTo(HaveOccurred(), stderr.String())
	out, err := kubectl("", "create", "secret", "generic", remoteCredentials, "-n", hubNamespace,
		"--from-literal="+remote.ServerKey+"="+cluster.Server, "--from-file="+remote.CAKey+"="+caFile,
		"--from-file="+remote.TokenKey+"="+tokenFile)
	Expect(err).NotTo(HaveOccurred(), out)
}

// lastSetStart returns when the hub's manager last logged the start of cluster's set, as the kubelet stamped the line;
// zero when it logged none. A time, unlike a count of lines, holds when the log rotates.
func lastSetStart(g Gomega, cluster string) time.Time {
	out, err := utils.RunStdout(exec.Command("kubectl", "logs", "-n", hubNamespace, "deployment/"+hubManager,
		"--timestamps", "--tail=-1"))
	g.ExpectWithOffset(1, err).NotTo(HaveOccurred())
	var last time.Time
	for line := range strings.Lines(out) {
		if !strings.Contains(line, setStarted) || !strings.Contains(line, `"`+cluster+`"`) {
			continue
		}
		stamp, _, _ := strings.Cut(line, " ")
		at, err := time.Parse(time.RFC3339Nano, stamp)
		g.ExpectWithOffset(1, err).NotTo(HaveOccurred())
		last = at
	}
	return last
}

// remoteNodes returns the nodes of the remote cluster: the containers that make up its control plane.
func remoteNodes() []string {
	out, err := utils.RunStdout(exec.Command(utils.KindBinary(), "get", "nodes", "--name", remoteKindCluster))
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	nodes := strings.Fields(out)
	ExpectWithOffset(1, nodes).NotTo(BeEmpty(), "cluster-b has no node")
	return nodes
}

// getSpoke reads the Spoke name, and fails g while there is none.
func getSpoke(g Gomega, name string) *configv1alpha1.Spoke {
	var found configv1alpha1.Spoke
	g.ExpectWithOffset(1, k8s.Get(context.Background(), client.ObjectKey{Name: name}, &found)).To(Succeed(),
		"the Spoke %s", name)
	return &found
}

// metricsReadyOf returns the value of each vexplain_ready series of a Spoke or a Collector, by "Spoke/<name>" and
// "Collector/<cluster>", the latter once for each cluster that has one: it is the largest value of its collectors, so 1
// when any is ready.
func metricsReadyOf(families map[string]*dto.MetricFamily) map[string]float64 {
	out := map[string]float64{}
	for _, metric := range families["vexplain_ready"].GetMetric() {
		labels := map[string]string{}
		for _, pair := range metric.GetLabel() {
			labels[pair.GetName()] = pair.GetValue()
		}
		switch labels["kind"] {
		case "Spoke":
			out["Spoke/"+labels["name"]] = metric.GetGauge().GetValue()
		case "Collector":
			key := "Collector/" + labels["cluster"]
			out[key] = max(out[key], metric.GetGauge().GetValue())
		}
	}
	return out
}

// upToDateOf returns each vexplain_up_to_date_timestamp_seconds series as a time, by "<part>/<cluster>/<name>".
func upToDateOf(families map[string]*dto.MetricFamily) map[string]time.Time {
	out := map[string]time.Time{}
	for _, metric := range families["vexplain_up_to_date_timestamp_seconds"].GetMetric() {
		labels := map[string]string{}
		for _, pair := range metric.GetLabel() {
			labels[pair.GetName()] = pair.GetValue()
		}
		out[labels["part"]+"/"+labels["cluster"]+"/"+labels["name"]] = time.Unix(int64(metric.GetGauge().GetValue()), 0)
	}
	return out
}

// resultsTold returns the sum of the vexplain_results series of the cluster, by outcome, over all playbooks and rules,
// and how many series there are.
func resultsTold(families map[string]*dto.MetricFamily, cluster string) (map[string]float64, int) {
	sums, series := map[string]float64{}, 0
	for _, metric := range families["vexplain_results"].GetMetric() {
		labels := labelsOf(metric)
		if labels["cluster"] == cluster {
			sums[labels["outcome"]] += metric.GetGauge().GetValue()
			series++
		}
	}
	return sums, series
}

// needingActionTold returns each vexplain_results_needing_action series of the cluster, by "<playbook>/<urgency>".
func needingActionTold(families map[string]*dto.MetricFamily, cluster string) map[string]float64 {
	out := map[string]float64{}
	for _, metric := range families["vexplain_results_needing_action"].GetMetric() {
		if labels := labelsOf(metric); labels["cluster"] == cluster {
			out[labels["playbook"]+"/"+labels["urgency"]] = metric.GetGauge().GetValue()
		}
	}
	return out
}

func labelsOf(metric *dto.Metric) map[string]string {
	labels := map[string]string{}
	for _, pair := range metric.GetLabel() {
		labels[pair.GetName()] = pair.GetValue()
	}
	return labels
}

// haveCondition matches a condition of the type with the status and the reason.
func haveCondition(conditionType string, status metav1.ConditionStatus, reason string) types.GomegaMatcher {
	return And(HaveField("Type", conditionType), HaveField("Status", status), HaveField("Reason", reason))
}
