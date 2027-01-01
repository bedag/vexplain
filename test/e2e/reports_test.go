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
	"encoding/json"
	"fmt"
	"maps"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/streams"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/test/utils"
)

const (
	// The playbooks of the reports' specs, and their Rules.
	reportsImages       = "e2e-reports-images"
	reportsClusterRoles = "e2e-reports-clusterroles"
	reportsReadOnly     = "e2e-reports-read-only"
	reportsAffected     = "e2e-reports-affected"
	// The evidence types of the reports' fixtures, which no other spec writes: the engine's specs and these never see
	// each other's results, in whatever order Ginkgo runs them.
	reportsPresenceType = "example.reports-presence.v1alpha1"
	reportsPackagesType = "example.reports-packages.v1alpha1"
	reportsGrantsType   = "example.reports-grants.v1alpha1"
	// reportsEach is the list of the findings in the data of reportsPackagesType, and reportsVulnerabilityID and
	// reportsPackageID the fields of a finding that its key names.
	reportsEach            = "vulnerabilities"
	reportsVulnerabilityID = "vulnerabilityID"
	reportsPackageID       = "packageID"
	// reportsCluster is the hub's own cluster, whose records the specs write into its spoke API server.
	reportsCluster = hubCluster
	// reportsImageKindName is the kind of the images, which a collector introduces.
	reportsImageKindName = "Image"
	// reportsOwner makes kubectl act as the ServiceAccount owner, which views team-a.
	reportsOwner = "--as=system:serviceaccount:team-a:owner"
	// reportsHold is the namespace reports-ending with the ConfigMap e2e-hold, whose finalizer no controller removes:
	// once deleted, the namespace stays Terminating until the finalizer goes.
	reportsHold = `apiVersion: v1
kind: Namespace
metadata:
  name: reports-ending
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: e2e-hold
  namespace: reports-ending
  finalizers:
  - example.com/e2e-hold
`
)

// The report builder runs beside the engine from the install: it keeps one report per resource, rebuilt from the hub's
// results, in the spoke API server of the resource's cluster, here the hub's own. Its specs run in the order written,
// on what the ones before them left: the hub and the spoke stop and come back, and records go.
var _ = Describe("Phase 5: reports", Label("storage"), Ordered, func() {
	var (
		// The records that a spec changes or deletes.
		packagesOfDD44, presenceOfCC33 *clusterv1alpha1.SpokeEvidence

		// The reports that the fixtures give: those of the images' StatefulSets, and that of the ClusterRole.
		scannedA = reportsKey("team-a", "scanned")
		scannedB = reportsKey("team-b", "scanned")
		legacy   = reportsKey("team-a", "legacy")
		partial  = reportsKey("team-a", "partial")
		reader   = client.ObjectKey{Name: reports.Name("rbac.authorization.k8s.io", "ClusterRole", "e2e-reader")}
		five     = []client.ObjectKey{scannedA, scannedB, reader, legacy, partial}
		// finding is the one finding that the scanned image's findings list.
		finding = map[string]string{
			reportsVulnerabilityID: exploitedCVE, reportsPackageID: exploitedPackage,
		}
	)

	// scannedIn is the report of scanned in ns: the image's own result passes, and its finding fails.
	scannedIn := func(ns string) reportsView {
		return reportsOnStatefulSet(ns, "scanned", reportsSummary{Pass: 1, Fail: 1},
			reportsOwnRow("sha256:ee55", clusterv1alpha1.ResultPass,
				"1 finding; the findings source covers 100% of the subject", reportsListed(1, 100)),
			reportsRow{Source: reports.Source, Policy: reportsImages, Rule: reportsAffected,
				Result: clusterv1alpha1.ResultFail, Message: "the image holds " + finding[reportsPackageID],
				Properties: reportsProperties("Image.vexplain.bedag.ch/sha256:ee55", finding)})
	}
	// partialAt is the report of partial while its image's findings cover coverage percent of it, and list none.
	partialAt := func(coverage int) reportsView {
		listed := reportsListed(0, coverage)
		listed[fleetv1alpha1.PropertyReason] = fleetv1alpha1.ReasonCoverageBelowMinimum
		return reportsOnStatefulSet("team-a", "partial", reportsSummary{Warn: 1},
			reportsOwnRow("sha256:dd44", clusterv1alpha1.ResultWarn, fmt.Sprintf(
				"the findings source covers %d%% of the subject, below the playbook's minimum of 100%%", coverage),
				listed))
	}

	BeforeAll(func() {
		ctx := context.Background()
		By("waiting for team-a and team-b to be gone or active, as the API servers' specs delete them without waiting")
		for _, name := range []string{"team-a", "team-b"} {
			Eventually(func(g Gomega) {
				var ns corev1.Namespace
				err := k8s.Get(ctx, client.ObjectKey{Name: name}, &ns)
				if apierrors.IsNotFound(err) {
					return
				}
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(ns.Status.Phase).To(Equal(corev1.NamespaceActive))
			}).Should(Succeed())
		}
		out, err := kubectl(owners, "apply", "-f", "-")
		Expect(err).NotTo(HaveOccurred(), out)

		// The manager and the servers outlast these specs, so what the specs write goes once the last of them has
		// run: the playbooks first, whose results and then reports go with them, then the Rules, the records and last
		// the heartbeat, without which the records would turn stale while they go. The namespaces stay, which other
		// specs use.
		DeferCleanup(standInGone, e2eSource, hubCluster)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", hubServer.evidences, "-l",
			fleetv1alpha1.LabelSource+"="+e2eSource)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", spokeServer.evidences, "-l",
			clusterv1alpha1.LabelSource+"="+e2eSource)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "rules.config.vexplain.bedag.ch", reportsReadOnly,
			reportsAffected)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "playbooks.config.vexplain.bedag.ch", reportsImages,
			reportsClusterRoles)

		By("playing the collector e2e, which introduces the images as fleet-wide and declares the records' types, and " +
			"writing its records into the spoke")
		images := groupKind("vexplain.bedag.ch", reportsImageKindName)
		standIn(e2eSource, hubCluster, configv1alpha1.CollectorCapabilities{
			Kinds: []configv1alpha1.IntroducedKind{reportsImageKind},
			Produces: []configv1alpha1.ProducedType{
				declaring(reportsPresenceType, images), declaring(reportsPackagesType, images),
				declaring(reportsGrantsType, groupKind("rbac.authorization.k8s.io", "ClusterRole")),
			},
		})
		ee55, cc33, dd44 := reportsImage("sha256:ee55"), reportsImage("sha256:cc33"), reportsImage("sha256:dd44")
		clusterRole := fleetv1alpha1.ObjectRef{Cluster: ptr.To(reportsCluster), Group: ptr.To("rbac.authorization.k8s.io"),
			Kind: "ClusterRole", Name: "e2e-reader"}
		presenceOfCC33 = inSpoke(record(reportsPresenceType, cc33, map[string]any{},
			reportsStatefulSet("team-a", "legacy")))
		packagesOfDD44 = inSpoke(reportsFindings(dd44, 50, []any{}))
		for _, e := range []*clusterv1alpha1.SpokeEvidence{
			inSpoke(record(reportsPresenceType, ee55, map[string]any{},
				reportsStatefulSet("team-a", "scanned"), reportsStatefulSet("team-b", "scanned"))),
			inSpoke(reportsFindings(ee55, 100, []any{finding})),
			presenceOfCC33,
			inSpoke(record(reportsPresenceType, dd44, map[string]any{},
				reportsStatefulSet("team-a", "partial"))),
			packagesOfDD44,
			inSpoke(record(reportsGrantsType, clusterRole,
				json.RawMessage(`{"rules": [{"verbs": ["get", "list"], "resources": ["pods"]}]}`))),
		} {
			Expect(k8s.Create(ctx, e)).To(Succeed())
		}

		By("creating the Rules and the playbooks")
		for name, spec := range map[string]configv1alpha1.RuleSpec{
			reportsReadOnly: ruleSpec([]configv1alpha1.RuleInput{{Name: "role", Type: reportsGrantsType}},
				"role.rules.all(r, r.verbs.all(v, v in ['get', 'list', 'watch']))", configv1alpha1.RuleOutcomePass,
				"'only get, list and watch'"),
			reportsAffected: ruleSpec(nil, "true", configv1alpha1.RuleOutcomeFail, "'the image holds ' + finding.packageID"),
		} {
			Expect(k8s.Create(ctx, &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: spec})).To(Succeed())
		}
		for _, pb := range []*configv1alpha1.Playbook{{
			ObjectMeta: metav1.ObjectMeta{Name: reportsImages},
			Spec: configv1alpha1.PlaybookSpec{
				Subject: groupKind("vexplain.bedag.ch", "Image"),
				Report:  []configv1alpha1.GroupKind{groupKind("apps", "StatefulSet")},
				Findings: &configv1alpha1.PlaybookFindings{
					Type: reportsPackagesType, Each: reportsEach, Key: []string{reportsVulnerabilityID, reportsPackageID},
				},
				Rules: entries(reportsAffected),
			},
		}, {
			ObjectMeta: metav1.ObjectMeta{Name: reportsClusterRoles},
			Spec: configv1alpha1.PlaybookSpec{
				Subject: groupKind("rbac.authorization.k8s.io", "ClusterRole"),
				Report:  []configv1alpha1.GroupKind{groupKind("rbac.authorization.k8s.io", "ClusterRole")},
				Rules:   entries(reportsReadOnly),
				// An empty selector selects every cluster, the hub's own too, which has no labels.
				Match: &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{}},
			},
		}} {
			Expect(k8s.Create(ctx, pb)).To(Succeed())
		}
		for _, name := range []string{reportsImages, reportsClusterRoles} {
			out, err := kubectl("", "wait", "--for=condition=Ready", "playbook/"+name, "--timeout=120s")
			Expect(err).NotTo(HaveOccurred(), out)
		}
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			AddReportEntry("manager logs", managerLogs())
		}
	})

	It("writes one report per resource on the resource's cluster, a ClusterReport for a cluster-scoped "+
		"one, also where the playbook matches clusters, each listing every result with a summary that "+
		"counts them", func() {
		for _, key := range []client.ObjectKey{scannedA, scannedB} {
			Eventually(func(g Gomega) {
				_, view := reportsRead(g, key)
				g.Expect(view).To(Equal(scannedIn(key.Namespace)))
			}).Should(Succeed())
		}
		Eventually(func(g Gomega) {
			_, view := reportsRead(g, reader)
			g.Expect(view).To(Equal(reportsView{
				ManagedBy: reports.ManagedBy, APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole",
				Name: "e2e-reader", Summary: reportsSummary{Pass: 1},
				Rows: []reportsRow{{Source: reports.Source, Policy: reportsClusterRoles, Rule: reportsReadOnly,
					Result: clusterv1alpha1.ResultPass, Message: "only get, list and watch",
					Properties: reportsProperties("ClusterRole.rbac.authorization.k8s.io/e2e-reader", nil)}},
			}))
		}).Should(Succeed())
	})

	It("the workloads of an image that can't be scanned show error, never pass", func() {
		Eventually(func(g Gomega) {
			_, view := reportsRead(g, legacy)
			g.Expect(view).To(Equal(reportsOnStatefulSet("team-a", "legacy", reportsSummary{Error: 1},
				reportsOwnRow("sha256:cc33", clusterv1alpha1.ResultError,
					"no record of "+reportsPackagesType+" is about the subject: the findings source is missing",
					map[string]string{fleetv1alpha1.PropertyReason: fleetv1alpha1.ReasonFindingsMissing}))))
		}).Should(Succeed())
	})

	It("lists the image that can't be scanned as one without a record", func() {
		// The workloads collector of the install streams presences too, so other images are missing as well: the list
		// holds the image, with its StatefulSet, and none of the images that have a record.
		Eventually(func(g Gomega) {
			out, err := kubectl("", "get", "evidencerows", "--no-headers", "--field-selector",
				"type="+reportsPackagesType+",state=Missing")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(out).To(MatchRegexp(`sha256:cc33.*` + regexp.QuoteMeta(reportsCluster+"/team-a/StatefulSet/legacy")))
			g.Expect(out).NotTo(ContainSubstring("sha256:ee55"))
			g.Expect(out).NotTo(ContainSubstring("sha256:dd44"))
		}).Should(Succeed())
	})

	It("an image scanned only in part, with no findings, reads as partly checked", func() {
		Eventually(func(g Gomega) {
			_, view := reportsRead(g, partial)
			g.Expect(view).To(Equal(partialAt(50)))
		}).Should(Succeed())
	})

	It("a namespace's users read only their own namespace's reports", func() {
		// The role view gains the reports by aggregation, which takes a moment after the install.
		Eventually(func(g Gomega) {
			out, err := kubectl("", "get", "resourcereports.cluster.vexplain.bedag.ch", "-n", "team-a", reportsOwner)
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(out).To(ContainSubstring(scannedA.Name))

			// The table's columns, from standard output alone, so that no warning comes before the header.
			plain, err := utils.RunStdout(exec.Command("kubectl", "get", "resourcereports.cluster.vexplain.bedag.ch",
				"-n", "team-a", reportsOwner))
			g.Expect(err).NotTo(HaveOccurred(), plain)
			g.Expect(strings.SplitN(plain, "\n", 2)[0]).To(MatchRegexp(
				`^NAME\s+KIND\s+RESOURCE\s+URGENCY\s+FAILED\s+OPEN\s+NOT CHECKED\s+AGE\s*$`))
			g.Expect(plain).To(MatchRegexp(`(?m)^` + scannedA.Name + `\s+StatefulSet\s+scanned\s`))
			wide, err := utils.RunStdout(exec.Command("kubectl", "get", "resourcereports.cluster.vexplain.bedag.ch",
				"-n", "team-a", "-o", "wide", reportsOwner))
			g.Expect(err).NotTo(HaveOccurred(), wide)
			g.Expect(strings.SplitN(wide, "\n", 2)[0]).To(MatchRegexp(
				`^NAME\s+KIND\s+RESOURCE\s+URGENCY\s+FAILED\s+OPEN\s+NOT CHECKED\s+AGE\s+PASSED\s+SKIPPED\s*$`))
		}).Should(Succeed())
		Eventually(func(g Gomega) {
			out, err := kubectl("", "get", "resourcereports.cluster.vexplain.bedag.ch", "-n", "team-b", reportsOwner)
			g.Expect(err).To(HaveOccurred())
			g.Expect(out).To(ContainSubstring("Forbidden"))
		}).Should(Succeed())
	})

	It("an owner finds the report of a resource by the resource's kind and name", func() {
		Eventually(func(g Gomega) {
			out, err := utils.RunStdout(exec.Command("kubectl", "get", "resourcereports.cluster.vexplain.bedag.ch",
				"-n", "team-a", "--field-selector", "scope.kind=StatefulSet,scope.name=scanned", "-o", "name", reportsOwner))
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(strings.Fields(out)).To(ConsistOf("resourcereport.cluster.vexplain.bedag.ch/" + scannedA.Name))
		}).Should(Succeed())
	})

	It("with the hub stopped, owners still read their reports", func() {
		ctx := context.Background()
		// The scaling replaces the pods and their restart counts: these pods are checked now, the new ones at the
		// suite's end.
		requireNoRestarts(hubManagerPods, hubServer.pods)
		versions := map[client.ObjectKey]string{}
		for _, key := range five {
			versions[key], _ = reportsRead(Default, key)
		}

		By("stopping the hub's manager and the hub API server")
		manager, hubAPIServer := "deployment/"+hubManager, "deployment/"+hubServer.deployment
		DeferCleanup(kubectl, "", "scale", "--replicas=1", "-n", hubNamespace, manager, hubAPIServer)
		out, err := kubectl("", "scale", "--replicas=0", "-n", hubNamespace, manager, hubAPIServer)
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(reportsNoPods(hubManagerPods, hubServer.pods)).Should(Succeed())

		By("reading team-a's reports as their owner")
		Eventually(func(g Gomega) {
			out, err := kubectl("", "get", "resourcereports.cluster.vexplain.bedag.ch", "-n", "team-a", reportsOwner)
			g.Expect(err).NotTo(HaveOccurred(), out)
			for _, key := range []client.ObjectKey{scannedA, legacy, partial} {
				g.Expect(out).To(ContainSubstring(key.Name))
			}
		}).Should(Succeed())

		By("starting both again, and changing how much of its image the findings of partial cover")
		out, err = kubectl("", "scale", "--replicas=1", "-n", hubNamespace, manager, hubAPIServer)
		Expect(err).NotTo(HaveOccurred(), out)
		for _, d := range []string{manager, hubAPIServer} {
			out, err = kubectl("", "rollout", "status", d, "-n", hubNamespace, "--timeout=180s")
			Expect(err).NotTo(HaveOccurred(), out)
		}
		waitForTheAPIServices(hubServer.apiServices, hubServer.evidences)
		var findings clusterv1alpha1.SpokeEvidence
		Expect(k8s.Get(ctx, client.ObjectKey{Name: packagesOfDD44.Name}, &findings)).To(Succeed())
		findings.CoveragePercent = ptr.To[int32](60)
		Expect(k8s.Update(ctx, &findings)).To(Succeed())

		Eventually(func(g Gomega) {
			_, view := reportsRead(g, partial)
			g.Expect(view).To(Equal(partialAt(60)))
		}).Should(Succeed())
		// The comparison that wrote partial would have written any other report that it found otherwise.
		for _, key := range []client.ObjectKey{scannedA, scannedB, reader, legacy} {
			Eventually(func(g Gomega) {
				version, _ := reportsRead(g, key)
				g.Expect(version).To(Equal(versions[key]), "the restarted hub rewrote the report %s", key)
			}).Should(Succeed())
		}
	})

	It("a spoke whose store is wiped gets its reports back", func() {
		// The wipe replaces the server's pod and its restart counts: this pod is checked now, the new one at the
		// suite's end.
		requireNoRestarts(spokeServer.pods)
		had := map[client.ObjectKey]reportsView{}
		for _, key := range five {
			_, had[key] = reportsRead(Default, key)
		}

		var written clusterv1alpha1.SpokeEvidenceList
		Expect(k8s.List(context.Background(), &written, client.MatchingLabels{
			clusterv1alpha1.LabelSource: e2eSource})).To(Succeed())

		By("stopping the spoke API server, and deleting the claim that holds its store")
		spoke := "deployment/" + spokeServer.deployment
		// The install brings the server back with a new, empty claim, also when the spec fails on the way.
		DeferCleanup(applyTheInstall)
		out, err := kubectl("", "scale", "--replicas=0", "-n", spokeServer.namespace, spoke)
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(reportsNoPods(spokeServer.pods)).Should(Succeed())
		// The render names the claim as it names the server.
		out, err = kubectl("", "delete", "pvc/vexplain-spoke-apiserver", "-n", spokeServer.namespace, "--timeout=120s")
		Expect(err).NotTo(HaveOccurred(), out)

		By("installing it again")
		applyTheInstall()
		out, err = kubectl("", "rollout", "status", spoke, "-n", spokeServer.namespace, "--timeout=180s")
		Expect(err).NotTo(HaveOccurred(), out)
		waitForTheAPIServices(spokeServer.apiServices, spokeServer.evidences)

		// The records of the collector e2e went with the store, and the copier deletes their copies: the collector
		// writes them again, as the stream runtime writes a record. Its heartbeat is in the hub, which kept it.
		for i := range written.Items {
			again := written.Items[i].DeepCopy()
			again.ObjectMeta = metav1.ObjectMeta{Name: again.Name, Labels: again.Labels, Annotations: again.Annotations}
			Expect(streams.WriteRecord(context.Background(), k8s, again, "")).To(Succeed())
		}

		// The drift check finds the reports gone within its minute, and the builder writes them again.
		Eventually(func(g Gomega) {
			for _, key := range five {
				_, view := reportsRead(g, key)
				g.Expect(view).To(Equal(had[key]), "the report %s", key)
			}
		}).Should(Succeed())
	})

	It("deletes the report of a resource that no record names any more", func() {
		Expect(k8s.Delete(context.Background(),
			&clusterv1alpha1.SpokeEvidence{ObjectMeta: metav1.ObjectMeta{Name: presenceOfCC33.Name}})).To(Succeed())
		// The copier deletes the record's copy, the engine removes the results of the image, whose last record went, and
		// then the builder the report.
		Eventually(func(g Gomega) {
			g.Expect(resultsOf(g, reportsImages)).NotTo(ContainElement(
				HaveField("Resource", reportsStatefulSet("team-a", "legacy"))))
		}).Should(Succeed())
		Eventually(func() error {
			return k8s.Get(context.Background(), legacy, &clusterv1alpha1.ResourceReport{})
		}).Should(Satisfy(apierrors.IsNotFound))
	})

	It("stores the largest report that the hub writes, and an update of it", func() {
		ctx := context.Background()
		key := client.ObjectKey{Namespace: "team-a", Name: "e2e-largest"}
		// row returns the row i of result, whose message the padding lengthens: the number in it keeps every row apart
		// and as long as the others.
		row := func(i int, result clusterv1alpha1.Result, padding int) clusterv1alpha1.ReportResult {
			return clusterv1alpha1.ReportResult{Source: e2eSource, Policy: key.Name, Result: result,
				Message: ptr.To(fmt.Sprintf("%05d %s", i, strings.Repeat("x", padding)))}
		}
		bare, err := json.Marshal(row(0, clusterv1alpha1.ResultPass, 0))
		Expect(err).NotTo(HaveOccurred())
		// Each row, with the comma after it, takes an equal share of the most bytes that a report's rows take.
		padding := (reports.MaxResultBytes-1)/reports.MaxResults - 1 - len(bare)
		rows := func(result clusterv1alpha1.Result) []clusterv1alpha1.ReportResult {
			out := make([]clusterv1alpha1.ReportResult, reports.MaxResults)
			for i := range out {
				out[i] = row(i, result, padding)
			}
			return out
		}
		encoded, err := json.Marshal(rows(clusterv1alpha1.ResultPass))
		Expect(err).NotTo(HaveOccurred())
		Expect(len(encoded)).To(And(BeNumerically(">=", reports.MaxResultBytes-10000),
			BeNumerically("<=", reports.MaxResultBytes)))
		counted := func(pass, fail int32) clusterv1alpha1.ReportSummary {
			return clusterv1alpha1.ReportSummary{Pass: ptr.To(pass), Fail: ptr.To(fail), Warn: ptr.To[int32](0),
				Error: ptr.To[int32](0), Skip: ptr.To[int32](0)}
		}

		// Without the label, the report is none of the builder's, which leaves it alone. The spoke's memory follows the
		// largest write that it takes: the suite's end checks that its server never restarted, out of memory or otherwise.
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "resourcereports.cluster.vexplain.bedag.ch", key.Name,
			"-n", key.Namespace)
		largest := &clusterv1alpha1.ResourceReport{
			ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name},
			Scope: clusterv1alpha1.ReportScope{APIVersion: "apps/v1", Kind: "Deployment", Namespace: ptr.To(key.Namespace),
				Name: "largest"},
			Summary: counted(reports.MaxResults, 0),
			Results: rows(clusterv1alpha1.ResultPass),
		}
		readsBack := func(want []clusterv1alpha1.ReportResult) {
			Eventually(func(g Gomega) {
				var got clusterv1alpha1.ResourceReport
				g.Expect(k8s.Get(ctx, key, &got)).To(Succeed())
				g.Expect(got.Results).To(HaveLen(reports.MaxResults))
				g.Expect(got.Results).To(Equal(want))
			}).Should(Succeed())
		}
		By(fmt.Sprintf("creating a report of %d rows, whose JSON takes %d bytes", reports.MaxResults, len(encoded)))
		Expect(k8s.Create(ctx, largest)).To(Succeed())
		readsBack(rows(clusterv1alpha1.ResultPass))

		By("updating every row")
		largest.Summary, largest.Results = counted(0, reports.MaxResults), rows(clusterv1alpha1.ResultFail)
		Expect(k8s.Update(ctx, largest)).To(Succeed())
		readsBack(rows(clusterv1alpha1.ResultFail))
	})

	It("a report whose namespace is missing or ending waits for it, and the cluster's other reports are "+
		"written", func() {
		ctx := context.Background()
		absent, ending := "reports-absent", "reports-ending"

		By("ending reports-ending, which a finalizer holds")
		DeferCleanup(kubectl, "", "delete", "namespace", absent, "--ignore-not-found", "--wait=false")
		out, err := kubectl(reportsHold, "apply", "-f", "-")
		Expect(err).NotTo(HaveOccurred(), out)
		DeferCleanup(kubectl, "", "patch", "configmap", "e2e-hold", "-n", ending, "--type=merge",
			"-p", `{"metadata":{"finalizers":null}}`)
		out, err = kubectl("", "delete", "namespace", ending, "--wait=false")
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			var ns corev1.Namespace
			g.Expect(k8s.Get(ctx, client.ObjectKey{Name: ending}, &ns)).To(Succeed())
			g.Expect(ns.Status.Phase).To(Equal(corev1.NamespaceTerminating))
		}).Should(Succeed())

		By("writing the records of an image that a StatefulSet in each and one in team-a run")
		ff66 := reportsImage("sha256:ff66")
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", spokeServer.evidences, "-l",
			clusterv1alpha1.LabelSource+"="+e2eSource)
		for _, e := range []*clusterv1alpha1.SpokeEvidence{
			inSpoke(record(reportsPresenceType, ff66, map[string]any{},
				reportsStatefulSet(absent, "scanned"), reportsStatefulSet(ending, "scanned"),
				reportsStatefulSet("team-a", "fresh"))),
			inSpoke(reportsFindings(ff66, 100, []any{})),
		} {
			Expect(k8s.Create(ctx, e)).To(Succeed())
		}
		cleanIn := func(ns, name string) reportsView {
			return reportsOnStatefulSet(ns, name, reportsSummary{Pass: 1}, reportsOwnRow("sha256:ff66",
				clusterv1alpha1.ResultPass, "0 findings; the findings source covers 100% of the subject",
				reportsListed(0, 100)))
		}

		// The builder creates the reports in the order of their keys, and both namespaces sort before team-a: a refusal
		// of either, taken for an error, would end the comparison before the report of fresh.
		Eventually(func(g Gomega) {
			_, view := reportsRead(g, reportsKey("team-a", "fresh"))
			g.Expect(view).To(Equal(cleanIn("team-a", "fresh")))
		}).Should(Succeed())
		for _, ns := range []string{absent, ending} {
			Eventually(func(g Gomega) {
				var list clusterv1alpha1.ResourceReportList
				g.Expect(k8s.List(ctx, &list, client.InNamespace(ns))).To(Succeed())
				g.Expect(list.Items).To(BeEmpty(), "the reports in %s", ns)
			}).Should(Succeed())
		}

		By("creating reports-absent")
		out, err = kubectl("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: "+absent+"\n", "apply", "-f", "-")
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			_, view := reportsRead(g, reportsKey(absent, "scanned"))
			g.Expect(view).To(Equal(cleanIn(absent, "scanned")))
		}).Should(Succeed())
	})
})

// reportsSummary is a report's summary, as numbers that a failure prints. A count that the report lacks reads -1.
type reportsSummary struct{ Pass, Fail, Warn, Error, Skip int32 }

// reportsRow is a report's row without its time, which the run sets.
type reportsRow struct {
	Source, Policy, Rule string
	Result               clusterv1alpha1.Result
	Message              string
	Properties           map[string]string
}

// reportsView is what a report says, in a form that a failure prints whole: the label that marks the hub's reports,
// the scope, the summary and the rows.
type reportsView struct {
	ManagedBy                         string
	APIVersion, Kind, Namespace, Name string
	Summary                           reportsSummary
	Rows                              []reportsRow
}

// reportsRead reads the report of key, a ClusterReport where key names no namespace and else a
// Report, and returns its resource version and what it says.
func reportsRead(g Gomega, key client.ObjectKey) (string, reportsView) {
	var (
		metadata metav1.ObjectMeta
		scope    clusterv1alpha1.ReportScope
		summary  clusterv1alpha1.ReportSummary
		results  []clusterv1alpha1.ReportResult
	)
	if key.Namespace == "" {
		var r clusterv1alpha1.ClusterResourceReport
		g.Expect(k8s.Get(context.Background(), key, &r)).To(Succeed())
		metadata, scope, summary, results = r.ObjectMeta, r.Scope, r.Summary, r.Results
	} else {
		var r clusterv1alpha1.ResourceReport
		g.Expect(k8s.Get(context.Background(), key, &r)).To(Succeed())
		metadata, scope, summary, results = r.ObjectMeta, r.Scope, r.Summary, r.Results
	}
	return reportsViewOf(metadata, scope, summary, results)
}

// reportsViewOf returns the resource version of a report with metadata, and what its scope, summary and results say.
func reportsViewOf(metadata metav1.ObjectMeta, scope clusterv1alpha1.ReportScope, summary clusterv1alpha1.ReportSummary,
	results []clusterv1alpha1.ReportResult) (string, reportsView) {
	view := reportsView{
		ManagedBy:  metadata.Labels[reports.ManagedByLabel],
		APIVersion: scope.APIVersion, Kind: scope.Kind, Namespace: ptr.Deref(scope.Namespace, ""), Name: scope.Name,
		Summary: reportsSummary{Pass: ptr.Deref(summary.Pass, -1), Fail: ptr.Deref(summary.Fail, -1),
			Warn: ptr.Deref(summary.Warn, -1), Error: ptr.Deref(summary.Error, -1), Skip: ptr.Deref(summary.Skip, -1)},
		Rows: make([]reportsRow, len(results)),
	}
	for i, r := range results {
		view.Rows[i] = reportsRow{Source: r.Source, Policy: r.Policy, Rule: ptr.Deref(r.Rule, ""), Result: r.Result,
			Message: ptr.Deref(r.Message, ""), Properties: r.Properties}
	}
	return metadata.ResourceVersion, view
}

// reportsOnStatefulSet returns what the hub's report about the StatefulSet name in ns says, with summary and rows.
func reportsOnStatefulSet(ns, name string, summary reportsSummary, rows ...reportsRow) reportsView {
	return reportsView{ManagedBy: reports.ManagedBy, APIVersion: "apps/v1", Kind: "StatefulSet", Namespace: ns,
		Name: name, Summary: summary, Rows: rows}
}

// reportsOwnRow returns the row of the own result of the image named digest in e2e-reports-images: no rule, and the
// properties given beside the subject.
func reportsOwnRow(digest string, result clusterv1alpha1.Result, message string,
	properties map[string]string) reportsRow {
	return reportsRow{Source: reports.Source, Policy: reportsImages, Result: result, Message: message,
		Properties: reportsProperties("Image.vexplain.bedag.ch/"+digest, properties)}
}

// reportsProperties returns a row's properties: those given, and the subject, written as the row names it.
func reportsProperties(subject string, properties map[string]string) map[string]string {
	out := map[string]string{"subject": subject}
	maps.Copy(out, properties)
	return out
}

// reportsListed returns the properties of an image's own result whose findings source lists findings, covering
// coverage percent of the image.
func reportsListed(findings, coverage int) map[string]string {
	return map[string]string{"findings": strconv.Itoa(findings), "coveragePercent": strconv.Itoa(coverage)}
}

// reportsKey returns the key of the report about the StatefulSet name in ns.
func reportsKey(ns, name string) client.ObjectKey {
	return client.ObjectKey{Namespace: ns, Name: reports.Name("apps", "StatefulSet", name)}
}

// reportsNoPods returns a check that no pod of the hub's cluster has one of the sets of labels.
func reportsNoPods(sets ...client.MatchingLabels) func(Gomega) {
	return func(g Gomega) {
		for _, labels := range sets {
			var pods corev1.PodList
			g.Expect(k8s.List(context.Background(), &pods, labels)).To(Succeed())
			g.Expect(pods.Items).To(BeEmpty(), "the pods with the labels %v", labels)
		}
	}
}

// reportsImage returns the image named digest: a kind that a collector introduces, which belongs to no cluster.
func reportsImage(digest string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: reportsImageKindName, Name: digest}
}

// reportsStatefulSet returns the StatefulSet name in ns of the hub's own cluster.
func reportsStatefulSet(ns, name string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{
		Cluster: ptr.To(reportsCluster), Group: ptr.To("apps"), Kind: "StatefulSet", Namespace: ptr.To(ns), Name: name,
	}
}

// reportsImageKind is the kind that the collector e2e introduces, as fleet-wide. The workloads collector of the install
// introduces it too, and the catalog takes a kind that two collectors introduce with different keys for a conflict, and
// for introduced by neither: e2e declares it as the workloads collector does.
var reportsImageKind = configv1alpha1.IntroducedKind{Group: evidence.KindImage.Group, Kind: evidence.KindImage.Kind,
	Key: "digest of the image that runs", Scope: configv1alpha1.KindScopeFleet}

// inSpoke returns e as the spoke API server of its cluster holds it, with no cluster: the copier adds it.
func inSpoke(e *fleetv1alpha1.HubEvidence) *clusterv1alpha1.SpokeEvidence {
	ref := func(r fleetv1alpha1.ObjectRef) clusterv1alpha1.ObjectRef {
		return clusterv1alpha1.ObjectRef{Group: r.Group, Kind: r.Kind, Namespace: r.Namespace, Name: r.Name}
	}
	s := &clusterv1alpha1.SpokeEvidence{Type: e.Type, Source: e.Source, Time: e.Time, CoveragePercent: e.CoveragePercent,
		Subject: ref(e.Subject), Data: e.Data}
	for _, r := range e.Resources {
		s.Resources = append(s.Resources, ref(r))
	}
	s.Identify()
	return s
}

// reportsFindings returns the findings of subject, an image, as e2e-reports-images reads them: a record that covers
// coverage percent of the image, and lists vulnerabilities.
func reportsFindings(subject fleetv1alpha1.ObjectRef, coverage int32,
	vulnerabilities []any) *fleetv1alpha1.HubEvidence {
	r := record(reportsPackagesType, subject, map[string]any{reportsEach: vulnerabilities})
	r.CoveragePercent = ptr.To(coverage)
	return r
}
