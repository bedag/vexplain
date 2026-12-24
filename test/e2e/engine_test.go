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
	"os/exec"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	clusterv1alpha1 "github.com/bedag/vexplain/api/cluster/v1alpha1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/sdk/evidence"
	"github.com/bedag/vexplain/test/utils"
)

const (
	roleReview    = "e2e-role-review"
	containerCVEs = "e2e-container-cves"
	// The specs' Rules, which e2eRules holds.
	platformDefault   = "e2e-platform-default"
	readOnly          = "e2e-read-only"
	readsSecrets      = "e2e-reads-secrets"
	broken            = "e2e-broken"
	mitigatedByConfig = "e2e-mitigated-by-config"
	affected          = "e2e-affected"
	// The Deployments in team-a of the hub's own cluster that run the image.
	shop       = "shop"
	shopCanary = "shop-canary"
	// The evidence types of the fixtures, which the collector e2e of the hub's own cluster declares.
	grantsType         = "example.grants.v1alpha1"
	presenceType       = "example.presence.v1alpha1"
	findingsType       = "example.vulnerable-packages.v1alpha1"
	workloadConfigType = "example.workload-config.v1alpha1"
	// The messages that the engine writes itself, where no rule gives one.
	noRuleSettled = "no rule settled the finding"
	oneFinding    = "1 finding; the findings source covers 100% of the subject"
)

// cve is the finding that the image's findings list, as a result holds its key.
var cve = map[string]string{reportsVulnerabilityID: exploitedCVE, reportsPackageID: exploitedPackage}

// The engine runs in the hub controller from the install: it reads the hub's Evidence, judges each subject with the
// playbooks, and keeps the results in the hub API server. The fixtures are records of the hub's own cluster, which the
// specs write into its spoke API server, whence the copier brings them into the hub: the hub's copies of a cluster's
// records are the copier's, which deletes one that copies no record of the cluster. Its specs run in the order written,
// on what the ones before them left: the role review gains and loses rules as they go.
var _ = Describe("Phase 4: rules, playbooks and the engine", Ordered, func() {
	// grantsOfBroad is the record of the grants of the broad Role, which a spec deletes.
	var grantsOfBroad *clusterv1alpha1.SpokeEvidence

	BeforeAll(func() {
		ctx := context.Background()
		// The manager and the servers outlast these specs, so what the specs write goes once the last of them has
		// run: the playbooks first, whose results go with them, then the Rules, the records and their copies, and last
		// the heartbeat, without which the records would turn stale while they go.
		DeferCleanup(standInGone, e2eSource, hubCluster)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", hubServer.evidences, "-l",
			fleetv1alpha1.LabelSource+"="+e2eSource)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", spokeServer.evidences, "-l",
			clusterv1alpha1.LabelSource+"="+e2eSource)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "rules.config.vexplain.bedag.ch", platformDefault,
			readOnly, readsSecrets, broken, mitigatedByConfig, affected)
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "playbooks.config.vexplain.bedag.ch", roleReview,
			containerCVEs)

		By("playing the collector e2e of the hub's own cluster, which introduces the images and declares the records' " +
			"types")
		standIn(e2eSource, hubCluster, configv1alpha1.CollectorCapabilities{
			Kinds: []configv1alpha1.IntroducedKind{reportsImageKind},
			Produces: []configv1alpha1.ProducedType{
				declaring(grantsType, groupKind("rbac.authorization.k8s.io", "Role")),
				declaring(presenceType, groupKind("vexplain.bedag.ch", "Image")),
				declaring(findingsType, groupKind("vexplain.bedag.ch", "Image")),
				declaring(workloadConfigType, groupKind("apps", "Deployment")),
			},
		})

		By("writing the records into the spoke API server of the hub's own cluster")
		grants := func(byPlatform bool, verbs, resources []string) map[string]any {
			if verbs == nil {
				return map[string]any{"platformDefault": byPlatform, "rules": []any{}}
			}
			return map[string]any{"platformDefault": byPlatform,
				"rules": []any{map[string]any{"verbs": verbs, "resources": resources}}}
		}
		grantsOfBroad = inSpoke(record(grantsType, role("broad"), grants(false, []string{"*"}, []string{"*"})))
		findings := record(findingsType, image, map[string]any{vulnerabilities: []any{cve}})
		findings.CoveragePercent = ptr.To[int32](100)
		for _, e := range []*clusterv1alpha1.SpokeEvidence{
			inSpoke(record(grantsType, role("viewer"),
				grants(false, []string{"get", "list"}, []string{"pods", "secrets"}))),
			inSpoke(record(grantsType, role("platform-view"), grants(true, nil, nil))),
			grantsOfBroad,
			inSpoke(record(presenceType, image, map[string]any{}, deployment(shop), deployment(shopCanary))),
			inSpoke(findings),
			inSpoke(record(workloadConfigType, deployment(shop), map[string]any{"featureDisabled": true})),
			inSpoke(record(workloadConfigType, deployment(shopCanary),
				map[string]any{"featureDisabled": false})),
		} {
			Expect(k8s.Create(ctx, e)).To(Succeed())
		}

		By("creating the Rules and the playbooks")
		for name := range e2eRules {
			Expect(k8s.Create(ctx, e2eRule(name))).To(Succeed())
		}
		for _, pb := range []*configv1alpha1.Playbook{{
			ObjectMeta: metav1.ObjectMeta{Name: roleReview},
			Spec: configv1alpha1.PlaybookSpec{
				Subject: groupKind("rbac.authorization.k8s.io", "Role"),
				Report:  []configv1alpha1.GroupKind{groupKind("rbac.authorization.k8s.io", "Role")},
				Rules:   entries(platformDefault, readOnly),
			},
		}, {
			ObjectMeta: metav1.ObjectMeta{Name: containerCVEs},
			Spec: configv1alpha1.PlaybookSpec{
				Subject: groupKind("vexplain.bedag.ch", "Image"),
				Report:  []configv1alpha1.GroupKind{groupKind("apps", "Deployment")},
				Findings: &configv1alpha1.PlaybookFindings{
					Type: findingsType, Each: "vulnerabilities", Key: []string{"vulnerabilityID", "packageID"},
				},
				Rules: entries(mitigatedByConfig, affected),
			},
		}} {
			Expect(k8s.Create(ctx, pb)).To(Succeed())
		}
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			AddReportEntry("manager logs", managerLogs())
		}
	})

	It("in the role review, a read-only role passes, a platform default is skipped and a broad role stays open", func() {
		out, err := kubectl("", "wait", "--for=condition=Ready", "playbook/"+roleReview, "--timeout=120s")
		Expect(err).NotTo(HaveOccurred(), out)
		var pb configv1alpha1.Playbook
		Expect(k8s.Get(context.Background(), client.ObjectKey{Name: roleReview}, &pb)).To(Succeed())
		owner := metav1.OwnerReference{
			APIVersion: configv1alpha1.GroupVersion.String(), Kind: "Playbook", Name: roleReview, UID: pb.UID,
		}

		Eventually(func(g Gomega) {
			results := resultsOf(g, roleReview)
			g.Expect(verdicts(results)).To(ConsistOf(
				onRole("viewer", fleetv1alpha1.OutcomePass, readOnly, "only get, list and watch"),
				onRole("platform-view", fleetv1alpha1.OutcomeSkip, platformDefault,
					"a role that the platform puts into every namespace"),
				onRole("broad", fleetv1alpha1.OutcomeWarn, "", noRuleSettled),
			))
			for _, r := range results {
				ref := role(r.Resource.Name)
				g.Expect(r.Labels).To(Equal(map[string]string{
					fleetv1alpha1.LabelPlaybook:  roleReview,
					fleetv1alpha1.LabelSubject:   ref.LabelValue(),
					fleetv1alpha1.LabelResource:  ref.LabelValue(),
					fleetv1alpha1.LabelCluster:   hubCluster,
					fleetv1alpha1.LabelNamespace: *ref.Namespace,
					fleetv1alpha1.LabelFinding:   fleetv1alpha1.FindingNone,
				}))
				g.Expect(r.OwnerReferences).To(ConsistOf(owner))
			}
		}).Should(Succeed())
	})

	It("a priority changes which rule decides", func() {
		By("adding e2e-reads-secrets after e2e-read-only, which settles viewer first")
		setRoleReviewRules(entries(platformDefault, readOnly, readsSecrets)...)
		// The engine took the plan before the status said so, and runs it within moments, long before the window ends.
		Consistently(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, roleReview))).To(ContainElement(
				onRole("viewer", fleetv1alpha1.OutcomePass, readOnly, "only get, list and watch")))
		}).WithTimeout(15 * time.Second).WithPolling(time.Second).Should(Succeed())

		By("giving e2e-reads-secrets the priority 10, so that it runs first")
		setRoleReviewRules(readsSecretsFirst()...)
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, roleReview))).To(ContainElement(
				onRole("viewer", fleetv1alpha1.OutcomeFail, readsSecrets, "reads secrets")))
		}).Should(Succeed())
	})

	It("a rule that fails while it runs shows error, and no later rule settles the finding", func() {
		setRoleReviewRules(append(readsSecretsFirst(),
			configv1alpha1.PlaybookRule{Rule: broken, Priority: ptr.To[int32](100)})...)
		// Without the failure, platform-view would be skipped and viewer fail.
		brokenOn := func(name string) types.GomegaMatcher {
			return And(HaveField("Subject", role(name)), HaveField("Resource", role(name)),
				HaveField("Finding", BeNil()), HaveField("Outcome", fleetv1alpha1.OutcomeError),
				HaveField("Rule", broken), HaveField("Message", HavePrefix("the rule e2e-broken failed: ")),
				HaveField("Properties", BeNil()))
		}
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, roleReview))).To(ConsistOf(
				brokenOn("viewer"), brokenOn("platform-view"), brokenOn("broad")))
		}).Should(Succeed())

		setRoleReviewRules(readsSecretsFirst()...)
	})

	It("a mitigation in one workload passes there and fails in the other workload of the same image", func() {
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, containerCVEs))).To(ConsistOf(mitigation()))
		}).Should(Succeed())

		// The results about the vulnerability alone: the playbook also stores a result without a finding per workload,
		// which the selector leaves out. kubectl pads its columns, so the header and the rows are read by field, and a
		// row by its name, since a message holds spaces.
		Eventually(func(g Gomega) {
			var want []string
			for _, r := range resultsOf(g, containerCVEs) {
				if r.Finding != nil {
					want = append(want, r.Name)
				}
			}
			g.Expect(want).To(HaveLen(2))
			// RunStdout leaves out stderr, whose warning would be read as the header.
			out, err := utils.RunStdout(exec.Command("kubectl", "get", "results.fleet.vexplain.bedag.ch", "-l",
				fleetv1alpha1.LabelPlaybook+"="+containerCVEs+","+fleetv1alpha1.FindingLabelPrefix+"vulnerabilityID="+
					fleetv1alpha1.LabelValue(cve["vulnerabilityID"])))
			g.Expect(err).NotTo(HaveOccurred(), out)
			lines := strings.Split(strings.TrimSpace(out), "\n")
			g.Expect(strings.Join(strings.Fields(lines[0]), " ")).To(Equal(
				"NAME CLUSTER RESOURCE OUTCOME URGENCY RULE MESSAGE AGE"))
			got := make([]string, 0, len(lines)-1)
			for _, line := range lines[1:] {
				got = append(got, strings.Fields(line)[0])
			}
			g.Expect(got).To(ConsistOf(want))
		}).Should(Succeed())
	})

	It("turns the results of a playbook whose Rule is gone to error, until the Rule is back", func() {
		ctx := context.Background()
		Expect(k8s.Delete(ctx, e2eRule(affected))).To(Succeed())
		Eventually(func(g Gomega) {
			var pb configv1alpha1.Playbook
			g.Expect(k8s.Get(ctx, client.ObjectKey{Name: containerCVEs}, &pb)).To(Succeed())
			ready := meta.FindStatusCondition(pb.Status.Conditions, "Ready")
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(ready.Reason).To(Equal(configv1alpha1.ReasonRuleNotFound))
		}).Should(Succeed())
		notReady := "the playbook isn't Ready: the Rule e2e-affected doesn't exist"
		why := map[string]string{fleetv1alpha1.PropertyReason: fleetv1alpha1.ReasonPlaybookNotReady}
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, containerCVEs))).To(ConsistOf(
				verdict{Subject: image, Resource: deployment(shop), Outcome: fleetv1alpha1.OutcomeError,
					Message: notReady, Properties: why},
				verdict{Subject: image, Resource: deployment(shopCanary), Outcome: fleetv1alpha1.OutcomeError,
					Message: notReady, Properties: why},
			))
		}).Should(Succeed())

		Expect(k8s.Create(ctx, e2eRule(affected))).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, containerCVEs))).To(ConsistOf(mitigation()))
		}).Should(Succeed())
	})

	It("refuses a playbook whose rule writes what a type withholds from models", func() {
		// The install's workloads collector declares presence with the SDK's schema, which marks a workload's labels.
		const writesOwners = "e2e-writes-owners"
		ctx := context.Background()
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found",
			"playbooks.config.vexplain.bedag.ch,rules.config.vexplain.bedag.ch", writesOwners)
		spec := ruleSpec([]configv1alpha1.RuleInput{{Name: "presence", Type: evidence.TypePresence}}, "true",
			configv1alpha1.RuleOutcomePass, "'judged'")
		spec.PropertiesExpression = ptr.To(
			"{'owners': presence.workloads.map(w, w.labels.map(l, l.value).join(' ')).join(' ')}")
		Expect(k8s.Create(ctx, &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: writesOwners}, Spec: spec})).
			To(Succeed())
		pb := &configv1alpha1.Playbook{ObjectMeta: metav1.ObjectMeta{Name: writesOwners},
			Spec: configv1alpha1.PlaybookSpec{Subject: groupKind("vexplain.bedag.ch", "Image"),
				Report: []configv1alpha1.GroupKind{groupKind("apps", "Deployment")}, Rules: entries(writesOwners)}}
		Expect(k8s.Create(ctx, pb)).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(k8s.Get(ctx, client.ObjectKeyFromObject(pb), pb)).To(Succeed())
			g.Expect(meta.FindStatusCondition(pb.Status.Conditions, configv1alpha1.ConditionReady)).To(HaveValue(And(
				HaveField("Status", metav1.ConditionFalse), HaveField("Reason", configv1alpha1.ReasonRuleInvalid),
				HaveField("Message", ContainSubstring("spec.propertiesExpression: reads presence.workloads.*.labels, "+
					"which its type withholds from models (x-vexplain-withheld)")))))
		}).Should(Succeed())
	})

	It("removes the results of a subject whose last record goes", func() {
		// The copier deletes the record's copy, whose deletion the engine hears of.
		Expect(k8s.Delete(context.Background(),
			&clusterv1alpha1.SpokeEvidence{ObjectMeta: metav1.ObjectMeta{Name: grantsOfBroad.Name}})).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, roleReview))).To(ConsistOf(
				HaveField("Resource", role("viewer")), HaveField("Resource", role("platform-view"))))
		}).Should(Succeed())
	})

	It("gives a playbook deleted and created again its results back, owned by the new playbook", func() {
		ctx := context.Background()
		var pb configv1alpha1.Playbook
		Expect(k8s.Get(ctx, client.ObjectKey{Name: roleReview}, &pb)).To(Succeed())
		before := verdicts(resultsOf(Default, roleReview))
		Expect(before).To(HaveLen(2), "viewer and platform-view")

		Expect(k8s.Delete(ctx, &pb)).To(Succeed())
		// At once, so that its runs meet the results of the one before while the garbage collector removes them.
		again := &configv1alpha1.Playbook{ObjectMeta: metav1.ObjectMeta{Name: roleReview}, Spec: pb.Spec}
		Expect(k8s.Create(ctx, again)).To(Succeed())
		ownedByAgain := func(g Gomega) {
			results := resultsOf(g, roleReview)
			g.Expect(verdicts(results)).To(ConsistOf(before))
			for _, r := range results {
				g.Expect(r.OwnerReferences).To(ConsistOf(HaveField("UID", again.UID)), r.Name)
			}
		}
		Eventually(ownedByAgain).Should(Succeed())
		// The garbage collector deletes no result that names the new playbook, also one that it read before.
		Consistently(ownedByAgain).WithTimeout(10 * time.Second).WithPolling(time.Second).Should(Succeed())
	})

	It("deletes a playbook's results with the playbook", func() {
		Expect(k8s.Delete(context.Background(),
			&configv1alpha1.Playbook{ObjectMeta: metav1.ObjectMeta{Name: roleReview}})).To(Succeed())
		// The garbage collector deletes them by their ownerReference, once its discovery has found the results.
		Eventually(func(g Gomega) {
			g.Expect(resultsOf(g, roleReview)).To(BeEmpty())
		}).WithTimeout(3 * time.Minute).Should(Succeed())
	})
})

// e2eRules are the specs' Rules, by name: the design's role review with a rule that reads secrets and one that fails
// while it runs, and a mitigation of an image's finding in one workload.
var e2eRules = map[string]configv1alpha1.RuleSpec{
	platformDefault: ruleSpec(grantsInput, "role.platformDefault", configv1alpha1.RuleOutcomeSkip,
		"'a role that the platform puts into every namespace'"),
	readOnly: ruleSpec(grantsInput, "role.rules.all(r, r.verbs.all(v, v in ['get', 'list', 'watch']))",
		configv1alpha1.RuleOutcomePass, "'only get, list and watch'"),
	readsSecrets: ruleSpec(grantsInput, "role.rules.exists(r, 'secrets' in r.resources)",
		configv1alpha1.RuleOutcomeFail, "'reads secrets'"),
	broken: ruleSpec(grantsInput, "role.noSuchField == 'x'", configv1alpha1.RuleOutcomePass, "'never'"),
	mitigatedByConfig: ruleSpec(
		[]configv1alpha1.RuleInput{{Name: "config", Type: workloadConfigType}}, "config.featureDisabled",
		configv1alpha1.RuleOutcomePass, "'the vulnerable feature is turned off in this workload'"),
	affected: ruleSpec(nil, "true", configv1alpha1.RuleOutcomeFail, "'the image holds ' + finding.packageID"),
}

// grantsInput is the one input of the role review's rules: the grants of the Role judged.
var grantsInput = []configv1alpha1.RuleInput{{Name: "role", Type: grantsType}}

func ruleSpec(inputs []configv1alpha1.RuleInput, condition string, outcome configv1alpha1.RuleOutcome,
	message string) configv1alpha1.RuleSpec {
	return configv1alpha1.RuleSpec{
		Inputs: inputs, Condition: condition, OutcomeExpression: ptr.To("'" + string(outcome) + "'"),
		MessageExpression: ptr.To(message),
	}
}

// e2eRule returns a new Rule of e2eRules.
func e2eRule(name string) *configv1alpha1.Rule {
	return &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: e2eRules[name]}
}

// mitigation is what the container CVEs say once every Rule is there: the finding passes on shop, whose
// configuration turns the vulnerable feature off, and fails on shop-canary; the image's own result passes on both,
// with the number of findings and the coverage as its properties.
func mitigation() []verdict {
	own := map[string]string{"findings": "1", "coveragePercent": "100"}
	return []verdict{
		{Subject: image, Resource: deployment(shop), Finding: cve, Outcome: fleetv1alpha1.OutcomePass,
			Rule: mitigatedByConfig, Message: "the vulnerable feature is turned off in this workload"},
		{Subject: image, Resource: deployment(shopCanary), Finding: cve, Outcome: fleetv1alpha1.OutcomeFail,
			Rule: affected, Message: "the image holds pkg:deb/debian/openssl@3.0.13"},
		{Subject: image, Resource: deployment(shop), Outcome: fleetv1alpha1.OutcomePass, Message: oneFinding,
			Properties: own},
		{Subject: image, Resource: deployment(shopCanary), Outcome: fleetv1alpha1.OutcomePass, Message: oneFinding,
			Properties: own},
	}
}

// onRole returns what a result of the role review says about the Role name, its own subject and resource: no
// properties, since the review's rules set none.
func onRole(name string, outcome fleetv1alpha1.Outcome, rule, message string) verdict {
	return verdict{Subject: role(name), Resource: role(name), Outcome: outcome, Rule: rule, Message: message}
}

// entries returns the playbook's entries of the Rules named, in their order, without a priority.
func entries(names ...string) []configv1alpha1.PlaybookRule {
	out := make([]configv1alpha1.PlaybookRule, len(names))
	for i, name := range names {
		out[i] = configv1alpha1.PlaybookRule{Rule: name}
	}
	return out
}

// readsSecretsFirst returns the role review's Rules with e2e-reads-secrets at the priority 10, so that it runs first.
func readsSecretsFirst() []configv1alpha1.PlaybookRule {
	return append(entries(platformDefault, readOnly),
		configv1alpha1.PlaybookRule{Rule: readsSecrets, Priority: ptr.To[int32](10)})
}

// setRoleReviewRules makes rules the Rules of the role review, and waits until the Playbook controller has compiled
// them, after which the engine holds their plan.
func setRoleReviewRules(rules ...configv1alpha1.PlaybookRule) {
	ctx := context.Background()
	key := client.ObjectKey{Name: roleReview}
	var pb configv1alpha1.Playbook
	Expect(k8s.Get(ctx, key, &pb)).To(Succeed())
	before := pb.DeepCopy()
	pb.Spec.Rules = rules
	// A merge patch, so that a status that the controller writes meanwhile doesn't make it conflict.
	Expect(k8s.Patch(ctx, &pb, client.MergeFrom(before))).To(Succeed())
	Eventually(func(g Gomega) {
		g.Expect(k8s.Get(ctx, key, &pb)).To(Succeed())
		g.Expect(pb.Status.ObservedGeneration).To(HaveValue(Equal(pb.Generation)))
	}).Should(Succeed())
}

// groupKind returns a kind as a Playbook names it.
func groupKind(group, name string) configv1alpha1.GroupKind {
	return configv1alpha1.GroupKind{Group: ptr.To(group), Kind: name}
}

// image is the image that the suite's records are about: a kind that a collector introduces, which belongs to no
// cluster.
var image = fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}

// role returns the Role name in team-a of the hub's own cluster.
func role(name string) fleetv1alpha1.ObjectRef {
	return inTeamA("rbac.authorization.k8s.io", "Role", name)
}

// deployment returns the Deployment name in team-a of the hub's own cluster.
func deployment(name string) fleetv1alpha1.ObjectRef { return inTeamA("apps", "Deployment", name) }

// inTeamA returns the object of group and kind named name in team-a of the hub's own cluster: a resource that names no
// cluster gets no result.
func inTeamA(group, kind, name string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{
		Cluster: ptr.To(hubCluster), Group: ptr.To(group), Kind: kind, Namespace: ptr.To("team-a"), Name: name,
	}
}

// record returns an Evidence of evidenceType that the collector e2e delivered from the hub's own cluster about subject,
// with data, naming resources, with the name and the labels that its fields give it: the hub's copy of the record that
// inSpoke gives.
func record(evidenceType string, subject fleetv1alpha1.ObjectRef, data any,
	resources ...fleetv1alpha1.ObjectRef) *fleetv1alpha1.HubEvidence {
	raw, err := json.Marshal(data)
	Expect(err).NotTo(HaveOccurred())
	e := &fleetv1alpha1.HubEvidence{
		Cluster:   ptr.To(hubCluster),
		Type:      evidenceType,
		Source:    e2eSource,
		Time:      metav1.Now(),
		Subject:   subject,
		Resources: resources,
		Data:      runtime.RawExtension{Raw: raw},
	}
	e.Identify()
	return e
}

// resultsOf returns the results of the playbook name, listed by their label.
func resultsOf(g Gomega, name string) []fleetv1alpha1.Result {
	var list fleetv1alpha1.ResultList
	g.Expect(k8s.List(context.Background(), &list,
		client.MatchingLabels{fleetv1alpha1.LabelPlaybook: name})).To(Succeed())
	return list.Items
}

// verdict is what a result says, so that a failure prints it whole.
type verdict struct {
	Subject    fleetv1alpha1.ObjectRef
	Resource   fleetv1alpha1.ObjectRef
	Finding    map[string]string // nil for the subject's own result
	Outcome    fleetv1alpha1.Outcome
	Rule       string
	Message    string
	Properties map[string]string // nil where neither the rules nor the engine set one
}

func verdicts(results []fleetv1alpha1.Result) []verdict {
	out := make([]verdict, len(results))
	for i, r := range results {
		out[i] = verdict{Subject: r.Subject, Resource: r.Resource, Finding: r.Finding, Outcome: r.Outcome,
			Rule: ptr.Deref(r.Rule, ""), Message: ptr.Deref(r.Message, ""), Properties: r.Properties}
	}
	return out
}
