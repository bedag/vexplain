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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/onsi/gomega/types"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
)

const (
	roleReview    = "e2e-role-review"
	containerCVEs = "e2e-container-cves"
	// The evidence types of the fixtures, which the engine's stand-in catalog takes from the records in the hub.
	grantsType         = "example.grants.v1alpha1"
	presenceType       = "example.presence.v1alpha1"
	findingsType       = "example.vulnerable-packages.v1alpha1"
	workloadConfigType = "example.workload-config.v1alpha1"
	// The messages that the engine writes itself, where no rule gives one.
	noRuleSettled = "no rule settled the finding"
	oneFinding    = "1 finding; the findings source covers 100% of the subject"
)

// cve is the finding that the image's findings list, as a result holds its key.
var cve = map[string]string{"vulnerabilityID": "CVE-2026-1111", "packageID": "pkg:deb/debian/openssl@3.0.13"}

// The engine runs in the hub controller from the install: it reads the hub's Evidence, judges each subject with the
// playbooks, and keeps the results in the hub API server. Its specs run in the order written, on what the ones before
// them left: the role review gains and loses rules as they go.
var _ = Describe("Phase 4: rules, playbooks and the engine", Ordered, func() {
	BeforeAll(func() {
		ctx := context.Background()
		// The manager and the servers outlast these specs, so what the specs write goes once the last of them has
		// run: the playbooks first, whose results go with them, then the Rules and the records.
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", hubServer.evidences, "e2e-grants-viewer",
			"e2e-grants-platform-view", "e2e-grants-broad", "e2e-presence", "e2e-findings", "e2e-config-shop",
			"e2e-config-shop-canary")
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "rules.config.vexplain.bedag.ch",
			"e2e-platform-default", "e2e-read-only", "e2e-reads-secrets", "e2e-broken", "e2e-mitigated-by-config",
			"e2e-affected")
		DeferCleanup(kubectl, "", "delete", "--ignore-not-found", "playbooks.config.vexplain.bedag.ch", roleReview,
			containerCVEs)

		By("writing the records into the hub")
		grants := func(platformDefault bool, verbs, resources []string) map[string]any {
			if verbs == nil {
				return map[string]any{"platformDefault": platformDefault, "rules": []any{}}
			}
			return map[string]any{"platformDefault": platformDefault,
				"rules": []any{map[string]any{"verbs": verbs, "resources": resources}}}
		}
		findings := record("e2e-findings", findingsType, image, map[string]any{"vulnerabilities": []any{
			map[string]any{"vulnerabilityID": cve["vulnerabilityID"], "packageID": cve["packageID"]},
		}})
		findings.CoveragePercent = ptr.To[int32](100)
		for _, e := range []*fleetv1alpha1.Evidence{
			record("e2e-grants-viewer", grantsType, role("viewer"),
				grants(false, []string{"get", "list"}, []string{"pods", "secrets"})),
			record("e2e-grants-platform-view", grantsType, role("platform-view"), grants(true, nil, nil)),
			record("e2e-grants-broad", grantsType, role("broad"), grants(false, []string{"*"}, []string{"*"})),
			record("e2e-presence", presenceType, image, map[string]any{}, deployment("shop"), deployment("shop-canary")),
			findings,
			record("e2e-config-shop", workloadConfigType, deployment("shop"), map[string]any{"featureDisabled": true}),
			record("e2e-config-shop-canary", workloadConfigType, deployment("shop-canary"),
				map[string]any{"featureDisabled": false}),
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
				Rules:   entries("e2e-platform-default", "e2e-read-only"),
			},
		}, {
			ObjectMeta: metav1.ObjectMeta{Name: containerCVEs},
			Spec: configv1alpha1.PlaybookSpec{
				Subject: groupKind("vexplain.bedag.ch", "Image"),
				Report:  []configv1alpha1.GroupKind{groupKind("apps", "Deployment")},
				Findings: &configv1alpha1.PlaybookFindings{
					Type: findingsType, Each: "vulnerabilities", Key: []string{"vulnerabilityID", "packageID"},
				},
				Rules: entries("e2e-mitigated-by-config", "e2e-affected"),
			},
		}} {
			Expect(k8s.Create(ctx, pb)).To(Succeed())
		}
	})

	AfterEach(func() {
		if CurrentSpecReport().Failed() {
			logs, _ := kubectl("", "logs", "-n", namespace, "-l", "control-plane=controller-manager", "--tail=200")
			AddReportEntry("manager logs", logs)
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
				verdict{Resource: "viewer", Outcome: fleetv1alpha1.OutcomePass, Rule: "e2e-read-only",
					Message: "only get, list and watch"},
				verdict{Resource: "platform-view", Outcome: fleetv1alpha1.OutcomeSkip, Rule: "e2e-platform-default",
					Message: "a role that the platform puts into every namespace"},
				verdict{Resource: "broad", Outcome: fleetv1alpha1.OutcomeWarn, Message: noRuleSettled},
			))
			for _, r := range results {
				// A Role is its own subject and its own resource.
				ref := role(r.Resource.Name)
				g.Expect(r.Resource).To(Equal(ref))
				g.Expect(r.Labels).To(Equal(map[string]string{
					fleetv1alpha1.LabelPlaybook: roleReview,
					fleetv1alpha1.LabelSubject:  ref.LabelValue(),
					fleetv1alpha1.LabelResource: ref.LabelValue(),
				}))
				g.Expect(r.OwnerReferences).To(ConsistOf(owner))
			}
		}).Should(Succeed())
	})

	It("a priority changes which rule decides", func() {
		viewerFails := verdict{Resource: "viewer", Outcome: fleetv1alpha1.OutcomeFail, Rule: "e2e-reads-secrets",
			Message: "reads secrets"}
		viewerPasses := verdict{Resource: "viewer", Outcome: fleetv1alpha1.OutcomePass, Rule: "e2e-read-only",
			Message: "only get, list and watch"}

		By("adding e2e-reads-secrets after e2e-read-only, which settles viewer first")
		setRoleReviewRules(entries("e2e-platform-default", "e2e-read-only", "e2e-reads-secrets")...)
		// The engine took the plan before the status said so, and its runs follow within moments.
		Consistently(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, roleReview))).To(ContainElement(viewerPasses))
		}).WithTimeout(5 * time.Second).Should(Succeed())

		By("giving e2e-reads-secrets the priority 10, so that it runs first")
		setRoleReviewRules(append(entries("e2e-platform-default", "e2e-read-only"),
			configv1alpha1.PlaybookRule{Rule: "e2e-reads-secrets", Priority: ptr.To[int32](10)})...)
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, roleReview))).To(ContainElement(viewerFails))
		}).Should(Succeed())
	})

	It("a rule that fails while it runs shows error, and no later rule settles the finding", func() {
		readsSecretsFirst := append(entries("e2e-platform-default", "e2e-read-only"),
			configv1alpha1.PlaybookRule{Rule: "e2e-reads-secrets", Priority: ptr.To[int32](10)})
		setRoleReviewRules(append(readsSecretsFirst,
			configv1alpha1.PlaybookRule{Rule: "e2e-broken", Priority: ptr.To[int32](100)})...)
		// Without the failure, platform-view would be skipped and viewer fail.
		broken := func(resource string) types.GomegaMatcher {
			return And(HaveField("Resource", resource), HaveField("Outcome", fleetv1alpha1.OutcomeError),
				HaveField("Rule", "e2e-broken"), HaveField("Message", HavePrefix("the rule e2e-broken failed: ")))
		}
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, roleReview))).To(ConsistOf(
				broken("viewer"), broken("platform-view"), broken("broad")))
		}).Should(Succeed())

		setRoleReviewRules(readsSecretsFirst...)
	})

	It("a mitigation in one workload passes there and fails in the other workload of the same image", func() {
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, containerCVEs))).To(ConsistOf(mitigation()))
		}).Should(Succeed())
	})

	It("turns the results of a playbook whose Rule is gone to error, until the Rule is back", func() {
		ctx := context.Background()
		Expect(k8s.Delete(ctx, &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: "e2e-affected"}})).To(Succeed())
		Eventually(func(g Gomega) {
			var pb configv1alpha1.Playbook
			g.Expect(k8s.Get(ctx, client.ObjectKey{Name: containerCVEs}, &pb)).To(Succeed())
			ready := meta.FindStatusCondition(pb.Status.Conditions, "Ready")
			g.Expect(ready).NotTo(BeNil())
			g.Expect(ready.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(ready.Reason).To(Equal(configv1alpha1.ReasonRuleNotFound))
		}).Should(Succeed())
		notReady := "the playbook isn't Ready: the Rule e2e-affected doesn't exist"
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, containerCVEs))).To(ConsistOf(
				verdict{Resource: "shop", Outcome: fleetv1alpha1.OutcomeError, Message: notReady},
				verdict{Resource: "shop-canary", Outcome: fleetv1alpha1.OutcomeError, Message: notReady},
			))
		}).Should(Succeed())

		Expect(k8s.Create(ctx, e2eRule("e2e-affected"))).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, containerCVEs))).To(ConsistOf(mitigation()))
		}).Should(Succeed())
	})

	It("removes the results of a subject whose last record goes", func() {
		Expect(k8s.Delete(context.Background(),
			&fleetv1alpha1.Evidence{ObjectMeta: metav1.ObjectMeta{Name: "e2e-grants-broad"}})).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(verdicts(resultsOf(g, roleReview))).To(ConsistOf(
				HaveField("Resource", "viewer"), HaveField("Resource", "platform-view")))
		}).Should(Succeed())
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
	"e2e-platform-default": ruleSpec(grantsInput, "role.platformDefault", configv1alpha1.RuleOutcomeSkip,
		"'a role that the platform puts into every namespace'"),
	"e2e-read-only": ruleSpec(grantsInput, "role.rules.all(r, r.verbs.all(v, v in ['get', 'list', 'watch']))",
		configv1alpha1.RuleOutcomePass, "'only get, list and watch'"),
	"e2e-reads-secrets": ruleSpec(grantsInput, "role.rules.exists(r, 'secrets' in r.resources)",
		configv1alpha1.RuleOutcomeFail, "'reads secrets'"),
	"e2e-broken": ruleSpec(grantsInput, "role.noSuchField == 'x'", configv1alpha1.RuleOutcomePass, "'never'"),
	"e2e-mitigated-by-config": ruleSpec(
		[]configv1alpha1.RuleInput{{Name: "config", Type: workloadConfigType}}, "config.featureDisabled",
		configv1alpha1.RuleOutcomePass, "'the vulnerable feature is turned off in this workload'"),
	"e2e-affected": ruleSpec(nil, "true", configv1alpha1.RuleOutcomeFail, "'the image holds ' + finding.packageID"),
}

// grantsInput is the one input of the role review's rules: the grants of the Role judged.
var grantsInput = []configv1alpha1.RuleInput{{Name: "role", Type: grantsType}}

func ruleSpec(inputs []configv1alpha1.RuleInput, condition string, outcome configv1alpha1.RuleOutcome,
	message string) configv1alpha1.RuleSpec {
	return configv1alpha1.RuleSpec{
		Inputs: inputs, Condition: condition, Outcome: ptr.To(outcome), MessageExpression: ptr.To(message),
	}
}

// e2eRule returns a new Rule of e2eRules.
func e2eRule(name string) *configv1alpha1.Rule {
	return &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: e2eRules[name]}
}

// mitigation is what the container CVEs say once every Rule is there: the finding passes on shop, whose
// configuration turns the vulnerable feature off, and fails on shop-canary; the image's own result passes on both.
func mitigation() []verdict {
	return []verdict{
		{Resource: "shop", Finding: cve, Outcome: fleetv1alpha1.OutcomePass, Rule: "e2e-mitigated-by-config",
			Message: "the vulnerable feature is turned off in this workload"},
		{Resource: "shop-canary", Finding: cve, Outcome: fleetv1alpha1.OutcomeFail, Rule: "e2e-affected",
			Message: "the image holds " + cve["packageID"]},
		{Resource: "shop", Outcome: fleetv1alpha1.OutcomePass, Message: oneFinding},
		{Resource: "shop-canary", Outcome: fleetv1alpha1.OutcomePass, Message: oneFinding},
	}
}

// entries returns the playbook's entries of the Rules named, in their order, without a priority.
func entries(names ...string) []configv1alpha1.PlaybookRule {
	out := make([]configv1alpha1.PlaybookRule, len(names))
	for i, name := range names {
		out[i] = configv1alpha1.PlaybookRule{Rule: name}
	}
	return out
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

// image is the subject of the container CVEs: an image, a kind that a collector introduces, which belongs to no
// cluster.
var image = fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}

// role returns the Role name in team-a of cluster-a.
func role(name string) fleetv1alpha1.ObjectRef {
	return inTeamA("rbac.authorization.k8s.io", "Role", name)
}

// deployment returns the Deployment name in team-a of cluster-a.
func deployment(name string) fleetv1alpha1.ObjectRef { return inTeamA("apps", "Deployment", name) }

// inTeamA returns the object of group and kind named name in team-a of cluster-a: a resource that names no cluster
// gets no result.
func inTeamA(group, kind, name string) fleetv1alpha1.ObjectRef {
	return fleetv1alpha1.ObjectRef{
		Cluster: ptr.To("cluster-a"), Group: ptr.To(group), Kind: kind, Namespace: ptr.To("team-a"), Name: name,
	}
}

// record returns an Evidence of evidenceType that the collector e2e delivered from cluster-a about subject, with data,
// naming resources.
func record(name, evidenceType string, subject fleetv1alpha1.ObjectRef, data any,
	resources ...fleetv1alpha1.ObjectRef) *fleetv1alpha1.Evidence {
	raw, err := json.Marshal(data)
	Expect(err).NotTo(HaveOccurred())
	return &fleetv1alpha1.Evidence{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Cluster:    ptr.To("cluster-a"),
		Type:       evidenceType,
		Source:     "e2e",
		Time:       metav1.Now(),
		Subject:    subject,
		Resources:  resources,
		Data:       runtime.RawExtension{Raw: raw},
	}
}

// resultsOf returns the results of the playbook name, listed by their label.
func resultsOf(g Gomega, name string) []fleetv1alpha1.Result {
	var list fleetv1alpha1.ResultList
	g.Expect(k8s.List(context.Background(), &list,
		client.MatchingLabels{fleetv1alpha1.LabelPlaybook: name})).To(Succeed())
	return list.Items
}

// verdict is what a result says, by the name of the resource that it reaches, so that a failure prints it whole.
type verdict struct {
	Resource string
	Finding  map[string]string // nil for the subject's own result
	Outcome  fleetv1alpha1.Outcome
	Rule     string
	Message  string
}

func verdicts(results []fleetv1alpha1.Result) []verdict {
	out := make([]verdict, len(results))
	for i, r := range results {
		out[i] = verdict{Resource: r.Resource.Name, Finding: r.Finding, Outcome: r.Outcome,
			Rule: ptr.Deref(r.Rule, ""), Message: ptr.Deref(r.Message, "")}
	}
	return out
}
