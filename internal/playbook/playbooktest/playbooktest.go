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

// Package playbooktest holds what the tests of the engine and of its controllers share: the design's role review and
// a playbook of container CVEs with their Rules, and a Catalog, Kinds, Places and Evidence that a test sets. Only
// tests import it. Each function returns new objects, so that a test can change them.
package playbooktest

import (
	"context"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/playbook"
)

// The evidence types that NewCatalog knows.
const (
	// Grants is about a Role: {platformDefault: <bool>, rules: [{verbs: [...], resources: [...]}]}, every field present,
	// since a field that untyped data lacks fails a rule.
	Grants             = "example.grants.v1alpha1"
	Attest             = "example.attest.v1alpha1"              // about a Role
	Presence           = "example.presence.v1alpha1"            // about an Image, naming the workloads that run it
	VulnerablePackages = "example.vulnerable-packages.v1alpha1" // about an Image: its findings
	WorkloadConfig     = "example.workload-config.v1alpha1"     // about a Deployment
	NamespacePolicy    = "example.namespace-policy.v1alpha1"    // about a Namespace
	HostAnswers        = "example.host-answers.v1alpha1"        // about a Host
	KnownExploited     = "example.known-exploited.v1alpha1"     // about a Vulnerability
)

// The kinds of the fixtures. NewKinds knows the Kubernetes kinds among them, and NewCatalog the kinds that collectors
// introduce: Image, Host and Vulnerability.
var (
	Role          = schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "Role"}
	ClusterRole   = schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "ClusterRole"}
	Deployment    = schema.GroupKind{Group: "apps", Kind: "Deployment"}
	Namespace     = schema.GroupKind{Kind: "Namespace"}
	Image         = schema.GroupKind{Group: "vexplain.bedag.ch", Kind: "Image"}
	Host          = schema.GroupKind{Group: "example.com", Kind: "Host"}
	Vulnerability = schema.GroupKind{Group: "example.com", Kind: "Vulnerability"}
)

// The names of the Rules that Rules returns.
const (
	PlatformDefault   = "platform-default"
	ReadOnly          = "read-only"
	MitigatedByConfig = "mitigated-by-config"
	Affected          = "affected"
)

// APIKind returns gk as a Playbook names a kind.
func APIKind(gk schema.GroupKind) configv1alpha1.GroupKind {
	kind := configv1alpha1.GroupKind{Kind: gk.Kind}
	if gk.Group != "" {
		kind.Group = ptr.To(gk.Group)
	}
	return kind
}

// RoleReview returns the design's role review: a Role is its own one finding, reported on itself.
func RoleReview() *configv1alpha1.Playbook {
	return &configv1alpha1.Playbook{
		ObjectMeta: metav1.ObjectMeta{Name: "role-review", UID: "role-review-uid"},
		Spec: configv1alpha1.PlaybookSpec{
			Subject: APIKind(Role),
			Report:  []configv1alpha1.GroupKind{APIKind(Role)},
			Rules:   []configv1alpha1.PlaybookRule{{Rule: PlatformDefault}, {Rule: ReadOnly}},
		},
	}
}

// CVEs returns a playbook of an image's vulnerable packages, with the design's findings line, reported on the
// Deployments that run the image: a mitigation in one workload passes there, and the others are affected.
func CVEs() *configv1alpha1.Playbook {
	return &configv1alpha1.Playbook{
		ObjectMeta: metav1.ObjectMeta{Name: "cves", UID: "cves-uid"},
		Spec: configv1alpha1.PlaybookSpec{
			Subject: APIKind(Image),
			Report:  []configv1alpha1.GroupKind{APIKind(Deployment)},
			Findings: &configv1alpha1.PlaybookFindings{
				Type:               VulnerablePackages,
				Each:               "vulnerabilities",
				Key:                []string{"vulnerabilityID", "packageID"},
				MinCoveragePercent: ptr.To[int32](90),
			},
			Rules: []configv1alpha1.PlaybookRule{{Rule: MitigatedByConfig}, {Rule: Affected}},
		},
	}
}

// Rules returns the Rules that RoleReview and CVEs name, by name.
func Rules() map[string]*configv1alpha1.Rule {
	role := configv1alpha1.RuleInput{Name: "role", Type: Grants}
	return map[string]*configv1alpha1.Rule{
		PlatformDefault: rule(PlatformDefault, configv1alpha1.RuleSpec{
			Inputs:            []configv1alpha1.RuleInput{role},
			Condition:         "role.platformDefault",
			Outcome:           ptr.To(configv1alpha1.RuleOutcomeSkip),
			MessageExpression: ptr.To("'a role that the platform puts into every namespace'"),
		}),
		ReadOnly: rule(ReadOnly, configv1alpha1.RuleSpec{
			Inputs:            []configv1alpha1.RuleInput{role},
			Condition:         "role.rules.all(r, r.verbs.all(v, v in ['get', 'list', 'watch']))",
			Outcome:           ptr.To(configv1alpha1.RuleOutcomePass),
			MessageExpression: ptr.To("'only get, list and watch'"),
		}),
		MitigatedByConfig: rule(MitigatedByConfig, configv1alpha1.RuleSpec{
			Inputs:            []configv1alpha1.RuleInput{{Name: "config", Type: WorkloadConfig}},
			Condition:         "config.featureDisabled",
			Outcome:           ptr.To(configv1alpha1.RuleOutcomePass),
			MessageExpression: ptr.To("'the vulnerable feature is turned off in this workload'"),
		}),
		Affected: rule(Affected, configv1alpha1.RuleSpec{
			Condition:         "true",
			Outcome:           ptr.To(configv1alpha1.RuleOutcomeFail),
			MessageExpression: ptr.To("'the image holds ' + finding.packageID"),
		}),
	}
}

func rule(name string, spec configv1alpha1.RuleSpec) *configv1alpha1.Rule {
	return &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: spec}
}

// Catalog is a playbook.Catalog of what a test sets in it.
type Catalog struct {
	Types      map[string]playbook.Type  // what the collectors produce; nothing produces a type that isn't in it
	Introduces map[schema.GroupKind]bool // the kinds that collectors introduce
	MaxAges    map[string]time.Duration  // by type, for every source; absent: 0
	Unsynced   bool                      // Synced is false, as before a catalog has loaded
}

// NewCatalog returns a synced Catalog that knows the types of the fixtures, without schemas or maximum ages.
func NewCatalog() *Catalog {
	return &Catalog{
		Types: map[string]playbook.Type{
			Grants:             {Subject: Role},
			Attest:             {Subject: Role},
			Presence:           {Subject: Image},
			VulnerablePackages: {Subject: Image},
			WorkloadConfig:     {Subject: Deployment},
			NamespacePolicy:    {Subject: Namespace},
			HostAnswers:        {Subject: Host},
			KnownExploited:     {Subject: Vulnerability},
		},
		Introduces: map[schema.GroupKind]bool{Image: true, Host: true, Vulnerability: true},
	}
}

// Synced is false when the test set Unsynced.
func (c *Catalog) Synced() bool { return !c.Unsynced }

// Type returns what Types holds for evidenceType.
func (c *Catalog) Type(evidenceType string) (playbook.Type, bool) {
	t, ok := c.Types[evidenceType]
	return t, ok
}

// Introduced says whether Introduces holds gk.
func (c *Catalog) Introduced(gk schema.GroupKind) bool { return c.Introduces[gk] }

// MaxAge returns what MaxAges holds for evidenceType, whatever the source.
func (c *Catalog) MaxAge(evidenceType, _ string) time.Duration { return c.MaxAges[evidenceType] }

// Kinds is a playbook.Kinds that knows the kinds it holds.
type Kinds map[schema.GroupKind]bool

// NewKinds returns Kinds that know Role, ClusterRole, Deployment and Namespace.
func NewKinds() Kinds {
	return Kinds{Role: true, ClusterRole: true, Deployment: true, Namespace: true}
}

// Kubernetes says whether k holds gk.
func (k Kinds) Kubernetes(gk schema.GroupKind) (bool, error) { return k[gk], nil }

// Places is a playbook.Places over maps: a cluster or a namespace that they don't hold isn't known yet.
type Places struct {
	Clusters   map[string]labels.Set            // by cluster
	Namespaces map[string]map[string]labels.Set // by cluster, then namespace
}

// ClusterLabels returns what Clusters holds for cluster.
func (p Places) ClusterLabels(cluster string) (labels.Set, bool) {
	set, ok := p.Clusters[cluster]
	return set, ok
}

// NamespaceLabels returns what Namespaces holds for namespace in cluster.
func (p Places) NamespaceLabels(cluster, namespace string) (labels.Set, bool) {
	set, ok := p.Namespaces[cluster][namespace]
	return set, ok
}

// Evidence is a playbook.Evidence over the records that it holds. It counts the calls of each method by type, so that a
// test can tell what a judgement read, and Err, when set, fails every call.
type Evidence struct {
	Records    map[string][]playbook.Record // by type
	Err        error
	AboutCalls map[string]int // by type
	KeyedCalls map[string]int // by type
}

// About returns the records of evidenceType about exactly about.
func (e *Evidence) About(_ context.Context, evidenceType string, about playbook.Ref) ([]playbook.Record, error) {
	e.AboutCalls = count(e.AboutCalls, evidenceType)
	return e.matching(evidenceType, func(r playbook.Ref) bool { return r == about })
}

// Keyed returns the records of evidenceType about name, of kind, in any cluster or namespace.
func (e *Evidence) Keyed(_ context.Context, evidenceType string, kind schema.GroupKind, name string) ([]playbook.Record, error) {
	e.KeyedCalls = count(e.KeyedCalls, evidenceType)
	return e.matching(evidenceType, func(r playbook.Ref) bool { return r.GroupKind() == kind && r.Name == name })
}

func (e *Evidence) matching(evidenceType string, about func(playbook.Ref) bool) ([]playbook.Record, error) {
	if e.Err != nil {
		return nil, e.Err
	}
	var out []playbook.Record
	for _, r := range e.Records[evidenceType] {
		if about(r.Subject) {
			out = append(out, r)
		}
	}
	return out, nil
}

func count(calls map[string]int, evidenceType string) map[string]int {
	if calls == nil {
		calls = map[string]int{}
	}
	calls[evidenceType]++
	return calls
}
