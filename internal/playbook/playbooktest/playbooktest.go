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
	"sync"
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

const (
	appsGroup  = "apps"
	batchGroup = "batch"
)

// The kinds of the fixtures. NewKinds knows the Kubernetes kinds among them, and NewCatalog the kinds that collectors
// introduce: Image, Host and Vulnerability.
var (
	Role          = schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "Role"}
	ClusterRole   = schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "ClusterRole"}
	Deployment    = schema.GroupKind{Group: appsGroup, Kind: "Deployment"}
	StatefulSet   = schema.GroupKind{Group: appsGroup, Kind: "StatefulSet"}
	DaemonSet     = schema.GroupKind{Group: appsGroup, Kind: "DaemonSet"}
	CronJob       = schema.GroupKind{Group: batchGroup, Kind: "CronJob"}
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
			OutcomeExpression: ptr.To("'Skip'"),
			MessageExpression: ptr.To("'a role that the platform puts into every namespace'"),
		}),
		ReadOnly: rule(ReadOnly, configv1alpha1.RuleSpec{
			Inputs:            []configv1alpha1.RuleInput{role},
			Condition:         "role.rules.all(r, r.verbs.all(v, v in ['get', 'list', 'watch']))",
			OutcomeExpression: ptr.To("'Pass'"),
			MessageExpression: ptr.To("'only get, list and watch'"),
		}),
		MitigatedByConfig: rule(MitigatedByConfig, configv1alpha1.RuleSpec{
			Inputs:            []configv1alpha1.RuleInput{{Name: "config", Type: WorkloadConfig}},
			Condition:         "config.featureDisabled",
			OutcomeExpression: ptr.To("'Pass'"),
			MessageExpression: ptr.To("'the vulnerable feature is turned off in this workload'"),
		}),
		Affected: rule(Affected, configv1alpha1.RuleSpec{
			Condition:         "true",
			OutcomeExpression: ptr.To("'Fail'"),
			MessageExpression: ptr.To("'the image holds ' + finding.packageID"),
		}),
	}
}

func rule(name string, spec configv1alpha1.RuleSpec) *configv1alpha1.Rule {
	return &configv1alpha1.Rule{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: spec}
}

// introduced are the kinds of the fixtures that collectors introduce.
var introduced = map[schema.GroupKind]bool{Image: true, Host: true, Vulnerability: true}

// Catalog is a playbook.Catalog that a test sets; NewCatalog makes one. Its methods hold a lock, so that a test may
// change it while code reads it.
type Catalog struct {
	mu         sync.Mutex
	types      map[string]playbook.Type // what the collectors produce; nothing produces a type that isn't in it
	maxAges    map[string]time.Duration // by type, for every source; absent: 0
	outOfReach map[[2]string]bool       // the collectors without a fresh heartbeat, by source and cluster
	expiries   map[[2]string]time.Time  // when the heartbeat of a collector goes stale, by source and cluster; absent: none
	unsynced   bool
}

// NewCatalog returns a synced Catalog that knows the types of the fixtures, each about one kind, without schemas or
// maximum ages, and in which every collector's heartbeat is fresh. Collectors introduce Image, Host and Vulnerability
// in it.
func NewCatalog() *Catalog {
	about := func(kind schema.GroupKind) playbook.Type { return playbook.Type{Subjects: []schema.GroupKind{kind}} }
	return &Catalog{
		types: map[string]playbook.Type{
			Grants:             about(Role),
			Attest:             about(Role),
			Presence:           about(Image),
			VulnerablePackages: about(Image),
			WorkloadConfig:     about(Deployment),
			NamespacePolicy:    about(Namespace),
			HostAnswers:        about(Host),
			KnownExploited:     about(Vulnerability),
		},
		maxAges:    map[string]time.Duration{},
		outOfReach: map[[2]string]bool{},
		expiries:   map[[2]string]time.Time{},
	}
}

// SetType makes t what the collectors declare about evidenceType.
func (c *Catalog) SetType(evidenceType string, t playbook.Type) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.types[evidenceType] = t
}

// RemoveType makes evidenceType a type that nothing produces.
func (c *Catalog) RemoveType(evidenceType string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.types, evidenceType)
}

// SetMaxAge makes d the maximum age of the records of evidenceType, whatever their source.
func (c *Catalog) SetMaxAge(evidenceType string, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maxAges[evidenceType] = d
}

// SetFresh makes the heartbeat of the collector source from cluster fresh, or, with false, stale or gone.
func (c *Catalog) SetFresh(source, cluster string, fresh bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.outOfReach[[2]string{source, cluster}] = !fresh
}

// SetExpiry makes expiry when the heartbeat of the collector source from cluster goes stale, or went, whatever SetFresh
// says.
func (c *Catalog) SetExpiry(source, cluster string, expiry time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expiries[[2]string{source, cluster}] = expiry
}

// SetSynced sets what Synced answers: false, as before a catalog has loaded.
func (c *Catalog) SetSynced(synced bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unsynced = !synced
}

// Synced answers what SetSynced set, true until then.
func (c *Catalog) Synced() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.unsynced
}

// Type returns what the test set for evidenceType.
func (c *Catalog) Type(evidenceType string) (playbook.Type, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.types[evidenceType]
	return t, ok
}

// Introduced says whether gk is Image, Host or Vulnerability.
func (c *Catalog) Introduced(gk schema.GroupKind) bool { return introduced[gk] }

// MaxAge returns what the test set for evidenceType, whatever the source.
func (c *Catalog) MaxAge(evidenceType, _ string) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.maxAges[evidenceType]
}

// Fresh says whether the heartbeat of the collector source from cluster is fresh, whatever the time: true unless the
// test made it stale.
func (c *Catalog) Fresh(source, cluster string, _ time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.outOfReach[[2]string{source, cluster}]
}

// Expiry returns what SetExpiry set for the heartbeat of the collector source from cluster; false until it did.
func (c *Catalog) Expiry(source, cluster string) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	expiry, ok := c.expiries[[2]string{source, cluster}]
	return expiry, ok
}

// Kinds is a playbook.Kinds that knows the kinds it holds.
type Kinds map[schema.GroupKind]bool

// NewKinds returns Kinds that know Role, ClusterRole, Deployment, StatefulSet, DaemonSet, CronJob and
// Namespace.
func NewKinds() Kinds {
	return Kinds{Role: true, ClusterRole: true, Deployment: true, StatefulSet: true, DaemonSet: true, CronJob: true,
		Namespace: true}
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

// Evidence is a playbook.Evidence over the records that a test sets; the zero Evidence holds none. It counts the calls
// of each method by type, so that a test can tell what a judgement read. Its methods hold a lock, so that a test may
// change it while code reads it.
type Evidence struct {
	mu      sync.Mutex
	records map[string][]playbook.Record // by type
	err     error
	calls   map[call]int
}

// call is a call of a method of Evidence for a type.
type call struct{ method, evidenceType string }

// Set makes records the records of evidenceType.
func (e *Evidence) Set(evidenceType string, records ...playbook.Record) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.records == nil {
		e.records = map[string][]playbook.Record{}
	}
	e.records[evidenceType] = records
}

// Fail makes every call fail with err from now on, or, with nil, succeed again.
func (e *Evidence) Fail(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.err = err
}

// AboutCalls returns how often About was asked for records of evidenceType.
func (e *Evidence) AboutCalls(evidenceType string) int { return e.called(call{"About", evidenceType}) }

// KeyedCalls returns how often Keyed was asked for records of evidenceType.
func (e *Evidence) KeyedCalls(evidenceType string) int { return e.called(call{"Keyed", evidenceType}) }

func (e *Evidence) called(c call) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls[c]
}

// About returns the records of evidenceType about exactly about.
func (e *Evidence) About(_ context.Context, evidenceType string, about playbook.Ref) ([]playbook.Record, error) {
	return e.matching(call{"About", evidenceType}, func(r playbook.Ref) bool { return r == about })
}

// Keyed returns the records of evidenceType about name, of kind, in any cluster or namespace.
func (e *Evidence) Keyed(_ context.Context, evidenceType string, kind schema.GroupKind, name string) ([]playbook.Record, error) {
	return e.matching(call{"Keyed", evidenceType}, func(r playbook.Ref) bool { return r.GroupKind() == kind && r.Name == name })
}

// matching counts c, and returns the records of its type whose subject about accepts.
func (e *Evidence) matching(c call, about func(playbook.Ref) bool) ([]playbook.Record, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.calls == nil {
		e.calls = map[call]int{}
	}
	e.calls[c]++
	if e.err != nil {
		return nil, e.err
	}
	var out []playbook.Record
	for _, r := range e.records[c.evidenceType] {
		if about(r.Subject) {
			out = append(out, r)
		}
	}
	return out, nil
}
