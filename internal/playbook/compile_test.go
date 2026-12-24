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

package playbook_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/cel/openapi"
	"k8s.io/kube-openapi/pkg/validation/spec"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
	"github.com/bedag/vexplain/sdk/evidence"
)

// readyMessage is the message of a plan that is Ready.
const readyMessage = "The playbook is ready to run."

// fixtures are what a test compiles: a playbook, the Rules by name, and the catalog.
type fixtures struct {
	pb      *configv1alpha1.Playbook
	rules   map[string]*configv1alpha1.Rule
	catalog *playbooktest.Catalog
}

func roleReview() fixtures {
	return fixtures{playbooktest.RoleReview(), playbooktest.Rules(), playbooktest.NewCatalog()}
}

func cves() fixtures {
	return fixtures{playbooktest.CVEs(), playbooktest.Rules(), playbooktest.NewCatalog()}
}

// nothing is the change of a test that compiles the fixtures as they are.
func nothing(fixtures) {}

// compile compiles the fixtures with the Kinds of playbooktest.
func (f fixtures) compile(t *testing.T) *playbook.Plan {
	t.Helper()
	plan, err := playbook.Compile(f.pb, f.rules, f.catalog, 0, playbooktest.NewKinds())
	require.NoError(t, err)
	return plan
}

// errNoDiscovery is the answer of failingKinds.
var errNoDiscovery = errors.New("discovery is down")

// failingKinds is a playbook.Kinds that can't answer.
type failingKinds struct{}

func (failingKinds) Kubernetes(schema.GroupKind) (bool, error) { return false, errNoDiscovery }

// noClusterKinds is the playbook.Kinds of a hub with no Spoke.
type noClusterKinds struct{}

func (noClusterKinds) Kubernetes(gk schema.GroupKind) (bool, error) {
	return false, fmt.Errorf("no cluster serves the kind %s: %w", gk, playbook.ErrNoCluster)
}

// about is a type whose records are about kinds, without a schema.
func about(kinds ...schema.GroupKind) playbook.Type { return playbook.Type{Subjects: kinds} }

// near is a selector with an operator that label selectors don't have.
var near = &metav1.LabelSelector{
	MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "zone", Operator: "Near", Values: []string{"zone-a"}}},
}

func TestRulesRunInPriorityOrder(t *testing.T) {
	// order compiles a playbook of the entries, each a note, and returns the order of its rules.
	order := func(t *testing.T, entries []configv1alpha1.PlaybookRule) []string {
		t.Helper()
		f := roleReview()
		f.pb.Spec.Rules = entries
		for _, entry := range entries {
			f.rules[entry.Rule] = &configv1alpha1.Rule{
				ObjectMeta: metav1.ObjectMeta{Name: entry.Rule}, Spec: configv1alpha1.RuleSpec{Condition: isTrue},
			}
		}
		plan := f.compile(t)
		require.True(t, plan.Readiness().Ready)
		return plan.Order()
	}

	t.Run("a higher priority first, equal ones in list order", func(t *testing.T) {
		require.Equal(t, []string{"c", "b", "e", "a", "d"}, order(t, []configv1alpha1.PlaybookRule{
			{Rule: "a"},
			{Rule: "b", Priority: ptr.To[int32](10)},
			{Rule: "c", Priority: ptr.To[int32](20)},
			{Rule: "d"},
			{Rule: "e", Priority: ptr.To[int32](10)},
		}))
	})

	// Go sorts at most 12 elements by insertion, which keeps ties in order whatever the sort; a playbook names up to 32
	// rules.
	t.Run("as many rules as a playbook names, with ties", func(t *testing.T) {
		priorities := []int32{0, 10, 20}
		entries := make([]configv1alpha1.PlaybookRule, 32)
		for i := range entries {
			entries[i] = configv1alpha1.PlaybookRule{
				Rule: fmt.Sprintf("rule-%02d", i), Priority: ptr.To(priorities[i%len(priorities)]),
			}
		}
		var want []string
		for _, priority := range []int32{20, 10, 0} {
			for _, entry := range entries {
				if *entry.Priority == priority {
					want = append(want, entry.Rule)
				}
			}
		}
		require.Equal(t, want, order(t, entries))
	})
}

func TestReadiness(t *testing.T) {
	withoutReadOnly := func(f fixtures) { delete(f.rules, playbooktest.ReadOnly) }
	unknownSubject := func(f fixtures) {
		f.pb.Spec.Subject = configv1alpha1.GroupKind{Group: ptr.To("example.com"), Kind: "Unknown"}
	}
	brokenNamespaces := func(f fixtures) { f.pb.Spec.Match = &configv1alpha1.PlaybookMatch{Namespaces: near} }
	tests := []struct {
		name     string
		fixtures func() fixtures
		change   func(fixtures)
		ready    bool
		reason   string
		message  string // a part of the message
	}{
		{"the role review as the design has it", roleReview, nothing, true, configv1alpha1.ReasonValid, readyMessage},
		{"a Rule that doesn't exist", roleReview, withoutReadOnly, false, configv1alpha1.ReasonRuleNotFound,
			"the Rule read-only doesn't exist"},
		// CEL shows the expression and a caret on lines of their own, which the message joins into one.
		{"a rule that reads the finding of a playbook without findings", roleReview,
			func(f fixtures) { f.rules[playbooktest.ReadOnly].Spec.Condition = "finding.verbs.size() > 0" },
			false, configv1alpha1.ReasonRuleInvalid, "the rule read-only doesn't compile: spec.condition: ERROR: " +
				"<input>:1:1: undeclared reference to 'finding' (in container ''); | finding.verbs.size() > 0; | ^"},
		{"a subject kind that is neither a Kubernetes kind nor introduced", roleReview, unknownSubject, false,
			configv1alpha1.ReasonKindNotFound,
			"the subject kind example.com/Unknown is neither a Kubernetes kind nor one that a collector introduces"},
		{"a report kind that only a collector introduces", roleReview,
			func(f fixtures) {
				f.pb.Spec.Report = append(f.pb.Spec.Report, playbooktest.APIKind(playbooktest.Image))
			},
			false, configv1alpha1.ReasonKindNotFound, "the report kind vexplain.bedag.ch/Image is not a Kubernetes kind"},
		{"a findings type that nothing produces", cves,
			func(f fixtures) { f.catalog.RemoveType(playbooktest.VulnerablePackages) },
			false, configv1alpha1.ReasonFindingsNotProduced,
			"nothing produces the findings type example.vulnerable-packages.v1alpha1"},
		{"a findings type about another kind than the subject", cves,
			func(f fixtures) {
				f.catalog.SetType(playbooktest.VulnerablePackages, about(playbooktest.Deployment))
			},
			false, configv1alpha1.ReasonInvalid, "spec.findings.type: example.vulnerable-packages.v1alpha1 is about " +
				"apps/Deployment, not the subject kind vexplain.bedag.ch/Image"},
		{"a namespace selector that doesn't parse", roleReview, brokenNamespaces,
			false, configv1alpha1.ReasonInvalid, `spec.match.namespaces: "Near" is not a valid label selector operator`},
		{"a cluster selector that doesn't parse", roleReview,
			func(f fixtures) { f.pb.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: near} },
			false, configv1alpha1.ReasonInvalid, `spec.match.clusters: "Near" is not a valid label selector operator`},
		{"a key on an input whose record follows from the subject", roleReview,
			func(f fixtures) { f.rules[playbooktest.ReadOnly].Spec.Inputs[0].Key = ptr.To("'admin'") },
			false, configv1alpha1.ReasonRuleInvalid,
			"the rule read-only doesn't compile: spec.inputs[role].key: its type example.grants.v1alpha1 is about " +
				"rbac.authorization.k8s.io/Role, whose record follows from the subject, so it takes no key"},
		{"keys on an input whose record follows from the subject", roleReview,
			func(f fixtures) { f.rules[playbooktest.ReadOnly].Spec.Inputs[0].Keys = ptr.To("['admin']") },
			false, configv1alpha1.ReasonRuleInvalid,
			"the rule read-only doesn't compile: spec.inputs[role].keys: its type example.grants.v1alpha1 is about " +
				"rbac.authorization.k8s.io/Role, whose record follows from the subject, so it takes no keys"},
		{"a key on an input whose record follows from the resource", cves,
			func(f fixtures) { f.rules[playbooktest.MitigatedByConfig].Spec.Inputs[0].Key = ptr.To("'shop'") },
			false, configv1alpha1.ReasonRuleInvalid,
			"the rule mitigated-by-config doesn't compile: spec.inputs[config].key: its type " +
				"example.workload-config.v1alpha1 is about apps/Deployment, whose record follows from the subject, " +
				"so it takes no key"},
		{"an input of the resource's namespace without a key", cves,
			func(f fixtures) {
				r := f.rules[playbooktest.MitigatedByConfig]
				r.Spec.Inputs = append(r.Spec.Inputs, configv1alpha1.RuleInput{Name: "policy", Type: playbooktest.NamespacePolicy})
			},
			true, configv1alpha1.ReasonValid, readyMessage},
		{"an input about another kind without key or keys", roleReview,
			func(f fixtures) {
				r := f.rules[playbooktest.ReadOnly]
				r.Spec.Inputs = append(r.Spec.Inputs, configv1alpha1.RuleInput{Name: answersName, Type: playbooktest.HostAnswers})
			},
			false, configv1alpha1.ReasonRuleInvalid,
			"the rule read-only doesn't compile: spec.inputs[answers]: its type example.host-answers.v1alpha1 is about " +
				"example.com/Host, so it needs key or keys"},
		{"a missing Rule and an unknown subject kind: the kind first", roleReview,
			func(f fixtures) { withoutReadOnly(f); unknownSubject(f) },
			false, configv1alpha1.ReasonKindNotFound, "the subject kind example.com/Unknown"},
		{"a missing Rule and a selector that doesn't parse: the selector first", roleReview,
			func(f fixtures) { withoutReadOnly(f); brokenNamespaces(f) },
			false, configv1alpha1.ReasonInvalid, "spec.match.namespaces: "},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.fixtures()
			tc.change(f)
			got := f.compile(t).Readiness()
			require.Equal(t, tc.ready, got.Ready)
			require.Equal(t, tc.reason, got.Reason)
			require.Contains(t, got.Message, tc.message)
			require.NotContains(t, got.Message, "\n", "a condition's message and a result's are read on one line")
		})
	}

	t.Run("a Kinds that fails", func(t *testing.T) {
		f := roleReview()
		_, err := playbook.Compile(f.pb, f.rules, f.catalog, 0, failingKinds{})
		require.ErrorIs(t, err, errNoDiscovery)
	})

	// A hub with no Spoke can say of no Kubernetes kind that it exists: the plan isn't Ready, and says why, so that no
	// playbook stays Ready without a cluster.
	t.Run("a Kinds of a hub with no Spoke", func(t *testing.T) {
		f := roleReview()
		plan, err := playbook.Compile(f.pb, f.rules, f.catalog, 0, noClusterKinds{})
		require.NoError(t, err)
		got := plan.Readiness()
		require.False(t, got.Ready)
		require.Equal(t, configv1alpha1.ReasonKindNotFound, got.Reason)
		require.Contains(t, got.Message, "no cluster serves the subject kind rbac.authorization.k8s.io/Role")
	})
}

func TestUnfedRulesAreListedAndThePlaybookStaysReady(t *testing.T) {
	f := roleReview()
	f.rules[playbooktest.ReadOnly].Spec.Inputs[0].Type = "example.unknown.v1alpha1"
	plan := f.compile(t)
	want := playbook.Readiness{
		Ready: true, Reason: configv1alpha1.ReasonValid, Message: readyMessage, Unfed: []string{playbooktest.ReadOnly},
	}
	require.Equal(t, want, plan.Readiness())

	plan.Readiness().Unfed[0] = "changed"
	require.Equal(t, want, plan.Readiness(), "runs share a plan, so a caller gets a copy")
}

// A type that Collectors of two names declare has two producers, and none of its readers runs until one goes.
func TestAConflictingTypeKeepsItsRulesFromCompiling(t *testing.T) {
	const conflict = "produced by grants-a and grants-b, and a type has one producer"
	t.Run("an input's type", func(t *testing.T) {
		f := roleReview()
		f.catalog.SetType(playbooktest.Grants, playbook.Type{Subjects: []schema.GroupKind{playbooktest.Role}, Conflict: conflict})
		got := f.compile(t).Readiness()
		require.Equal(t, configv1alpha1.ReasonRuleInvalid, got.Reason)
		require.Equal(t, "the rule platform-default doesn't compile: spec.inputs[role]: its type example.grants.v1alpha1 is "+
			conflict, got.Message)
		require.Empty(t, got.Unfed, "a type in conflict has producers")
	})
	t.Run("the findings type", func(t *testing.T) {
		f := cves()
		f.catalog.SetType(playbooktest.VulnerablePackages,
			playbook.Type{Subjects: []schema.GroupKind{playbooktest.Image}, Conflict: conflict})
		got := f.compile(t).Readiness()
		require.Equal(t, configv1alpha1.ReasonInvalid, got.Reason)
		require.Equal(t, "spec.findings.type: example.vulnerable-packages.v1alpha1 is "+conflict, got.Message)
	})
}

// A key is a name, which two kinds could each hold: a type read by key has one subject kind.
func TestATypeReadByKeyHasOneSubjectKind(t *testing.T) {
	address := schema.GroupKind{Group: "example.com", Kind: "Address"}
	f := roleReview()
	byName := answersInput
	byName.Key = ptr.To("'a.example'")
	r := f.rules[playbooktest.ReadOnly]
	r.Spec.Inputs = append(r.Spec.Inputs, byName)
	require.True(t, f.compile(t).Readiness().Ready, "of a type about example.com/Host")

	f.catalog.SetType(playbooktest.HostAnswers, about(playbooktest.Host, address))
	got := f.compile(t).Readiness()
	require.Equal(t, configv1alpha1.ReasonRuleInvalid, got.Reason)
	require.Equal(t, "the rule read-only doesn't compile: spec.inputs[answers]: its type example.host-answers.v1alpha1 is "+
		"about example.com/Host and example.com/Address, and a key names a subject of one kind", got.Message)
}

func TestSchemasTypeTheInputsAndTheFinding(t *testing.T) {
	object := func() *spec.Schema { return new(spec.Schema).Typed("object", "") }
	grants := &openapi.Schema{Schema: object().SetProperty("rules",
		*spec.ArrayProperty(object().SetProperty("verbs", *spec.ArrayProperty(spec.StringProperty()))))}
	entry := object().SetProperty("vulnerabilityID", *spec.StringProperty()).SetProperty("packageID", *spec.StringProperty())
	findings := &openapi.Schema{Schema: object().SetProperty("vulnerabilities", *spec.ArrayProperty(entry))}
	images := []schema.GroupKind{playbooktest.Image}

	// typedGrants leaves read-only alone in the role review, since platform-default reads a field that the schema lacks.
	typedGrants := func(f fixtures) {
		f.pb.Spec.Rules = []configv1alpha1.PlaybookRule{{Rule: playbooktest.ReadOnly}}
		f.catalog.SetType(playbooktest.Grants, playbook.Type{Subjects: []schema.GroupKind{playbooktest.Role}, Schema: grants})
	}
	typedFindings := func(f fixtures) {
		f.catalog.SetType(playbooktest.VulnerablePackages, playbook.Type{Subjects: images, Schema: findings})
	}
	tests := []struct {
		name     string
		fixtures func() fixtures
		change   func(fixtures)
		reason   string
		message  []string // parts of the message
	}{
		{"the design's read-only over typed grants", roleReview, typedGrants, configv1alpha1.ReasonValid,
			[]string{readyMessage}},
		{"a misspelt field of a typed input", roleReview,
			func(f fixtures) {
				typedGrants(f)
				f.rules[playbooktest.ReadOnly].Spec.Condition = "role.rulez.size() > 0"
			},
			configv1alpha1.ReasonRuleInvalid,
			[]string{"the rule read-only doesn't compile: spec.condition: ", "undefined field 'rulez'"}},
		{"a finding of the typed entries", cves, typedFindings, configv1alpha1.ReasonValid, []string{readyMessage}},
		{"a misspelt field of a typed finding", cves,
			func(f fixtures) {
				typedFindings(f)
				f.rules[playbooktest.Affected].Spec.MessageExpression = ptr.To("'the image holds ' + finding.packageNmae")
			},
			configv1alpha1.ReasonRuleInvalid,
			[]string{"the rule affected doesn't compile: spec.messageExpression: ", "undefined field 'packageNmae'"}},
		{"each naming a string", cves,
			func(f fixtures) {
				f.catalog.SetType(playbooktest.VulnerablePackages, playbook.Type{Subjects: images,
					Schema: &openapi.Schema{Schema: object().SetProperty("vulnerabilities", *spec.StringProperty())}})
			},
			configv1alpha1.ReasonInvalid,
			[]string{"spec.findings.each: vulnerabilities is not a list in the schema of example.vulnerable-packages.v1alpha1"}},
		{"a key field that the entries lack", cves,
			func(f fixtures) {
				typedFindings(f)
				f.pb.Spec.Findings.Key = []string{"vulnerabilityID", "severity"}
			},
			configv1alpha1.ReasonInvalid,
			[]string{"spec.findings.key: severity is not a field of an entry of vulnerabilities"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.fixtures()
			tc.change(f)
			got := f.compile(t).Readiness()
			require.Equal(t, tc.reason, got.Reason)
			for _, part := range tc.message {
				require.Contains(t, got.Message, part)
			}
		})
	}
}

// TestARuleWritesNothingThatItsTypesWithhold compiles rules over types that withhold fields, typed or not: they may
// decide on such a field, and not write it where a model reads.
func TestARuleWritesNothingThatItsTypesWithhold(t *testing.T) {
	const kept = ", which its type withholds from models (x-vexplain-withheld)"
	images := []schema.GroupKind{playbooktest.Image}
	withheld := func(f fixtures, evidenceType string, pointers ...string) {
		of, _ := f.catalog.Type(evidenceType)
		of.Withheld = pointers
		f.catalog.SetType(evidenceType, of)
	}
	message := func(f fixtures, rule, expression string) {
		f.rules[rule].Spec.MessageExpression = ptr.To(expression)
	}
	for _, tc := range []struct {
		name            string
		change          func(fixtures)
		reason, message string
	}{
		{"a finding's field in a message", func(f fixtures) {
			withheld(f, playbooktest.VulnerablePackages, "/vulnerabilities/*/match", "/other/*/packageID")
			message(f, playbooktest.Affected, "'the image holds ' + finding.match")
		}, configv1alpha1.ReasonRuleInvalid,
			"the rule affected doesn't compile: spec.messageExpression: reads finding.match" + kept},
		{"a field beside it", func(f fixtures) {
			withheld(f, playbooktest.VulnerablePackages, "/vulnerabilities/*/match", "/other/*/packageID")
		}, configv1alpha1.ReasonValid, readyMessage},
		{"a condition on it", func(f fixtures) {
			withheld(f, playbooktest.VulnerablePackages, "/vulnerabilities/*/match")
			f.rules[playbooktest.Affected].Spec.Condition = "finding.match.startsWith('AKIA')"
		}, configv1alpha1.ReasonValid, readyMessage},
		{"an input's field in a message", func(f fixtures) {
			withheld(f, playbooktest.WorkloadConfig, "/owner")
			message(f, playbooktest.MitigatedByConfig, "'ask ' + config.owner")
		}, configv1alpha1.ReasonRuleInvalid,
			"the rule mitigated-by-config doesn't compile: spec.messageExpression: reads config.owner" + kept},
		{"a list that is withheld whole", func(f fixtures) {
			withheld(f, playbooktest.VulnerablePackages, "/vulnerabilities")
			f.pb.Spec.Findings.Key = f.pb.Spec.Findings.Key[:1]
		}, configv1alpha1.ReasonInvalid, "spec.findings.key: vulnerabilityID is a field that " +
			playbooktest.VulnerablePackages + " withholds from models (x-vexplain-withheld), and a key shows in names"},
		{"a field of the key, of a type that reads untyped", func(f fixtures) {
			f.catalog.SetType(playbooktest.VulnerablePackages, playbook.Type{Subjects: images})
			withheld(f, playbooktest.VulnerablePackages, "/vulnerabilities/*/packageID")
		}, configv1alpha1.ReasonInvalid, "spec.findings.key: packageID is a field that " +
			playbooktest.VulnerablePackages + " withholds from models (x-vexplain-withheld), and a key shows in names"},
		{"a built-in type's field that nothing produces yet", func(f fixtures) {
			f.rules[playbooktest.MitigatedByConfig].Spec.Inputs[0] = configv1alpha1.RuleInput{Name: "config",
				Type: evidence.TypePresence}
			f.rules[playbooktest.MitigatedByConfig].Spec.Condition = isTrue
			message(f, playbooktest.MitigatedByConfig, "string(config.workloads[0].labels)")
		}, configv1alpha1.ReasonRuleInvalid,
			"the rule mitigated-by-config doesn't compile: spec.messageExpression: reads config.workloads.*.labels" + kept},
		{"a finding's field of a built-in type that nothing produces yet", func(f fixtures) {
			f.pb.Spec.Findings = &configv1alpha1.PlaybookFindings{Type: evidence.TypePresence, Each: "workloads",
				Key: []string{"name"}}
			message(f, playbooktest.Affected, "string(finding.labels)")
		}, configv1alpha1.ReasonRuleInvalid,
			"the rule affected doesn't compile: spec.messageExpression: reads finding.labels" + kept},
		{"a key of a built-in type that nothing produces yet", func(f fixtures) {
			f.pb.Spec.Findings = &configv1alpha1.PlaybookFindings{Type: evidence.TypePresence, Each: "workloads",
				Key: []string{"labels"}}
			message(f, playbooktest.Affected, "'affected'")
		}, configv1alpha1.ReasonInvalid, "spec.findings.key: labels is a field that " + evidence.TypePresence +
			" withholds from models (x-vexplain-withheld), and a key shows in names"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := cves()
			tc.change(f)
			got := f.compile(t).Readiness()
			require.Equal(t, tc.reason, got.Reason, got.Message)
			require.Equal(t, tc.message, got.Message)
		})
	}
}

func TestReadsNamesTheTypesItReads(t *testing.T) {
	unproduced := cves()
	unproduced.catalog.RemoveType(playbooktest.VulnerablePackages)
	unproduced.catalog.RemoveType(playbooktest.WorkloadConfig)
	for _, tc := range []struct {
		name string
		f    fixtures
		want []string
	}{
		{"a type that two rules read, once", roleReview(), []string{playbooktest.Grants}},
		{"the findings type and an input's", cves(), []string{playbooktest.VulnerablePackages, playbooktest.WorkloadConfig}},
		{"types that nothing produces", unproduced, []string{playbooktest.VulnerablePackages, playbooktest.WorkloadConfig}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := tc.f.compile(t)
			require.Equal(t, tc.want, plan.Reads())

			plan.Reads()[0] = "changed"
			require.Equal(t, tc.want, plan.Reads(), "runs share a plan, so a caller gets a copy")
		})
	}
}

func TestResourcesOfFollowTheRecordsAndMatch(t *testing.T) {
	deployment := func(name string) playbook.Ref {
		return playbook.Ref{
			Cluster: clusterA, Group: playbooktest.Deployment.Group, Kind: playbooktest.Deployment.Kind, Namespace: teamA,
			Name: name,
		}
	}
	namespace := func(name string) playbook.Ref { return playbook.Ref{Cluster: clusterA, Kind: "Namespace", Name: name} }
	shop, canary := deployment("shop"), deployment("shop-canary")
	shopWithoutCluster, shopInClusterB := shop, shop
	shopWithoutCluster.Cluster, shopInClusterB.Cluster = "", "cluster-b"
	image := playbook.Ref{Group: "vexplain.bedag.ch", Kind: "Image", Name: "sha256:aa11"}
	pod := playbook.Ref{Cluster: clusterA, Kind: "Pod", Namespace: teamA, Name: "shop-1"}
	admin := playbook.Ref{Cluster: clusterA, Group: "rbac.authorization.k8s.io", Kind: "Role", Namespace: teamA, Name: "admin"}
	view := playbook.Ref{Cluster: clusterA, Group: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "view"}
	presence := []playbook.Record{{Resources: []playbook.Ref{shop, canary, pod}}, {Resources: []playbook.Ref{shop}}}

	prodLabels, scanLabels := labels.Set{"env": "prod"}, labels.Set{"scan": "enabled"}
	prod := &metav1.LabelSelector{MatchLabels: prodLabels}
	scanned := &metav1.LabelSelector{MatchLabels: scanLabels}
	prodClusters := func(f fixtures) { f.pb.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: prod} }
	scannedNamespaces := func(f fixtures) { f.pb.Spec.Match = &configv1alpha1.PlaybookMatch{Namespaces: scanned} }
	clusterRolesToo := func(f fixtures) {
		f.pb.Spec.Report = append(f.pb.Spec.Report, playbooktest.APIKind(playbooktest.ClusterRole))
		scannedNamespaces(f)
	}
	namespacesOnly := func(f fixtures) {
		f.pb.Spec.Report = []configv1alpha1.GroupKind{playbooktest.APIKind(playbooktest.Namespace)}
		scannedNamespaces(f)
	}
	clusterALabels := func(set labels.Set) playbooktest.Places {
		return playbooktest.Places{Clusters: map[string]labels.Set{clusterA: set}}
	}
	teamALabels := func(set labels.Set) playbooktest.Places {
		return playbooktest.Places{Namespaces: map[string]map[string]labels.Set{clusterA: {teamA: set}}}
	}
	unknown := playbooktest.Places{}

	tests := []struct {
		name     string
		fixtures func() fixtures
		change   func(fixtures)
		subject  playbook.Ref
		records  []playbook.Record
		places   playbooktest.Places
		want     []playbook.Ref
	}{
		{"the resources of its records of a report kind, each once", cves, nothing, image, presence, unknown,
			[]playbook.Ref{shop, canary}},
		{"resources that arrive out of order come sorted", cves, nothing, image,
			[]playbook.Record{{Resources: []playbook.Ref{shopInClusterB, canary}}, {Resources: []playbook.Ref{shop}}}, unknown,
			[]playbook.Ref{shop, canary, shopInClusterB}},
		{"a subject of a report kind is reported on itself", roleReview, nothing, admin, nil, unknown,
			[]playbook.Ref{admin}},
		{"a resource without a cluster is left out", cves, nothing, image,
			[]playbook.Record{{Resources: []playbook.Ref{shopWithoutCluster, canary}}}, unknown, []playbook.Ref{canary}},
		{"a cluster whose labels are selected", cves, prodClusters, image, presence,
			clusterALabels(prodLabels), []playbook.Ref{shop, canary}},
		{"a cluster whose labels aren't selected", cves, prodClusters, image, presence,
			clusterALabels(labels.Set{"env": "dev"}), nil},
		{"a cluster whose labels aren't known", cves, prodClusters, image, presence, unknown, nil},
		{"a namespace whose labels are selected", cves, scannedNamespaces, image, presence,
			teamALabels(scanLabels), []playbook.Ref{shop, canary}},
		{"a namespace whose labels aren't selected", cves, scannedNamespaces, image, presence,
			teamALabels(labels.Set{"scan": "disabled"}), nil},
		{"a namespace whose labels aren't known", cves, scannedNamespaces, image, presence, unknown, nil},
		{"a cluster-scoped resource is never left out by match.namespaces", roleReview, clusterRolesToo, view,
			[]playbook.Record{{Resources: []playbook.Ref{admin}}}, unknown, []playbook.Ref{view}},
		{"a Namespace is matched on its own labels", roleReview, namespacesOnly, admin,
			[]playbook.Record{{Resources: []playbook.Ref{namespace("team-b"), namespace(teamA)}}},
			teamALabels(scanLabels), []playbook.Ref{namespace(teamA)}},
		{"a plan that isn't Ready because its match doesn't parse ignores the match", cves,
			func(f fixtures) { f.pb.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: prod, Namespaces: near} },
			image, []playbook.Record{{Resources: []playbook.Ref{shop, canary, pod, shopWithoutCluster}}}, unknown,
			[]playbook.Ref{shop, canary}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.fixtures()
			tc.change(f)
			covered, _ := f.compile(t).ResourcesOf(tc.subject, tc.records, tc.places)
			require.Equal(t, tc.want, covered)
		})
	}
}

func TestAPlanNamesItsPlaybook(t *testing.T) {
	plan := roleReview().compile(t)
	require.Equal(t, "role-review", plan.Name())
	require.Equal(t, metav1.OwnerReference{
		APIVersion: "config.vexplain.bedag.ch/v1alpha1", Kind: "Playbook", Name: "role-review", UID: "role-review-uid",
	}, plan.Owner())
	require.Equal(t, playbooktest.Role, plan.Subject())
	require.False(t, plan.MatchesClusters())

	f := roleReview()
	f.pb.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{}}
	require.True(t, f.compile(t).MatchesClusters())
}

func TestAPlanSaysWhetherItMatchesNamespaces(t *testing.T) {
	for _, tc := range []struct {
		name  string
		match *configv1alpha1.PlaybookMatch
		want  bool
	}{
		{"match.namespaces", &configv1alpha1.PlaybookMatch{Namespaces: &metav1.LabelSelector{}}, true},
		{"match.clusters alone", &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{}}, false},
		{"no match", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := roleReview()
			f.pb.Spec.Match = tc.match
			require.Equal(t, tc.want, f.compile(t).MatchesNamespaces())
		})
	}
}

// An absent field stays absent: a Result's name and labels hash the JSON of a ref, which an empty string would change.
func TestARefKeepsItsAbsentFieldsAbsent(t *testing.T) {
	shop := fleetv1alpha1.ObjectRef{
		Cluster: ptr.To("cluster-a"), Group: ptr.To("apps"), Kind: "Deployment", Namespace: ptr.To("team-a"), Name: shopName,
	}
	image := fleetv1alpha1.ObjectRef{Group: ptr.To("vexplain.bedag.ch"), Kind: "Image", Name: "sha256:aa11"}
	require.Equal(t, playbook.Ref{Cluster: "cluster-a", Group: "apps", Kind: "Deployment", Namespace: "team-a", Name: "shop"},
		playbook.RefOf(shop))
	require.Equal(t, playbooktest.Deployment, playbook.RefOf(shop).GroupKind())
	for _, ref := range []fleetv1alpha1.ObjectRef{shop, image} {
		require.Equal(t, ref, playbook.RefOf(ref).ObjectRef())
	}
}

// A test may change the fixtures while the code under test reads them, as the test of a hub does while its engine runs.
// Each writer touches one fixture alone: a lock that both sides share would order the accesses that the race detector
// looks for.
func TestTheFixturesMayChangeWhileCodeReadsThem(t *testing.T) {
	concurrently := func(write, read func()) {
		var writer sync.WaitGroup
		writer.Go(func() {
			for range 50 {
				write()
			}
		})
		for range 50 {
			read()
		}
		writer.Wait()
	}
	t.Run("the catalog", func(t *testing.T) {
		catalog := playbooktest.NewCatalog()
		concurrently(func() { catalog.SetType(playbooktest.Grants, about(playbooktest.Role)) }, func() {
			_, err := playbook.Compile(playbooktest.RoleReview(), playbooktest.Rules(), catalog, 0, playbooktest.NewKinds())
			require.NoError(t, err)
		})
	})
	t.Run("the evidence", func(t *testing.T) {
		evidence := &playbooktest.Evidence{}
		concurrently(func() { evidence.Set(playbooktest.Grants, playbook.Record{Name: "grants"}) }, func() {
			_, err := evidence.About(t.Context(), playbooktest.Grants, playbook.Ref{})
			require.NoError(t, err)
		})
	})
}

func TestResourcesOfLetsAResourceWhoseLabelsAreUnknownWait(t *testing.T) {
	deployment := func(cluster, namespace string) playbook.Ref {
		return playbook.Ref{Cluster: cluster, Group: playbooktest.Deployment.Group, Kind: playbooktest.Deployment.Kind,
			Namespace: namespace, Name: "web"}
	}
	image := playbook.Ref{Group: "vexplain.bedag.ch", Kind: playbooktest.Image.Kind, Name: digest}
	prod := labels.Set{"tier": "prod"}
	t.Run("a namespace whose labels aren't known yet", func(t *testing.T) {
		f := cves()
		f.pb.Spec.Match = &configv1alpha1.PlaybookMatch{Namespaces: &metav1.LabelSelector{MatchLabels: prod}}
		places := playbooktest.Places{
			Clusters:   map[string]labels.Set{clusterB: {}},
			Namespaces: map[string]map[string]labels.Set{clusterB: {teamA: prod, "team-c": {"tier": "dev"}}},
		}
		records := []playbook.Record{{Resources: []playbook.Ref{
			deployment(clusterB, "team-c"), deployment(clusterB, "team-b"), deployment(clusterB, teamA),
		}}}
		covered, waiting := f.compile(t).ResourcesOf(image, records, places)
		require.Equal(t, []playbook.Ref{deployment(clusterB, teamA)}, covered)
		require.Equal(t, []playbook.Ref{deployment(clusterB, "team-b")}, waiting)
	})
	t.Run("a cluster whose labels aren't known yet", func(t *testing.T) {
		f := cves()
		f.pb.Spec.Match = &configv1alpha1.PlaybookMatch{Clusters: &metav1.LabelSelector{MatchLabels: prod}}
		places := playbooktest.Places{Clusters: map[string]labels.Set{clusterA: prod}}
		records := []playbook.Record{{Resources: []playbook.Ref{
			deployment(clusterB, teamA), deployment(clusterA, teamA),
		}}}
		covered, waiting := f.compile(t).ResourcesOf(image, records, places)
		require.Equal(t, []playbook.Ref{deployment(clusterA, teamA)}, covered)
		require.Equal(t, []playbook.Ref{deployment(clusterB, teamA)}, waiting)
	})
}

func TestTypesOf(t *testing.T) {
	f := cves()
	require.Equal(t, []string{playbooktest.VulnerablePackages, playbooktest.WorkloadConfig},
		playbook.TypesOf(f.pb, f.rules), "the findings type and an input's")
	f = roleReview()
	require.Equal(t, []string{playbooktest.Grants}, playbook.TypesOf(f.pb, f.rules), "a type of two rules, once")
	f = cves()
	require.Equal(t, []string{playbooktest.VulnerablePackages}, playbook.TypesOf(f.pb, nil), "a rule that isn't found")
}
