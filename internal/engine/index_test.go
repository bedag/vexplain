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

package engine_test

import (
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/engine"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
)

// The places, the Deployments and the playbooks of the fixtures.
const (
	clusterA   = "cluster-a"
	clusterB   = "cluster-b"
	teamA      = "team-a"
	shop       = "shop"
	shopCanary = "shop-canary"
	roleReview = "role-review"
	cves       = "cves"
)

// exposure is a type about a Deployment that no run reads.
const exposure = "example.exposure.v1alpha1"

// ref names the object name of kind.
func ref(cluster string, kind schema.GroupKind, namespace, name string) playbook.Ref {
	return playbook.Ref{Cluster: cluster, Group: kind.Group, Kind: kind.Kind, Namespace: namespace, Name: name}
}

// deployment names the Deployment name in team-a of cluster.
func deployment(cluster, name string) playbook.Ref {
	return ref(cluster, playbooktest.Deployment, teamA, name)
}

var (
	// admin is a subject of the role review.
	admin = ref(clusterA, playbooktest.Role, teamA, "admin")
	// image and otherImage are subjects of cves, each the same on every cluster.
	image      = ref("", playbooktest.Image, "", "sha256:aa11")
	otherImage = ref("", playbooktest.Image, "", "sha256:bb22")
	// host is what a key of host-answers names.
	host = ref("", playbooktest.Host, "", "a.example")
)

// record returns the record name of evidenceType about subject, delivered from the subject's cluster.
func record(name, evidenceType string, subject playbook.Ref) playbook.Record {
	return playbook.Record{
		Name: name, Type: evidenceType, Source: "test", ResourceVersion: "1", Cluster: subject.Cluster, Subject: subject,
	}
}

// compile compiles pb with the Rules, the catalog and the kinds of playbooktest.
func compile(t *testing.T, pb *configv1alpha1.Playbook) *playbook.Plan {
	t.Helper()
	plan, err := playbook.Compile(pb, playbooktest.Rules(), playbooktest.NewCatalog(), 0, playbooktest.NewKinds())
	require.NoError(t, err)
	return plan
}

// newEngine returns an engine over the stand-in catalog that holds the plans of pbs.
func newEngine(t *testing.T, pbs ...*configv1alpha1.Playbook) *engine.Engine {
	t.Helper()
	e := engine.New(engine.Options{Bodies: &Bodies{}, Places: playbooktest.Places{}})
	for _, pb := range pbs {
		e.SetPlan(compile(t, pb))
	}
	return e
}

// put is a record and the keys that putting it into the index returns.
type put struct {
	name   string
	record playbook.Record
	want   []engine.Key
}

// requireQueued puts the record of each of puts into e, in order, and requires the keys of each.
func requireQueued(t *testing.T, e *engine.Engine, puts []put) {
	t.Helper()
	for _, p := range puts {
		t.Run(p.name, func(t *testing.T) {
			require.ElementsMatch(t, p.want, e.Put(p.record).Keys)
		})
	}
}

func TestARecordQueuesItsSubjectForEveryPlaybookOfItsKind(t *testing.T) {
	audit := playbooktest.RoleReview()
	audit.Name = "role-audit"
	e := newEngine(t, playbooktest.RoleReview(), audit, playbooktest.CVEs())
	requireQueued(t, e, []put{
		{"grants of a Role", record("grants", playbooktest.Grants, admin),
			[]engine.Key{{Playbook: roleReview, Subject: admin}, {Playbook: audit.Name, Subject: admin}}},
		{"presence of an image", record("presence", playbooktest.Presence, image),
			[]engine.Key{{Playbook: cves, Subject: image}}},
		{"a record about a Deployment that no run read",
			record("config", playbooktest.WorkloadConfig, deployment(clusterA, shop)), nil},
	})
}

func TestARecordThatARunReadQueuesThatRun(t *testing.T) {
	e := newEngine(t, playbooktest.CVEs())
	k := engine.Key{Playbook: cves, Subject: image}
	e.Read(k, playbooktest.WorkloadConfig, playbooktest.Deployment, shop)
	e.Read(k, playbooktest.HostAnswers, playbooktest.Host, host.Name)
	requireQueued(t, e, []put{
		{"the workload config of shop in cluster-a",
			record("config-a", playbooktest.WorkloadConfig, deployment(clusterA, shop)), []engine.Key{k}},
		{"the workload config of shop in cluster-b",
			record("config-b", playbooktest.WorkloadConfig, deployment(clusterB, shop)), []engine.Key{k}},
		{"an answer about the host", record("answers", playbooktest.HostAnswers, host), []engine.Key{k}},
		{"the workload config of another Deployment",
			record("config-canary", playbooktest.WorkloadConfig, deployment(clusterA, shopCanary)), nil},
		{"another type about shop", record("exposure", exposure, deployment(clusterA, shop)), nil},
	})
}

func TestAMovedRecordQueuesBothSubjects(t *testing.T) {
	e := newEngine(t, playbooktest.RoleReview(), playbooktest.CVEs())
	t.Run("the subjects", func(t *testing.T) {
		adminInB := ref(clusterB, playbooktest.Role, teamA, "admin")
		e.Put(record("grants", playbooktest.Grants, admin))
		require.ElementsMatch(t,
			[]engine.Key{{Playbook: roleReview, Subject: admin}, {Playbook: roleReview, Subject: adminInB}},
			e.Put(record("grants", playbooktest.Grants, adminInB)).Keys)
	})
	t.Run("the runs that read either", func(t *testing.T) {
		readsShop := engine.Key{Playbook: cves, Subject: image}
		readsCanary := engine.Key{Playbook: cves, Subject: otherImage}
		e.Read(readsShop, playbooktest.WorkloadConfig, playbooktest.Deployment, shop)
		e.Read(readsCanary, playbooktest.WorkloadConfig, playbooktest.Deployment, shopCanary)
		e.Put(record("config", playbooktest.WorkloadConfig, deployment(clusterA, shop)))
		require.ElementsMatch(t, []engine.Key{readsShop, readsCanary},
			e.Put(record("config", playbooktest.WorkloadConfig, deployment(clusterA, shopCanary))).Keys)
	})
}

func TestADeletedRecordQueuesWhatItsPutQueued(t *testing.T) {
	e := newEngine(t, playbooktest.RoleReview(), playbooktest.CVEs())
	e.Read(engine.Key{Playbook: cves, Subject: image}, playbooktest.WorkloadConfig, playbooktest.Deployment, shop)
	for _, r := range []playbook.Record{
		record("grants", playbooktest.Grants, admin),
		record("presence", playbooktest.Presence, image),
		record("config", playbooktest.WorkloadConfig, deployment(clusterA, shop)),
	} {
		t.Run(r.Type, func(t *testing.T) {
			queued := e.Put(r).Keys
			require.NotEmpty(t, queued)
			require.ElementsMatch(t, queued, e.Delete(r.Name).Keys)
		})
	}
	t.Run("a record that the index doesn't hold", func(t *testing.T) {
		require.Equal(t, engine.Change{}, e.Delete("grants"))
	})
}

func TestTheStandInCatalogFollowsTheRecords(t *testing.T) {
	viewer := ref(clusterA, playbooktest.Role, teamA, "viewer")
	view := ref(clusterA, playbooktest.ClusterRole, "", "view")
	requireUnknown := func(t *testing.T, catalog playbook.Catalog, evidenceType string) {
		t.Helper()
		_, ok := catalog.Type(evidenceType)
		require.False(t, ok)
	}
	requireAbout := func(t *testing.T, catalog playbook.Catalog, evidenceType string, kind schema.GroupKind) {
		t.Helper()
		got, ok := catalog.Type(evidenceType)
		require.True(t, ok)
		require.Equal(t, playbook.Type{Subject: kind}, got)
	}

	t.Run("a type is known while a record of it is held", func(t *testing.T) {
		e := newEngine(t)
		requireUnknown(t, e.Catalog(), playbooktest.Grants)
		require.Equal(t, []string{playbooktest.Grants}, e.Put(record("grants-admin", playbooktest.Grants, admin)).Types,
			"its first record")
		requireAbout(t, e.Catalog(), playbooktest.Grants, playbooktest.Role)
		require.Empty(t, e.Put(record("grants-viewer", playbooktest.Grants, viewer)).Types, "another record")
		require.Empty(t, e.Delete("grants-viewer").Types, "a record that leaves another")
		require.Equal(t, []string{playbooktest.Grants}, e.Delete("grants-admin").Types, "its last record")
		requireUnknown(t, e.Catalog(), playbooktest.Grants)
	})
	t.Run("a kind is introduced while a record is about it", func(t *testing.T) {
		e := newEngine(t)
		images := []schema.GroupKind{playbooktest.Image}
		require.False(t, e.Catalog().Introduced(playbooktest.Image))
		require.Equal(t, images, e.Put(record("presence", playbooktest.Presence, image)).Kinds, "the first record about it")
		require.True(t, e.Catalog().Introduced(playbooktest.Image))
		require.Empty(t, e.Put(record("findings", playbooktest.VulnerablePackages, otherImage)).Kinds,
			"another record about it")
		require.Empty(t, e.Delete("presence").Kinds, "a record that leaves another")
		require.Equal(t, images, e.Delete("findings").Kinds, "the last record about it")
		require.False(t, e.Catalog().Introduced(playbooktest.Image))
	})
	t.Run("a type about two kinds is unknown", func(t *testing.T) {
		e := newEngine(t)
		e.Put(record("attest-admin", playbooktest.Attest, admin))
		require.Equal(t, []string{playbooktest.Attest}, e.Put(record("attest-view", playbooktest.Attest, view)).Types,
			"a record about a second kind")
		requireUnknown(t, e.Catalog(), playbooktest.Attest)
		require.Equal(t, []string{playbooktest.Attest}, e.Delete("attest-view").Types, "the second kind gone")
		requireAbout(t, e.Catalog(), playbooktest.Attest, playbooktest.Role)
	})
	t.Run("a record that changes kind changes its type and both kinds", func(t *testing.T) {
		e := newEngine(t)
		e.Put(record("attest", playbooktest.Attest, admin))
		c := e.Put(record("attest", playbooktest.Attest, view))
		require.Equal(t, []string{playbooktest.Attest}, c.Types)
		require.ElementsMatch(t, []schema.GroupKind{playbooktest.Role, playbooktest.ClusterRole}, c.Kinds)
		requireAbout(t, e.Catalog(), playbooktest.Attest, playbooktest.ClusterRole)
		require.False(t, e.Catalog().Introduced(playbooktest.Role))
	})
	t.Run("no record expires", func(t *testing.T) {
		e := newEngine(t)
		e.Put(record("presence", playbooktest.Presence, image))
		require.Zero(t, e.Catalog().MaxAge(playbooktest.Presence, "test"))
	})
	t.Run("it is synced once the engine is", func(t *testing.T) {
		e := newEngine(t)
		require.False(t, e.Catalog().Synced())
		e.MarkSynced()
		require.True(t, e.Catalog().Synced())
	})
}

func TestAGivenCatalogReplacesTheStandIn(t *testing.T) {
	catalog := playbooktest.NewCatalog()
	e := engine.New(engine.Options{Catalog: catalog})
	require.Same(t, catalog, e.Catalog())
	c := e.Put(record("grants", playbooktest.Grants, admin))
	require.Empty(t, c.Types, "no type of the stand-in changes")
	require.Empty(t, c.Kinds, "no kind of the stand-in changes")
	require.Zero(t, e.CatalogGeneration())
}

func TestTheCatalogGenerationMovesWithEveryChangeOfTheStandIn(t *testing.T) {
	e := newEngine(t, playbooktest.RoleReview())
	viewer := ref(clusterA, playbooktest.Role, teamA, "viewer")
	view := ref(clusterA, playbooktest.ClusterRole, "", "view")
	put := func(name, evidenceType string, subject playbook.Ref) func() engine.Change {
		return func() engine.Change { return e.Put(record(name, evidenceType, subject)) }
	}
	nothing := func(do func()) func() engine.Change {
		return func() engine.Change { do(); return engine.Change{} }
	}
	for _, step := range []struct {
		name  string
		do    func() engine.Change
		moves bool
	}{
		{"a type's and a kind's first record", put("grants-admin", playbooktest.Grants, admin), true},
		{"another record of the type about the kind", put("grants-viewer", playbooktest.Grants, viewer), false},
		{"another type's first record, about another kind", put("attest-view", playbooktest.Attest, view), true},
		{"a type's record about a second kind that another type introduced", put("grants-view", playbooktest.Grants, view),
			true},
		{"a third kind's first record, of a type whose kinds disagree",
			put("grants-shop", playbooktest.Grants, deployment(clusterA, shop)), true},
		{"a record that leaves the type and its kind as they were",
			func() engine.Change { return e.Delete("grants-viewer") }, false},
		{"a plan, a run's read and the load", nothing(func() {
			e.SetPlan(compile(t, playbooktest.CVEs()))
			e.Read(engine.Key{Playbook: cves, Subject: image}, playbooktest.WorkloadConfig, playbooktest.Deployment, shop)
			e.MarkSynced()
		}), false},
	} {
		t.Run(step.name, func(t *testing.T) {
			was := e.CatalogGeneration()
			c := step.do()
			require.Equal(t, step.moves, len(c.Types)+len(c.Kinds) > 0, "what the change names")
			require.Equal(t, step.moves, e.CatalogGeneration() != was, "whether the generation moved")
		})
	}
}

func TestSetPlanQueuesItsSubjectsAndThoseOfTheKindItHad(t *testing.T) {
	e := newEngine(t)
	presenceInB := record("presence-b", playbooktest.Presence, image)
	presenceInB.Cluster = clusterB
	for _, r := range []playbook.Record{
		record("presence-a", playbooktest.Presence, image),
		presenceInB,
		record("presence-other", playbooktest.Presence, otherImage),
		record("grants", playbooktest.Grants, admin),
	} {
		e.Put(r)
	}
	images := []engine.Key{{Playbook: cves, Subject: image}, {Playbook: cves, Subject: otherImage}}
	require.ElementsMatch(t, images, e.SetPlan(compile(t, playbooktest.CVEs())), "every image, each once")

	// Each change of the spec gives the playbook a new generation, as the API server does.
	aboutRoles := playbooktest.CVEs()
	aboutRoles.Spec.Subject = playbooktest.APIKind(playbooktest.Role)
	aboutRoles.Generation = 1
	roles := []engine.Key{{Playbook: cves, Subject: admin}}
	require.ElementsMatch(t, slices.Concat(images, roles), e.SetPlan(compile(t, aboutRoles)), "the images and the roles")
	aboutRoles.Generation = 2
	require.ElementsMatch(t, roles, e.SetPlan(compile(t, aboutRoles)), "the roles alone, once it was about roles")
	require.Empty(t, e.Put(record("presence-a", playbooktest.Presence, image)).Keys,
		"an image's record no longer queues it")
}

// A plan compiled from what the last plan was compiled from, as when the Playbook controller looks at a playbook again
// after a while, judges every subject as the last did, so it queues no run. Any change of what it is compiled from
// queues its subjects.
func TestSetPlanQueuesNothingForAPlanCompiledFromTheSameInputs(t *testing.T) {
	type inputs struct {
		pb         *configv1alpha1.Playbook
		rules      map[string]*configv1alpha1.Rule
		generation uint64 // the catalog's
		kinds      playbooktest.Kinds
	}
	for _, tc := range []struct {
		name   string
		change func(in *inputs)
		queued bool
	}{
		{"nothing", func(*inputs) {}, false},
		{"the Playbook's generation", func(in *inputs) { in.pb.Generation++ }, true},
		{"the Playbook, deleted and created again", func(in *inputs) { in.pb.UID = "role-review-uid-2" }, true},
		{"a Rule's generation", func(in *inputs) { in.rules[playbooktest.ReadOnly].Generation++ }, true},
		{"a Rule, deleted and created again", func(in *inputs) { in.rules[playbooktest.ReadOnly].UID = "read-only-uid-2" }, true},
		{"a Rule gone", func(in *inputs) { delete(in.rules, playbooktest.ReadOnly) }, true},
		{"the catalog's generation", func(in *inputs) { in.generation++ }, true},
		{"what the platform's kinds answer", func(in *inputs) { delete(in.kinds, playbooktest.Role) }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine(t)
			e.Put(record("grants", playbooktest.Grants, admin))
			in := &inputs{pb: playbooktest.RoleReview(), rules: playbooktest.Rules(), generation: 1, kinds: playbooktest.NewKinds()}
			in.pb.Generation = 1
			compiled := func() *playbook.Plan {
				plan, err := playbook.Compile(in.pb, in.rules, playbooktest.NewCatalog(), in.generation, in.kinds)
				require.NoError(t, err)
				return plan
			}
			require.NotEmpty(t, e.SetPlan(compiled()), "the first plan")
			tc.change(in)
			require.Equal(t, tc.queued, len(e.SetPlan(compiled())) > 0)
		})
	}
}

func TestMarkSyncedQueuesEverySubjectOfEveryPlan(t *testing.T) {
	e := newEngine(t, playbooktest.RoleReview(), playbooktest.CVEs())
	for _, r := range []playbook.Record{
		record("grants", playbooktest.Grants, admin),
		record("presence", playbooktest.Presence, image),
		record("config", playbooktest.WorkloadConfig, deployment(clusterA, shop)),
		record("presence-other", playbooktest.Presence, otherImage),
	} {
		e.Put(r)
	}
	e.Delete("presence-other") // a subject whose records went is none
	require.ElementsMatch(t, []engine.Key{{Playbook: roleReview, Subject: admin}, {Playbook: cves, Subject: image}},
		e.MarkSynced())
}

func TestAChangedSpokeQueuesThePlaybooksThatMatchClusters(t *testing.T) {
	inProduction := playbooktest.CVEs()
	inProduction.Spec.Match = &configv1alpha1.PlaybookMatch{
		Clusters: &metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
	}
	e := newEngine(t, playbooktest.RoleReview(), inProduction)
	e.Put(record("grants", playbooktest.Grants, admin))
	e.Put(record("presence", playbooktest.Presence, image))
	require.ElementsMatch(t, []engine.Key{{Playbook: cves, Subject: image}}, e.ClusterChanged(clusterA))
}

func TestNamespaceChangedKeysThePlansThatMatchNamespaces(t *testing.T) {
	scanned := playbooktest.CVEs()
	scanned.Spec.Match = &configv1alpha1.PlaybookMatch{
		Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{"scan": "enabled"}},
	}
	for _, tc := range []struct {
		name string
		pbs  []*configv1alpha1.Playbook
		want []engine.Key
	}{
		{"a plan that matches namespaces", []*configv1alpha1.Playbook{playbooktest.RoleReview(), scanned},
			[]engine.Key{{Playbook: cves, Subject: image}}},
		{"no such plan", []*configv1alpha1.Playbook{playbooktest.RoleReview(), playbooktest.CVEs()}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEngine(t, tc.pbs...)
			e.Put(record("grants", playbooktest.Grants, admin))
			e.Put(record("presence", playbooktest.Presence, image))
			require.ElementsMatch(t, tc.want, e.NamespaceChanged())
		})
	}
}

func TestPlaybooksReadingNamesThePlansThatReadATypes(t *testing.T) {
	e := newEngine(t, playbooktest.RoleReview(), playbooktest.CVEs())
	for _, tc := range []struct {
		name  string
		types []string
		want  []string
	}{
		{"an input's type", []string{playbooktest.Grants}, []string{roleReview}},
		{"the findings type", []string{playbooktest.VulnerablePackages}, []string{cves}},
		{"a type of each", []string{playbooktest.Grants, playbooktest.WorkloadConfig}, []string{roleReview, cves}},
		{"a type that only gives resources", []string{playbooktest.Presence}, nil},
		{"no type", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ElementsMatch(t, tc.want, e.PlaybooksReading(tc.types))
		})
	}
}

func TestPlaybooksNamingNamesThePlansOfAKind(t *testing.T) {
	e := newEngine(t, playbooktest.RoleReview(), playbooktest.CVEs())
	for _, tc := range []struct {
		name  string
		kinds []schema.GroupKind
		want  []string
	}{
		{"a subject kind that is also a report kind", []schema.GroupKind{playbooktest.Role}, []string{roleReview}},
		{"a subject kind alone", []schema.GroupKind{playbooktest.Image}, []string{cves}},
		{"a report kind alone", []schema.GroupKind{playbooktest.Deployment}, []string{cves}},
		{"a kind of each", []schema.GroupKind{playbooktest.Image, playbooktest.Role}, []string{roleReview, cves}},
		{"a kind that no playbook names", []schema.GroupKind{playbooktest.Namespace}, nil},
		{"no kind", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ElementsMatch(t, tc.want, e.PlaybooksNaming(tc.kinds))
		})
	}
}

func TestALookupFindsTheRightRecordsAfterAMoveOrADelete(t *testing.T) {
	e := newEngine(t)
	shopInA, shopInB, canaryInA := deployment(clusterA, shop), deployment(clusterB, shop), deployment(clusterA, shopCanary)
	about := func(subject playbook.Ref) []string { return e.RecordsAbout(subject) }
	configsOf := func(name string) []string {
		return e.RecordsMatching(playbooktest.WorkloadConfig, playbooktest.Deployment, name)
	}
	const configA, configB, exposureA = "config-a", "config-b", "exposure-a"
	e.Put(record(configA, playbooktest.WorkloadConfig, shopInA))
	e.Put(record(configB, playbooktest.WorkloadConfig, shopInB))
	e.Put(record(exposureA, exposure, shopInA))
	require.Equal(t, []string{configA, exposureA}, about(shopInA), "a subject's records, of every type")
	require.Equal(t, []string{configA, configB}, configsOf(shop), "a key's records, of its type, in every cluster")

	e.Put(record(configA, playbooktest.WorkloadConfig, canaryInA))
	require.Equal(t, []string{exposureA}, about(shopInA), "the subject that a record left")
	require.Equal(t, []string{configA}, about(canaryInA), "the subject that a record moved to")
	require.Equal(t, []string{configB}, configsOf(shop), "the key that a record left")
	require.Equal(t, []string{configA}, configsOf(shopCanary), "the key that a record moved to")

	e.Delete(configB)
	e.Delete(exposureA)
	require.Empty(t, about(shopInB), "a subject whose record went")
	require.Empty(t, about(shopInA), "a subject whose last record went")
	require.Empty(t, configsOf(shop), "a key whose records went")
	require.Equal(t, []string{configA}, about(canaryInA), "a record that stays")
}

func TestPutHoldsACopyOfTheEnvelopeWithoutItsData(t *testing.T) {
	e := newEngine(t)
	r := record("presence", playbooktest.Presence, image)
	r.Data = map[string]any{"workloads": []any{shop}}
	r.Resources = []playbook.Ref{deployment(clusterA, shop)}
	r.CoveragePercent = ptr.To[int32](100)
	e.Put(r)
	r.Resources[0] = deployment(clusterA, shopCanary)
	*r.CoveragePercent = 50

	held, ok := e.Held("presence")
	require.True(t, ok)
	require.Nil(t, held.Data, "the index holds envelopes alone")
	require.Equal(t, []playbook.Ref{deployment(clusterA, shop)}, held.Resources, "the resources as they were put")
	require.Equal(t, ptr.To[int32](100), held.CoveragePercent, "the coverage as it was put")
}

func TestVersionIsTheIndexedResourceVersion(t *testing.T) {
	e := newEngine(t)
	_, ok := e.Version("grants")
	require.False(t, ok, "before its record")
	r := record("grants", playbooktest.Grants, admin)
	for _, version := range []string{"1", "2"} {
		r.ResourceVersion = version
		e.Put(r)
		got, ok := e.Version("grants")
		require.True(t, ok)
		require.Equal(t, version, got)
	}
	e.Delete("grants")
	_, ok = e.Version("grants")
	require.False(t, ok, "after its record went")
}

func TestADeletedPlanQueuesNothing(t *testing.T) {
	e := newEngine(t, playbooktest.RoleReview(), playbooktest.CVEs())
	k := engine.Key{Playbook: cves, Subject: image}
	e.Read(k, playbooktest.WorkloadConfig, playbooktest.Deployment, shop)
	e.DeletePlan(cves)
	e.Read(k, playbooktest.HostAnswers, playbooktest.Host, host.Name) // a run that was under way when its plan went
	require.Empty(t, e.Put(record("presence", playbooktest.Presence, image)).Keys, "its subject's records")
	require.Empty(t, e.Put(record("config", playbooktest.WorkloadConfig, deployment(clusterA, shop))).Keys,
		"the records that its runs read")
	require.Empty(t, e.Put(record("answers", playbooktest.HostAnswers, host)).Keys,
		"a record that a run under way at its deletion read")
	require.Empty(t, e.PlaybooksReading([]string{playbooktest.VulnerablePackages}))
	require.ElementsMatch(t, []engine.Key{{Playbook: roleReview, Subject: admin}},
		e.Put(record("grants", playbooktest.Grants, admin)).Keys, "another plan")
}

func TestTheEngineServesWorkersAtOnce(t *testing.T) {
	e := newEngine(t, playbooktest.RoleReview())
	plan := compile(t, playbooktest.CVEs())
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			name := fmt.Sprintf("grants-%d", i)
			k := engine.Key{Playbook: cves, Subject: image}
			for range 50 {
				e.SetPlan(plan)
				e.Read(k, playbooktest.WorkloadConfig, playbooktest.Deployment, shop)
				e.Put(record(name, playbooktest.Grants, admin))
				e.Version(name)
				e.RecordsAbout(admin)
				e.RecordsMatching(playbooktest.Grants, playbooktest.Role, admin.Name)
				e.CatalogGeneration()
				e.Catalog().Type(playbooktest.Grants)
				e.Catalog().Introduced(playbooktest.Role)
				e.Catalog().Synced()
				e.PlaybooksReading([]string{playbooktest.Grants})
				e.ClusterChanged(clusterA)
				e.NamespaceChanged()
				e.MarkSynced()
				e.Delete(name)
				e.DeletePlan(cves)
			}
		})
	}
	wg.Wait()
	_, ok := e.Catalog().Type(playbooktest.Grants)
	require.False(t, ok, "every record went")
}
