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

// newEngine returns an engine over playbooktest's catalog that holds the plans of pbs.
func newEngine(t *testing.T, pbs ...*configv1alpha1.Playbook) *engine.Engine {
	t.Helper()
	e := engine.New(engine.Options{Bodies: &Bodies{}, Places: playbooktest.Places{}, Catalog: playbooktest.NewCatalog()})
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

// A collector that goes out of reach, or comes back, makes its records from its cluster stale, or fresh: each run that a
// change of one of them would queue runs again.
func TestSourceChangedQueuesTheSubjectsOfItsRecords(t *testing.T) {
	e := newEngine(t, playbooktest.RoleReview(), playbooktest.CVEs())
	from := func(source, cluster string, r playbook.Record) playbook.Record {
		r.Source, r.Cluster = source, cluster
		return r
	}
	// The role review of admin read shop's config.
	readsShop := engine.Key{Playbook: roleReview, Subject: admin}
	e.Read(readsShop, playbooktest.WorkloadConfig, playbooktest.Deployment, shop)
	for _, r := range []playbook.Record{
		from("workloads", clusterA, record("presence-a", playbooktest.Presence, image)),
		from("workloads", clusterA, record("config", playbooktest.WorkloadConfig, deployment(clusterA, shop))),
		from("workloads", clusterB, record("presence-b", playbooktest.Presence, otherImage)),
		from("rbac", clusterA, record("grants", playbooktest.Grants, admin)),
	} {
		e.Put(r)
	}
	require.ElementsMatch(t, []engine.Key{{Playbook: cves, Subject: image}, readsShop},
		e.SourceChanged("workloads", clusterA), "the image that its record is about, and the run that read its config")
	require.ElementsMatch(t, []engine.Key{{Playbook: cves, Subject: otherImage}}, e.SourceChanged("workloads", clusterB),
		"its records from another cluster")
	require.Empty(t, e.SourceChanged("workloads", ""), "the hub's collector of the name, which delivered none")
	require.Empty(t, e.SourceChanged("scanner", clusterA), "a collector without records")
}

func TestSetPlanQueuesTheSubjectsOfItsKind(t *testing.T) {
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
			presence := record("presence", playbooktest.Presence, image)
			presence.Cluster = clusterA
			e.Put(presence)
			require.ElementsMatch(t, tc.want, e.NamespaceChanged(clusterA))
		})
	}
}

// A change of a cluster's namespaces can change only which of its own resources a plan covers: it queues the subjects
// with a record from the cluster, or one that names a resource in it, and no other cluster's.
func TestNamespaceChangedQueuesOnlyTheSubjectsWithResourcesInThatCluster(t *testing.T) {
	scanned := playbooktest.CVEs()
	scanned.Spec.Match = &configv1alpha1.PlaybookMatch{
		Namespaces: &metav1.LabelSelector{MatchLabels: map[string]string{"scan": "enabled"}},
	}
	e := newEngine(t, playbooktest.RoleReview(), scanned)
	e.Put(record("grants", playbooktest.Grants, admin))
	fromA := record("presence-a", playbooktest.Presence, image)
	fromA.Cluster, fromA.Resources = clusterA, []playbook.Ref{deployment(clusterA, shop)}
	e.Put(fromA)
	namingB := record("presence-b", playbooktest.Presence, otherImage) // the hub's own, about cluster-b's Deployment
	namingB.Resources = []playbook.Ref{deployment(clusterB, shop)}
	e.Put(namingB)

	require.ElementsMatch(t, []engine.Key{{Playbook: cves, Subject: otherImage}}, e.NamespaceChanged(clusterB))
	require.ElementsMatch(t, []engine.Key{{Playbook: cves, Subject: image}}, e.NamespaceChanged(clusterA))
	require.Empty(t, e.NamespaceChanged("cluster-c"))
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

	held, ok := e.Envelope("presence")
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
				e.SourceChanged("test", clusterA)
				e.PlaybooksReading([]string{playbooktest.Grants})
				e.ClusterChanged(clusterA)
				e.NamespaceChanged(clusterA)
				e.MarkSynced()
				e.Delete(name)
				e.DeletePlan(cves)
			}
		})
	}
	wg.Wait()
	require.Empty(t, e.RecordsAbout(admin), "every record went")
}
