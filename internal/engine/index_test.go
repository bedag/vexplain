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
	plan, err := playbook.Compile(pb, playbooktest.Rules(), playbooktest.NewCatalog(), playbooktest.NewKinds())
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
		require.False(t, e.Catalog().Introduced(playbooktest.Image))
		e.Put(record("presence", playbooktest.Presence, image))
		require.True(t, e.Catalog().Introduced(playbooktest.Image))
		e.Delete("presence")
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
	t.Run("a record that changes kind changes its type", func(t *testing.T) {
		e := newEngine(t)
		e.Put(record("attest", playbooktest.Attest, admin))
		require.Equal(t, []string{playbooktest.Attest}, e.Put(record("attest", playbooktest.Attest, view)).Types)
		requireAbout(t, e.Catalog(), playbooktest.Attest, playbooktest.ClusterRole)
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
	require.Empty(t, e.Put(record("grants", playbooktest.Grants, admin)).Types, "no type of the stand-in changes")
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

	aboutRoles := playbooktest.CVEs()
	aboutRoles.Spec.Subject = playbooktest.APIKind(playbooktest.Role)
	roles := []engine.Key{{Playbook: cves, Subject: admin}}
	require.ElementsMatch(t, slices.Concat(images, roles), e.SetPlan(compile(t, aboutRoles)), "the images and the roles")
	require.ElementsMatch(t, roles, e.SetPlan(compile(t, aboutRoles)), "the roles alone, once it was about roles")
	require.Empty(t, e.Put(record("presence-a", playbooktest.Presence, image)).Keys,
		"an image's record no longer queues it")
}

func TestMarkSyncedQueuesEverySubjectOfEveryPlan(t *testing.T) {
	e := newEngine(t, playbooktest.RoleReview(), playbooktest.CVEs())
	for _, r := range []playbook.Record{
		record("grants", playbooktest.Grants, admin),
		record("presence", playbooktest.Presence, image),
		record("config", playbooktest.WorkloadConfig, deployment(clusterA, shop)),
	} {
		e.Put(r)
	}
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
	e.Read(engine.Key{Playbook: cves, Subject: image}, playbooktest.WorkloadConfig, playbooktest.Deployment, shop)
	e.DeletePlan(cves)
	require.Empty(t, e.Put(record("presence", playbooktest.Presence, image)).Keys, "its subject's records")
	require.Empty(t, e.Put(record("config", playbooktest.WorkloadConfig, deployment(clusterA, shop))).Keys,
		"the records that its runs read")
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
				e.Catalog().Type(playbooktest.Grants)
				e.Catalog().Introduced(playbooktest.Role)
				e.Catalog().Synced()
				e.PlaybooksReading([]string{playbooktest.Grants})
				e.ClusterChanged(clusterA)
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
