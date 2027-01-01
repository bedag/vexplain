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

package catalog_test

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/cel/common"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
	"github.com/bedag/vexplain/internal/rules"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/evidence"
)

// The types of the fixtures.
const (
	presence           = "ch.bedag.vexplain.presence.v1"
	sbom               = "ch.bedag.vexplain.sbom.v1"
	vulnerablePackages = "ch.bedag.vexplain.vulnerable-packages.v1"
	grants             = "example.grants.v1alpha1"
)

// The names of the fixtures' collectors.
const (
	workloadsName = "workloads"
	scannerName   = "scanner"
)

// The clusters that the fixtures' heartbeats come from: the hub's collectors' name none, and the hub's own cluster has
// its default name.
const (
	hub      = ""
	local    = "local"
	clusterA = "cluster-a"
	clusterB = "cluster-b"
)

// The schemas of the fixtures' types.
const (
	presenceSchema = `{"type": "object", "properties": {"running": {"type": "array", "items": {"type": "string"}}}}`
	sbomSchema     = `{"type": "object", "properties": {"packages": {"type": "array", "items": {"type": "string"}}}}`
	grantsSchema   = `{"type": "object", "properties": {"rules": {"type": "array", "items": {"type": "string"}}}}`
)

// grace is how long the fixtures' heartbeats stay fresh: a Collector's default.
const grace = 300 * time.Second

var (
	image       = schema.GroupKind{Group: "vexplain.bedag.ch", Kind: "Image"}
	deployment  = schema.GroupKind{Group: "apps", Kind: "Deployment"}
	role        = schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "Role"}
	clusterRole = schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "ClusterRole"}
	// t0 is when the fixtures' heartbeats are first renewed.
	t0 = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
)

// beat returns the heartbeat of the Collector name from cluster, renewed at renewed, which declares what
// records.DeclarationOf gives for capabilities and feeds, with the default grace.
func beat(name, cluster string, renewed time.Time, capabilities collector.Capabilities,
	feeds ...collector.Feed) catalog.Heartbeat {
	c := &configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: name}}
	d := records.Declared{Version: "1.0.0", Feeds: feeds, Capabilities: capabilities}
	return catalog.Heartbeat{
		Name:        fmt.Sprintf("%s-%s", name, cluster),
		Collector:   catalog.Collector{Source: name, Cluster: cluster},
		Time:        renewed,
		Declaration: records.DeclarationOf(c, &d, records.Stream{State: "Live", Since: renewed}),
	}
}

// workloads is the heartbeat of the collector of the hub's own cluster that introduces the images and says where each
// runs, renewed at renewed.
func workloads(renewed time.Time) catalog.Heartbeat {
	return beat(workloadsName, local, renewed, collector.Capabilities{
		Kinds: []collector.Kind{{GroupKind: image, Key: "digest", Scope: collector.KindScopeFleet}},
		Produces: []collector.EvidenceType{{
			Type: presence, Subjects: []schema.GroupKind{image}, Resources: []schema.GroupKind{deployment},
			Schema: []byte(presenceSchema), MaxAge: time.Hour,
		}},
	})
}

// scanner is the heartbeat of the hub's collector that scans each image into an SBOM, which stays current until
// replaced, renewed at renewed.
func scanner(renewed time.Time) catalog.Heartbeat {
	return beat(scannerName, hub, renewed, collector.Capabilities{
		Produces: []collector.EvidenceType{{Type: sbom, Subjects: []schema.GroupKind{image}, Schema: []byte(sbomSchema)}},
		Operations: []collector.Operation{{
			Name: "scan", Subject: image, Produces: []string{sbom}, When: collector.WhenEverySubject,
			Consumes: []collector.Consumed{{Type: presence, OnChange: collector.OnChangeIgnore}},
		}},
	})
}

// declaring is the heartbeat of the Collector name from cluster, renewed at renewed, which declares the grants about
// subjects, with jsonSchema, "" for none, and maxAge.
func declaring(name, cluster string, renewed time.Time, jsonSchema string, maxAge time.Duration,
	subjects ...schema.GroupKind) catalog.Heartbeat {
	t := collector.EvidenceType{Type: grants, Subjects: subjects, MaxAge: maxAge}
	if jsonSchema != "" {
		t.Schema = []byte(jsonSchema)
	}
	return beat(name, cluster, renewed, collector.Capabilities{Produces: []collector.EvidenceType{t}})
}

// introducing is the heartbeat of the Collector name from cluster, renewed at t0, which introduces the images in scope.
func introducing(name, cluster string, scope collector.KindScope) catalog.Heartbeat {
	return beat(name, cluster, t0, collector.Capabilities{
		Kinds: []collector.Kind{{GroupKind: image, Key: "digest", Scope: scope}},
	})
}

func TestTheCatalogIsTheUnionOfFreshDeclarations(t *testing.T) {
	c := catalog.New()
	require.Equal(t, catalog.Changes{Types: []string{presence}, Kinds: []schema.GroupKind{image}}, c.Put(workloads(t0), t0))
	require.Equal(t, catalog.Changes{Types: []string{sbom}}, c.Put(scanner(t0), t0))

	for evidenceType, field := range map[string]string{presence: "running", sbom: "packages"} {
		got, ok := c.Type(evidenceType)
		require.True(t, ok, evidenceType)
		require.Equal(t, []schema.GroupKind{image}, got.Subjects, evidenceType)
		require.Empty(t, got.Conflict, evidenceType)
		require.NotNil(t, got.Schema, "%s is typed", evidenceType)
		require.Contains(t, got.Schema.Properties(), field, evidenceType)
	}
	require.True(t, c.Introduced(image))
	require.False(t, c.Introduced(deployment), "a kind that a type names as a resource")
	require.Equal(t, time.Hour, c.MaxAge(presence, "workloads"))
	require.Zero(t, c.MaxAge(sbom, "scanner"), "current until replaced")
	_, ok := c.Type(grants)
	require.False(t, ok, "a type that no collector declares")
}

// A stale heartbeat keeps its declaration: its collector still produces its types, whose records count as stale, so
// nothing in the catalog's answers changes but its freshness. Only a deleted heartbeat takes the declaration out.
func TestAStaleHeartbeatKeepsItsDeclaration(t *testing.T) {
	ofWorkloads := catalog.Collector{Source: workloadsName, Cluster: local}
	ofScanner := catalog.Collector{Source: scannerName, Cluster: hub}
	presenceAndImages := catalog.Changes{Types: []string{presence}, Kinds: []schema.GroupKind{image}}
	c := catalog.New()
	c.Put(workloads(t0), t0)
	c.Put(scanner(t0), t0)
	_, flipped := c.Tick(t0)
	require.ElementsMatch(t, []catalog.Collector{ofWorkloads, ofScanner}, flipped, "the first fresh heartbeat of each")
	require.False(t, c.Fresh("workloads", clusterA, t0), "another cluster's collector of the name")
	require.False(t, c.Fresh("vulnerabilities", hub, t0), "a collector without a heartbeat")

	edge := t0.Add(grace - time.Second)
	c.Put(scanner(edge), edge) // the scanner is renewed, and workloads isn't
	changes, flipped := c.Tick(edge)
	require.Zero(t, changes, "a heartbeat younger than its grace is fresh")
	require.Empty(t, flipped)
	require.True(t, c.Fresh("workloads", local, edge))

	later := t0.Add(grace) // workloads' heartbeat is as old as its grace: stale
	generation := c.Generation()
	changes, flipped = c.Tick(later)
	require.Zero(t, changes, "a stale heartbeat changes no answer but its freshness")
	require.Equal(t, generation, c.Generation())
	require.Equal(t, []catalog.Collector{ofWorkloads}, flipped)
	got, ok := c.Type(presence)
	require.True(t, ok, "the stale heartbeat still produces its type")
	require.Contains(t, got.Schema.Properties(), "running", "typed by the stale declaration")
	require.True(t, c.Introduced(image))
	require.Equal(t, time.Hour, c.MaxAge(presence, "workloads"))
	require.False(t, c.Fresh("workloads", local, later))
	require.True(t, c.Fresh("scanner", hub, later))
	expiry, ok := c.Expiry("workloads", local)
	require.True(t, ok)
	require.Equal(t, later, expiry, "since when it is stale")

	t.Run("a renewal makes it fresh again", func(t *testing.T) {
		require.Zero(t, c.Put(workloads(later), later), "the declaration it had")
		_, ok := c.Type(presence)
		require.True(t, ok)
		require.True(t, c.Introduced(image))
		require.True(t, c.Fresh("workloads", local, later))
		_, flipped := c.Tick(later)
		require.Equal(t, []catalog.Collector{ofWorkloads}, flipped)
	})
	t.Run("a deleted heartbeat takes it out", func(t *testing.T) {
		require.Equal(t, presenceAndImages, c.Delete(workloads(later).Name, later))
		require.False(t, c.Fresh("workloads", local, later))
		_, flipped := c.Tick(later)
		require.Equal(t, []catalog.Collector{ofWorkloads}, flipped)
		require.Zero(t, c.Delete(workloads(later).Name, later), "a heartbeat that the catalog no longer holds")
	})
}

// A renewal that is dated ahead counts from when the catalog first hears of it, so that a clock that runs ahead keeps
// no collector alive that is gone. An informer tells every heartbeat again once it lists anew, which renews nothing,
// also once the clock has passed the renewal's date.
func TestARenewalDatedAheadCountsFromNow(t *testing.T) {
	const day = 24 * time.Hour
	c := catalog.New()
	fresh := func(at time.Time) bool { return c.Fresh(workloadsName, local, at) }
	c.Put(workloads(t0.Add(day)), t0)
	require.True(t, fresh(t0.Add(grace-time.Second)))
	require.False(t, fresh(t0.Add(grace)))
	require.Equal(t, t0.Add(grace), c.NextExpiry(t0))

	for _, later := range []time.Duration{time.Second, day + time.Second} {
		c.Put(workloads(t0.Add(day)), t0.Add(later))
		expiry, ok := c.Expiry(workloadsName, local)
		require.True(t, ok)
		require.Equal(t, t0.Add(grace), expiry, "the same renewal, told again after %s", later)
	}

	next := t0.Add(day + time.Minute)
	c.Put(workloads(next.Add(day)), next)
	require.True(t, fresh(next.Add(grace-time.Second)), "the next renewal")
	require.False(t, fresh(next.Add(grace)))
}

// The hub's clock can be set back after the catalog took a renewal, which then lies ahead of it. Told again, it counts
// from now, or a collector that is gone would count for as long as the clock was set back.
func TestARenewalToldAgainCountsNoLaterThanNow(t *testing.T) {
	c := catalog.New()
	c.Put(workloads(t0), t0)
	back := t0.Add(-time.Hour)
	c.Put(workloads(t0), back)
	expiry, ok := c.Expiry(workloadsName, local)
	require.True(t, ok)
	require.Equal(t, back.Add(grace), expiry)
}

// A declaration can change while the renewal that is dated ahead stays the same, as a collector's new grace does: it
// renews nothing.
func TestAChangedDeclarationRenewsNothing(t *testing.T) {
	c := catalog.New()
	h := workloads(t0.Add(24 * time.Hour))
	c.Put(h, t0)
	h.Declaration.GraceSeconds = 600
	c.Put(h, t0.Add(time.Minute))
	expiry, ok := c.Expiry(workloadsName, local)
	require.True(t, ok)
	require.Equal(t, t0.Add(600*time.Second), expiry)
}

func TestTheGenerationMovesWithADeclarationNeverWithARenewal(t *testing.T) {
	c := catalog.New()
	down := workloads(t0.Add(2 * time.Minute))
	down.Declaration.Stream = records.Stream{State: "Down", Since: t0.Add(2 * time.Minute)}
	moreTypes := workloads(t0.Add(4 * time.Minute))
	moreTypes.Declaration.Types = append(moreTypes.Declaration.Types, scanner(t0).Declaration.Types...)
	// A maximum age changes no plan, but what a run judges stale: the playbooks that read the type compile again.
	shorter := workloads(t0.Add(5 * time.Minute))
	shorter.Declaration.Types = append([]records.DeclaredType{}, moreTypes.Declaration.Types...)
	shorter.Declaration.Types[0].MaxAgeSeconds = ptr.To[int64](60)
	fed := func(version string, renewed time.Time) catalog.Heartbeat {
		return beat("vulnerabilities", hub, renewed, collector.Capabilities{}, collector.Feed{Name: "db", Version: version})
	}
	for _, step := range []struct {
		name  string
		do    func() catalog.Changes
		moves bool
	}{
		{"a first declaration", func() catalog.Changes { return c.Put(workloads(t0), t0) }, true},
		{"a renewal", func() catalog.Changes { return c.Put(workloads(t0.Add(time.Minute)), t0.Add(time.Minute)) }, false},
		{"another state of the stream", func() catalog.Changes { return c.Put(down, down.Time) }, false},
		{"a tick within the grace", func() catalog.Changes { changes, _ := c.Tick(t0.Add(3 * time.Minute)); return changes }, false},
		{"a declaration of one more type", func() catalog.Changes { return c.Put(moreTypes, moreTypes.Time) }, true},
		{"a shorter maximum age", func() catalog.Changes { return c.Put(shorter, shorter.Time) }, true},
		{"a collector with a feed alone", func() catalog.Changes { return c.Put(fed("v1", moreTypes.Time), moreTypes.Time) }, false},
		{"its feed's new version", func() catalog.Changes { return c.Put(fed("v2", moreTypes.Time), moreTypes.Time) }, false},
		// A heartbeat that goes stale, or fresh again, with the declaration that it had, keeps its declaration.
		{"a heartbeat past its grace", func() catalog.Changes { changes, _ := c.Tick(t0.Add(time.Hour)); return changes }, false},
		{"its renewal", func() catalog.Changes {
			renewed := shorter
			renewed.Time = t0.Add(time.Hour)
			return c.Put(renewed, renewed.Time)
		}, false},
		{"the heartbeat as it was, stale", func() catalog.Changes { return c.Put(shorter, t0.Add(time.Hour)) }, false},
		{"a stale heartbeat that declares one type less", func() catalog.Changes {
			return c.Put(workloads(t0), t0.Add(time.Hour))
		}, true},
	} {
		t.Run(step.name, func(t *testing.T) {
			was := c.Generation()
			changes := step.do()
			require.Equal(t, step.moves, len(changes.Types)+len(changes.Kinds) > 0, "what the change names")
			require.Equal(t, step.moves, c.Generation() != was, "whether the generation moved")
		})
	}
}

func TestATypeHasOneProducer(t *testing.T) {
	producedByBoth := "produced by grants-a and grants-b, and a type has one producer"
	t.Run("by Collectors of two names, alike", func(t *testing.T) {
		c := catalog.New()
		c.Put(declaring("grants-a", clusterA, t0, grantsSchema, 0, role), t0)
		c.Put(declaring("grants-b", clusterA, t0, grantsSchema, 0, role), t0)
		got, ok := c.Type(grants)
		require.True(t, ok, "a type in conflict is declared")
		require.Equal(t, playbook.Type{Subjects: []schema.GroupKind{role}, Conflict: producedByBoth}, got)
		for _, name := range []string{"grants-a", "grants-b"} {
			require.Equal(t, grants+" is "+producedByBoth, c.Conflict(name), name)
		}
		require.Empty(t, c.Conflict("workloads"), "a collector that declares no such type")
	})
	t.Run("by one name's Collectors on two clusters, alike", func(t *testing.T) {
		// The same schema in other JSON: the keys in another order, and other white space.
		again := `{"properties":{"rules":{"items":{"type":"string"},"type":"array"}},"type":"object"}`
		c := catalog.New()
		c.Put(declaring("grants-a", clusterA, t0, grantsSchema, 0, role), t0)
		c.Put(declaring("grants-a", clusterB, t0, again, 0, role), t0)
		got, ok := c.Type(grants)
		require.True(t, ok)
		require.Empty(t, got.Conflict)
		require.Equal(t, []schema.GroupKind{role}, got.Subjects)
		require.Contains(t, got.Schema.Properties(), "rules", "typed")
		require.Empty(t, c.Conflict("grants-a"))
	})
	t.Run("a kind introduced alike by Collectors of two names", func(t *testing.T) {
		c := catalog.New()
		c.Put(introducing("workloads", local, collector.KindScopeFleet), t0)
		c.Put(introducing("inventory", clusterA, collector.KindScopeFleet), t0)
		require.True(t, c.Introduced(image))
		require.Empty(t, c.Conflict("workloads"))
		require.Empty(t, c.Conflict("inventory"))
	})
	t.Run("a kind introduced with two scopes", func(t *testing.T) {
		c := catalog.New()
		c.Put(introducing("workloads", local, collector.KindScopeFleet), t0)
		changes := c.Put(introducing("inventory", clusterA, collector.KindScopeCluster), t0)
		require.Equal(t, []schema.GroupKind{image}, changes.Kinds, "a kind that the conflict takes out")
		require.False(t, c.Introduced(image))
		for _, name := range []string{"workloads", "inventory"} {
			require.Equal(t, "vexplain.bedag.ch/Image is introduced by inventory and workloads with different keys or scopes",
				c.Conflict(name), name)
		}
	})
	t.Run("a collector in two conflicts", func(t *testing.T) {
		c := catalog.New()
		c.Put(declaring("grants-a", clusterA, t0, "", 0, role), t0)
		both := declaring("grants-b", clusterA, t0, "", 0, role)
		both.Declaration.Kinds = introducing("grants-b", clusterA, collector.KindScopeCluster).Declaration.Kinds
		c.Put(both, t0)
		c.Put(introducing("workloads", local, collector.KindScopeFleet), t0)
		require.Equal(t, grants+" is "+producedByBoth+"; vexplain.bedag.ch/Image is introduced by grants-b and "+
			"workloads with different keys or scopes", c.Conflict("grants-b"))
	})
}

// TestATypeStaysTypedWhileAClusterIsBehind declares two versions of a schema from two clusters. The newer one has
// another $id, other texts, a list in another order and one more field, so it holds all that the former one does.
func TestATypeStaysTypedWhileAClusterIsBehind(t *testing.T) {
	const (
		former = `{"$id": "urn:example:grants:1", "description": "What a role grants.", "type": "object", ` +
			`"required": ["rules", "role"], "properties": {"role": {"type": "string"}, ` +
			`"rules": {"type": "array", "items": {"type": "string"}}}}`
		newer = `{"$id": "urn:example:grants:2", "title": "Grants", "description": "What a role allows.", ` +
			`"type": "object", "required": ["role", "rules"], "properties": {"advisory": {"type": "string"}, ` +
			`"role": {"type": "string", "$comment": "its name"}, "rules": {"type": "array", "items": {"type": "string"}}}}`
	)
	for behind, ahead := range map[string]string{clusterA: clusterB, clusterB: clusterA} {
		t.Run(behind+" is behind", func(t *testing.T) {
			c := catalog.New()
			c.Put(declaring("grants-a", behind, t0, former, 2*time.Hour, role), t0)
			c.Put(declaring("grants-a", ahead, t0, newer, time.Hour, role, clusterRole), t0)
			got, ok := c.Type(grants)
			require.True(t, ok)
			require.Equal(t, playbook.Type{Subjects: []schema.GroupKind{clusterRole, role},
				Schema: catalog.Schema([]byte(newer))}, got, "both clusters' subjects, and the newer schema")
			require.Equal(t, time.Hour, c.MaxAge(grants, "grants-a"), "the shorter")
			require.Empty(t, c.Conflict("grants-a"))

			generation, later := c.Generation(), t0.Add(time.Minute)
			require.Zero(t, c.Put(declaring("grants-a", behind, later, newer, time.Hour, role, clusterRole), later),
				"the cluster follows")
			require.Equal(t, generation, c.Generation())
		})
	}
}

// TestATypeStaysTypedWhenADefinitionMoves declares a field through a definition that has another name in the newer
// schema, with a title and a mark more. A rule sees the same field.
func TestATypeStaysTypedWhenADefinitionMoves(t *testing.T) {
	const (
		former = `{"type": "object", "properties": {"role": {"$ref": "#/$defs/ref"}, "parent": {"$ref": "#/$defs/ref"}}, ` +
			`"$defs": {"ref": {"type": "object", "properties": {"name": {"type": "string"}}}}}`
		newer = `{"type": "object", "properties": {"role": {"$ref": "#/$defs/ref"}, "parent": {"$ref": "#/$defs/parent"}}, ` +
			`"$defs": {"ref": {"type": "object", "properties": {"name": {"type": "string"}}}, "parent": {"type": "object", ` +
			`"properties": {"name": {"title": "Parent", "type": "string", "x-vexplain-wide": true}}}}}`
	)
	for behind, ahead := range map[string]string{clusterA: clusterB, clusterB: clusterA} {
		t.Run(behind+" is behind", func(t *testing.T) {
			c := catalog.New()
			c.Put(declaring("grants-a", behind, t0, former, 0, role), t0)
			c.Put(declaring("grants-a", ahead, t0, newer, 0, role), t0)
			got, ok := c.Type(grants)
			require.True(t, ok)
			require.Equal(t, playbook.Type{Subjects: []schema.GroupKind{role}, Schema: catalog.Schema([]byte(newer))}, got)
		})
	}
}

// Two schemas that differ in their texts alone hold each other. Which one types the type doesn't go by which cluster
// declares it, nor by which was heard last.
func TestSchemasOfOtherTextsTypeAlikeFromAnyCluster(t *testing.T) {
	const described = `{"description": "%s", "type": "object", "properties": {"rules": {"type": "string"}}}`
	one, other := fmt.Sprintf(described, "What a role grants."), fmt.Sprintf(described, "What a role allows.")
	types := make([]playbook.Type, 0, 2)
	for _, schemas := range [][2]string{{one, other}, {other, one}} {
		c := catalog.New()
		c.Put(declaring("grants-a", clusterA, t0, schemas[0], 0, role), t0)
		c.Put(declaring("grants-a", clusterB, t0, schemas[1], 0, role), t0)
		later := t0.Add(time.Minute)
		require.Zero(t, c.Put(declaring("grants-a", clusterA, later, schemas[0], 0, role), later), "a renewal")
		got, _ := c.Type(grants)
		require.NotNil(t, got.Schema)
		types = append(types, got)
	}
	require.Equal(t, types[0], types[1])
}

// TestATypeOfDifferentSchemasReadsUntyped declares schemas of which none holds all that the others do.
func TestATypeOfDifferentSchemasReadsUntyped(t *testing.T) {
	const of = `{"type": "object", "properties": {%s}}`
	for name, schemas := range map[string][]string{
		"a field of each": {fmt.Sprintf(of, `"rules": {"type": "string"}, "a": {"type": "string"}`),
			fmt.Sprintf(of, `"rules": {"type": "string"}, "b": {"type": "string"}`)},
		"a field of each, named as a schema's texts are": {fmt.Sprintf(of, `"title": {"type": "string"}`),
			fmt.Sprintf(of, `"description": {"type": "string"}`)},
		"a field of each, beside a schema that both hold": {fmt.Sprintf(of, `"rules": {"type": "string"}`),
			fmt.Sprintf(of, `"x": {"type": "string"}, "rules": {"type": "string"}`),
			fmt.Sprintf(of, `"y": {"type": "string"}, "rules": {"type": "string"}`)},
		"another type of one field": {fmt.Sprintf(of, `"rules": {"type": "string"}`),
			fmt.Sprintf(of, `"rules": {"type": "integer"}`)},
		"a schema that refers outside itself, beside one that it extends": {fmt.Sprintf(of, `"rules": {"type": "string"}`),
			fmt.Sprintf(of, `"rules": {"type": "string"}, "a": {"$ref": "https://schemas.example/a.json"}`)},
		"a cluster without a schema": {grantsSchema, ""},
	} {
		t.Run(name, func(t *testing.T) {
			c := catalog.New()
			for i, s := range schemas {
				c.Put(declaring("grants-a", fmt.Sprintf("cluster-%d", i), t0, s, 0, role), t0)
			}
			got, ok := c.Type(grants)
			require.True(t, ok)
			require.Equal(t, playbook.Type{Subjects: []schema.GroupKind{role}}, got, "untyped, and no conflict")
		})
	}
}

// TestARuleOutlivesAClusterBehind compiles rules over the exposure, whose schema has another name in one cluster. An
// untyped value can't be written into a property, which takes texts alone.
func TestARuleOutlivesAClusterBehind(t *testing.T) {
	raw, ok := evidence.Schema(evidence.TypeExposure)
	require.True(t, ok)
	var former map[string]any
	require.NoError(t, json.Unmarshal(raw, &former))
	former["$id"] = "urn:example:schema:exposure"
	behind, err := json.Marshal(former)
	require.NoError(t, err)
	c := catalog.New()
	for cluster, s := range map[string][]byte{clusterA: raw, clusterB: behind} {
		c.Put(beat("network-reach", cluster, t0, collector.Capabilities{Produces: []collector.EvidenceType{
			{Type: evidence.TypeExposure, Subjects: []schema.GroupKind{deployment}, Schema: s}}}), t0)
	}
	exposure, ok := c.Type(evidence.TypeExposure)
	require.True(t, ok)
	compile := func(properties string) error {
		_, err := rules.Compile(configv1alpha1.RuleSpec{
			Inputs:               []configv1alpha1.RuleInput{{Name: "exposure", Type: evidence.TypeExposure}},
			Condition:            "true",
			PropertiesExpression: &properties,
		}, rules.Declarations{Schemas: map[string]common.Schema{"exposure": exposure.Schema}})
		return err
	}
	require.NoError(t, compile("{'reach': exposure.internalReach, 'policy': 'not-exposed'}"))
	require.ErrorContains(t, compile("{'reach': exposure.internalReech, 'policy': 'not-exposed'}"),
		"undefined field 'internalReech'")
}

// TestARuleFailsOverARecordOfTheClusterBehind evaluates a rule that the newer schema types, over a record of the
// cluster that is behind, which lacks the field that the newer one adds.
func TestARuleFailsOverARecordOfTheClusterBehind(t *testing.T) {
	const input = "role"
	c := catalog.New()
	c.Put(declaring("grants-a", clusterA, t0, grantsSchema, 0, role), t0)
	c.Put(declaring("grants-a", clusterB, t0, `{"type": "object", "properties": {"advisory": {"type": "string"}, `+
		`"rules": {"type": "array", "items": {"type": "string"}}}}`, 0, role), t0)
	got, ok := c.Type(grants)
	require.True(t, ok)
	require.NotNil(t, got.Schema, "typed: the evaluation of an untyped rule fails in the same words")
	rule, err := rules.Compile(configv1alpha1.RuleSpec{
		Inputs:    []configv1alpha1.RuleInput{{Name: input, Type: grants}},
		Condition: "role.advisory == ''",
	}, rules.Declarations{Schemas: map[string]common.Schema{input: got.Schema}})
	require.NoError(t, err)
	_, err = rule.Evaluate(t.Context(), nil, map[string]rules.Value{input: {Data: map[string]any{"rules": []any{}}}})
	require.ErrorContains(t, err, "no such key: advisory")
}

// TestATypeWithholdsWhatAnyDeclarationMarks declares the grants from two clusters, of which one marks a field, and a
// built-in type with a schema that marks nothing.
func TestATypeWithholdsWhatAnyDeclarationMarks(t *testing.T) {
	const marking = `{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "properties": {` +
		`"rules": {"type": "array", "items": {"type": "string"}}, "owner": {"type": "string", "x-vexplain-withheld": true}}}`
	c := catalog.New()
	marked := declaring("grants-a", clusterB, t0, marking, 0, role)
	c.Put(marked, t0)
	generation, later := c.Generation(), t0.Add(grace)
	c.Put(declaring("grants-a", clusterA, later, grantsSchema, 0, role), later)
	got, ok := c.Type(grants)
	require.True(t, ok)
	require.NotNil(t, got.Schema, "typed by the one fresh declaration")
	require.Equal(t, []string{"/owner"}, got.Withheld, "the stale declaration's mark counts")

	c.Put(declaring("grants-a", clusterB, later, marking, 0, role), later)
	got, _ = c.Type(grants)
	require.Contains(t, got.Schema.Properties(), "owner", "typed by the schema with the mark, which holds the other")
	require.Equal(t, []string{"/owner"}, got.Withheld)
	require.NotEqual(t, generation, c.Generation())

	require.Equal(t, catalog.Changes{Types: []string{grants}}, c.Delete(marked.Name, later))
	got, _ = c.Type(grants)
	require.Empty(t, got.Withheld, "the mark goes with its heartbeat")

	c.Put(workloads(later), later)
	got, _ = c.Type(presence)
	require.NotEmpty(t, got.Withheld)
	require.Equal(t, evidenceschema.MarksOf(presence).Withheld, got.Withheld, "the SDK's own schema marks them")
}

// TestAHeartbeatTurnsNoPlaybook compiles a rule that writes a field which only cluster-b's declaration marks, with that
// declaration fresh, and with it stale beside cluster-a's fresh one without the mark.
func TestAHeartbeatTurnsNoPlaybook(t *testing.T) {
	const owned = `{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "properties": {` +
		`"owner": {"type": "string"%s}}}`
	pb := playbooktest.RoleReview()
	pb.Spec.Rules = []configv1alpha1.PlaybookRule{{Rule: playbooktest.ReadOnly}}
	pool := playbooktest.Rules()
	pool[playbooktest.ReadOnly].Spec.Condition = "true"
	pool[playbooktest.ReadOnly].Spec.MessageExpression = ptr.To("'ask ' + role.owner")
	c := catalog.New()
	refused := func(when string) {
		t.Helper()
		plan, err := playbook.Compile(pb, pool, c, c.Generation(), playbooktest.NewKinds())
		require.NoError(t, err)
		require.Equal(t, configv1alpha1.ReasonRuleInvalid, plan.Readiness().Reason, when)
		require.Contains(t, plan.Readiness().Message, "reads role.owner, which its type withholds", when)
	}

	c.Put(declaring("grants-a", clusterB, t0, fmt.Sprintf(owned, `, "x-vexplain-withheld": true`), 0, role), t0)
	refused("the marking declaration fresh")
	later := t0.Add(grace + time.Second)
	c.Put(declaring("grants-a", clusterA, later, fmt.Sprintf(owned, ""), 0, role), later)
	require.False(t, c.Fresh("grants-a", clusterB, later))
	refused("the marking declaration stale")
}

// TestAMarkAloneChangesAType puts a declaration in place of one that differs in a mark alone, which rules don't see in
// their types.
func TestAMarkAloneChangesAType(t *testing.T) {
	const owned = `{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "properties": {` +
		`"owner": {"type": "string"%s}}}`
	c := catalog.New()
	c.Put(declaring("grants-a", clusterA, t0, fmt.Sprintf(owned, ""), 0, role), t0)
	c.Put(declaring("grants-a", clusterB, t0, fmt.Sprintf(owned, `, "x-vexplain-withheld": true`), 0, role), t0)
	later := t0.Add(grace)
	c.Put(declaring("grants-a", clusterA, later, fmt.Sprintf(owned, ""), 0, role), later)
	before, _ := c.Type(grants)
	require.NotNil(t, before.Schema)
	require.Equal(t, catalog.Changes{Types: []string{grants}},
		c.Delete(declaring("grants-a", clusterB, t0, "", 0, role).Name, later), "the plans that read it compile again")
}

func TestMaxAgeIsEachSourcesOwn(t *testing.T) {
	c := catalog.New()
	c.Put(declaring("grants-a", clusterA, t0, "", 2*time.Hour, role), t0)
	c.Put(declaring("grants-a", clusterB, t0, "", 0, role), t0)
	c.Put(declaring("grants-b", clusterA, t0, "", 30*time.Minute, role), t0)
	require.Equal(t, 2*time.Hour, c.MaxAge(grants, "grants-a"), "0 counts as none")
	require.Equal(t, 30*time.Minute, c.MaxAge(grants, "grants-b"), "another source's own")
	require.Zero(t, c.MaxAge(grants, "rbac"), "a source that doesn't declare the type")
	require.Zero(t, c.MaxAge(sbom, "grants-a"), "a type that the source doesn't declare")

	later := t0.Add(grace + time.Second)
	c.Put(declaring("grants-a", clusterB, later, "", 0, role), later)
	require.Zero(t, c.MaxAge(grants, "grants-a"), "a stale declaration's maximum age is none")
}

func TestOperationsAndFeedsComeFromFreshDeclarations(t *testing.T) {
	built := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	vulnerabilities := func(renewed time.Time) catalog.Heartbeat {
		return beat("vulnerabilities", hub, renewed, collector.Capabilities{
			Produces: []collector.EvidenceType{{Type: vulnerablePackages, Subjects: []schema.GroupKind{image}}},
			Operations: []collector.Operation{{
				Name: "match", Subject: image, Produces: []string{vulnerablePackages}, When: collector.WhenEverySubject,
				Consumes: []collector.Consumed{{Type: sbom, OnChange: collector.OnChangeAsk}},
			}},
		}, collector.Feed{Name: "db", Version: "2026-12-03", BuiltTime: built})
	}
	scan := catalog.Operation{Collector: scannerName, DeclaredOperation: scanner(t0).Declaration.Operations[0]}
	match := catalog.Operation{Collector: "vulnerabilities", DeclaredOperation: vulnerabilities(t0).Declaration.Operations[0]}
	c := catalog.New()
	c.Put(vulnerabilities(t0), t0)
	c.Put(scanner(t0), t0)
	require.Equal(t, []catalog.Operation{scan, match}, c.Operations())
	require.Equal(t, []collector.Feed{{Name: "db", Version: "2026-12-03", BuiltTime: built}}, c.Feeds("vulnerabilities"))
	require.Empty(t, c.Feeds("scanner"), "a collector without feeds")

	later := t0.Add(grace + time.Second)
	c.Put(scanner(later), later)
	require.Equal(t, []catalog.Operation{scan}, c.Operations(), "the vulnerabilities' heartbeat is stale")
	require.Empty(t, c.Feeds("vulnerabilities"))
	_, ok := c.Type(vulnerablePackages)
	require.True(t, ok, "its type stays")
}

// A fresh declaration of a type or a kind wins over every stale one: a stale heartbeat, as of a cluster out of reach on
// an older version, or of a collector since renamed, never makes a type untyped or in conflict.
func TestAFreshDeclarationWinsOverAStaleOne(t *testing.T) {
	v2 := `{"type": "object", "properties": {"rules": {"type": "array", "items": {"type": "string"}}, ` +
		`"advisory": {"type": "string"}}}`
	later := t0.Add(grace)
	c := catalog.New()
	c.Put(declaring("grants-a", clusterB, t0, grantsSchema, 2*time.Hour, role, clusterRole), t0)
	c.Put(declaring("grants-b", clusterB, t0, grantsSchema, 0, role), t0)
	c.Put(introducing("inventory", clusterB, collector.KindScopeCluster), t0)
	c.Put(declaring("grants-a", clusterA, later, v2, time.Hour, role), later)
	images := introducing("workloads", local, collector.KindScopeFleet)
	images.Time = later
	c.Put(images, later)
	c.Tick(later)

	got, ok := c.Type(grants)
	require.True(t, ok)
	require.Empty(t, got.Conflict, "the stale grants-b is no second producer")
	require.Equal(t, []schema.GroupKind{role}, got.Subjects, "the fresh declaration's alone")
	require.Contains(t, got.Schema.Properties(), "advisory", "typed by the fresh declaration")
	require.Equal(t, time.Hour, c.MaxAge(grants, "grants-a"), "the fresh declaration's")
	require.Zero(t, c.MaxAge(grants, "grants-b"), "a stale source beside a fresh one gives none")
	require.True(t, c.Introduced(image), "the stale inventory's other scope is no conflict")
	for _, name := range []string{"grants-a", "grants-b", "inventory", images.Source} {
		require.Empty(t, c.Conflict(name), name)
	}

	t.Run("once only stale declarations are left, they answer", func(t *testing.T) {
		require.Zero(t, c.Delete(declaring("grants-a", clusterA, later, v2, time.Hour, role).Name, later).Kinds)
		got, ok := c.Type(grants)
		require.True(t, ok)
		require.Equal(t, "produced by grants-a and grants-b, and a type has one producer", got.Conflict)
	})
}

func TestTheCatalogIsntSyncedBeforeMarkSynced(t *testing.T) {
	c := catalog.New()
	require.False(t, c.Synced())
	c.Put(workloads(t0), t0)
	require.False(t, c.Synced(), "a heartbeat, while the hub's others may still come")
	c.MarkSynced()
	require.True(t, c.Synced())
}

// The Hub's record workers, its tick, the engine's runs, the Playbook controller and the deployer read the catalog at
// once.
func TestTheCatalogServesItsReadersAtOnce(t *testing.T) {
	c := catalog.New()
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			cluster := fmt.Sprintf("cluster-%d", i)
			for j := range 50 {
				now := t0.Add(time.Duration(j) * time.Minute)
				h := workloads(now)
				h.Name, h.Cluster = "workloads-"+cluster, cluster
				c.Put(h, now)
				c.Tick(now)
				c.Type(presence)
				c.Introduced(image)
				c.MaxAge(presence, "workloads")
				c.Fresh("workloads", cluster, now)
				c.Conflict("workloads")
				c.Operations()
				c.Feeds("workloads")
				c.Generation()
				c.Synced()
				c.MarkSynced()
				c.Delete(h.Name, now)
			}
		})
	}
	wg.Wait()
	_, ok := c.Type(presence)
	require.False(t, ok, "every heartbeat went")
}

// A heartbeat gives the catalog an entry per stream, renewed at its renewTime: a Spoke stream's records come from the
// heartbeat's cluster, and a Hub stream's are the hub's own. Each declares what the heartbeat does, with its version
// and grace, and an operation that declares no timeout has 600 seconds.
func TestHeartbeatsOfSplitsRoles(t *testing.T) {
	apiKind := func(gk schema.GroupKind) configv1alpha1.GroupKind {
		return configv1alpha1.GroupKind{Group: ptr.To(gk.Group), Kind: gk.Kind}
	}
	// The collector of the heartbeat, its operation, the key of the kind that it introduces, and its feed's version.
	const source, operation, key, version = "inventory", "look-up", "digest of the image", "2026-12-09"
	since, spokeRenewed, hubRenewed := t0.Add(-time.Hour), t0.Add(-time.Minute), t0.Add(-2*time.Minute)
	built := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	consumes := []configv1alpha1.ConsumedType{{Type: presence, OnChange: configv1alpha1.OnChangeIgnore}}
	h := &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster-a.inventory"},
		Cluster:    clusterA, Collector: source, Version: ptr.To("1.0.0"), GraceSeconds: 120,
		Declaration: &configv1alpha1.CollectorCapabilities{
			Kinds: []configv1alpha1.IntroducedKind{
				{Group: image.Group, Kind: image.Kind, Key: key, Scope: configv1alpha1.KindScopeFleet},
			},
			Produces: []configv1alpha1.ProducedType{{
				Type: sbom, Subjects: []configv1alpha1.GroupKind{apiKind(image)},
				Resources: []configv1alpha1.GroupKind{apiKind(deployment)}, MaxAgeSeconds: ptr.To[int64](3600),
				Schema: ptr.To(sbomSchema),
			}},
			Watch: configv1alpha1.CollectorWatchSupported,
			Operations: []configv1alpha1.CollectorOperation{{
				Name: operation, Subject: apiKind(image), Produces: []string{sbom}, Consumes: consumes,
				When: configv1alpha1.OperationWhenEverySubject,
			}},
		},
		Feeds: []configv1alpha1.CollectorFeed{{Name: "db", Version: version, BuiltTime: ptr.To(metav1.NewTime(built))}},
		Streams: []configv1alpha1.CollectorStream{
			{Role: configv1alpha1.CollectorRoleSpoke, State: configv1alpha1.CollectorStreamLive,
				Since: metav1.NewTime(since), RenewTime: metav1.NewTime(spokeRenewed)},
			{Role: configv1alpha1.CollectorRoleHub, State: configv1alpha1.CollectorStreamNone,
				Since: metav1.NewTime(since), RenewTime: metav1.NewTime(hubRenewed)},
		},
	}
	live, none := string(configv1alpha1.CollectorStreamLive), string(configv1alpha1.CollectorStreamNone)
	declared := func(stream records.Stream) records.Declaration {
		return records.Declaration{
			Version: "1.0.0", GraceSeconds: 120,
			Kinds: []records.DeclaredKind{{Group: image.Group, Kind: image.Kind, Key: key,
				Scope: configv1alpha1.KindScopeFleet}},
			Types: []records.DeclaredType{{Type: sbom, Subjects: []configv1alpha1.GroupKind{apiKind(image)},
				Resources: []configv1alpha1.GroupKind{apiKind(deployment)}, MaxAgeSeconds: ptr.To[int64](3600),
				Schema: json.RawMessage(sbomSchema)}},
			Operations: []records.DeclaredOperation{{Name: operation, Subject: apiKind(image), Produces: []string{sbom},
				Consumes: consumes, When: configv1alpha1.OperationWhenEverySubject, TimeoutSeconds: 600}},
			Feeds:  []records.DeclaredFeed{{Name: "db", Version: version, BuiltTime: &built}},
			Stream: stream,
		}
	}
	require.Equal(t, []catalog.Heartbeat{
		{Name: "cluster-a.inventory/Spoke", Collector: catalog.Collector{Source: source, Cluster: clusterA},
			Time: spokeRenewed, Declaration: declared(records.Stream{State: live, Since: since, RenewTime: spokeRenewed})},
		{Name: "cluster-a.inventory/Hub", Collector: catalog.Collector{Source: source, Cluster: hub},
			Time: hubRenewed, Declaration: declared(records.Stream{State: none, Since: since, RenewTime: hubRenewed})},
	}, catalog.HeartbeatsOf(h))

	t.Run("without streams", func(t *testing.T) {
		quiet := h.DeepCopy()
		quiet.Streams = nil
		require.Empty(t, catalog.HeartbeatsOf(quiet))
	})
	t.Run("without a declaration", func(t *testing.T) {
		undeclared := h.DeepCopy()
		undeclared.Declaration, undeclared.Feeds, undeclared.Version = nil, nil, nil
		got := catalog.HeartbeatsOf(undeclared)
		require.Len(t, got, 2)
		require.Equal(t, records.Declaration{GraceSeconds: 120, Kinds: []records.DeclaredKind{},
			Types: []records.DeclaredType{}, Operations: []records.DeclaredOperation{}, Feeds: []records.DeclaredFeed{},
			Stream: records.Stream{State: live, Since: since, RenewTime: spokeRenewed}}, got[0].Declaration)
	})
}

// A tick compares the collectors' freshness with the tick before, and so would miss a heartbeat that goes stale and
// comes back between two ticks, or that is fresh for a moment between two ticks of an outage: what ran in between saw
// the collector otherwise than it is. The next tick names it, once.
func TestALapseBetweenTwoTicksIsFound(t *testing.T) {
	gone := t0.Add(grace) // when the first heartbeat goes stale
	flips := func(c *catalog.Catalog, at time.Time) int { _, flipped := c.Tick(at); return len(flipped) }
	ticked := func(t *testing.T) *catalog.Catalog {
		c := catalog.New()
		c.Put(workloads(t0), t0)
		require.Equal(t, 1, flips(c, gone.Add(-time.Second)), "the first tick finds it")
		return c
	}
	t.Run("stale and back", func(t *testing.T) {
		c := ticked(t)
		c.Put(workloads(gone.Add(5*time.Second)), gone.Add(5*time.Second))
		require.Equal(t, 1, flips(c, gone.Add(9*time.Second)), "what ran meanwhile has to run again")
		require.Zero(t, flips(c, gone.Add(19*time.Second)), "once")
	})
	t.Run("stale, and written again without a renewal", func(t *testing.T) {
		c := ticked(t)
		c.Put(workloads(t0), gone.Add(5*time.Second))
		require.Equal(t, 1, flips(c, gone.Add(9*time.Second)), "it is away")
		c.Put(workloads(t0), gone.Add(12*time.Second))
		require.Zero(t, flips(c, gone.Add(19*time.Second)), "and stays so")
	})
	t.Run("fresh for two seconds in an outage", func(t *testing.T) {
		c := ticked(t)
		require.Equal(t, 1, flips(c, gone.Add(9*time.Second)))
		c.Put(workloads(gone.Add(13*time.Second).Add(-grace)), gone.Add(11*time.Second))
		require.True(t, c.Fresh("workloads", local, gone.Add(12*time.Second)), "a run now takes it for fresh")
		require.Equal(t, 1, flips(c, gone.Add(19*time.Second)), "so what ran meanwhile has to run again")
		require.Zero(t, flips(c, gone.Add(29*time.Second)))
	})
	t.Run("renewed in time", func(t *testing.T) {
		c := ticked(t)
		c.Put(workloads(gone.Add(-500*time.Millisecond)), gone.Add(-500*time.Millisecond))
		require.Zero(t, flips(c, gone.Add(9*time.Second)))
	})
	t.Run("gone", func(t *testing.T) {
		c := ticked(t)
		c.Delete(workloads(t0).Name, gone.Add(-500*time.Millisecond))
		require.Equal(t, 1, flips(c, gone.Add(9*time.Second)))
	})
	t.Run("back, and gone before the tick", func(t *testing.T) {
		c := ticked(t)
		require.Equal(t, 1, flips(c, gone.Add(9*time.Second)))
		c.Put(workloads(gone.Add(10*time.Second)), gone.Add(10*time.Second))
		c.Delete(workloads(t0).Name, gone.Add(11*time.Second))
		require.Equal(t, 1, flips(c, gone.Add(19*time.Second)), "what ran in its moment has to run again")
		require.Zero(t, flips(c, gone.Add(29*time.Second)))
	})
}

// A collector is away while its heartbeat is stale, and still once a heartbeat brought it back, until the tick that
// finds it back queues what its return asks for.
func TestACollectorIsAwayUntilTheTickThatFindsItBack(t *testing.T) {
	c := catalog.New()
	c.Put(workloads(t0), t0)
	c.Put(scanner(t0), t0)
	c.Put(declaring("rbac", clusterB, t0, "", 0, role), t0)
	c.Tick(t0)
	require.False(t, c.Away([]string{presence}, local, t0.Add(time.Second)), "fresh")

	stale := t0.Add(grace)
	require.True(t, c.Away([]string{grants, presence}, local, stale), "stale")
	require.True(t, c.Away([]string{sbom}, clusterA, stale), "one on the hub, for every cluster")
	require.True(t, c.Away([]string{sbom}, local, stale))
	require.True(t, c.Away([]string{grants}, clusterB, stale), "one of cluster-b, for that cluster")
	require.False(t, c.Away([]string{grants}, clusterA, stale), "and no other")
	require.False(t, c.Away([]string{grants}, local, stale))

	back := stale.Add(5 * time.Second)
	c.Put(workloads(back), back)
	require.True(t, c.Away([]string{presence}, local, back), "back, before the tick that finds it")
	c.Tick(back)
	require.False(t, c.Away([]string{presence}, local, back), "back, and its return queued")

	c.Delete(scanner(t0).Name, back)
	require.False(t, c.Away([]string{sbom}, clusterA, back), "without a heartbeat")
	require.False(t, c.Away([]string{"example.unknown.v1alpha1"}, local, back), "a type that nobody declares")
}

// Absences judge a heartbeat by its staleness alone, per collector, and know the clusters that have a heartbeat.
func TestAbsences(t *testing.T) {
	c := catalog.New()
	c.Put(workloads(t0), t0)
	c.Put(scanner(t0), t0)
	c.Put(declaring("rbac", clusterB, t0, "", 0, role), t0)
	c.Tick(t0)
	stale := t0.Add(grace)
	require.Empty(t, c.Absences([]string{presence, sbom, grants}, t0.Add(time.Second)), "all fresh")
	require.Equal(t, []catalog.Absence{{Collector: workloadsName, Cluster: local, Since: stale}},
		c.Absences([]string{presence}, stale), "with its expiry")
	require.Equal(t, []catalog.Absence{{Collector: "rbac", Cluster: clusterB, Since: stale},
		{Collector: scannerName, Cluster: hub, Since: stale}}, c.Absences([]string{grants, sbom}, stale),
		"the hub's has no cluster")
	require.Empty(t, c.Absences([]string{"example.unknown.v1alpha1"}, stale), "a type that nobody declares")

	back := stale.Add(5 * time.Second)
	c.Put(workloads(back), back)
	require.Empty(t, c.Absences([]string{presence}, back), "back, before the tick that finds it")

	require.Equal(t, []string{clusterB, local}, c.Clusters())
	require.Equal(t, []string{presence, sbom}, c.TypesAbout(image))
	require.Equal(t, []string{grants}, c.TypesAbout(role))
	require.Empty(t, c.TypesAbout(clusterRole))
}
