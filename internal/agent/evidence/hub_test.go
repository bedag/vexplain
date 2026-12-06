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

package evidence_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	testingclock "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/playbook/playbooktest"
	"github.com/bedag/vexplain/sdk/collector"
	sdkevidence "github.com/bedag/vexplain/sdk/evidence"
)

const (
	attest   = "example.attest.v1alpha1"
	sbom     = "example.sbom.v1alpha1"
	scanner  = "scanner"
	clusterA = "cluster-a"
	clusterB = "cluster-b"
	// grace is the grace of every heartbeat here, the default.
	grace    = 300 * time.Second
	attested = "attested"
	teamA    = "team-a"
)

var (
	// now is the time of the tests' clock, and of the heartbeats renewed last.
	now        = time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	imageKind  = schema.GroupKind{Group: *image.Group, Kind: image.Kind}
	firstImage = collector.Ref{Group: imageKind.Group, Kind: imageKind.Kind, Name: image.Name}
	otherImage = collector.Ref{Group: imageKind.Group, Kind: imageKind.Kind, Name: "sha256:bb22"}
)

// hubAPI starts a hub API server for the test, and returns a client of it.
func hubAPI(t *testing.T) client.WithWatch {
	t.Helper()
	return clientOf(t, servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100})))
}

// clientOf returns a new client of the hub API server of config, as each process has its own.
func clientOf(t *testing.T, config *rest.Config) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	require.NoError(t, err)
	return c
}

// fleetOf returns r as the hub names it.
func fleetOf(r collector.Ref) fleetv1alpha1.ObjectRef { return playbook.Ref(r).ObjectRef() }

// write stores r of source from cluster, "" for the hub's own, as the stream runtime does, and returns its name.
func write(t *testing.T, c client.Client, r collector.Record, source, cluster string) string {
	t.Helper()
	e, err := records.FleetEvidence(r, source, cluster)
	require.NoError(t, err)
	var held fleetv1alpha1.Evidence
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(e), &held); err != nil {
		require.NoError(t, client.IgnoreNotFound(err))
		require.NoError(t, c.Create(t.Context(), e))
		return e.Name
	}
	e.ResourceVersion = held.ResourceVersion
	require.NoError(t, c.Update(t.Context(), e))
	return e.Name
}

// heartbeat stores the heartbeat of the collector source from cluster, renewed at renewed, which declares produces.
func heartbeat(t *testing.T, c client.Client, source, cluster string, renewed time.Time, produces ...collector.EvidenceType) {
	t.Helper()
	d := records.DeclarationOf(&configv1alpha1.Collector{ObjectMeta: metav1.ObjectMeta{Name: source}},
		&records.Declared{Version: "1.0.0", Capabilities: collector.Capabilities{Produces: produces}},
		records.Stream{State: "Live", Since: renewed})
	r, err := records.Heartbeat(source, d, renewed)
	require.NoError(t, err)
	write(t, c, r, source, cluster)
}

// about returns a record of evidenceType about subject, made at made, with data.
func about(evidenceType string, subject collector.Ref, made time.Time, data string) collector.Record {
	return collector.Record{Type: evidenceType, Subject: subject, Time: made, Data: json.RawMessage(data)}
}

// started returns a Hub of c on a clock at now, started until the test ends and synced.
func started(t *testing.T, c client.WithWatch) *evidence.Hub {
	t.Helper()
	return run(t, evidence.NewHub(c, testingclock.NewFakePassiveClock(now)))
}

// run starts h until the test ends, and waits until it has synced: until it reads records.
func run(t *testing.T, h *evidence.Hub) *evidence.Hub {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- h.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-stopped)
	})
	require.Eventually(t, func() bool {
		_, err := h.Records(t.Context(), attest, image)
		return err == nil
	}, 10*time.Second, 10*time.Millisecond, "the Hub doesn't sync")
	return h
}

// typeOf returns what scanner declares of evidenceType: about images, with maxAge.
func typeOf(evidenceType string, maxAge time.Duration) collector.EvidenceType {
	return collector.EvidenceType{Type: evidenceType, Subjects: []schema.GroupKind{imageKind}, MaxAge: maxAge}
}

func TestRecordsAreReadByTheirSubjectAndType(t *testing.T) {
	c := hubAPI(t)
	heartbeat(t, c, scanner, "", now, typeOf(sbom, 0), typeOf(attest, 0))
	// Above the size that the runtime gzips into binaryData.
	bulky := `{"packages": ["` + strings.Repeat("libbrotli1 1.0.9-2+deb12u2 ", 3000) + `"]}`
	name := write(t, c, about(sbom, firstImage, now, bulky), scanner, "")
	write(t, c, about(sbom, otherImage, now, `{"packages": []}`), scanner, "")
	write(t, c, about(attest, firstImage, now, `{"verdict": "good"}`), scanner, "")
	var stored fleetv1alpha1.Evidence
	require.NoError(t, c.Get(t.Context(), client.ObjectKey{Name: name}, &stored))
	require.NotEmpty(t, stored.BinaryData, "the record is stored gzipped")

	got, err := started(t, c).Records(t.Context(), sbom, image)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, evidence.Record{
		Name: name, Type: sbom, Source: scanner, Subject: image, Time: now, Data: json.RawMessage(bulky),
	}, withUTC(got[0]))
}

// A record whose labels name the subject while its subject is another, as two subjects whose label values collide, is
// none of the subject's.
func TestARecordOfAnotherSubjectUnderItsLabelIsLeftOut(t *testing.T) {
	c := hubAPI(t)
	heartbeat(t, c, scanner, "", now, typeOf(attest, 0))
	write(t, c, about(attest, firstImage, now, `{"verdict": "good"}`), scanner, "")
	h := run(t, evidence.NewHub(listsAnother{c}, testingclock.NewFakePassiveClock(now)))

	got, err := h.Records(t.Context(), attest, image)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, image, got[0].Subject)
}

// listsAnother is a reader of the hub API server whose every list of records also holds a record about otherImage.
type listsAnother struct{ client.WithWatch }

func (l listsAnother) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if err := l.WithWatch.List(ctx, list, opts...); err != nil {
		return err
	}
	if held, ok := list.(*fleetv1alpha1.EvidenceList); ok && len(held.Items) > 0 {
		another := held.Items[0].DeepCopy()
		another.Name, another.Subject = "another", fleetOf(otherImage)
		held.Items = append(held.Items, *another)
	}
	return nil
}

// withUTC returns r with its time in UTC, as the tests write it.
func withUTC(r evidence.Record) evidence.Record {
	r.Time = r.Time.UTC()
	return r
}

func TestARecordOfEachClusterComesBack(t *testing.T) {
	c := hubAPI(t)
	presence := typeOf(sdkevidence.TypePresence, 0)
	for _, cluster := range []string{clusterB, clusterA} {
		heartbeat(t, c, "workloads", cluster, now, presence)
		write(t, c, about(sdkevidence.TypePresence, firstImage, now, `{"digestKind": "RepoDigest", "workloads": []}`),
			"workloads", cluster)
	}

	got, err := started(t, c).Records(t.Context(), sdkevidence.TypePresence, image)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, []*string{ptr.To(clusterA), ptr.To(clusterB)}, []*string{got[0].Cluster, got[1].Cluster})
	for _, r := range got {
		require.Nil(t, r.StaleSince)
	}
}

func TestARecordPastItsMaximumAgeIsStale(t *testing.T) {
	c := hubAPI(t)
	heartbeat(t, c, scanner, "", now, typeOf(attest, time.Hour))
	write(t, c, about(attest, firstImage, now.Add(-2*time.Hour), `{}`), scanner, "")
	write(t, c, about(attest, otherImage, now.Add(-30*time.Minute), `{}`), scanner, "")
	h := started(t, c)

	old, err := h.Records(t.Context(), attest, image)
	require.NoError(t, err)
	require.Len(t, old, 1)
	require.NotNil(t, old[0].StaleSince)
	require.True(t, now.Add(-time.Hour).Equal(*old[0].StaleSince), "it went stale when its maximum age ran out")

	recent, err := h.Records(t.Context(), attest, fleetOf(otherImage))
	require.NoError(t, err)
	require.Len(t, recent, 1)
	require.Nil(t, recent[0].StaleSince)
}

func TestARecordWhoseCollectorIsOutOfReachIsStale(t *testing.T) {
	c := hubAPI(t)
	renewed := now.Add(-10 * time.Minute)
	heartbeat(t, c, scanner, clusterA, renewed, typeOf(attest, 0))
	write(t, c, about(attest, firstImage, renewed, `{}`), scanner, clusterA)

	got, err := started(t, c).Records(t.Context(), attest, image)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.NotNil(t, got[0].StaleSince)
	require.True(t, renewed.Add(grace).Equal(*got[0].StaleSince), "it went stale when its collector's heartbeat ran out")
}

// A record whose collector is out of reach and whose maximum age ran out went stale at the earlier of the two ends: its
// age here, which the source's fresh heartbeat of another cluster still declares.
func TestAStaleRecordWentStaleAtTheEarlierEnd(t *testing.T) {
	c := hubAPI(t)
	heartbeat(t, c, scanner, clusterA, now.Add(-10*time.Minute), typeOf(attest, time.Hour))
	heartbeat(t, c, scanner, clusterB, now, typeOf(attest, time.Hour))
	write(t, c, about(attest, firstImage, now.Add(-2*time.Hour), `{}`), scanner, clusterA)
	write(t, c, about(attest, otherImage, now.Add(-30*time.Minute), `{}`), scanner, clusterA)
	h := started(t, c)

	for subject, since := range map[fleetv1alpha1.ObjectRef]time.Time{
		image:               now.Add(-time.Hour),              // its age, before its heartbeat
		fleetOf(otherImage): now.Add(-10*time.Minute + grace), // its heartbeat, before its age
	} {
		got, err := h.Records(t.Context(), attest, subject)
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.NotNil(t, got[0].StaleSince)
		require.True(t, since.Equal(*got[0].StaleSince), "%s: %s, not %s", subject.Name, got[0].StaleSince, since)
	}
}

// The hub's catalog and the engine's, gathered from the same heartbeats as the engine's hub gathers them, and judged at
// the same time, find the same records stale: by their age, their maximum age exactly, their collector's heartbeat, and
// their source without one.
func TestStalenessAgreesWithTheEngine(t *testing.T) {
	c := hubAPI(t)
	role := schema.GroupKind{Group: "rbac.authorization.k8s.io", Kind: "Role"}
	attestation := collector.EvidenceType{Type: attest, Subjects: []schema.GroupKind{role}, MaxAge: time.Hour}
	heartbeat(t, c, scanner, "", now, attestation)
	heartbeat(t, c, scanner, clusterA, now.Add(-10*time.Minute), attestation)
	heartbeat(t, c, scanner, clusterB, now, attestation)
	cases := []struct {
		source, cluster string
		age             time.Duration
		stale           bool
	}{
		{scanner, "", 30 * time.Minute, false},
		{scanner, "", 2 * time.Hour, true},
		{scanner, "", time.Hour, true},
		{scanner, clusterA, 0, true},
		{scanner, clusterB, 59 * time.Minute, false},
		{"other", "", 0, true},
	}
	subjects := make([]collector.Ref, len(cases))
	for i, tc := range cases {
		subjects[i] = collector.Ref{Cluster: tc.cluster, Group: role.Group, Kind: role.Kind, Namespace: teamA,
			Name: fmt.Sprintf("role-%d", i)}
		write(t, c, about(attest, subjects[i], now.Add(-tc.age), `{"verdict": "good"}`), tc.source, tc.cluster)
	}
	h := started(t, c)
	engineCatalog := gathered(t, c)
	plan := attestedPlan(t, engineCatalog)

	for i, tc := range cases {
		subject := playbook.Ref(subjects[i])
		got, err := h.Records(t.Context(), attest, subject.ObjectRef())
		require.NoError(t, err)
		require.Len(t, got, 1)
		ev := &playbooktest.Evidence{}
		ev.Set(attest, playbook.Record{Name: got[0].Name, Source: tc.source, Type: attest, Cluster: tc.cluster,
			Time: got[0].Time, Subject: subject, Data: map[string]any{"verdict": "good"}})
		judgement, err := plan.Judge(t.Context(), playbook.Input{
			Subject: subject, Resources: []playbook.Ref{subject}, Evidence: ev, Now: now, MaxAge: engineCatalog.MaxAge,
			Fresh: func(source, cluster string) bool { return engineCatalog.Fresh(source, cluster, now) },
		})
		require.NoError(t, err)
		require.Len(t, judgement.Verdicts, 1)
		engineStale := judgement.Verdicts[0].Rule != attested
		require.Equal(t, tc.stale, engineStale, "case %d, as the engine judges it", i)
		require.Equal(t, engineStale, got[0].StaleSince != nil, "case %d", i)
	}
}

// gathered returns the catalog of the heartbeats in the hub of c, as the engine's hub gathers it at now.
func gathered(t *testing.T, c client.Client) *catalog.Catalog {
	t.Helper()
	var list fleetv1alpha1.EvidenceList
	require.NoError(t, c.List(t.Context(), &list,
		client.MatchingLabels{fleetv1alpha1.LabelType: fleetv1alpha1.TypeLabelValue(sdkevidence.TypeCollector)}))
	cat := catalog.New()
	for _, e := range list.Items {
		data, err := records.Data(e.Data, e.BinaryData, string(ptr.Deref(e.DataContentEncoding, "")))
		require.NoError(t, err)
		d, err := records.DeclarationFrom(data)
		require.NoError(t, err)
		cat.Put(catalog.Heartbeat{Name: e.Name, Collector: catalog.Collector{Source: e.Source,
			Cluster: ptr.Deref(e.Cluster, "")}, Time: e.Time.Time, Declaration: d}, now)
	}
	cat.MarkSynced()
	return cat
}

// attestedPlan returns the plan of a review of Roles whose one rule passes a Role with a good attestation.
func attestedPlan(t *testing.T, cat *catalog.Catalog) *playbook.Plan {
	t.Helper()
	pb := playbooktest.RoleReview()
	pb.Spec.Rules = []configv1alpha1.PlaybookRule{{Rule: attested}}
	rule := &configv1alpha1.Rule{Spec: configv1alpha1.RuleSpec{
		Inputs:    []configv1alpha1.RuleInput{{Name: "attest", Type: attest}},
		Condition: "attest.verdict == 'good'", Outcome: ptr.To(configv1alpha1.RuleOutcomePass),
		MessageExpression: ptr.To("'attested'"),
	}}
	plan, err := playbook.Compile(pb, map[string]*configv1alpha1.Rule{attested: rule}, cat, cat.Generation(),
		playbooktest.NewKinds())
	require.NoError(t, err)
	require.True(t, plan.Readiness().Ready, plan.Readiness().Message)
	return plan
}

// Until it holds every heartbeat, a Hub can say neither what is served nor what is held, and says so.
func TestAHubThatHasntSyncedSaysSo(t *testing.T) {
	h := evidence.NewHub(hubAPI(t), testingclock.NewFakePassiveClock(now))

	_, served, err := h.Type(attest)
	require.ErrorIs(t, err, evidence.ErrNotSynced)
	require.False(t, served)
	_, err = h.Records(t.Context(), attest, image)
	require.ErrorIs(t, err, evidence.ErrNotSynced)
}

func TestATypeNothingProducesIsNotServed(t *testing.T) {
	c := hubAPI(t)
	h := started(t, c)
	_, served, err := h.Type(attest)
	require.NoError(t, err)
	require.False(t, served)

	heartbeat(t, c, scanner, clusterA, now, typeOf(attest, time.Hour))
	require.Eventually(t, func() bool {
		_, served, _ := h.Type(attest)
		return served
	}, 10*time.Second, 10*time.Millisecond, "a heartbeat declares it")
	got, _, _ := h.Type(attest)
	require.Equal(t, evidence.Type{Subjects: []schema.GroupKind{imageKind}}, got, "its schema marks nothing")
}

// A built-in type keeps the marks of the SDK's schema, also from a producer that declares it without one.
func TestABuiltInTypeKeepsTheMarksOfItsSchema(t *testing.T) {
	c := hubAPI(t)
	heartbeat(t, c, "workloads", clusterA, now, typeOf(sdkevidence.TypePresence, 0))
	h := started(t, c)

	served, ok, _ := h.Type(sdkevidence.TypePresence)
	require.True(t, ok)
	require.Equal(t, []string{"/workloads/*/labels", "/workloads/*/namespaceAnnotations", "/workloads/*/namespaceLabels"},
		served.Withheld)
}

func TestTheMarkedFieldsOfPresenceAreWithheld(t *testing.T) {
	c := hubAPI(t)
	presenceSchema, ok := sdkevidence.Schema(sdkevidence.TypePresence)
	require.True(t, ok)
	heartbeat(t, c, "workloads", clusterA, now, collector.EvidenceType{
		Type: sdkevidence.TypePresence, Subjects: []schema.GroupKind{imageKind}, Schema: presenceSchema,
	})
	data, err := json.Marshal(sdkevidence.Presence{
		DigestKind: sdkevidence.DigestKindRepoDigest, Repositories: []string{"artifacts.example/team-a/app"},
		Workloads: []sdkevidence.PresenceWorkload{{
			APIGroup: "apps", Kind: "Deployment", Namespace: teamA, Name: "web", UID: "6f9619ff",
			Pods:                 []sdkevidence.PresencePod{{Name: "web-0", Node: "node-1"}},
			Labels:               []sdkevidence.KeyValue{{Key: "owner", Value: teamA}},
			NamespaceLabels:      []sdkevidence.KeyValue{{Key: "team", Value: teamA}},
			NamespaceAnnotations: []sdkevidence.KeyValue{{Key: "contact", Value: teamA}},
		}},
	})
	require.NoError(t, err)
	write(t, c, about(sdkevidence.TypePresence, firstImage, now, string(data)), "workloads", clusterA)
	h := started(t, c)

	served, ok, _ := h.Type(sdkevidence.TypePresence)
	require.True(t, ok)
	require.Equal(t, []string{"/workloads/*/labels", "/workloads/*/namespaceAnnotations", "/workloads/*/namespaceLabels"},
		served.Withheld)
	got, err := h.Records(t.Context(), sdkevidence.TypePresence, image)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.JSONEq(t, `{"digestKind": "RepoDigest", "repositories": ["artifacts.example/team-a/app"], "workloads": [
		{"apiGroup": "apps", "kind": "Deployment", "namespace": "team-a", "name": "web", "uid": "6f9619ff",
		 "pods": [{"name": "web-0", "node": "node-1"}]}
	]}`, string(evidence.Withhold(got[0].Data, served.Withheld)))
}

// A field is marked inside arrays and objects at any depth, through a chain of lone references, and in each schema of
// allOf, anyOf and oneOf. A schema that doesn't read, as one with a reference outside it (unread), one that names
// nothing or a cycle, that marks the whole data, that marks a field where the walk doesn't look, as under prefixItems or
// then, that marks one with another value than true, or a definition that nothing references, withholds the whole
// data. So does one that marks a field and holds a $ref with another keyword beside it anywhere, whether or not that
// keyword's target value holds the mark: inlining keeps the site's own keyword and drops the target's, and the check
// tells it by the schema's shape alone, since any second reading of where a reference leads can disagree with the
// inliner's (slashed). So does one whose JSON holds a key twice in an object, which a decoder keeps only once. A schema
// that marks nothing gives no pointers, whatever its references.
func TestTheMarkedFieldsAreFoundAtAnyDepth(t *testing.T) {
	c := hubAPI(t)
	marked := `{"x-vexplain-withheld": true}`
	for evidenceType, s := range map[string]string{
		"example.nested.v1alpha1": `{"type": "object", "properties": {
			"matrix": {"type": "array", "items": {"type": "array", "items": {"$ref": "#/$defs/cell"}}},
			"byName": {"type": "object", "additionalProperties": {"properties": {"owner": ` + marked + `}}},
			"either": {"anyOf": [{"properties": {"a/b": ` + marked + `}}, {"properties": {"c~d": ` + marked + `}}]},
			"plain": {"type": "string"}
		}, "$defs": {"cell": {"properties": {"secret": ` + marked + `, "value": {"type": "string"}}}}}`,
		"example.whole.v1alpha1":       marked,
		"example.unread.v1alpha1":      `{"properties": {"a": {"$ref": "https://schemas.example/elsewhere"}}}`,
		"example.unmarked.v1alpha1":    `{"properties": {"a": {"type": "string"}}}`,
		"example.prefixed.v1alpha1":    `{"type": "array", "prefixItems": [{"properties": {"owner": ` + marked + `}}]}`,
		"example.conditional.v1alpha1": `{"if": {"required": ["a"]}, "then": {"properties": {"owner": ` + marked + `}}}`,
		"example.quoted.v1alpha1":      `{"properties": {"owner": {"x-vexplain-withheld": "true"}}}`,
		"example.shadowed.v1alpha1": `{"$defs": {"cell": {"properties": {"secret": ` + marked + `}}},
			"properties": {"a": {"$ref": "#/$defs/cell", "properties": {"value": {"type": "string"}}}}}`,
		"example.typed.v1alpha1": `{"$defs": {"cell": {"properties": {"secret": ` + marked + `}}},
			"properties": {"a": {"$ref": "#/$defs/cell", "type": "object"}}}`,
		"example.unused.v1alpha1": `{"$defs": {"cell": {"properties": {"secret": ` + marked + `}}}, "properties": {"a": {"type": "string"}}}`,
		"example.twosites.v1alpha1": `{"$defs": {"cell": {"properties": {"secret": ` + marked + `}}}, "properties": {
			"a": {"$ref": "#/$defs/cell"}, "b": {"$ref": "#/$defs/cell", "properties": {"value": {"type": "string"}}}}}`,
		"example.twodefs.v1alpha1": `{"$defs": {"cell": {"properties": {"secret": ` + marked + `}}, "other": {"properties": {"owner": ` + marked + `}}},
			"properties": {"a": {"$ref": "#/$defs/cell"}, "b": {"$ref": "#/$defs/cell"},
			"c": {"$ref": "#/$defs/other", "properties": {"value": {"type": "string"}}}}}`,
		"example.shared.v1alpha1": `{"$defs": {"cell": {"required": ["secret"], "properties": {"secret": ` + marked + `}}},
			"properties": {"a": {"$ref": "#/$defs/cell", "required": ["value"], "description": "a cell"}}}`,
		"example.dangling.v1alpha1": `{"properties": {"a": {"$ref": "#/$defs/nowhere"}}}`,
		"example.cycle.v1alpha1": `{"$defs": {"one": {"$ref": "#/$defs/two"}, "two": {"$ref": "#/$defs/one"}},
			"properties": {"a": {"$ref": "#/$defs/one"}}}`,
		// The inliner reads "a/b" as one definition's name; a decoy at $defs.a.b holds no mark.
		"example.slashed.v1alpha1": `{"$defs": {"a/b": {"properties": {"secret": ` + marked + `}}, "a": {"b": {"type": "object"}}},
			"properties": {"c": {"$ref": "#/$defs/a/b"},
			"b": {"$ref": "#/$defs/a/b", "properties": {"value": {"type": "string"}}}}}`,
		"example.described.v1alpha1": `{"$defs": {"note": {"type": "string"}},
			"properties": {"owner": ` + marked + `, "note": {"$ref": "#/$defs/note", "description": "a note"}}}`,
		"example.chained.v1alpha1": `{"$defs": {"outer": {"properties": {"inner": {"$ref": "#/$defs/inner"}}},
			"inner": {"items": {"$ref": "#/$defs/cell"}}, "cell": {"properties": {"secret": ` + marked + `}}},
			"properties": {"a": {"$ref": "#/$defs/outer"}}}`,
		"example.referenced.v1alpha1": `{"$defs": {"note": {"type": "string"}},
			"properties": {"note": {"$ref": "#/$defs/note", "description": "a note"}}}`,
		"example.twiceproperty.v1alpha1": `{"properties": {"secret": ` + marked + `, "secret": {"type": "string"}}}`,
		"example.twicemark.v1alpha1":     `{"properties": {"secret": {"x-vexplain-withheld": false, "x-vexplain-withheld": true}}}`,
		"example.fanout.v1alpha1":        fanout(64),
	} {
		heartbeat(t, c, strings.Split(evidenceType, ".")[1], "", now,
			collector.EvidenceType{Type: evidenceType, Subjects: []schema.GroupKind{imageKind}, Schema: []byte(s)})
	}
	h := started(t, c)

	for evidenceType, want := range map[string][]string{
		"example.nested.v1alpha1":        {"/byName/*/owner", "/either/a~1b", "/either/c~0d", "/matrix/*/*/secret"},
		"example.whole.v1alpha1":         {""},
		"example.unread.v1alpha1":        {""},
		"example.unmarked.v1alpha1":      nil,
		"example.prefixed.v1alpha1":      {""},
		"example.conditional.v1alpha1":   {""},
		"example.quoted.v1alpha1":        {""},
		"example.shadowed.v1alpha1":      {""},
		"example.typed.v1alpha1":         {""},
		"example.unused.v1alpha1":        {""},
		"example.twosites.v1alpha1":      {""},
		"example.twodefs.v1alpha1":       {""},
		"example.shared.v1alpha1":        {""},
		"example.dangling.v1alpha1":      {""},
		"example.cycle.v1alpha1":         {""},
		"example.slashed.v1alpha1":       {""},
		"example.described.v1alpha1":     {""},
		"example.chained.v1alpha1":       {"/a/inner/*/secret"},
		"example.referenced.v1alpha1":    nil,
		"example.twiceproperty.v1alpha1": {""},
		"example.twicemark.v1alpha1":     {""},
		"example.fanout.v1alpha1":        {"/owner"},
	} {
		got, ok, _ := h.Type(evidenceType)
		require.True(t, ok, evidenceType)
		require.Equal(t, want, got.Withheld, evidenceType)
	}
}

// fanout returns a schema that marks /owner, with n definitions that nothing references, each referring to the next
// twice by lone references: a check that followed each reference where it stands would walk 2^n paths, while one that
// follows none does work in proportion to the schema's size.
func fanout(n int) string {
	var defs strings.Builder
	for i := range n {
		fmt.Fprintf(&defs, `"d%d": {"properties": {"x": {"$ref": "#/$defs/d%d"}, "y": {"$ref": "#/$defs/d%d"}}}, `,
			i, i+1, i+1)
	}
	return `{"$defs": {` + defs.String() + fmt.Sprintf(`"d%d": {"type": "string"}}, `, n) +
		`"properties": {"owner": {"x-vexplain-withheld": true}}}`
}

// A change is told by the label value of its record's subject, read from the record's labels: the Hub reads no record for
// it, and its reader may get none.
func TestAChangedRecordNamesItsSubject(t *testing.T) {
	c := hubAPI(t)
	h := evidence.NewHub(getsNothing{c}, testingclock.NewFakePassiveClock(now))
	changed := h.Changed()
	heartbeat(t, c, scanner, "", now, typeOf(attest, time.Hour))
	write(t, c, about(attest, otherImage, now, `{"verdict": "good"}`), scanner, "")
	run(t, h)
	next := func() string {
		select {
		case subject := <-changed:
			return subject
		case <-time.After(10 * time.Second):
			require.Fail(t, "no change is told")
			return ""
		}
	}

	name := write(t, c, about(attest, firstImage, now, `{"verdict": "good"}`), scanner, "")
	require.Equal(t, image.LabelValue(), next(), "a record written")
	// A renewal changes nothing that a case reads, and a heartbeat is about no case's subject: neither is told.
	write(t, c, about(attest, firstImage, now.Add(time.Minute), `{"verdict": "good"}`), scanner, "")
	heartbeat(t, c, scanner, "", now.Add(time.Minute), typeOf(attest, time.Hour))
	write(t, c, about(attest, otherImage, now, `{"verdict": "bad"}`), scanner, "")
	require.Equal(t, fleetOf(otherImage).LabelValue(), next(), "a record whose data changed")
	require.NoError(t, c.Delete(t.Context(), &fleetv1alpha1.Evidence{ObjectMeta: metav1.ObjectMeta{Name: name}}))
	require.Equal(t, image.LabelValue(), next(), "a record deleted")
	// Of a record held before the start too.
	other, err := records.FleetEvidence(about(attest, otherImage, now, `{}`), scanner, "")
	require.NoError(t, err)
	require.NoError(t, c.Delete(t.Context(), other))
	require.Equal(t, fleetOf(otherImage).LabelValue(), next(), "a record held from the start deleted")
}

// getsNothing is a reader of the hub API server whose every get fails.
type getsNothing struct{ client.WithWatch }

func (getsNothing) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("no record is read by name")
}

// Two readers, such as vexplain-mcp and the triage controller, read one stored record as the same bytes, which the
// hash of a case's input is taken over.
func TestOneRecordReadsAlikeThroughTwoHubs(t *testing.T) {
	config := servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100}))
	c := clientOf(t, config)
	heartbeat(t, c, scanner, "", now, typeOf(sbom, 0))
	// One gzipped into binaryData, one in data, with white space of its own.
	bulky := `{"packages": [` + strings.Repeat(`{"name": "libbrotli1", "version": "1.0.9"}, `, 2000) + `{}]}`
	write(t, c, about(sbom, firstImage, now, bulky), scanner, "")
	write(t, c, about(sbom, otherImage, now, `{"packages":  [ {"name": "zlib"} ]}`), scanner, "")

	first, second := started(t, c), started(t, clientOf(t, config))
	for _, subject := range []fleetv1alpha1.ObjectRef{image, fleetOf(otherImage)} {
		a, err := first.Records(t.Context(), sbom, subject)
		require.NoError(t, err)
		b, err := second.Records(t.Context(), sbom, subject)
		require.NoError(t, err)
		require.Len(t, a, 1)
		require.Len(t, b, 1)
		require.Equal(t, string(a[0].Data), string(b[0].Data))
	}
}
