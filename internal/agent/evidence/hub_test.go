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

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apitest"
	"github.com/bedag/vexplain/internal/catalog"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/fleetclient"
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

// hubAPI starts a hub API server for the test, and returns a client of it whose lists of records must be paged.
func hubAPI(t *testing.T) client.WithWatch {
	t.Helper()
	return apitest.Paged(clientOf(t, servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100}))))
}

// clientOf returns a new client of the hub API server of config, as each process has its own.
func clientOf(t *testing.T, config *rest.Config) client.WithWatch {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	require.NoError(t, fleetv1beta1.AddToScheme(scheme))
	c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	require.NoError(t, err)
	return c
}

// fleetOf returns r as the hub names it.
func fleetOf(r collector.Ref) fleetv1beta1.ObjectRef { return playbook.Ref(r).ObjectRef() }

// write stores r of source from cluster, "" for the hub's own, as the stream runtime does, and returns its name.
func write(t *testing.T, c client.Client, r collector.Record, source, cluster string) string {
	t.Helper()
	e, err := records.FleetEvidence(r, source, cluster)
	require.NoError(t, err)
	var held fleetv1beta1.HubEvidence
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(e), &held); err != nil {
		require.NoError(t, client.IgnoreNotFound(err))
		require.NoError(t, c.Create(t.Context(), e))
		return e.Name
	}
	e.ResourceVersion = held.ResourceVersion
	require.NoError(t, c.Update(t.Context(), e))
	return e.Name
}

// heartbeat stores the CollectorHeartbeat of the collector source from cluster, "" for the hub's own, whose one stream
// was renewed at renewed and which declares produces, and writes it again when it is there.
func heartbeat(t *testing.T, c client.Client, source, cluster string, renewed time.Time, produces ...collector.EvidenceType) {
	t.Helper()
	role, where := configv1beta1.CollectorRoleSpoke, cluster
	if cluster == "" {
		role, where = configv1beta1.CollectorRoleHub, "local"
	}
	declared := &configv1beta1.CollectorCapabilities{Watch: configv1beta1.CollectorWatchSupported}
	for _, p := range produces {
		t := configv1beta1.ProducedType{Type: p.Type, Subjects: groupKinds(p.Subjects)}
		if seconds := int64(p.MaxAge / time.Second); seconds != 0 {
			t.MaxAgeSeconds = &seconds
		}
		if len(p.Schema) > 0 {
			t.Schema = ptr.To(string(p.Schema))
		}
		declared.Produces = append(declared.Produces, t)
	}
	b := &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: fleetv1alpha1.HeartbeatName(where, source)},
		Cluster:    where, Collector: source, GraceSeconds: int32(grace / time.Second), Declaration: declared,
		Streams: []configv1beta1.CollectorStream{{Role: role, State: configv1beta1.CollectorStreamLive,
			Since: metav1.NewTime(renewed), RenewTime: metav1.NewTime(renewed)}},
	}
	var held fleetv1alpha1.CollectorHeartbeat
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(b), &held); err != nil {
		require.NoError(t, client.IgnoreNotFound(err))
		require.NoError(t, c.Create(t.Context(), b))
		return
	}
	b.ResourceVersion = held.ResourceVersion
	require.NoError(t, c.Update(t.Context(), b))
}

// groupKinds returns kinds as a heartbeat holds them.
func groupKinds(kinds []schema.GroupKind) []configv1beta1.GroupKind {
	out := make([]configv1beta1.GroupKind, len(kinds))
	for i, k := range kinds {
		out[i] = configv1beta1.GroupKind{Kind: k.Kind}
		if k.Group != "" {
			out[i].Group = ptr.To(k.Group)
		}
	}
	return out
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
	var stored fleetv1beta1.HubEvidence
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
	if held, ok := list.(*fleetv1beta1.HubEvidenceList); ok && len(held.Items) > 0 {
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

	for subject, since := range map[fleetv1beta1.ObjectRef]time.Time{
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
			Fresh:  func(source, cluster string) bool { return engineCatalog.Fresh(source, cluster, now) },
			Expiry: engineCatalog.Expiry,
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
	var list fleetv1alpha1.CollectorHeartbeatList
	require.NoError(t, fleetclient.List(t.Context(), c, &list))
	cat := catalog.New()
	for _, b := range list.Items {
		for _, e := range catalog.HeartbeatsOf(&b) {
			cat.Put(e, now)
		}
	}
	cat.MarkSynced()
	return cat
}

// attestedPlan returns the plan of a review of Roles whose one rule passes a Role with a good attestation.
func attestedPlan(t *testing.T, cat *catalog.Catalog) *playbook.Plan {
	t.Helper()
	pb := playbooktest.RoleReview()
	pb.Spec.Rules = []configv1beta1.PlaybookRule{{Rule: attested}}
	rule := &configv1beta1.Rule{Spec: configv1beta1.RuleSpec{
		Inputs:    []configv1beta1.RuleInput{{Name: "attest", Type: attest}},
		Condition: "attest.verdict == 'good'", OutcomeExpression: ptr.To("'Pass'"),
		MessageExpression: ptr.To("'attested'"),
	}}
	plan, err := playbook.Compile(pb, map[string]*configv1beta1.Rule{attested: rule}, cat, cat.Generation(),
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
	_, err = h.Absences([]string{attest})
	require.ErrorIs(t, err, evidence.ErrNotSynced, "an empty list would read as every collector present")
	_, err = h.Clusters()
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

// exampleType declares example.v1alpha1 about images, with a field that its schema marks withheld.
var exampleType = collector.EvidenceType{Type: "example.v1alpha1", Subjects: []schema.GroupKind{imageKind},
	Schema: []byte(`{"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "properties": {` +
		`"owner": {"type": "string", "x-vexplain-withheld": true}}}`)}

func TestTypeKnownFromHeartbeat(t *testing.T) {
	c := hubAPI(t)
	heartbeat(t, c, scanner, clusterA, now, exampleType)

	got, ok, err := started(t, c).Type(exampleType.Type)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, []string{"/owner"}, got.Withheld)
}

// A heartbeat that goes takes its types away, and with them what they showed: nothing of it is served unmarked.
func TestAGoneHeartbeatServesNothing(t *testing.T) {
	c := hubAPI(t)
	heartbeat(t, c, scanner, clusterA, now, exampleType)
	h := started(t, c)
	_, ok, _ := h.Type(exampleType.Type)
	require.True(t, ok)

	require.NoError(t, c.Delete(t.Context(), &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: fleetv1alpha1.HeartbeatName(clusterA, scanner)}}))
	require.Eventually(t, func() bool {
		_, ok, _ := h.Type(exampleType.Type)
		return !ok
	}, 10*time.Second, 10*time.Millisecond)
}

// A heartbeat that no longer declares a type, or a role, drops that entry: the marks go with the type.
func TestAHeartbeatThatNoLongerDeclaresATypeDropsIt(t *testing.T) {
	c := hubAPI(t)
	heartbeat(t, c, scanner, clusterA, now, exampleType, typeOf(attest, 0))
	h := started(t, c)

	heartbeat(t, c, scanner, clusterA, now, typeOf(attest, 0))
	require.Eventually(t, func() bool {
		_, ok, _ := h.Type(exampleType.Type)
		return !ok
	}, 10*time.Second, 10*time.Millisecond)
	_, ok, _ := h.Type(attest)
	require.True(t, ok)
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

// A type whose schema marks the field that names its subject says so, for the kinds that it is about: presence names
// an image by its references, and a type without the mark names nothing.
func TestATypeSaysWhichFieldNamesItsSubject(t *testing.T) {
	c := hubAPI(t)
	presenceSchema, ok := sdkevidence.Schema(sdkevidence.TypePresence)
	require.True(t, ok)
	heartbeat(t, c, "workloads", clusterA, now, collector.EvidenceType{
		Type: sdkevidence.TypePresence, Subjects: []schema.GroupKind{imageKind}, Schema: presenceSchema,
	}, exampleType)
	h := started(t, c)

	served, ok, err := h.Type(sdkevidence.TypePresence)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, []string{"references"}, served.SubjectName)
	namers, err := h.Namers(imageKind)
	require.NoError(t, err)
	require.Equal(t, map[string][]string{sdkevidence.TypePresence: {"references"}}, namers)
	namers, err = h.Namers(schema.GroupKind{Kind: "Node"})
	require.NoError(t, err)
	require.Empty(t, namers)

	_, err = evidence.NewHub(c, testingclock.NewFakePassiveClock(now)).Namers(imageKind)
	require.ErrorIs(t, err, evidence.ErrNotSynced)
}

// The marks are found by a walk of the schema as its producer declared it, which follows properties,
// patternProperties, additionalProperties, unevaluatedProperties, items, prefixItems, additionalItems,
// unevaluatedItems, contains, allOf, anyOf, oneOf, not, if, then, else, dependentSchemas and each local reference
// #/$defs/<name>, together with the keywords beside it. Whatever it can't follow for sure withholds the whole data: a
// mark that isn't the boolean true, a mark it didn't reach (in a definition that nothing references, under a keyword it
// doesn't follow), a reference of another form (one with a / in its name, an external one, one that names nothing, an
// anchor, #, #/definitions, a percent-escape, a number), a reference that comes round, a dynamic reference, an $id
// below the root, another keyword that holds a reference, more than 1024 pointers, and a key twice in an object. A
// schema without any mark gives no pointers, whatever else it holds.
func TestTheMarkedFieldsAreFoundAtAnyDepth(t *testing.T) {
	c := hubAPI(t)
	marked := `{"x-vexplain-withheld": true}`
	cell := `"cell": {"properties": {"secret": ` + marked + `}}`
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
		"example.shadowed.v1alpha1": `{"$defs": {` + cell + `},
			"properties": {"a": {"$ref": "#/$defs/cell", "properties": {"value": {"type": "string"}}}}}`,
		"example.typed.v1alpha1": `{"$defs": {` + cell + `},
			"properties": {"a": {"$ref": "#/$defs/cell", "type": "object"}}}`,
		"example.unused.v1alpha1": `{"$defs": {` + cell + `}, "properties": {"a": {"type": "string"}}}`,
		"example.twosites.v1alpha1": `{"$defs": {` + cell + `}, "properties": {
			"a": {"$ref": "#/$defs/cell"}, "b": {"$ref": "#/$defs/cell", "properties": {"value": {"type": "string"}}}}}`,
		"example.twodefs.v1alpha1": `{"$defs": {` + cell + `, "other": {"properties": {"owner": ` + marked + `}}},
			"properties": {"a": {"$ref": "#/$defs/cell"}, "b": {"$ref": "#/$defs/cell"},
			"c": {"$ref": "#/$defs/other", "properties": {"value": {"type": "string"}}}}}`,
		"example.shared.v1alpha1": `{"$defs": {"cell": {"required": ["secret"], "properties": {"secret": ` + marked + `}}},
			"properties": {"a": {"$ref": "#/$defs/cell", "required": ["value"], "description": "a cell"}}}`,
		"example.dangling.v1alpha1": `{"properties": {"a": {"$ref": "#/$defs/nowhere"}}}`,
		"example.cycle.v1alpha1": `{"$defs": {"one": {"$ref": "#/$defs/two"}, "two": {"$ref": "#/$defs/one"}},
			"properties": {"a": {"$ref": "#/$defs/one"}}}`,
		// "a/b" is one definition's name to one reader, and $defs.a.b, a decoy without a mark, to another.
		"example.slashed.v1alpha1": `{"$defs": {"a/b": {"properties": {"secret": ` + marked + `}}, "a": {"b": {"type": "object"}}},
			"properties": {"c": {"$ref": "#/$defs/a/b"},
			"b": {"$ref": "#/$defs/a/b", "properties": {"value": {"type": "string"}}}}}`,
		"example.described.v1alpha1": `{"$defs": {"note": {"type": "string"}},
			"properties": {"owner": ` + marked + `, "note": {"$ref": "#/$defs/note", "description": "a note"}}}`,
		"example.chained.v1alpha1": `{"$defs": {"outer": {"properties": {"inner": {"$ref": "#/$defs/inner"}}},
			"inner": {"items": {"$ref": "#/$defs/cell"}}, ` + cell + `},
			"properties": {"a": {"$ref": "#/$defs/outer"}}}`,
		"example.referenced.v1alpha1": `{"$defs": {"note": {"type": "string"}},
			"properties": {"note": {"$ref": "#/$defs/note", "description": "a note"}}}`,
		"example.twiceproperty.v1alpha1": `{"properties": {"secret": ` + marked + `, "secret": {"type": "string"}}}`,
		"example.twicemark.v1alpha1":     `{"properties": {"secret": {"x-vexplain-withheld": false, "x-vexplain-withheld": true}}}`,
		"example.fanout.v1alpha1":        fanout(64, false),
		"example.fanned.v1alpha1":        fanout(64, true),
		"example.fanten.v1alpha1":        fanout(10, true),
		"example.faneleven.v1alpha1":     fanout(11, true),
		"example.idnamed.v1alpha1":       idNamed,
		"example.annotated.v1alpha1": `{"$defs": {` + cell + `},
			"properties": {"a": {"$ref": "#/$defs/cell", "description": "a cell"}}}`,
		"example.keywordnamed.v1alpha1": `{"properties": {"properties": ` + marked + `, "items": ` + marked + `,
			"$ref": ` + marked + `}}`,
		"example.elsewhere.v1alpha1": `{"properties": {"owner": ` + marked + `,
			"a": {"$ref": "https://schemas.example/elsewhere"}}}`,
		"example.nowhere.v1alpha1": `{"properties": {"owner": ` + marked + `, "a": {"$ref": "#/$defs/nowhere"}}}`,
		"example.round.v1alpha1": `{"$defs": {"one": {"$ref": "#/$defs/two"}, "two": {"$ref": "#/$defs/one"}},
			"properties": {"owner": ` + marked + `, "a": {"$ref": "#/$defs/one"}}}`,
		"example.anchored.v1alpha1": `{"$defs": {"cell": {"$anchor": "cell", "properties": {"secret": ` + marked + `}}},
			"properties": {"a": {"$ref": "#cell"}}}`,
		"example.legacy.v1alpha1": `{"definitions": {` + cell + `}, "properties": {"a": {"$ref": "#/definitions/cell"}}}`,
		"example.rooted.v1alpha1": `{"properties": {"owner": ` + marked + `, "self": {"$ref": "#"}}}`,
		// Literal names without a mark, which a reader that decodes or cuts the reference takes for cell.
		"example.percent.v1alpha1": `{"$defs": {` + cell + `, "c%65ll": {"type": "object"}},
			"properties": {"a": {"$ref": "#/$defs/cell"}, "b": {"$ref": "#/$defs/c%65ll"}}}`,
		"example.hashed.v1alpha1": `{"$defs": {` + cell + `, "cell#x": {"type": "object"}},
			"properties": {"a": {"$ref": "#/$defs/cell"}, "b": {"$ref": "#/$defs/cell#x"}}}`,
		"example.number.v1alpha1": `{"$defs": {` + cell + `}, "properties": {"a": {"$ref": 1}}}`,
		// The walk follows no dynamic reference, which applies cell at b too.
		"example.dynamic.v1alpha1": `{"$defs": {` + cell + `},
			"properties": {"a": {"$ref": "#/$defs/cell"}, "b": {"$dynamicRef": "#/$defs/cell"}}}`,
		"example.recursive.v1alpha1": `{"$defs": {` + cell + `},
			"properties": {"a": {"$ref": "#/$defs/cell"}, "b": {"$recursiveRef": "#"}}}`,
		// Below an $id, #/$defs/plain names b's own definition, which applies cell at b too.
		"example.rebased.v1alpha1": `{"$id": "urn:example:root", "$defs": {` + cell + `, "plain": {"type": "object"}},
			"properties": {"a": {"$ref": "#/$defs/cell"},
			"b": {"$id": "urn:example:b", "$defs": {"plain": {"$ref": "urn:example:root#/$defs/cell"}},
			      "$ref": "#/$defs/plain"}}}`,
		// The walk doesn't follow dependencies, which applies cell at the root too.
		"example.dependencies.v1alpha1": `{"$defs": {` + cell + `}, "properties": {"a": {"$ref": "#/$defs/cell"}},
			"dependencies": {"a": {"$ref": "#/$defs/cell"}}}`,
		"example.nesteddefs.v1alpha1": `{"properties": {"a": {"$defs": {` + cell + `}, "type": "object"}}}`,
		"example.annotation.v1alpha1": `{"properties": {"a": {"default": ` + marked + `}}}`,
		"example.allmarked.v1alpha1":  `{"x-vexplain-withheld": true, "properties": {"a": ` + marked + `}}`,
		"example.inside.v1alpha1": `{"properties": {"a": {"x-vexplain-withheld": true,
			"properties": {"b": ` + marked + `}}}}`,
		"example.applied.v1alpha1": `{"$defs": {` + cell + `}, "properties": {"a": {
			"contains": {"$ref": "#/$defs/cell"}, "not": {"properties": {"n": ` + marked + `}},
			"dependentSchemas": {"x": {"properties": {"d": ` + marked + `}}},
			"patternProperties": {"^p": {"properties": {"q": ` + marked + `}}},
			"unevaluatedProperties": {"properties": {"u": ` + marked + `}},
			"else": {"properties": {"e": ` + marked + `}}, "oneOf": [{"properties": {"o": ` + marked + `}}],
			"allOf": [{"properties": {"l": ` + marked + `}}], "items": [{"properties": {"i": ` + marked + `}}],
			"additionalItems": {"properties": {"x": ` + marked + `}},
			"unevaluatedItems": {"properties": {"y": ` + marked + `}}}}}`,
		"example.escaped.v1alpha1": `{"$defs": {"a/b~c": {"properties": {"secret": ` + marked + `}}},
			"properties": {"a": {"$ref": "#/$defs/a~1b~0c"}}}`,
	} {
		heartbeat(t, c, strings.Split(evidenceType, ".")[1], "", now,
			collector.EvidenceType{Type: evidenceType, Subjects: []schema.GroupKind{imageKind}, Schema: []byte(in2020(s))})
	}
	h := started(t, c)

	const aSecret, owner = "/a/secret", "/owner"
	for evidenceType, want := range map[string][]string{
		"example.nested.v1alpha1":        {"/byName/*/owner", "/either/a~1b", "/either/c~0d", "/matrix/*/*/secret"},
		"example.whole.v1alpha1":         {""},
		"example.unread.v1alpha1":        nil, // no mark: nothing to withhold, wherever its reference leads
		"example.unmarked.v1alpha1":      nil,
		"example.prefixed.v1alpha1":      {"/*/owner"},
		"example.conditional.v1alpha1":   {owner},
		"example.quoted.v1alpha1":        {""},
		"example.shadowed.v1alpha1":      {aSecret}, // the keywords beside a reference apply too
		"example.typed.v1alpha1":         {aSecret},
		"example.unused.v1alpha1":        {""},
		"example.twosites.v1alpha1":      {aSecret, "/b/secret"},
		"example.twodefs.v1alpha1":       {aSecret, "/b/secret", "/c/owner"},
		"example.shared.v1alpha1":        {aSecret},
		"example.dangling.v1alpha1":      nil,
		"example.cycle.v1alpha1":         nil,
		"example.slashed.v1alpha1":       {""},
		"example.described.v1alpha1":     {owner},
		"example.chained.v1alpha1":       {"/a/inner/*/secret"},
		"example.referenced.v1alpha1":    nil,
		"example.twiceproperty.v1alpha1": {""},
		"example.twicemark.v1alpha1":     {""},
		"example.fanout.v1alpha1":        {owner},
		"example.fanned.v1alpha1":        {""},
		"example.faneleven.v1alpha1":     {""},
		"example.idnamed.v1alpha1":       {"/o/$id", "/p/k", "/q/k"},
		"example.annotated.v1alpha1":     {aSecret},
		"example.keywordnamed.v1alpha1":  {"/$ref", "/items", "/properties"},
		"example.elsewhere.v1alpha1":     {""},
		"example.nowhere.v1alpha1":       {""},
		"example.round.v1alpha1":         {""},
		"example.anchored.v1alpha1":      {""},
		"example.legacy.v1alpha1":        {""},
		"example.rooted.v1alpha1":        {""},
		"example.percent.v1alpha1":       {""},
		"example.hashed.v1alpha1":        {""},
		"example.number.v1alpha1":        {""},
		"example.dynamic.v1alpha1":       {""},
		"example.recursive.v1alpha1":     {""},
		"example.rebased.v1alpha1":       {""},
		"example.dependencies.v1alpha1":  {""},
		"example.nesteddefs.v1alpha1":    {""},
		"example.annotation.v1alpha1":    {""},
		"example.allmarked.v1alpha1":     {""},
		"example.inside.v1alpha1":        {"/a", "/a/b"},
		"example.applied.v1alpha1": {"/a/*/i", "/a/*/q", "/a/*/secret", "/a/*/u", "/a/*/x", "/a/*/y", "/a/d", "/a/e",
			"/a/l", "/a/n", "/a/o"},
		"example.escaped.v1alpha1": {aSecret},
	} {
		got, ok, _ := h.Type(evidenceType)
		require.True(t, ok, evidenceType)
		require.Equal(t, want, got.Withheld, evidenceType)
	}
	got, _, _ := h.Type("example.fanten.v1alpha1")
	require.Len(t, got.Withheld, 1024, "2^10 pointers are within the bound")
}

// in2020 declares the schema s, an object, in the dialect of 2020-12, the one that the walk reads.
func in2020(s string) string {
	return `{"$schema": "https://json-schema.org/draft/2020-12/schema", ` + strings.TrimPrefix(s, "{")
}

// The walk resolves references as 2020-12 does, so a schema that marks a field is withheld whole unless its root
// declares exactly that dialect, and when $schema, or an id that an older dialect takes for a base, is below the root.
// Under draft-04, the id of a makes #/$defs/plain name a's own definition, which applies the root's cell at /a/c too.
func TestASchemaOfAnotherDialectIsWithheldWhole(t *testing.T) {
	c := hubAPI(t)
	const marked = `{"x-vexplain-withheld": true}`
	rebased := func(root string) string {
		return `{` + root + `"$defs": {"cell": {"properties": {"secret": ` + marked + `}}, "plain": {"type": "object"}},
			"properties": {"x": {"$ref": "#/$defs/cell"},
			"a": {"id": "urn:example:a", "$defs": {"plain": {"$ref": "urn:example:root#/$defs/cell"}},
			      "properties": {"c": {"$ref": "#/$defs/plain"}}}}}`
	}
	for evidenceType, s := range map[string]string{
		"example.draft4.v1alpha1":     rebased(`"$schema": "http://json-schema.org/draft-04/schema#", "id": "urn:example:root", `),
		"example.idbelow.v1alpha1":    rebased(`"$schema": "https://json-schema.org/draft/2020-12/schema", `),
		"example.undeclared.v1alpha1": `{"properties": {"owner": ` + marked + `}}`,
		"example.another.v1alpha1": `{"$schema": "https://json-schema.org/draft/2019-09/schema",
			"properties": {"owner": ` + marked + `}}`,
		"example.trailing.v1alpha1": `{"$schema": "https://json-schema.org/draft/2020-12/schema#",
			"properties": {"owner": ` + marked + `}}`,
		"example.schemabelow.v1alpha1": `{"$schema": "https://json-schema.org/draft/2020-12/schema",
			"properties": {"owner": ` + marked + `, "a": {"$schema": "http://json-schema.org/draft-04/schema#"}}}`,
		// A property named id is a schema, not a base: it changes nothing.
		"example.idproperty.v1alpha1": `{"$schema": "https://json-schema.org/draft/2020-12/schema",
			"properties": {"owner": ` + marked + `, "id": {"type": "string"}}}`,
		"example.oldunmarked.v1alpha1": `{"$schema": "http://json-schema.org/draft-04/schema#",
			"properties": {"a": {"id": "urn:example:a"}}}`,
	} {
		heartbeat(t, c, strings.Split(evidenceType, ".")[1], "", now,
			collector.EvidenceType{Type: evidenceType, Subjects: []schema.GroupKind{imageKind}, Schema: []byte(s)})
	}
	h := started(t, c)

	for evidenceType, want := range map[string][]string{
		"example.draft4.v1alpha1":      {""},
		"example.idbelow.v1alpha1":     {""},
		"example.undeclared.v1alpha1":  {""},
		"example.another.v1alpha1":     {""},
		"example.trailing.v1alpha1":    {""},
		"example.schemabelow.v1alpha1": {""},
		"example.idproperty.v1alpha1":  {"/owner"},
		"example.oldunmarked.v1alpha1": nil, // no mark: nothing to withhold, whatever its dialect
	} {
		got, ok, _ := h.Type(evidenceType)
		require.True(t, ok, evidenceType)
		require.Equal(t, want, got.Withheld, evidenceType)
	}
}

// idNamed is a schema that marks a property named $id, beside a definition reached through two lone references.
const idNamed = `{"$defs": {"cell": {"properties": {"k": {"x-vexplain-withheld": true}}}},
	"properties": {"p": {"$ref": "#/$defs/cell"}, "q": {"$ref": "#/$defs/cell"},
	               "o": {"properties": {"$id": {"x-vexplain-withheld": true}}}}}`

// The data of a type whose schema marks a property named $id loses that property, and the marked fields of a
// definition reached twice.
func TestAMarkedPropertyNamedAsAKeywordIsWithheld(t *testing.T) {
	c := hubAPI(t)
	const idType = "example.idnamed.v1alpha1"
	heartbeat(t, c, scanner, clusterA, now,
		collector.EvidenceType{Type: idType, Subjects: []schema.GroupKind{imageKind}, Schema: []byte(in2020(idNamed))})
	write(t, c, about(idType, firstImage, now,
		`{"p": {"k": "p-secret", "v": 1}, "q": {"k": "q-secret"}, "o": {"$id": "owner-secret", "name": "web"}}`),
		scanner, clusterA)
	h := started(t, c)

	served, ok, err := h.Type(idType)
	require.NoError(t, err)
	require.True(t, ok)
	got, err := h.Records(t.Context(), idType, image)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.JSONEq(t, `{"p": {"v": 1}, "q": {}, "o": {"name": "web"}}`,
		string(evidence.Withhold(got[0].Data, served.Withheld)))
}

// fanout returns a schema of n definitions, each referring to the next twice by lone references. When referenced, the
// root refers to the first and the last marks itself, which marks 2^n fields; otherwise nothing refers to them and the
// root marks /owner. A walk that took a definition anew wherever it is referenced would take 2^n steps.
func fanout(n int, referenced bool) string {
	var defs strings.Builder
	for i := range n {
		fmt.Fprintf(&defs, `"d%d": {"properties": {"x": {"$ref": "#/$defs/d%d"}, "y": {"$ref": "#/$defs/d%d"}}}, `,
			i, i+1, i+1)
	}
	if referenced {
		return `{"$defs": {` + defs.String() + fmt.Sprintf(`"d%d": {"x-vexplain-withheld": true}}, `, n) +
			`"properties": {"a": {"$ref": "#/$defs/d0"}}}`
	}
	return `{"$defs": {` + defs.String() + fmt.Sprintf(`"d%d": {"type": "string"}}, `, n) +
		`"properties": {"owner": {"x-vexplain-withheld": true}}}`
}

// A detail is marked as a withheld field is, and found by the same walk, behind a reference too. A detail mark that the
// walk can't place marks nothing, where a withheld one withholds all: a detail is left out for its size alone. Each
// keyword is walked apart, so a field that both mark is in both lists, and the marks of one that can't be placed change
// nothing of the other's.
func TestTheDetailsAreFoundByTheSameWalk(t *testing.T) {
	c := hubAPI(t)
	const detail, withheld = `{"x-vexplain-detail": true}`, `{"x-vexplain-withheld": true}`
	const blob, label = "/blob", "/label"
	document := `"document": {"properties": {"content": ` + detail + `, "format": {"type": "string"}}}`
	for evidenceType, s := range map[string]string{
		"example.detailed.v1alpha1": `{"properties": {"blob": ` + detail + `, "name": {"type": "string"}}}`,
		"example.byref.v1alpha1": `{"$defs": {` + document + `},
			"properties": {"platforms": {"items": {"$ref": "#/$defs/document"}}}}`,
		"example.unreached.v1alpha1": `{"$defs": {` + document + `}, "properties": {"blob": ` + detail + `}}`,
		"example.external.v1alpha1": `{"properties": {"blob": ` + detail + `,
			"a": {"$ref": "https://schemas.example/elsewhere"}}}`,
		"example.text.v1alpha1": `{"properties": {"blob": {"x-vexplain-detail": "true"}}}`,
		"example.root.v1alpha1": `{"x-vexplain-detail": true, "properties": {"name": {"type": "string"}}}`,
		"example.both.v1alpha1": `{"properties": {"label": {"x-vexplain-withheld": true, "x-vexplain-detail": true},
			"blob": ` + detail + `}}`,
		"example.unwithheld.v1alpha1": `{"$defs": {"cell": ` + withheld + `}, "properties": {"blob": ` + detail + `}}`,
		"example.undetailed.v1alpha1": `{"$defs": {"cell": ` + detail + `}, "properties": {"label": ` + withheld + `}}`,
	} {
		heartbeat(t, c, strings.Split(evidenceType, ".")[1], "", now,
			collector.EvidenceType{Type: evidenceType, Subjects: []schema.GroupKind{imageKind}, Schema: []byte(in2020(s))})
	}
	h := started(t, c)

	for evidenceType, want := range map[string]evidence.Type{
		"example.detailed.v1alpha1":   {Details: []string{blob}},
		"example.byref.v1alpha1":      {Details: []string{"/platforms/*/content"}},
		"example.unreached.v1alpha1":  {},
		"example.external.v1alpha1":   {},
		"example.text.v1alpha1":       {},
		"example.root.v1alpha1":       {},
		"example.both.v1alpha1":       {Withheld: []string{label}, Details: []string{blob, label}},
		"example.unwithheld.v1alpha1": {Withheld: []string{""}, Details: []string{blob}},
		"example.undetailed.v1alpha1": {Withheld: []string{label}},
	} {
		got, ok, err := h.Type(evidenceType)
		require.NoError(t, err)
		require.True(t, ok, evidenceType)
		require.Equal(t, want.Withheld, got.Withheld, evidenceType)
		require.Equal(t, want.Details, got.Details, evidenceType)
	}
}

// Each platform's document in an SBOM is a detail, which only a matcher reads: the triage plane reads the record
// without the documents, with every other field.
func TestAnSBOMIsReadWithoutItsDocuments(t *testing.T) {
	c := hubAPI(t)
	heartbeat(t, c, scanner, "", now, typeOf(sdkevidence.TypeSBOM, 0))
	digest := "sha256:" + strings.Repeat("a1", 32)
	data, err := json.Marshal(sdkevidence.SBOM{
		Packages: []sdkevidence.SBOMPackage{
			{ID: "p1", Name: "libbrotli1", Version: "1.0.9-2+deb12u2", Type: "deb", Platforms: []string{"linux/amd64"}},
		},
		Platforms: []sdkevidence.SBOMPlatform{
			{
				Platform: "linux/amd64", Digest: digest, CoveragePercent: 95,
				Distro: &sdkevidence.Distro{ID: "debian", Version: "12"}, Producer: &sdkevidence.Producer{Name: "syft"},
				Document: &sdkevidence.SBOMDocument{Format: sdkevidence.SBOMFormatSyftJSON,
					Content: json.RawMessage(`{"artifacts": [{"name": "libbrotli1"}]}`)},
			},
			{Platform: "linux/s390x", Failure: "NoMatchingPlatform"},
		},
	})
	require.NoError(t, err)
	write(t, c, about(sdkevidence.TypeSBOM, firstImage, now, string(data)), scanner, "")
	h := started(t, c)

	served, ok, err := h.Type(sdkevidence.TypeSBOM)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, []string{everyDocument}, served.Details, "the SDK's schema marks them")
	require.Empty(t, served.Withheld)
	got, err := h.Records(t.Context(), sdkevidence.TypeSBOM, image)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.JSONEq(t, `{"packages": [{"id": "p1", "name": "libbrotli1", "version": "1.0.9-2+deb12u2", "type": "deb",
		"platforms": ["linux/amd64"]}], "platforms": [
		{"platform": "linux/amd64", "digest": "`+digest+`", "coveragePercent": 95,
		 "distro": {"id": "debian", "version": "12"}, "producer": {"name": "syft"}},
		{"platform": "linux/s390x", "coveragePercent": 0, "failure": "NoMatchingPlatform"}
	]}`, string(got[0].Data))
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
	require.NoError(t, c.Delete(t.Context(), &fleetv1beta1.HubEvidence{ObjectMeta: metav1.ObjectMeta{Name: name}}))
	require.Equal(t, image.LabelValue(), next(), "a record deleted")
	// Of a record held before the start too.
	other, err := records.FleetEvidence(about(attest, otherImage, now, `{}`), scanner, "")
	require.NoError(t, err)
	require.NoError(t, c.Delete(t.Context(), other))
	require.Equal(t, fleetOf(otherImage).LabelValue(), next(), "a record held from the start deleted")
}

// A collector that counts again, and a type that is served from now on, change what every case reads, though no record
// changed: both are told, by no subject. A renewal of either isn't.
func TestAHeartbeatThatCountsAgainIsTold(t *testing.T) {
	c := hubAPI(t)
	h := evidence.NewHub(c, testingclock.NewFakePassiveClock(now))
	changed := h.Changed()
	heartbeat(t, c, scanner, "", now.Add(-grace-time.Second), typeOf(attest, time.Hour))
	run(t, h)
	next := func(what string) string {
		select {
		case subject := <-changed:
			return subject
		case <-time.After(10 * time.Second):
			require.Fail(t, "not told: "+what)
			return "nothing"
		}
	}

	heartbeat(t, c, scanner, "", now.Add(-time.Minute), typeOf(attest, time.Hour))
	require.Empty(t, next("a collector that was out of reach"))
	heartbeat(t, c, scanner, "", now.Add(-time.Second), typeOf(attest, time.Hour))
	heartbeat(t, c, scanner, "", now.Add(-time.Second), typeOf(attest, time.Hour), typeOf("com.example.signature.v1", time.Hour))
	require.Empty(t, next("a type that nothing served"))
	heartbeat(t, c, scanner, "", now, typeOf(attest, time.Hour), typeOf("com.example.signature.v1", time.Hour))
	write(t, c, about(attest, firstImage, now, `{"verdict": "good"}`), scanner, "")
	require.Equal(t, image.LabelValue(), next("a record written"), "the renewals before it are not told")
}

// A Hub that nobody asks for its changes, as vexplain-mcp's, goes on after a heartbeat that has some.
func TestAHubThatNobodyAsksTakesEveryHeartbeat(t *testing.T) {
	c := hubAPI(t)
	h := started(t, c)
	for _, evidenceType := range []string{attest, "com.example.signature.v1"} {
		heartbeat(t, c, scanner, "", now, typeOf(evidenceType, time.Hour))
		require.Eventually(t, func() bool {
			_, served, _ := h.Type(evidenceType)
			return served
		}, 10*time.Second, 10*time.Millisecond, evidenceType)
	}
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
	for _, subject := range []fleetv1beta1.ObjectRef{image, fleetOf(otherImage)} {
		a, err := first.Records(t.Context(), sbom, subject)
		require.NoError(t, err)
		b, err := second.Records(t.Context(), sbom, subject)
		require.NoError(t, err)
		require.Len(t, a, 1)
		require.Len(t, b, 1)
		require.Equal(t, string(a[0].Data), string(b[0].Data))
	}
}
