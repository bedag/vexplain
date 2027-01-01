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

package rows

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/playbook"
)

const (
	clusterB = "cluster-b"
	scanner  = "scanner"
	sbomType = "sbom"
)

var (
	imageGK        = schema.GroupKind{Group: "vexplain.bedag.ch", Kind: "Image"}
	deploymentGK   = schema.GroupKind{Group: "apps", Kind: kindDeployment}
	imageKind      = configv1beta1.GroupKind{Group: ptr.To(imageGK.Group), Kind: imageGK.Kind}
	deploymentKind = configv1beta1.GroupKind{Group: ptr.To(deploymentGK.Group), Kind: deploymentGK.Kind}
)

// beat returns the heartbeat of the collector source in cluster, with one Spoke stream renewed at renewed and a grace
// of a minute, that declares produces and operations.
func beat(cluster, source string, renewed time.Time, produces []configv1beta1.ProducedType,
	operations ...configv1beta1.CollectorOperation) *fleetv1alpha1.CollectorHeartbeat {
	return &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: cluster + "." + source}, Cluster: cluster, Collector: source,
		GraceSeconds: 60,
		Declaration:  &configv1beta1.CollectorCapabilities{Produces: produces, Operations: operations},
		Streams: []configv1beta1.CollectorStream{{Role: configv1beta1.CollectorRoleSpoke,
			State: configv1beta1.CollectorStreamLive, Since: metav1.NewTime(renewed), RenewTime: metav1.NewTime(renewed)}},
	}
}

func produced(evidenceType string, maxAge time.Duration,
	subjects ...configv1beta1.GroupKind) configv1beta1.ProducedType {
	t := configv1beta1.ProducedType{Type: evidenceType, Subjects: subjects}
	if maxAge > 0 {
		t.MaxAgeSeconds = ptr.To(int64(maxAge / time.Second))
	}
	return t
}

func operation(name string, when configv1beta1.OperationWhen, produces ...string) configv1beta1.CollectorOperation {
	return configv1beta1.CollectorOperation{Name: name, Subject: imageKind, Produces: produces, When: when}
}

func TestATypeIsWhatEveryDeclarationSays(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	d := newDeclarations()
	_, ok := d.of(sbomType)
	require.False(t, ok)
	// cluster-a's heartbeat is long past its grace, and still declares what its collector produces.
	d.put(beat(clusterA, scanner, now.Add(-time.Hour),
		[]configv1beta1.ProducedType{produced(sbomType, 0, imageKind)}), now)
	d.put(beat(clusterB, scanner, now, []configv1beta1.ProducedType{
		produced(sbomType, 0, deploymentKind, imageKind), produced("presence", 0, imageKind)}), now)
	sbom, ok := d.of(sbomType)
	require.True(t, ok)
	require.Equal(t, sbomType, sbom.name)
	require.Equal(t, []schema.GroupKind{deploymentGK, imageGK}, sbom.subjects)
	require.Equal(t, []string{"presence", sbomType}, d.types())

	d.forget(clusterB+"."+scanner, now)
	sbom, ok = d.of(sbomType)
	require.True(t, ok)
	require.Equal(t, []schema.GroupKind{imageGK}, sbom.subjects)
	_, ok = d.of("presence")
	require.False(t, ok)
	require.Equal(t, []string{sbomType}, d.types())

	d.forget(clusterA+"."+scanner, now)
	_, ok = d.of(sbomType)
	require.False(t, ok)
	require.Empty(t, d.types())
	d.forget(clusterA+"."+scanner, now) // a heartbeat that it doesn't hold is no harm
}

// A heartbeat that loses a role loses the entry of that role, though the heartbeat stays.
func TestARoleThatAHeartbeatNoLongerHasGoes(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	d := newDeclarations()
	h := beat(clusterA, scanner, now, []configv1beta1.ProducedType{produced(sbomType, 0, imageKind)})
	h.Streams = append(h.Streams, configv1beta1.CollectorStream{Role: configv1beta1.CollectorRoleHub,
		State: configv1beta1.CollectorStreamLive, Since: metav1.NewTime(now), RenewTime: metav1.NewTime(now)})
	d.put(h, now)
	hubs := record{evidenceType: sbomType, source: scanner, made: now}
	require.Equal(t, fleetv1beta1.EvidenceCurrent, d.state(hubs, now))

	h = h.DeepCopy()
	h.Streams = h.Streams[:1]
	d.put(h, now)
	require.Equal(t, fleetv1beta1.EvidenceStale, d.state(hubs, now), "the hub's stream went")
	clusters := record{evidenceType: sbomType, source: scanner, cluster: clusterA, made: now}
	require.Equal(t, fleetv1beta1.EvidenceCurrent, d.state(clusters, now))
	_, ok := d.of(sbomType)
	require.True(t, ok)
}

func TestAStreamSaysThatASubjectExists(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	d := newDeclarations()
	d.put(beat(clusterA, "workloads", now, []configv1beta1.ProducedType{produced("presence", 0, imageKind)}), now)
	d.put(beat(clusterA, scanner, now, []configv1beta1.ProducedType{
		produced(sbomType, 0, imageKind), produced("advisories", 0, imageKind), produced("fixes", 0, imageKind)},
		operation("scan", configv1beta1.OperationWhenEverySubject, sbomType),
		operation("advise", configv1beta1.OperationWhenOnRequest, "advisories", "fixes"),
		operation("fix", configv1beta1.OperationWhenEverySubject, "fixes")), now)
	for evidenceType, want := range map[string]struct{ streamed, onRequest bool }{
		"presence":   {streamed: true},
		sbomType:     {},
		"advisories": {onRequest: true},
		"fixes":      {}, // one of its operations asks for every subject
	} {
		got, ok := d.of(evidenceType)
		require.True(t, ok, evidenceType)
		require.Equal(t, want.streamed, got.streamed, evidenceType)
		require.Equal(t, want.onRequest, got.onRequest, evidenceType)
	}
}

func TestTheStateIsTheEngines(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	const maxAge = time.Hour
	d := newDeclarations()
	produces := []configv1beta1.ProducedType{produced(sbomType, maxAge, imageKind)}
	d.put(beat(clusterA, "fresh", now, produces), now)
	d.put(beat(clusterA, "silent", now.Add(-time.Hour), produces), now)
	for _, source := range []string{"fresh", "silent", "missing"} {
		for _, age := range []time.Duration{10 * time.Minute, 2 * time.Hour} {
			for _, coverage := range []*int32{ptr.To[int32](100), ptr.To[int32](50), nil} {
				r := record{evidenceType: sbomType, source: source, cluster: clusterA, made: now.Add(-age),
					coverage: coverage}
				current, _ := playbook.Current(sbomType, playbook.Record{Source: source, Cluster: clusterA, Time: r.made},
					now, func(string, string) time.Duration { return maxAge },
					func(s, _ string) bool { return s == "fresh" })
				want := fleetv1beta1.EvidenceCurrent
				switch {
				case !current:
					want = fleetv1beta1.EvidenceStale
				case coverage != nil && *coverage < 100:
					want = fleetv1beta1.EvidencePartial
				}
				require.Equal(t, want, d.state(r, now), "%s, %s old, coverage %v", source, age, ptr.Deref(coverage, -1))
			}
		}
	}
}

// One collector in two clusters gives its records the shortest maximum age of its fresh declarations: once the one
// with the shorter goes silent, the longer one counts, as soon as it has, with no heartbeat in between.
func TestAMaximumAgeFollowsTheFreshDeclarations(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	for name, renewed := range map[string]time.Time{"renewed now": now, "renewed a day ahead": now.Add(24 * time.Hour)} {
		t.Run(name, func(t *testing.T) {
			d := newDeclarations()
			d.put(beat(clusterA, scanner, renewed,
				[]configv1beta1.ProducedType{produced(sbomType, time.Hour, imageKind)}), now)
			b := beat(clusterB, scanner, now, []configv1beta1.ProducedType{produced(sbomType, 24*time.Hour, imageKind)})
			b.GraceSeconds = 3600
			d.put(b, now)
			r := record{evidenceType: sbomType, source: scanner, cluster: clusterB, made: now.Add(-2 * time.Hour)}
			require.Equal(t, fleetv1beta1.EvidenceStale, d.state(r, now), "both are fresh: an hour counts")
			later := now.Add(2 * time.Minute) // cluster-a is silent
			r.made = later.Add(-2 * time.Hour)
			require.Equal(t, fleetv1beta1.EvidenceCurrent, d.state(r, later), "only cluster-b is fresh: a day counts")
		})
	}
}

// put and forget run beside of, types and state; go test -race checks that they share nothing unguarded.
func TestDeclarationsAnswerWhileTheyChange(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	d := newDeclarations()
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 200 {
			cluster := fmt.Sprintf("cluster-%d", i%5)
			d.put(beat(cluster, scanner, now, []configv1beta1.ProducedType{produced(sbomType, time.Hour, imageKind)},
				operation("scan", configv1beta1.OperationWhenEverySubject, sbomType)), now)
			if i%3 == 0 {
				d.forget(cluster+"."+scanner, now)
			}
		}
	})
	for range 4 {
		wg.Go(func() {
			for i := range 200 {
				_, _ = d.of(sbomType)
				_ = d.types()
				r := record{evidenceType: sbomType, source: scanner, cluster: clusterA, made: now}
				_ = d.state(r, now.Add(time.Duration(i)*time.Second))
			}
		})
	}
	wg.Wait()
}

func TestASchemaThatBreaksTheReaderLeavesItsTypeWithoutATable(t *testing.T) {
	was := readTable
	t.Cleanup(func() { readTable = was })
	readTable = func([][]byte, evidenceschema.Marks) (evidenceschema.Table, error) { panic("broken") }
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	d := newDeclarations()
	pt := produced(sbomType, 0, imageKind)
	pt.Schema = ptr.To(`{"type":"object"}`)
	d.put(beat(clusterA, scanner, now, []configv1beta1.ProducedType{pt}), now)
	got, ok := d.of(sbomType)
	require.True(t, ok)
	require.Empty(t, got.table.Lists)
	require.Equal(t, "its schema couldn't be read", got.noTable)
}
