//go:build e2e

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

package e2e

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/collector/streams"
)

const (
	// hubCluster is the hub's own cluster, under its default name, since the suite's OperatorConfig names none.
	hubCluster = "local"
	// standInRenewal is how often the suite renews the heartbeats that it plays: well within a collector's grace.
	standInRenewal = 30 * time.Second
)

// standInState holds the collectors that the suite plays, and stops the goroutine that renews their heartbeats.
var standInState struct {
	mu      sync.Mutex
	players []player
	stop    context.CancelFunc
	done    chan struct{}
}

// player is a collector that the suite plays: its name, its cluster, and what its heartbeat declares.
type player struct {
	source, cluster string
	declaration     records.Declaration
}

// standIn plays the collector source of cluster, whose heartbeat declares d, until the suite ends: it writes the
// heartbeat at once, and the suite renews it. For the hub's own cluster it goes into the spoke API server, where the
// copier brings it over, as the heartbeat of a collector there does; for any other cluster it goes into the hub API
// server with its cluster, as a copy of that cluster's would. Without a grace, d has a Collector's default.
func standIn(source, cluster string, d records.Declaration) {
	d.Kinds, d.Types, d.Operations, d.Feeds = orEmpty(d.Kinds), orEmpty(d.Types), orEmpty(d.Operations), orEmpty(d.Feeds)
	d.GraceSeconds = cmp.Or(d.GraceSeconds, 300)
	p := player{source: source, cluster: cluster, declaration: d}
	standInState.mu.Lock()
	standInState.players = append(slices.DeleteFunc(standInState.players, p.is), p)
	standInState.mu.Unlock()
	Expect(p.renew(context.Background())).To(Succeed())
}

// standInGone stops playing the collector source of cluster, and deletes its heartbeat. It holds the lock that a round
// of renewals holds, so that no round writes the heartbeat again once it is deleted.
func standInGone(source, cluster string) {
	p := player{source: source, cluster: cluster}
	standInState.mu.Lock()
	defer standInState.mu.Unlock()
	standInState.players = slices.DeleteFunc(standInState.players, p.is)
	Expect(client.IgnoreNotFound(k8s.Delete(context.Background(), p.heartbeat()))).To(Succeed())
}

// declaring declares evidenceType about subjects, untyped and current until replaced, as a played collector does.
func declaring(evidenceType string, subjects ...configv1alpha1.GroupKind) records.DeclaredType {
	return records.DeclaredType{Type: evidenceType, Subjects: subjects}
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (p player) is(other player) bool { return p.source == other.source && p.cluster == other.cluster }

// record returns the heartbeat as of now.
func (p player) record(now time.Time) (client.Object, error) {
	d := p.declaration
	d.Stream = records.Stream{State: "Live", Since: now}
	r, err := records.Heartbeat(p.source, d, now)
	if err != nil {
		return nil, err
	}
	if p.cluster == hubCluster {
		return records.ClusterEvidence(r, p.source)
	}
	return records.FleetEvidence(r, p.source, p.cluster)
}

// heartbeat returns the stored heartbeat's identity, to delete it by.
func (p player) heartbeat() client.Object {
	e, err := p.record(time.Now())
	Expect(err).NotTo(HaveOccurred())
	return e
}

// renew writes the heartbeat, with Create or Update as the stream runtime writes it.
func (p player) renew(ctx context.Context) error {
	e, err := p.record(time.Now())
	if err != nil {
		return err
	}
	return streams.WriteRecord(ctx, k8s, e, "")
}

// startStandIns runs the goroutine that renews every heartbeat that the suite plays each standInRenewal. A round holds
// the lock, so that standInGone waits for it. A renewal that fails is tried again at the next round, and logged unless
// the API server is unavailable, as while a spec has stopped it.
func startStandIns() {
	ctx, cancel := context.WithCancel(context.Background())
	standInState.stop, standInState.done = cancel, make(chan struct{})
	go func() {
		defer close(standInState.done)
		for ticker := time.NewTicker(standInRenewal); ; {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				standInState.mu.Lock()
				for _, p := range standInState.players {
					if err := p.renew(ctx); err != nil && ctx.Err() == nil && !apierrors.IsServiceUnavailable(err) {
						_, _ = fmt.Fprintf(GinkgoWriter, "renewing the heartbeat of %s in %s: %v\n", p.source, p.cluster, err)
					}
				}
				standInState.mu.Unlock()
			}
		}
	}()
}

// stopStandIns stops the renewing goroutine and waits for it.
func stopStandIns() {
	if standInState.stop != nil {
		standInState.stop()
		<-standInState.done
	}
}
