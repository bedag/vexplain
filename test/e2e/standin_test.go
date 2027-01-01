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
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/collector/records"
)

// standInRenewal is how often the suite renews the heartbeats that it plays: well within a collector's grace.
const standInRenewal = 30 * time.Second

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
	declaration     configv1beta1.CollectorCapabilities
}

// standIn plays the collector source of cluster, whose heartbeat declares d, until the suite ends: it writes the
// heartbeat into the hub API server at once, as the hub writes one from a cluster's Collector, and the suite renews it.
// The heartbeat has a Collector's default grace and a Spoke stream, which renews the collector's records from cluster.
// Of the labels of the hub's own heartbeats it has the cluster's alone: the cluster's copier finds by it the kinds that
// d introduces, and copies the records of source while the heartbeat is there, and the hub's own writer leaves a
// heartbeat without the others alone.
func standIn(source, cluster string, d configv1beta1.CollectorCapabilities) {
	d.Watch = configv1beta1.CollectorWatchSupported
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
	Expect(client.IgnoreNotFound(k8s.Delete(context.Background(), &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: p.name()}}))).To(Succeed())
}

// declaring declares evidenceType about subjects, untyped and current until replaced, as a played collector does.
func declaring(evidenceType string, subjects ...configv1beta1.GroupKind) configv1beta1.ProducedType {
	return configv1beta1.ProducedType{Type: evidenceType, Subjects: subjects}
}

func (p player) is(other player) bool { return p.source == other.source && p.cluster == other.cluster }

// name is the name of the heartbeat.
func (p player) name() string { return fleetv1alpha1.HeartbeatName(p.cluster, p.source) }

// renew writes the heartbeat, its stream renewed now, with Create or Update.
func (p player) renew(ctx context.Context) error {
	now := metav1.Now()
	h := &fleetv1alpha1.CollectorHeartbeat{
		ObjectMeta: metav1.ObjectMeta{Name: p.name(), Labels: map[string]string{fleetv1beta1.LabelCluster: p.cluster}},
		Cluster:    p.cluster, Collector: p.source, GraceSeconds: records.DefaultGraceSeconds,
		Declaration: p.declaration.DeepCopy(),
		Streams: []configv1beta1.CollectorStream{{Role: configv1beta1.CollectorRoleSpoke,
			State: configv1beta1.CollectorStreamLive, Since: now, RenewTime: now}},
	}
	var held fleetv1alpha1.CollectorHeartbeat
	switch err := k8s.Get(ctx, client.ObjectKeyFromObject(h), &held); {
	case apierrors.IsNotFound(err):
		return k8s.Create(ctx, h)
	case err != nil:
		return err
	}
	h.ResourceVersion = held.ResourceVersion
	return k8s.Update(ctx, h)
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
