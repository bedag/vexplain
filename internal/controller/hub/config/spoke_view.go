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

package config

import (
	"fmt"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	configcontroller "github.com/bedag/vexplain/internal/controller/config"
	"github.com/bedag/vexplain/internal/text"
)

// maxSpokeCollectors and maxSpokeVersion are the bounds that the Spoke's schema sets on its list of collectors and on
// a collector's version, which a heartbeat's own bound is wider than.
const (
	maxSpokeCollectors = 64
	maxSpokeVersion    = 64
)

// summarize returns the CollectorsAvailable condition, availableCollectors and collectors of a Spoke from its cluster's
// heartbeats, at now, given whether the Spoke is Ready. A Spoke that isn't Ready can't know its collectors, which is
// not the same as unavailable ones, so they read Unknown.
func summarize(heartbeats []fleetv1alpha1.CollectorHeartbeat, ready bool, now time.Time) (
	metav1.Condition, string, []configv1alpha1.SpokeCollector) {
	heartbeats = slices.SortedFunc(slices.Values(heartbeats), func(a, b fleetv1alpha1.CollectorHeartbeat) int {
		return strings.Compare(a.Collector, b.Collector)
	})
	collectors := make([]configv1alpha1.SpokeCollector, 0, len(heartbeats))
	var down []string
	for _, h := range heartbeats {
		collector := configv1alpha1.SpokeCollector{Name: h.Collector, Roles: make([]configv1alpha1.SpokeCollectorRole, 0, len(h.Streams))}
		if h.Version != nil {
			version := text.CutChars(*h.Version, maxSpokeVersion)
			collector.Version = &version
		}
		grace := time.Duration(h.GraceSeconds) * time.Second
		for _, s := range h.Streams {
			role := configv1alpha1.SpokeCollectorRole{Role: s.Role, State: s.State, RenewTime: s.RenewTime.DeepCopy(),
				Available: metav1.ConditionUnknown}
			if ready {
				role.Available = metav1.ConditionFalse
				if s.RenewTime.Add(grace).After(now) {
					role.Available = metav1.ConditionTrue
				}
			}
			collector.Roles = append(collector.Roles, role)
		}
		collectors = append(collectors, collector)
		if ready && h.Available(now) != fleetv1alpha1.StreamsAvailable {
			down = append(down, unavailable(h, now))
		}
	}
	if len(collectors) > maxSpokeCollectors {
		collectors = collectors[:maxSpokeCollectors]
	}
	n := len(heartbeats)
	cond := metav1.Condition{Type: configv1alpha1.ConditionCollectorsAvailable}
	switch {
	case !ready:
		cond.Status, cond.Reason = metav1.ConditionUnknown, configv1alpha1.ReasonCollectorsUnknown
		cond.Message = "The hub can't reach the cluster, so it can't know its collectors; Ready says why."
	case n == 0:
		cond.Status, cond.Reason = metav1.ConditionFalse, configv1alpha1.ReasonNoCollectors
		cond.Message = "The cluster runs no Collector."
	case len(down) == 0:
		cond.Status, cond.Reason = metav1.ConditionTrue, configv1alpha1.ReasonCollectorsAvailable
	default:
		cond.Status, cond.Reason = metav1.ConditionFalse, configv1alpha1.ReasonCollectorsUnavailable
		cond.Message = configcontroller.Truncate(strings.Join(down, "; "))
	}
	available := 0
	if ready {
		available = n - len(down)
	}
	return cond, fmt.Sprintf("%d/%d", available, n), collectors
}

// unavailable says why the collector of h is not available at now: how long ago its oldest stream renewed, and what
// state that stream was in.
func unavailable(h fleetv1alpha1.CollectorHeartbeat, now time.Time) string {
	if len(h.Streams) == 0 {
		return h.Collector + ": no stream reported yet"
	}
	oldest := h.Streams[0]
	for _, s := range h.Streams[1:] {
		if s.RenewTime.Before(&oldest.RenewTime) {
			oldest = s
		}
	}
	grace := time.Duration(h.GraceSeconds) * time.Second
	return fmt.Sprintf("%s: no heartbeat for %dm (grace %s), stream was %s", h.Collector,
		int(now.Sub(oldest.RenewTime.Time)/time.Minute), shortDuration(grace), oldest.State)
}

// shortDuration writes d in whole minutes when it is such, as the grace of a collector is, and in seconds otherwise.
func shortDuration(d time.Duration) string {
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return fmt.Sprintf("%ds", d/time.Second)
}
