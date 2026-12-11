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

package v1alpha1

import (
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

// LabelRole is the label that holds the role of the Collector whose heartbeat it is, set by the heartbeat's writer.
const LabelRole = "fleet.vexplain.bedag.ch/role"

// HeartbeatName returns the name of the heartbeat of a cluster's Collector: the cluster, a dot and the Collector.
func HeartbeatName(cluster, collector string) string { return cluster + "." + collector }

// Streams' availability, as a Kubernetes condition status says it.
const (
	StreamsAvailable   = "True"
	StreamsUnavailable = "False"
	StreamsUnknown     = "Unknown"
)

// Available says whether the heartbeat's streams are available at now: True when each entry's renewTime plus the
// grace is after now, False when any isn't, and Unknown without entries. Readers share it with the table, so that
// none judges a renewal by a clock or a grace of its own.
func (h CollectorHeartbeat) Available(now time.Time) string {
	if len(h.Streams) == 0 {
		return StreamsUnknown
	}
	grace := time.Duration(h.GraceSeconds) * time.Second
	for _, s := range h.Streams {
		if !s.RenewTime.Add(grace).After(now) {
			return StreamsUnavailable
		}
	}
	return StreamsAvailable
}

// OldestRenewal returns the earliest renewTime of the heartbeat's streams, and false without entries.
func (h CollectorHeartbeat) OldestRenewal() (time.Time, bool) {
	if len(h.Streams) == 0 {
		return time.Time{}, false
	}
	oldest := slices.MinFunc(h.Streams, func(a, b configv1alpha1.CollectorStream) int {
		return a.RenewTime.Compare(b.RenewTime.Time)
	})
	return oldest.RenewTime.Time, true
}

// StreamStates returns the states of the heartbeat's streams, comma-joined in the entries' order.
func (h CollectorHeartbeat) StreamStates() string {
	states := make([]string, 0, len(h.Streams))
	for _, s := range h.Streams {
		states = append(states, string(s.State))
	}
	return strings.Join(states, ",")
}

// CollectorHeartbeat is what the hub keeps of one Collector of one cluster: its declaration and its streams, as the
// cluster's Collector holds them in its status. Only the hub writes it, so that a reader on the hub needs no reach into
// any cluster. It is cluster-scoped, named by HeartbeatName, and keeps no managed fields, since the hub writes it again
// with every renewal.
// +kubebuilder:object:root=true
type CollectorHeartbeat struct {
	metav1.TypeMeta `json:",inline"`
	// metadata is the standard object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// cluster is the cluster that the Collector runs in: a DNS label, of 1-63 characters, so that it is a label value.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	// +k8s:validation:pattern="^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"
	Cluster string `json:"cluster,omitempty"`
	// collector is the name of the Collector in that cluster: a DNS label, of 1-63 characters.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	// +k8s:validation:pattern="^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"
	Collector string `json:"collector,omitempty"`
	// version is the version that the collector's GetInfo answered, absent until it did.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=128
	Version *string `json:"version,omitempty"`
	// graceSeconds is how long after its renewTime a stream stays available: the Collector's spec.graceSeconds, or the
	// default.
	// +required
	// +k8s:validation:minimum=0
	GraceSeconds int32 `json:"graceSeconds"`
	// declaration is the Collector's status.capabilities, each produced type with the maximum age that the
	// Collector's spec.produces gives it; absent until the collector answered GetCapabilities.
	// +optional
	Declaration *configv1alpha1.CollectorCapabilities `json:"declaration,omitempty"`
	// feeds are the versions of the collector's own feeds.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +k8s:validation:maxItems=8
	Feeds []configv1alpha1.CollectorFeed `json:"feeds,omitempty"`
	// streams are the states of the collector's streams, each with the renewTime of its worker.
	// +optional
	// +listType=map
	// +listMapKey=role
	// +k8s:validation:maxItems=2
	Streams []configv1alpha1.CollectorStream `json:"streams,omitempty"`
}

// CollectorHeartbeatList is a list of CollectorHeartbeats.
// +kubebuilder:object:root=true
type CollectorHeartbeatList struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ListMeta `json:"metadata,omitzero"`
	// items are the heartbeats.
	// +optional
	Items []CollectorHeartbeat `json:"items"`
}
