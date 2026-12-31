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

package evidence

import "encoding/json"

// TypeExposure is the type of the exposure of a workload: how far it can be reached. It is about a workload, of any
// of WorkloadKinds, and names that workload as its one resource.
const TypeExposure = "ch.bedag.vexplain.exposure.v1"

// Exposure is the data of an exposure record (TypeExposure): how far a workload can be reached.
type Exposure struct {
	External ExternalExposure `json:"external"`
	// InternalReach is how far the network policies let the rest of the cluster reach the workload:
	// Namespace for its own namespace only, Peers for specific peers, Namespaces for several
	// namespaces, and Cluster for all of it, which is also the reach where no policy applies. More values may follow.
	InternalReach string `json:"internalReach"`
	// Indirect is true when the workload is reachable, one hop away, from a workload that is exposed
	// from outside.
	Indirect bool `json:"indirect"`
	// WidenedBy names what set the internal reach when it goes beyond the workload's namespace: a rule
	// of a policy, or a reason without one, such as no policy in the namespace. At most 8.
	WidenedBy []Widening `json:"widenedBy,omitempty"`
	// Unseen names what the collector couldn't evaluate, sorted: one of the Unseen values each, at most
	// 8. What it names narrows no reach, and where it names any, the workload may be reached further
	// than the evidence says.
	Unseen []string `json:"unseen,omitempty"`
}

// The values of Exposure.Unseen. More values may follow.
const (
	// UnseenAdminNetworkPolicy says that the cluster serves SIG Network's AdminNetworkPolicy, or its
	// ClusterNetworkPolicy, which replaces it, whose rules can let in what the network policies deny.
	UnseenAdminNetworkPolicy = "AdminNetworkPolicy"
	// UnseenCalicoNetworkPolicy says that the cluster serves Calico's policies, in crd.projectcalico.org
	// or projectcalico.org, whose rules can let in what the network policies deny.
	UnseenCalicoNetworkPolicy = "CalicoNetworkPolicy"
	// UnseenIPBlock says that a policy lets in an IP block, which can hold the address of any pod or
	// node, and of anything outside the cluster.
	UnseenIPBlock = "IPBlock"
	// UnseenUnknownParentRef says that a route that sends traffic to the workload attaches to a parent
	// of a kind that the collector doesn't read, which may face outside.
	UnseenUnknownParentRef = "UnknownParentRef"
)

// Widening is what set a workload's internal reach: a rule of a policy, or a reason without one.
type Widening struct {
	// Kind, Namespace and Name name the object, such as a NetworkPolicy, or the Namespace that has
	// no policy. Namespace is empty for an object that has none.
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Rule is the index of the object's ingress rule that set the reach, from 0, and nil where no
	// one rule did. For a Cilium policy, the index runs across the ingress rules of its spec and
	// then of each of its specs.
	Rule *int32 `json:"rule,omitempty"`
	// Reason says how the object set the reach, as a text for people, which may change.
	Reason string `json:"reason"`
}

// ExternalExposure says whether something outside the cluster reaches the workload.
type ExternalExposure struct {
	Exposed bool `json:"exposed"`
	// EntryPoints are the ways in from outside the cluster, at most MaxEntryPoints. It is written as []
	// when it is empty, never as null.
	EntryPoints []EntryPoint `json:"entryPoints"`
	// Unchecked lists why a way in can't be asked about: one of the Unchecked values each, at most
	// MaxUnchecked. It is written as [] when it is empty, never as null.
	Unchecked []string `json:"unchecked"`
}

// MarshalJSON writes an empty EntryPoints or Unchecked as [], where a nil slice would be written as
// null, which the schema refuses. An exposure rule reads both lists, and fails on one that is missing.
func (e ExternalExposure) MarshalJSON() ([]byte, error) {
	type plain ExternalExposure
	if e.EntryPoints == nil {
		e.EntryPoints = []EntryPoint{}
	}
	if e.Unchecked == nil {
		e.Unchecked = []string{}
	}
	return json.Marshal(plain(e))
}

// The values of ExternalExposure.Unchecked. More values may follow.
const (
	// UncheckedHostNetwork says that a pod runs on its node's network, which has no entry point of its own.
	UncheckedHostNetwork = "HostNetwork"
	// UncheckedNoAddress says that a way in has no address that the collector can name yet, as when its status is
	// empty.
	UncheckedNoAddress = "NoAddress"
	// UncheckedNotASubject says that an address was left out because it makes no subject.
	UncheckedNotASubject = "NotASubject"
	// UncheckedTooManyAddresses says that an entry point had more than MaxEntryPointAddresses addresses,
	// and keeps the first ones.
	UncheckedTooManyAddresses = "TooManyAddresses"
	// UncheckedTooManyEntryPoints says that the workload had more than MaxEntryPoints entry points, and
	// keeps the first ones, sorted.
	UncheckedTooManyEntryPoints = "TooManyEntryPoints"
)

// The limits of an exposure's entry points.
const (
	MaxEntryPoints         = 32
	MaxEntryPointAddresses = 256
	MaxUnchecked           = 8
)

// EntryPoint is one way in from outside the cluster: host names or IP addresses, as an EndpointSlice
// holds them, that reach the workload through one object.
type EntryPoint struct {
	Addresses []string `json:"addresses"`
	// Port is nil where the way in has none, so that a source answers for every port.
	Port *int32 `json:"port,omitempty"`
	// Protocol is the port's protocol: TCP, UDP or SCTP. It is absent without a port, and where the collector doesn't
	// know the listener's. More values may follow.
	Protocol string `json:"protocol,omitempty"`
	// ObjectRef is the object that opens the way in, such as an Ingress or a Service.
	ObjectRef ObjectRef `json:"objectRef"`
	// ParentRef is a route's Gateway.
	ParentRef *ObjectRef `json:"parentRef,omitempty"`
}

// ObjectRef names an object. APIGroup is empty for the core group, and Namespace for an object that
// has none.
type ObjectRef struct {
	APIGroup  string `json:"apiGroup"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}
