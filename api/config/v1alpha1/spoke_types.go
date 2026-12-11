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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Condition types of a Spoke.
const (
	// ConditionConnected says whether the hub can reach the spoke and the credentials work.
	ConditionConnected = "Connected"
	// ConditionCollectorsAvailable says whether the Spoke's collectors deliver: their streams are renewed in time.
	ConditionCollectorsAvailable = "CollectorsAvailable"
)

// Reasons of the conditions of a Spoke. The set is open: more reasons may follow.
const (
	// ReasonConnected means the hub's last call to the spoke worked: it reached the spoke's endpoint, the token works,
	// and the cluster is the one that the hub first recorded.
	ReasonConnected = "Connected"
	// ReasonUnreachable means the hub can't reach the spoke's endpoint.
	ReasonUnreachable = "Unreachable"
	// ReasonCredentialsInvalid means the spoke rejected the credentials, or the Secret that holds them can't be used, as
	// when the endpoint that it names answers no identity that a Kubernetes API server gives: a UUID.
	ReasonCredentialsInvalid = "CredentialsInvalid"
	// ReasonIdentityChanged means the cluster behind the spoke's endpoint is not the one the hub first recorded in
	// status.clusterID, so the hub pulls nothing from it.
	ReasonIdentityChanged = "IdentityChanged"
	// ReasonTokenExpired means the token in the credentials has expired.
	ReasonTokenExpired = "TokenExpired"
	// ReasonNameInUse means the hub's own cluster has the Spoke's name, so the hub copies nothing under it: the copies
	// would take the keys of the hub's own records, and their deletion delete them.
	ReasonNameInUse = "NameInUse"
	// ReasonOwnCluster means the spoke's endpoint belongs to the hub's own cluster, so the hub copies nothing from it:
	// the copies would carry the hub's own identity, and they and the hub's own entries would replace each other.
	ReasonOwnCluster = "OwnCluster"
	// ReasonClusterNameMismatch means the spoke names its cluster otherwise than the Spoke is named, in its
	// OperatorConfig or by the default name, so the hub copies nothing from it:
	// the spoke's records carry the other name, and the hub would read their absence under the Spoke's as "runs nothing".
	ReasonClusterNameMismatch = "ClusterNameMismatch"
	// ReasonIdentityInUse means another Spoke records the identity of the cluster behind the spoke's endpoint already, so
	// the hub records it for this one neither, and copies nothing: two Spokes of one cluster would replace each other's
	// entries.
	ReasonIdentityInUse = "IdentityInUse"

	// ReasonCollectorsAvailable means every collector's streams are renewed in time.
	ReasonCollectorsAvailable = "Available"
	// ReasonCollectorsUnavailable means a collector's stream is not renewed in time.
	ReasonCollectorsUnavailable = "Unavailable"
	// ReasonCollectorsUnknown means the hub can't tell whether the collectors' streams are renewed in time.
	ReasonCollectorsUnknown = "Unknown"
	// ReasonNoCollectors means the Spoke's cluster runs no collector.
	ReasonNoCollectors = "None"
)

// +kubebuilder:validation:XValidation:rule="has(self.credentialsSecretRef) != has(self.inCluster)",message="a Spoke holds exactly one credential: credentialsSecretRef or inCluster"

// SpokeSpec records a remote cluster that the hub serves. The Spoke's name is the cluster's name.
type SpokeSpec struct {
	// labels describe the cluster, for the playbooks that apply to clusters with certain labels. Keys are Kubernetes
	// label keys and values are label values.
	// +optional
	// +kubebuilder:validation:MaxProperties=32
	// +kubebuilder:validation:XValidation:rule="self.all(k, !format.qualifiedName().validate(k).hasValue())",message="every key must be a valid label key"
	// +kubebuilder:validation:XValidation:rule="self.all(k, !format.labelValue().validate(self[k]).hasValue())",message="every value must be a valid label value"
	Labels map[string]LabelValue `json:"labels,omitempty"`
	// credentialsSecretRef names the Secret, in the operator's namespace, that holds the credentials for a remote
	// spoke. Exactly one of credentialsSecretRef and inCluster is set.
	// +optional
	CredentialsSecretRef SecretReference `json:"credentialsSecretRef,omitzero"`
	// inCluster says that the spoke is the hub's own cluster, which the hub reaches with a ServiceAccount's token
	// instead of a Secret's. Exactly one of credentialsSecretRef and inCluster is set.
	// +optional
	InCluster SpokeInCluster `json:"inCluster,omitzero"`
}

// SpokeInCluster is the credential of a spoke that is the hub's own cluster.
type SpokeInCluster struct {
	// serviceAccountRef names the ServiceAccount whose token the hub reaches its own cluster's spoke API server with.
	// +required
	ServiceAccountRef ServiceAccountReference `json:"serviceAccountRef,omitzero"`
}

// SpokeStatus is what the hub observed of the spoke.
type SpokeStatus struct {
	// conditions represent the current state of the Spoke. Connected says whether the hub reaches the spoke with
	// working credentials, and Ready follows Connected.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// observedGeneration is the generation of the Spoke that the operator last acted on.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration *int64 `json:"observedGeneration,omitempty"`
	// clusterID is the identity that the cluster reported when the hub first connected. It may be cleared, but not
	// changed to another value, so that a spoke's endpoint can't silently come to point at another cluster.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	ClusterID *string `json:"clusterID,omitempty"`
	// tokenExpirationTime is when the token in the credentials expires, when it says so.
	// +optional
	TokenExpirationTime *metav1.Time `json:"tokenExpirationTime,omitempty"`
	// availableCollectors counts the Spoke's collectors that deliver, out of all of them, such as 3/4.
	// +optional
	// +kubebuilder:validation:MaxLength=16
	AvailableCollectors *string `json:"availableCollectors,omitempty"`
	// collectors lists the collectors of the Spoke's cluster, with the state of their roles.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=64
	Collectors []SpokeCollector `json:"collectors,omitempty"`
}

// SpokeCollector is a Collector of the Spoke's cluster, as the hub sees it.
type SpokeCollector struct {
	// name is the name of the Collector.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name,omitempty"`
	// version is the version that the collector declares.
	// +optional
	// +kubebuilder:validation:MaxLength=64
	Version *string `json:"version,omitempty"`
	// roles are the roles that the collector runs as, each with its stream's state.
	// +optional
	// +listType=map
	// +listMapKey=role
	// +kubebuilder:validation:MaxItems=2
	Roles []SpokeCollectorRole `json:"roles,omitempty"`
}

// SpokeCollectorRole is the state of one role of a collector.
type SpokeCollectorRole struct {
	// role is the role that this entry describes.
	// +required
	Role CollectorRole `json:"role,omitempty"`
	// state is the state of the role's stream.
	// +optional
	State CollectorStreamState `json:"state,omitempty"`
	// renewTime is when the role's stream last renewed.
	// +optional
	RenewTime *metav1.Time `json:"renewTime,omitempty"`
	// available says whether the role's stream is renewed in time. The set is open: True, False or Unknown.
	// +optional
	Available metav1.ConditionStatus `json:"available,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories=vexplain
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Collectors",type=string,JSONPath=`.status.conditions[?(@.type=="CollectorsAvailable")].reason`
// +kubebuilder:printcolumn:name="Available",type=string,JSONPath=`.status.availableCollectors`
// +kubebuilder:printcolumn:name="Message",type=string,priority=1,JSONPath=`.status.conditions[?(@.type=="CollectorsAvailable")].message`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name.size() <= 63 && self.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')",message="the name is the cluster's name, so it must be a DNS label of at most 63 characters"

// Spoke records a remote cluster that the hub serves: how to reach it and how to label it. It is cluster-scoped and
// lives on the hub, and its name is the cluster's name.
type Spoke struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines how to reach the cluster
	// +required
	Spec SpokeSpec `json:"spec"`

	// status defines the observed state of Spoke
	// +optional
	// +kubebuilder:validation:XValidation:rule="!has(oldSelf.clusterID) || !has(self.clusterID) || self.clusterID == oldSelf.clusterID",message="status.clusterID can be cleared, but not changed to another value"
	Status SpokeStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// SpokeList contains a list of Spoke
type SpokeList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Spoke `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Spoke{}, &SpokeList{})
		return nil
	})
}
