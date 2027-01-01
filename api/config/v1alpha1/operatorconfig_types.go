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

// Scope selects which pods are analysed. An include selector that is absent or empty
// matches everything. Exclude selectors must not be empty: an empty selector would
// match everything and silently exclude the whole cluster.
// +kubebuilder:validation:XValidation:rule="!has(self.excludeNamespaces) || (has(self.excludeNamespaces.matchLabels) && size(self.excludeNamespaces.matchLabels) > 0) || (has(self.excludeNamespaces.matchExpressions) && size(self.excludeNamespaces.matchExpressions) > 0)",message="excludeNamespaces must not be empty"
// +kubebuilder:validation:XValidation:rule="!has(self.excludePods) || (has(self.excludePods.matchLabels) && size(self.excludePods.matchLabels) > 0) || (has(self.excludePods.matchExpressions) && size(self.excludePods.matchExpressions) > 0)",message="excludePods must not be empty"
type Scope struct {
	// includeNamespaces limits the analysis to the namespaces whose labels match.
	// When it is absent or empty, every namespace is included.
	// +optional
	IncludeNamespaces *metav1.LabelSelector `json:"includeNamespaces,omitempty"`
	// excludeNamespaces removes the namespaces whose labels match, even when
	// includeNamespaces selects them. It must not be empty: an empty selector would match
	// every namespace and so exclude the whole cluster.
	// +optional
	ExcludeNamespaces *metav1.LabelSelector `json:"excludeNamespaces,omitempty"`
	// includePods limits the analysis to the pods whose labels match.
	// When it is absent or empty, every pod is included.
	// +optional
	IncludePods *metav1.LabelSelector `json:"includePods,omitempty"`
	// excludePods removes the pods whose labels match, even when includePods selects them.
	// It must not be empty: an empty selector would match every pod and so exclude the
	// whole cluster.
	// +optional
	ExcludePods *metav1.LabelSelector `json:"excludePods,omitempty"`
}

// OwnerAttribution holds the allowlists of owner attribution: the keys of the labels and annotations
// that the operator copies from namespaces and workloads, so that whoever acts on a finding knows whom
// to inform. The allowlists are empty by default, so nothing is copied unless an admin names a key.
// Owner data is copied and never interpreted. Annotations can hold contact data such as e-mail
// addresses: they are copied only when allowlisted, and they never reach the language model.
type OwnerAttribution struct {
	// namespaceLabels are the keys of the namespace labels to copy.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=317
	// +kubebuilder:validation:items:Pattern=`^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`
	NamespaceLabels []string `json:"namespaceLabels,omitempty"`
	// namespaceAnnotations are the keys of the namespace annotations to copy.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=317
	// +kubebuilder:validation:items:Pattern=`^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`
	NamespaceAnnotations []string `json:"namespaceAnnotations,omitempty"`
	// workloadLabels are the keys of the workload labels to copy. A workload's labels are those of its
	// own object for a Deployment, a StatefulSet, a DaemonSet, a CronJob or a Job, which Kubernetes
	// doesn't copy to their pods. For any other workload, such as a bare pod or one of a custom
	// controller, they are the labels of its pods.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=317
	// +kubebuilder:validation:items:Pattern=`^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`
	WorkloadLabels []string `json:"workloadLabels,omitempty"`
}

// LabelValue is the value of a Kubernetes label. Its length is bounded in the schema so that the rule
// that checks its form has a bounded cost.
// +kubebuilder:validation:MaxLength=63
type LabelValue string

// PermissionsMode says what the operator does with the permissions that a collector declares.
// Open enum; more values may follow.
// +kubebuilder:validation:Enum=Grant;Check
type PermissionsMode string

const (
	// PermissionsModeGrant means the operator grants a collector's declared permissions, within the
	// ceiling and outside the deny list.
	PermissionsModeGrant PermissionsMode = "Grant"
	// PermissionsModeCheck means the operator grants nothing and only checks whether the collector's
	// service account already holds the declared permissions, for a cluster whose RBAC is managed
	// elsewhere.
	PermissionsModeCheck PermissionsMode = "Check"
)

// PermissionRule names Kubernetes API permissions: every combination of its groups, resources and
// verbs. A star in a list stands for all of its values.
type PermissionRule struct {
	// apiGroups are the API groups of the rule. The core group is the empty string.
	// +required
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=253
	APIGroups []string `json:"apiGroups,omitempty"`
	// resources are the resources of the rule, such as pods or secrets.
	// +required
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=253
	Resources []string `json:"resources,omitempty"`
	// verbs are the verbs of the rule, such as get, list or watch.
	// +required
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=63
	Verbs []string `json:"verbs,omitempty"`
}

// CollectorPolicy holds what an admin decides about the collectors' permissions.
type CollectorPolicy struct {
	// permissions says what the operator does with the permissions that a collector declares: Grant,
	// the default, grants them within the ceiling and outside the deny list, and Check grants
	// nothing and only checks. More values may follow.
	// +optional
	Permissions *PermissionsMode `json:"permissions,omitempty"`
	// deniedPermissions are the permissions that no collector gets, whatever it declares. When it is
	// absent, the operator denies listing and watching secrets. An empty list denies nothing.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=32
	DeniedPermissions []PermissionRule `json:"deniedPermissions,omitempty"`
}

// AgentState says whether the agent works. Open enum; more values may follow.
// +kubebuilder:validation:Enum=Enabled;Disabled
type AgentState string

const (
	// AgentStateEnabled lets the hub hand cases out. It is the default.
	AgentStateEnabled AgentState = "Enabled"
	// AgentStateDisabled stops every hand-out, cancels the running cases and makes vexplain-mcp refuse case calls.
	AgentStateDisabled AgentState = "Disabled"
)

// AgentSettings hold what an admin decides about the agent on the whole.
type AgentSettings struct {
	// state is Enabled, the default, or Disabled, which stops the agent's work on every case. More values may follow;
	// one that the operator doesn't know stops the agent too.
	// +optional
	// +kubebuilder:default=Enabled
	State *AgentState `json:"state,omitempty"`
}

// OperatorConfigSpec defines the desired state of OperatorConfig.
// Every field is optional, so an empty spec gives a working base setup.
type OperatorConfigSpec struct {
	// clusterName names this cluster in metrics and to its collectors.
	// It defaults to local.
	// +optional
	// +kubebuilder:default=local
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
	ClusterName *string `json:"clusterName,omitempty"`
	// scope limits which pods are analysed. When it is absent, every pod is analysed.
	// +optional
	Scope *Scope `json:"scope,omitempty"`
	// ownerAttribution holds the allowlists of the labels and annotations that the operator copies to
	// say whom to inform about a workload. When it is absent, nothing is copied.
	// +optional
	OwnerAttribution *OwnerAttribution `json:"ownerAttribution,omitempty"`
	// collectors holds the admin's policy for the collectors' permissions. When it is absent, the
	// operator grants declared permissions and applies the default deny list.
	// +optional
	Collectors *CollectorPolicy `json:"collectors,omitempty"`
	// agent holds the switch of the agent. When it is absent, the agent is enabled.
	// It is a preview, which may change with any release.
	// +optional
	Agent *AgentSettings `json:"agent,omitempty"`
}

// OperatorConfigStatus defines the observed state of OperatorConfig.
type OperatorConfigStatus struct {
	// conditions represent the current state of the OperatorConfig.
	// The Ready condition says whether the operator accepted the configuration. It is True with
	// reason Valid, or False with reason Invalid and a message that names the field at fault.
	// Reconciling and Stalled are present only while True, and give the reason and message of Ready,
	// so that kstatus can tell a configuration in progress from one that is stuck. Stalled comes with
	// Invalid, which needs a change of the spec. Valid has neither, and no reason has Reconciling.
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// observedGeneration is the generation of the OperatorConfig that the operator last acted on.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration *int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories=vexplain
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=`.spec.clusterName`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'default'",message="OperatorConfig is a singleton named 'default'"

// OperatorConfig configures the operator. It is a cluster-scoped singleton named default.
// When it is absent, the operator uses the same defaults as for an empty spec.
type OperatorConfig struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of OperatorConfig
	// +required
	Spec OperatorConfigSpec `json:"spec"`

	// status defines the observed state of OperatorConfig
	// +optional
	Status OperatorConfigStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// OperatorConfigList contains a list of OperatorConfig
type OperatorConfigList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []OperatorConfig `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &OperatorConfig{}, &OperatorConfigList{})
		return nil
	})
}
