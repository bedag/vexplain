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

package v1beta1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// GroupKind names a kind by its API group and its name: a Kubernetes kind, or, for a subject, a kind that a collector
// introduces.
// +k8s:openapi-gen=true
type GroupKind struct {
	// group is the API group of the kind. Absent, it is the core group.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Group *string `json:"group,omitempty"`
	// kind is the kind, in CamelCase.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[A-Z][A-Za-z0-9]*$`
	Kind string `json:"kind,omitempty"`
}

// PlaybookFindings says where the findings of a playbook come from: each entry of the list that
// each names, in the data of the evidence of the type, is a finding, which the fields of key identify.
type PlaybookFindings struct {
	// type is the type of the evidence that holds the findings, named in reverse-DNS with a version,
	// such as ch.bedag.vexplain.vulnerable-packages.v1.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+(\.[a-z0-9-]+)+\.v[0-9]+((alpha|beta)[0-9]+)?$`
	Type string `json:"type,omitempty"`
	// each is the name of the list, in the data of the evidence, whose entries are the findings.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[A-Za-z_][A-Za-z0-9_]*$`
	Each string `json:"each,omitempty"`
	// key lists the fields of a finding that identify it.
	// +required
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z_][A-Za-z0-9_]*$`
	Key []string `json:"key,omitempty"`
	// minCoveragePercent is the coverage, from 0 to 100, below which the subject reads as partly
	// checked. Absent, it is 100: the subject reads as checked only when its findings source covers all of it.
	// +optional
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	MinCoveragePercent *int32 `json:"minCoveragePercent,omitempty"`
}

// PlaybookRule names a Rule that the playbook runs, and ranks it.
type PlaybookRule struct {
	// rule is the name of the Rule.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Rule string `json:"rule,omitempty"`
	// priority orders the rules: a higher one runs first, and equal ones keep their list order.
	// +optional
	// +kubebuilder:default=0
	Priority *int32 `json:"priority,omitempty"`
}

// PlaybookMatch says where a playbook applies: in the clusters and the namespaces whose labels its
// selectors select. An absent selector selects everything.
type PlaybookMatch struct {
	// clusters selects clusters by the labels of their Spokes. The hub's own cluster has a Spoke like any other.
	// +optional
	Clusters *metav1.LabelSelector `json:"clusters,omitempty"`
	// namespaces selects namespaces by their labels.
	// +optional
	Namespaces *metav1.LabelSelector `json:"namespaces,omitempty"`
}

// PlaybookSpec is a use case: what is judged, where the results are reported, and the rules in order.
type PlaybookSpec struct {
	// subject is the kind of thing that a finding belongs to, and that is judged once: a Kubernetes kind, or a kind
	// that a collector introduces. It is immutable: to change it, delete the playbook and create it again.
	// +required
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="subject is immutable: delete the playbook and create it again"
	Subject GroupKind `json:"subject,omitzero"`
	// report lists the Kubernetes kinds whose objects get a report.
	// +required
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:XValidation:rule="self.all(x, self.exists_one(y, y.kind == x.kind && (has(y.group) ? y.group : '') == (has(x.group) ? x.group : '')))",message="a playbook names each report kind once"
	Report []GroupKind `json:"report,omitempty"`
	// findings says where the findings come from. Without it, the subject itself is the one finding.
	// +optional
	Findings *PlaybookFindings `json:"findings,omitempty"`
	// rules are the rules that the playbook runs, in order unless a priority says otherwise.
	// +required
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:XValidation:rule="self.all(x, self.exists_one(y, y.rule == x.rule))",message="a playbook names each rule once"
	Rules []PlaybookRule `json:"rules,omitempty"`
	// match narrows the clusters and namespaces whose resources the playbook covers.
	// +optional
	Match *PlaybookMatch `json:"match,omitempty"`
	// triage lets an agent investigate the findings that the rules leave open. Without it, the playbook has no cases.
	// It is a preview, which may change with any release.
	// +optional
	Triage *PlaybookTriage `json:"triage,omitempty"`
}

// AgentProfileReference names an AgentProfile.
type AgentProfileReference struct {
	// name is the name of the AgentProfile.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name,omitempty"`
}

// PlaybookTriage is what the agent gets for a case of the playbook, and what a pass or a skip that it proposes needs.
type PlaybookTriage struct {
	// agentProfileRef names the AgentProfile that investigates the cases: the runner, its MCP servers and its limits.
	// +required
	AgentProfileRef AgentProfileReference `json:"agentProfileRef,omitzero"`
	// instructions are the use case's procedure.
	// +optional
	Instructions *Instructions `json:"instructions,omitempty"`
	// evidence is all the evidence that the agent gets. Without it, the agent gets the finding alone.
	// +optional
	Evidence *TriageEvidence `json:"evidence,omitempty"`
	// matchConditions narrow the playbook's cases: a case is investigated only when every expression is true.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	MatchConditions []MatchCondition `json:"matchConditions,omitempty"`
	// validations say what a pass or a skip that the agent proposes needs: each expression must be true. Without any,
	// the agent proposes no pass and no skip, only fail and warn.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	Validations []TriageValidation `json:"validations,omitempty"`
}

// TriageEvidence lists the types of the records, which the hub already holds, that the agent may read. A type and a
// name are used once across both lists.
// +kubebuilder:validation:XValidation:rule="!has(self.include) || !has(self.onDemand) || self.include.all(i, !self.onDemand.exists(o, o.type == i.type || o.name == i.name))",message="a type and a name are used once across include and onDemand"
type TriageEvidence struct {
	// include lists the types whose records are in the case from the start.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:XValidation:rule="self.all(x, self.exists_one(y, y.type == x.type))",message="a type and a name are used once across include and onDemand"
	Include []TriageEvidenceType `json:"include,omitempty"`
	// onDemand lists the types whose records the agent may read when it wants them.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:XValidation:rule="self.all(x, self.exists_one(y, y.type == x.type))",message="a type and a name are used once across include and onDemand"
	OnDemand []TriageEvidenceType `json:"onDemand,omitempty"`
}

// TriageEvidenceType names the records of one type that the agent may read, as a rule's input names them.
type TriageEvidenceType struct {
	// name is what the validations call the type: evidence.<name> is the list of its records.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z][a-zA-Z0-9]{0,62}$`
	Name string `json:"name,omitempty"`
	// type is the type of the evidence, named in reverse-DNS with a version, such as ch.bedag.vexplain.sbom.v1.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+(\.[a-z0-9-]+)+\.v[0-9]+((alpha|beta)[0-9]+)?$`
	Type string `json:"type,omitempty"`
	// key is CEL over case that gives the key of the records to read. Without it, the records are those about the
	// case's subject.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Key *string `json:"key,omitempty"`
}

// MatchCondition is a named CEL expression that a case must meet, as a ValidatingAdmissionPolicy's matchConditions.
type MatchCondition struct {
	// name identifies the condition in the list.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name,omitempty"`
	// expression is the CEL, over case, that must be true.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	Expression string `json:"expression,omitempty"`
}

// TriageValidation is a named CEL expression that a proposed pass or skip must meet, with the message that a refused
// proposal gets, as a ValidatingAdmissionPolicy's validations.
type TriageValidation struct {
	// name identifies the validation in the list.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name,omitempty"`
	// expression is the CEL that must be true.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	Expression string `json:"expression,omitempty"`
	// message says why a proposal that fails the expression is refused.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Message string `json:"message,omitempty"`
}

// PlaybookStatus is what the operator found when it checked the playbook.
type PlaybookStatus struct {
	// conditions represent the current state of the Playbook.
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// observedGeneration is the generation of the Playbook that the operator last acted on.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration *int64 `json:"observedGeneration,omitempty"`
	// unfedRules are the rules that no installed collector feeds: a type of their inputs has no producer, so they never
	// settle a finding. The playbook stays Ready.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	UnfedRules []string `json:"unfedRules,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories=vexplain
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 63 && self.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')",message="a Playbook is named with a DNS-1123 label, which is at most 63 characters and has no dots"
// +kubebuilder:printcolumn:name="Subject",type=string,JSONPath=`.spec.subject.kind`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Triage",type=string,JSONPath=`.status.conditions[?(@.type=="TriageValid")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Playbook is a use case: it names what is judged, where the results are reported, and the rules in
// order. It is cluster-scoped, and named with a DNS-1123 label of at most 63 characters.
type Playbook struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the use case
	// +required
	Spec PlaybookSpec `json:"spec"`

	// status defines the observed state of Playbook
	// +optional
	Status PlaybookStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// PlaybookList contains a list of Playbook
type PlaybookList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Playbook `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Playbook{}, &PlaybookList{})
		return nil
	})
}
