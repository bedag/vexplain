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

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

// PlaybookReference names a Playbook.
type PlaybookReference struct {
	// name is the name of the Playbook, a DNS-1123 label, since a Result's label holds it.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name,omitempty"`
}

// InvestigationTriggerType says when an Investigation selects cases. Open enum; more values may follow.
// +kubebuilder:validation:Enum=Once;Schedule;Continuous
type InvestigationTriggerType string

const (
	// TriggerOnce selects once.
	TriggerOnce InvestigationTriggerType = "Once"
	// TriggerSchedule selects again at each time of the trigger's schedule.
	TriggerSchedule InvestigationTriggerType = "Schedule"
	// TriggerContinuous keeps selecting as cases open.
	TriggerContinuous InvestigationTriggerType = "Continuous"
)

// InvestigationTrigger says when an Investigation selects cases.
// +kubebuilder:validation:XValidation:rule="has(self.schedule) == (self.type == 'Schedule')",message="a schedule is set with the trigger Schedule, and only with it"
type InvestigationTrigger struct {
	// type is Once, Schedule or Continuous.
	// +required
	Type InvestigationTriggerType `json:"type,omitempty"`
	// schedule is a cron expression of five fields, in UTC, at whose times the Investigation selects again. It is set
	// with the type Schedule, and only with it.
	// +optional
	// +kubebuilder:validation:MinLength=9
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[^ ]+( [^ ]+){4}$`
	Schedule *string `json:"schedule,omitempty"`
}

// InvestigationState says whether an Investigation hands cases out. Open enum; more values may follow.
// +kubebuilder:validation:Enum=Enabled;Disabled
type InvestigationState string

const (
	// InvestigationEnabled hands cases out. It is the default.
	InvestigationEnabled InvestigationState = "Enabled"
	// InvestigationDisabled stops the hand-outs, and cancels the running cases that no other enabled Investigation
	// selects.
	InvestigationDisabled InvestigationState = "Disabled"
)

// InvestigationSpec says which cases of a playbook the agent judges, when and how many.
// +kubebuilder:validation:XValidation:rule="has(self.context) == has(oldSelf.context) && (!has(self.context) || self.context == oldSelf.context)",message="context is immutable"
type InvestigationSpec struct {
	// playbookRef names the playbook whose open cases the Investigation selects. It is immutable.
	// +required
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="playbookRef is immutable"
	PlaybookRef PlaybookReference `json:"playbookRef,omitzero"`
	// resultSelector picks the playbook's results that the Investigation reads, by their labels. It names at least one
	// label, since an empty one would pick every result. Without one, every result of the playbook is read.
	// +optional
	// +kubebuilder:validation:XValidation:rule="(has(self.matchLabels) && size(self.matchLabels) > 0) || (has(self.matchExpressions) && size(self.matchExpressions) > 0)",message="a selector names at least one label"
	ResultSelector *metav1.LabelSelector `json:"resultSelector,omitempty"`
	// matchConditions are CEL expressions over case that a case must meet, besides the playbook's own.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	MatchConditions []configv1alpha1.MatchCondition `json:"matchConditions,omitempty"`
	// trigger says when the Investigation selects cases. Without one, it selects once, as with the type Once.
	// +optional
	Trigger *InvestigationTrigger `json:"trigger,omitempty"`
	// state is Enabled, the default, or Disabled, which stops the Investigation's hand-outs. More values may follow;
	// one that the operator doesn't know stops them too.
	// +optional
	// +kubebuilder:default=Enabled
	State *InvestigationState `json:"state,omitempty"`
	// maxCases caps the cases that the Investigation hands out: in all for Once and Continuous, per run for Schedule.
	// Each case counts once, also one that ends with no verdict. A case is handed out again after a failed hand-out,
	// up to five times in a run, so its tokens can reach five times what one run costs.
	// +required
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1000
	MaxCases int32 `json:"maxCases,omitempty"`
	// context is a person's note for the agent. It directs the investigation and is never proof. It is immutable.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4096
	Context *string `json:"context,omitempty"`
}

// InvestigationCases counts the cases of an Investigation.
type InvestigationCases struct {
	// matched counts the open cases that the Investigation selects.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Matched *int32 `json:"matched,omitempty"`
	// queued counts the cases that wait for the agent.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Queued *int32 `json:"queued,omitempty"`
	// running counts the cases that the agent works on.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Running *int32 `json:"running,omitempty"`
	// judged counts the cases whose run ended.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Judged *int32 `json:"judged,omitempty"`
	// reused counts the matched cases that an Assessment on their current evidence already judged, at no cost.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Reused *int32 `json:"reused,omitempty"`
	// charged counts the hand-outs that maxCases counts.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Charged *int32 `json:"charged,omitempty"`
}

// InvestigationImpact counts what stands behind the matched cases of an Investigation.
type InvestigationImpact struct {
	// resources counts the resources.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Resources *int32 `json:"resources,omitempty"`
	// namespaces counts the namespaces.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Namespaces *int32 `json:"namespaces,omitempty"`
	// clusters counts the clusters.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Clusters *int32 `json:"clusters,omitempty"`
}

// Usage counts the tokens of a model's runs.
type Usage struct {
	// inputTokens counts the tokens that the model read.
	// +optional
	// +kubebuilder:validation:Minimum=0
	InputTokens *int64 `json:"inputTokens,omitempty"`
	// outputTokens counts the tokens that the model wrote.
	// +optional
	// +kubebuilder:validation:Minimum=0
	OutputTokens *int64 `json:"outputTokens,omitempty"`
}

// InvestigationStatus is what the triage controller found and did for an Investigation.
type InvestigationStatus struct {
	// conditions represent the current state of the Investigation.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// observedGeneration is the generation of the Investigation that the triage controller last acted on.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration *int64 `json:"observedGeneration,omitempty"`
	// startTime is when the Investigation first selected cases.
	// +optional
	StartTime *metav1.Time `json:"startTime,omitempty"`
	// completionTime is when the last case that the Investigation handed out was judged, for the trigger Once.
	// +optional
	CompletionTime *metav1.Time `json:"completionTime,omitempty"`
	// lastScheduleTime is when the Investigation last selected at a time of its schedule.
	// +optional
	LastScheduleTime *metav1.Time `json:"lastScheduleTime,omitempty"`
	// cases counts the Investigation's cases.
	// +optional
	Cases *InvestigationCases `json:"cases,omitempty"`
	// impact counts the resources, namespaces and clusters behind the matched cases, which costs no tokens.
	// +optional
	Impact *InvestigationImpact `json:"impact,omitempty"`
	// usage counts the tokens of the Investigation's runs.
	// +optional
	Usage *Usage `json:"usage,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:categories=vexplain
// +kubebuilder:printcolumn:name="Playbook",type=string,JSONPath=`.spec.playbookRef.name`
// +kubebuilder:printcolumn:name="Matched",type=integer,JSONPath=`.status.cases.matched`
// +kubebuilder:printcolumn:name="Judged",type=integer,JSONPath=`.status.cases.judged`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// Investigation asks the agent to judge the open cases of a playbook that it selects. It is namespaced, so that RBAC
// on Investigations decides who may spend tokens.
type Investigation struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec says which cases the agent judges
	// +required
	Spec InvestigationSpec `json:"spec"`

	// status defines the observed state of Investigation
	// +optional
	Status InvestigationStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// InvestigationList contains a list of Investigation
type InvestigationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Investigation `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Investigation{}, &InvestigationList{})
		return nil
	})
}
