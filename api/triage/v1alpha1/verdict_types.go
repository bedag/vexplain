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

// VerdictSpec is a person's decision: the outcome of the Assessments that its selector matches.
type VerdictSpec struct {
	// assessmentSelector selects the Assessments that the Verdict decides, now and later, by their labels. It names at
	// least one label, since an empty one would select every Assessment.
	// +required
	// +kubebuilder:validation:XValidation:rule="(has(self.matchLabels) && size(self.matchLabels) > 0) || (has(self.matchExpressions) && size(self.matchExpressions) > 0)",message="a selector names at least one label"
	AssessmentSelector metav1.LabelSelector `json:"assessmentSelector,omitzero"`
	// outcome is what counts for the selected Assessments, whatever the agent proposed.
	// +required
	Outcome Outcome `json:"outcome,omitempty"`
	// message says why.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Message string `json:"message,omitempty"`
	// properties are the decision's own facts, such as vex.status. Without any, an Assessment keeps its proposal's
	// where the Verdict confirms it.
	// +optional
	// +kubebuilder:validation:MaxProperties=16
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(k) <= 63 && k.matches('^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$'))",message="every key is a name of at most 63 characters"
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(self[k]) <= 1024)",message="every value is at most 1024 characters"
	Properties map[string]string `json:"properties,omitempty"`
}

// VerdictAssessments counts the Assessments of a Verdict.
type VerdictAssessments struct {
	// selected counts the Assessments that the selector matches.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Selected *int32 `json:"selected,omitempty"`
	// inForce counts the selected Assessments that the Verdict decides.
	// +optional
	// +kubebuilder:validation:Minimum=0
	InForce *int32 `json:"inForce,omitempty"`
	// overruled counts the selected Assessments whose proposal differs from the Verdict's outcome.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Overruled *int32 `json:"overruled,omitempty"`
	// conflicting counts the selected Assessments that another Verdict decides otherwise.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Conflicting *int32 `json:"conflicting,omitempty"`
}

// VerdictStatus is what the triage controller found for a Verdict.
type VerdictStatus struct {
	// conditions represent the current state of the Verdict.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// observedGeneration is the generation of the Verdict that the triage controller last acted on.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration *int64 `json:"observedGeneration,omitempty"`
	// assessments counts the Assessments that the Verdict selects.
	// +optional
	Assessments *VerdictAssessments `json:"assessments,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories=vexplain
// +kubebuilder:printcolumn:name="Outcome",type=string,JSONPath=`.spec.outcome`
// +kubebuilder:printcolumn:name="Selected",type=integer,JSONPath=`.status.assessments.selected`
// +kubebuilder:printcolumn:name="InForce",type=integer,JSONPath=`.status.assessments.inForce`
// +kubebuilder:printcolumn:name="Overruled",type=integer,JSONPath=`.status.assessments.overruled`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Verdict is a person's decision. It holds no case: it selects Assessments by their labels, and states the outcome for
// them. A person writes it, never the hub. It is cluster-scoped.
type Verdict struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec is the decision
	// +required
	Spec VerdictSpec `json:"spec"`

	// status defines the observed state of Verdict
	// +optional
	Status VerdictStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// VerdictList contains a list of Verdict
type VerdictList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Verdict `json:"items"`
}

// Caution ranks an outcome, the most cautious first: Fail, Warn, Skip, Pass. An outcome that this version doesn't know
// ranks as a Warn, never as a pass.
func Caution(o Outcome) int {
	switch o {
	case OutcomeFail:
		return 0
	case OutcomeSkip:
		return 2
	case OutcomePass:
		return 3
	}
	return 1
}

// Counts says whether the Verdict counts: the triage controller has seen its generation, and it isn't being deleted.
func (v *Verdict) Counts() bool {
	return v.DeletionTimestamp.IsZero() && v.Status.ObservedGeneration != nil && *v.Status.ObservedGeneration == v.Generation
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Verdict{}, &VerdictList{})
		return nil
	})
}
