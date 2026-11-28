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
)

// Outcome is what a rule said about a finding, in OpenReports' words.
// +enum
type Outcome string

const (
	// OutcomePass is a finding that passed.
	OutcomePass Outcome = "pass"
	// OutcomeFail is a finding that failed.
	OutcomeFail Outcome = "fail"
	// OutcomeWarn is a finding that passed with a warning.
	OutcomeWarn Outcome = "warn"
	// OutcomeError is a finding that could not be judged.
	OutcomeError Outcome = "error"
	// OutcomeSkip is a finding that did not apply.
	OutcomeSkip Outcome = "skip"
)

// Result is what a playbook's rule found for one finding of a subject on one resource. It is cluster-scoped. Its name is a DNS subdomain.
// +kubebuilder:object:root=true
type Result struct {
	metav1.TypeMeta `json:",inline"`
	// metadata is the standard object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// playbook is the playbook that made the result. Required, 1-63 characters.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	Playbook string `json:"playbook,omitempty"`
	// subject is what the result is about. Required.
	// +required
	Subject ObjectRef `json:"subject,omitzero"`
	// finding holds the fields and values of the playbook's findings key; absent for the subject's own result.
	// +optional
	Finding map[string]string `json:"finding,omitempty"`
	// resource is the resource that the result reaches, with its cluster set (the strategy rejects a result without it). Required.
	// +required
	Resource ObjectRef `json:"resource,omitzero"`
	// outcome is what the rule said. Required.
	// +required
	Outcome Outcome `json:"outcome,omitempty"`
	// rule is the rule that judged. 1-63 characters.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	Rule *string `json:"rule,omitempty"`
	// message explains the outcome. 1-1024 characters.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=1024
	Message *string `json:"message,omitempty"`
	// properties are the result's own facts.
	// +optional
	Properties map[string]string `json:"properties,omitempty"`
	// time is when the result was made. Required.
	// +required
	Time metav1.Time `json:"time,omitzero"`
}

// ResultList is a list of Result.
// +kubebuilder:object:root=true
type ResultList struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ListMeta `json:"metadata,omitzero"`
	// items are the results.
	// +optional
	Items []Result `json:"items,omitempty"`
}
