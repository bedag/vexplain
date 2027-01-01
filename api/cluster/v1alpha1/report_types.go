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

// LabelUrgency holds how soon somebody has to act on a report's resource: the most urgent step that a rule gave one of
// the resource's results that neither passed nor were skipped. The steps are, from the most urgent, Immediate,
// OutOfCycle, Scheduled and Defer. It counts every result, as the summary does, those that the report has no room to
// list too. A report that holds one error row in place of its rows carries the step of the results that it stands for.
// A report without such a step carries no label.
const LabelUrgency = "cluster.vexplain.bedag.ch/urgency"

// Result is what a check found, in OpenReports' words.
// +enum
type Result string

const (
	// ResultPass is a check that passed.
	ResultPass Result = "pass"
	// ResultFail is a check that failed.
	ResultFail Result = "fail"
	// ResultWarn is a check that is open, for the triage plane: no rule settled it.
	ResultWarn Result = "warn"
	// ResultError is a check that could not run.
	ResultError Result = "error"
	// ResultSkip is a check that did not apply.
	ResultSkip Result = "skip"
)

// ReportScope names the resource that a report is about: the four fields of corev1.ObjectReference that a report sets.
type ReportScope struct {
	// apiVersion is the resource's API version. Required, 1-317 characters.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=317
	APIVersion string `json:"apiVersion,omitempty"`
	// kind is the resource's kind. Required, 1-63 characters.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	Kind string `json:"kind,omitempty"`
	// namespace is absent for a cluster-scoped resource. 1-63 characters.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	Namespace *string `json:"namespace,omitempty"`
	// name is the resource's name. Required, 1-253 characters.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=253
	Name string `json:"name,omitempty"`
}

// ReportSummary counts a report's results by result. Every count is required, at least 0.
type ReportSummary struct {
	// pass counts the results that passed.
	// +required
	// +k8s:validation:minimum=0
	Pass *int32 `json:"pass,omitempty"`
	// fail counts the results that failed.
	// +required
	// +k8s:validation:minimum=0
	Fail *int32 `json:"fail,omitempty"`
	// warn counts the results that warned.
	// +required
	// +k8s:validation:minimum=0
	Warn *int32 `json:"warn,omitempty"`
	// error counts the results that could not run.
	// +required
	// +k8s:validation:minimum=0
	Error *int32 `json:"error,omitempty"`
	// skip counts the results that did not apply.
	// +required
	// +k8s:validation:minimum=0
	Skip *int32 `json:"skip,omitempty"`
}

// ReportResult is one result of a playbook's rule for one subject.
type ReportResult struct {
	// source is what produced the result. Required, 1-63 characters.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	Source string `json:"source,omitempty"`
	// policy is the playbook. Required, 1-63 characters.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	Policy string `json:"policy,omitempty"`
	// rule is the rule that judged. 1-63 characters.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	Rule *string `json:"rule,omitempty"`
	// result is what the check found. Required.
	// +required
	Result Result `json:"result,omitempty"`
	// message explains the result. 1-1024 characters.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=1024
	Message *string `json:"message,omitempty"`
	// properties are the result's facts: the properties of the rule that judged it, the fields and values of its
	// finding, and subject, the result's subject. At most 521; values of at most 1024 characters, keys of at most 63.
	// +optional
	// +k8s:validation:maxProperties=521
	// +k8s:validation:additionalProperties:maxLength=1024
	Properties map[string]string `json:"properties,omitempty"`
	// timestamp is when the result last changed.
	// +optional
	Timestamp *metav1.Timestamp `json:"timestamp,omitempty"`
}

// ResourceReport holds the results of every playbook and subject that touch one resource. It is namespaced. Its name is a DNS subdomain.
//
// The hub names a report it writes after its resource's group, kind and name, and labels it
// app.kubernetes.io/managed-by: vexplain, and cluster.vexplain.bedag.ch/urgency with the most urgent step of its
// results that neither passed nor were skipped, where one has a step.
// +kubebuilder:object:root=true
type ResourceReport struct {
	metav1.TypeMeta `json:",inline"`
	// metadata is the standard object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// scope is the resource that the report is about, in the report's own namespace. Required.
	// +required
	Scope ReportScope `json:"scope,omitzero"`
	// summary counts the results. Required.
	// +required
	Summary ReportSummary `json:"summary,omitzero"`
	// results are every result, passes included. At most 10000.
	// +optional
	// +listType=atomic
	// +k8s:validation:maxItems=10000
	Results []ReportResult `json:"results,omitempty"`
}

// ResourceReportList is a list of ResourceReport.
// +kubebuilder:object:root=true
type ResourceReportList struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ListMeta `json:"metadata,omitzero"`
	// items are the reports.
	// +optional
	Items []ResourceReport `json:"items"`
}

// ClusterResourceReport is a Report of a cluster-scoped resource. It is cluster-scoped. Its name is a DNS subdomain.
//
// The hub names a report it writes after its resource's group, kind and name, and labels it
// app.kubernetes.io/managed-by: vexplain, and cluster.vexplain.bedag.ch/urgency with the most urgent step of its
// results that neither passed nor were skipped, where one has a step.
// +kubebuilder:object:root=true
type ClusterResourceReport struct {
	metav1.TypeMeta `json:",inline"`
	// metadata is the standard object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// scope is the resource that the report is about: a cluster-scoped resource, so it sets no namespace. Required.
	// +required
	Scope ReportScope `json:"scope,omitzero"`
	// summary counts the results. Required.
	// +required
	Summary ReportSummary `json:"summary,omitzero"`
	// results are every result, passes included. At most 10000.
	// +optional
	// +listType=atomic
	// +k8s:validation:maxItems=10000
	Results []ReportResult `json:"results,omitempty"`
}

// ClusterResourceReportList is a list of ClusterResourceReport.
// +kubebuilder:object:root=true
type ClusterResourceReportList struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ListMeta `json:"metadata,omitzero"`
	// items are the reports.
	// +optional
	Items []ClusterResourceReport `json:"items"`
}
