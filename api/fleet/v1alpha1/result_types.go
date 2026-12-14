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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The labels of every Result, by which a reader lists the results of a playbook, a subject, a resource or a cluster.
const (
	// LabelPlaybook holds the playbook's name.
	LabelPlaybook = "fleet.vexplain.bedag.ch/playbook"
	// LabelSubject holds the subject's LabelValue.
	LabelSubject = "fleet.vexplain.bedag.ch/subject"
	// LabelResource holds the resource's LabelValue.
	LabelResource = "fleet.vexplain.bedag.ch/resource"
	// LabelCluster holds the resource's cluster.
	LabelCluster = "fleet.vexplain.bedag.ch/cluster"
)

// MaxResultProperties is the most properties that a Result holds. The marker on Result.Properties can't read a
// constant, so the two are kept equal by hand.
const MaxResultProperties = 512

// PropertyMissingEvidence is the property of a warn that the engine holds open for missing or stale evidence. Its value
// is the type whose record is missing or stale. The engine's value wins over a rule's.
const PropertyMissingEvidence = "missingEvidence"

// ResultName returns the name of the Result of the playbook for finding of subject on resource: the playbook's name
// and the first 40 hex digits of the SHA-256 of the JSON of the three, the finding left out when absent, so that every
// run names a result alike. The engine hashes the finding as the rule gave it, before it fits the finding into a
// Result, so that two findings that read alike once they fit keep two names; a reader of a Result can't recompute it.
func ResultName(playbook string, subject ObjectRef, finding map[string]string, resource ObjectRef) string {
	b, _ := json.Marshal(struct { // two refs and a map of strings cannot fail to marshal
		Subject  ObjectRef         `json:"subject"`
		Finding  map[string]string `json:"finding,omitempty"`
		Resource ObjectRef         `json:"resource"`
	}{subject, finding, resource})
	sum := sha256.Sum256(b)
	return playbook + "-" + hex.EncodeToString(sum[:])[:40]
}

// DerivedLabels returns the labels that r's fields give it: LabelPlaybook, LabelSubject, LabelResource, and LabelCluster
// when its resource names a cluster, as the resource of every Result that the hub takes does.
func (r Result) DerivedLabels() map[string]string {
	labels := map[string]string{
		LabelPlaybook: r.Playbook,
		LabelSubject:  r.Subject.LabelValue(),
		LabelResource: r.Resource.LabelValue(),
	}
	if r.Resource.Cluster != nil {
		labels[LabelCluster] = *r.Resource.Cluster
	}
	return labels
}

// Outcome is what a rule said about a finding, in OpenReports' words.
// +enum
type Outcome string

const (
	// OutcomePass is a finding that passed.
	OutcomePass Outcome = "pass"
	// OutcomeFail is a finding that failed.
	OutcomeFail Outcome = "fail"
	// OutcomeWarn is a finding that is open, for the triage plane: no rule settled it. Outcome is what a playbook
	// decided, and warn decides nothing.
	OutcomeWarn Outcome = "warn"
	// OutcomeError is a finding that could not be judged.
	OutcomeError Outcome = "error"
	// OutcomeSkip is a finding that did not apply.
	OutcomeSkip Outcome = "skip"
)

// Result is what a playbook's rule found for one finding of a subject on one resource. It is cluster-scoped. Its name is
// a DNS subdomain.
//
// There is one Result per playbook, subject, finding and resource. Its name is the playbook's name and the first 40 hex
// digits of the SHA-256 of the JSON of the subject, the finding and the resource, joined by a dash. Its labels let a
// reader list the results of a playbook, a subject, a resource or a cluster: fleet.vexplain.bedag.ch/playbook holds the
// playbook's name, fleet.vexplain.bedag.ch/subject and fleet.vexplain.bedag.ch/resource the first 40 hex digits of the
// SHA-256 of the JSON of the subject and of the resource, and fleet.vexplain.bedag.ch/cluster the resource's cluster.
// The hub refuses a Result whose labels disagree with its fields, or whose name isn't its playbook's name, a dash and
// 40 lowercase hex digits; it can't recompute the digest, which the engine takes of the finding as the rule gave it. It
// has one ownerReference, to its Playbook, so that it goes with it. time is when the result last changed, since a run
// that changes nothing writes nothing.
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
	// +k8s:validation:maxProperties=8
	// +k8s:validation:additionalProperties:maxLength=1024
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
	// +k8s:validation:maxProperties=512
	// +k8s:validation:additionalProperties:maxLength=1024
	Properties map[string]string `json:"properties,omitempty"`
	// time is when the result last changed. Required.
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
	Items []Result `json:"items"`
}
