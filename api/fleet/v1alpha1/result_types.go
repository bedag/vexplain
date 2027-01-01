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
	"k8s.io/apimachinery/pkg/util/validation"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

// The labels of every Result, by which a reader lists the results of a playbook, a subject, a resource, a cluster or a
// namespace.
const (
	// LabelPlaybook holds the playbook's name.
	LabelPlaybook = "fleet.vexplain.bedag.ch/playbook"
	// LabelSubject holds the subject's LabelValue.
	LabelSubject = "fleet.vexplain.bedag.ch/subject"
	// LabelResource holds the resource's LabelValue.
	LabelResource = "fleet.vexplain.bedag.ch/resource"
	// LabelCluster holds the resource's cluster.
	LabelCluster = "fleet.vexplain.bedag.ch/cluster"
	// LabelNamespace holds the resource's namespace, on a Result whose resource has one.
	LabelNamespace = "fleet.vexplain.bedag.ch/namespace"
	// LabelNeedsAction holds the urgency of a result that needs action, and no other result carries it.
	LabelNeedsAction = "fleet.vexplain.bedag.ch/needs-action"
	// LabelFinding holds FindingNone, on a Result without a finding alone: one label of the group selects those
	// results, which no label of a field can.
	LabelFinding = "fleet.vexplain.bedag.ch/finding"
	// FindingNone is the value of LabelFinding.
	FindingNone = "none"
	// FindingLabelPrefix starts one label per field of a Result's finding, which holds the field's LabelValue.
	FindingLabelPrefix = "finding.vexplain.bedag.ch/"
)

// LabelValue returns v where it is a valid label value, and otherwise the first 40 hex digits of its SHA-256, which is
// one.
func LabelValue(v string) string {
	if len(validation.IsValidLabelValue(v)) == 0 {
		return v
	}
	return TypeLabelValue(v)
}

// FindingLabels returns a label for each field of finding, FindingLabelPrefix and the field's name holding its
// LabelValue, and none for a field whose name makes no label key.
func FindingLabels(finding map[string]string) map[string]string {
	labels := make(map[string]string, len(finding))
	for field, value := range finding {
		key := FindingLabelPrefix + field
		if len(validation.IsQualifiedName(key)) == 0 {
			labels[key] = LabelValue(value)
		}
	}
	return labels
}

// MaxResultProperties is the most properties that a Result holds. The marker on Result.Properties can't read a
// constant, so the two are kept equal by hand.
const MaxResultProperties = 512

// PropertyMissingEvidence is the property of a warn that the engine holds open for missing or stale evidence. Its value
// is the type whose record is missing or stale. The engine's value wins over a rule's.
const PropertyMissingEvidence = "missingEvidence"

// The properties in which the engine writes how soon somebody has to act on a finding. A rule's own of these names give
// way, since a rule can hand on a map that an agent wrote.
const (
	// PropertyUrgency is the step that a rule gave the finding, one of config's RuleUrgency.
	PropertyUrgency = "urgency"
	// PropertyUrgencyRule is the rule that gave it, on a result that needs action alone.
	PropertyUrgencyRule = "urgencyRule"
	// PropertyUrgencyMissingEvidence is the type of evidence that a rule before that one lacked, so that the urgency is
	// only assumed, on a result that needs action alone.
	PropertyUrgencyMissingEvidence = "urgencyMissingEvidence"
)

// PropertyReason is the property in which the engine says, in a word, why a subject's own result, the one without a
// finding, doesn't pass, as a condition's reason does beside its message. More reasons may follow.
const PropertyReason = "reason"

// The reasons of a subject's own result. With the first four it is a warn: the findings are judged, and there could be
// more. With the others it is an error.
const (
	// ReasonCoverageBelowMinimum: the findings source covers less of the subject than the playbook's minCoveragePercent.
	ReasonCoverageBelowMinimum = "CoverageBelowMinimum"
	// ReasonCoverageUnknown: the findings source doesn't say how much of the subject it covers.
	ReasonCoverageUnknown = "CoverageUnknown"
	// ReasonSourceStale: every record of one findings source is stale, beside fresh ones of another.
	ReasonSourceStale = "SourceStale"
	// ReasonLabelsUnknown: a stored pass held open, since only stale records list the resource and the hub doesn't know
	// its cluster's or namespace's labels yet.
	ReasonLabelsUnknown = "LabelsUnknown"
	// ReasonFindingsStale: every record of the findings is stale.
	ReasonFindingsStale = "FindingsStale"
	// ReasonFindingsMissing: no record of the findings is about the subject.
	ReasonFindingsMissing = "FindingsMissing"
	// ReasonFindingsMalformed: a record holds no list where the findings line says, or an entry without its key.
	ReasonFindingsMalformed = "FindingsMalformed"
	// ReasonPlaybookNotReady: the playbook isn't Ready, so nothing is judged.
	ReasonPlaybookNotReady = "PlaybookNotReady"
)

// NeedsAction says whether a result of this outcome and urgency needs somebody ahead of the next regular update. An
// error does too, so that a rule that fails on a finding never hides it.
func NeedsAction(outcome Outcome, urgency string) bool {
	switch configv1alpha1.RuleUrgency(urgency) {
	case configv1alpha1.RuleUrgencyImmediate, configv1alpha1.RuleUrgencyOutOfCycle:
		return outcome != OutcomePass && outcome != OutcomeSkip
	}
	return false
}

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

// DerivedLabels returns the labels that r's fields give it: LabelPlaybook, LabelSubject, LabelResource, LabelCluster
// when its resource names a cluster, as the resource of every Result that the hub takes does, LabelNamespace when its
// resource names a namespace that is a label value, as every namespace's name is, and FindingLabels of its finding, or
// LabelFinding as FindingNone without one, and LabelNeedsAction when it needs action.
func (r Result) DerivedLabels() map[string]string {
	labels := FindingLabels(r.Finding)
	labels[LabelPlaybook] = r.Playbook
	labels[LabelSubject] = r.Subject.LabelValue()
	labels[LabelResource] = r.Resource.LabelValue()
	if len(r.Finding) == 0 {
		labels[LabelFinding] = FindingNone
	}
	if r.Resource.Cluster != nil {
		labels[LabelCluster] = *r.Resource.Cluster
	}
	// The schema bounds a namespace's length alone, and a label that is no label value would refuse the whole Result.
	if ns := r.Resource.Namespace; ns != nil && *ns != "" && len(validation.IsValidLabelValue(*ns)) == 0 {
		labels[LabelNamespace] = *ns
	}
	if urgency := r.Properties[PropertyUrgency]; NeedsAction(r.Outcome, urgency) {
		labels[LabelNeedsAction] = urgency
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

// Result is what a playbook's rule found for one finding of a subject on one resource. It is cluster-scoped. Its name
// is a DNS subdomain.
//
// There is one Result per playbook, subject, finding and resource. Its name is the playbook's name and the first 40 hex
// digits of the SHA-256 of the JSON of the subject, the finding and the resource, joined by a dash. Its labels let a
// reader list the results of a playbook, a subject, a resource, a cluster, a namespace or a finding:
// fleet.vexplain.bedag.ch/playbook holds the playbook's name, fleet.vexplain.bedag.ch/subject and
// fleet.vexplain.bedag.ch/resource the first 40 hex digits of the SHA-256 of the JSON of the subject and of the
// resource, fleet.vexplain.bedag.ch/cluster the resource's cluster, and fleet.vexplain.bedag.ch/namespace the
// resource's namespace, where it has one. A result that needs action, whose property urgency is Immediate or OutOfCycle
// and whose outcome is neither pass nor skip, carries that urgency in fleet.vexplain.bedag.ch/needs-action. Each field
// of the finding has a label finding.vexplain.bedag.ch/<field> with its value, digested where it is no label value,
// except a field whose name makes no label key; a Result without a finding has fleet.vexplain.bedag.ch/finding: none
// instead. The hub refuses a Result whose labels disagree with its fields, or that has another label of either group,
// or whose name isn't its playbook's name, a dash and 40 lowercase hex digits; it can't recompute the digest, which the
// engine takes of the finding as the rule gave it. It has one ownerReference, to its Playbook, so that it goes with it.
// time is when the result last changed, since a run that changes nothing writes nothing.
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
