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

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// EvidenceState says how far a record can be relied on, or that there is none.
// +enum
type EvidenceState string

const (
	// EvidenceCurrent is a record that is up to date and whole.
	EvidenceCurrent EvidenceState = "Current"
	// EvidencePartial is a record whose collector could not see all it was asked for.
	EvidencePartial EvidenceState = "Partial"
	// EvidenceStale is a record whose collector has stopped renewing it.
	EvidenceStale EvidenceState = "Stale"
	// EvidenceMissing is a subject that has no record.
	EvidenceMissing EvidenceState = "Missing"
)

// EvidenceRow is one line of the fleet's evidence, as the hub reads it from its own records. Nobody writes it: the
// hub builds each row from the evidence it holds and serves it read-only, so there is no create, update or delete.
// A list without a field selector on type gives one row for each type of evidence, with a summary of its subjects.
// The fields to select by are added with the pull requests that fill them; kubectl get evidencerows -o wide shows
// the columns that the types' schemas ask for.
// +kubebuilder:object:root=true
type EvidenceRow struct {
	metav1.TypeMeta `json:",inline"`
	// metadata is the standard object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// type is the type of the evidence that the row is about. Every row has one.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=253
	Type string `json:"type,omitempty"`
	// subject is what the row is about: the record's subject, or the subject that has no record.
	// +optional
	Subject *ObjectRef `json:"subject,omitempty"`
	// source is the name of the Collector that delivered the record.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	Source *string `json:"source,omitempty"`
	// cluster is the cluster that the record came from; absent for the hub's own.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	Cluster *string `json:"cluster,omitempty"`
	// state says how far the record can be relied on, or that there is none.
	// +optional
	State *EvidenceState `json:"state,omitempty"`
	// time is when the record was made.
	// +optional
	Time *metav1.Time `json:"time,omitempty"`
	// coveragePercent is how much of the subject the record covers, 0-100.
	// +optional
	// +k8s:validation:minimum=0
	// +k8s:validation:maximum=100
	CoveragePercent *int32 `json:"coveragePercent,omitempty"`
	// resourceCount is how many resources the subject runs as, of those that the choice reaches.
	// +optional
	// +k8s:validation:minimum=0
	ResourceCount *int32 `json:"resourceCount,omitempty"`
	// resources are the first 10 of them.
	// +optional
	// +listType=atomic
	// +k8s:validation:maxItems=10
	Resources []ObjectRef `json:"resources,omitempty"`
	// summary counts the subjects of the type, on the row of a type alone.
	// +optional
	Summary *EvidenceRowSummary `json:"summary,omitempty"`
}

// EvidenceRowSummary counts subjects, each once, by its worst record: stale, then partial, then current.
type EvidenceRowSummary struct {
	// current is the number of subjects whose records are all current.
	// +optional
	// +k8s:validation:minimum=0
	Current *int32 `json:"current,omitempty"`
	// partial is the number of subjects whose worst record is partial.
	// +optional
	// +k8s:validation:minimum=0
	Partial *int32 `json:"partial,omitempty"`
	// stale is the number of subjects whose worst record is stale.
	// +optional
	// +k8s:validation:minimum=0
	Stale *int32 `json:"stale,omitempty"`
	// missing is the number of subjects without a record; absent where nothing can be missing.
	// +optional
	// +k8s:validation:minimum=0
	Missing *int32 `json:"missing,omitempty"`
}

// EvidenceRowList is a list of EvidenceRow.
// +kubebuilder:object:root=true
type EvidenceRowList struct {
	metav1.TypeMeta `json:",inline"`
	// metadata is the standard list metadata.
	// +optional
	metav1.ListMeta `json:"metadata,omitzero"`
	// summary counts the subjects of the listed rows, when the list is of one type.
	// +optional
	Summary *EvidenceRowSummary `json:"summary,omitempty"`
	// items are the rows.
	// +optional
	Items []EvidenceRow `json:"items"`
}
