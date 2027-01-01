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
// A field selector chooses rows by type, each, state, subject.name, resource.cluster, resource.namespace,
// resource.kind, resource.name, data.<path> and contains.<path>, and by makes a row of each value of a field.
// kubectl get evidencerows -o wide shows the columns that the types' schemas ask for.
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
	// subjectName is what people call the subject, where a type that names it has one: of an image, the first of its
	// references, such as artifacts.example/shop:1.0, without its digest.
	// +optional
	// +k8s:validation:maxLength=1024
	SubjectName *string `json:"subjectName,omitempty"`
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
	// state says how far the record can be relied on, or that there is none. More values may follow.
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
	// title is the type's own title, on the row of a type alone.
	// +optional
	// +k8s:validation:maxLength=65536
	Title *string `json:"title,omitempty"`
	// lists say what one can ask of the type's lists, on the row of a type alone: the record itself first, if it has
	// fields of its own, then each list of objects.
	// +optional
	// +listType=atomic
	// +k8s:validation:maxItems=1000
	Lists []EvidenceRowFields `json:"lists,omitempty"`
	// each is the path of the list whose entry the row is, or whose entries the row of values counts; absent on any
	// other row.
	// +optional
	// +k8s:validation:maxLength=65536
	Each *string `json:"each,omitempty"`
	// counts is how long the lists are that lie directly in the rows that data holds, by their paths.
	// +optional
	// +k8s:validation:maxProperties=1000
	//nolint:kubeapilinter // numbers by name, as a ResourceQuota's
	Counts map[string]int32 `json:"counts,omitempty"`
	// subjectCount is how many subjects hold the values in data, each once, on the row of values alone.
	// +optional
	// +k8s:validation:minimum=0
	SubjectCount *int32 `json:"subjectCount,omitempty"`
	// valueCounts is how many different values each other field of the list that holds one value has, by its path, in
	// the entries that the row counts, 0 where no entry has a value. The fields that the schema shows with -o wide alone
	// and those withheld from the caller are left out.
	// +optional
	// +k8s:validation:maxProperties=1000
	//nolint:kubeapilinter // numbers by name, as a ResourceQuota's
	ValueCounts map[string]int32 `json:"valueCounts,omitempty"`
	// data is the record's own shape with the values that the row holds: the record's own fields, or, for an entry,
	// the fields of the entry and of every row around it, or, for a row of values, the fields that by names, without
	// those that have no value.
	// +optional
	// +mapType=atomic
	Data *runtime.RawExtension `json:"data,omitempty"`
}

// EvidenceRowFields says what one can ask of one list of a type, or of the record itself.
type EvidenceRowFields struct {
	// each is the path of the list, as the field selector each takes it; absent for the record itself.
	// +optional
	// +k8s:validation:maxLength=65536
	Each *string `json:"each,omitempty"`
	// fields are the list's own fields, in the schema's order.
	// +required
	// +listType=atomic
	// +k8s:validation:maxItems=1000
	Fields []EvidenceRowField `json:"fields,omitempty"`
}

// EvidenceRowField is one field that a selector can name, with data.<path> or contains.<path>, or, where it holds one
// value, with by.
type EvidenceRowField struct {
	// path is where the field lies in a row's data, from its root, with a dot between the names.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=65536
	Path string `json:"path,omitempty"`
	// title is the name that the schema gives the field for people.
	// +optional
	// +k8s:validation:maxLength=65536
	Title *string `json:"title,omitempty"`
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
