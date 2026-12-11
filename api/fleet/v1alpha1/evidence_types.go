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
	"maps"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// ObjectRef names a Kubernetes object, or a thing that a collector introduces, with the cluster it is in.
type ObjectRef struct {
	// cluster is the cluster of the object; absent for a fleet-wide kind. A DNS label, of 1-63 characters, so that it is
	// a label value.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	// +k8s:validation:pattern="^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"
	Cluster *string `json:"cluster,omitempty"`
	// group is the API group; absent for the core group. 1-253 characters.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=253
	Group *string `json:"group,omitempty"`
	// kind is the object's kind. Required, 1-63 characters.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	Kind string `json:"kind,omitempty"`
	// namespace is absent for a cluster-scoped object. 1-63 characters.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	Namespace *string `json:"namespace,omitempty"`
	// name is the object's name. Required, 1-253 characters.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=253
	Name string `json:"name,omitempty"`
}

// LabelValue is the value of LabelSubject and LabelResource for r: the first 40 hex digits of the SHA-256 of r's JSON.
// It is a valid label value, whatever the length of the names in r.
func (r ObjectRef) LabelValue() string {
	b, _ := json.Marshal(r) // a struct of strings cannot fail to marshal
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:40]
}

// DataContentEncoding says how binaryData holds a record's data, as HTTP's Content-Encoding says it. It is an open
// enum: a later version may add an encoding.
// +enum
type DataContentEncoding string

// DataContentEncodingGzip is data compressed with gzip.
const DataContentEncodingGzip DataContentEncoding = "gzip"

// The labels of an Evidence besides LabelSubject and LabelCluster, which a Result's share.
const (
	// LabelSource holds the name of the Collector that delivered the record.
	LabelSource = "fleet.vexplain.bedag.ch/source"
	// LabelType holds the record's TypeLabelValue.
	LabelType = "fleet.vexplain.bedag.ch/type"
)

// TypeLabelValue is the value of LabelType for evidenceType: the first 40 hex digits of the SHA-256 of the type. It is
// a valid label value, which the type itself, at 253 characters, may not be.
func TypeLabelValue(evidenceType string) string {
	sum := sha256.Sum256([]byte(evidenceType))
	return hex.EncodeToString(sum[:])[:40]
}

// EvidenceName returns the name of the record of evidenceType about subject from source, and from cluster; nil for
// what the hub produces: the source, a dash and the first 40 hex digits of the SHA-256 of the JSON of the type, the
// subject, the source and the cluster, left out when absent. A collector's newer record of the same fact replaces the
// older.
func EvidenceName(evidenceType string, subject ObjectRef, source string, cluster *string) string {
	b, _ := json.Marshal(struct { // strings and a ref of strings cannot fail to marshal
		Type    string    `json:"type"`
		Subject ObjectRef `json:"subject"`
		Source  string    `json:"source"`
		Cluster *string   `json:"cluster,omitempty"`
	}{evidenceType, subject, source, cluster})
	sum := sha256.Sum256(b)
	return source + "-" + hex.EncodeToString(sum[:])[:40]
}

// DerivedLabels returns the labels that e's fields give it: LabelSource, LabelCluster where the record sets a cluster,
// LabelSubject and LabelType.
func (e HubEvidence) DerivedLabels() map[string]string {
	labels := map[string]string{
		LabelSource:  e.Source,
		LabelSubject: e.Subject.LabelValue(),
		LabelType:    TypeLabelValue(e.Type),
	}
	if e.Cluster != nil {
		labels[LabelCluster] = *e.Cluster
	}
	return labels
}

// Identify sets e's name and derived labels from its fields, keeping the labels that others set.
func (e *HubEvidence) Identify() {
	e.Name = EvidenceName(e.Type, e.Subject, e.Source, e.Cluster)
	if e.Labels == nil {
		e.Labels = map[string]string{}
	}
	maps.Copy(e.Labels, e.DerivedLabels())
}

// HubEvidence is one record that a collector delivered about a subject, as the hub holds it. It is cluster-scoped.
//
// Its name is a DNS subdomain. A record holds what one cluster delivered: a subject or resource that sets a cluster
// sets the same one as the record. HubEvidence keeps no managed fields, so that the API server never walks bulky data to
// track them on an update or a patch: writers create or update bulky evidence, and the server refuses a server-side apply
// of a HubEvidence.
// +kubebuilder:object:root=true
type HubEvidence struct {
	metav1.TypeMeta `json:",inline"`
	// metadata is the standard object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// cluster is the cluster that the record came from, absent for what the hub produces; it is part of the record's key.
	// A subject or resource that sets a cluster sets this one too, to the same. A DNS label, of 1-63 characters, so that
	// it is a label value.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	// +k8s:validation:pattern="^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"
	Cluster *string `json:"cluster,omitempty"`
	// type is the evidence type, matching sdk/evidence.TypePattern. Required, at most 253 characters.
	// +required
	// +k8s:validation:maxLength=253
	// +k8s:validation:pattern="^[a-z0-9-]+(\\.[a-z0-9-]+)+\\.v[0-9]+((alpha|beta)[0-9]+)?$"
	Type string `json:"type,omitempty"`
	// source is the name of the Collector that delivered the record: a DNS label. Required, 1-63 characters.
	// +required
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	// +k8s:validation:pattern="^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"
	Source string `json:"source,omitempty"`
	// time is when the record was made. Required.
	// +required
	Time metav1.Time `json:"time,omitzero"`
	// coveragePercent is how much of the subject the record covers, 0-100.
	// +optional
	// +k8s:validation:minimum=0
	// +k8s:validation:maximum=100
	CoveragePercent *int32 `json:"coveragePercent,omitempty"`
	// subject is what the record is about. Required.
	// +required
	Subject ObjectRef `json:"subject,omitzero"`
	// resources are the Kubernetes objects that the record concerns. At most 4096.
	// +optional
	// +listType=atomic
	// +k8s:validation:maxItems=4096
	Resources []ObjectRef `json:"resources,omitempty"`
	// data is the type's own data, as JSON. A record holds data or binaryData, never both. It is atomic for server-side
	// apply, which replaces it whole rather than merging the keys inside it.
	// +optional
	// +mapType=atomic
	Data runtime.RawExtension `json:"data,omitzero"`
	// dataContentEncoding says how binaryData holds the data, as HTTP's Content-Encoding says it. It is set exactly with
	// binaryData.
	// +optional
	DataContentEncoding *DataContentEncoding `json:"dataContentEncoding,omitempty"`
	// binaryData is the type's data, gzipped, in place of data. The API server never decodes it; its size is bounded by
	// the request limit.
	// +optional
	BinaryData []byte `json:"binaryData,omitempty"`
}

// HubEvidenceList is a list of HubEvidence.
// +kubebuilder:object:root=true
type HubEvidenceList struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ListMeta `json:"metadata,omitzero"`
	// items are the records.
	// +optional
	Items []HubEvidence `json:"items"`
}
