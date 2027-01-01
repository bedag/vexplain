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
	"fmt"
	"maps"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
)

// The labels of a LedgerEntry, by which a reader lists a run, and the triage controller watches how runs end.
const (
	// LabelAssessment holds the case's digest: the last 40 characters of the Assessment's name.
	LabelAssessment = "fleet.vexplain.bedag.ch/assessment"
	// LabelAttempt holds the attempt, as a decimal number.
	LabelAttempt = "fleet.vexplain.bedag.ch/attempt"
	// LabelSubmission is "true" on a Submission, and absent on every other entry.
	LabelSubmission = "fleet.vexplain.bedag.ch/submission"
	// LabelStart is "true" on a Start, and absent on every other entry.
	LabelStart = "fleet.vexplain.bedag.ch/start"
)

// caseDigestLength is the length of the case's digest that ends an Assessment's name.
const caseDigestLength = 40

// LedgerEntryName returns the name of the entry numbered n of attempt of the Assessment named assessment: the
// Assessment's whole name, the attempt in at least 3 digits and n in at least 4, joined by dashes, so that the names
// of a run sort in its order.
//
// shortcut: past attempt 999 or entry 9999 the names stop sorting by number, which only changes how kubectl lists a
// run, since every reader orders a run by its ID; widen the padding if a run ever needs a sorted listing that long.
func LedgerEntryName(assessment string, attempt, n int32) string {
	return fmt.Sprintf("%s-%03d-%04d", assessment, attempt, n)
}

// caseDigest returns the last 40 characters of an Assessment's name, the case's digest; the whole name when it is
// shorter, which the schema refuses.
func caseDigest(assessment string) string {
	return assessment[max(0, len(assessment)-caseDigestLength):]
}

// DerivedLabels returns the labels that e's fields give it: LabelAssessment, LabelAttempt, LabelSubmission on a
// Submission and LabelStart on a Start.
func (e LedgerEntry) DerivedLabels() map[string]string {
	labels := map[string]string{
		LabelAssessment: caseDigest(e.Assessment),
		LabelAttempt:    strconv.Itoa(int(e.Attempt)),
	}
	if e.EntryKind == LedgerEntrySubmission {
		labels[LabelSubmission] = "true"
	}
	if e.EntryKind == LedgerEntryStart {
		labels[LabelStart] = "true"
	}
	return labels
}

// Identify sets e's name and derived labels from its fields, keeping the labels that others set. The entry's number
// is the one in its ID; an ID without one gives 0, which the schema refuses.
func (e *LedgerEntry) Identify() {
	n, _ := strconv.ParseInt(strings.TrimPrefix(e.ID, "ev-"), 10, 32)
	e.Name = LedgerEntryName(e.Assessment, e.Attempt, int32(n))
	if e.Labels == nil {
		e.Labels = map[string]string{}
	}
	maps.Copy(e.Labels, e.DerivedLabels())
}

// LedgerEntryKind is what an entry records. It is an open enum: a later version may add a kind.
// +enum
type LedgerEntryKind string

const (
	// LedgerEntryEvidence is a record of the hub that the agent was given or read.
	LedgerEntryEvidence LedgerEntryKind = "Evidence"
	// LedgerEntryToolResult is the result of a tool that the agent called.
	LedgerEntryToolResult LedgerEntryKind = "ToolResult"
	// LedgerEntryContext is context that the agent was given, which supports no pass.
	LedgerEntryContext LedgerEntryKind = "Context"
	// LedgerEntrySubmission is the run's last entry: what the agent submitted.
	LedgerEntrySubmission LedgerEntryKind = "Submission"
	// LedgerEntryStart is the first entry of a run that a person's agent takes: who took it.
	LedgerEntryStart LedgerEntryKind = "Start"
)

// CallResult says whether a call succeeded. It is an open enum: a later version may add a result.
// +enum
type CallResult string

const (
	// CallSucceeded is a call that succeeded.
	CallSucceeded CallResult = "Succeeded"
	// CallFailed is a call that failed.
	CallFailed CallResult = "Failed"
)

// LedgerRecord is the envelope of a record of the hub, without its data: what the record is, where it came from, and
// how fresh it was when the agent read it.
type LedgerRecord struct {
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
	// cluster is the cluster that the record came from, absent for what the hub produces. A DNS label, of 1-63
	// characters.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=63
	// +k8s:validation:pattern="^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"
	Cluster *string `json:"cluster,omitempty"`
	// subject is what the record is about. Required.
	// +required
	Subject fleetv1beta1.ObjectRef `json:"subject,omitzero"`
	// resources are the Kubernetes objects that the record concerns. At most 4096.
	// +optional
	// +listType=atomic
	// +k8s:validation:maxItems=4096
	Resources []fleetv1beta1.ObjectRef `json:"resources,omitempty"`
	// time is when the record was made. Required.
	// +required
	Time metav1.Time `json:"time,omitzero"`
	// coveragePercent is how much of the subject the record covers, 0-100.
	// +optional
	// +k8s:validation:minimum=0
	// +k8s:validation:maximum=100
	CoveragePercent *int32 `json:"coveragePercent,omitempty"`
	// staleSince is when the record went stale, absent while it was fresh when the agent read it.
	// +optional
	StaleSince *metav1.Time `json:"staleSince,omitempty"`
}

// LedgerEntry is one thing that an agent's run was given, called or submitted, whole. It is cluster-scoped, and written
// once: the server refuses every update, and an entry takes no finalizer and no owner reference. It lives in the hub's
// kept store, which a wipe of the data plane leaves alone, since the ledger can't be rebuilt.
//
// Its name is the Assessment's whole name, the attempt in at least 3 digits and the number of its ID in at least 4,
// joined by dashes, so that a run's names sort in its order. fleet.vexplain.bedag.ch/assessment holds the case's
// digest, the last 40 characters of the Assessment's name, fleet.vexplain.bedag.ch/attempt the attempt, and
// fleet.vexplain.bedag.ch/submission is "true" on a Submission and absent otherwise. The hub refuses an entry whose
// name or labels disagree with its fields. An entry keeps no managed fields, since its output can be large.
// +kubebuilder:object:root=true
type LedgerEntry struct {
	metav1.TypeMeta `json:",inline"`
	// metadata is the standard object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// assessment is the name of the Assessment of the run: the playbook, a dash and the case's 40 hex digits. Required,
	// at most 104 characters.
	// +required
	// +k8s:validation:maxLength=104
	// +k8s:validation:pattern="^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?-[0-9a-f]{40}$"
	Assessment string `json:"assessment,omitempty"`
	// attempt is the run's attempt at the Assessment. Required, at least 1.
	// +required
	// +k8s:validation:minimum=1
	Attempt int32 `json:"attempt,omitempty"`
	// id is the entry's ID in the run, which claims cite: ev- and the entry's number. Required, at most 12 characters.
	// +required
	// +k8s:validation:maxLength=12
	// +k8s:validation:pattern="^ev-[1-9][0-9]*$"
	ID string `json:"id,omitempty"`
	// entryKind is what the entry records. Required.
	// +required
	EntryKind LedgerEntryKind `json:"entryKind,omitempty"`
	// tool is the tool that the agent called. 1-127 characters.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=127
	Tool *string `json:"tool,omitempty"`
	// arguments are the call's arguments, as JSON. At most 65536 characters.
	// +optional
	// +k8s:validation:maxLength=65536
	Arguments *string `json:"arguments,omitempty"`
	// callResult says whether the call succeeded. Required.
	// +required
	CallResult CallResult `json:"callResult,omitempty"`
	// error is why the call failed. 1-1024 characters.
	// +optional
	// +k8s:validation:minLength=1
	// +k8s:validation:maxLength=1024
	Error *string `json:"error,omitempty"`
	// durationMilliseconds is how long the call took.
	// +optional
	// +k8s:validation:minimum=0
	DurationMilliseconds *int64 `json:"durationMilliseconds,omitempty"`
	// record is the envelope of the record that the entry holds, for an entry of a record.
	// +optional
	Record *LedgerRecord `json:"record,omitempty"`
	// output is what the call returned, or the record's data, whole. At most 4 MiB, as stored.
	// +optional
	Output []byte `json:"output,omitempty"`
	// outputContentEncoding says how output is stored, as HTTP's Content-Encoding says it; absent when it is stored as
	// it is.
	// +optional
	OutputContentEncoding *fleetv1beta1.DataContentEncoding `json:"outputContentEncoding,omitempty"`
	// time is when the entry was made. Required.
	// +required
	Time metav1.Time `json:"time,omitzero"`
}

// LedgerEntryList is a list of LedgerEntry.
// +kubebuilder:object:root=true
type LedgerEntryList struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ListMeta `json:"metadata,omitzero"`
	// items are the entries.
	// +optional
	Items []LedgerEntry `json:"items"`
}
