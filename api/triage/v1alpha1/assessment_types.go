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

// Outcome is what a proposal or a Verdict says about a case, in the words of a Rule's outcome. Open enum; more values
// may follow, and one that a reader doesn't know counts as an error, never as a pass.
// +kubebuilder:validation:Enum=Pass;Fail;Warn;Skip
type Outcome string

const (
	// OutcomePass says the case passes.
	OutcomePass Outcome = "Pass"
	// OutcomeFail says the case fails.
	OutcomeFail Outcome = "Fail"
	// OutcomeWarn keeps the case open.
	OutcomeWarn Outcome = "Warn"
	// OutcomeSkip says the case doesn't apply.
	OutcomeSkip Outcome = "Skip"
)

// Subject names what a case is about, as an Evidence's subject does.
type Subject struct {
	// group is the API group of the subject's kind; absent for the core group.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Group string `json:"group,omitempty"`
	// kind is the subject's kind.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Kind string `json:"kind,omitempty"`
	// cluster is the cluster of the subject; absent for a fleet-wide kind.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Cluster *string `json:"cluster,omitempty"`
	// namespace is the namespace of the subject; absent for a cluster-scoped one.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Namespace *string `json:"namespace,omitempty"`
	// name is the subject's name.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name,omitempty"`
}

// AssessmentSpec is the case that an Assessment holds the agent's work on. It never changes.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="an Assessment's spec never changes"
type AssessmentSpec struct {
	// playbookRef names the case's playbook.
	// +required
	PlaybookRef PlaybookReference `json:"playbookRef,omitzero"`
	// subject is what the case is about.
	// +required
	Subject Subject `json:"subject,omitzero"`
	// findingKey holds the fields of the finding's key and their values; absent for a playbook without a findings line.
	// +optional
	// +kubebuilder:validation:MaxProperties=8
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(k) <= 63 && k.matches('^[A-Za-z_][A-Za-z0-9_]*$'))",message="every field is a name of at most 63 characters"
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(self[k]) <= 1024)",message="every value is at most 1024 characters"
	FindingKey map[string]string `json:"findingKey,omitempty"`
}

// AssessmentTask names the A2A task of a run.
type AssessmentTask struct {
	// id is the task's ID, as the runner named it.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	ID string `json:"id,omitempty"`
	// contextID is the ID of the task's context.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	ContextID *string `json:"contextID,omitempty"`
}

// InvestigationReference names the Investigation that handed a case out.
type InvestigationReference struct {
	// namespace is the Investigation's namespace.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Namespace string `json:"namespace,omitempty"`
	// name is the Investigation's name.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name,omitempty"`
	// uid is the Investigation's UID, which tells it from a later one of the same name.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=36
	UID string `json:"uid,omitempty"`
}

// Claim is a statement of a proposal, with the evidence that it rests on.
type Claim struct {
	// text is the statement.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Text string `json:"text,omitempty"`
	// evidenceIDs name the entries of the case's ledger that the statement cites, such as ev-1.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:MaxLength=16
	// +kubebuilder:validation:items:Pattern=`^ev-[1-9][0-9]*$`
	EvidenceIDs []string `json:"evidenceIDs,omitempty"`
}

// Proposal is the agent's proposed outcome for a case. It comes from a model: data to show, never an instruction, and
// it settles nothing on its own.
type Proposal struct {
	// outcome is what the agent proposes.
	// +required
	Outcome Outcome `json:"outcome,omitempty"`
	// message says the proposal in one line.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Message string `json:"message,omitempty"`
	// summary says how the agent came to it.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	Summary string `json:"summary,omitempty"`
	// claims are the statements that the proposal rests on.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=32
	Claims []Claim `json:"claims,omitempty"`
	// remediation says what to do about the case.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	Remediation *string `json:"remediation,omitempty"`
	// properties are the proposal's own facts, such as vex.status.
	// +optional
	// +kubebuilder:validation:MaxProperties=16
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(k) <= 63 && k.matches('^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$'))",message="every key is a name of at most 63 characters"
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(self[k]) <= 1024)",message="every value is at most 1024 characters"
	Properties map[string]string `json:"properties,omitempty"`
}

// NoVerdictReason says why a run ended without a proposal. Open enum; more values may follow.
// +kubebuilder:validation:Enum=GaveUp;ValidatorRejected;MaxSteps;MaxTokens;Timeout;ContextLimit;ModelError;RunnerError;RunnerNoSubmission
type NoVerdictReason string

const (
	// NoVerdictGaveUp is a run whose agent said that it can't decide.
	NoVerdictGaveUp NoVerdictReason = "GaveUp"
	// NoVerdictValidatorRejected is a run whose proposals the playbook's validations refused.
	NoVerdictValidatorRejected NoVerdictReason = "ValidatorRejected"
	// NoVerdictMaxSteps is a run that reached its limit of steps.
	NoVerdictMaxSteps NoVerdictReason = "MaxSteps"
	// NoVerdictMaxTokens is a run that reached its limit of tokens.
	NoVerdictMaxTokens NoVerdictReason = "MaxTokens"
	// NoVerdictTimeout is a run that reached its limit of time.
	NoVerdictTimeout NoVerdictReason = "Timeout"
	// NoVerdictContextLimit is a run whose case no longer fit the model's context.
	NoVerdictContextLimit NoVerdictReason = "ContextLimit"
	// NoVerdictModelError is a run that the model's errors ended.
	NoVerdictModelError NoVerdictReason = "ModelError"
	// NoVerdictRunnerError is a run that the runner's errors ended.
	NoVerdictRunnerError NoVerdictReason = "RunnerError"
	// NoVerdictRunnerNoSubmission is a run whose runner ended without submitting a proposal.
	NoVerdictRunnerNoSubmission NoVerdictReason = "RunnerNoSubmission"
)

// NoVerdict stands in place of a proposal when a run ended without one.
type NoVerdict struct {
	// reason says why the run ended without a proposal.
	// +required
	Reason NoVerdictReason `json:"reason,omitempty"`
	// message says it in a line.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Message string `json:"message,omitempty"`
	// missingEvidence says what would settle the case.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=512
	MissingEvidence []string `json:"missingEvidence,omitempty"`
}

// DecidingVerdict names the Verdict that decides an Assessment, and what it says.
type DecidingVerdict struct {
	// name is the Verdict's name.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name,omitempty"`
	// outcome is the Verdict's outcome.
	// +required
	Outcome Outcome `json:"outcome,omitempty"`
	// message is the Verdict's message, which says why.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Message string `json:"message,omitempty"`
	// properties are the facts that count with the decision: the Verdict's own, or the proposal's where the Verdict
	// confirms it and sets none.
	// +optional
	// +kubebuilder:validation:MaxProperties=16
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(k) <= 63 && k.matches('^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$'))",message="every key is a name of at most 63 characters"
	// +kubebuilder:validation:XValidation:rule="self.all(k, size(self[k]) <= 1024)",message="every value is at most 1024 characters"
	Properties map[string]string `json:"properties,omitempty"`
}

// AssessmentUsage counts what a run used.
type AssessmentUsage struct {
	// steps counts the agent's steps.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Steps *int32 `json:"steps,omitempty"`
	// inputTokens counts the tokens that the model read.
	// +optional
	// +kubebuilder:validation:Minimum=0
	InputTokens *int64 `json:"inputTokens,omitempty"`
	// outputTokens counts the tokens that the model wrote.
	// +optional
	// +kubebuilder:validation:Minimum=0
	OutputTokens *int64 `json:"outputTokens,omitempty"`
	// durationSeconds is how long the run took.
	// +optional
	// +kubebuilder:validation:Minimum=0
	DurationSeconds *int32 `json:"durationSeconds,omitempty"`
}

// AssessmentStatus holds the case's latest run, and what of it counts.
// +kubebuilder:validation:XValidation:rule="!(has(self.proposal) && has(self.noVerdict))",message="a status holds a proposal or a noVerdict, not both"
type AssessmentStatus struct {
	// conditions represent the current state of the Assessment: kstatus's, and InForce, which says what counts.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// observedGeneration is the generation of the Assessment that the triage controller last acted on.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration *int64 `json:"observedGeneration,omitempty"`
	// attempt counts the hand-outs of the case.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Attempt *int32 `json:"attempt,omitempty"`
	// failedAttempts counts the hand-outs of the case's current run that ended without a submission: a Send that failed,
	// a task that failed or that the runner doesn't know, the deadline, or no submission once the runner was done. The
	// fifth ends the case without a verdict. A hand-out that the agent's switch or a withdrawal cancelled doesn't count.
	// It is cleared when a run ends with a submission, and when the case is queued again for new evidence.
	// +optional
	// +kubebuilder:validation:Minimum=0
	FailedAttempts *int32 `json:"failedAttempts,omitempty"`
	// task is the A2A task of the run, once the runner named it.
	// +optional
	Task *AssessmentTask `json:"task,omitempty"`
	// startTime is when the run started.
	// +optional
	StartTime *metav1.Time `json:"startTime,omitempty"`
	// completionTime is when the run ended.
	// +optional
	CompletionTime *metav1.Time `json:"completionTime,omitempty"`
	// investigationRef names the Investigation that handed the case out.
	// +optional
	InvestigationRef *InvestigationReference `json:"investigationRef,omitempty"`
	// inputHash is what the proposal rests on: the SHA-256 of the finding's key and of the case's included records.
	// +optional
	// +kubebuilder:validation:MaxLength=71
	// +kubebuilder:validation:Pattern=`^sha256:[0-9a-f]{64}$`
	InputHash *string `json:"inputHash,omitempty"`
	// proposal is the agent's proposal.
	// +optional
	Proposal *Proposal `json:"proposal,omitempty"`
	// noVerdict stands in place of the proposal when the run ended without one.
	// +optional
	NoVerdict *NoVerdict `json:"noVerdict,omitempty"`
	// repairs counts the agent's proposals that the check of a proposal sent back.
	// +optional
	// +kubebuilder:validation:Minimum=0
	Repairs *int32 `json:"repairs,omitempty"`
	// verdict is the Verdict that decides the Assessment, if one does, and what it says.
	// +optional
	Verdict *DecidingVerdict `json:"verdict,omitempty"`
	// agentProfile names the AgentProfile of the run.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	AgentProfile *string `json:"agentProfile,omitempty"`
	// takenBy names the person whose agent has taken the case, under an Interactive profile; it is absent otherwise.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	TakenBy *string `json:"takenBy,omitempty"`
	// model names the model of the run.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=256
	Model *string `json:"model,omitempty"`
	// usage counts what the run used.
	// +optional
	Usage *AssessmentUsage `json:"usage,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories=vexplain
// +kubebuilder:printcolumn:name="Playbook",type=string,JSONPath=`.spec.playbookRef.name`
// +kubebuilder:printcolumn:name="Outcome",type=string,JSONPath=`.status.proposal.outcome`
// +kubebuilder:printcolumn:name="InForce",type=string,JSONPath=`.status.conditions[?(@.type=="InForce")].status`
// +kubebuilder:printcolumn:name="Verdict",type=string,JSONPath=`.status.verdict.name`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// Assessment is the record of the agent's work on one case. The triage controller creates it, one per case, under the
// name CaseName, and it holds the case's latest run. It is cluster-scoped, and Verdicts select it by its labels.
type Assessment struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec is the case, which never changes
	// +required
	Spec AssessmentSpec `json:"spec"`

	// status defines the observed state of Assessment
	// +optional
	Status AssessmentStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// AssessmentList contains a list of Assessment
type AssessmentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Assessment `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Assessment{}, &AssessmentList{})
		return nil
	})
}
