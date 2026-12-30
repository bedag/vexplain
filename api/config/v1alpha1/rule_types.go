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

// RuleOutcome is what a rule says about the finding it judges, in the words of OpenReports' result.
// +kubebuilder:validation:Enum=Pass;Fail;Skip;Warn
type RuleOutcome string

const (
	// RuleOutcomePass settles the finding as passed.
	RuleOutcomePass RuleOutcome = "Pass"
	// RuleOutcomeFail settles the finding as failed.
	RuleOutcomeFail RuleOutcome = "Fail"
	// RuleOutcomeSkip settles the finding as not applicable.
	RuleOutcomeSkip RuleOutcome = "Skip"
	// RuleOutcomeWarn makes the rule a guard: it holds the finding open for the triage plane, ahead of
	// the rules that would settle it.
	RuleOutcomeWarn RuleOutcome = "Warn"
)

// RuleUrgency is how soon somebody has to act on a finding: one of the steps of SSVC's set ssvc:DSOI:1.0.0, for
// whoever applies patches. SSVC says what each asks for, at
// https://certcc.github.io/SSVC/howto/deployer_tree/#deployer-decision-outcomes.
// Open enum; more values may follow.
type RuleUrgency string

const (
	// RuleUrgencyImmediate asks to act now, ahead of other work.
	RuleUrgencyImmediate RuleUrgency = "Immediate"
	// RuleUrgencyOutOfCycle asks to act sooner than usual, without waiting for the next regular update.
	RuleUrgencyOutOfCycle RuleUrgency = "OutOfCycle"
	// RuleUrgencyScheduled asks to act with the next regular update.
	RuleUrgencyScheduled RuleUrgency = "Scheduled"
	// RuleUrgencyDefer asks for nothing for now.
	RuleUrgencyDefer RuleUrgency = "Defer"
)

// RuleInput is evidence that a rule needs. The CEL reads it by its name, as its record's data, and
// meta.<name> holds the record's envelope.
// +kubebuilder:validation:XValidation:rule="!(has(self.key) && has(self.keys))",message="an input takes key or keys, not both"
type RuleInput struct {
	// name is what the CEL calls the input. It is a CEL identifier, and not one that the CEL already
	// sees: finding, meta or variables.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z][a-zA-Z0-9]{0,62}$`
	// +kubebuilder:validation:XValidation:rule="!(self in ['finding', 'meta', 'variables'])",message="an input can't take the names finding, meta or variables"
	Name string `json:"name,omitempty"`
	// type is the type of the evidence, named in reverse-DNS with a version, such as
	// ch.bedag.vexplain.scanner.image-contents.v1alpha1.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9-]+(\.[a-z0-9-]+)+\.v[0-9]+((alpha|beta)[0-9]+)?$`
	Type string `json:"type,omitempty"`
	// key is CEL that gives the key of the one record to read. It reads the finding, when the playbook has a findings
	// line, and the inputs bound before this one.
	// Without key and keys, the record follows from the subject kind of the type.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4096
	Key *string `json:"key,omitempty"`
	// keys is CEL that gives the list of keys of the records to read. It reads the finding, when the playbook has a
	// findings line, and the inputs bound before this one.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4096
	Keys *string `json:"keys,omitempty"`
}

// RuleVariable is a named CEL expression that the rule's other expressions read as variables.<name>.
type RuleVariable struct {
	// name is what the CEL calls the variable.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z][a-zA-Z0-9]{0,62}$`
	Name string `json:"name,omitempty"`
	// expression is the CEL that gives the variable's value.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4096
	Expression string `json:"expression,omitempty"`
}

// RuleProperty adds one key to the result of the rule. The core checks no value.
type RuleProperty struct {
	// key is the name of the property.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`
	Key string `json:"key,omitempty"`
	// valueExpression is the CEL that gives the property's value, a string.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4096
	ValueExpression string `json:"valueExpression,omitempty"`
}

// RuleSpec answers one question about evidence, in CEL in the style of a ValidatingAdmissionPolicy: a
// condition, an outcome expression, a message expression, a properties expression and an urgency expression.
//
// The CEL sees each input by its name, meta.<input> for the record's envelope, finding, variables.<name>
// and the standard CEL and Kubernetes libraries, and nothing else.
//
// +kubebuilder:validation:XValidation:rule="!has(self.outcomeExpression) || has(self.messageExpression)",message="a rule with an outcomeExpression needs a messageExpression"
type RuleSpec struct {
	// description says what the rule decides.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Description *string `json:"description,omitempty"`
	// inputs are the evidence that the rule needs.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=8
	Inputs []RuleInput `json:"inputs,omitempty"`
	// variables are named expressions that the other expressions of the rule read.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	Variables []RuleVariable `json:"variables,omitempty"`
	// condition is CEL that gives true when the rule applies.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4096
	Condition string `json:"condition,omitempty"`
	// outcome is replaced by outcomeExpression. A rule that sets it doesn't compile, and its playbooks turn not
	// Ready. The promise of a beta version leaves it out, and it goes with the next one.
	//
	// Deprecated: use outcomeExpression.
	// +optional
	Outcome *RuleOutcome `json:"outcome,omitempty"`
	// outcomeExpression is CEL that gives what the rule concludes when its condition holds: Pass, Fail, Skip, Warn
	// or '', a note for that finding alone. A rule without one is a note: it settles nothing and only adds
	// properties and an urgency. Any other value fails the rule.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4096
	OutcomeExpression *string `json:"outcomeExpression,omitempty"`
	// messageExpression is CEL that gives the message of the result. A rule with an outcomeExpression needs it.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4096
	MessageExpression *string `json:"messageExpression,omitempty"`
	// properties is replaced by propertiesExpression. A rule that sets it doesn't compile, and its playbooks turn not
	// Ready. The promise of a beta version leaves it out, and it goes with the next one.
	//
	// Deprecated: use propertiesExpression.
	// +optional
	// +listType=map
	// +listMapKey=key
	// +kubebuilder:validation:MaxItems=16
	Properties []RuleProperty `json:"properties,omitempty"`
	// propertiesExpression is CEL that gives a map of strings to strings, at most 32 entries, which the result
	// carries as its properties. A key is 1 to 63 characters of letters, digits, '-', '_' and '.', starting and
	// ending with a letter or digit. A key or a value that isn't a string, or a key that breaks this, fails the rule.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4096
	PropertiesExpression *string `json:"propertiesExpression,omitempty"`
	// urgencyExpression is CEL that gives how soon somebody has to act on the finding: Immediate, OutOfCycle,
	// Scheduled or Defer, or '' when the rule can't say. Any other value fails the rule. The first rule that gives
	// one decides. A result needs action when its urgency is Immediate or OutOfCycle and it is neither a pass nor a
	// skip. The steps are SSVC's set ssvc:DSOI:1.0.0:
	// https://certcc.github.io/SSVC/howto/deployer_tree/#deployer-decision-outcomes
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=4096
	UrgencyExpression *string `json:"urgencyExpression,omitempty"`
}

// RuleStatus is what the operator found when it checked the rule.
type RuleStatus struct {
	// conditions represent the current state of the Rule.
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// observedGeneration is the generation of the Rule that the operator last acted on.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration *int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories=vexplain
// +kubebuilder:printcolumn:name="Outcome",type=string,JSONPath=`.spec.outcomeExpression`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 63 && self.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')",message="a Rule is named with a DNS-1123 label, which is at most 63 characters and has no dots"

// Rule is a reusable question about evidence, in CEL. Playbooks name rules, so one rule can serve
// several playbooks. It is cluster-scoped, and named with a DNS-1123 label, because a playbook
// names the rules that it runs.
type Rule struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the question that the rule answers
	// +required
	Spec RuleSpec `json:"spec"`

	// status defines the observed state of Rule
	// +optional
	Status RuleStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// RuleList contains a list of Rule
type RuleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Rule `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Rule{}, &RuleList{})
		return nil
	})
}
