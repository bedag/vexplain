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

package v1beta1

// This file holds the condition types and reasons that every kind of the config group shares,
// the annotations that the operator reads, and the types that several kinds may use. A kind that
// needs a reason of its own adds it here, so the vocabulary stays in one place.

// AnnotationRunNow asks the operator to run a Collector's schedules now, as Flux's
// reconcile.fluxcd.io/requestedAt asks Flux to reconcile. Any new value fires each schedule of the
// Collector once, as soon as the Collector is Ready, and status.lastHandledRunNow then records the
// value. An empty value asks for nothing.
const AnnotationRunNow = "vexplain.bedag.ch/run-now"

// LabelMCPHeaders, with the value "true", marks a Secret of the namespace of vexplain-mcp whose value an MCPServer may
// send as a header. A Secret without it is never read for a header.
const LabelMCPHeaders = "vexplain.bedag.ch/mcp-headers"

// Instructions hold text for the agent: inline, or from a ConfigMap in the operator's namespace. At most one is set.
// +kubebuilder:validation:XValidation:rule="!(has(self.inline) && has(self.configMapKeyRef))",message="instructions are inline or from a ConfigMap, not both"
type Instructions struct {
	// inline is the text itself.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=16384
	Inline *string `json:"inline,omitempty"`
	// configMapKeyRef names the ConfigMap in the operator's namespace, and the key of its data, that hold the text. A
	// ConfigMap that is missing, or holds no text under the key, is never replaced by other text.
	// +optional
	ConfigMapKeyRef *ConfigMapKeyRef `json:"configMapKeyRef,omitempty"`
}

// SecretKeyRef points to one key of a Secret in the namespace of vexplain-agent for a ModelConfig, and of
// vexplain-mcp for an MCPServer. The config kinds are cluster-scoped, so the namespace is not part of the reference.
type SecretKeyRef struct {
	// name is the name of the Secret.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name,omitempty"`
	// key is the key of the Secret's data that holds the value.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[-._a-zA-Z0-9]+$`
	Key string `json:"key,omitempty"`
}

// Condition types.
const (
	// ConditionReady says whether the operator has accepted the object and can use it.
	ConditionReady = "Ready"
	// ConditionReconciling is True while the operator works towards the object's current generation,
	// retries something that may pass, or waits on something that passes, such as a rollout. It is
	// present only while True, and then gives the reason and message of Ready, which is False or
	// Unknown. kstatus reads it as in progress.
	ConditionReconciling = "Reconciling"
	// ConditionStalled is True while the operator can't go on without a change of the object, or of
	// something that it names. It is present only while True, and then gives the reason and message of
	// Ready, which is False. kstatus reads it as failed.
	ConditionStalled = "Stalled"
	// ConditionConflicted says whether a type that a Collector declares is declared by a Collector of another name
	// too, as a Gateway API listener has a condition besides Ready for it. It isn't a Ready condition's reason: a
	// Collector that conflicts is still Ready.
	ConditionConflicted = "Conflicted"
)

// Reasons of the Ready condition. The set is open: more reasons may follow, so code that reads
// them must not assume it knows them all.
const (
	// ReasonValid means the object passed validation. Ready is True.
	ReasonValid = "Valid"
	// ReasonInvalid means the object holds a value the operator cannot use, for example a label
	// selector with a malformed expression. Ready is False, and the message names the field.
	ReasonInvalid = "Invalid"
	// ReasonUnknownValue means a field holds a value of an open enum that this version of the
	// operator does not know. Ready is False. The operator reports it and never panics.
	ReasonUnknownValue = "UnknownValue"
	// ReasonRuleNotFound means a playbook names a Rule that does not exist. Ready is False.
	ReasonRuleNotFound = "RuleNotFound"
	// ReasonRuleInvalid means a playbook names a Rule that doesn't compile or bind in it: a Rule that is not Ready, or a
	// Ready one that fails with the playbook's types, findings line or kinds, which a Rule on its own doesn't know. Ready
	// is False.
	ReasonRuleInvalid = "RuleInvalid"
	// ReasonKindNotFound means a playbook names a kind that the platform's API does not serve. Ready is False.
	ReasonKindNotFound = "KindNotFound"
	// ReasonFindingsNotProduced means no installed collector produces the type of a playbook's findings. Ready is
	// False.
	ReasonFindingsNotProduced = "FindingsNotProduced"
	// ReasonCatalogLoading means the engine hasn't loaded the hub's evidence yet, so it can't tell yet which types the
	// collectors produce, and a playbook that the operator hasn't checked before waits. Ready is Unknown.
	ReasonCatalogLoading = "CatalogLoading"
	// ReasonClustersLoading means the hub hasn't read yet what the cluster of a Spoke serves, as since its start, so it
	// can't tell yet whether a kind that a playbook names exists, and a playbook that the operator hasn't checked before
	// waits. Ready is Unknown, and the message names the clusters.
	ReasonClustersLoading = "ClustersLoading"
	// ReasonHealthy means the collector answers its standard gRPC health check with SERVING, and
	// nothing keeps it from being used. Ready is True.
	ReasonHealthy = "Healthy"
	// ReasonCollectorFailing means the collector can't be reached past the grace after the
	// operator's start, or after the operator issued the collector's certificate: a call of it
	// fails, as its health check does when it answers anything but SERVING, its Deployment has no
	// available replica after its rollout, its rollout exceeded its progress deadline, or an error
	// keeps the operator from checking it. Ready is False, and the message holds the error.
	ReasonCollectorFailing = "CollectorFailing"
	// ReasonWrongRole means the collector's package doesn't declare the role that the Collector's spec.role names, so
	// the manager of that role can't run it. Ready is False, and the message names the roles that the package declares.
	ReasonWrongRole = "WrongRole"
	// ReasonNoData means a check of the collector failed within the grace after the operator's
	// start, or after the operator issued the collector's certificate, which the collector may not
	// have loaded yet, so its health is not known. Ready is Unknown, and the collector is still
	// used.
	ReasonNoData = "NoData"
	// ReasonAvailable means the last probe of a model endpoint succeeded. Ready is True.
	ReasonAvailable = "Available"
	// ReasonSecretNotFound means the Secret with the API key can't be used: it doesn't exist in
	// the namespace of vexplain-agent, it doesn't carry the label vexplain.bedag.ch/llm-api-key: "true",
	// or it holds no value under the key. Ready is False, and no probe runs. The message names
	// the Secret, and never a value.
	ReasonSecretNotFound = "SecretNotFound"
	// ReasonUnauthorized means the endpoint rejected the API key. Ready is False.
	ReasonUnauthorized = "Unauthorized"
	// ReasonModelNotFound means the endpoint does not serve the model. Ready is False.
	ReasonModelNotFound = "ModelNotFound"
	// ReasonEndpointUnreachable means no usable answer came from the endpoint: a network error, a
	// timeout, a server error, or an answer outside the API. Ready is False, and the message says
	// which.
	ReasonEndpointUnreachable = "EndpointUnreachable"
	// ReasonToolNotOffered means an MCP server answers, and lacks a tool that its MCPServer allows. Ready is False,
	// and the message names the tools.
	ReasonToolNotOffered = "ToolNotOffered"
	// ReasonHeaderSecretNotLabelled means the Secret of a header that an MCPServer sends can't be used: it doesn't
	// exist in the namespace of vexplain-mcp, it doesn't carry the label vexplain.bedag.ch/mcp-headers: "true", or it
	// holds no value under the key. Ready is False, and the server is asked nothing. The message names the Secret,
	// and never a value.
	ReasonHeaderSecretNotLabelled = "HeaderSecretNotLabelled"
)

// Reasons that the Ready condition of a Collector takes while the operator deploys its package and
// checks what the collector answers. They are open too: more reasons may follow.
const (
	// ReasonProgressing means the Deployment of the collector is rolling out: the Deployment
	// controller hasn't seen its spec yet, a replica of the spec is missing or still starting, or
	// an older one is left. The collector that answers may be an older one, or none yet, so the
	// operator asks it nothing. Ready is Unknown, and the collector is still used.
	ReasonProgressing = "Progressing"
	// ReasonPackageInvalid means the collector's answer to GetInfo or GetCapabilities is malformed:
	// it names no collector or version, declares a type of evidence outside the pattern or without a
	// schema, or holds more than status.capabilities can. Ready is False, and the message says what.
	ReasonPackageInvalid = "PackageInvalid"
	// ReasonUnsupportedAPIVersion means the collector speaks no version of the collector API that this version of the
	// operator knows. Ready is False, and the collector gets no requests.
	ReasonUnsupportedAPIVersion = "UnsupportedAPIVersion"
	// ReasonSettingsInvalid means spec.settings fail the check against the settings schema that the
	// collector declares, or the collector's own check. Ready is False, and the message gives the
	// first problems.
	ReasonSettingsInvalid = "SettingsInvalid"
	// ReasonTriggersInvalid means spec.triggers names a trigger that the collector doesn't declare, or
	// a schedule's cron expression, the one that spec.triggers sets or else the one that the collector
	// declares, isn't one that the operator runs: five fields, in UTC, without a time zone. Ready is
	// False, and the message names the trigger or the schedule.
	ReasonTriggersInvalid = "TriggersInvalid"
	// ReasonProducesInvalid means spec.produces overrides the maxAge of a type that the collector doesn't
	// declare as produced, or that no operation of the collector returns, or makes it longer than the
	// collector declares it. Ready is False, and the message names the types.
	ReasonProducesInvalid = "ProducesInvalid"
	// ReasonMissingPermissions means the service account of the collector lacks permissions that the
	// collector declares that it needs. Ready is False, and the message lists them. In the Check
	// mode, an admin binds the roles that grant them. In the Grant mode, the operator granted them,
	// and something besides RBAC refuses them, such as another authorizer.
	ReasonMissingPermissions = "MissingPermissions"
	// ReasonPermissionsNotAllowed means the operator, in the Grant mode, may not grant permissions
	// that the collector declares: the ceilings don't cover them, the deny list refuses them, or the
	// API server refuses the grant. Ready is False, the message names the rules and the guard that
	// refuses each, or gives the API server's message, and the operator takes back what it granted
	// the collector, until every rule is allowed again.
	ReasonPermissionsNotAllowed = "PermissionsNotAllowed"
	// ReasonRuntimeConfigInvalid means what the collector's CollectorRuntimeConfig shapes can't be
	// written: a template doesn't decode as the object that it shapes, the CollectorRuntimeConfig
	// that the Collector names doesn't exist, or the API server refuses the service account or the
	// Deployment that it shapes, as invalid, as a bad request or as forbidden, such as by an
	// admission webhook or a quota. Ready is False, the message says why, and what runs stays as it
	// was.
	ReasonRuntimeConfigInvalid = "RuntimeConfigInvalid"
	// ReasonTypeConflict means a type that the collector declares is declared by a Collector of another name too. The
	// Conflicted condition is True.
	ReasonTypeConflict = "TypeConflict"
	// ReasonNoConflict means no type that the collector declares is declared by a Collector of another name. The
	// Conflicted condition is False.
	ReasonNoConflict = "NoConflict"
)

// Reasons that the Ready condition of an AgentProfile takes when a case can't run with it. Its message names the
// ConfigMap or the ModelConfig at fault. The set is open too.
const (
	// ReasonInstructionsMissing means the ConfigMap of the instructions doesn't exist in the operator's namespace, or
	// holds no text under the key. Ready is False, and the operator never falls back to the embedded text.
	ReasonInstructionsMissing = "InstructionsMissing"
	// ReasonModelConfigMissing means the ModelConfig that the profile's runner names doesn't exist. Ready is False.
	ReasonModelConfigMissing = "ModelConfigMissing"
	// ReasonContextWindowUnknown means the ModelConfig that the profile's runner names states no contextWindowTokens,
	// which vexplain's runner compacts at and stops at. Ready is False.
	ReasonContextWindowUnknown = "ContextWindowUnknown"
)

// ConfigMapKeyRef points to one key of a ConfigMap in the operator's namespace. The config kinds are
// cluster-scoped, so the namespace is not part of the reference: it is always the operator's.
type ConfigMapKeyRef struct {
	// name is the name of the ConfigMap.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name,omitempty"`
	// key is the key of the ConfigMap's data that holds the text.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[-._a-zA-Z0-9]+$`
	Key string `json:"key,omitempty"`
}

// ServiceAccountReference names a ServiceAccount.
type ServiceAccountReference struct {
	// namespace is the namespace of the ServiceAccount.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Namespace string `json:"namespace,omitempty"`
	// name is the name of the ServiceAccount.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name,omitempty"`
}
