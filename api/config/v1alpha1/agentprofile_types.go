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

// ModelConfigReference names a ModelConfig.
type ModelConfigReference struct {
	// name is the name of the ModelConfig.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name,omitempty"`
}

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

// RunnerType says who runs the agent. Open enum; more values may follow.
// +kubebuilder:validation:Enum=Builtin;External;Interactive
type RunnerType string

const (
	// RunnerBuiltin is vexplain's own runner, which drives a model that a ModelConfig names.
	RunnerBuiltin RunnerType = "Builtin"
	// RunnerExternal is an agent that another system hosts, and that vexplain reaches over A2A.
	RunnerExternal RunnerType = "External"
	// RunnerInteractive is a site without a model: its analysts' own agents take the cases and assess them.
	RunnerInteractive RunnerType = "Interactive"
)

// AgentRunner says who investigates a case. It sets the member that its type names, and no other.
// +kubebuilder:validation:XValidation:rule="has(self.builtin) == (self.type == 'Builtin') && has(self.external) == (self.type == 'External')",message="the runner sets the member that its type names, and no other: Interactive sets none"
type AgentRunner struct {
	// type is who runs the agent: Builtin, vexplain's runner, External, an agent that vexplain reaches over A2A, or
	// Interactive, the analysts' own agents, which take cases through vexplain-mcp. More values may follow.
	// +required
	Type RunnerType `json:"type,omitempty"`
	// builtin configures vexplain's runner. It is set exactly when type is Builtin.
	// +optional
	Builtin *BuiltinRunner `json:"builtin,omitempty"`
	// external names the agent that runs the cases. It is set exactly when type is External.
	// +optional
	External *ExternalRunner `json:"external,omitempty"`
}

// BuiltinRunner configures vexplain's runner.
type BuiltinRunner struct {
	// modelRef names the ModelConfig of the model that the runner drives.
	// +required
	ModelRef ModelConfigReference `json:"modelRef,omitzero"`
}

// ExternalRunner names an agent that vexplain hands cases to over A2A, and the identity that the agent calls
// vexplain-mcp with.
type ExternalRunner struct {
	// url is the agent's A2A endpoint. HTTPS only.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^https://`
	URL string `json:"url,omitempty"`
	// audience is the audience of the ServiceAccount token that vexplain sends the agent.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Audience string `json:"audience,omitempty"`
	// serviceAccountRef names the ServiceAccount that the agent calls vexplain-mcp with, the only one that may work on
	// the profile's cases.
	// +required
	ServiceAccountRef ServiceAccountReference `json:"serviceAccountRef,omitzero"`
	// caBundle holds the PEM certificates that the agent's certificate is checked against. Without it, the system's
	// roots check it. It holds at most 65536 bytes, which base64 writes in 87384 characters.
	// +optional
	// +kubebuilder:validation:MaxLength=87384
	CABundle []byte `json:"caBundle,omitempty"`
}

// AgentMCPServer lets the agent use tools of one MCPServer.
type AgentMCPServer struct {
	// name is the name of the MCPServer.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name,omitempty"`
	// toolNames narrow the MCPServer's toolNames, and never widen them. When it is absent, the agent may use every
	// tool that the MCPServer allows.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=128
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9_.-]+$`
	ToolNames []string `json:"toolNames,omitempty"`
}

// AgentCompaction says when vexplain's runner keeps a case's context small: above triggerPercent of the model's
// context window, it replaces the tool results older than the last keepRecentToolResults, in the request alone, with
// one line that names the entry.
type AgentCompaction struct {
	// triggerPercent is the share of the model's context window, in percent, above which the runner compacts. 0 turns
	// compaction off. It defaults to 60.
	// +optional
	// +kubebuilder:default=60
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=90
	// +kubebuilder:validation:XValidation:rule="self == 0 || self >= 10",message="triggerPercent is 0, or from 10 to 90"
	TriggerPercent *int32 `json:"triggerPercent,omitempty"`
	// keepRecentToolResults is how many of the latest tool results a compaction keeps. It defaults to 3.
	// +optional
	// +kubebuilder:default=3
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10
	KeepRecentToolResults *int32 `json:"keepRecentToolResults,omitempty"`
}

// AgentLimits bound the agent's work. maxConcurrentCases and timeoutSeconds are the hub's, and hold for every runner;
// the others are vexplain's runner's. Tokens are estimated as bytes / 4.
type AgentLimits struct {
	// maxConcurrentCases is the most cases of the profile that run at a time; the others wait. For Interactive it is
	// each person's, not the profile's. It defaults to 2.
	// +optional
	// +kubebuilder:default=2
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=64
	MaxConcurrentCases *int32 `json:"maxConcurrentCases,omitempty"`
	// maxSteps is the most model calls with tools that a case takes. It defaults to 15.
	// +optional
	// +kubebuilder:default=15
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=50
	MaxSteps *int32 `json:"maxSteps,omitempty"`
	// maxTokens is the most tokens that a case spends, prompt and completion of every request together, as the
	// endpoint reports them. It defaults to 300000.
	// +optional
	// +kubebuilder:default=300000
	// +kubebuilder:validation:Minimum=1000
	// +kubebuilder:validation:Maximum=10000000
	MaxTokens *int32 `json:"maxTokens,omitempty"`
	// timeoutSeconds bounds a whole case, in seconds, from its hand-out. It defaults to 900.
	// +optional
	// +kubebuilder:default=900
	// +kubebuilder:validation:Minimum=30
	// +kubebuilder:validation:Maximum=7200
	TimeoutSeconds *int32 `json:"timeoutSeconds,omitempty"`
	// toolTimeoutSeconds bounds each tool call, in seconds. It defaults to 120.
	// +optional
	// +kubebuilder:default=120
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1800
	ToolTimeoutSeconds *int32 `json:"toolTimeoutSeconds,omitempty"`
	// reservedTokens is the budget kept for the one call without tools that asks for the summary of a case that hit a
	// limit. It defaults to 4000.
	// +optional
	// +kubebuilder:default=4000
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=32768
	ReservedTokens *int32 `json:"reservedTokens,omitempty"`
	// toolResultMaxTokens is the most of a tool result that the model sees. The whole result goes into the ledger, and
	// the model reads on through read_evidence. It defaults to 4000.
	// +optional
	// +kubebuilder:default=4000
	// +kubebuilder:validation:Minimum=256
	// +kubebuilder:validation:Maximum=32768
	ToolResultMaxTokens *int32 `json:"toolResultMaxTokens,omitempty"`
	// caseFileMaxTokens is the most of the case file that the first request carries. It defaults to 16000.
	// +optional
	// +kubebuilder:default=16000
	// +kubebuilder:validation:Minimum=1000
	// +kubebuilder:validation:Maximum=131072
	CaseFileMaxTokens *int32 `json:"caseFileMaxTokens,omitempty"`
	// compaction says when vexplain's runner keeps a case's context small. Each field that is absent takes its default.
	// +optional
	// +kubebuilder:default={}
	Compaction *AgentCompaction `json:"compaction,omitempty"`
}

// AgentProfileSpec holds who investigates and within which limits: the runner, the instructions, the MCP servers and
// the limits.
type AgentProfileSpec struct {
	// runner says who investigates a case: vexplain's runner with a model, or an agent that vexplain reaches over A2A.
	// +required
	Runner AgentRunner `json:"runner,omitzero"`
	// instructions follow vexplain's contract and a playbook's instructions in every case of the profile. When it is
	// absent, the agent gets the instructions that vexplain ships.
	// +optional
	Instructions *Instructions `json:"instructions,omitempty"`
	// mcpServers are the MCPServers whose tools the agent may use, each named once, besides vexplain's own tools, which
	// it always has. When it is absent, the agent has vexplain's tools only.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=16
	MCPServers []AgentMCPServer `json:"mcpServers,omitempty"`
	// limits bound the agent's work. Each limit that is absent takes its default.
	// +optional
	// +kubebuilder:default={}
	Limits *AgentLimits `json:"limits,omitempty"`
}

// AgentProfileStatus says whether the profile can be used.
type AgentProfileStatus struct {
	// conditions represent the current state of the AgentProfile.
	// The Ready condition says whether a case can run with the profile. It is True with reason Valid. It is False
	// with reason InstructionsMissing when the ConfigMap of the instructions doesn't exist in the operator's namespace
	// or holds no text under the key, ModelConfigMissing when the ModelConfig that a Builtin runner names doesn't
	// exist, ContextWindowUnknown when that ModelConfig states no contextWindowTokens, Invalid when the runner lacks the
	// member that its type names, and UnknownValue when the runner's type is one that this version of the operator
	// doesn't know. Whether the model's endpoint answers is the ModelConfig's own Ready condition, and whether an
	// External runner answers shows in its cases.
	// Reconciling and Stalled are present only while True, and give the reason and message of Ready, so that kstatus
	// can tell a profile in progress from one that is stuck. Every reason of Ready False comes with Stalled: each needs
	// a change of the profile, of its ModelConfig or of its ConfigMap.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// observedGeneration is the generation of the AgentProfile that the operator last acted on.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration *int64 `json:"observedGeneration,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories=vexplain
// +kubebuilder:printcolumn:name="Runner",type=string,JSONPath=`.spec.runner.type`
// +kubebuilder:printcolumn:name="Model",type=string,JSONPath=`.spec.runner.builtin.modelRef.name`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// AgentProfile says who investigates a playbook's cases and within which limits: the runner, the instructions that
// every case of the profile gets, the MCP servers whose tools the agent may use, and the limits. It is cluster-scoped
// and lives on the hub. The operator creates the profile named default at start when it is missing, and never changes
// one that exists.
type AgentProfile struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines who investigates and within which limits
	// +required
	Spec AgentProfileSpec `json:"spec"`

	// status defines the observed state of AgentProfile
	// +optional
	Status AgentProfileStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// AgentProfileList contains a list of AgentProfile
type AgentProfileList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []AgentProfile `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &AgentProfile{}, &AgentProfileList{})
		return nil
	})
}
