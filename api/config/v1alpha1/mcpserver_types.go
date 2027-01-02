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

	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
)

// HeaderValueSource says where a header's value comes from. It names a source, and more kinds of source may follow, as
// in a container's env.
// +kubebuilder:validation:MinProperties=1
type HeaderValueSource struct {
	// secretKeyRef names the Secret in the namespace of vexplain-mcp, and the key of its data, that hold the value. The
	// Secret must carry the label vexplain.bedag.ch/mcp-headers: "true".
	// +optional
	SecretKeyRef *configv1beta1.SecretKeyRef `json:"secretKeyRef,omitempty"`
}

// HeaderFrom is a header that every request to the MCP server carries.
type HeaderFrom struct {
	// name is the name of the header, such as Authorization.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][-A-Za-z0-9]*$`
	Name string `json:"name,omitempty"`
	// valueFrom says where the header's value comes from.
	// +required
	ValueFrom HeaderValueSource `json:"valueFrom,omitzero"`
}

// AddressArgument names an argument of a tool that holds an address, which vexplain-mcp checks before it calls the
// tool.
type AddressArgument struct {
	// tool is the name of the tool, one of the MCPServer's toolNames.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_.-]+$`
	Tool string `json:"tool,omitempty"`
	// argument is the name of the argument.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Argument string `json:"argument,omitempty"`
}

// MCPServerSpec registers a tool server that the agent may use through vexplain-mcp.
// +kubebuilder:validation:XValidation:rule="!has(self.addressArguments) || self.addressArguments.all(a, a.tool in self.toolNames)",message="an address argument names a tool of toolNames"
type MCPServerSpec struct {
	// description says what the server's tools do, for the people who read the MCPServer.
	// +optional
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Description *string `json:"description,omitempty"`
	// url is the server's endpoint, which speaks MCP over streamable HTTP. HTTPS only, and redirects are refused. It
	// holds no query and no user: a credential belongs in headersFrom, whose values come from Secrets and show nowhere.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^https://`
	// +kubebuilder:validation:XValidation:rule="!self.contains('?') && !self.contains('@')",message="the URL holds no ? and no @: credentials belong in headersFrom, whose values come from Secrets"
	URL string `json:"url,omitempty"`
	// timeoutSeconds bounds each request to the server, in seconds. It defaults to 30.
	// +optional
	// +kubebuilder:default=30
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=300
	TimeoutSeconds *int32 `json:"timeoutSeconds,omitempty"`
	// headersFrom are the headers that every request to the server carries, each named once. Their values come from
	// Secrets, and never show in an output, an error, the ledger or a status.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=8
	HeadersFrom []HeaderFrom `json:"headersFrom,omitempty"`
	// caBundle holds the PEM certificates that the server's certificate is checked against, and then they alone.
	// Without it, the system's roots and vexplain's own authority check it. It holds at most 65536 bytes, which base64
	// writes in 87384 characters.
	// +optional
	// +kubebuilder:validation:MaxLength=87384
	CABundle []byte `json:"caBundle,omitempty"`
	// toolNames are the tools of the server that the agent may use: the ceiling, which a profile may narrow and never
	// widen.
	// +required
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=128
	// +kubebuilder:validation:items:Pattern=`^[A-Za-z0-9_.-]+$`
	ToolNames []string `json:"toolNames,omitempty"`
	// addressArguments name the arguments of the tools that hold an address.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=16
	AddressArguments []AddressArgument `json:"addressArguments,omitempty"`
}

// MCPServerTool is a tool that the server offers.
type MCPServerTool struct {
	// name is the name of the tool.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=128
	Name string `json:"name,omitempty"`
	// description is the start of the tool's description, cut at 256 characters.
	// +optional
	// +kubebuilder:validation:MaxLength=256
	Description *string `json:"description,omitempty"`
}

// MCPServerStatus is what the operator found when it listed the server's tools.
type MCPServerStatus struct {
	// conditions represent the current state of the MCPServer.
	// +optional
	// +listType=map
	// +listMapKey=type
	// +kubebuilder:validation:MaxItems=8
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// observedGeneration is the generation of the MCPServer that the operator last acted on.
	// +optional
	// +kubebuilder:validation:Minimum=0
	ObservedGeneration *int64 `json:"observedGeneration,omitempty"`
	// tools are the tools that the server offers.
	// +optional
	// +listType=map
	// +listMapKey=name
	// +kubebuilder:validation:MaxItems=128
	Tools []MCPServerTool `json:"tools,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,categories=vexplain
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 63 && self.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$')",message="an MCPServer is named with a DNS-1123 label, which is at most 63 characters and has no dots, since the agent sees its tools as <name>__<tool>"
// +kubebuilder:printcolumn:name="URL",type=string,JSONPath=`.spec.url`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// MCPServer registers a tool server that the agent may use through vexplain-mcp. Registering it is the admin's decision
// that its tools' results may support a proposal. It is cluster-scoped and lives on the hub.
type MCPServer struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the server and the tools that the agent may use
	// +required
	Spec MCPServerSpec `json:"spec"`

	// status defines the observed state of MCPServer
	// +optional
	Status MCPServerStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// MCPServerList contains a list of MCPServer
type MCPServerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []MCPServer `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &MCPServer{}, &MCPServerList{})
		return nil
	})
}
