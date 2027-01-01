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

// Package profile resolves an AgentProfile into what a case runs with: its limits with their defaults, its
// instructions, its runner, its MCP servers and, for vexplain's runner, its model.
package profile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/prompt"
)

// DefaultName is the name of the profile that the operator creates at start, and of the ModelConfig that it uses.
const DefaultName = "default"

// The defaults of the limits. They must equal the defaults of spec.limits in the CRD schema, which the API server
// applies; these serve an object that it didn't default, such as one of a fake client.
const (
	defaultMaxConcurrentCases       = 2
	defaultMaxSteps                 = 15
	defaultMaxTokens                = 300000
	defaultTimeoutSeconds           = 900
	defaultToolTimeoutSeconds       = 120
	defaultReservedTokens           = 4000
	defaultToolResultMaxTokens      = 4000
	defaultCaseFileMaxTokens        = 16000
	defaultCompactionTriggerPercent = 60
	defaultKeepRecentToolResults    = 3
)

// Limits are a profile's limits, with the defaults of the absent ones filled in. Their units are those of the
// AgentProfile's fields.
type Limits struct {
	MaxConcurrentCases       int
	MaxSteps                 int
	MaxTokens                int
	TimeoutSeconds           int
	ToolTimeoutSeconds       int
	ReservedTokens           int
	ToolResultMaxTokens      int
	CaseFileMaxTokens        int
	CompactionTriggerPercent int
	KeepRecentToolResults    int
}

// Effective is what a case runs with.
type Effective struct {
	// Name is the name of the AgentProfile.
	Name string
	// Limits are the profile's limits, with their defaults.
	Limits Limits
	// Instructions is the text of the profile's instructions, or of the embedded ones when it sets none,
	// InstructionsSHA256 its SHA-256 in hex, and InstructionsResourceVersion the resourceVersion of the ConfigMap that
	// held it, empty otherwise. A case records them.
	Instructions                string
	InstructionsSHA256          string
	InstructionsResourceVersion string
	// Runner says who investigates the case.
	Runner configv1alpha1.AgentRunner
	// MCPServers are the MCPServers whose tools the agent may use, besides vexplain's own.
	MCPServers []configv1alpha1.AgentMCPServer
	// Model is the ModelConfig that a Builtin runner names, and empty for any other runner. Whether its endpoint
	// answers is its own Ready condition, which the caller checks: a profile doesn't hold it.
	Model configv1alpha1.ModelConfig
}

// Problem is why a case can't run with a profile: the reason and the message of the profile's Ready condition.
type Problem struct {
	Reason  string
	Message string
}

func (p *Problem) Error() string { return p.Message }

// Resolve returns what a case runs with under the AgentProfile named name. It returns an error when the profile isn't
// Ready for its current generation, and when Load does, so that a case never runs on a profile that the operator
// hasn't accepted. namespace is the operator's, where the ConfigMap of the instructions must be.
func Resolve(ctx context.Context, c client.Reader, namespace, name string) (Effective, error) {
	var p configv1alpha1.AgentProfile
	if err := c.Get(ctx, client.ObjectKey{Name: name}, &p); err != nil {
		return Effective{}, fmt.Errorf("read the AgentProfile %q: %w", name, err)
	}
	ready := meta.FindStatusCondition(p.Status.Conditions, configv1beta1.ConditionReady)
	if ready == nil || ready.Status != metav1.ConditionTrue || ready.ObservedGeneration != p.Generation {
		return Effective{}, fmt.Errorf("the AgentProfile %q is not Ready", name)
	}
	return Load(ctx, c, namespace, &p)
}

// Load resolves p, whatever its status says, and checks that a case can run with it. A *Problem error says why one
// can't, with the reason of the profile's Ready condition. Other errors are failures to read, which say nothing about
// the profile. With an error it returns nothing that a case could run with: no text stands in for instructions that
// are missing.
func Load(ctx context.Context, c client.Reader, namespace string, p *configv1alpha1.AgentProfile) (Effective, error) {
	text, resourceVersion, err := InstructionsOf(ctx, c, namespace, p.Spec.Instructions)
	if err != nil {
		return Effective{}, err
	}
	var model configv1alpha1.ModelConfig
	switch runner := p.Spec.Runner; runner.Type {
	case configv1alpha1.RunnerBuiltin:
		if runner.Builtin == nil {
			// The CRD's rule requires it with the type Builtin. An object that skipped the schema can lack it.
			return Effective{}, &Problem{Reason: configv1beta1.ReasonInvalid, Message: "spec.runner.builtin is not set"}
		}
		if model, err = modelOf(ctx, c, runner.Builtin.ModelRef.Name); err != nil {
			return Effective{}, err
		}
	case configv1alpha1.RunnerExternal:
		// A foreign agent brings its own model, and whether it answers shows in its cases.
		if runner.External == nil {
			return Effective{}, &Problem{Reason: configv1beta1.ReasonInvalid, Message: "spec.runner.external is not set"}
		}
	case configv1alpha1.RunnerInteractive:
		// People's own agents bring their models.
	default:
		// The CRD's enum stops it at admission: one gets here when a newer CRD admitted a type that this older
		// operator doesn't know.
		return Effective{}, &Problem{Reason: configv1beta1.ReasonUnknownValue,
			Message: fmt.Sprintf("spec.runner.type: %q is not a type that this version of the operator knows", runner.Type)}
	}
	sum := sha256.Sum256([]byte(text))
	return Effective{
		Name:                        p.Name,
		Limits:                      LimitsOf(p.Spec.Limits),
		Instructions:                text,
		InstructionsSHA256:          hex.EncodeToString(sum[:]),
		InstructionsResourceVersion: resourceVersion,
		Runner:                      p.Spec.Runner,
		MCPServers:                  p.Spec.MCPServers,
		Model:                       model,
	}, nil
}

// modelOf returns the ModelConfig named name, which must state its context window: vexplain's runner compacts a case's
// context at a share of it, and stops at it.
func modelOf(ctx context.Context, c client.Reader, name string) (configv1alpha1.ModelConfig, error) {
	var model configv1alpha1.ModelConfig
	if err := c.Get(ctx, client.ObjectKey{Name: name}, &model); err != nil {
		if apierrors.IsNotFound(err) {
			return model, &Problem{Reason: configv1beta1.ReasonModelConfigMissing,
				Message: fmt.Sprintf("the ModelConfig %q does not exist", name)}
		}
		return model, fmt.Errorf("read the ModelConfig %q: %w", name, err)
	}
	if model.Spec.ContextWindowTokens == nil {
		return model, &Problem{Reason: configv1beta1.ReasonContextWindowUnknown,
			Message: fmt.Sprintf("the ModelConfig %q states no contextWindowTokens, which the runner compacts at and "+
				"stops at", name)}
	}
	return model, nil
}

// LimitsOf returns l with the defaults of its absent fields.
func LimitsOf(l *configv1alpha1.AgentLimits) Limits {
	if l == nil {
		l = &configv1alpha1.AgentLimits{}
	}
	compaction := l.Compaction
	if compaction == nil {
		compaction = &configv1alpha1.AgentCompaction{}
	}
	return Limits{
		MaxConcurrentCases:       int(ptr.Deref(l.MaxConcurrentCases, defaultMaxConcurrentCases)),
		MaxSteps:                 int(ptr.Deref(l.MaxSteps, defaultMaxSteps)),
		MaxTokens:                int(ptr.Deref(l.MaxTokens, defaultMaxTokens)),
		TimeoutSeconds:           int(ptr.Deref(l.TimeoutSeconds, defaultTimeoutSeconds)),
		ToolTimeoutSeconds:       int(ptr.Deref(l.ToolTimeoutSeconds, defaultToolTimeoutSeconds)),
		ReservedTokens:           int(ptr.Deref(l.ReservedTokens, defaultReservedTokens)),
		ToolResultMaxTokens:      int(ptr.Deref(l.ToolResultMaxTokens, defaultToolResultMaxTokens)),
		CaseFileMaxTokens:        int(ptr.Deref(l.CaseFileMaxTokens, defaultCaseFileMaxTokens)),
		CompactionTriggerPercent: int(ptr.Deref(compaction.TriggerPercent, defaultCompactionTriggerPercent)),
		KeepRecentToolResults:    int(ptr.Deref(compaction.KeepRecentToolResults, defaultKeepRecentToolResults)),
	}
}

// InstructionsOf returns the text of in, and the resourceVersion of the ConfigMap that holds it, empty for any other
// text. Absent instructions, or ones that set neither member, are the embedded text. The ConfigMap is read from
// namespace alone, so a cluster-scoped profile never reaches into another namespace.
func InstructionsOf(ctx context.Context, c client.Reader, namespace string, in *configv1beta1.Instructions) (
	text, resourceVersion string, err error) {
	switch {
	case in == nil || (in.Inline == nil && in.ConfigMapKeyRef == nil):
		return prompt.Guidance(), "", nil
	case in.Inline != nil:
		// The CRD's rule refuses both at once, and its minimum length an empty text.
		return *in.Inline, "", nil
	}
	ref := in.ConfigMapKeyRef
	key := client.ObjectKey{Namespace: namespace, Name: ref.Name}
	var configMap corev1.ConfigMap
	if err := c.Get(ctx, key, &configMap); err != nil {
		if apierrors.IsNotFound(err) {
			return "", "", &Problem{Reason: configv1beta1.ReasonInstructionsMissing,
				Message: fmt.Sprintf("the ConfigMap %s of the instructions does not exist", key)}
		}
		return "", "", fmt.Errorf("read the ConfigMap %s of the instructions: %w", key, err)
	}
	text = configMap.Data[ref.Key]
	if strings.TrimSpace(text) == "" {
		return "", "", &Problem{Reason: configv1beta1.ReasonInstructionsMissing,
			Message: fmt.Sprintf("the ConfigMap %s of the instructions holds no text under the key %q", key, ref.Key)}
	}
	return text, configMap.ResourceVersion, nil
}
