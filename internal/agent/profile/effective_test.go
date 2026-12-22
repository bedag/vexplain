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

package profile_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/agent/prompt"
)

const (
	namespace = "vexplain-system"
	modelName = "model-a"
	// configMapName is the ConfigMap of the instructions of the specs that read one.
	configMapName = "instructions"
	// configMapKey is the key of that ConfigMap that holds the instructions.
	configMapKey = "text"
)

// model is a ModelConfig named modelName with the context window tokens, or none for nil.
func model(tokens *int32) *configv1alpha1.ModelConfig {
	return &configv1alpha1.ModelConfig{
		ObjectMeta: metav1.ObjectMeta{Name: modelName},
		Spec:       configv1alpha1.ModelConfigSpec{ContextWindowTokens: tokens},
	}
}

// builtinRunner is vexplain's runner with the ModelConfig modelName.
func builtinRunner() configv1alpha1.AgentRunner {
	return configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerBuiltin,
		Builtin: &configv1alpha1.BuiltinRunner{ModelRef: configv1alpha1.ModelConfigReference{Name: modelName}}}
}

// ready is a profile named name whose status says it is Ready for its generation. It runs on builtinRunner unless spec
// names a runner. A fake client applies no defaults of the CRD, so the spec stays as spec says.
func ready(name string, spec configv1alpha1.AgentProfileSpec) *configv1alpha1.AgentProfile {
	if spec.Runner.Type == "" {
		spec.Runner = builtinRunner()
	}
	return &configv1alpha1.AgentProfile{
		ObjectMeta: metav1.ObjectMeta{Name: name, Generation: 2},
		Spec:       spec,
		Status: configv1alpha1.AgentProfileStatus{Conditions: []metav1.Condition{{
			Type: configv1alpha1.ConditionReady, Status: metav1.ConditionTrue, Reason: configv1alpha1.ReasonValid,
			ObservedGeneration: 2,
		}}},
	}
}

// newScheme knows the core API and the config API.
func newScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	require.NoError(t, corev1.AddToScheme(scheme))
	return scheme
}

// reader is a client that holds objs.
func reader(t *testing.T, objs ...client.Object) client.Reader {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(objs...).Build()
}

func TestResolveAppliesTheDefaultsAndTheEmbeddedInstructions(t *testing.T) {
	c := reader(t, ready(profile.DefaultName, configv1alpha1.AgentProfileSpec{}), model(ptr.To[int32](200000)))

	got, err := profile.Resolve(context.Background(), c, namespace, profile.DefaultName)

	require.NoError(t, err)
	require.Equal(t, profile.Limits{
		MaxSteps: 15, MaxTokens: 300000, TimeoutSeconds: 900, ToolTimeoutSeconds: 120,
		ReservedTokens: 4000, ToolResultMaxTokens: 4000, CaseFileMaxTokens: 16000,
		MaxConcurrentCases: 2, CompactionTriggerPercent: 60, KeepRecentToolResults: 3,
	}, got.Limits)
	require.Equal(t, prompt.Guidance(), got.Instructions)
	sum := sha256.Sum256([]byte(prompt.Guidance()))
	require.Equal(t, hex.EncodeToString(sum[:]), got.InstructionsSHA256)
	require.Empty(t, got.InstructionsResourceVersion)
	require.Equal(t, builtinRunner(), got.Runner)
	require.Equal(t, modelName, got.Model.Name)
}

func TestResolveKeepsTheLimitsAndMCPServersThatTheProfileSets(t *testing.T) {
	servers := []configv1alpha1.AgentMCPServer{{Name: "advisories", ToolNames: []string{"fetch"}}, {Name: "docs"}}
	p := ready("small", configv1alpha1.AgentProfileSpec{
		Limits: &configv1alpha1.AgentLimits{MaxSteps: ptr.To[int32](2), ReservedTokens: ptr.To[int32](0),
			MaxConcurrentCases: ptr.To[int32](8),
			Compaction:         &configv1alpha1.AgentCompaction{TriggerPercent: ptr.To[int32](0)}},
		MCPServers: servers,
	})
	c := reader(t, p, model(ptr.To[int32](200000)))

	got, err := profile.Resolve(context.Background(), c, namespace, "small")

	require.NoError(t, err)
	require.Equal(t, 2, got.Limits.MaxSteps)
	require.Equal(t, 0, got.Limits.ReservedTokens, "a reserve of 0 is the admin's, not a missing value")
	require.Equal(t, 120, got.Limits.ToolTimeoutSeconds)
	require.Equal(t, 8, got.Limits.MaxConcurrentCases)
	require.Equal(t, 0, got.Limits.CompactionTriggerPercent, "a trigger of 0 is the admin's, not a missing value")
	require.Equal(t, 3, got.Limits.KeepRecentToolResults)
	require.Equal(t, servers, got.MCPServers)
}

func TestResolveReadsTheInstructionsFromTheirConfigMapInTheOperatorsNamespace(t *testing.T) {
	const text = "Look at the SBOM first."
	p := ready("custom", configv1alpha1.AgentProfileSpec{Instructions: &configv1alpha1.Instructions{
		ConfigMapKeyRef: &configv1alpha1.ConfigMapKeyRef{Name: configMapName, Key: configMapKey},
	}})
	configMap := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: configMapName},
		Data: map[string]string{configMapKey: text}}
	c := reader(t, p, model(ptr.To[int32](200000)), configMap)

	got, err := profile.Resolve(context.Background(), c, namespace, "custom")

	require.NoError(t, err)
	require.Equal(t, text, got.Instructions)
	require.NotEmpty(t, got.InstructionsResourceVersion)
}

func TestResolveTakesInlineInstructions(t *testing.T) {
	const text = "Name the advisory that you rely on."
	p := ready("inline", configv1alpha1.AgentProfileSpec{Instructions: &configv1alpha1.Instructions{Inline: ptr.To(text)}})

	got, err := profile.Resolve(context.Background(), reader(t, p, model(ptr.To[int32](200000))), namespace, "inline")

	require.NoError(t, err)
	require.Equal(t, text, got.Instructions)
	require.Empty(t, got.InstructionsResourceVersion)
}

func TestResolveRefusesAProfileThatIsNotReadyForItsGeneration(t *testing.T) {
	for name, change := range map[string]func(*configv1alpha1.AgentProfile){
		"not Ready":           func(p *configv1alpha1.AgentProfile) { p.Status.Conditions[0].Status = metav1.ConditionFalse },
		"an older Ready":      func(p *configv1alpha1.AgentProfile) { p.Status.Conditions[0].ObservedGeneration = 1 },
		"no condition at all": func(p *configv1alpha1.AgentProfile) { p.Status.Conditions = nil },
	} {
		t.Run(name, func(t *testing.T) {
			p := ready("waiting", configv1alpha1.AgentProfileSpec{})
			change(p)
			_, err := profile.Resolve(context.Background(), reader(t, p, model(ptr.To[int32](200000))), namespace, "waiting")
			require.ErrorContains(t, err, "waiting")
		})
	}
}

// A foreign runner brings its own model, so its profile is Ready without a ModelConfig.
func TestAnExternalRunnerNeedsNoModelConfig(t *testing.T) {
	const foreign = "foreign"
	runner := configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerExternal, External: &configv1alpha1.ExternalRunner{
		URL: "https://agent.example/a2a", Audience: "agent-a",
		ServiceAccountRef: configv1alpha1.ServiceAccountReference{Namespace: "team-a", Name: "triage"}}}
	p := &configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: foreign, Generation: 1},
		Spec: configv1alpha1.AgentProfileSpec{Runner: runner}}
	c := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(p).
		WithStatusSubresource(&configv1alpha1.AgentProfile{}).Build()
	r := &profile.AgentProfileReconciler{Client: c, Scheme: c.Scheme(), OperatorNamespace: namespace,
		Recorder: events.NewFakeRecorder(1)}

	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKey{Name: foreign}})

	require.NoError(t, err)
	var got configv1alpha1.AgentProfile
	require.NoError(t, c.Get(context.Background(), client.ObjectKey{Name: foreign}, &got))
	require.True(t, meta.IsStatusConditionTrue(got.Status.Conditions, configv1alpha1.ConditionReady), "%v",
		got.Status.Conditions)
	effective, err := profile.Resolve(context.Background(), c, namespace, foreign)
	require.NoError(t, err)
	require.Equal(t, runner, effective.Runner)
	require.Equal(t, prompt.Guidance(), effective.Instructions)
	require.Empty(t, effective.Model.Name)
}

// Load is what the controller sets the Ready condition from. Each problem carries the reason of the condition.
// A person's own agent brings its own model, so an Interactive profile is Ready without a ModelConfig.
func TestAnInteractiveProfileIsReadyWithoutAModel(t *testing.T) {
	const name = "people"
	runner := configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerInteractive}
	p := &configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: name, Generation: 1},
		Spec: configv1alpha1.AgentProfileSpec{Runner: runner}}
	c := fake.NewClientBuilder().WithScheme(newScheme(t)).WithObjects(p).
		WithStatusSubresource(&configv1alpha1.AgentProfile{}).Build()
	r := &profile.AgentProfileReconciler{Client: c, Scheme: c.Scheme(), OperatorNamespace: namespace,
		Recorder: events.NewFakeRecorder(1)}

	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKey{Name: name}})

	require.NoError(t, err)
	var got configv1alpha1.AgentProfile
	require.NoError(t, c.Get(context.Background(), client.ObjectKey{Name: name}, &got))
	require.True(t, meta.IsStatusConditionTrue(got.Status.Conditions, configv1alpha1.ConditionReady), "%v",
		got.Status.Conditions)
	effective, err := profile.Resolve(context.Background(), c, namespace, name)
	require.NoError(t, err)
	require.Equal(t, runner, effective.Runner)
	require.Empty(t, effective.Model.Name)
}

func TestLoadNamesWhyAProfileCantBeUsed(t *testing.T) {
	inConfigMap := &configv1alpha1.Instructions{
		ConfigMapKeyRef: &configv1alpha1.ConfigMapKeyRef{Name: configMapName, Key: configMapKey}}
	tests := map[string]struct {
		spec      configv1alpha1.AgentProfileSpec
		objs      []client.Object
		reason    string
		inMessage string
	}{
		"no window": {
			objs: []client.Object{model(nil)}, reason: configv1alpha1.ReasonContextWindowUnknown, inMessage: modelName,
		},
		"no ModelConfig": {reason: configv1alpha1.ReasonModelConfigMissing, inMessage: modelName},
		"no ConfigMap": {
			spec: configv1alpha1.AgentProfileSpec{Instructions: inConfigMap},
			objs: []client.Object{model(ptr.To[int32](200000))}, reason: configv1alpha1.ReasonInstructionsMissing,
			inMessage: namespace + "/" + configMapName,
		},
		"a ConfigMap without the key": {
			spec: configv1alpha1.AgentProfileSpec{Instructions: inConfigMap},
			objs: []client.Object{model(ptr.To[int32](200000)), &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: configMapName}, Data: map[string]string{"other": "x"}}},
			reason: configv1alpha1.ReasonInstructionsMissing, inMessage: `"` + configMapKey + `"`,
		},
		"a ConfigMap with only blanks under the key": {
			spec: configv1alpha1.AgentProfileSpec{Instructions: inConfigMap},
			objs: []client.Object{model(ptr.To[int32](200000)), &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: configMapName}, Data: map[string]string{configMapKey: " \n"}}},
			reason: configv1alpha1.ReasonInstructionsMissing, inMessage: `"` + configMapKey + `"`,
		},
		"a ConfigMap of the same name in another namespace": {
			spec: configv1alpha1.AgentProfileSpec{Instructions: inConfigMap},
			objs: []client.Object{model(ptr.To[int32](200000)), &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: configMapName}, Data: map[string]string{configMapKey: "x"}}},
			reason: configv1alpha1.ReasonInstructionsMissing, inMessage: namespace + "/" + configMapName,
		},
		"a type of runner that this version doesn't know": {
			spec: configv1alpha1.AgentProfileSpec{Runner: configv1alpha1.AgentRunner{Type: "Hosted"}},
			objs: []client.Object{model(ptr.To[int32](200000))}, reason: configv1alpha1.ReasonUnknownValue,
			inMessage: "Hosted",
		},
		"a Builtin runner without its member": {
			spec: configv1alpha1.AgentProfileSpec{Runner: configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerBuiltin}},
			objs: []client.Object{model(ptr.To[int32](200000))}, reason: configv1alpha1.ReasonInvalid,
			inMessage: "spec.runner.builtin",
		},
		"an External runner without its member": {
			spec:   configv1alpha1.AgentProfileSpec{Runner: configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerExternal}},
			reason: configv1alpha1.ReasonInvalid, inMessage: "spec.runner.external",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			p := ready("broken", tt.spec)

			got, err := profile.Load(context.Background(), reader(t, tt.objs...), namespace, p)

			var problem *profile.Problem
			require.True(t, errors.As(err, &problem), "%v", err)
			require.Equal(t, tt.reason, problem.Reason)
			require.Contains(t, problem.Message, tt.inMessage)
			require.Equal(t, profile.Effective{}, got,
				"a profile that can't be used is never given the embedded text instead, nor anything else to run with")
		})
	}
}
