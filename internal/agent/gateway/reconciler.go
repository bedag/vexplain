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

package gateway

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/metrics"
	"github.com/bedag/vexplain/internal/text"
)

const (
	// relistAfter is how long the reconciler waits before it lists the tools of a server that answered again: a
	// server can gain or lose a tool with no change of its MCPServer.
	relistAfter = 5 * time.Minute
	// retryAfter is how long it waits before it asks again a server that it couldn't ask: one out of reach, or one
	// whose header's Secret can't be used, which no watch reports.
	retryAfter = 10 * time.Second

	// What the status of an MCPServer takes: this many tools, each with a name and the start of a description of at
	// most these lengths, and a condition's message that people still read.
	maxStatusTools       = 128
	maxToolNameLength    = 128
	maxDescriptionLength = 256
	maxMessageLength     = 1024
)

// MCPServerReconciler lists an MCPServer's tools and keeps its status.
type MCPServerReconciler struct {
	Client  client.Client
	Gateway *Gateway
}

// The reconciler writes the status of the MCPServer that it read, whole.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=mcpservers/status,verbs=update

// Reconcile lists the tools of the MCPServer's server and records what it found: Ready with the tools that the server
// offers, ToolNotOffered with the allowed tools that it lacks, Unreachable when it can't be asked, and
// HeaderSecretNotLabelled when the Secret of a header can't be used, in which case the server is asked nothing.
// Whatever it found, it asks to be called again, with no error, so that a server that is down is not retried with
// the back-off of errors. The message of a condition holds no header's value: the gateway has replaced it.
//
// It returns the errors of reading the MCPServer and of writing its status, so that the request is retried. A
// reconcile that is cancelled, as when the manager stops, says nothing about the server and writes nothing.
func (r *MCPServerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var obj configv1alpha1.MCPServer
	if err := r.Client.Get(ctx, req.NamespacedName, &obj); err != nil {
		if apierrors.IsNotFound(err) {
			metrics.StartTools(req.Name, nil)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	// The series of the allowed tools are there whether or not the server answers: a call of one that is down is an error.
	allowed := make([]string, 0, len(obj.Spec.ToolNames))
	for _, tool := range obj.Spec.ToolNames {
		if name, fits := named(obj.Name, tool); fits {
			allowed = append(allowed, name)
		}
	}
	metrics.StartTools(obj.Name, allowed)

	offered, err := r.Gateway.offered(ctx, &obj)
	if ctx.Err() != nil {
		return ctrl.Result{}, nil
	}
	ready := metav1.Condition{
		Type: configv1beta1.ConditionReady, Status: metav1.ConditionTrue, Reason: configv1beta1.ReasonAvailable,
		Message: "The server answers, and offers every tool that the MCPServer allows.", ObservedGeneration: obj.Generation,
	}
	progress, again := conditions.None, relistAfter
	var unusable *headerError
	names := make([]string, len(offered))
	for i, tool := range offered {
		names[i] = tool.Name
	}
	lacking := slices.DeleteFunc(slices.Clone(obj.Spec.ToolNames), func(name string) bool { return slices.Contains(names, name) })
	switch {
	case errors.As(err, &unusable):
		ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, configv1beta1.ReasonHeaderSecretNotLabelled, err.Error()
		progress, again = conditions.Stalled, retryAfter
	case err != nil:
		ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, configv1beta1.ReasonUnreachable, err.Error()
		progress, again = conditions.Reconciling, retryAfter
	case len(lacking) > 0:
		ready.Status, ready.Reason = metav1.ConditionFalse, configv1beta1.ReasonToolNotOffered
		ready.Message = fmt.Sprintf("The server offers no tool %s, which the MCPServer allows.", strings.Join(lacking, ", "))
		progress = conditions.Stalled
	}
	ready.Message = text.CutChars(ready.Message, maxMessageLength)

	// A server that can't be asked offers nothing that anybody knows of.
	tools := statusTools(offered)
	toolsChanged := !apiequality.Semantic.DeepEqual(obj.Status.Tools, tools)
	obj.Status.Tools = tools
	conditionChanged := conditions.SetReady(&obj.Status.Conditions, ready, progress)
	observedChanged := conditions.Observe(&obj.Status.ObservedGeneration, obj.Generation)
	if !toolsChanged && !conditionChanged && !observedChanged {
		return ctrl.Result{RequeueAfter: again}, nil
	}
	if err := r.Client.Status().Update(ctx, &obj); err != nil {
		// NotFound means the object was deleted since it was read. Any other error, a conflict included, is returned,
		// and controller-runtime retries with a back-off.
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if conditionChanged {
		logf.FromContext(ctx).Info("Updated the Ready condition of the MCPServer",
			"status", ready.Status, "reason", ready.Reason, "message", ready.Message)
	}
	return ctrl.Result{RequeueAfter: again}, nil
}

// statusTools returns the tools as an MCPServer's status lists them: as many as it takes, each with the start of its
// description. A tool whose name the status can't hold is one that no MCPServer can allow, and is left out.
func statusTools(offered []*mcp.Tool) []configv1alpha1.MCPServerTool {
	var tools []configv1alpha1.MCPServerTool
	for _, tool := range offered {
		if tool.Name == "" || len(tool.Name) > maxToolNameLength || len(tools) == maxStatusTools {
			continue
		}
		listed := configv1alpha1.MCPServerTool{Name: tool.Name}
		if tool.Description != "" {
			listed.Description = ptr.To(text.CutChars(tool.Description, maxDescriptionLength))
		}
		tools = append(tools, listed)
	}
	return tools
}

// SetupWithManager sets up the reconciler with the Manager.
func (r *MCPServerReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		// The reconciler's own status writes start no reconcile: it asks a server again by its own clock.
		For(&configv1alpha1.MCPServer{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("config-mcpserver").
		Complete(r)
}
