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

// Package triage is the triage plane's controller, which runs in the hub's manager. It selects the open cases that an
// Investigation asks the agent to judge, and queues an Assessment for each, up to the Investigation's maxCases. It hands
// each queued case to its runner over A2A, and records how each run ends from its submission in the ledger. It says
// on each judged Assessment what of it counts, by the Verdicts that select it, and counts on each Verdict what it decides.
package triage

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/a2a"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/ledger"
)

// tickEvery is how often the controller looks at every Investigation again: the hub's results and evidence are read
// through the hub API server, which no watch of this controller covers, so a Continuous Investigation, a Once that
// isn't complete and a Schedule, whose times it can be a tick late for, all follow the world at this pace.
const tickEvery = time.Minute

// Options configure the triage controller.
type Options struct {
	// Hub is a client of the hub API server, which the controller reads the Results through. It reads directly, never
	// through a cache.
	Hub client.WithWatch
	// Evidence reads the hub's records and what its catalog says of their types.
	Evidence evidence.Reader
	// Ledger keeps the entries of the runs, whose submissions say how each ended. It reads the hub API server directly.
	Ledger ledger.Ledger
	// A2A hands a case to a runner, and asks after and cancels its task.
	A2A a2a.Client
	// Audience says whether a token of the manager may be sent to an External runner's audience: an error that wraps
	// identity.ErrAPIAudience when the API server itself takes such a token, and so the case waits. Nil: every audience
	// but vexplain's own servers' may.
	Audience func(ctx context.Context, audience string) error
	// MCPURL is the address of vexplain-mcp, which a runner reads its case from. While it is empty, no case is handed out.
	MCPURL string
	// AgentURL is the address of vexplain-agent, the runner of a profile that names the builtin one. While it is empty,
	// no case of such a profile is handed out.
	AgentURL string
	// AgentCABundle returns the PEM certificates that check vexplain-agent's certificate now: those of vexplain's own
	// authority, read at each hand-out, so that a renewed authority needs no restart. Nil: the A2A client's roots.
	AgentCABundle func(ctx context.Context) ([]byte, error)
	// OperatorNamespace is the namespace the manager runs in. It must not be empty.
	OperatorNamespace string
	// Clock tells the time of the Investigations' schedules, of the runs and of the status, and ticks the controller's
	// looks at the Investigations and the running cases. A test passes a fake one.
	Clock clock.WithTicker
	// RecordChanges tells of the subjects, by their label values, whose records changed, so that their judged cases look
	// again at whether their evidence is current, and with "" has every judged case look: the Changed of the evidence.Hub
	// that Evidence is. Nil: none is told.
	RecordChanges <-chan string
}

// The conditions of an Investigation besides the reasons that the API names.
const (
	reasonPlaybookNotFound       = "PlaybookNotFound"
	reasonDisabled               = "Disabled"
	reasonInvalidSchedule        = "InvalidSchedule"
	reasonInvalidMatchConditions = "InvalidMatchConditions"
	reasonScheduled              = "Scheduled"
	reasonSelecting              = "Selecting"
	reasonCompleted              = "Completed"
)

// finalizer keeps an Investigation until the controller has withdrawn its queued cases: an Assessment is cluster-scoped,
// so nothing owns it, and the Investigation's deletion would otherwise leave them queued for nobody.
const finalizer = "triage.vexplain.bedag.ch/investigation"

// The controller's Evidence, an evidence.Hub, lists and watches the CollectorHeartbeats whole and the hub's records'
// metadata, and lists the records of a case.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=hubevidences,verbs=list;watch
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=collectorheartbeats,verbs=get;list;watch

// Register sets up the Investigation controller with the manager, and the tick that makes it look at every
// Investigation again, the Assessment controller, which hands the cases out and says what counts of each, and the
// Verdict controller, which counts what each Verdict decides. It reads the Playbooks, the OperatorConfig, the
// Assessments and the Verdicts through the manager's cache, and the Assessments of a playbook, which a pass must read as
// they are, through its API reader. It returns when the decisions were last up to date: when last no Investigation,
// Assessment or Verdict was left to take up, and zero until the three controllers run.
func Register(mgr ctrl.Manager, o Options) (upToDate func() time.Time, err error) {
	switch {
	case o.Hub == nil:
		return nil, errors.New("the triage controller needs a client of the hub API server")
	case o.Evidence == nil:
		return nil, errors.New("the triage controller needs an evidence reader")
	case o.Clock == nil:
		return nil, errors.New("the triage controller needs a clock")
	case o.Ledger == nil:
		return nil, errors.New("the triage controller needs the ledger")
	case o.A2A == nil:
		return nil, errors.New("the triage controller needs an A2A client")
	case o.OperatorNamespace == "":
		// To a cache, "" means every namespace.
		return nil, errors.New("the operator namespace is empty")
	}
	warnOfMissingAddresses(mgr.GetLogger().WithName("triage"), o)
	q := newQueues(investigationController, assessmentController, verdictController)
	if err := registerVerdicts(mgr, q); err != nil {
		return nil, fmt.Errorf("set up the Verdict controller: %w", err)
	}
	if err := registerAssessments(mgr, o, q); err != nil {
		return nil, fmt.Errorf("set up the Assessment controller: %w", err)
	}
	r := &reconciler{Client: mgr.GetClient(), reader: mgr.GetAPIReader(), opts: o}
	events := make(chan event.GenericEvent)
	if err := mgr.Add(r.ticker(events)); err != nil {
		return nil, fmt.Errorf("add the tick of the Investigations: %w", err)
	}
	err = ctrl.NewControllerManagedBy(mgr).
		// The controller's own status writes start no reconcile: a spec that changed, or a deletion, does.
		For(&triagev1alpha1.Investigation{}, builder.WithPredicates(predicate.Or(
			predicate.GenerationChangedPredicate{}, predicate.NewPredicateFuncs(deleting)))).
		Watches(&configv1alpha1.Playbook{}, handler.EnqueueRequestsFromMapFunc(r.investigationsOfPlaybook),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// The agent's switch is in the OperatorConfig's spec.
		Watches(&configv1alpha1.OperatorConfig{}, handler.EnqueueRequestsFromMapFunc(r.allInvestigations),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// An Assessment that the agent judged, or that someone deleted, changes what its Investigation counts.
		Watches(&triagev1alpha1.Assessment{}, handler.EnqueueRequestsFromMapFunc(investigationOfAssessment)).
		WatchesRawSource(source.Channel(events, &handler.EnqueueRequestForObject{})).
		WithOptions(controller.Options{NewQueue: q.newQueue}).
		Named(investigationController).
		Complete(r)
	if err != nil {
		return nil, err
	}
	return q.upToDate, nil
}

// warnOfMissingAddresses says once, at start, which address that the hand-outs need the manager runs without: its cases
// wait, and each says so in its Ready condition.
func warnOfMissingAddresses(log logr.Logger, o Options) {
	if o.MCPURL == "" {
		log.Info("The manager runs without --mcp-url, the address of vexplain-mcp, so no case is handed out")
	}
	if o.AgentURL == "" {
		log.Info("The manager runs without --agent-url, the address of vexplain-agent, so no case of a profile of " +
			"vexplain's runner is handed out")
	}
}

// deleting says whether the object is being deleted.
func deleting(obj client.Object) bool { return !obj.GetDeletionTimestamp().IsZero() }

// reconciler reconciles the Investigations.
type reconciler struct {
	// Client reads from the manager's cache, and writes.
	client.Client
	// reader reads from the API server.
	reader client.Reader
	opts   Options
	// warned holds the fields, by playbook, that were said to get no label.
	warned sync.Map
}

// ticker returns the runnable that, at each tick of the clock, asks for every Investigation to be looked at again. It
// runs on the leader, as the controller does.
func (r *reconciler) ticker(events chan<- event.GenericEvent) manager.Runnable {
	return manager.RunnableFunc(func(ctx context.Context) error {
		ticker := r.opts.Clock.NewTicker(tickEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C():
			}
			var list triagev1alpha1.InvestigationList
			if err := r.List(ctx, &list); err != nil {
				logf.FromContext(ctx).Error(err, "Could not list the Investigations to look at them again")
				continue
			}
			for i := range list.Items {
				select {
				case <-ctx.Done():
					return nil
				case events <- event.GenericEvent{Object: &list.Items[i]}:
				}
			}
		}
	})
}

// allInvestigations returns the requests of every Investigation.
func (r *reconciler) allInvestigations(ctx context.Context, _ client.Object) []reconcile.Request {
	return r.requestsOf(ctx, func(*triagev1alpha1.Investigation) bool { return true })
}

// investigationsOfPlaybook returns the requests of the Investigations of the playbook obj.
func (r *reconciler) investigationsOfPlaybook(ctx context.Context, obj client.Object) []reconcile.Request {
	return r.requestsOf(ctx, func(inv *triagev1alpha1.Investigation) bool { return inv.Spec.PlaybookRef.Name == obj.GetName() })
}

// requestsOf returns the requests of the Investigations that match, of which there are a few, so that a list costs less
// than an index to keep.
func (r *reconciler) requestsOf(ctx context.Context, match func(*triagev1alpha1.Investigation) bool) []reconcile.Request {
	var list triagev1alpha1.InvestigationList
	if err := r.List(ctx, &list); err != nil {
		logf.FromContext(ctx).Error(err, "Could not list the Investigations that a change concerns")
		return nil
	}
	var requests []reconcile.Request
	for i := range list.Items {
		if match(&list.Items[i]) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return requests
}

// investigationOfAssessment returns the request of the Investigation that an Assessment names.
func investigationOfAssessment(_ context.Context, obj client.Object) []reconcile.Request {
	ref := obj.(*triagev1alpha1.Assessment).Status.InvestigationRef
	if ref == nil {
		return nil
	}
	return []reconcile.Request{{NamespacedName: client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}}}
}

// labelsOf returns the labels of the Assessment of the case: its playbook, its subject, its digest, and one label for
// each field of its finding's key. A field whose name is no label key gets none, and the controller says so once for each
// playbook and field, since the Assessment is created all the same; a value that doesn't fit a label is digested.
func (r *reconciler) labelsOf(ctx context.Context, c cases.Case) map[string]string {
	labels := map[string]string{
		triagev1alpha1.LabelPlaybook: c.Playbook,
		triagev1alpha1.LabelSubject:  cases.Ref(c.Subject).LabelValue(),
		triagev1alpha1.LabelCase:     triagev1alpha1.CaseDigest(c.Playbook, c.Subject, c.FindingKey),
	}
	maps.Copy(labels, fleetv1alpha1.FindingLabels(c.FindingKey))
	for field := range c.FindingKey {
		if _, ok := labels[fleetv1alpha1.FindingLabelPrefix+field]; !ok {
			if _, said := r.warned.LoadOrStore(c.Playbook+"/"+field, true); !said {
				logf.FromContext(ctx).Info("A field of a finding's key is no label key, so its Assessments have no label for it",
					"playbook", c.Playbook, "field", field)
			}
		}
	}
	return labels
}
