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

package config

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/source"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/certs"
	"github.com/bedag/vexplain/internal/collector/records"
	"github.com/bedag/vexplain/internal/collector/streams"
	"github.com/bedag/vexplain/internal/collectorclient"
	"github.com/bedag/vexplain/internal/conditions"
	"github.com/bedag/vexplain/internal/ctrlutil"
	"github.com/bedag/vexplain/internal/evidenceschema"
	"github.com/bedag/vexplain/internal/text"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	sdkcollector "github.com/bedag/vexplain/sdk/collector"
)

// The deployer reads the Collectors, adds and removes its finalizer, and writes their status.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=collectors,verbs=get;list;watch;update
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=collectors/status,verbs=get;update;patch

// What the deployer makes for a Collector names it as its owner, which blocks the Collector's deletion until the
// garbage collector has deleted it. A cluster that enforces the permissions of owner references allows that only to
// whoever may update the finalizers of Collectors.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=collectors/finalizers,verbs=update

// The events API files the CollectorUnhealthy event. The recorder creates the event, and patches it when the same
// event repeats.
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

const (
	// eventReasonCollectorUnhealthy is the reason of the Warning event that a Collector gets when it turns to
	// Ready=False.
	eventReasonCollectorUnhealthy = "CollectorUnhealthy"
	// eventReasonNoSchema is the reason of the Warning event that a Collector gets when types that it produces have
	// no schema, or one that can't be read as a table.
	eventReasonNoSchema = "NoSchema"
	// maxEventNote is the size in bytes that Kubernetes takes of an event's note.
	maxEventNote = 1024
	// evidenceFinalizer keeps a deleted Collector until the deployer has deleted the collector's TLS Secret, closed
	// the pool's connection to it, and the runtimes forgot it.
	evidenceFinalizer = "vexplain.bedag.ch/evidence"
	// healthGrace is how long after the operator's start, or after a collector's certificate was issued again, a
	// call of the collector that fails says nothing about its health. A start that makes a new authority issues every
	// certificate again, and a collector refuses the operator until the kubelet has updated its mounted Secret, within
	// about a minute, and it has loaded the files, within 10 seconds more.
	healthGrace = 2 * time.Minute
	// maxShownProblems is how many problems of the settings a condition's message gives.
	maxShownProblems = 3
	// lastSuccessRefresh is how old the last success time that a healthy collector's status holds may grow before the
	// deployer writes a newer one: the status isn't written at every resync for the time alone.
	lastSuccessRefresh = 5 * time.Minute
	// grantReview is how long the deployer waits, after it changed what it grants a collector, before it checks the
	// collector again: the API server's authorizer learns of a change of RBAC through a watch of its own, a moment
	// after the write returns, so only a later check's SubjectAccessReviews say what the service account holds.
	grantReview = 2 * time.Second
)

// CollectorRuntime runs a collector's work besides its Deployment. The deployer tells it of each Collector after each
// reconcile, shows what it refused, and lets a deleted Collector go only once it forgot it.
type CollectorRuntime interface {
	// Sync tells the runtime of the Collector as the reconcile left it. d is what the collector declared while it is
	// Ready, and nil while it isn't. It isn't called for a reconcile that learnt nothing: one that left the review of a
	// grant to the next, or failed with an error that may pass within the grace. The runtime keeps what it has.
	Sync(c *configv1alpha1.Collector, d *records.Declared)
	// Forget deletes what the runtime wrote for the collector. An error is tried again.
	Forget(ctx context.Context, collector string) error
	// Refused lists the types of records that the runtime refused from the collector, each with its tally.
	Refused(collector string) []configv1alpha1.RefusedType
	// Streams reports the collector's streams that the runtime runs, one for each role whose worker has renewed it at
	// least once, sorted by role.
	Streams(collector string) []configv1alpha1.CollectorStream
	// Events asks for a reconcile of each Collector whose streams, as Streams reports them, changed; nil for a runtime
	// that reports none.
	Events() <-chan event.GenericEvent
}

// CollectorReconciler is the deployer: it runs the collector that each Collector installs, from its package, and
// keeps its Ready condition.
//
// For each Collector it keeps, in the operator's namespace, the collector's TLS Secret through the Authority, its
// service account, its Service and its Deployment, all labelled with the Collector's name and owned by the Collector,
// so that the garbage collector deletes them with it. A CollectorRuntimeConfig shapes the Deployment and the service
// account. Once the Deployment is available, the deployer asks the collector about itself, checks its settings, grants
// its service account the permissions that it declares, in the Grant mode and within the ceilings and outside the
// deny list, checks that the service account holds them, and runs the standard gRPC health check, at every resync.
// What it granted is labelled and owned in the same way, and it takes the grant back at the first check after the
// policy stops allowing it.
//
// Ready is Unknown with Progressing while the Deployment rolls out, and then False for the first thing that keeps the
// collector from being used: RuntimeConfigInvalid, UnsupportedAPIVersion, PackageInvalid, ProducesInvalid, TriggersInvalid,
// SettingsInvalid, PermissionsNotAllowed or MissingPermissions. Otherwise it follows the health check: True with Healthy, or False with
// CollectorFailing. A collector that can't be reached, because the call fails or its Deployment has no available
// replica after its rollout, is failing too. Within the grace after a start, or after the collector's certificate was
// issued again, that leaves Ready Unknown, with NoData instead: the collector may not have loaded its new certificate
// yet. An error that keeps the deployer from checking the collector, and that trying again won't fix, or that keeps
// coming back for longer than the grace, counts as the collector not being reached, since Ready can't say that it
// works. A failed reconcile is tried again within a resync. A change to False records the CollectorUnhealthy event.
//
// Each runtime is told of the Collector after each reconcile, with what the collector declared while it is Ready, and
// reports what it refused and the state of each stream that it runs, which the status lists: the streams also after a
// reconcile that records nothing else, so that their renewals go on. A renewal, or another change of a stream, asks
// for a reconcile at once, so that the status doesn't wait for the resync. A deleted Collector keeps the deployer's
// finalizer until the deployer has deleted its TLS Secret, closed the pool's connection to it, and every runtime forgot
// it.
//
// The deployer writes certificates, so it runs on the leader only, as every controller does: two processes would issue
// each other's certificates again and again.
type CollectorReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// APIReader reads the TLS Secrets and the ceilings of the collectors' permissions, which the manager's cache doesn't
	// hold.
	APIReader client.Reader
	// Recorder records the CollectorUnhealthy event.
	Recorder events.EventRecorder
	// Authority issues the collectors' certificates, and Pool calls the collectors with the client certificate that it
	// issues to the operator. The scheduler fires the collectors' schedules through the same pool.
	Authority *certs.Authority
	Pool      *collectorclient.Pool
	// OperatorNamespace is where the collectors run.
	OperatorNamespace string
	// Resync is how long the deployer waits before it checks a collector again: its health check, its answers, its
	// settings and its permissions. Nothing else tells it of a change in health or permissions, so this is how fast
	// the condition follows one. It also renews the collector's certificate in time.
	Resync time.Duration
	// Now is the clock of the grace after a start or a new certificate, and of a success. Nil means time.Now.
	Now func() time.Time
	// Scheduler runs the collectors' schedules. The deployer tells it of each Collector after each reconcile, and
	// writes what it recorded of the collector's fires into the status, when its events ask for a reconcile.
	Scheduler *Scheduler
	// Role is the role that the manager runs. It touches only the Collectors whose spec.role it is: no finalizer,
	// Deployment, grant, status or stream for the others, which the manager of their role deploys. A Collector whose
	// package doesn't declare the role that it names is WrongRole. Empty means that every role runs.
	Role configv1alpha1.CollectorRole
	// Runtimes run the collectors' work besides their Deployments, such as their streams and operations.
	Runtimes []CollectorRuntime
	// Conflicts says what of a collector's declaration conflicts with another Collector's in the catalog, as a
	// message, and nothing when it doesn't. Nil means that nothing checks, and no Conflicted condition is kept.
	Conflicts func(collector string) string

	// mu guards started, issued, owned, failing and deferred.
	mu sync.Mutex
	// started is when this process's deployer first reconciled, and issued when it last issued each collector's
	// certificate: each starts a grace.
	started time.Time
	issued  map[string]time.Time
	// owned holds the collectors whose TLS Secret this process saw labelled and owned since it last issued it: until
	// then, the deployer reads the Secret at each check.
	owned map[string]bool
	// failing holds when each collector's reconciles started failing with errors that may pass, until one succeeds.
	failing map[string]time.Time
	// deferred holds the collectors whose last check changed their grant and left its review to the next check.
	deferred map[string]bool
}

// Reconcile keeps the collector of a Collector running, and its status current, and asks to be called again after the
// resync. It deletes a deleted Collector's TLS Secret before it lets the Collector go.
//
// It writes the status only when it changes, and records a CollectorUnhealthy event once the status that turned Ready
// False is written, so that a write that fails is retried together with its event. A check that changed what the
// operator grants the collector writes nothing of what it found, and asks to be called again after grantReview, unless
// the check before it did so too (deferReview).
func (r *CollectorReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var obj configv1alpha1.Collector
	if err := r.Get(ctx, req.NamespacedName, &obj); err != nil {
		if apierrors.IsNotFound(err) {
			r.Scheduler.Forget(req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	// A Collector of another role is the other manager's, deletion included: its finalizer is that manager's to remove,
	// after its runtimes forgot the Collector.
	if !r.takes(obj.Role()) {
		return ctrl.Result{}, nil
	}
	r.noteStart()
	if !obj.DeletionTimestamp.IsZero() {
		// Its schedules stop before its TLS Secret goes.
		r.Scheduler.Forget(obj.Name)
		return ctrl.Result{}, r.finalize(ctx, &obj)
	}
	var found finding
	// kept says that a transient error within the grace ended the reconcile, which records nothing but the streams.
	var kept bool
	// The scheduler and the runtimes take the Collector as the reconcile leaves it, whatever came of the reconcile: Ready
	// for the generation that the deployer checked, or not, with the schedules that run and its run-now annotation. A
	// check that left a review of the grant to the next says nothing of the collector, and they keep what they have; so
	// does a transient error within the grace, for the runtimes, which keep their view of a collector that the status
	// still reads as Ready.
	defer func() {
		if found.reviewSoon {
			return
		}
		r.Scheduler.Sync(&obj)
		if kept {
			return
		}
		var declared *records.Declared
		if ready := meta.FindStatusCondition(obj.Status.Conditions, configv1alpha1.ConditionReady); ready != nil &&
			ready.Status == metav1.ConditionTrue && ready.Reason == configv1alpha1.ReasonHealthy {
			declared = found.declared
		}
		for _, rt := range r.Runtimes {
			rt.Sync(&obj, declared)
		}
	}()
	if controllerutil.AddFinalizer(&obj, evidenceFinalizer) {
		if err := r.Update(ctx, &obj); err != nil {
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}
	found, err := r.check(ctx, &obj)
	switch {
	case err == nil:
		r.endFailures(obj.Name)
	case !transient(err) || r.failingPastGrace(obj.Name):
		// The deployer can't keep the collector running, or check it: trying again won't change that by itself, or
		// errors that might pass have gone on for longer than the grace. Ready says that the collector can't be
		// reached, rather than what the deployer last found. The error is returned all the same, and
		// controller-runtime tries again.
		found = found.with(r.unreachable(obj.Name, err))
		if recordErr := r.record(ctx, &obj, found); recordErr != nil {
			logf.FromContext(ctx).Error(recordErr, "Could not write the Ready condition of the Collector")
		}
	default:
		kept = true
	}
	// The streams' renewals go on whatever the check found: a reconcile that records nothing else still writes them.
	if kept || found.reviewSoon {
		r.recordStreams(ctx, &obj)
	}
	if err != nil {
		return ctrl.Result{}, err
	}
	// A check that changed a grant writes nothing of what it found: the next one, in a moment, reviews the grant.
	if found.reviewSoon {
		return ctrl.Result{RequeueAfter: grantReview}, nil
	}
	// NotFound means the Collector was deleted since it was read. Any other error, a conflict included, is returned,
	// and controller-runtime retries with a back-off.
	if err := r.record(ctx, &obj, found); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	return ctrl.Result{RequeueAfter: r.Resync}, nil
}

// transient says whether an error may pass when the reconcile is tried again: a conflict with another write, which the
// next read resolves, the API server being busy or not answering, as for a webhook that it can't call, or a call that
// broke off. Any other error stays until someone changes something, such as a refusal, a missing right, or an object
// that another controller owns. A transient error that keeps coming back counts as one that stays once it has gone on
// for longer than the grace (failingPastGrace).
func transient(err error) bool {
	var apiStatus apierrors.APIStatus
	if !errors.As(err, &apiStatus) {
		var owned *controllerutil.AlreadyOwnedError
		return !errors.As(err, &owned)
	}
	return apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) || apierrors.IsServerTimeout(err) ||
		apierrors.IsTimeout(err) || apierrors.IsTooManyRequests(err) || apierrors.IsServiceUnavailable(err) ||
		apierrors.IsInternalError(err) || apierrors.IsUnexpectedServerError(err)
}

// finding is what a check of a collector found: its Ready condition, what a Ready that isn't True means for kstatus,
// and what the status records of the collector. A field that is nil leaves what the status holds.
type finding struct {
	status       metav1.ConditionStatus
	reason       string
	message      string
	progress     conditions.Progress
	digest       *string
	version      *string
	capabilities *configv1alpha1.CollectorCapabilities
	// feeds are what GetInfo reported. They are recorded when feedsKnown, even when there are none.
	feeds      []sdkcollector.Feed
	feedsKnown bool
	// declared is what the runtimes get while the collector is Ready.
	declared *records.Declared
	// schedules are the schedules that run: those that the collector declares, with the cron expressions of
	// spec.triggers. They are recorded when schedulesKnown, even when there are none.
	schedules      []configv1alpha1.CollectorSchedule
	schedulesKnown bool
	succeeded      *time.Time
	// reviewSoon says that the check changed what the operator grants the collector, and left the review to the next
	// check. Nothing of it is written, Ready least of all: the API server's authorizer learns of the change a moment
	// later, and the next check, after grantReview, reviews the grant and decides.
	reviewSoon bool
}

// refusal is why a collector can't be used: the reason of its Ready condition, which is False, and the message.
type refusal struct{ reason, message string }

func refuse(reason, format string, args ...any) *refusal {
	return &refusal{reason: reason, message: fmt.Sprintf(format, args...)}
}

// of returns found, refused for the reason of r. A refusal needs a change of the package, the spec, the permissions
// or the runtime config, so the deployer is stalled until then.
func (r *refusal) of(found finding) finding {
	found.status, found.reason, found.message = metav1.ConditionFalse, r.reason, r.message
	found.progress = conditions.Stalled
	return found
}

// check keeps what the collector of obj needs to run, and, once its Deployment has rolled out, asks the collector. It
// returns an error for what the deployer couldn't do, such as a write that the API server failed, with what it found
// until then; Reconcile decides whether the error says that the collector can't be reached. A write that the API
// server refuses is no error: it is RuntimeConfigInvalid.
func (r *CollectorReconciler) check(ctx context.Context, obj *configv1alpha1.Collector) (finding, error) {
	// The certificate comes first, whatever else fails: a running collector needs one that the authority kept in the
	// Secret vexplain-collector-ca issued, and one renewed in time.
	renewed, err := r.Authority.EnsureServer(ctx, obj.Name)
	if err != nil {
		return finding{}, fmt.Errorf("ensure the TLS Secret of collector %s: %w", obj.Name, err)
	}
	if renewed {
		r.noteIssued(obj.Name)
	}
	if !r.secretOwned(obj.Name) {
		if err := r.ownSecret(ctx, obj); err != nil {
			return finding{}, err
		}
		r.noteOwned(obj.Name)
	}
	// What the policy of the collectors' permissions no longer allows goes before anything else can stop the check, so
	// that no grant outlasts it, whatever the collector answers, or whether it answers at all.
	policy, err := r.permissionPolicy(ctx)
	if err != nil {
		return finding{}, err
	}
	revoked, err := r.takeBack(ctx, obj, policy)
	if err != nil {
		return finding{}, err
	}
	if revoked && !policy.grants() && r.deferReview(obj.Name) {
		// The reviews of the Check mode would see what just went for a moment longer.
		return finding{reviewSoon: true}, nil
	}

	shaped, refused, err := r.shapeOf(ctx, obj)
	if err != nil || refused != nil {
		return refusalOf(refused), err
	}
	deployment, refused, err := r.deploy(ctx, obj, shaped)
	if err != nil || refused != nil {
		return refusalOf(refused), err
	}
	switch inProgress, failure := rolloutOf(deployment); {
	case failure != nil:
		return r.unreachable(obj.Name, failure), nil
	case inProgress:
		return finding{status: metav1.ConditionUnknown, reason: configv1alpha1.ReasonProgressing,
			message: "The Deployment of the collector is rolling out.", progress: conditions.Reconciling}, nil
	}
	digest, err := r.runningDigest(ctx, obj)
	if err != nil {
		return finding{}, err
	}
	account := deployment.Spec.Template.Spec.ServiceAccountName
	if account == "" {
		account = "default"
	}
	found, err := r.ask(ctx, obj, account, policy)
	found.digest = digest
	return found, err
}

// refusalOf returns the finding of a refusal, or nothing for none.
func refusalOf(refused *refusal) finding {
	if refused == nil {
		return finding{}
	}
	return refused.of(finding{})
}

// deploy writes the collector's service account, Service and Deployment, and returns the Deployment. A write of what
// the runtime config shapes that the API server refuses, as invalid, as a bad request, or as forbidden, such as by an
// admission webhook or a quota, is RuntimeConfigInvalid, with the API server's message, which says why: trying again
// changes nothing until the runtime config, the package or what refuses it changes.
func (r *CollectorReconciler) deploy(ctx context.Context, obj *configv1alpha1.Collector, shaped *shape) (
	*appsv1.Deployment, *refusal, error) {
	refusedWrite := func(err error) (*appsv1.Deployment, *refusal, error) {
		if apierrors.IsInvalid(err) || apierrors.IsBadRequest(err) || apierrors.IsForbidden(err) {
			return nil, refuse(configv1alpha1.ReasonRuntimeConfigInvalid,
				"The API server refuses to write what the runtime config shapes: %v", err), nil
		}
		return nil, nil, err
	}
	if err := r.applyServiceAccount(ctx, obj, shaped); err != nil {
		return refusedWrite(err)
	}
	if err := r.applyService(ctx, obj); err != nil {
		return nil, nil, err
	}
	deployment, err := r.applyDeployment(ctx, obj, shaped.deployment)
	if err != nil {
		return refusedWrite(err)
	}
	return deployment, nil, nil
}

// ask asks the collector what it is and what it can do, checks the triggers of obj against the schedules that it
// declares, and its settings, grants account, its service account, the permissions that it declares as policy allows,
// checks that the service account holds them, and runs its health check, in that order: the first thing that keeps
// the collector from being used makes the finding. A grant that changes ends the check, to be reviewed by the next. A
// call that fails is the collector failing, or nothing yet within the grace, but for Unimplemented from GetInfo, which
// is a refusal.
func (r *CollectorReconciler) ask(ctx context.Context, obj *configv1alpha1.Collector, account string,
	policy permissionPolicy) (finding, error) {
	name := obj.Name
	info, err := ctrlutil.Within(ctx, func(ctx context.Context) (*collectorv1beta1.GetInfoResponse, error) {
		return r.Pool.Info(ctx, name)
	})
	// gRPC finds a service by its full name, which holds the version, so a collector that knows only another version's
	// name has no GetInfo to answer with. It did answer, so the grace has nothing to wait for.
	if status.Code(err) == codes.Unimplemented {
		return refuse(configv1alpha1.ReasonUnsupportedAPIVersion,
			"The collector doesn't speak %s of the collector API, which this operator speaks. "+
				"Build it with an SDK of that version. Its answer: %v", sdkcollector.APIVersion, err).of(finding{}), nil
	}
	if err != nil {
		return r.unreachable(name, err), nil
	}
	version, refused := checkInfo(info)
	if refused != nil {
		return refused.of(finding{}), nil
	}
	feeds, refused := feedsOf(info)
	if refused != nil {
		return refused.of(finding{}), nil
	}
	answer, err := ctrlutil.Within(ctx, func(ctx context.Context) (*collectorv1beta1.GetCapabilitiesResponse, error) {
		return r.Pool.Capabilities(ctx, name)
	})
	if err != nil {
		return r.unreachable(name, err), nil
	}
	declared, capabilities, declares, err := capabilitiesOf(answer, r.OperatorNamespace)
	if err != nil {
		return refuse(configv1alpha1.ReasonPackageInvalid, "The collector's answer to GetCapabilities is malformed: %v.", err).
			of(finding{}), nil
	}

	// What the package declares is recorded from here on, whatever keeps the collector from being used.
	found := finding{version: &version, capabilities: capabilities, feeds: feeds, feedsKnown: true,
		declared: &records.Declared{Version: version, Feeds: feeds, Capabilities: declared}}
	if refused := checkProduces(obj.Spec.Produces, capabilities); refused != nil {
		return refused.of(found), nil
	}
	schedules, refused := effectiveSchedules(capabilities.Schedules, obj.Spec.Triggers)
	if refused != nil {
		return refused.of(found), nil
	}
	found.schedules, found.schedulesKnown = schedules, true
	problems, err := r.settingsProblems(ctx, obj, declares.settings)
	if err != nil {
		return found.with(r.unreachable(name, err)), nil
	}
	if len(problems) > 0 {
		return refuse(configv1alpha1.ReasonSettingsInvalid, "The settings are not valid: %s.", firstOf(problems)).of(found), nil
	}
	changed, refused, err := r.permit(ctx, obj, account, answer.GetPermissions(), policy)
	if err != nil {
		return found, err
	}
	if changed && r.deferReview(name) {
		return finding{reviewSoon: true}, nil
	}
	r.noteReviewed(name)
	if refused != nil {
		return refused.of(found), nil
	}
	missing, err := r.missingPermissions(ctx, account, declares.permissions)
	if err != nil {
		return found, err
	}
	if len(missing) > 0 {
		return refuse(configv1alpha1.ReasonMissingPermissions,
			"The service account %s lacks permissions that the collector declares: %s.", account, strings.Join(missing, "; ")).
			of(found), nil
	}
	if _, err := ctrlutil.Within(ctx, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, r.Pool.Health(ctx, name)
	}); err != nil {
		return found.with(r.unreachable(name, err)), nil
	}
	now := r.now()
	found.status, found.reason, found.succeeded = metav1.ConditionTrue, configv1alpha1.ReasonHealthy, &now
	found.message = "The collector answers its health check with SERVING."
	return found, nil
}

// with returns found with the Ready condition of condition, and what it means.
func (found finding) with(condition finding) finding {
	found.status, found.reason, found.message, found.progress = condition.status, condition.reason, condition.message,
		condition.progress
	return found
}

// firstOf returns the first problems, joined, and how many more there are.
func firstOf(problems []string) string {
	shown := strings.Join(problems[:min(len(problems), maxShownProblems)], "; ")
	if more := len(problems) - maxShownProblems; more > 0 {
		shown += fmt.Sprintf("; and %d more", more)
	}
	return shown
}

// unreachable is what a check finds that can't reach the collector: a call of the collector that failed, a Deployment
// without an available replica after its rollout, or an error that keeps the deployer from checking. Within the grace
// after this process started, or after it issued the collector's certificate, the check says nothing: the collector
// may not have loaded its new certificate yet, and refuses the operator until it has. Ready is then Unknown, with
// NoData, and the deployer is reconciling: it waits on the grace. After, the collector is failing, and the deployer is
// stalled: the rollout and the grace are over, so what is left needs a change of the collector, its package or what
// it runs on, though the deployer still checks it at every resync. The error's message can be the collector's own
// text, as the message of the status that it answered with.
func (r *CollectorReconciler) unreachable(collector string, err error) finding {
	if r.inGrace(collector) {
		return finding{status: metav1.ConditionUnknown, reason: configv1alpha1.ReasonNoData, message: fmt.Sprintf(
			"The operator started, or issued the collector's certificate, less than %s ago, and a check that fails "+
				"within that grace says nothing about the collector yet. The last check: %v", healthGrace, err),
			progress: conditions.Reconciling}
	}
	return finding{status: metav1.ConditionFalse, reason: configv1alpha1.ReasonCollectorFailing, message: err.Error(),
		progress: conditions.Stalled}
}

// takes says whether the role is the manager's.
func (r *CollectorReconciler) takes(role configv1alpha1.CollectorRole) bool {
	return r.Role == "" || r.Role == role
}

// wrongRole returns found with Ready False and WrongRole, when the capabilities that the status holds, or that found
// records now, don't name the role that spec.role of obj names: whatever else a check found, nothing here can use the
// collector. Without capabilities, nothing says yet.
func (r *CollectorReconciler) wrongRole(obj *configv1alpha1.Collector, found finding) finding {
	caps := found.capabilities
	if caps == nil {
		caps = obj.Status.Capabilities
	}
	if caps == nil || len(caps.Roles) == 0 || slices.Contains(caps.Roles, obj.Role()) {
		return found
	}
	// A collector that is never used has no success to record: one would move at each resync.
	found.succeeded = nil
	return found.with(finding{status: metav1.ConditionFalse, reason: configv1alpha1.ReasonWrongRole, message: fmt.Sprintf(
		"The collector's package doesn't declare the role %s that the Collector names; it declares %v.",
		obj.Role(), caps.Roles), progress: conditions.Stalled})
}

// record writes what found says, and what the scheduler recorded of the collector's fires, into the status of obj,
// when it changes it, and records the CollectorUnhealthy event when Ready turns False.
func (r *CollectorReconciler) record(ctx context.Context, obj *configv1alpha1.Collector, found finding) error {
	found = r.wrongRole(obj, found)
	ready := metav1.Condition{
		Type:               configv1alpha1.ConditionReady,
		Status:             found.status,
		Reason:             found.reason,
		Message:            text.TruncateBytes(text.Printable(found.message)),
		ObservedGeneration: obj.Generation,
	}
	before := obj.Status.DeepCopy()
	wasFalse := meta.IsStatusConditionFalse(obj.Status.Conditions, configv1alpha1.ConditionReady)
	wasTrue := meta.IsStatusConditionTrue(obj.Status.Conditions, configv1alpha1.ConditionReady)
	conditionChanged := conditions.SetReady(&obj.Status.Conditions, ready, found.progress)
	conditions.Observe(&obj.Status.ObservedGeneration, obj.Generation)
	if found.digest != nil {
		obj.Status.PackageDigest = found.digest
	}
	if found.version != nil {
		obj.Status.Version = found.version
	}
	if found.capabilities != nil {
		obj.Status.Capabilities = found.capabilities
	}
	if found.feedsKnown {
		obj.Status.Feeds = feedStatuses(found.feeds)
	}
	obj.Status.Refusals = r.refusals(obj.Name)
	obj.Status.Streams = r.streams(obj)
	r.recordConflict(obj)
	if found.schedulesKnown {
		obj.Status.Schedules = scheduleStatuses(found.schedules, obj.Status.Schedules)
	}
	r.recordFires(obj)
	// A success is written when the collector turns healthy, and when the time that the status holds has grown old,
	// so that a healthy collector's status isn't written at every resync. The API keeps whole seconds.
	if found.succeeded != nil {
		at := metav1.NewTime(found.succeeded.Truncate(time.Second))
		if last := obj.Status.LastSuccessTime; !wasTrue || last == nil || at.Sub(last.Time) > lastSuccessRefresh {
			obj.Status.LastSuccessTime = &at
		}
	}
	if equality.Semantic.DeepEqual(before, &obj.Status) {
		return nil
	}
	if err := r.Status().Update(ctx, obj); err != nil {
		return err
	}
	// The message can be the collector's text, which the status shows: the log line names the condition only.
	if conditionChanged {
		logf.FromContext(ctx).Info("Updated the Ready condition of the Collector", "status", ready.Status, "reason", ready.Reason)
	}
	if ready.Status == metav1.ConditionFalse && !wasFalse {
		r.Recorder.Eventf(obj, nil, corev1.EventTypeWarning, eventReasonCollectorUnhealthy, eventActionReconcile,
			"%s", ready.Message)
	}
	if !equality.Semantic.DeepEqual(before.Capabilities, obj.Status.Capabilities) {
		if note := noTableNote(obj.Status.Capabilities); note != "" {
			r.Recorder.Eventf(obj, nil, corev1.EventTypeWarning, eventReasonNoSchema, eventActionReconcile, "%s", note)
		}
	}
	return nil
}

// noTableNote says which of the produced types of caps the hub can't show as a table, and why, in one note: client-go
// merges events that differ by their note alone, so one event for each type would keep the first and lose the rest.
// It is empty when every type has a table, and ends with how many types it leaves out when it would pass
// maxEventNote.
func noTableNote(caps *configv1alpha1.CollectorCapabilities) string {
	if caps == nil {
		return ""
	}
	var refused []string
	for _, p := range caps.Produces {
		var schemas [][]byte
		if p.Schema != nil {
			schemas = [][]byte{[]byte(*p.Schema)}
		}
		if _, err := evidenceschema.TableOf(schemas, evidenceschema.MarksOf(p.Type, schemas...)); err != nil {
			refused = append(refused, fmt.Sprintf(" %s: %v.", p.Type, err))
		}
	}
	if len(refused) == 0 {
		return ""
	}
	const head = "The hub can't show the data of these types as tables."
	const tail = " And 99 more." // room for the largest count that Produces allows
	note := head
	for i, r := range refused {
		if len(note)+len(r) > maxEventNote-len(tail) {
			return fmt.Sprintf("%s And %d more.", note, len(refused)-i)
		}
		note += r
	}
	return note
}

// refusals returns what the runtimes refused from the collector, merged by type: the counts add up, and the latest
// reason, message and time stand. It is sorted by type, and the times are whole seconds, as the API keeps them, so that
// a tally that doesn't change leaves the status as it is.
func (r *CollectorReconciler) refusals(collector string) []configv1alpha1.RefusedType {
	merged := map[string]configv1alpha1.RefusedType{}
	for _, rt := range r.Runtimes {
		for _, refused := range rt.Refused(collector) {
			refused.LastTime = metav1.NewTime(refused.LastTime.Truncate(time.Second))
			known, ok := merged[refused.Type]
			switch {
			case !ok:
				merged[refused.Type] = refused
			case refused.LastTime.After(known.LastTime.Time):
				refused.Count += known.Count
				merged[refused.Type] = refused
			default:
				known.Count += refused.Count
				merged[refused.Type] = known
			}
		}
	}
	list := make([]configv1alpha1.RefusedType, 0, len(merged))
	for _, refused := range merged {
		list = append(list, refused)
	}
	slices.SortFunc(list, func(a, b configv1alpha1.RefusedType) int { return strings.Compare(a.Type, b.Type) })
	return list[:min(len(list), streams.MaxRefusedTypes)]
}

// streams returns the stream of the collector of obj, of the role that spec.role names, if the capabilities of its
// status list the role: as a runtime reports it, or else as the status holds it, so that a manager that restarted
// keeps the last renewal until its worker renews again. An entry of another role goes: nothing here renews it, and it
// would age into an unavailable stream. The times are whole seconds, as the API keeps them, so that a report that
// doesn't change leaves the status as it is.
func (r *CollectorReconciler) streams(obj *configv1alpha1.Collector) []configv1alpha1.CollectorStream {
	if obj.Status.Capabilities == nil {
		return nil
	}
	byRole := map[configv1alpha1.CollectorRole]configv1alpha1.CollectorStream{}
	for _, held := range obj.Status.Streams {
		byRole[held.Role] = held
	}
	for _, rt := range r.Runtimes {
		for _, reported := range rt.Streams(obj.Name) {
			reported.Since = metav1.NewTime(reported.Since.Truncate(time.Second))
			reported.RenewTime = metav1.NewTime(reported.RenewTime.Truncate(time.Second))
			byRole[reported.Role] = reported
		}
	}
	var list []configv1alpha1.CollectorStream
	for _, role := range obj.Status.Capabilities.Roles {
		if s, ok := byRole[role]; ok && role == obj.Role() {
			list = append(list, s)
		}
	}
	return list
}

// recordStreams writes the streams of the collector of obj into its status, when they changed, and nothing else: it is
// for a reconcile that records nothing else. A write that fails waits for the next reconcile.
func (r *CollectorReconciler) recordStreams(ctx context.Context, obj *configv1alpha1.Collector) {
	list := r.streams(obj)
	if equality.Semantic.DeepEqual(list, obj.Status.Streams) {
		return
	}
	obj.Status.Streams = list
	if err := r.Status().Update(ctx, obj); err != nil {
		logf.FromContext(ctx).Error(err, "Could not write the streams of the Collector")
	}
}

// recordConflict sets the Conflicted condition from what the catalog says, or removes it where nothing checks.
func (r *CollectorReconciler) recordConflict(obj *configv1alpha1.Collector) {
	if r.Conflicts == nil {
		meta.RemoveStatusCondition(&obj.Status.Conditions, configv1alpha1.ConditionConflicted)
		return
	}
	conflicted := metav1.Condition{Type: configv1alpha1.ConditionConflicted, Status: metav1.ConditionFalse,
		Reason: configv1alpha1.ReasonNoConflict, Message: "No type that the collector declares is declared by another Collector.",
		ObservedGeneration: obj.Generation}
	if message := r.Conflicts(obj.Name); message != "" {
		conflicted.Status, conflicted.Reason, conflicted.Message = metav1.ConditionTrue, configv1alpha1.ReasonTypeConflict,
			text.TruncateBytes(text.Printable(message))
	}
	meta.SetStatusCondition(&obj.Status.Conditions, conflicted)
}

// finalize deletes the TLS Secret of the collector of a deleted Collector itself, so that its key goes even when the
// Secret never got the Collector as its owner. It closes the pool's connection to the collector, has every runtime
// forget it, and then lets the Collector go. The rest of what the deployer made for the collector goes by garbage collection, since the Collector
// owns it. A step that fails is returned, and the whole is tried again: each step does nothing the second time.
func (r *CollectorReconciler) finalize(ctx context.Context, obj *configv1alpha1.Collector) error {
	if !controllerutil.ContainsFinalizer(obj, evidenceFinalizer) {
		return nil
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: r.OperatorNamespace, Name: certs.SecretName(obj.Name)}}
	if err := client.IgnoreNotFound(r.Delete(ctx, secret)); err != nil {
		return fmt.Errorf("delete the TLS Secret of collector %s: %w", obj.Name, err)
	}
	r.Pool.Forget(obj.Name)
	for _, rt := range r.Runtimes {
		if err := rt.Forget(ctx, obj.Name); err != nil {
			return fmt.Errorf("forget collector %s: %w", obj.Name, err)
		}
	}
	r.mu.Lock()
	delete(r.issued, obj.Name)
	delete(r.owned, obj.Name)
	delete(r.failing, obj.Name)
	delete(r.deferred, obj.Name)
	r.mu.Unlock()
	controllerutil.RemoveFinalizer(obj, evidenceFinalizer)
	if err := r.Update(ctx, obj); err != nil {
		return client.IgnoreNotFound(err)
	}
	logf.FromContext(ctx).Info("Deleted the TLS Secret of the collector, whose Collector is being deleted, and let it go")
	return nil
}

// now returns the time on the deployer's clock.
func (r *CollectorReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// noteStart notes when this process's deployer first reconciled, which starts a grace for every collector.
func (r *CollectorReconciler) noteStart() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started.IsZero() {
		r.started = r.now()
	}
}

// noteIssued notes that the collector's certificate was issued again, which starts a grace for it. The Authority may
// have created its Secret anew, without labels or owner, so the deployer reads it again.
func (r *CollectorReconciler) noteIssued(collector string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.issued == nil {
		r.issued = map[string]time.Time{}
	}
	r.issued[collector] = r.now()
	delete(r.owned, collector)
}

// noteOwned notes that the collector's TLS Secret has its labels and its owner.
func (r *CollectorReconciler) noteOwned(collector string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.owned == nil {
		r.owned = map[string]bool{}
	}
	r.owned[collector] = true
}

// failingPastGrace notes that a reconcile of the collector failed with an error that may pass, and says whether such
// errors have gone on, with no reconcile that succeeded, for the grace or longer.
func (r *CollectorReconciler) failingPastGrace(collector string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	since, failing := r.failing[collector]
	if !failing {
		if r.failing == nil {
			r.failing = map[string]time.Time{}
		}
		r.failing[collector] = now
		return false
	}
	return !now.Before(since.Add(healthGrace))
}

// deferReview says whether a check that changed what the operator grants the collector ends there, for the next check
// to review the grant once the API server's authorizer has learnt of it. It does unless the collector's last check
// ended so too: a collector whose grant changes at every check, as one whose answer alternates between two sets does,
// is still reviewed at every other check, whatever the authorizer has learnt by then.
func (r *CollectorReconciler) deferReview(collector string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.deferred[collector] {
		delete(r.deferred, collector)
		return false
	}
	if r.deferred == nil {
		r.deferred = map[string]bool{}
	}
	r.deferred[collector] = true
	return true
}

// noteReviewed notes that a check of the collector went on past its grant, to the review or to a refusal.
func (r *CollectorReconciler) noteReviewed(collector string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.deferred, collector)
}

// endFailures notes that a reconcile of the collector succeeded, which ends a run of errors.
func (r *CollectorReconciler) endFailures(collector string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.failing, collector)
}

// secretOwned says whether this process saw the collector's TLS Secret labelled and owned since it last issued it.
func (r *CollectorReconciler) secretOwned(collector string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.owned[collector]
}

// inGrace says whether the collector is within the grace after this process's start, or after its certificate was
// last issued.
func (r *CollectorReconciler) inGrace(collector string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	since := r.started
	if issued := r.issued[collector]; issued.After(since) {
		since = issued
	}
	return r.now().Before(since.Add(healthGrace))
}

// ofRoleRun passes the events of the Collectors whose spec.role the manager runs. The role is immutable, so a
// Collector's events are the same manager's throughout.
func (r *CollectorReconciler) ofRoleRun() predicate.Predicate {
	return predicate.NewPredicateFuncs(func(o client.Object) bool {
		c, ok := o.(*configv1alpha1.Collector)
		return ok && r.takes(c.Role())
	})
}

// collectorChanged passes the changes of a Collector that the deployer reconciles: a new generation, and a new value of
// its run-now annotation, which changes no generation, so that the scheduler hears of it at once. The deployer's own
// writes of the status and of its finalizer change neither, and start no reconcile.
var collectorChanged = predicate.Or[client.Object](predicate.GenerationChangedPredicate{}, predicate.Funcs{
	UpdateFunc: func(e event.UpdateEvent) bool {
		return e.ObjectOld.GetAnnotations()[configv1alpha1.AnnotationRunNow] !=
			e.ObjectNew.GetAnnotations()[configv1alpha1.AnnotationRunNow]
	},
})

// SetupWithManager sets up the controller with the Manager, and adds the creation of the default runtime config.
func (r *CollectorReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// A RunnableFunc runs on the leader only, once the caches have synced.
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		return createDefault(ctx, "collector-runtime-config", func(ctx context.Context) error {
			return ensureDefaultRuntimeConfig(ctx, r.Client)
		})
	})); err != nil {
		return fmt.Errorf("add the creation of the default runtime config: %w", err)
	}
	b := ctrl.NewControllerManagedBy(mgr).
		// A change of health starts no reconcile: the resync follows it.
		For(&configv1alpha1.Collector{}, builder.WithPredicates(collectorChanged, r.ofRoleRun())).
		// A Deployment that becomes available, and anything that someone deletes, start one. What the deployer grants
		// starts none: its own write would start a check before the API server's authorizer has learnt of the grant,
		// which the check after grantReview reviews, and the resync restores a grant that someone deleted.
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ServiceAccount{}).
		Watches(&configv1alpha1.CollectorRuntimeConfig{}, handler.EnqueueRequestsFromMapFunc(r.collectorsShapedBy),
			builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// The scheduler asks for a reconcile after a fire, so that the status records it.
		WatchesRawSource(source.Channel(r.Scheduler.Events(), &handler.EnqueueRequestForObject{}))
	// A runtime asks for a reconcile at each renewal or other change of a stream: at the resync alone, the hub could see
	// a renewal late enough to leave a short grace little headroom.
	for _, rt := range r.Runtimes {
		if asked := rt.Events(); asked != nil {
			b = b.WatchesRawSource(source.Channel(asked, &handler.EnqueueRequestForObject{}))
		}
	}
	// Two deployers can share a process, and a controller's name is unique in it.
	name := "config-collector"
	if r.Role != "" {
		name += "-" + strings.ToLower(string(r.Role))
	}
	return b.WithOptions(controller.Options{RateLimiter: ctrlutil.Limiter(r.Resync)}).
		Named(name).
		Complete(r)
}
