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
	"crypto/tls"
	"errors"
	"fmt"
	"regexp"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/conditions"
	configcontroller "github.com/bedag/vexplain/internal/controller/config"
	"github.com/bedag/vexplain/internal/remote"
	"github.com/bedag/vexplain/internal/settings"
	"github.com/bedag/vexplain/internal/text"
)

// The controller reads the Spokes, and writes their status.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=spokes,verbs=get;list;watch
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=spokes/status,verbs=update

// The controller lists the cluster's heartbeats in the hub API server.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=collectorheartbeats,verbs=get;list

// The hub's own Secret of a spoke names its Spoke as its owner, which blocks the Spoke's deletion until the garbage
// collector has deleted it. A cluster that enforces the permissions of owner references allows that only to whoever may
// update the finalizers of Spokes.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=spokes/finalizers,verbs=update

// The controller reads the admin's Secret of each spoke, and the hub's own, through the API reader, and creates and
// updates the hub's own. Markers generate no bindings: config/rbac/hub/role_binding.yaml binds the Role.
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;create;update,namespace=vexplain-hub

const (
	// spokeCheck is how often the hub checks each spoke: its connection, and whether its token is due, so a token is
	// renewed at most this long after half its lifetime. The manager's cache holds no Secret, so this is also how soon
	// the hub reads a changed Secret.
	spokeCheck = time.Minute
	// spokeGrace is how long a spoke may stay unreachable while its Spoke is Reconciling. After it, the Spoke is
	// Stalled, so that a spoke that is gone for good never reads as in progress for ever. It is the
	// grace of a collector's health, and of a model endpoint.
	spokeGrace = 2 * time.Minute
)

// SpokeReconciler connects the hub to the spoke that each Spoke records: it builds the spoke's config through the seam,
// remote.SpokeConfig, checks the cluster's identity, renews the hub's token at half its lifetime, and records what it
// found in the Spoke's status. The workers controller copies a Ready Spoke's records; the checks below keep what a copy
// holds apart by cluster. The hub's own cluster is a Spoke like any other, whose spec names inCluster: the hub
// reaches it at the address and with the CA bundle of its own in-cluster config, with a token of the account that the
// Spoke names, which it requests there itself, with its manager's credentials, when it holds none, when the cluster
// refuses the one it holds, and at half its lifetime. It requests the token of vexplain-hub alone, whatever its
// manager's roles grant, which include the token of the manager's own account: a Spoke that names any other account is
// CredentialsInvalid.
//
// The first contact records the spoke's identity, the UID of its kube-system namespace, in status.clusterID. A later
// contact that finds another UID stops there, with Connected False and IdentityChanged, until an admin clears the
// field: a Secret that points at another cluster never acts under this Spoke's name. A token that the spoke refuses is
// no valid one, whatever its expiry says: when a remote spoke refuses the hub's own, the hub tries the admin's, and
// renews from it at once. Connected is False with TokenExpired when the hub holds no valid token of a remote spoke,
// with CredentialsInvalid when the credential can't be used or the spoke refuses every token that the hub holds, and
// with Unreachable when the call fails otherwise. A first contact with a cluster whose identity another Spoke records
// is Connected False with IdentityInUse, and records none: the two Spokes' copies of one cluster would replace each
// other's entries. A spoke that names its cluster otherwise than the Spoke, in its OperatorConfig or by the default
// name, is Connected False with ClusterNameMismatch: its records carry the other name, and a copier that copies under
// the Spoke's would read their absence as "runs nothing". A check that can't read the spoke's OperatorConfig finds the
// spoke unreached, as for any failed call.
//
// Ready follows Connected. Unreachable is Reconciling within the grace, and Stalled after it; each other failure needs
// a change of the credential, of the spoke or of the Spoke, and is Stalled at once. A deleted Spoke needs nothing of
// the controller: the hub's own Secret of the spoke goes with it, since the Spoke owns it.
type SpokeReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// APIReader reads the admin's Secret of each spoke and the hub's own, which the manager's cache doesn't hold.
	APIReader client.Reader
	// Heartbeats reads the CollectorHeartbeats of the hub API server, uncached: a read of the hub API server stays out
	// of the manager's cache, whose watch would hold every heartbeat of the fleet.
	Heartbeats client.Reader
	// OperatorNamespace is where both Secrets are.
	OperatorNamespace string
	// Renewer renews the hub's token for each spoke into the hub's own Secret.
	Renewer *remote.Renewer
	// Local gives the hub's own in-cluster config, for the Spoke of the hub's own cluster: the address and the CA bundle
	// at which the hub reaches that spoke, and the manager's credentials, with which it requests its token there. Nil
	// means rest.InClusterConfig.
	Local func() (*rest.Config, error)
	// Now is the controller's clock, by which the graces end. Nil means time.Now. A test passes its own, to move past a
	// grace.
	Now func() time.Time
}

// contact is what a check of a spoke found: its Connected condition, what a Connected that isn't True means for
// kstatus, and what the status records. A field that is nil leaves what the status holds.
type contact struct {
	status    metav1.ConditionStatus
	reason    string
	message   string
	progress  conditions.Progress
	clusterID *string
	expires   *time.Time
}

// Reconcile checks the connection to the spoke of a Spoke, records it, and asks to be called again after spokeCheck.
// It returns the errors of the hub's own API server, so that the request is tried again. A Spoke that is being deleted
// is checked no more.
func (r *SpokeReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var obj configv1alpha1.Spoke
	if err := r.Get(ctx, req.NamespacedName, &obj); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !obj.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	found, err := r.connect(ctx, &obj)
	if err != nil {
		return ctrl.Result{}, err
	}
	// The heartbeats are the hub's own, so they are read whether or not the cluster is reached. A failed read leaves
	// the check's result as it is, since Ready is about reaching the cluster, and is tried again.
	var heartbeats fleetv1alpha1.CollectorHeartbeatList
	listErr := r.Heartbeats.List(ctx, &heartbeats, client.MatchingLabels{fleetv1alpha1.LabelCluster: obj.Name})
	// NotFound means the Spoke was deleted since it was read. Any other error, a conflict included, is returned, and
	// controller-runtime retries with a back-off.
	if err := r.record(ctx, &obj, found, heartbeats.Items, listErr); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if listErr != nil {
		return ctrl.Result{}, fmt.Errorf("list the heartbeats of the cluster %s: %w", obj.Name, listErr)
	}
	return ctrl.Result{RequeueAfter: spokeCheck}, nil
}

// now returns the time on the controller's clock.
func (r *SpokeReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// local returns the hub's own in-cluster config.
func (r *SpokeReconciler) local() (*rest.Config, error) {
	if r.Local != nil {
		return r.Local()
	}
	return rest.InClusterConfig()
}

// connect builds the spoke's config, checks the cluster's identity and its name through it, and renews the token when
// it is due. A remote spoke that refuses the hub's own token gets a second check with the admin's, and a token renewed
// from it at once replaces the refused one. The hub's own cluster, where the hub holds no valid token or the cluster
// refuses it, gets a token that the hub requests at once, and a second check with it. Another identity than the
// recorded one is refused before any renewal, and so are, at a first contact, an identity that another Spoke records,
// and a cluster that names itself otherwise than the Spoke. It returns an error, and nothing found, only when the hub's
// own API server fails to give a Secret, or the Spokes, which says nothing about the spoke.
func (r *SpokeReconciler) connect(ctx context.Context, obj *configv1alpha1.Spoke) (found contact, err error) {
	// A spoke's API server can echo the token that it got into its answer, which no message may show.
	var sent []string
	defer func() { found.message = remote.Withhold(found.message, sent) }()
	// The seam takes the hub's own in-cluster config for the Spoke of the hub's own cluster alone, so local is set for
	// that Spoke and for no other.
	var local *rest.Config
	cfg, err := remote.SpokeConfig(ctx, r.APIReader, r.OperatorNamespace, obj, func() (*rest.Config, error) {
		config, err := r.local()
		local = config
		return config, err
	})
	renew := r.Renewer.Renew
	// renewed says that the check requested a token of the hub's own cluster at once already: it does so once.
	renewed := false
	if local != nil {
		renew = func(ctx context.Context, obj *configv1alpha1.Spoke, cfg *rest.Config) (time.Time, error) {
			return r.Renewer.RenewInCluster(ctx, obj, local, cfg, false)
		}
		if errors.Is(err, remote.ErrTokenExpired) {
			if cfg, found, err = r.renewInCluster(ctx, obj, local); cfg == nil {
				return found, err
			}
			renewed = true
		}
	}
	if err != nil {
		return seamFailure(err)
	}
	sent = append(sent, cfg.BearerToken)
	id, err := r.clusterID(ctx, cfg)
	switch {
	case !apierrors.IsUnauthorized(err) || renewed:
	case local != nil:
		if cfg, found, err = r.renewInCluster(ctx, obj, local); cfg == nil {
			return found, err
		}
		sent = append(sent, cfg.BearerToken)
		id, err = r.clusterID(ctx, cfg)
	default:
		admin, adminErr := remote.AdminConfig(ctx, r.APIReader, r.OperatorNamespace, obj)
		if adminErr != nil {
			return seamFailure(adminErr)
		}
		// Unless the refused token was the admin's already.
		if admin.BearerToken != cfg.BearerToken {
			cfg, renew = admin, r.Renewer.RenewNow
			sent = append(sent, cfg.BearerToken)
			id, err = r.clusterID(ctx, cfg)
		}
	}
	if err != nil {
		return unreached(err), nil
	}
	if recorded := obj.Status.ClusterID; recorded != nil && *recorded != id {
		return failure(configv1alpha1.ReasonIdentityChanged, fmt.Errorf("the API server that the Spoke reaches belongs "+
			"to the cluster %s, not to %s, which the hub recorded at its first contact; clear status.clusterID to "+
			"accept it", id, *recorded)), nil
	}
	if obj.Status.ClusterID == nil {
		other, err := r.recordedBy(ctx, obj.Name, id)
		if err != nil {
			return contact{}, err
		}
		if other != "" {
			return failure(configv1alpha1.ReasonIdentityInUse, fmt.Errorf("the API server that the Spoke reaches "+
				"belongs to the cluster %s, which the Spoke %s records already: a cluster has one Spoke", id, other)), nil
		}
	}
	name, err := r.clusterName(ctx, cfg)
	if err != nil {
		return unreached(err), nil
	}
	if name != obj.Name {
		return failure(configv1alpha1.ReasonClusterNameMismatch, fmt.Errorf("the spoke names its cluster %q, as its "+
			"OperatorConfig gives it or by default, and its records carry that name, not the Spoke's: give the spoke's "+
			"OperatorConfig the clusterName %q", name, obj.Name)), nil
	}
	expires, err := configcontroller.Within(ctx, func(ctx context.Context) (time.Time, error) {
		return renew(ctx, obj, cfg)
	})
	if err != nil {
		// shortcut: a failed write of the hub's own Secret reads as a failed call to the spoke, though its message says
		// which; it needs the hub's API server down, and the next check tries again. Tell them apart if it shows.
		found := unreached(err)
		found.clusterID = &id
		return found, nil
	}
	return contact{status: metav1.ConditionTrue, reason: configv1alpha1.ReasonConnected, clusterID: &id,
		expires: &expires, message: "The hub reaches the spoke's API server, its token works, and the cluster is " +
			"the one that it first recorded."}, nil
}

// renewInCluster requests a token of the hub's own cluster at once, through local, and builds the spoke's config again
// with it. It returns the config, or, when there is none, what the check found or the error of the hub's own API
// server: a failed request is a failed call to the spoke, and a config that can't be built again a failure of the seam.
func (r *SpokeReconciler) renewInCluster(ctx context.Context, obj *configv1alpha1.Spoke, local *rest.Config) (
	*rest.Config, contact, error) {
	if _, err := configcontroller.Within(ctx, func(ctx context.Context) (time.Time, error) {
		return r.Renewer.RenewInCluster(ctx, obj, local, nil, true)
	}); err != nil {
		return nil, unreached(err), nil
	}
	cfg, err := remote.InClusterConfig(ctx, r.APIReader, r.OperatorNamespace, obj, local)
	if err != nil {
		found, err := seamFailure(err)
		return nil, found, err
	}
	return cfg, contact{}, nil
}

// checked maps the kinds that the check of a spoke reads: the namespaces, for the cluster's identity, and the
// OperatorConfig, for its name. A client with it needs no discovery, whose requests client-go sends with no context,
// so that the timeout of configcontroller.Within bounds the whole check.
var checked = func() meta.RESTMapper {
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(corev1.SchemeGroupVersion.WithKind("Namespace"), meta.RESTScopeRoot)
	mapper.Add(configv1alpha1.GroupVersion.WithKind("OperatorConfig"), meta.RESTScopeRoot)
	return mapper
}()

// uuidPattern matches a UUID as an API server writes the UID of an object.
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// errNoUUID says that a spoke's API server answers its kube-system namespace with a UID that is no UUID, which no
// Kubernetes API server does. The UID is the spoke's text, which the hub records nowhere, so the error doesn't quote it.
var errNoUUID = errors.New("the API server that the Spoke reaches gives its kube-system namespace a UID that is no " +
	"UUID, as no Kubernetes API server does")

// clusterID reads the identity of the cluster that cfg reaches, a UUID, quietly, as every call to a spoke.
func (r *SpokeReconciler) clusterID(ctx context.Context, cfg *rest.Config) (string, error) {
	return configcontroller.Within(remote.Quiet(ctx), func(ctx context.Context) (string, error) {
		spoke, err := client.New(cfg, client.Options{Scheme: r.Scheme, Mapper: checked})
		if err != nil {
			return "", err
		}
		id, err := settings.ClusterID(ctx, spoke)
		if err == nil && !uuidPattern.MatchString(id) {
			return "", errNoUUID
		}
		return id, err
	})
}

// clusterName reads the name that the cluster that cfg reaches gives itself, which its records carry: as its
// OperatorConfig names it, and the default name where it has none. It reads quietly, as every call to a spoke.
func (r *SpokeReconciler) clusterName(ctx context.Context, cfg *rest.Config) (string, error) {
	return configcontroller.Within(remote.Quiet(ctx), func(ctx context.Context) (string, error) {
		spoke, err := client.New(cfg, client.Options{Scheme: r.Scheme, Mapper: checked})
		if err != nil {
			return "", err
		}
		effective, err := settings.Load(ctx, spoke)
		return effective.ClusterName, err
	})
}

// recordedBy returns the name of another Spoke than the one of the name that records the identity id, or "" when none
// does. A Spoke that is being deleted counts for none: it lets the cluster go. It reads through the API reader, so that
// a Spoke that recorded the identity a moment ago counts.
func (r *SpokeReconciler) recordedBy(ctx context.Context, name, id string) (string, error) {
	var spokes configv1alpha1.SpokeList
	if err := r.APIReader.List(ctx, &spokes); err != nil {
		return "", fmt.Errorf("list the Spokes to check the identity of a new spoke: %w", err)
	}
	for _, other := range spokes.Items {
		if other.Name != name && other.DeletionTimestamp.IsZero() && ptr.Deref(other.Status.ClusterID, "") == id {
			return other.Name, nil
		}
	}
	return "", nil
}

// seamFailure is what a check finds when the seam gives no config: TokenExpired when the hub holds no valid token, and
// CredentialsInvalid when the Secret can't be used. A failure of the hub's own API server to give a Secret is returned
// instead, since it says nothing about the spoke.
func seamFailure(err error) (contact, error) {
	var hubStatus apierrors.APIStatus
	switch {
	case errors.Is(err, remote.ErrTokenExpired):
		return failure(configv1alpha1.ReasonTokenExpired, err), nil
	case errors.As(err, &hubStatus) && !apierrors.IsNotFound(err):
		return contact{}, err
	}
	return failure(configv1alpha1.ReasonCredentialsInvalid, err), nil
}

// failure is a check that failed for reason, with the text of err. The controller is stalled: what failed needs a
// change of the Secret, of the spoke or of the Spoke.
func failure(reason string, err error) contact {
	return contact{status: metav1.ConditionFalse, reason: reason, message: err.Error(), progress: conditions.Stalled}
}

// unreached is a check whose call to the spoke failed. A spoke whose certificate doesn't verify against the Secret's
// CA bundle, or that refuses the token, one that answers no UUID for its identity, and a token that the hub can't
// renew, need a change of the Secret or of the spoke: CredentialsInvalid. Anything else may pass, as a spoke that
// restarts does: Unreachable, which is retried at each check.
func unreached(err error) contact {
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) || apierrors.IsUnauthorized(err) || apierrors.IsForbidden(err) ||
		errors.Is(err, remote.ErrNotRenewable) || errors.Is(err, errNoUUID) {
		return failure(configv1alpha1.ReasonCredentialsInvalid, err)
	}
	found := failure(configv1alpha1.ReasonUnreachable, err)
	found.progress = conditions.Reconciling
	return found
}

// record writes what found says into the status of obj, when that changes it: Connected, Ready as Connected makes it,
// the generation that the check acted on, the cluster's identity at the first contact, when the token expires, and a
// summary of the cluster's collectors from heartbeats.
func (r *SpokeReconciler) record(ctx context.Context, obj *configv1alpha1.Spoke, found contact,
	heartbeats []fleetv1alpha1.CollectorHeartbeat, listErr error) error {
	connected := metav1.Condition{
		Type:   configv1alpha1.ConditionConnected,
		Status: found.status,
		Reason: found.reason,
		// The message can be the text of the spoke's API server.
		Message:            configcontroller.Truncate(text.Printable(found.message)),
		ObservedGeneration: obj.Generation,
	}
	// The grace runs from when Connected last turned False.
	progress := found.progress
	held := meta.FindStatusCondition(obj.Status.Conditions, connected.Type)
	if progress == conditions.Reconciling && held != nil && held.Status == metav1.ConditionFalse &&
		r.now().Sub(held.LastTransitionTime.Time) >= spokeGrace {
		progress = conditions.Stalled
	}
	before := obj.Status.DeepCopy()
	connectedChanged := meta.SetStatusCondition(&obj.Status.Conditions, connected)
	conditions.SetReady(&obj.Status.Conditions, connected, progress)
	conditions.Observe(&obj.Status.ObservedGeneration, obj.Generation)
	if obj.Status.ClusterID == nil && found.clusterID != nil {
		obj.Status.ClusterID = found.clusterID
	}
	if listErr != nil {
		// What the status holds of the collectors stays, but it is no longer known to be current.
		meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{Type: configv1alpha1.ConditionCollectorsAvailable,
			Status: metav1.ConditionUnknown, Reason: configv1alpha1.ReasonCollectorsUnknown,
			Message:            "The hub couldn't read the cluster's heartbeats from its API server; it tries again.",
			ObservedGeneration: obj.Generation})
	} else {
		cond, available, collectors := summarize(heartbeats, found.status == metav1.ConditionTrue, r.now())
		cond.ObservedGeneration = obj.Generation
		meta.SetStatusCondition(&obj.Status.Conditions, cond)
		obj.Status.AvailableCollectors, obj.Status.Collectors = &available, collectors
	}
	// The API keeps whole seconds.
	if found.expires != nil {
		expires := metav1.NewTime(found.expires.Truncate(time.Second))
		obj.Status.TokenExpirationTime = &expires
	}
	if equality.Semantic.DeepEqual(before, &obj.Status) {
		return nil
	}
	if err := r.Status().Update(ctx, obj); err != nil {
		return err
	}
	if connectedChanged {
		logf.FromContext(ctx).Info("Updated the Connected condition of the Spoke", "status", connected.Status,
			"reason", connected.Reason)
	}
	return nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *SpokeReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		// The controller's own status writes start no reconcile: the check every spokeCheck follows the spoke.
		For(&configv1alpha1.Spoke{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// A failed reconcile is tried again within spokeCheck, so that the check keeps its pace.
		WithOptions(controller.Options{RateLimiter: configcontroller.RetryLimiter(spokeCheck)}).
		Named("config-spoke").
		Complete(r)
}
