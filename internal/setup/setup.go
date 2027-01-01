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

// Package setup wires the controllers into a manager.
//
// cmd/main.go and the envtest suites of the controller packages all build their scheme with
// AddToScheme, their manager's cache with CacheOptions, and call Register, so tests run the same
// scheme, watches and caches as production.
package setup

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/util/wait"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	authenticationv1client "k8s.io/client-go/kubernetes/typed/authentication/v1"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	clusterv1beta1 "github.com/bedag/vexplain/api/cluster/v1beta1"
	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/a2a"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/identity"
	ledgerapi "github.com/bedag/vexplain/internal/agent/ledger/api"
	"github.com/bedag/vexplain/internal/agent/profile"
	"github.com/bedag/vexplain/internal/collector/certs"
	"github.com/bedag/vexplain/internal/collector/streams"
	"github.com/bedag/vexplain/internal/collectorclient"
	configcontroller "github.com/bedag/vexplain/internal/controller/config"
	"github.com/bedag/vexplain/internal/controller/hub"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	hubconfig "github.com/bedag/vexplain/internal/controller/hub/config"
	"github.com/bedag/vexplain/internal/controller/hub/heartbeats"
	hubmetrics "github.com/bedag/vexplain/internal/controller/hub/metrics"
	"github.com/bedag/vexplain/internal/controller/hub/operations"
	"github.com/bedag/vexplain/internal/controller/hub/triage"
	"github.com/bedag/vexplain/internal/controller/hub/workers"
	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/playbook"
	"github.com/bedag/vexplain/internal/remote"
	"github.com/bedag/vexplain/internal/settings"
	collectorv1beta1 "github.com/bedag/vexplain/sdk/api/collector/v1beta1"
	sdkcollector "github.com/bedag/vexplain/sdk/collector"
)

// defaultCollectorResync is how often the Collector controller checks each collector when Options does not say.
const defaultCollectorResync = 30 * time.Second

// managerServiceAccount is the hub's manager's own ServiceAccount, whose tokens the triage controller hands cases out
// with: the name that the hub's part of an install gives it, and that the hub's role lets the manager issue tokens of.
const managerServiceAccount = "vexplain-hub-controller-manager"

// eventSource is the name that the operator's events carry as their reporting controller.
const eventSource = "vexplain"

var (
	schemeBuilder = runtime.NewSchemeBuilder(
		clientgoscheme.AddToScheme,
		configv1alpha1.AddToScheme, configv1beta1.AddToScheme,
		clusterv1beta1.AddToScheme,
		fleetv1alpha1.AddToScheme, fleetv1beta1.AddToScheme,
		triagev1alpha1.AddToScheme,
	)
	// AddToScheme adds every API that the operator uses to a scheme: the built-in kinds and the
	// operator's own groups. cmd/main.go and the envtest suites build their schemes with it, so a
	// new group is added in one place.
	AddToScheme = schemeBuilder.AddToScheme
)

// CacheOptions returns the options of the manager's cache. It holds no Secret: the manager reads the Secrets of its
// certificates through the API reader. It never reads the LLM keys, so their values stay out of the manager's memory.
// Outside its namespace, only the hub's manager reads a Secret or a ConfigMap: the certificates of the triage plane's
// servers and the ConfigMap vexplain-ca, in their namespace, through the API reader (EnsureServing).
//
// It holds the Deployments, Services, service accounts and pods of operatorNamespace only, where the deployer runs the
// collectors, so the operator needs no right on them elsewhere: the collectors read the pods of the cluster, and the
// operator doesn't. It holds the ConfigMaps of operatorNamespace only too, which are those of the AgentProfiles'
// instructions, and so its cache holds no ConfigMap of another namespace.
//
// It holds the ClusterRoles, ClusterRoleBindings, and the Roles and RoleBindings of
// operatorNamespace, that carry the collector label: those through which the deployer grants the
// collectors what they declare. The deployer reads the ceilings, which carry no such label, through
// the API reader. The operator holds the ceilings, whose rules reach Secrets and pods across the
// cluster, only because Kubernetes lets it grant no more than it holds, and it
// reads nothing through them. Its own rights never include the escalate or the bind verb.
//
// Its informers read their lists in pages, as vexplain's API servers need: the engine watches the hub's records
// through it.
//
// operatorNamespace must not be empty: to the cache, an empty namespace means every namespace.
// Register refuses an empty one.
func CacheOptions(operatorNamespace string) cache.Options {
	inOperatorNamespace := cache.ByObject{Namespaces: map[string]cache.Config{operatorNamespace: {}}}
	granted := cache.ByObject{Label: grantedSelector}
	grantedInOperatorNamespace := cache.ByObject{
		Namespaces: map[string]cache.Config{operatorNamespace: {}},
		Label:      grantedSelector,
	}
	return cache.Options{
		ByObject: map[client.Object]cache.ByObject{
			&appsv1.Deployment{}:         inOperatorNamespace,
			&corev1.ConfigMap{}:          inOperatorNamespace,
			&corev1.Service{}:            inOperatorNamespace,
			&corev1.ServiceAccount{}:     inOperatorNamespace,
			&corev1.Pod{}:                inOperatorNamespace,
			&rbacv1.ClusterRole{}:        granted,
			&rbacv1.ClusterRoleBinding{}: granted,
			&rbacv1.Role{}:               grantedInOperatorNamespace,
			&rbacv1.RoleBinding{}:        grantedInOperatorNamespace,
		},
		NewInformer: fleetclient.NewInformer,
	}
}

// grantedSelector selects the objects that carry the collector label, whatever its value: those
// that the deployer makes for a collector.
var grantedSelector = labels.NewSelector().Add(collectorLabelExists())

// collectorLabelExists is the requirement that an object carries the collector label.
func collectorLabelExists() labels.Requirement {
	requirement, err := labels.NewRequirement(configcontroller.CollectorLabel, selection.Exists, nil)
	if err != nil {
		// The label is a constant, which is a valid label key.
		panic(fmt.Sprintf("the requirement of the label %s: %v", configcontroller.CollectorLabel, err))
	}
	return *requirement
}

// Options configures Register.
type Options struct {
	// OperatorNamespace is the namespace the operator runs in. Cluster-scoped kinds reference
	// namespaced objects, such as Secrets, only in this namespace. It must not be empty, and it
	// must be the namespace that the manager's cache was given with CacheOptions.
	OperatorNamespace string
	// CollectorResync is how often the Collector controller checks each collector again: its health
	// check, its answers, its settings and its permissions. Zero means 30 seconds.
	CollectorResync time.Duration
	// CollectorDialer opens the collector pool's connections to the collectors' Services. Nil means
	// TCP. A test passes its own, to reach the collectors that it serves in its process.
	CollectorDialer func(ctx context.Context, address string) (net.Conn, error)
	// CollectorClock is the Collector controller's clock, which ends the grace after a start, or
	// after a collector's certificate was issued again, within which a failing health check says
	// nothing yet. Nil means time.Now. A test passes its own, to move past the grace.
	CollectorClock func() time.Time
	// ScheduleClock is the clock of the collectors' schedules, at whose times the scheduler fires
	// them. Nil means the real clock. A test passes its own, so that no schedule fires at a time of
	// day that the test happens to run at, unless the test moves the clock.
	ScheduleClock clock.Clock
	// Mode says which role the manager runs. It is required.
	Mode Mode
	// SpokeTokenLifetime is how long a token that the hub asks a spoke for lives; the hub renews it at half its
	// lifetime. Zero means DefaultSpokeTokenLifetime.
	SpokeTokenLifetime time.Duration
	// SpokeTokenClock is the clock by which a token of the hub for a spoke is due for renewal. Nil means time.Now. A
	// test passes its own, to make a token due.
	SpokeTokenClock func() time.Time
	// LocalConfig gives the config of the hub's own cluster as its pod reaches it: the address and the CA bundle at
	// which the hub reaches its own cluster's spoke, and the hub manager's credentials, with which it requests the token
	// of that spoke's account. Nil means the pod's in-cluster config. A test passes its API server's.
	LocalConfig func() (*rest.Config, error)
	// HubClient is the uncached client of the hub API server. Nil means one of the hub's own cluster's API server. A
	// test passes the client of an API server that it runs in its process.
	HubClient client.WithWatch
	// TriageNamespace is the namespace of vexplain-mcp, vexplain-agent and the advisories server, into which the hub
	// writes their certificates. Empty means that it writes none. It matters where the mode runs the hub role.
	TriageNamespace string
	// MCPURL is the address of vexplain-mcp, which the hub's triage controller tells a runner to read its case from.
	// It matters where the mode runs the hub role.
	MCPURL string
	// AgentURL is the address of vexplain-agent, which the hub's triage controller hands the cases of vexplain's own
	// runner to. It matters where the mode runs the hub role.
	AgentURL string
}

// The lifetime of the hub's tokens for its spokes: a day by default, and 10 minutes at least, the least that
// TokenRequest gives.
const (
	DefaultSpokeTokenLifetime = 24 * time.Hour
	MinSpokeTokenLifetime     = 10 * time.Minute
)

// Register sets up the controllers of the manager that its mode runs (Mode): the OperatorConfig controller, the
// Collector controller with its scheduler and the collectors' streams, and, with the hub role, the Spoke controller,
// the engine, which judges the hub's evidence with the playbooks, with the Rule and Playbook controllers that compile
// them, the collectors' operations, which answer what the engine's runs miss, the workers controller, which runs for
// each Ready Spoke the copier of its cluster's evidence into the hub API server and the builder of its cluster's
// reports from the engine's results, the AgentProfile controller, and the triage controller, which selects the cases that an Investigation asks
// the agent to judge. Those of the hub role are the code of internal/controller/hub, of internal/agent/profile and the
// packages below them, whose rights are the role manager-hub, which only the installs that run the hub bind. It creates
// no Collector: the install does. It runs no ModelConfig controller, which vexplain-agent runs. It checks opts before it
// uses the manager.
func Register(mgr ctrl.Manager, opts Options) error {
	if opts.OperatorNamespace == "" {
		// To a cache, "" means every namespace, so the Secrets would come from the whole cluster.
		return errors.New("the operator namespace is empty")
	}
	if _, err := ParseMode(string(opts.Mode)); err != nil {
		return err
	}
	runsHub := opts.Mode == ModeHub
	// What of a collector's declaration conflicts in the hub's catalog; nil where no hub runs.
	var conflicts func(collector string) string
	// The runtimes that the deployer tells of each Collector beside the streams: the operations where the hub runs.
	var runtimes []configcontroller.CollectorRuntime
	// What hears of the feed changes of the streams: the operations where the hub runs, which ask again what a change
	// touches; nil where no hub runs.
	var feeds func(source string, feed sdkcollector.Feed, subjects []sdkcollector.Ref)
	collectorResync := opts.CollectorResync
	if collectorResync == 0 {
		collectorResync = defaultCollectorResync
	}
	// One certificate authority for the process, which its first use loads from its Secret, whether the
	// deployer's or the pool's, and one pool of connections to the collectors, which presents the client
	// certificate that the authority issues. Whatever calls the collectors uses the pool. The authority
	// reads its Secret and the collectors' TLS Secrets through the API reader, since the manager's cache
	// doesn't hold them.
	authority := certs.NewAuthority(mgr.GetClient(), mgr.GetAPIReader(), opts.OperatorNamespace,
		AuthoritySecretName(opts.Mode), time.Now)
	pool := collectorclient.NewPool(authority.ClientTLS, opts.OperatorNamespace)
	if opts.CollectorDialer != nil {
		pool.Dialer = opts.CollectorDialer
	}
	// What vexplain tells its collectors about the cluster, which each fire of the scheduler, each stream and each ask
	// carries.
	clusterContext := collectorclient.ClusterContext(mgr.GetClient(), opts.OperatorNamespace)

	// The OperatorConfig is the spoke's; the hub's manager runs beside a spoke's, which keeps it.
	if !runsHub {
		if err := (&configcontroller.OperatorConfigReconciler{
			Client: mgr.GetClient(),
			Scheme: mgr.GetScheme(),
		}).SetupWithManager(mgr); err != nil {
			return fmt.Errorf("set up the OperatorConfig controller: %w", err)
		}
	}
	// The connection to the spokes that the Spokes record, whose tokens the hub renews there, is the hub's.
	if runsHub {
		// One client of the hub API server, uncached, so that no result and no record enters the manager's cache, which
		// every Spoke's set of workers writes the hub through, and one registry of what the sets last read of their
		// clusters, which the engine judges by and the Playbook controller asks whether a kind exists.
		c := opts.HubClient
		if c == nil {
			var err error
			if c, err = fleetclient.New(mgr.GetConfig(), mgr.GetRESTMapper()); err != nil {
				return fmt.Errorf("build the client of the hub's own cluster: %w", err)
			}
		}
		if err := (&hubconfig.SpokeReconciler{
			Client:            mgr.GetClient(),
			Scheme:            mgr.GetScheme(),
			APIReader:         mgr.GetAPIReader(),
			OperatorNamespace: opts.OperatorNamespace,
			Local:             opts.LocalConfig,
			// The heartbeats are the hub API server's, which the manager's cache holds none of.
			Heartbeats: c,
			Renewer: &remote.Renewer{Client: mgr.GetClient(), Namespace: opts.OperatorNamespace,
				Lifetime: orDefault(opts.SpokeTokenLifetime, DefaultSpokeTokenLifetime), Now: opts.SpokeTokenClock},
		}).SetupWithManager(mgr); err != nil {
			return fmt.Errorf("set up the Spoke controller: %w", err)
		}
		registry := clusters.NewRegistry()
		engine, ops, err := registerEngine(mgr, registry, pool, clusterContext)
		if err != nil {
			return err
		}
		conflicts = engine.Catalog().Conflict
		runtimes = append(runtimes, ops)
		feeds = ops.Feed
		if err := (&workers.Reconciler{
			Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), OperatorNamespace: opts.OperatorNamespace,
			Hub: c, Local: opts.LocalConfig, Registry: registry, NamespacesChanged: engine.NamespacesChanged,
		}).SetupWithManager(mgr); err != nil {
			return fmt.Errorf("set up the workers of the Spokes: %w", err)
		}
		// The hub's Hub-role Collectors are the hub's own, deployed and read by it: no Spoke stands between, so that the
		// hub's own heartbeats and scans never wait for the Spoke of its cluster.
		collectors, err := client.NewWithWatch(mgr.GetConfig(), client.Options{Scheme: mgr.GetScheme(),
			Mapper: mgr.GetRESTMapper(), HTTPClient: mgr.GetHTTPClient()})
		if err != nil {
			return fmt.Errorf("build the client of the hub's own Collectors: %w", err)
		}
		// The hub's own cluster's name, as its OperatorConfig gives it: a failed read is the error, never the default name.
		ownName := func(ctx context.Context) (string, error) {
			s, err := settings.Load(ctx, mgr.GetClient())
			return s.ClusterName, err
		}
		if err := mgr.Add(heartbeats.New(heartbeats.Options{Collectors: collectors, Hub: c, HubReader: c,
			Cluster: ownName, Role: configv1beta1.CollectorRoleHub, Queue: "hub-heartbeats",
			Note: func(cluster, name string, c *configv1beta1.Collector) {
				registry.SetCollector(cluster, configv1beta1.CollectorRoleHub, name, c)
			}})); err != nil {
			return fmt.Errorf("add the writer of the hub's own heartbeats: %w", err)
		}
		decisions, err := registerTriage(mgr, c, opts, authority)
		if err != nil {
			return err
		}
		if err := hubmetrics.New(hubmetrics.Options{Reader: mgr.GetClient(), Registry: registry,
			Beats: engine.Beats, Results: engine.UpToDate, Decisions: decisions, Counts: engine.Counts, Built: ops.Built}).
			SetupWithManager(mgr); err != nil {
			return fmt.Errorf("set up the hub's metrics: %w", err)
		}
	}
	if err := registerAPIServers(mgr, opts, authority); err != nil {
		return err
	}
	collectorStreams, err := registerStreams(mgr, opts, pool, clusterContext, feeds)
	if err != nil {
		return err
	}
	return registerDeployer(mgr, opts, collectorResync, authority, pool, clusterContext, conflicts,
		append([]configcontroller.CollectorRuntime{collectorStreams}, runtimes...)...)
}

// registerStreams adds the runtime that writes the collectors' streams into the API server of each role that the mode
// runs, the spoke API server for the spoke role and the hub API server for the hub role, and reports their renewals to
// the deployer. It runs on the leader, as the deployer that tells it of the collectors does. feeds hears of the
// streams' feed changes, unless it is nil.
func registerStreams(mgr ctrl.Manager, opts Options, pool *collectorclient.Pool,
	clusterContext func(context.Context) (*collectorv1beta1.Context, error),
	feeds func(source string, feed sdkcollector.Feed, subjects []sdkcollector.Ref)) (*streams.Runtime, error) {
	stores := map[configv1beta1.CollectorRole]streams.Store{}
	if opts.Mode == ModeHub {
		stores[configv1beta1.CollectorRoleHub] = hub.NewStore(mgr.GetClient(), mgr.GetAPIReader())
	} else {
		stores[configv1beta1.CollectorRoleSpoke] = streams.SpokeStore(mgr.GetClient(), mgr.GetAPIReader())
	}
	collectorStreams := streams.New(streams.Options{Pool: pool, Stores: stores, Context: clusterContext, Feeds: feeds})
	if err := mgr.Add(collectorStreams); err != nil {
		return nil, fmt.Errorf("add the collectors' streams: %w", err)
	}
	return collectorStreams, nil
}

// registerEngine adds the engine, which runs on the leader and waits for the hub API server, the collectors'
// operations, which run on the leader, ask the collectors through pool with what clusterContext builds, and answer
// what the engine's runs miss, the Rule controller, and the Playbook controller, which hands the engine each playbook's
// plan and compiles again the playbooks that a change of the engine's catalog concerns. The engine reads the labels of
// the clusters' namespaces from registry, and a kind exists for the Playbook controller when the discovery of one of
// the Spokes' clusters in registry serves it; every playbook compiles again when a cluster's discovery comes or goes.
// It returns the engine, whose catalog the deployer asks for conflicts, and the operations, which the deployer tells of
// each Collector.
func registerEngine(mgr ctrl.Manager, registry *clusters.Registry, pool *collectorclient.Pool,
	clusterContext func(context.Context) (*collectorv1beta1.Context, error)) (*hub.Hub, *operations.Runtime, error) {
	// The engine and the operations call each other: a run asks for what it misses and why it is missing, and an answer
	// queues the runs that read it. Each reaches the other once both exist.
	var ops *operations.Runtime
	engine := hub.New(mgr, hub.Options{
		Registry: registry,
		Observe:  func(name string, r *playbook.Record) { ops.Observe(name, r) },
		Beat:     func(source, cluster string, at time.Time) { ops.Beat(source, cluster, at) },
		Ask:      func(evidenceType string, subject playbook.Ref) { ops.Ask(evidenceType, subject) },
		Why:      func(evidenceType string, about playbook.Ref) string { return ops.Why(evidenceType, about) },
	})
	ops = operations.New(operations.Options{
		Pool: pool, Catalog: engine.Catalog(), Bodies: hub.NewBodies(mgr.GetAPIReader()),
		Store:      hub.NewStore(mgr.GetClient(), mgr.GetAPIReader()),
		Collectors: mgr.GetClient(), Context: clusterContext, Readers: engine.Readers, Queue: engine.Queue,
	})
	if err := mgr.Add(engine); err != nil {
		return nil, nil, fmt.Errorf("add the engine: %w", err)
	}
	if err := mgr.Add(ops); err != nil {
		return nil, nil, fmt.Errorf("add the collectors' operations: %w", err)
	}
	if err := (&hubconfig.RuleReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		return nil, nil, fmt.Errorf("set up the Rule controller: %w", err)
	}
	if err := (&hubconfig.PlaybookReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Catalog:  engine.Catalog(),
		Kinds:    clusters.Kinds(registry, mgr.GetClient()),
		Plans:    engine,
		Changes:  engine.PlaybookChanges(),
		Clusters: registry.Changed(),
	}).SetupWithManager(mgr); err != nil {
		return nil, nil, fmt.Errorf("set up the Playbook controller: %w", err)
	}
	return engine, ops, nil
}

// registerTriage sets up the AgentProfile controller and the triage controller, which read the hub's results and the
// ledger through hubAPI, and the hub's evidence through an evidence.Hub of their own, which also tells the controller of
// the records that changed. The triage controller hands a case out with a token of the manager's own ServiceAccount, and
// checks vexplain-agent's certificate against authority's current bundle, and a foreign agent's against its profile's
// caBundle or else the system's roots. It returns when the decisions were last up to date.
func registerTriage(mgr ctrl.Manager, hubAPI client.WithWatch, opts Options,
	authority *certs.Authority) (decisions func() time.Time, err error) {
	if err := (&profile.AgentProfileReconciler{
		Client:            mgr.GetClient(),
		Scheme:            mgr.GetScheme(),
		OperatorNamespace: opts.OperatorNamespace,
		Recorder:          mgr.GetEventRecorder(eventSource),
	}).SetupWithManager(mgr); err != nil {
		return nil, fmt.Errorf("set up the AgentProfile controller: %w", err)
	}
	core, err := corev1client.NewForConfig(mgr.GetConfig())
	if err != nil {
		return nil, fmt.Errorf("build the client of the manager's tokens: %w", err)
	}
	reviews, err := authenticationv1client.NewForConfig(mgr.GetConfig())
	if err != nil {
		return nil, fmt.Errorf("build the client of the manager's token reviews: %w", err)
	}
	tokens := identity.NewTokenSource(core.ServiceAccounts(opts.OperatorNamespace), reviews.TokenReviews(),
		managerServiceAccount)
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("read the system's roots: %w", err)
	}
	hubEvidence := evidence.NewHub(hubAPI, clock.RealClock{})
	// Changed is asked for before the Hub starts, which watches the records only for it.
	recordChanges := hubEvidence.Changed()
	if err := mgr.Add(hubEvidence); err != nil {
		return nil, fmt.Errorf("add the reader of the hub's evidence: %w", err)
	}
	decisions, err = triage.Register(mgr, triage.Options{
		Hub: hubAPI, Evidence: hubEvidence, Ledger: ledgerapi.New(hubAPI), A2A: a2a.NewClient(tokens.Token, roots),
		// The token that a hand-out would send is issued, and checked, before the case goes anywhere.
		Audience: func(ctx context.Context, audience string) error {
			_, err := tokens.Token(ctx, audience)
			return err
		},
		OperatorNamespace: opts.OperatorNamespace, MCPURL: opts.MCPURL, AgentURL: opts.AgentURL,
		AgentCABundle: authority.CABundle, Clock: clock.RealClock{}, RecordChanges: recordChanges,
	})
	if err != nil {
		return nil, fmt.Errorf("set up the triage controller: %w", err)
	}
	return decisions, nil
}

// apiServerResync is how often the manager looks again at the API servers' certificates and APIServices.
const apiServerResync = time.Minute

// registerAPIServers adds the runnable that issues the API servers' certificates and sets their APIServices'
// caBundle, at once and every minute, and with them the certificates of the triage plane's servers, whose callers
// trust the bundle that it publishes. It runs on the leader. A spoke's manager sets its own API server's bundle, the
// hub's manager the hub server's, and with it the triage plane's servers' certificates, where it is told their
// namespace.
func registerAPIServers(mgr ctrl.Manager, opts Options, authority *certs.Authority) error {
	servers := APIServersOf(opts.Mode)
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		wait.UntilWithContext(ctx, func(ctx context.Context) {
			if err := EnsureAPIServers(ctx, mgr.GetClient(), mgr.GetAPIReader(), authority, servers); err != nil {
				logf.FromContext(ctx).Error(err, "ensure the API servers' certificates and APIServices, trying again")
			}
			if opts.Mode == ModeHub {
				if err := EnsureServing(ctx, mgr.GetClient(), mgr.GetAPIReader(), authority, opts.TriageNamespace,
					ServingOf(opts.Mode, opts.TriageNamespace)); err != nil {
					logf.FromContext(ctx).Error(err, "ensure the certificates of the triage plane's servers, trying again")
				}
			}
		}, apiServerResync)
		return nil
	})); err != nil {
		return fmt.Errorf("add the registration of the API servers: %w", err)
	}
	return nil
}

// registerDeployer sets up the Collector controller, the deployer, which runs each collector from
// its package, with the certificates that authority issues, checks it through pool, tells each of runtimes of it, and
// keeps its Conflicted condition by what conflicts says, unless it is nil.
//
// It adds the deployer's scheduler, which fires the collectors' schedules through pool, with the
// context that clusterContext builds. A fire for run now that failed fires again after a resync. The
// scheduler is a runnable that the manager runs on its leader only, as it runs the deployer: two
// replicas would fire each schedule twice.
func registerDeployer(mgr ctrl.Manager, opts Options, resync time.Duration, authority *certs.Authority,
	pool *collectorclient.Pool, clusterContext func(context.Context) (*collectorv1beta1.Context, error),
	conflicts func(collector string) string, runtimes ...configcontroller.CollectorRuntime) error {
	scheduleClock := opts.ScheduleClock
	if scheduleClock == nil {
		scheduleClock = clock.RealClock{}
	}
	scheduler := configcontroller.NewScheduler(pool, clusterContext, resync, scheduleClock)
	if err := mgr.Add(scheduler); err != nil {
		return fmt.Errorf("add the scheduler of the collectors: %w", err)
	}
	if err := (&configcontroller.CollectorReconciler{
		Client:            mgr.GetClient(),
		Scheme:            mgr.GetScheme(),
		APIReader:         mgr.GetAPIReader(),
		Recorder:          mgr.GetEventRecorder(eventSource),
		Authority:         authority,
		Pool:              pool,
		OperatorNamespace: opts.OperatorNamespace,
		Resync:            resync,
		Now:               opts.CollectorClock,
		Scheduler:         scheduler,
		Role:              opts.Mode.Role(),
		Runtimes:          runtimes,
		Conflicts:         conflicts,
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("set up the Collector controller: %w", err)
	}
	return nil
}

// orDefault returns d, or def when d is zero.
func orDefault(d, def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return d
}
