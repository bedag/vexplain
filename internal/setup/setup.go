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
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/util/wait"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/certs"
	"github.com/bedag/vexplain/internal/collectorclient"
	configcontroller "github.com/bedag/vexplain/internal/controller/config"
	"github.com/bedag/vexplain/internal/controller/hub"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	hubconfig "github.com/bedag/vexplain/internal/controller/hub/config"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
	"github.com/bedag/vexplain/internal/remote"
	collectorv1alpha1 "github.com/bedag/vexplain/sdk/api/collector/v1alpha1"
)

// defaultCollectorResync is how often the Collector controller checks each collector when Options does not say.
const defaultCollectorResync = 30 * time.Second

// eventSource is the name that the operator's events carry as their reporting controller.
const eventSource = "vexplain"

var (
	schemeBuilder = runtime.NewSchemeBuilder(
		clientgoscheme.AddToScheme,
		configv1alpha1.AddToScheme,
		fleetv1alpha1.AddToScheme,
	)
	// AddToScheme adds every API that the operator uses to a scheme: the built-in kinds and the
	// operator's own groups. cmd/main.go and the envtest suites build their schemes with it, so a
	// new group is added in one place.
	AddToScheme = schemeBuilder.AddToScheme
)

// CacheOptions returns the options of the manager's cache. It holds no Secret: the manager reads
// the Secrets of its certificates through the API reader, and so the Secrets of the MCP collectors'
// headers, which it lists by their label vexplain.bedag.ch/mcp-headers=true. It never reads the LLM keys, so their
// values stay out of the manager's memory, and it reads no Secret outside its namespace.
//
// It holds the Deployments, Services, service accounts and pods of operatorNamespace only, where the
// deployer runs the collectors, so the operator needs no right on them elsewhere: the collectors
// read the pods of the cluster, and the operator doesn't (design 5.5).
//
// It holds the ClusterRoles, ClusterRoleBindings, and the Roles and RoleBindings of
// operatorNamespace, that carry the collector label: those through which the deployer grants the
// collectors what they declare. The deployer reads the ceilings, which carry no such label, through
// the API reader. The operator holds the ceilings, whose rules reach Secrets and pods across the
// cluster, only because Kubernetes lets it grant no more than it holds, and it
// reads nothing through them. Its own rights never include the escalate or the bind verb.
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
			&corev1.Service{}:            inOperatorNamespace,
			&corev1.ServiceAccount{}:     inOperatorNamespace,
			&corev1.Pod{}:                inOperatorNamespace,
			&rbacv1.ClusterRole{}:        granted,
			&rbacv1.ClusterRoleBinding{}: granted,
			&rbacv1.Role{}:               grantedInOperatorNamespace,
			&rbacv1.RoleBinding{}:        grantedInOperatorNamespace,
		},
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
	// HTTPClient is the HTTP client of the requests to the MCP collectors' servers, which the deployer
	// checks. Nil means http.DefaultTransport, which honours HTTPS_PROXY and NO_PROXY. A test passes
	// the client of its TLS test server.
	HTTPClient *http.Client
	// Mode says which roles the manager runs. The zero value means ModeHubAndSpoke.
	Mode Mode
	// SpokeTokenLifetime is how long a token that the hub asks a spoke for lives; the hub renews it at half its
	// lifetime. Zero means DefaultSpokeTokenLifetime.
	SpokeTokenLifetime time.Duration
}

// The lifetime of the hub's tokens for its spokes: a day by default, and 10 minutes at least, the least that
// TokenRequest gives.
const (
	DefaultSpokeTokenLifetime = 24 * time.Hour
	MinSpokeTokenLifetime     = 10 * time.Minute
)

// Register sets up the controllers of the manager that its mode runs (Mode): the OperatorConfig controller, the
// Collector controller with its scheduler, and, with the hub role, the Spoke controller, the engine,
// which judges the hub's evidence with the playbooks, with the Rule and Playbook controllers that compile them, and the
// report builder, which writes each resource's report from the engine's results. Those of the hub role are the code of
// internal/controller/hub and the packages below it, whose rights are the role manager-hub, which only the installs
// that run the hub bind. It creates no Collector: the install does. It runs no ModelConfig and no AgentProfile
// controller. It checks opts before it uses the manager.
func Register(mgr ctrl.Manager, opts Options) error {
	if opts.OperatorNamespace == "" {
		// To a cache, "" means every namespace, so the Secrets would come from the whole cluster.
		return errors.New("the operator namespace is empty")
	}
	if _, err := ParseMode(string(opts.Mode)); err != nil {
		return err
	}
	runsHub := opts.Mode.Runs(configv1alpha1.CollectorRoleHub)
	collectorResync := opts.CollectorResync
	if collectorResync == 0 {
		collectorResync = defaultCollectorResync
	}

	if err := (&configcontroller.OperatorConfigReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("set up the OperatorConfig controller: %w", err)
	}
	// The connection to the spokes that the Spokes record, whose tokens the hub renews there, is the hub's.
	if runsHub {
		if err := (&hubconfig.SpokeReconciler{
			Client:            mgr.GetClient(),
			Scheme:            mgr.GetScheme(),
			APIReader:         mgr.GetAPIReader(),
			OperatorNamespace: opts.OperatorNamespace,
			Renewer: &remote.Renewer{Client: mgr.GetClient(), Namespace: opts.OperatorNamespace,
				Lifetime: orDefault(opts.SpokeTokenLifetime, DefaultSpokeTokenLifetime)},
		}).SetupWithManager(mgr); err != nil {
			return fmt.Errorf("set up the Spoke controller: %w", err)
		}
		// One client of the hub's own cluster, uncached, so that no result and no report enters the manager's cache,
		// and one provider of the hub's clusters over it, which the report builder writes the reports through and the
		// Playbook controller asks whether a kind exists.
		c, err := clusters.NewClient(mgr.GetConfig(), mgr.GetRESTMapper())
		if err != nil {
			return fmt.Errorf("build the client of the hub's own cluster: %w", err)
		}
		local := clusters.Local{Settings: mgr.GetClient(), Client: c}
		if err := registerEngine(mgr, local); err != nil {
			return err
		}
		if err := registerReports(mgr, c, local); err != nil {
			return err
		}
	}
	// One certificate authority for the process, which its first use loads from its Secret, whether the
	// deployer's or the pool's, and one pool of connections to the collectors, which presents the client
	// certificate that the authority issues. Whatever calls the collectors uses the pool. The authority
	// reads its Secret and the collectors' TLS Secrets through the API reader, since the manager's cache
	// doesn't hold them.
	authority := certs.NewAuthority(mgr.GetClient(), mgr.GetAPIReader(), opts.OperatorNamespace, time.Now)
	pool := collectorclient.NewPool(authority.ClientTLS, opts.OperatorNamespace)
	if opts.CollectorDialer != nil {
		pool.Dialer = opts.CollectorDialer
	}
	// The MCP collectors' servers, which the deployer checks. The Secrets of their headers are listed through the API
	// reader, by their label, since the manager's cache doesn't hold them.
	mcpPool := &collectorclient.MCPPool{Reader: mgr.GetClient(), Secrets: mgr.GetAPIReader(),
		Namespace: opts.OperatorNamespace, HTTPClient: opts.HTTPClient}
	// What vexplain tells its collectors about the cluster, which each fire of the scheduler carries.
	clusterContext := collectorclient.ClusterContext(mgr.GetClient(), opts.OperatorNamespace)
	if err := registerAPIServers(mgr, opts, authority); err != nil {
		return err
	}
	return registerDeployer(mgr, opts, collectorResync, authority, pool, mcpPool, clusterContext)
}

// registerEngine adds the engine, which runs on the leader and waits for the hub API server, the Rule controller, and
// the Playbook controller, which hands the engine each playbook's plan and compiles again the playbooks that a change
// of the engine's catalog concerns. A kind exists for the Playbook controller when one of provider's clusters serves it.
func registerEngine(mgr ctrl.Manager, provider clusters.Clusters) error {
	engine := hub.New(mgr, hub.Options{})
	if err := mgr.Add(engine); err != nil {
		return fmt.Errorf("add the engine: %w", err)
	}
	if err := (&hubconfig.RuleReconciler{
		Client: mgr.GetClient(),
		Scheme: mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("set up the Rule controller: %w", err)
	}
	if err := (&hubconfig.PlaybookReconciler{
		Client:  mgr.GetClient(),
		Scheme:  mgr.GetScheme(),
		Catalog: engine.Catalog(),
		Kinds:   clusters.Kinds(provider),
		Plans:   engine,
		Changes: engine.PlaybookChanges(),
	}).SetupWithManager(mgr); err != nil {
		return fmt.Errorf("set up the Playbook controller: %w", err)
	}
	return nil
}

// registerReports adds the report builder, which runs on the leader and waits for the hub API server: it keeps the
// reports of provider's clusters equal to the hub's results, which it reads through results.
func registerReports(mgr ctrl.Manager, results client.WithWatch, provider clusters.Clusters) error {
	if err := mgr.Add(reports.New(reports.Options{Results: results, Clusters: provider})); err != nil {
		return fmt.Errorf("add the report builder: %w", err)
	}
	return nil
}

// apiServerResync is how often the manager looks again at the API servers' certificates and APIServices.
const apiServerResync = time.Minute

// registerAPIServers adds the runnable that issues the API servers' certificates and sets their APIServices'
// caBundle, at once and every minute. It runs on the leader. Every cluster runs a spoke server, and the hub
// install includes the default one; the hub server only where the mode runs the hub role.
func registerAPIServers(mgr ctrl.Manager, opts Options, authority *certs.Authority) error {
	servers := []APIServer{SpokeAPIServer}
	if opts.Mode.Runs(configv1alpha1.CollectorRoleHub) {
		servers = append(servers, HubAPIServer)
	}
	if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		wait.UntilWithContext(ctx, func(ctx context.Context) {
			if err := EnsureAPIServers(ctx, mgr.GetClient(), mgr.GetAPIReader(), authority, servers); err != nil {
				logf.FromContext(ctx).Error(err, "ensure the API servers' certificates and APIServices, trying again")
			}
		}, apiServerResync)
		return nil
	})); err != nil {
		return fmt.Errorf("add the registration of the API servers: %w", err)
	}
	return nil
}

// registerDeployer sets up the Collector controller, the deployer, which runs each collector from
// its package, with the certificates that authority issues, and checks it through pool, or checks the
// server of an MCP collector through mcpPool.
//
// It adds the deployer's scheduler, which fires the collectors' schedules through pool, with the
// context that clusterContext builds. A fire for run now that failed fires again after a resync. The
// scheduler is a runnable that the manager runs on its leader only, as it runs the deployer: two
// replicas would fire each schedule twice.
func registerDeployer(mgr ctrl.Manager, opts Options, resync time.Duration, authority *certs.Authority,
	pool *collectorclient.Pool, mcpPool *collectorclient.MCPPool,
	clusterContext func(context.Context) (*collectorv1alpha1.Context, error)) error {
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
		MCP:               mcpPool,
		OperatorNamespace: opts.OperatorNamespace,
		Resync:            resync,
		Now:               opts.CollectorClock,
		Scheduler:         scheduler,
		Runs:              opts.Mode.Runs,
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
