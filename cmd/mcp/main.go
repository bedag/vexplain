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

// Command mcp is vexplain-mcp: the MCP server through which an agent does everything for a case. Every replica serves
// /mcp over HTTPS, to callers that present a ServiceAccount token for the audience vexplain-mcp, and the leader keeps
// the status of the MCPServers. It keeps no state: what it knows is in the Kubernetes API and the hub API server.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/identity"
	ledgerapi "github.com/bedag/vexplain/internal/agent/ledger/api"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/controller/hub/clusters"
	"github.com/bedag/vexplain/internal/settings"
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	// The kinds of the Kubernetes API that vexplain-mcp reads and writes. The hub's kinds are in the scheme of the
	// hub's client, which is another.
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(configv1alpha1.AddToScheme(scheme))
	utilruntime.Must(triagev1alpha1.AddToScheme(scheme))
}

// options are what the flags set.
type options struct {
	bindAddress       string
	certFile, keyFile string
	authorityFile     string
	operatorNamespace string
	builtinRunner     string
	leaderElect       bool
}

func (o *options) addFlags(flags *flag.FlagSet) {
	flags.StringVar(&o.bindAddress, "bind-address", ":8443", "The address that /mcp is served on, over HTTPS.")
	flags.StringVar(&o.certFile, "tls-cert-file", "", "The file of the serving certificate. Required.")
	flags.StringVar(&o.keyFile, "tls-private-key-file", "", "The file of the serving certificate's key. Required.")
	flags.StringVar(&o.authorityFile, "authority-bundle-file", "", "The file of the PEM bundle of vexplain's own "+
		"authority. With it, an MCPServer that names no caBundle is checked against the bundle beside the system's roots.")
	flags.StringVar(&o.operatorNamespace, "operator-namespace", "vexplain-system", "The operator's namespace, which "+
		"holds the ConfigMaps of instructions, the Secrets of the MCP servers' headers and vexplain's own runner.")
	flags.StringVar(&o.builtinRunner, "builtin-runner", "vexplain-agent",
		"The ServiceAccount of vexplain's own runner, in the operator's namespace.")
	flags.BoolVar(&o.leaderElect, "leader-elect", false,
		"Keep the MCPServers' status on one replica at a time. Every replica serves /mcp.")
}

func main() {
	var o options
	o.addFlags(flag.CommandLine)
	zapOptions := zap.Options{Development: true}
	zapOptions.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zapOptions)))

	if err := run(ctrl.SetupSignalHandler(), ctrl.GetConfig, o); err != nil {
		setupLog.Error(err, "vexplain-mcp stopped")
		os.Exit(1)
	}
}

// cacheOptions returns the options of the manager's cache. Of the ConfigMaps and the Secrets it holds those of the
// operator's namespace alone, where instructions and headers are, and of the Secrets there only those that carry the
// label of the MCP servers' headers: the model's key and the authority's key are in that namespace too, and stay out
// of this process. operatorNamespace must not be empty: to the cache, an empty namespace means every namespace.
func cacheOptions(operatorNamespace string) cache.Options {
	inOperatorNamespace := map[string]cache.Config{operatorNamespace: {}}
	return cache.Options{ByObject: map[client.Object]cache.ByObject{
		&corev1.ConfigMap{}: {Namespaces: inOperatorNamespace},
		&corev1.Secret{}: {Namespaces: inOperatorNamespace,
			Label: labels.SelectorFromSet(labels.Set{configv1alpha1.LabelMCPHeaders: "true"})},
	}}
}

// What run wires that no package below asks for itself: the review of every caller's token, the ledger in the hub API
// server, whose entries are created and listed, never read from a cache, and the OperatorConfig, which says whether
// the agent is disabled, from the cache, which lists and watches and sends no get.
// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=create
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=ledgerentries,verbs=create;list
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=operatorconfigs,verbs=list;watch

// The lease of the leader, and the events that the election records on it, in the operator's namespace. The manager's
// own lease is there too, so vexplain-mcp reads and renews its lease by name; no rule can limit a create to a name.
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=create,namespace=vexplain-system
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=get;update,resourceNames=mcp.vexplain.bedag.ch,namespace=vexplain-system
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch,namespace=vexplain-system

// leaderLease is the name of the leader's lease, which the role names.
const leaderLease = "mcp.vexplain.bedag.ch"

// cached are the kinds that the server reads through the manager's cache. Their informers start, and sync, before
// anything is served: a call must not be the first to find that a kind can't be listed.
var cached = []client.Object{
	&configv1alpha1.AgentProfile{}, &configv1alpha1.Playbook{}, &configv1alpha1.MCPServer{},
	&configv1alpha1.OperatorConfig{}, &triagev1alpha1.Investigation{}, &corev1.ConfigMap{}, &corev1.Secret{},
}

// syncTimeout is how long the informers of the cached kinds get to sync, all together. It ends before the liveness
// probe gives up on a pod, so that a kind that can't sync stops the process with an error that names it.
const syncTimeout = 30 * time.Second

// informers is the part of the manager's cache that starts the informer of a kind and waits for its first sync.
type informers interface {
	GetInformer(ctx context.Context, obj client.Object, opts ...cache.InformerGetOption) (cache.Informer, error)
}

// synced starts the informer of every cached kind and waits until each has synced. A kind that doesn't sync within
// the time, as one that the role doesn't let the cache list or whose CRD isn't installed, is an error that names it.
func synced(ctx context.Context, from informers, within time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	for _, kind := range cached {
		if _, err := from.GetInformer(ctx, kind); err != nil {
			return fmt.Errorf("the cache of %T did not sync, so nothing is served: %w", kind, err)
		}
	}
	return nil
}

// run serves vexplain-mcp until ctx ends. It checks the options before it reads the cluster's configuration with
// config, so that a missing certificate stops it before anything is asked or served.
func run(ctx context.Context, config func() (*rest.Config, error), o options) error {
	switch {
	case o.certFile == "" || o.keyFile == "":
		return errors.New("--tls-cert-file and --tls-private-key-file are required: vexplain-mcp serves over HTTPS alone")
	case o.operatorNamespace == "":
		return errors.New("--operator-namespace is empty")
	}
	restConfig, err := config()
	if err != nil {
		return fmt.Errorf("read the cluster's configuration: %w", err)
	}
	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{
		Scheme: scheme,
		Cache:  cacheOptions(o.operatorNamespace),
		// The default would serve metrics in the clear on :8080, and vexplain-mcp has none of its own yet.
		Metrics:                 metricsserver.Options{BindAddress: "0"},
		LeaderElection:          o.leaderElect,
		LeaderElectionID:        leaderLease,
		LeaderElectionNamespace: o.operatorNamespace,
	})
	if err != nil {
		return fmt.Errorf("build the manager: %w", err)
	}
	// One client of the hub API server, uncached: a cache would hold every entry of every run's ledger, and a run
	// must read its own entries as soon as they are written.
	hub, err := clusters.NewClient(mgr.GetConfig(), mgr.GetRESTMapper())
	if err != nil {
		return fmt.Errorf("build the client of the hub API server: %w", err)
	}
	// The servers that vexplain ships show a certificate of vexplain's own authority, and their MCPServers name no
	// bundle: the manager publishes it only once it runs.
	forwarder := gateway.New(mgr.GetClient(), o.operatorNamespace).TrustAuthority(o.authorityFile)
	// A controller runs on the leader alone, so one replica asks each MCP server for its tools and writes its status.
	reconciler := &gateway.MCPServerReconciler{Client: mgr.GetClient(), Gateway: forwarder}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		return fmt.Errorf("set up the MCPServer controller: %w", err)
	}
	server := mcpserver.New(mcpserver.Options{
		Client: mgr.GetClient(),
		Reader: mgr.GetAPIReader(),
		Hub:    hub,
		Ledger: ledgerapi.New(hub),
		// Nothing reads the hub's evidence yet, so a case is served only for a playbook that names none.
		Evidence:  evidence.Unserved{},
		Forwarder: forwarder,
		Disabled: func(ctx context.Context) (bool, error) {
			effective, err := settings.Load(ctx, mgr.GetClient())
			return effective.AgentDisabled, err
		},
		BuiltinRunner:     identity.ServiceAccountName(o.operatorNamespace, o.builtinRunner),
		OperatorNamespace: o.operatorNamespace,
		Clock:             clock.RealClock{},
	})

	// The manager renews the certificate in its Secret, and the watcher serves the files as they are now.
	certificate, err := certwatcher.New(o.certFile, o.keyFile)
	if err != nil {
		return fmt.Errorf("read the serving certificate: %w", err)
	}
	if err := mgr.Add(certificate); err != nil {
		return fmt.Errorf("add the watcher of the serving certificate: %w", err)
	}
	if err := mgr.Add(&serving{
		address:     o.bindAddress,
		informers:   mgr.GetCache(),
		certificate: certificate.GetCertificate,
		handler:     handler(server.Handler(identity.Verifier(mgr.GetClient(), identity.AudienceMCP))),
	}); err != nil {
		return fmt.Errorf("add the server: %w", err)
	}
	setupLog.Info("Starting vexplain-mcp", "address", o.bindAddress)
	return mgr.Start(ctx)
}

// handler returns what the address serves: served, which serves /mcp to a request with a token and knows no other
// path, and beside it the path of the kubelet's probes, which carry no token. A probe learns that the server answers,
// and nothing else.
func handler(served http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", served)
	mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	return mux
}

// serving serves the handler over HTTPS on every replica, whoever leads. The manager starts it once its cache has
// started, and it listens only once the informer of every cached kind has synced: until then the address refuses
// connections, the pod isn't ready, and no call waits for a cache.
type serving struct {
	address     string
	informers   informers
	certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	handler     http.Handler
}

// Start waits for the cached kinds, then listens on the address and serves until ctx ends, and lets the calls in
// flight finish. A kind that doesn't sync is its error, which stops the manager, and with it the process.
func (s *serving) Start(ctx context.Context) error {
	if err := synced(ctx, s.informers, syncTimeout); err != nil {
		return err
	}
	listener, err := tls.Listen("tcp", s.address, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.certificate})
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.address, err)
	}
	return (&manager.Server{
		Name:     "mcp",
		Server:   &http.Server{Handler: s.handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute},
		Listener: listener,
	}).Start(ctx)
}

// NeedLeaderElection says that every replica serves.
func (*serving) NeedLeaderElection() bool { return false }
