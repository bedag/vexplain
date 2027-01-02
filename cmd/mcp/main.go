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
// /mcp over HTTPS, to callers that present a ServiceAccount token for the audience vexplain-mcp, and it keeps
// the status of the MCPServers. It keeps no state: what it knows is in the Kubernetes API and the hub API server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"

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
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/identity"
	ledgerapi "github.com/bedag/vexplain/internal/agent/ledger/api"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/serving"
	"github.com/bedag/vexplain/internal/fleetclient"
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
	utilruntime.Must(configv1beta1.AddToScheme(scheme))
	utilruntime.Must(triagev1alpha1.AddToScheme(scheme))
}

// options are what the flags set.
type options struct {
	bindAddress       string
	metricsAddress    string
	certFile, keyFile string
	authorityFile     string
	operatorNamespace string
	namespace         string
	builtinRunner     string
	// authenticationConfig is the file of the identity providers that people sign in with, and externalURL the URL
	// of /mcp as they reach it; oauthScopes are the scopes that a client is told to ask for, comma-separated.
	authenticationConfig string
	externalURL          string
	oauthScopes          string
	// investigationNamespace is where an Investigation goes that a person starts without naming a namespace.
	investigationNamespace string
	// ownerLink is the URL of the table of a value's workloads with their owners, with {value} where the value goes.
	ownerLink string
}

func (o *options) addFlags(flags *flag.FlagSet) {
	flags.StringVar(&o.bindAddress, "bind-address", ":8443", "The address that /mcp is served on, over HTTPS.")
	flags.StringVar(&o.metricsAddress, "metrics-bind-address", ":8444", "The address that the metrics are served on, "+
		"over HTTPS and for a token that may read /metrics. 0 serves none.")
	flags.StringVar(&o.certFile, "tls-cert-file", "", "The file of the serving certificate. Required.")
	flags.StringVar(&o.keyFile, "tls-private-key-file", "", "The file of the serving certificate's key. Required.")
	flags.StringVar(&o.authorityFile, "authority-bundle-file", "", "The file of the PEM bundle of vexplain's own "+
		"authority. With it, an MCPServer that names no caBundle is checked against the bundle beside the system's roots.")
	flags.StringVar(&o.operatorNamespace, "operator-namespace", "vexplain-hub", "The hub's namespace, which "+
		"holds the ConfigMaps of instructions. Required.")
	flags.StringVar(&o.namespace, "namespace", "vexplain-triage", "The namespace that vexplain-mcp runs in, which "+
		"holds the Secrets of the MCP servers' headers and vexplain's own runner. Required.")
	flags.StringVar(&o.builtinRunner, "builtin-runner", "vexplain-agent",
		"The ServiceAccount of vexplain's own runner, in the namespace of --namespace.")
	flags.StringVar(&o.authenticationConfig, "authentication-config", "", "The file of the identity providers that "+
		"people sign in with, in the format of the API server's AuthenticationConfiguration. Without it, only "+
		"Kubernetes ServiceAccounts are taken.")
	flags.StringVar(&o.externalURL, "external-url", "", "The URL of /mcp as people reach it, such as "+
		"https://vexplain-mcp.example/mcp. Required with --authentication-config.")
	flags.StringVar(&o.oauthScopes, "oauth-scopes", defaultScopes, "The scopes, comma-separated, that a client is "+
		"told to ask the identity provider for. No token is refused for lacking one.")
	flags.StringVar(&o.investigationNamespace, "investigation-namespace", "", "The namespace of the Investigations "+
		"that people start without naming one. Without it, each call names its namespace.")
	flags.StringVar(&o.ownerLink, "owner-link", "", "The URL of a table that shows a person who owns the workloads of a "+
		"value, with {value} where the value goes, such as "+
		"https://grafana.example/d/vexplain-vulnerability?var-vulnerability={value}. With it, find_cases links there.")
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

// cacheOptions returns the options of the manager's cache. Of the ConfigMaps it holds those of operatorNamespace alone,
// the hub's, where the instructions are, and of the Secrets those of namespace alone, its own, that carry the label of
// the MCP servers' headers: the model's key is in that namespace too, and stays out of this process. Neither namespace
// may be empty: to the cache, an empty one means every namespace. The cache's informers read their lists in pages.
func cacheOptions(operatorNamespace, namespace string) cache.Options {
	return cache.Options{NewInformer: fleetclient.NewInformer, ByObject: map[client.Object]cache.ByObject{
		&corev1.ConfigMap{}: {Namespaces: map[string]cache.Config{operatorNamespace: {}}},
		&corev1.Secret{}: {Namespaces: map[string]cache.Config{namespace: {}},
			Label: labels.SelectorFromSet(labels.Set{configv1beta1.LabelMCPHeaders: "true"})},
	}}
}

// What run wires that no package below asks for itself: the review of every caller's token, the ledger in the hub API
// server, whose entries are created and listed, never read from a cache, and the OperatorConfig, which says whether
// the agent is disabled, from the cache, which lists and watches and sends no get.
// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=create
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=ledgerentries,verbs=create;list
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=operatorconfigs,verbs=list;watch

// The hub's evidence, which the case tools and query_evidence read: its Hub lists the records of a case, and watches
// their metadata for the triage controller. It reads no record by name.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=hubevidences,verbs=list;watch

// The Rules that a playbook reads its evidence types from, and the Spokes, whose names are the clusters that the hub
// serves: find_cases tells which collectors a playbook depends on, and which cluster has none, from the cache.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=rules;spokes,verbs=list;watch

// The collectors' heartbeats, which its Hub lists and watches for what each declares and whether its streams are fresh.
// +kubebuilder:rbac:groups=fleet.vexplain.bedag.ch,resources=collectorheartbeats,verbs=get;list;watch

// cached are the kinds that the server reads through the manager's cache. Their informers start, and sync, before
// anything is served: a call must not be the first to find that a kind can't be listed.
var cached = []client.Object{
	&configv1alpha1.AgentProfile{}, &configv1beta1.Playbook{}, &configv1alpha1.MCPServer{},
	&configv1beta1.OperatorConfig{}, &configv1beta1.Rule{}, &configv1beta1.Spoke{}, &triagev1alpha1.Investigation{},
	&corev1.ConfigMap{}, &corev1.Secret{},
}

// defaultScopes are what a client is told to ask for unless --oauth-scopes says otherwise.
const defaultScopes = "openid,profile"

// run serves vexplain-mcp until ctx ends. It checks the options before it reads the cluster's configuration with
// config, so that a missing certificate stops it before anything is asked or served.
func run(ctx context.Context, config func() (*rest.Config, error), o options) error {
	switch {
	case o.certFile == "" || o.keyFile == "":
		return errors.New("--tls-cert-file and --tls-private-key-file are required: vexplain-mcp serves over HTTPS alone")
	case o.operatorNamespace == "":
		return errors.New("--operator-namespace is empty")
	case o.namespace == "":
		return errors.New("--namespace is empty")
	}
	if o.authenticationConfig == "" && (o.externalURL != "" || o.oauthScopes != "" && o.oauthScopes != defaultScopes) {
		// Without the file nobody is told where to sign in, so these would be ignored without a word.
		return errors.New("--external-url and --oauth-scopes need --authentication-config")
	}
	if o.authenticationConfig != "" {
		if external, err := url.Parse(o.externalURL); err != nil || external.Scheme != "https" || external.Host == "" ||
			external.Path != "/mcp" ||
			external.RawQuery != "" || external.Fragment != "" || external.User != nil {
			return errors.New("--external-url must be the https URL of /mcp, such as https://vexplain-mcp.example/mcp, " +
				"with --authentication-config")
		}
	}
	if err := checkOwnerLink(o.ownerLink); err != nil {
		return err
	}
	restConfig, err := config()
	if err != nil {
		return fmt.Errorf("read the cluster's configuration: %w", err)
	}
	// Before any informer starts: vexplain's API servers keep no watch cache, and its informers list in pages.
	fleetclient.NoWatchList()
	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{
		Scheme: scheme,
		Cache:  cacheOptions(o.operatorNamespace, o.namespace),
		// As the manager's: over HTTPS with a certificate of its own making, to a caller whose token may read /metrics.
		Metrics: metricsserver.Options{BindAddress: o.metricsAddress, SecureServing: true,
			FilterProvider: filters.WithAuthenticationAndAuthorization},
	})
	if err != nil {
		return fmt.Errorf("build the manager: %w", err)
	}
	// One client of the hub API server, uncached: a cache would hold every entry of every run's ledger, and a run
	// must read its own entries as soon as they are written.
	hub, err := fleetclient.New(mgr.GetConfig(), mgr.GetRESTMapper())
	if err != nil {
		return fmt.Errorf("build the client of the hub API server: %w", err)
	}
	// Every replica reads the hub's evidence with a catalog of its own, which it keeps from the heartbeats.
	hubEvidence := evidence.NewHub(hub, clock.RealClock{})
	if err := mgr.Add(hubEvidence); err != nil {
		return fmt.Errorf("add the reader of the hub's evidence: %w", err)
	}
	// The servers that vexplain ships show a certificate of vexplain's own authority, and their MCPServers name no
	// bundle: the manager publishes it only once it runs.
	forwarder := gateway.New(mgr.GetClient(), o.namespace).TrustAuthority(o.authorityFile)
	// One replica runs, without leader election: a lost lease would end the process, which serves every run.
	reconciler := &gateway.MCPServerReconciler{Client: mgr.GetClient(), Gateway: forwarder}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		return fmt.Errorf("set up the MCPServer controller: %w", err)
	}
	server := mcpserver.New(mcpserver.Options{
		Client: mgr.GetClient(),
		Reader: mgr.GetAPIReader(),
		Hub:    hub,
		// A SubjectAccessReview is created, never read, so the cache the client reads from is no part of it.
		Authorizer: mgr.GetClient(),
		Ledger:     ledgerapi.New(hub),
		Evidence:   hubEvidence,
		Collectors: hubEvidence,
		Forwarder:  forwarder,
		Disabled: func(ctx context.Context) (bool, error) {
			effective, err := settings.Load(ctx, mgr.GetClient())
			return effective.AgentDisabled, err
		},
		BuiltinRunner:     identity.ServiceAccountName(o.namespace, o.builtinRunner),
		OperatorNamespace: o.operatorNamespace,
		Clock:             clock.RealClock{},
		// It writes only in a person's name, from its own configuration, with the manager's mapper, so that no write
		// asks the discovery.
		Config:                 mgr.GetConfig(),
		Mapper:                 mgr.GetRESTMapper(),
		InvestigationNamespace: o.investigationNamespace,
		OwnerLink:              o.ownerLink,
	})

	// The manager renews the certificate in its Secret, and the watcher serves the files as they are now.
	certificate, err := certwatcher.New(o.certFile, o.keyFile)
	if err != nil {
		return fmt.Errorf("read the serving certificate: %w", err)
	}
	if err := mgr.Add(certificate); err != nil {
		return fmt.Errorf("add the watcher of the serving certificate: %w", err)
	}
	var providers *identity.Providers
	var metadata *mcpserver.Metadata
	if o.authenticationConfig != "" {
		if providers, err = identity.LoadProviders(ctx, o.authenticationConfig); err != nil {
			return fmt.Errorf("read the identity providers: %w", err)
		}
		metadata = &mcpserver.Metadata{Resource: o.externalURL, Issuers: providers.Issuers(),
			Scopes: splitScopes(o.oauthScopes)}
	}
	// The server serves /mcp to a request with a token, and the metadata of where to sign in to anybody.
	if err := mgr.Add(&serving.Server{
		Name:        "mcp",
		Address:     o.bindAddress,
		Informers:   mgr.GetCache(),
		Cached:      cached,
		Certificate: certificate.GetCertificate,
		Handler:     server.Handler(identity.Verifier(mgr.GetClient(), identity.AudienceMCP, providers), metadata),
	}); err != nil {
		return fmt.Errorf("add the server: %w", err)
	}
	setupLog.Info("Starting vexplain-mcp", "address", o.bindAddress)
	return mgr.Start(ctx)
}

// checkOwnerLink refuses a link to the owners, where there is one, that no value makes a URL of a web page.
func checkOwnerLink(link string) error {
	if link == "" {
		return nil
	}
	// A {value} in the host is no URL.
	if u, err := url.Parse(link); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" ||
		!strings.Contains(link, "{value}") {
		return errors.New("--owner-link must be a URL with {value} where the value goes, such as " +
			"https://grafana.example/d/vexplain-vulnerability?var-vulnerability={value}")
	}
	return nil
}

// splitScopes returns the comma-separated scopes without the blanks around them, and without empty entries.
func splitScopes(list string) []string {
	var scopes []string
	for scope := range strings.SplitSeq(list, ",") {
		if scope = strings.TrimSpace(scope); scope != "" {
			scopes = append(scopes, scope)
		}
	}
	return scopes
}
