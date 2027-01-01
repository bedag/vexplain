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

package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	"github.com/bedag/vexplain/internal/fleetclient"
	"github.com/bedag/vexplain/internal/setup"
	// +kubebuilder:scaffold:imports
)

const (
	// operatorNamespaceEnv names the environment variable that holds the operator's namespace.
	// The manager Deployment sets it from the pod's own namespace.
	operatorNamespaceEnv = "POD_NAMESPACE"
	// defaultOperatorNamespace is the operator's namespace when the variable is not set, for
	// example when running outside the cluster.
	defaultOperatorNamespace = "vexplain-system"
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

// leaderElectionID is the Lease of the manager of the mode: the hub's and the spoke's managers may share a
// namespace, and each leads on its own.
func leaderElectionID(m setup.Mode) string {
	return strings.ToLower(string(m)) + ".vexplain.bedag.ch"
}

// optionsFromEnvironment returns the options of setup.Register that the manager's environment
// sets, which getenv reads, the mode that the flag --mode names, the lifetime of the hub's tokens for its spokes
// that --spoke-token-lifetime gives, the namespace of the triage plane's servers that --triage-namespace gives, and the
// addresses of vexplain-mcp and vexplain-agent that --mcp-url and --agent-url give. An empty variable counts as one
// that isn't set. It fails for a mode that doesn't parse, and for a lifetime shorter than TokenRequest gives.
func optionsFromEnvironment(getenv func(string) string, modeFlag string, spokeTokenLifetime time.Duration,
	triageNamespace, mcpURL, agentURL string) (setup.Options, error) {
	mode, err := setup.ParseMode(modeFlag)
	if err != nil {
		return setup.Options{}, err
	}
	if spokeTokenLifetime < setup.MinSpokeTokenLifetime {
		return setup.Options{}, fmt.Errorf("--spoke-token-lifetime %s is shorter than %s, the least that TokenRequest gives",
			spokeTokenLifetime, setup.MinSpokeTokenLifetime)
	}
	opts := setup.Options{
		OperatorNamespace:  getenv(operatorNamespaceEnv),
		Mode:               mode,
		SpokeTokenLifetime: spokeTokenLifetime,
		TriageNamespace:    triageNamespace,
		MCPURL:             mcpURL,
		AgentURL:           agentURL,
	}
	if opts.OperatorNamespace == "" {
		opts.OperatorNamespace = defaultOperatorNamespace
	}
	return opts, nil
}

func init() {
	utilruntime.Must(setup.AddToScheme(scheme))
	// kubebuilder adds the scheme of a new API group at the marker below. Move it into
	// setup.AddToScheme, so that the envtest suites register it too.
	// +kubebuilder:scaffold:scheme
}

// nolint:gocyclo
func main() {
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var tlsOpts []func(*tls.Config)
	var mode string
	var spokeTokenLifetime time.Duration
	var triageNamespace, mcpURL, agentURL string
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.StringVar(&mode, "mode", "", "The role this manager runs: Hub or Spoke. It is required.")
	flag.DurationVar(&spokeTokenLifetime, "spoke-token-lifetime", setup.DefaultSpokeTokenLifetime,
		"How long a token that the hub asks a spoke for lives, 10m at least. The hub renews it at half its lifetime.")
	flag.StringVar(&triageNamespace, "triage-namespace", "", "The namespace of vexplain-mcp, vexplain-agent and the "+
		"advisories server, into which the hub writes their certificates. Without it, it writes none.")
	flag.StringVar(&mcpURL, "mcp-url", "", "The address of vexplain-mcp, which the hub tells a runner to read its case "+
		"from. The agent's own --mcp-url is the same.")
	flag.StringVar(&agentURL, "agent-url", "", "The address of vexplain-agent, which the hub hands the cases of its own "+
		"runner to.")
	opts := zap.Options{
		Development: true,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("Disabling HTTP/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	webhookServerOptions := webhook.Options{
		TLSOpts: webhookTLSOpts,
	}

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		webhookServerOptions.CertDir = webhookCertPath
		webhookServerOptions.CertName = webhookCertName
		webhookServerOptions.KeyName = webhookCertKey
	}

	webhookServer := webhook.NewServer(webhookServerOptions)

	// Metrics endpoint is enabled in each part's manager, in config/hub/part/manager and config/spoke/part/manager. The
	// Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.24.1/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.24.1/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	registerOptions, err := optionsFromEnvironment(os.Getenv, mode, spokeTokenLifetime, triageNamespace, mcpURL,
		agentURL)
	if err != nil {
		setupLog.Error(err, "Invalid flags")
		os.Exit(1)
	}

	// Before any informer starts: vexplain's API servers keep no watch cache, and its informers list in pages.
	fleetclient.NoWatchList()
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Cache:                  setup.CacheOptions(registerOptions.OperatorNamespace),
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       leaderElectionID(registerOptions.Mode),
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "Failed to start manager")
		os.Exit(1)
	}

	if err := setup.Register(mgr, registerOptions); err != nil {
		setupLog.Error(err, "Failed to register the controllers")
		os.Exit(1)
	}
	// kubebuilder adds the wiring of a new controller at the marker below. Move it into
	// internal/setup, so that the envtest suites run it too.
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("Starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "Failed to run manager")
		os.Exit(1)
	}
}
