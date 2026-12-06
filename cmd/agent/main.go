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

// Command agent is vexplain-agent, vexplain's own runner: every replica serves A2A over HTTPS to the manager alone,
// and runs each case that it is handed through vexplain-mcp, and the leader keeps the status of the ModelConfigs. The
// model's API key stays in this process: it goes to the model's endpoint alone, and the token of vexplain-agent for
// vexplain-mcp to vexplain-mcp alone.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sync"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/a2a"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/models"
	"github.com/bedag/vexplain/internal/agent/runner"
	"github.com/bedag/vexplain/internal/agent/serving"
	"github.com/bedag/vexplain/internal/llm"
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(configv1alpha1.AddToScheme(scheme))
}

// options are what the flags set.
type options struct {
	bindAddress       string
	certFile, keyFile string
	authorityFile     string
	operatorNamespace string
	mcpTokenFile      string
	mcpURL            string
	manager           string
	leaderElect       bool
}

func (o *options) addFlags(flags *flag.FlagSet) {
	flags.StringVar(&o.bindAddress, "bind-address", ":8443", "The address that A2A is served on, over HTTPS.")
	flags.StringVar(&o.certFile, "tls-cert-file", "", "The file of the serving certificate. Required.")
	flags.StringVar(&o.keyFile, "tls-private-key-file", "", "The file of the serving certificate's key. Required.")
	flags.StringVar(&o.authorityFile, "authority-bundle-file", "", "The file of the PEM bundle of vexplain's own "+
		"authority, which alone checks vexplain-mcp's certificate. Required.")
	flags.StringVar(&o.operatorNamespace, "operator-namespace", "vexplain-system", "The operator's namespace, which "+
		"holds the Secrets of the models' API keys and the manager's ServiceAccount.")
	flags.StringVar(&o.mcpTokenFile, "mcp-token-file", "", "The file of the projected ServiceAccount token for the "+
		"audience vexplain-mcp, which the kubelet renews. Required.")
	flags.StringVar(&o.mcpURL, "mcp-url", "", "The URL of vexplain-mcp's Service, the only MCP server that a case is "+
		"run against and that the token goes to. Required, HTTPS.")
	flags.StringVar(&o.manager, "manager", "vexplain-controller-manager",
		"The manager's ServiceAccount, in the operator's namespace: the only caller that may hand out a case.")
	flags.BoolVar(&o.leaderElect, "leader-elect", false,
		"Keep the ModelConfigs' status on one replica at a time. Every replica serves A2A.")
}

func main() {
	var o options
	o.addFlags(flag.CommandLine)
	zapOptions := zap.Options{Development: true}
	zapOptions.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zapOptions)))
	// The A2A SDK logs through slog.
	slog.SetDefault(slog.New(logr.ToSlogHandler(ctrl.Log.WithName("a2a"))))

	if err := run(ctrl.SetupSignalHandler(), ctrl.GetConfig, o); err != nil {
		setupLog.Error(err, "vexplain-agent stopped")
		os.Exit(1)
	}
}

// What run wires that no package below asks for itself: the review of every caller's token.
// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=create

// The lease of the leader, and the events that the election records on it, in the operator's namespace. The manager's
// own lease is there too, so vexplain-agent reads and renews its lease by name; no rule can limit a create to a name.
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=create,namespace=vexplain-system
// +kubebuilder:rbac:groups=coordination.k8s.io,resources=leases,verbs=get;update,resourceNames=agent.vexplain.bedag.ch,namespace=vexplain-system
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch,namespace=vexplain-system

const (
	// leaderLease is the name of the leader's lease, which the role names.
	leaderLease = "agent.vexplain.bedag.ch"
	// service is vexplain-agent's Service, in the operator's namespace, under whose name the manager issues the
	// serving certificate and the agent card names the endpoint.
	service = "vexplain-agent"
	// eventSource is the name that the ModelConfigs' events carry as their reporting controller, as the manager's do.
	eventSource = "vexplain"
)

// cached are the kinds that a run reads through the manager's cache. Their informers start, and sync, before anything
// is served: a run must not be the first to find that a kind can't be listed.
var cached = []client.Object{&configv1alpha1.ModelConfig{}, &corev1.Secret{}}

// check returns the error of the first option that can't serve, before anything is asked of the cluster.
func (o options) check() error {
	required := []struct{ flag, value string }{
		{"--tls-cert-file", o.certFile}, {"--tls-private-key-file", o.keyFile},
		{"--authority-bundle-file", o.authorityFile}, {"--operator-namespace", o.operatorNamespace},
		{"--mcp-token-file", o.mcpTokenFile}, {"--mcp-url", o.mcpURL},
	}
	for _, r := range required {
		if r.value == "" {
			return fmt.Errorf("%s is required", r.flag)
		}
	}
	if endpoint, err := url.Parse(o.mcpURL); err != nil || endpoint.Scheme != "https" {
		return fmt.Errorf("--mcp-url %q is no HTTPS URL, and the runner's token travels to it", o.mcpURL)
	}
	return nil
}

// run serves vexplain-agent until ctx ends. It checks the options before it reads the cluster's configuration with
// config, so that a missing certificate stops it before anything is asked or served.
func run(ctx context.Context, config func() (*rest.Config, error), o options) error {
	if err := o.check(); err != nil {
		return err
	}
	restConfig, err := config()
	if err != nil {
		return fmt.Errorf("read the cluster's configuration: %w", err)
	}
	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{
		Scheme: scheme,
		// Of the Secrets, the cache holds those of the operator's namespace that carry the label of a model's key
		// alone. check has refused an empty namespace, which to a cache means every namespace.
		Cache: models.CacheOptions(o.operatorNamespace),
		// The default would serve metrics in the clear on :8080, and vexplain-agent has none of its own yet.
		Metrics:                 metricsserver.Options{BindAddress: "0"},
		LeaderElection:          o.leaderElect,
		LeaderElectionID:        leaderLease,
		LeaderElectionNamespace: o.operatorNamespace,
	})
	if err != nil {
		return fmt.Errorf("build the manager: %w", err)
	}
	// A controller runs on the leader alone, so one replica probes each model and writes its status.
	reconciler := &models.ModelConfigReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme(),
		OperatorNamespace: o.operatorNamespace, Recorder: mgr.GetEventRecorder(eventSource)}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		return fmt.Errorf("set up the ModelConfig controller: %w", err)
	}
	deps := runner.Deps{
		Model:      modelOf(reconciler),
		Token:      identity.FileToken(o.mcpTokenFile),
		HTTPClient: &http.Client{Transport: &authority{file: o.authorityFile}},
	}
	handOut := cases(o.mcpURL, func(ctx context.Context, handle string) error {
		return runner.Run(ctx, deps, handle, o.mcpURL)
	}, ctrl.Log.WithName("runner"))
	verify := func(ctx context.Context, token string) (identity.Caller, error) {
		return identity.Review(ctx, mgr.GetClient(), token, identity.AudienceAgent)
	}
	a2aHandler := a2a.NewHandler(handOut, verify, identity.ServiceAccountName(o.operatorNamespace, o.manager),
		"https://"+service+"."+o.operatorNamespace+".svc")

	// The manager renews the certificate in its Secret, and the watcher serves the files as they are now.
	certificate, err := certwatcher.New(o.certFile, o.keyFile)
	if err != nil {
		return fmt.Errorf("read the serving certificate: %w", err)
	}
	if err := mgr.Add(certificate); err != nil {
		return fmt.Errorf("add the watcher of the serving certificate: %w", err)
	}
	// The A2A handler serves its agent card to anyone and A2A to the manager alone.
	if err := mgr.Add(&serving.Server{
		Name:        "agent",
		Address:     o.bindAddress,
		Informers:   mgr.GetCache(),
		Cached:      cached,
		Certificate: certificate.GetCertificate,
		Handler:     a2aHandler,
	}); err != nil {
		return fmt.Errorf("add the server: %w", err)
	}
	setupLog.Info("Starting vexplain-agent", "address", o.bindAddress)
	return mgr.Start(ctx)
}

// cases returns what a message starts: run of the case, when the message names vexplain-mcp's URL, mcpURL. The token
// of vexplain-agent for vexplain-mcp goes there alone, whatever a message says. A refused message, and a run that ends
// with no submission, are logged to log with their case.
func cases(mcpURL string, run func(ctx context.Context, handle string) error,
	log logr.Logger) func(context.Context, string, string) error {
	return func(ctx context.Context, handle, url string) error {
		if url != mcpURL {
			err := fmt.Errorf("the message names the MCP server %s, and vexplain-agent runs a case against %s alone",
				url, mcpURL)
			log.Error(err, "Refused a case for another MCP server", "case", handle, "named", url, "served", mcpURL)
			return err
		}
		err := run(ctx, handle)
		if err != nil && ctx.Err() == nil {
			log.Error(err, "The run ended without a submission", "case", handle)
		}
		return err
	}
}

// modelOf returns the client configuration of the ModelConfig that a case names, with the context window that it
// states, 0 for none, as the runner asks for it. Both come from the cache.
func modelOf(r *models.ModelConfigReconciler) func(ctx context.Context, name string) (llm.Config, int, error) {
	return func(ctx context.Context, name string) (llm.Config, int, error) {
		config, err := r.ClientConfig(ctx, name)
		if err != nil {
			return llm.Config{}, 0, err
		}
		var model configv1alpha1.ModelConfig
		if err := r.Get(ctx, client.ObjectKey{Name: name}, &model); err != nil {
			return llm.Config{}, 0, fmt.Errorf("read the ModelConfig %q: %w", name, err)
		}
		return config, int(ptr.Deref(model.Spec.ContextWindowTokens, 0)), nil
	}
}

// authority reaches vexplain-mcp, whose certificate it checks against the bundle of vexplain's authority alone. It
// reads the file for every request, since the kubelet brings a renewed bundle to it, and a new bundle gets a transport
// of its own. It uses no proxy: vexplain-mcp is a Service of the cluster, and the token goes to it alone.
type authority struct {
	file      string
	mu        sync.Mutex
	bundle    []byte
	transport *http.Transport
}

// RoundTrip closes the request's body, as a RoundTripper must, when it can't send the request.
func (a *authority) RoundTrip(r *http.Request) (*http.Response, error) {
	unsent := func(err error) (*http.Response, error) {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	bundle, err := os.ReadFile(a.file)
	if err != nil {
		return unsent(fmt.Errorf("read the bundle of vexplain's authority: %w", err))
	}
	a.mu.Lock()
	if a.transport == nil || !bytes.Equal(bundle, a.bundle) {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(bundle) {
			a.mu.Unlock()
			return unsent(errors.New("the bundle of vexplain's authority holds no certificate"))
		}
		if a.transport != nil {
			a.transport.CloseIdleConnections()
		}
		a.transport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
			ForceAttemptHTTP2: true}
		a.bundle = bundle
	}
	transport := a.transport
	a.mu.Unlock()
	return transport.RoundTrip(r)
}
