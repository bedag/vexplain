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
	"errors"
	"flag"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
)

const (
	operatorNamespace = "vexplain-hub"
	ownNamespace      = "vexplain-triage"
	builtinRunner     = "vexplain-agent"
	// labelled is the value with which a Secret carries a label that lets a part of vexplain read it.
	labelled = "true"
	// certFile and keyFile name a serving certificate, which no test reads.
	certFile = "tls.crt"
	keyFile  = "tls.key"
)

func TestTheFlagsHaveTheirDefaults(t *testing.T) {
	var o options
	flags := flag.NewFlagSet("mcp", flag.ContinueOnError)
	o.addFlags(flags)

	require.NoError(t, flags.Parse(nil))
	require.Equal(t, options{bindAddress: ":8443", metricsAddress: ":8444", operatorNamespace: operatorNamespace,
		namespace: ownNamespace, oauthScopes: "openid,profile", builtinRunner: builtinRunner}, o)
	require.NotNil(t, flags.Lookup("investigation-namespace"), "without a default namespace, each call names one")

	require.NoError(t, flags.Parse([]string{"--investigation-namespace=soc"}))
	require.Equal(t, "soc", o.investigationNamespace)
}

// Tokens and cases never travel in the clear: without a certificate vexplain-mcp stops before it asks the cluster for
// anything, and listens nowhere.
func TestServingNeedsACertificate(t *testing.T) {
	address := freeAddress(t)

	err := run(t.Context(), func() (*rest.Config, error) {
		t.Error("the cluster's configuration is read before the flags are checked")
		return nil, errors.New("no cluster")
	}, options{bindAddress: address, operatorNamespace: operatorNamespace, namespace: ownNamespace,
		builtinRunner: builtinRunner})

	require.ErrorContains(t, err, "--tls-cert-file")
	requireNoListener(t, address)
}

// freeAddress returns an address that is free now, to look for a listener on afterwards.
func freeAddress(t *testing.T) string {
	t.Helper()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, free.Close())
	return free.Addr().String()
}

func requireNoListener(t *testing.T, address string) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", address, time.Second)
	if err == nil {
		_ = connection.Close()
	}
	require.Error(t, err, "something listens on %s", address)
}

// A call reads through the cache, and waits for it, so the server waits for the informer of every kind that a call
// reads before it listens. How it waits is the serving package's.
func TestTheServerWaitsForEveryKindThatACallReads(t *testing.T) {
	kinds := make([]string, 0, len(cached))
	for _, kind := range cached {
		kinds = append(kinds, fmt.Sprintf("%T", kind))
	}
	require.ElementsMatch(t, []string{"*v1alpha1.AgentProfile", "*v1beta1.Playbook", "*v1alpha1.MCPServer",
		"*v1beta1.OperatorConfig", "*v1beta1.Rule", "*v1beta1.Spoke", "*v1alpha1.Investigation", "*v1.ConfigMap",
		"*v1.Secret"}, kinds)
}

// To a cache, an empty namespace means every namespace, so the Secrets or the ConfigMaps would come from the whole
// cluster.
func TestAnEmptyNamespaceIsRefused(t *testing.T) {
	for flagName, o := range map[string]options{
		"--operator-namespace": {namespace: ownNamespace},
		"--namespace":          {operatorNamespace: operatorNamespace},
	} {
		o.bindAddress, o.certFile, o.keyFile, o.builtinRunner = ":0", certFile, keyFile, builtinRunner
		err := run(t.Context(), func() (*rest.Config, error) { return nil, errors.New("no cluster") }, o)
		require.ErrorContains(t, err, flagName)
	}
}

// The headers of the MCP servers are the only Secrets that vexplain-mcp reads, and the label is the admin's word that
// it may: its cache holds the Secrets of its own namespace that carry the label and no other, so the model's key
// doesn't reach its memory. The hub's namespace, where the clusters' tokens and the authority's key are, gives it
// ConfigMaps alone.
func TestTheCacheHoldsOnlyTheLabelledSecretsOfItsOwnNamespace(t *testing.T) {
	byObject := cacheOptions(operatorNamespace, ownNamespace).ByObject
	require.Len(t, byObject, 2)
	for object, by := range byObject {
		switch object.(type) {
		case *corev1.Secret:
			require.Equal(t, map[string]cache.Config{ownNamespace: {}}, by.Namespaces)
			require.NotNil(t, by.Label)
			require.True(t, by.Label.Matches(labels.Set{configv1beta1.LabelMCPHeaders: labelled}))
			require.False(t, by.Label.Matches(labels.Set{configv1alpha1.LLMAPIKeyLabel: labelled}))
			require.False(t, by.Label.Matches(labels.Set{}))
		case *corev1.ConfigMap:
			require.Equal(t, map[string]cache.Config{operatorNamespace: {}}, by.Namespaces)
		default:
			t.Errorf("the cache of %T has options that no test knows", object)
		}
	}
}

// The informers of the cache read their lists as those of the manager's cache do, whose tests are the setup package's.
func TestTheCachesInformersListInPages(t *testing.T) {
	require.NotNil(t, cacheOptions(operatorNamespace, ownNamespace).NewInformer)
}

// A file of providers is useless without the URL that people reach /mcp by: it names the resource that a token is
// asked for, and where a client finds out where to sign in.
func TestTheFileNeedsTheExternalURL(t *testing.T) {
	for name, external := range map[string]string{
		"none": "", "http": "http://mcp.example/mcp", "relative": "/mcp", "other path": "https://mcp.example/other",
		"query": "https://mcp.example/mcp?a=b", "fragment": "https://mcp.example/mcp#x",
		"userinfo": "https://me@mcp.example/mcp",
	} {
		t.Run(name, func(t *testing.T) {
			err := run(t.Context(), func() (*rest.Config, error) {
				t.Error("the cluster's configuration is read before the flags are checked")
				return nil, errors.New("no cluster")
			}, options{certFile: certFile, keyFile: keyFile, operatorNamespace: operatorNamespace, namespace: ownNamespace,
				authenticationConfig: "providers.yaml", externalURL: external})

			require.ErrorContains(t, err, "--external-url")
		})
	}
}

// The link to a value's owners is a URL that a person opens, with a place for the value outside its host.
func TestTheOwnerLinkIsAURLWithTheValue(t *testing.T) {
	checked := func(link string) error {
		return run(t.Context(), func() (*rest.Config, error) { return nil, errors.New("no cluster") },
			options{certFile: certFile, keyFile: keyFile, operatorNamespace: operatorNamespace, namespace: ownNamespace,
				ownerLink: link})
	}
	for name, link := range map[string]string{
		"no place for the value": "https://grafana.example/d/a", "relative": "/d/a?v={value}",
		"another scheme": "javascript://grafana.example/{value}", "the value as the host": "https://{value}/d/a",
		"a port without a host": "https://:443/d/a?v={value}",
	} {
		t.Run(name, func(t *testing.T) { require.ErrorContains(t, checked(link), "--owner-link") })
	}
	for name, link := range map[string]string{"none": "", "in the query": "https://grafana.example/d/a?v={value}",
		"in the path": "http://inventory.example/values/{value}"} {
		t.Run(name, func(t *testing.T) { require.ErrorContains(t, checked(link), "no cluster", "past the flags") })
	}
}

// What tells a client where to sign in means nothing without a file of providers, and would be ignored silently.
func TestSignInFlagsNeedTheFile(t *testing.T) {
	for name, o := range map[string]options{
		"an external URL": {externalURL: "https://mcp.example/mcp", oauthScopes: defaultScopes},
		"other scopes":    {oauthScopes: "openid"},
	} {
		t.Run(name, func(t *testing.T) {
			o.certFile, o.keyFile = certFile, keyFile
			o.operatorNamespace, o.namespace = operatorNamespace, ownNamespace
			err := run(t.Context(), func() (*rest.Config, error) {
				t.Error("the cluster's configuration is read before the flags are checked")
				return nil, errors.New("no cluster")
			}, o)

			require.ErrorContains(t, err, "--authentication-config")
		})
	}
}

func TestScopesAreTrimmed(t *testing.T) {
	require.Equal(t, []string{"openid", "profile"}, splitScopes("openid, profile,,"))
}
