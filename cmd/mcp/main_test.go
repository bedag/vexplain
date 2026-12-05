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
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
)

const (
	operatorNamespace = "vexplain-system"
	builtinRunner     = "vexplain-agent"
	// labelled is the value with which a Secret carries a label that lets a part of vexplain read it.
	labelled = "true"
)

func TestTheFlagsHaveTheirDefaults(t *testing.T) {
	var o options
	flags := flag.NewFlagSet("mcp", flag.ContinueOnError)
	o.addFlags(flags)

	require.NoError(t, flags.Parse(nil))
	require.Equal(t, options{bindAddress: ":8443", operatorNamespace: operatorNamespace, builtinRunner: builtinRunner}, o)
}

// Tokens and cases never travel in the clear: without a certificate vexplain-mcp stops before it asks the cluster for
// anything, and listens nowhere.
func TestServingNeedsACertificate(t *testing.T) {
	address := freeAddress(t)

	err := run(t.Context(), func() (*rest.Config, error) {
		t.Error("the cluster's configuration is read before the flags are checked")
		return nil, errors.New("no cluster")
	}, options{bindAddress: address, operatorNamespace: operatorNamespace, builtinRunner: builtinRunner})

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

// The kubelet's probes carry no token. Their path answers them, and every other request, to whatever path and with
// whatever method, reaches the server's own handler, which serves /mcp to a token alone and knows no other path. The
// stand-in here refuses everything, to tell its answers from the health path's.
func TestTheHealthPathAnswersAProbeAndOpensNothingElse(t *testing.T) {
	guarded := handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	for _, request := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/healthz", http.StatusOK},
		{http.MethodPost, "/healthz", http.StatusUnauthorized},
		{http.MethodGet, "/healthz/mcp", http.StatusUnauthorized},
		{http.MethodPost, "/mcp", http.StatusUnauthorized},
		{http.MethodGet, "/", http.StatusUnauthorized},
	} {
		answer := httptest.NewRecorder()
		guarded.ServeHTTP(answer, httptest.NewRequest(request.method, request.path, nil))
		require.Equal(t, request.want, answer.Code, "%s %s", request.method, request.path)
	}
}

// unsynced is a cache whose informer of one kind never syncs. It records the kinds that it was asked for.
type unsynced struct {
	kind  string
	asked []string
}

func (u *unsynced) GetInformer(_ context.Context, obj client.Object, _ ...cache.InformerGetOption) (
	cache.Informer, error) {
	kind := fmt.Sprintf("%T", obj)
	u.asked = append(u.asked, kind)
	if kind == u.kind {
		return nil, errors.New("timed out")
	}
	return nil, nil
}

// A call reads through the cache, and waits for it. So the informer of every kind that a call reads starts before the
// address listens, and a kind that can't sync, as one that the role doesn't let the cache list, stops the server with
// an error that names it, before anything listens.
func TestNothingIsServedBeforeEveryCachedKindHasSynced(t *testing.T) {
	every := &unsynced{}
	require.NoError(t, synced(t.Context(), every, time.Second))
	require.ElementsMatch(t, []string{"*v1alpha1.AgentProfile", "*v1alpha1.Playbook", "*v1alpha1.MCPServer",
		"*v1alpha1.OperatorConfig", "*v1alpha1.Investigation", "*v1.ConfigMap", "*v1.Secret"}, every.asked)

	for _, kind := range every.asked {
		address := freeAddress(t)
		err := (&serving{address: address, informers: &unsynced{kind: kind}}).Start(t.Context())
		require.ErrorContains(t, err, kind)
		requireNoListener(t, address)
	}
}

// To a cache, an empty namespace means every namespace, so the Secrets would come from the whole cluster.
func TestAnEmptyOperatorNamespaceIsRefused(t *testing.T) {
	err := run(t.Context(), func() (*rest.Config, error) { return nil, errors.New("no cluster") },
		options{bindAddress: ":0", certFile: "tls.crt", keyFile: "tls.key", builtinRunner: builtinRunner})

	require.ErrorContains(t, err, "--operator-namespace")
}

// The headers of the MCP servers are the only Secrets that vexplain-mcp reads, and the label is the admin's word that
// it may: its cache holds the operator namespace's Secrets that carry the label and no other, so neither the model's
// key nor the authority's reaches its memory.
func TestTheCacheHoldsOnlyTheLabelledSecretsOfTheOperatorsNamespace(t *testing.T) {
	byObject := cacheOptions(operatorNamespace).ByObject
	require.Len(t, byObject, 2)
	for object, by := range byObject {
		require.Len(t, by.Namespaces, 1, "%T", object)
		require.Contains(t, by.Namespaces, operatorNamespace, "%T", object)
		switch object.(type) {
		case *corev1.Secret:
			require.NotNil(t, by.Label)
			require.True(t, by.Label.Matches(labels.Set{configv1alpha1.LabelMCPHeaders: labelled}))
			require.False(t, by.Label.Matches(labels.Set{configv1alpha1.LLMAPIKeyLabel: labelled}))
			require.False(t, by.Label.Matches(labels.Set{}))
		case *corev1.ConfigMap:
		default:
			t.Errorf("the cache of %T has options that no test knows", object)
		}
	}
}
