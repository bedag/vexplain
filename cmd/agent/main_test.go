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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/models"
)

const (
	operatorNamespace = "vexplain-system"
	mcpURL            = "https://vexplain-mcp.vexplain-system.svc/mcp"
	// labelled is the value with which a Secret carries a label that lets a part of vexplain read it.
	labelled = "true"
)

// valid are options that pass every check before the cluster is asked.
func valid() options {
	return options{bindAddress: ":0", certFile: "tls.crt", keyFile: "tls.key", authorityFile: "ca.crt",
		operatorNamespace: operatorNamespace, mcpTokenFile: "token", mcpURL: mcpURL, manager: "vexplain-controller-manager"}
}

func TestTheFlagsHaveTheirDefaults(t *testing.T) {
	var o options
	flags := flag.NewFlagSet("agent", flag.ContinueOnError)
	o.addFlags(flags)

	require.NoError(t, flags.Parse(nil))
	require.Equal(t, options{bindAddress: ":8443", operatorNamespace: operatorNamespace,
		manager: "vexplain-controller-manager"}, o)
}

// Without a certificate, the trust of vexplain-mcp, its token, its URL or the namespace that holds the keys,
// vexplain-agent stops before it asks the cluster for anything, and listens nowhere.
func TestEveryOptionIsCheckedBeforeTheClusterIsAsked(t *testing.T) {
	for flagName, without := range map[string]func(*options){
		"--tls-cert-file":         func(o *options) { o.certFile = "" },
		"--tls-private-key-file":  func(o *options) { o.keyFile = "" },
		"--authority-bundle-file": func(o *options) { o.authorityFile = "" },
		"--operator-namespace":    func(o *options) { o.operatorNamespace = "" },
		"--mcp-token-file":        func(o *options) { o.mcpTokenFile = "" },
		"--mcp-url":               func(o *options) { o.mcpURL = "http://vexplain-mcp.vexplain-system.svc/mcp" },
	} {
		o := valid()
		o.bindAddress = freeAddress(t)
		without(&o)
		err := run(t.Context(), func() (*rest.Config, error) {
			t.Error("the cluster's configuration is read before the flags are checked")
			return nil, errors.New("no cluster")
		}, o)
		require.ErrorContains(t, err, flagName)
		requireNoListener(t, o.bindAddress)
	}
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

// The token of vexplain-agent for vexplain-mcp goes to the URL of its flag alone, whatever a message says.
func TestACaseForAnotherMCPServerIsRefusedBeforeItRuns(t *testing.T) {
	var ran []string
	handOut := cases(mcpURL, func(_ context.Context, handle string) error {
		ran = append(ran, handle)
		return nil
	})

	err := handOut(t.Context(), "case-a.1", "https://mcp.example/mcp")
	require.ErrorContains(t, err, "https://mcp.example/mcp")
	require.Empty(t, ran)

	require.NoError(t, handOut(t.Context(), "case-a.1", mcpURL))
	require.Equal(t, []string{"case-a.1"}, ran)
}

// The run takes the client configuration of the ModelConfig that its case names, and the context window that it
// states.
func TestTheModelOfACaseIsItsModelConfigWithItsContextWindow(t *testing.T) {
	model := &configv1alpha1.ModelConfig{ObjectMeta: metav1.ObjectMeta{Name: "default"},
		Spec: configv1alpha1.ModelConfigSpec{Endpoint: "https://llm.example/v1", Model: "model-a",
			APIKeySecretRef:     configv1alpha1.SecretKeyRef{Name: "model-key", Key: "key"},
			ContextWindowTokens: ptr.To[int32](128000)}}
	key := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: operatorNamespace, Name: "model-key",
		Labels: map[string]string{configv1alpha1.LLMAPIKeyLabel: labelled}},
		Data: map[string][]byte{"key": []byte(rand.Text())}}
	reconciler := &models.ModelConfigReconciler{OperatorNamespace: operatorNamespace,
		Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(model, key).Build()}

	config, window, err := modelOf(reconciler)(t.Context(), "default")
	require.NoError(t, err)
	require.Equal(t, "model-a", config.Model)
	require.Equal(t, 128000, window)

	_, _, err = modelOf(reconciler)(t.Context(), "missing")
	require.ErrorContains(t, err, `"missing"`)
}

// To a cache, an empty namespace means every namespace, so the Secrets would come from the whole cluster. The model's
// keys are the only Secrets that vexplain-agent reads, and the label is the admin's word that it may: its cache holds
// the operator namespace's Secrets that carry the label and no other.
func TestTheCacheHoldsOnlyTheModelKeysOfTheOperatorsNamespace(t *testing.T) {
	byObject := models.CacheOptions(operatorNamespace).ByObject
	require.Len(t, byObject, 1)
	for object, by := range byObject {
		_, isSecret := object.(*corev1.Secret)
		require.True(t, isSecret, "%T", object)
		require.Equal(t, map[string]cache.Config{operatorNamespace: {}}, by.Namespaces)
		require.True(t, by.Label.Matches(labels.Set{configv1alpha1.LLMAPIKeyLabel: labelled}))
		require.False(t, by.Label.Matches(labels.Set{configv1alpha1.LabelMCPHeaders: labelled}))
		require.False(t, by.Label.Matches(labels.Set{}))
	}
}

// The kubelet's probes carry no token. Their path answers them, and every other request reaches the A2A handler.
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
		{http.MethodPost, "/", http.StatusUnauthorized},
		{http.MethodGet, "/.well-known/agent-card.json", http.StatusUnauthorized},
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

// A run reads its model through the cache. So the informer of every kind that it reads starts before the address
// listens, and a kind that can't sync stops the server with an error that names it, before anything listens.
func TestNothingIsServedBeforeEveryCachedKindHasSynced(t *testing.T) {
	every := &unsynced{}
	require.NoError(t, synced(t.Context(), every, time.Second))
	require.ElementsMatch(t, []string{"*v1alpha1.ModelConfig", "*v1.Secret"}, every.asked)

	for _, kind := range every.asked {
		address := freeAddress(t)
		err := (&serving{address: address, informers: &unsynced{kind: kind}}).Start(t.Context())
		require.ErrorContains(t, err, kind)
		requireNoListener(t, address)
	}
}

// vexplain-mcp shows a certificate of vexplain's authority, which the kubelet brings to the file anew when it is
// renewed: the runner checks vexplain-mcp against the file as it is at each request, and against nothing else.
func TestTheRunnerTrustsTheAuthorityOfTheFileAsItIsNow(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(server.Close)
	file := filepath.Join(t.TempDir(), "ca.crt")
	httpClient := &http.Client{Transport: &authority{file: file}}
	get := func() error {
		response, err := httpClient.Get(server.URL)
		if err == nil {
			_ = response.Body.Close()
		}
		return err
	}

	require.NoError(t, os.WriteFile(file, anotherAuthority(t), 0o600))
	require.ErrorContains(t, get(), "certificate")

	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE",
		Bytes: server.Certificate().Raw}), 0o600))
	require.NoError(t, get())

	require.NoError(t, os.WriteFile(file, []byte("no certificate"), 0o600))
	require.ErrorContains(t, get(), "no certificate")
}

// anotherAuthority returns the PEM certificate of an authority that signed no server's certificate.
func anotherAuthority(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "another authority"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
