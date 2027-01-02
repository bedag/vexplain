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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/models"
)

const (
	operatorNamespace = "vexplain-hub"
	ownNamespace      = "vexplain-triage"
	mcpURL            = "https://vexplain-mcp.vexplain-triage.svc/mcp"
	// labelled is the value with which a Secret carries a label that lets a part of vexplain read it.
	labelled = "true"
)

// valid are options that pass every check before the cluster is asked.
func valid() options {
	return options{bindAddress: ":0", certFile: "tls.crt", keyFile: "tls.key", authorityFile: "ca.crt",
		metricsAddress: "0", operatorNamespace: operatorNamespace, namespace: ownNamespace, mcpTokenFile: "token",
		mcpURL: mcpURL, manager: "vexplain-hub-controller-manager"}
}

func TestTheFlagsHaveTheirDefaults(t *testing.T) {
	var o options
	flags := flag.NewFlagSet("agent", flag.ContinueOnError)
	o.addFlags(flags)

	require.NoError(t, flags.Parse(nil))
	require.Equal(t, options{bindAddress: ":8443", metricsAddress: ":8444", operatorNamespace: operatorNamespace,
		namespace: ownNamespace, manager: "vexplain-hub-controller-manager"}, o)
}

// Without a certificate, the trust of vexplain-mcp, its token, its URL, the manager's namespace or its own, which holds
// the keys, vexplain-agent stops before it asks the cluster for anything, and listens nowhere.
func TestEveryOptionIsCheckedBeforeTheClusterIsAsked(t *testing.T) {
	for flagName, without := range map[string]func(*options){
		"--tls-cert-file":         func(o *options) { o.certFile = "" },
		"--tls-private-key-file":  func(o *options) { o.keyFile = "" },
		"--authority-bundle-file": func(o *options) { o.authorityFile = "" },
		"--operator-namespace":    func(o *options) { o.operatorNamespace = "" },
		"--namespace":             func(o *options) { o.namespace = "" },
		"--mcp-token-file":        func(o *options) { o.mcpTokenFile = "" },
		"--mcp-url":               func(o *options) { o.mcpURL = "http://vexplain-mcp.vexplain-triage.svc/mcp" },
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
// A refusal is logged with both URLs, which an admin needs to find a wrong one and which hold no secret.
func TestACaseForAnotherMCPServerIsRefusedBeforeItRuns(t *testing.T) {
	var ran, logged []string
	log := funcr.New(func(prefix, args string) { logged = append(logged, prefix+" "+args) }, funcr.Options{})
	handOut := cases(mcpURL, func(_ context.Context, handle string) error {
		ran = append(ran, handle)
		return nil
	}, log)

	err := handOut(t.Context(), "case-a.1", "https://mcp.example/mcp")
	require.ErrorContains(t, err, "https://mcp.example/mcp")
	require.Empty(t, ran)
	require.Len(t, logged, 1)
	require.Contains(t, logged[0], "https://mcp.example/mcp")
	require.Contains(t, logged[0], mcpURL)
	require.Contains(t, logged[0], "case-a.1")

	require.NoError(t, handOut(t.Context(), "case-a.1", mcpURL))
	require.Equal(t, []string{"case-a.1"}, ran)
	require.Len(t, logged, 1, "a run that ends with its submission is no news")
}

// closing is a request body that records whether it was closed.
type closing struct {
	io.ReadCloser
	closed bool
}

func (c *closing) Close() error {
	c.closed = true
	return c.ReadCloser.Close()
}

// A RoundTripper closes the request's body, even when it sends nothing.
func TestTheRunnersTransportClosesTheBodyOfARequestThatItCantSend(t *testing.T) {
	dir := t.TempDir()
	unusable := filepath.Join(dir, "unusable.crt")
	require.NoError(t, os.WriteFile(unusable, []byte("no certificate"), 0o600))
	for name, file := range map[string]string{"a missing file": filepath.Join(dir, "missing.crt"),
		"a file without a certificate": unusable} {
		body := &closing{ReadCloser: io.NopCloser(strings.NewReader("{}"))}
		request := httptest.NewRequest(http.MethodPost, mcpURL, body)
		_, err := (&authority{file: file}).RoundTrip(request)
		require.Error(t, err, name)
		require.True(t, body.closed, name)
	}
}

// The run takes the client configuration of the ModelConfig that its case names, and the context window that it
// states.
func TestTheModelOfACaseIsItsModelConfigWithItsContextWindow(t *testing.T) {
	model := &configv1alpha1.ModelConfig{ObjectMeta: metav1.ObjectMeta{Name: "default"},
		Spec: configv1alpha1.ModelConfigSpec{Endpoint: "https://llm.example/v1", Model: "model-a",
			APIKeySecretRef:     configv1beta1.SecretKeyRef{Name: "model-key", Key: "key"},
			ContextWindowTokens: ptr.To[int32](128000)}}
	key := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: ownNamespace, Name: "model-key",
		Labels: map[string]string{configv1alpha1.LLMAPIKeyLabel: labelled}},
		Data: map[string][]byte{"key": []byte(rand.Text())}}
	reconciler := &models.ModelConfigReconciler{Namespace: ownNamespace,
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
// the Secrets of its own namespace that carry the label and no other.
func TestTheCacheHoldsOnlyTheModelKeysOfItsOwnNamespace(t *testing.T) {
	byObject := models.CacheOptions(ownNamespace).ByObject
	require.Len(t, byObject, 1)
	for object, by := range byObject {
		_, isSecret := object.(*corev1.Secret)
		require.True(t, isSecret, "%T", object)
		require.Equal(t, map[string]cache.Config{ownNamespace: {}}, by.Namespaces)
		require.True(t, by.Label.Matches(labels.Set{configv1alpha1.LLMAPIKeyLabel: labelled}))
		require.False(t, by.Label.Matches(labels.Set{configv1beta1.LabelMCPHeaders: labelled}))
		require.False(t, by.Label.Matches(labels.Set{}))
	}
}

// A run reads its model through the cache, and waits for it, so the server waits for the informer of every kind that
// a run reads before it listens. How it waits is the serving package's.
func TestTheServerWaitsForEveryKindThatARunReads(t *testing.T) {
	kinds := make([]string, 0, len(cached))
	for _, kind := range cached {
		kinds = append(kinds, fmt.Sprintf("%T", kind))
	}
	require.ElementsMatch(t, []string{"*v1alpha1.ModelConfig", "*v1.Secret"}, kinds)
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
