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

package serving_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/serving"
)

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
// whatever method, reaches the server's own handler. The stand-in here refuses everything, to tell its answers from
// the health path's.
func TestTheHealthPathAnswersAProbeAndOpensNothingElse(t *testing.T) {
	guarded := serving.WithHealth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
	kinds := []client.Object{&configv1alpha1.ModelConfig{}, &corev1.Secret{}}
	every := &unsynced{}
	require.NoError(t, serving.Synced(t.Context(), every, kinds, time.Second))
	require.Equal(t, []string{"*v1alpha1.ModelConfig", "*v1.Secret"}, every.asked)

	for _, kind := range every.asked {
		address := freeAddress(t)
		err := (&serving.Server{Name: "test", Address: address, Informers: &unsynced{kind: kind}, Cached: kinds}).
			Start(t.Context())
		require.ErrorContains(t, err, kind)
		requireNoListener(t, address)
	}
}

func TestEveryReplicaServes(t *testing.T) {
	require.False(t, (&serving.Server{}).NeedLeaderElection())
}

// Once the caches have synced, the server answers over TLS alone, on its handler and on the health path, until its
// context ends.
func TestTheServerServesTheHandlerAndTheHealthPathOverTLS(t *testing.T) {
	// The test server's certificate, which its client trusts.
	certified := httptest.NewUnstartedServer(nil)
	certified.StartTLS()
	certificate, trusting := certified.TLS.Certificates[0], certified.Client()
	certified.Close()

	address := freeAddress(t)
	ctx, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() {
		stopped <- (&serving.Server{Name: "test", Address: address, Informers: &unsynced{},
			Cached:      []client.Object{&corev1.Secret{}},
			Certificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &certificate, nil },
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusTeapot)
			})}).Start(ctx)
	}()
	get := func(path string) (int, error) {
		response, err := trusting.Get("https://" + address + path)
		if err != nil {
			return 0, err
		}
		_ = response.Body.Close()
		return response.StatusCode, nil
	}
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		status, err := get("/healthz")
		require.NoError(c, err)
		require.Equal(c, http.StatusOK, status)
	}, 10*time.Second, 20*time.Millisecond)
	status, err := get("/served")
	require.NoError(t, err)
	require.Equal(t, http.StatusTeapot, status)

	stop()
	select {
	case err := <-stopped:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the server did not stop with its context")
	}
}
