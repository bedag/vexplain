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

package collectorclient_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/bedag/vexplain/internal/collector/certs"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

func TestThePoolCallsACollectorAtItsServiceOverMutualTLS(t *testing.T) {
	e := newEnv(t)
	e.serve("hello-pool", newHello(collector.RoleSpoke, collector.RoleHub))
	ctx := t.Context()

	info, err := e.pool.Info(ctx, "hello-pool")
	require.NoError(t, err)
	require.Equal(t, "hello", info.GetName())
	require.Equal(t, "0.1.0", info.GetVersion())
	require.Equal(t, []string{collector.APIVersion}, info.GetApiVersions())

	capabilities, err := e.pool.Capabilities(ctx, "hello-pool")
	require.NoError(t, err)
	require.True(t, capabilities.GetWatches())
	require.Equal(t, []collectorv1alpha2.Role{collectorv1alpha2.Role_ROLE_SPOKE, collectorv1alpha2.Role_ROLE_HUB},
		capabilities.GetRoles())
	require.Len(t, capabilities.GetProduces(), 1)
	require.Equal(t, helloType, capabilities.GetProduces()[0].GetType())

	problems, err := e.pool.ValidateSettings(ctx, "hello-pool", []byte(`{"greeting": "hello"}`))
	require.NoError(t, err)
	require.Empty(t, problems)
	problems, err = e.pool.ValidateSettings(ctx, "hello-pool", []byte(`{"greeting": 1}`))
	require.NoError(t, err)
	require.NotEmpty(t, problems, "the settings break the collector's settings schema")

	require.NoError(t, e.pool.Health(ctx, "hello-pool"))

	require.Equal(t, []string{"vexplain-collector-hello-pool.vexplain-system.svc:9443"}, e.dialedAddresses(),
		"the pool reaches the collector at its Service, on port 9443, and keeps one connection for all its calls")
}

func TestThePoolChecksTheNameInTheCollectorsCertificate(t *testing.T) {
	e := newEnv(t)
	// What answers at the address of hello-name is hello-other, with its certificate, which the same authority
	// issued, but for the name of hello-other's Service.
	e.route("hello-name", e.serve("hello-other", newHello(collector.RoleSpoke)))

	_, err := e.pool.Info(t.Context(), "hello-name")
	require.Equal(t, codes.Unavailable, status.Code(err), "%v", err)
	_, err = e.pool.Info(t.Context(), "hello-other")
	require.NoError(t, err, "the collector answers under its own name")
}

// The pool asks for its TLS at each connection, so that a renewed client certificate or a new authority takes effect
// at the next connection, without a restart of the operator. A new authority, which the operator makes when the
// authority's Secret is gone or the authority has 90 days left, issues every collector's certificate again, and a
// collector loads its new files a little later.
func TestAConnectionMadeAfterTheAuthorityChangesTrustsTheNewAuthority(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	first := e.authority
	// current is the authority whose TLS the pool takes, when the pool asks for it: none at first.
	var current atomic.Pointer[certs.Authority]
	pool := e.newPool(func(ctx context.Context) (*tls.Config, error) {
		authority := current.Load()
		if authority == nil {
			return nil, errors.New("no authority yet")
		}
		return authority.ClientTLS(ctx)
	})

	listener := listen(t)
	e.route("hello-ca", listener.Addr().String())
	stopFirst := startServer(t, newHello(collector.RoleSpoke), e.tlsFiles(first, "hello-ca"), listener)

	// Until the pool gets a TLS configuration, it gets through to no collector.
	_, err := pool.Info(ctx, "hello-ca")
	require.Error(t, err)

	// Once it gets one, the next connection of the same pool gets through.
	current.Store(first)
	require.Eventually(t, func() bool {
		_, err := pool.Info(ctx, "hello-ca")
		return err == nil
	}, wait, tick)

	// The authority changes, as when its Secret is gone, and the collector loads the certificate that the new one
	// issued. The connection that the pool makes then trusts the new authority, and presents a certificate that the
	// new authority issued.
	require.NoError(t, e.api.Delete(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Namespace: namespace, Name: certs.CASecretName}}))
	second := certs.NewAuthority(e.api, e.api, namespace, certs.CASecretName, time.Now)
	require.NoError(t, second.EnsureCA(ctx))
	firstTLS, err := first.ClientTLS(ctx)
	require.NoError(t, err)
	secondTLS, err := second.ClientTLS(ctx)
	require.NoError(t, err)
	require.False(t, secondTLS.RootCAs.Equal(firstTLS.RootCAs), "a new authority")
	stopFirst()
	listener = listen(t)
	e.route("hello-ca", listener.Addr().String())
	startServer(t, newHello(collector.RoleSpoke), e.tlsFiles(second, "hello-ca"), listener)
	current.Store(second)
	require.Eventually(t, func() bool {
		_, err := pool.Info(ctx, "hello-ca")
		return err == nil
	}, wait, tick)
}

func TestHealthIsTheStandardHealthCheck(t *testing.T) {
	e := newEnv(t)
	r := newRaw()
	e.serveRaw("hello-health", r)

	require.NoError(t, e.pool.Health(t.Context(), "hello-health"))
	r.health.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
	require.Error(t, e.pool.Health(t.Context(), "hello-health"))
	r.health.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	require.NoError(t, e.pool.Health(t.Context(), "hello-health"))

	e.unroute("hello-health")
	e.pool.Forget("hello-health")
	require.Error(t, e.pool.Health(t.Context(), "hello-health"), "a collector that can't be reached isn't healthy")
}

func TestForgetClosesTheConnection(t *testing.T) {
	e := newEnv(t)
	e.serve("hello-forget", newHello(collector.RoleSpoke))
	ctx := t.Context()

	_, err := e.pool.Info(ctx, "hello-forget")
	require.NoError(t, err)
	require.True(t, e.pool.Connected("hello-forget"))
	e.pool.Forget("hello-forget")
	require.False(t, e.pool.Connected("hello-forget"))
	e.pool.Forget("hello-forget")
	e.pool.Forget("hello-never")

	_, err = e.pool.Info(ctx, "hello-forget")
	require.NoError(t, err, "a call after Forget connects again")
	require.Equal(t, []string{address("hello-forget"), address("hello-forget")}, e.dialedAddresses())
}

func TestThePoolCompressesItsCallsAndTakesMessagesBeyondGRPCsDefault(t *testing.T) {
	e := newEnv(t)
	r := newRaw()
	e.serveRaw("hello-gzip", r)
	require.NoError(t, e.pool.Health(t.Context(), "hello-gzip"))
	require.Equal(t, []string{"gzip"}, r.compressionsOfCalls())

	// Capabilities of 5 MiB, more than gRPC takes by default.
	h := newHello(collector.RoleSpoke)
	h.settingsSchema = []byte(`{"type": "object", "description": "` + strings.Repeat("a", 5<<20) + `"}`)
	e.serve("hello-big", h)
	capabilities, err := e.pool.Capabilities(t.Context(), "hello-big")
	require.NoError(t, err)
	require.True(t, bytes.Equal(h.settingsSchema, capabilities.GetSettingsSchema()), "the whole schema")
}

func TestACallToANameThatNoCollectorCanHaveFails(t *testing.T) {
	e := newEnv(t)
	for _, name := range []string{"", "HELLO", "hello.other-namespace", "hello:8080", "hello/path"} {
		_, err := e.pool.Info(t.Context(), name)
		require.Error(t, err, "%q", name)
	}
	require.Empty(t, e.dialedAddresses(), "the pool dials nothing for a name that no Collector can have")
}

func TestWatchAndInvokeReachTheCollectorOverMutualTLS(t *testing.T) {
	e := newEnv(t)
	e.serve("hello-stream", &streaming{*newHello(collector.RoleSpoke, collector.RoleHub)})
	ctx, cancel := context.WithTimeout(t.Context(), wait)
	defer cancel()

	stream, err := e.pool.Watch(ctx, "hello-stream", &collectorv1alpha2.WatchRequest{
		Role: collectorv1alpha2.Role_ROLE_SPOKE, Context: &collectorv1alpha2.Context{Cluster: clusterA},
	})
	require.NoError(t, err)
	first, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, collectorv1alpha2.EventType_EVENT_TYPE_ADDED, first.GetEvent().GetType())
	require.Equal(t, "streamed", first.GetEvent().GetRecord().GetSubject().GetName())
	second, err := stream.Recv()
	require.NoError(t, err)
	require.True(t, second.GetEvent().GetInitialEventsEnd(), "the stream is synced")
	cancel()

	answers, err := e.pool.Invoke(t.Context(), "hello-stream", &collectorv1alpha2.InvokeRequest{
		Operation: "greet",
		Subject:   &collectorv1alpha2.ObjectReference{Kind: "Hello", Name: "asked"},
		Context:   &collectorv1alpha2.Context{Cluster: clusterA},
	})
	require.NoError(t, err)
	answer, err := answers.Recv()
	require.NoError(t, err)
	require.Equal(t, helloType, answer.GetRecord().GetType())
	require.Equal(t, "asked", answer.GetRecord().GetSubject().GetName())
	_, err = answers.Recv()
	require.ErrorIs(t, err, io.EOF)

	_, err = e.pool.Invoke(t.Context(), "hello-nothing", &collectorv1alpha2.InvokeRequest{})
	require.Error(t, err, "a collector that nothing serves answers no operation")
}
