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

// Package collectorclient is the operator's side of the collector API, vexplain.collector.v1alpha2: it calls the
// collectors over mutual TLS.
//
// A Pool holds one connection to each collector, which the deployer and its scheduler share. What a collector answers
// is untrusted: a collector needn't be built with the SDK, whose server checks what it sends.
package collectorclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"k8s.io/apimachinery/pkg/util/validation"

	// gzip registers itself as a compressor. The pool compresses its calls with it, and a collector's server, which
	// registers it too, then compresses its answers.
	"google.golang.org/grpc/encoding/gzip"

	"github.com/bedag/vexplain/internal/collector/certs"
	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	sdkcollector "github.com/bedag/vexplain/sdk/collector"
)

// port is where a collector's Service serves the collector API.
const port = "9443"

// connectBackoff is how long a connection waits before it connects again after a failure: a second, then twice as long
// as the last time, and a minute at most, where gRPC's default would wait up to two minutes.
var connectBackoff = grpc.ConnectParams{
	Backoff:           backoff.Config{BaseDelay: time.Second, Multiplier: 2, Jitter: 0.2, MaxDelay: time.Minute},
	MinConnectTimeout: 20 * time.Second,
}

// Pool holds the connections to the collectors, one to each, which every call to that collector shares. A
// connection opens at the first call, and Forget closes it. The pool is safe for concurrent use.
//
// The pool reaches a collector at its Service, vexplain-collector-<name>.<namespace>.svc, on port 9443, over mutual
// TLS: it checks the collector's certificate for that name, from certs.ServerName, and presents the operator's
// client certificate. Calls are compressed with gzip, and messages take up to sdkcollector.MaxMessageSize.
//
// The message of an error that a call returns can hold text that the collector chose, as the message of the status
// that it answered with: a caller that shows or records it treats it as such.
type Pool struct {
	// Dialer opens the connection to a collector's address, host:port. NewPool sets a TCP dialer. Its keepalive
	// notices a collector that went away without closing its connections, such as one whose node failed. Tests
	// replace it, before the first call, to reach the collectors that they serve.
	Dialer func(ctx context.Context, address string) (net.Conn, error)

	clientTLS func(context.Context) (*tls.Config, error)
	namespace string

	mu    sync.Mutex
	conns map[string]*grpc.ClientConn
}

// NewPool returns a pool of the collectors in namespace, the operator's. clientTLS gives the operator's side of the
// TLS: its client certificate, and the authority as its roots, as certs.Authority.ClientTLS does. The pool asks for
// it at each new connection, with the context of the handshake, so a renewed certificate or a new authority takes
// effect at the next connection, and until clientTLS gives one, no connection gets through.
func NewPool(clientTLS func(context.Context) (*tls.Config, error), namespace string) *Pool {
	var dialer net.Dialer
	return &Pool{
		Dialer: func(ctx context.Context, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", address)
		},
		clientTLS: clientTLS,
		namespace: namespace,
		conns:     map[string]*grpc.ClientConn{},
	}
}

// conn returns the connection to the collector, which it opens at the first call. A connection connects at its
// first call, and connects again whenever it was lost.
func (p *Pool) conn(collector string) (*grpc.ClientConn, error) {
	// The name becomes part of a host name. A Collector's name is a DNS label, as its CRD requires, so that it adds
	// no label, port or path to the address.
	if problems := validation.IsDNS1123Label(collector); len(problems) > 0 {
		return nil, fmt.Errorf("%q can't be a Collector's name: %s", collector, strings.Join(problems, "; "))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if conn, ok := p.conns[collector]; ok {
		return conn, nil
	}
	// The address names the Service, and gRPC's TLS checks the collector's certificate against the host of the
	// address: its server name.
	address := net.JoinHostPort(certs.ServerName(collector, p.namespace), port)
	conn, err := grpc.NewClient("passthrough:///"+address,
		grpc.WithTransportCredentials(handshakeTLS{clientTLS: p.clientTLS}),
		grpc.WithContextDialer(p.Dialer),
		grpc.WithConnectParams(connectBackoff),
		grpc.WithDefaultCallOptions(
			grpc.UseCompressor(gzip.Name),
			grpc.MaxCallRecvMsgSize(sdkcollector.MaxMessageSize),
			grpc.MaxCallSendMsgSize(sdkcollector.MaxMessageSize),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("prepare the connection to collector %s: %w", collector, err)
	}
	p.conns[collector] = conn
	return conn, nil
}

// Forget closes the connection to the collector, if the pool holds one, and the calls on it end. A later call
// opens a new one. The deployer forgets a collector whose Collector is gone.
func (p *Pool) Forget(collector string) {
	p.mu.Lock()
	conn, ok := p.conns[collector]
	delete(p.conns, collector)
	p.mu.Unlock()
	if ok {
		// Close fails only for a connection that is closed already.
		_ = conn.Close()
	}
}

// Info calls the collector's GetInfo: its name, its version, and the versions of the collector API that it speaks.
func (p *Pool) Info(ctx context.Context, collector string) (*collectorv1alpha2.GetInfoResponse, error) {
	conn, err := p.conn(collector)
	if err != nil {
		return nil, err
	}
	resp, err := collectorv1alpha2.NewIdentityClient(conn).GetInfo(ctx, &collectorv1alpha2.GetInfoRequest{})
	if err != nil {
		return nil, callError("GetInfo", collector, err)
	}
	return resp, nil
}

// Capabilities calls the collector's GetCapabilities: its roles, the evidence that it produces and consumes, whether
// it watches, its operations, the schema of its settings, and the permissions that it needs.
func (p *Pool) Capabilities(ctx context.Context, collector string) (*collectorv1alpha2.GetCapabilitiesResponse, error) {
	conn, err := p.conn(collector)
	if err != nil {
		return nil, err
	}
	resp, err := collectorv1alpha2.NewIdentityClient(conn).GetCapabilities(ctx,
		&collectorv1alpha2.GetCapabilitiesRequest{})
	if err != nil {
		return nil, callError("GetCapabilities", collector, err)
	}
	return resp, nil
}

// ValidateSettings asks the collector what is wrong with its settings, as JSON: none means that they are valid. The
// problems are the collector's text.
func (p *Pool) ValidateSettings(ctx context.Context, collector string, settings []byte) ([]string, error) {
	conn, err := p.conn(collector)
	if err != nil {
		return nil, err
	}
	resp, err := collectorv1alpha2.NewIdentityClient(conn).ValidateSettings(ctx,
		&collectorv1alpha2.ValidateSettingsRequest{Settings: settings})
	if err != nil {
		return nil, callError("ValidateSettings", collector, err)
	}
	return resp.GetProblems(), nil
}

// Watch opens a stream of the collector's records, as the collector's Watch serves it. The caller reads the stream
// until it ends or ctx does, and cancels ctx to close it. The messages of the stream are the collector's text.
func (p *Pool) Watch(ctx context.Context, collector string, req *collectorv1alpha2.WatchRequest) (
	grpc.ServerStreamingClient[collectorv1alpha2.WatchResponse], error) {
	conn, err := p.conn(collector)
	if err != nil {
		return nil, err
	}
	stream, err := collectorv1alpha2.NewEvidenceClient(conn).Watch(ctx, req)
	if err != nil {
		return nil, callError("Watch", collector, err)
	}
	return stream, nil
}

// Invoke asks the collector to run an operation, and returns the stream of its answers. The caller reads the stream
// until it ends or ctx does, and sets the operation's timeout as ctx's deadline.
func (p *Pool) Invoke(ctx context.Context, collector string, req *collectorv1alpha2.InvokeRequest) (
	grpc.ServerStreamingClient[collectorv1alpha2.InvokeResponse], error) {
	conn, err := p.conn(collector)
	if err != nil {
		return nil, err
	}
	stream, err := collectorv1alpha2.NewEvidenceClient(conn).Invoke(ctx, req)
	if err != nil {
		return nil, callError("Invoke", collector, err)
	}
	return stream, nil
}

// Health runs the standard gRPC health check of the collector, for its server as a whole. It returns nil when the
// collector answers SERVING, and an error otherwise: when it answers another status, and when the check gets no
// answer, as from a collector that can't be reached, whose code is that of the call.
//
// The deployer's check is the only source of a collector's health.
func (p *Pool) Health(ctx context.Context, collector string) error {
	conn, err := p.conn(collector)
	if err != nil {
		return err
	}
	resp, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		return callError("the health check", collector, err)
	}
	if served := resp.GetStatus(); served != healthpb.HealthCheckResponse_SERVING {
		return fmt.Errorf("collector %s answers the health check with %s", collector, served)
	}
	return nil
}

// callError says which call of which collector failed, and keeps err, so that status.Code reads the code of the
// call from it.
func callError(call, collector string, err error) error {
	return fmt.Errorf("%s of collector %s: %w", call, collector, err)
}

// handshakeTLS are the transport credentials of the connections to the collectors. credentials.NewTLS copies its
// configuration once, so these ask clientTLS for a new one at each handshake. A renewed client certificate, or a
// new authority, then takes effect at the next connection, without a restart.
//
// After the operator made a new authority, a collector refuses it until the kubelet has synced the collector's TLS
// Secret, which the new authority issued again, and the collector has loaded it, within about a minute. Until then a
// handshake fails, and the connection tries again later, as any connection that fails does.
type handshakeTLS struct {
	clientTLS func(context.Context) (*tls.Config, error)
}

func (h handshakeTLS) ClientHandshake(ctx context.Context, authority string, conn net.Conn) (
	net.Conn, credentials.AuthInfo, error) {
	config, err := h.clientTLS(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("the client's TLS: %w", err)
	}
	// gRPC's TLS checks the server's certificate against the host of authority, the address of the collector's
	// Service, and offers HTTP/2, as gRPC needs.
	return credentials.NewTLS(config).ClientHandshake(ctx, authority, conn)
}

func (handshakeTLS) ServerHandshake(net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("the collector client's credentials serve no connection")
}

func (handshakeTLS) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "tls"}
}

func (h handshakeTLS) Clone() credentials.TransportCredentials {
	return h
}

// OverrideServerName is unused by gRPC. The server name comes from the address, which names the collector.
func (handshakeTLS) OverrideServerName(string) error {
	return errors.New("the server name of a collector comes from its address")
}
