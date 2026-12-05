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

package collector_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"k8s.io/apimachinery/pkg/runtime/schema"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	// The kinds and the schedule that the tests name more than once.
	groupApps       = "apps"
	kindDeployment  = "Deployment"
	kindStatefulSet = "StatefulSet"
	kindPod         = "Pod"
	kindSecret      = "Secret"
	scheduleRefresh = "refresh"
	reasonMaxAge    = "maxAge"
	encodingGzip    = "gzip"
	typeOther       = "com.example.other.v1alpha1"

	collectorName    = "hello"
	collectorVersion = "1.2.3"
	// typeHello is the type that the fake collector produces, typeInput the one that its operation
	// consumes, and typeUndeclared neither.
	typeHello      = "com.example.hello.v1alpha1"
	typeInput      = "com.example.input.v1alpha1"
	typeUndeclared = "com.example.undeclared.v1alpha1"
	operationGreet = "greet"
	clusterA       = "cluster-a"

	// settingsSchema is the schema of the fake collector's settings. It takes an empty object.
	settingsSchema = `{
		"type": "object",
		"properties": {
			"greeting": {"type": "string", "minLength": 1},
			"repeat": {"type": "integer", "minimum": 1}
		},
		"additionalProperties": false
	}`
	validSettings = `{"greeting": "hello", "repeat": 2}`
	// refusedSettings pass settingsSchema, and the fake collector's validator refuses them.
	refusedSettings = `{"greeting": "goodbye"}`
	refusal         = "greeting: the collector only says hello"
	helloSchema     = `{"type": "object", "properties": {"greeting": {"type": "string"}}, "required": ["greeting"]}`

	// reload is how often the tests' servers check their TLS files.
	reload = 20 * time.Millisecond
	// wait bounds how long a test waits for a server.
	wait = 10 * time.Second
	// bufferSize is the size of a bufconn listener's buffer.
	bufferSize = 1 << 20

	// grpcServer and healthServer name the two servers that Serve runs.
	grpcServer   = "gRPC"
	healthServer = "health"
)

var (
	// deployment is the kind that the fake collector's records are about.
	deployment = schema.GroupKind{Group: groupApps, Kind: kindDeployment}
	// readPods is a permission that the fake collector needs.
	readPods = collector.Permission{
		APIGroups: []string{""}, Resources: []string{pods}, Verbs: []string{"get", "list", "watch"},
	}
)

// capabilities are what the fake collector declares: it takes both roles, watches, and has one
// operation, which consumes typeInput and produces typeHello, and a schedule.
func capabilities() collector.Capabilities {
	return collector.Capabilities{
		Roles: []collector.Role{collector.RoleSpoke, collector.RoleHub},
		Kinds: []collector.Kind{{
			GroupKind: schema.GroupKind{Group: "example.com", Kind: "Greeting"},
			Key:       "the greeting's name", Scope: collector.KindScopeFleet,
		}},
		Produces: []collector.EvidenceType{{
			Type: typeHello, Subjects: []schema.GroupKind{deployment}, Schema: []byte(helloSchema), MaxAge: time.Hour,
		}},
		Watches: true,
		Operations: []collector.Operation{{
			Name:        operationGreet,
			Description: "Greets a workload.",
			Subject:     deployment,
			Produces:    []string{typeHello},
			Consumes:    []collector.Consumed{{Type: typeInput, OnChange: collector.OnChangeIgnore}},
			When:        collector.WhenOnRequest,
			Timeout:     time.Minute,
		}},
		Schedules:      []collector.Schedule{{Name: scheduleRefresh, Cron: "0 * * * *"}},
		SettingsSchema: []byte(settingsSchema),
		Permissions:    []collector.Permission{readPods},
	}
}

// fakeCollector describes itself with caps, and validates its settings with validate. Without it,
// it refuses only settings that say goodbye, as refusedSettings do. Its feeds are what a test sets.
type fakeCollector struct {
	caps     collector.Capabilities
	watch    func(ctx context.Context, req collector.WatchRequest, sink collector.Sink) error
	invoke   func(ctx context.Context, req collector.InvokeRequest) ([]collector.Record, error)
	fire     func(ctx context.Context, req collector.FireRequest) error
	feeds    []collector.Feed
	validate func(settings json.RawMessage) []string
}

func (f *fakeCollector) Info() collector.Info {
	return collector.Info{Name: collectorName, Version: collectorVersion}
}

func (f *fakeCollector) Capabilities() collector.Capabilities { return f.caps }

func (f *fakeCollector) Watch(ctx context.Context, req collector.WatchRequest, sink collector.Sink) error {
	if f.watch == nil {
		<-ctx.Done()
		return ctx.Err()
	}
	return f.watch(ctx, req, sink)
}

// Invoke answers with nothing unless a test sets invoke, which the server refuses as an answer.
func (f *fakeCollector) Invoke(ctx context.Context, req collector.InvokeRequest) ([]collector.Record, error) {
	if f.invoke == nil {
		return nil, nil
	}
	return f.invoke(ctx, req)
}

// firing is a fakeCollector that also has a Fire method, which start gives to one that declares
// schedules: a collector with a Fire and no schedules is refused.
type firing struct{ *fakeCollector }

func (f firing) Fire(ctx context.Context, req collector.FireRequest) error {
	if f.fire == nil {
		return nil
	}
	return f.fire(ctx, req)
}

func (f *fakeCollector) Feeds() []collector.Feed { return f.feeds }

func (f *fakeCollector) ValidateSettings(settings json.RawMessage) []string {
	if f.validate != nil {
		return f.validate(settings)
	}
	if strings.Contains(string(settings), "goodbye") {
		return []string{refusal}
	}
	return nil
}

// plainCollector only describes itself. It has no feeds, and leaves its settings to their schema.
type plainCollector struct{ caps collector.Capabilities }

func (p plainCollector) Info() collector.Info {
	return collector.Info{Name: collectorName, Version: collectorVersion}
}

func (p plainCollector) Capabilities() collector.Capabilities { return p.caps }

// invokingCollector is a plainCollector with an Invoke and no Fire.
type invokingCollector struct{ plainCollector }

func (invokingCollector) Invoke(context.Context, collector.InvokeRequest) ([]collector.Record, error) {
	return nil, nil
}

// running is a server that Serve runs until stop is called, or until the test ends.
type running struct {
	// health is the URL of the health server.
	health string
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	result error
}

// stop ends the server's context, and returns what Serve returned.
func (r *running) stop() error {
	r.once.Do(func() {
		r.cancel()
		select {
		case r.result = <-r.done:
		case <-time.After(wait):
			r.result = errors.New("Serve didn't return after its context ended")
		}
	})
	return r.result
}

// start runs Serve for c on the listener of opts, and on a health listener of its own, and checks
// the TLS files every reload. When the test ends, it stops the server and checks that Serve returned
// nil.
func start(t *testing.T, c collector.Collector, opts collector.Options) *running {
	t.Helper()
	if f, ok := c.(*fakeCollector); ok && len(f.caps.Schedules) > 0 {
		c = firing{f}
	}
	require.NotNil(t, opts.GRPCListener, "the test picks the gRPC listener")
	healthListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	opts.HealthListener = healthListener
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{health: "http://" + healthListener.Addr().String(), cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- collector.ServeWithReload(ctx, c, opts, reload) }()
	t.Cleanup(func() { assert.NoError(t, r.stop(), "Serve returns nil once its context ends") })
	return r
}

// testServer is a server without TLS, over bufconn, and a client of it.
type testServer struct {
	*running
	conn *grpc.ClientConn
}

// serve runs a server without TLS for c until the test ends.
func serve(t *testing.T, c collector.Collector) *testServer {
	t.Helper()
	return serveWith(t, c, collector.Options{Insecure: true})
}

// serveWith runs a server for c with opts, over bufconn, until the test ends.
func serveWith(t *testing.T, c collector.Collector, opts collector.Options) *testServer {
	t.Helper()
	listener := bufconn.Listen(bufferSize)
	opts.GRPCListener = listener
	r := start(t, c, opts)
	return &testServer{running: r, conn: dial(t, listener)}
}

// dial returns a client of the server on listener, without TLS, which the test closes when it ends.
func dial(t *testing.T, listener *bufconn.Listener) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func (s *testServer) identityClient() collectorv1alpha2.IdentityClient {
	return collectorv1alpha2.NewIdentityClient(s.conn)
}

func (s *testServer) evidenceClient() collectorv1alpha2.EvidenceClient {
	return collectorv1alpha2.NewEvidenceClient(s.conn)
}

// callContext bounds a test's call, so that a server that never answers fails the test instead of
// hanging it.
func callContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	t.Cleanup(cancel)
	return ctx
}

// httpClient is the client of the tests' health servers. Its timeout fails a test where a server
// that doesn't answer would hang it.
var httpClient = &http.Client{Timeout: wait}

// httpStatus returns the status of a GET of url, or 0 when the request fails.
func httpStatus(url string) int {
	resp, err := httpClient.Get(url)
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestOptionsFromEnv(t *testing.T) {
	t.Run("reads the variables that the deployer sets", func(t *testing.T) {
		t.Setenv("VEXPLAIN_LISTEN", ":10443")
		t.Setenv("VEXPLAIN_HEALTH_LISTEN", "127.0.0.1:10081")
		t.Setenv("VEXPLAIN_TLS_DIR", "/etc/collector/tls")

		require.Equal(t, collector.Options{
			GRPCAddress:   ":10443",
			HealthAddress: "127.0.0.1:10081",
			TLSDir:        "/etc/collector/tls",
		}, collector.OptionsFromEnv())
	})
	t.Run("has the contract's defaults", func(t *testing.T) {
		t.Setenv("VEXPLAIN_LISTEN", "")
		t.Setenv("VEXPLAIN_HEALTH_LISTEN", "")
		t.Setenv("VEXPLAIN_TLS_DIR", "")

		require.Equal(t, collector.Options{
			GRPCAddress:   ":9443",
			HealthAddress: ":8081",
			TLSDir:        "/run/vexplain/tls",
		}, collector.OptionsFromEnv())
	})
}

// freeAddress returns a loopback address that nothing listens on, for Serve to listen on.
func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	return address
}

// serveInBackground runs Serve for c with opts until the returned function is called, or until the
// test ends. Either way, it stops the server and checks that Serve returned nil.
func serveInBackground(t *testing.T, c collector.Collector, opts collector.Options) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{cancel: cancel, done: make(chan error, 1)}
	go func() { r.done <- collector.Serve(ctx, c, opts) }()
	t.Cleanup(func() { assert.NoError(t, r.stop(), "Serve returns nil once its context ends") })
	return func() {
		t.Helper()
		require.NoError(t, r.stop(), "Serve returns nil once its context ends")
	}
}

// infoAt calls GetInfo on the server at address, without TLS, once it serves.
func infoAt(t *testing.T, address string) (*collectorv1alpha2.GetInfoResponse, error) {
	t.Helper()
	conn, err := grpc.NewClient("passthrough:///"+address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	return collectorv1alpha2.NewIdentityClient(conn).GetInfo(callContext(t), &collectorv1alpha2.GetInfoRequest{},
		grpc.WaitForReady(true))
}

func TestServe(t *testing.T) {
	grpcAddress, healthAddress := freeAddress(t), freeAddress(t)
	stop := serveInBackground(t, plainCollector{}, collector.Options{
		GRPCAddress: grpcAddress, HealthAddress: healthAddress, Insecure: true,
	})

	info, err := infoAt(t, grpcAddress)
	require.NoError(t, err)
	require.Equal(t, collectorName, info.GetName())
	require.Equal(t, http.StatusOK, httpStatus("http://"+healthAddress+"/healthz"))

	stop()
	_, err = net.Dial("tcp", grpcAddress)
	require.Error(t, err, "the gRPC listener is closed")
	_, err = net.Dial("tcp", healthAddress)
	require.Error(t, err, "the health listener is closed")
}

func TestServeOnTheListenersOfTheOptions(t *testing.T) {
	for _, given := range []string{grpcServer, healthServer} {
		t.Run("the "+given+" listener", func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			grpcAddress, healthAddress := freeAddress(t), freeAddress(t)
			opts := collector.Options{GRPCAddress: grpcAddress, HealthAddress: healthAddress, Insecure: true}
			// The address of the given listener is taken, so Serve would fail if it listened there.
			if given == grpcServer {
				opts.GRPCListener, opts.GRPCAddress = listener, takenAddress(t)
				grpcAddress = listener.Addr().String()
			} else {
				opts.HealthListener, opts.HealthAddress = listener, takenAddress(t)
				healthAddress = listener.Addr().String()
			}
			stop := serveInBackground(t, plainCollector{}, opts)

			info, err := infoAt(t, grpcAddress)
			require.NoError(t, err)
			require.Equal(t, collectorName, info.GetName())
			require.Equal(t, http.StatusOK, httpStatus("http://"+healthAddress+"/healthz"))

			stop()
			_, err = net.Dial("tcp", listener.Addr().String())
			require.Error(t, err, "Serve owns the listener that it was given, and closed it")
		})
	}
}

func TestServeClosesTheListenersOfTheOptionsWhenItRefuses(t *testing.T) {
	tests := map[string]struct {
		c             collector.Collector
		healthAddress func(t *testing.T) string
	}{
		"a collector that contradicts its capabilities": {
			c:             plainCollector{caps: collector.Capabilities{Roles: []collector.Role{7}}},
			healthAddress: freeAddress,
		},
		"an address that is taken": {c: plainCollector{}, healthAddress: takenAddress},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)

			requireRefused(t, tc.c, collector.Options{
				GRPCListener: listener, HealthAddress: tc.healthAddress(t), Insecure: true,
			})
			_, err = net.Dial("tcp", listener.Addr().String())
			require.Error(t, err, "Serve owns the listener that it was given, and closed it")
		})
	}
}

func TestServeRefuses(t *testing.T) {
	tests := map[string]struct {
		c    collector.Collector
		opts collector.Options
	}{
		"capabilities that contradict themselves": {
			c: plainCollector{caps: collector.Capabilities{Roles: []collector.Role{7}}},
		},
		"operations without an Invoke": {
			c: plainCollector{caps: capabilities()},
		},
		"schedules without a Fire": {
			c: invokingCollector{plainCollector{caps: collector.Capabilities{
				Roles: []collector.Role{collector.RoleHub}, Schedules: capabilities().Schedules,
			}}},
		},
		"a Fire without schedules": {
			c: firing{&fakeCollector{caps: collector.Capabilities{Roles: []collector.Role{collector.RoleHub}}}},
		},
		"an address that is taken": {
			c: plainCollector{},
			opts: collector.Options{
				GRPCAddress: takenAddress(t), HealthAddress: freeAddress(t), Insecure: true,
			},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			opts := tc.opts
			if opts.GRPCAddress == "" {
				opts = collector.Options{GRPCAddress: freeAddress(t), HealthAddress: freeAddress(t), Insecure: true}
			}
			requireRefused(t, tc.c, opts)
		})
	}
}

// takenAddress returns an address that the test listens on until it ends.
func takenAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	return listener.Addr().String()
}

// requireRefused checks that Serve refuses c with opts: it returns an error, and at once.
func requireRefused(t *testing.T, c collector.Collector, opts collector.Options) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := collector.Serve(ctx, c, opts)
	require.Error(t, err)
	require.NoError(t, ctx.Err(), "Serve refuses at once, and doesn't serve until its context ends")
}

func TestServeEndsWhenAServerFails(t *testing.T) {
	for _, failing := range []string{grpcServer, healthServer} {
		t.Run("the "+failing+" server", func(t *testing.T) {
			grpcListener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			healthListener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			health := "http://" + healthListener.Addr().String()
			done := make(chan error, 1)
			go func() {
				done <- collector.Serve(context.Background(), plainCollector{}, collector.Options{
					Insecure: true, GRPCListener: grpcListener, HealthListener: healthListener,
				})
			}()
			require.Eventually(t, func() bool { return httpStatus(health+"/readyz") == http.StatusOK }, wait, reload)

			// Its listener fails under it.
			if failing == grpcServer {
				require.NoError(t, grpcListener.Close())
			} else {
				require.NoError(t, healthListener.Close())
			}
			select {
			case err := <-done:
				require.Error(t, err, "Serve returns the failure of a server")
			case <-time.After(wait):
				t.Fatal("Serve didn't return when a server failed")
			}
			_, err = net.Dial("tcp", grpcListener.Addr().String())
			require.Error(t, err, "the gRPC server has stopped")
			require.Zero(t, httpStatus(health+"/healthz"), "the health server has stopped")
		})
	}
}

func TestServeStopsWhileItWaitsForItsTLSFiles(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	r := start(t, plainCollector{}, collector.Options{TLSDir: t.TempDir(), GRPCListener: listener})
	require.Equal(t, http.StatusServiceUnavailable, httpStatus(r.health+"/readyz"))

	require.NoError(t, r.stop(), "Serve returns nil once its context ends")
	_, err = net.Dial("tcp", listener.Addr().String())
	require.Error(t, err, "the gRPC listener is closed, though it never served")
}
