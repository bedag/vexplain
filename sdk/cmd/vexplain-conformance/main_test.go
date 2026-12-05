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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/runtime/schema"

	collectorv1alpha2 "github.com/bedag/vexplain/sdk/api/collector/v1alpha2"
	"github.com/bedag/vexplain/sdk/collector"
)

const (
	typeHello  = "com.example.hello.v1alpha1"
	typeInput  = "com.example.input.v1alpha1"
	helloShape = `{"type": "object", "properties": {"greeting": {"type": "string"}}, "required": ["greeting"]}`
	settings   = `{
		"type": "object",
		"properties": {"greeting": {"type": "string", "minLength": 1}},
		"additionalProperties": false
	}`
	wait = 10 * time.Second
	// nowhere is an address that nothing listens on, for the tests that never get as far as a call.
	nowhere      = "127.0.0.1:1"
	flagAddress  = "-address"
	flagTLSDir   = "-tls-dir"
	flagInsecure = "-insecure"
)

var deployment = schema.GroupKind{Group: "apps", Kind: "Deployment"}

// hello is a collector that conforms, on the SDK: it watches, and has an operation that consumes typeInput.
type hello struct{}

func (hello) Info() collector.Info { return collector.Info{Name: "hello", Version: "1.0.0"} }

func (hello) Capabilities() collector.Capabilities {
	return collector.Capabilities{
		Roles: []collector.Role{collector.RoleHub},
		Produces: []collector.EvidenceType{{
			Type: typeHello, Subjects: []schema.GroupKind{deployment}, Schema: []byte(helloShape), MaxAge: time.Hour,
		}},
		Watches: true,
		Operations: []collector.Operation{{
			Name: "greet", Subject: deployment, Produces: []string{typeHello},
			Consumes: []collector.Consumed{{Type: typeInput}}, When: collector.WhenOnRequest,
		}},
		SettingsSchema: []byte(settings),
	}
}

func record(subject collector.Ref) collector.Record {
	return collector.Record{
		Type: typeHello, Subject: subject, Time: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
		Data: json.RawMessage(`{"greeting": "hello"}`),
	}
}

func (hello) Watch(ctx context.Context, _ collector.WatchRequest, sink collector.Sink) error {
	web := collector.Ref{Group: "apps", Kind: "Deployment", Namespace: "team-a", Name: "web"}
	if err := sink.Put(record(web)); err != nil {
		return err
	}
	if err := sink.Synced(); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

func (hello) Invoke(_ context.Context, req collector.InvokeRequest) ([]collector.Record, error) {
	if req.Subject.Name == "" {
		return nil, status.Error(codes.InvalidArgument, "the subject has no name")
	}
	return []collector.Record{record(req.Subject)}, nil
}

// serveSDK serves c on the SDK's server, without TLS, until the test ends, and returns its address.
func serveSDK(t *testing.T, c collector.Collector) string {
	t.Helper()
	return serveSDKWith(t, c, collector.Options{Insecure: true})
}

// serveSDKWith is serveSDK with options: it sets the listeners and the bookmark interval itself.
func serveSDKWith(t *testing.T, c collector.Collector, opts collector.Options) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	health, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		opts.GRPCListener, opts.HealthListener, opts.BookmarkInterval = listener, health, 100*time.Millisecond
		done <- collector.Serve(ctx, c, opts)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			assert.NoError(t, err)
		case <-time.After(wait):
			t.Error("Serve didn't return after its context ended")
		}
	})
	return listener.Addr().String()
}

// oldCollector speaks the collector API of another version, which the suite must refuse.
type oldCollector struct {
	collectorv1alpha2.UnimplementedIdentityServer
}

func (oldCollector) GetInfo(context.Context, *collectorv1alpha2.GetInfoRequest) (
	*collectorv1alpha2.GetInfoResponse, error) {
	return &collectorv1alpha2.GetInfoResponse{Name: "old", Version: "1.0.0", ApiVersions: []string{"v1alpha1"}}, nil
}

func (oldCollector) GetCapabilities(context.Context, *collectorv1alpha2.GetCapabilitiesRequest) (
	*collectorv1alpha2.GetCapabilitiesResponse, error) {
	return &collectorv1alpha2.GetCapabilitiesResponse{
		Roles: []collectorv1alpha2.Role{collectorv1alpha2.Role_ROLE_SPOKE},
	}, nil
}

func serveOld(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	collectorv1alpha2.RegisterIdentityServer(server, oldCollector{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

func TestTheCommandPassesAConformingCollectorAndFailsABrokenOne(t *testing.T) {
	var out bytes.Buffer
	require.Zero(t, run([]string{flagAddress, serveSDK(t, hello{}), flagInsecure}, &out), out.String())
	require.Contains(t, out.String(), "PASS GetInfo/has a name, a version and v1alpha2\n")
	require.Contains(t, out.String(), "PASS Watch/hub/a bookmark follows the initial events in time\n")
	require.NotContains(t, out.String(), "FAIL")

	out.Reset()
	require.Equal(t, 1, run([]string{flagAddress, serveOld(t), flagInsecure}, &out), out.String())
	require.Contains(t, out.String(), "FAIL GetInfo/has a name, a version and v1alpha2: GetInfo lists the API versions")
	require.Contains(t, out.String(), "PASS GetInfo/every feed has a name and a version\n")
}

func TestTheCommandReadsSettingsAndInvocationsFromFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		file := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
		return file
	}
	args := []string{
		flagAddress, serveSDK(t, hello{}), flagInsecure,
		"-settings", write("settings.json", `{"greeting": "hello"}`),
		"-invalid-settings", write("invalid.json", `{"greeting": ""}`),
		"-invocations", write("invocations.json", `[{
			"operation": "greet",
			"subject": {"group": "apps", "kind": "Deployment", "namespace": "team-a", "name": "web"},
			"inputs": [{
				"type": "com.example.input.v1alpha1",
				"subject": {"group": "apps", "kind": "Deployment", "namespace": "team-a", "name": "web"},
				"time": "2026-12-04T10:00:00Z",
				"data": "e30=",
				"source": "hello",
				"cluster": "cluster-a"
			}]
		}]`),
	}

	var out bytes.Buffer
	require.Zero(t, run(args, &out), out.String())

	require.Contains(t, out.String(), "PASS Settings/InvalidSettings are refused\n")
	require.Contains(t, out.String(), "PASS Invoke/greet\n")
}

func TestTheCommandRefusesWhatItCantRun(t *testing.T) {
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.json")
	require.NoError(t, os.WriteFile(broken, []byte("["), 0o600))
	tests := map[string][]string{
		"no address":                      {flagInsecure},
		"neither TLS files nor -insecure": {flagAddress, nowhere},
		"both TLS files and -insecure":    {flagAddress, nowhere, flagInsecure, flagTLSDir, dir},
		"TLS files that aren't there":     {flagAddress, nowhere, flagTLSDir, dir},
		"a file that doesn't exist": {
			flagAddress, nowhere, flagInsecure, "-settings", filepath.Join(dir, "none.json"),
		},
		"invocations that aren't JSON": {flagAddress, nowhere, flagInsecure, "-invocations", broken},
		"a flag that doesn't exist":    {"-nonsense"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer

			require.Equal(t, 2, run(args, &out), out.String())
			require.NotEmpty(t, strings.TrimSpace(out.String()))
			require.NotContains(t, out.String(), "PASS")
		})
	}
}

// writeTLSDir writes the files of a collector's TLS directory for 127.0.0.1: an authority, and one certificate that
// it signed, which serves as the server's and the client's.
func writeTLSDir(t *testing.T) string {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	}
	caKey, key := newKey(), newKey()
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test authority"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "collector"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	for name, block := range map[string]*pem.Block{
		"ca.crt":  {Type: "CERTIFICATE", Bytes: caDER},
		"tls.crt": {Type: "CERTIFICATE", Bytes: leafDER},
		"tls.key": {Type: "EC PRIVATE KEY", Bytes: keyDER},
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600))
	}
	return dir
}

func TestTheCommandCallsACollectorOverMutualTLS(t *testing.T) {
	dir := writeTLSDir(t)
	address := serveSDKWith(t, hello{}, collector.Options{TLSDir: dir})

	var out bytes.Buffer
	require.Zero(t, run([]string{flagAddress, address, flagTLSDir, dir}, &out), out.String())
	require.Contains(t, out.String(), "PASS GetInfo/has a name, a version and v1alpha2\n")

	out.Reset()
	code := run([]string{flagAddress, address, flagInsecure}, &out)
	require.Equal(t, 1, code, "a collector that wants TLS refuses a plain call")
	require.Contains(t, out.String(), "FAIL GetCapabilities/answers: GetCapabilities: Unavailable")
}
