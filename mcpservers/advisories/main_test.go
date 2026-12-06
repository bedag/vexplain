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
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/mcpservers/advisories/internal/fetch"
	"github.com/bedag/vexplain/sdk/hosts"
)

// allowed is the host that the tests' fetcher may reach, which the certificate of an httptest server covers.
const allowed = "advisories.example.com"

func TestTheFlagsHaveTheirDefaults(t *testing.T) {
	var o options
	flags := flag.NewFlagSet("advisories", flag.ContinueOnError)
	o.addFlags(flags)

	require.NoError(t, flags.Parse(nil))
	require.Equal(t, options{bindAddress: ":8443", allowedDomains: strings.Join(hosts.Default, ","),
		maxBytes: 1 << 20, timeoutSeconds: 20}, o)
	fetching, err := o.fetching()
	require.NoError(t, err)
	require.Equal(t, hosts.Default, fetching.Domains)
	require.EqualValues(t, 1<<20, fetching.MaxBytes)
	require.Equal(t, 20*time.Second, fetching.Timeout)
	// vexplain-mcp ends a call at the MCPServer's own timeout, so the admin learns to set that one longer.
	require.Contains(t, flags.Lookup("timeout-seconds").Usage, "The MCPServer's timeoutSeconds must be longer")
}

// The list names hosts, never IP addresses, ports or wildcards, and the limits have bounds: a server that would fetch
// from anywhere, or without an end, doesn't start.
func TestTheFlagsAreChecked(t *testing.T) {
	valid := options{allowedDomains: allowed + ", .debian.org", maxBytes: 1024, timeoutSeconds: 1}
	fetching, err := valid.fetching()
	require.NoError(t, err)
	require.Equal(t, []string{allowed, ".debian.org"}, fetching.Domains)

	for _, refused := range []struct {
		want   string
		change func(*options)
	}{
		{"--allowed-domains: 10.0.0.1", func(o *options) { o.allowedDomains = allowed + ",10.0.0.1" }},
		{"--allowed-domains: *.example.com", func(o *options) { o.allowedDomains = "*.example.com" }},
		{"--allowed-domains names no host", func(o *options) { o.allowedDomains = " , " }},
		{"--max-bytes", func(o *options) { o.maxBytes = 2<<20 + 1 }},
		{"--max-bytes", func(o *options) { o.maxBytes = 1023 }},
		{"--timeout-seconds", func(o *options) { o.timeoutSeconds = 0 }},
		{"--timeout-seconds", func(o *options) { o.timeoutSeconds = 121 }},
	} {
		o := valid
		refused.change(&o)
		_, err := o.fetching()
		require.ErrorContains(t, err, refused.want)
	}
}

// served serves the handler of a fetcher that reaches the site alone, behind TLS, and returns the server.
func served(t *testing.T, maxBytes int64, site http.Handler) *httptest.Server {
	t.Helper()
	pages := httptest.NewTLSServer(site)
	t.Cleanup(pages.Close)
	transport := pages.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, pages.Listener.Addr().String())
	}
	server := httptest.NewTLSServer(handler(fetch.New(fetch.Options{
		Domains: []string{allowed}, MaxBytes: maxBytes, Timeout: 5 * time.Second, Transport: transport,
	})))
	t.Cleanup(server.Close)
	return server
}

// recorder keeps the bodies of the answers that a client receives, as they were sent.
type recorder struct {
	next   http.RoundTripper
	mu     sync.Mutex
	bodies [][]byte
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	response, err := r.next.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	r.mu.Lock()
	r.bodies = append(r.bodies, body)
	r.mu.Unlock()
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response, err
}

// last returns the body of the last answer.
func (r *recorder) last() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.bodies[len(r.bodies)-1]
}

// connect connects the SDK's client to the server, and returns the session with what it receives.
func connect(t *testing.T, server *httptest.Server) (*mcp.ClientSession, *recorder) {
	t.Helper()
	received := &recorder{next: server.Client().Transport}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "v0"}, nil).Connect(t.Context(),
		&mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: &http.Client{Transport: received},
			DisableStandaloneSSE: true}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close() })
	return session, received
}

func TestTheToolIsServedOverMCP(t *testing.T) {
	server := served(t, fetch.DefaultMaxBytes, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<script>alert(1)</script><p>CVE-2026-0001 is fixed in 1.2.3.</p>"))
	}))
	session, received := connect(t, server)

	listed, err := session.ListTools(t.Context(), nil)
	require.NoError(t, err)
	require.Len(t, listed.Tools, 1)
	require.Equal(t, toolFetch, listed.Tools[0].Name)
	// A declared output schema would oblige the server to send the page a second time, as structured content.
	require.Nil(t, listed.Tools[0].OutputSchema)
	schema, err := json.Marshal(listed.Tools[0].InputSchema)
	require.NoError(t, err)
	require.JSONEq(t, `{"type": "object", "required": ["url"], "additionalProperties": false, "properties": {"url": {
		"type": "string", "description": "The https URL of the page, on a host of the server's allowlist."}}}`,
		string(schema))

	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: toolFetch,
		Arguments: map[string]any{"url": "https://" + allowed + "/CVE-2026-0001"}})
	require.NoError(t, err)
	require.False(t, result.IsError)
	require.Len(t, result.Content, 1)
	text, isText := result.Content[0].(*mcp.TextContent)
	require.True(t, isText)
	require.JSONEq(t, `{"url": "https://`+allowed+`/CVE-2026-0001", "status": 200, "contentType": "text/html",
		"text": "CVE-2026-0001 is fixed in 1.2.3.", "truncated": false}`, text.Text)
	// The page travels once.
	require.Nil(t, result.StructuredContent)
	require.Equal(t, 1, bytes.Count(received.last(), []byte("CVE-2026-0001 is fixed in 1.2.3.")),
		string(received.last()))

	// A refusal is the tool's error, in the fetcher's fixed words.
	result, err = session.CallTool(t.Context(), &mcp.CallToolParams{Name: toolFetch,
		Arguments: map[string]any{"url": "https://other.example.com/a"}})
	require.NoError(t, err)
	require.True(t, result.IsError)
	require.Len(t, result.Content, 1)
	text, isText = result.Content[0].(*mcp.TextContent)
	require.True(t, isText)
	require.Equal(t, "the host is not on the allowlist", text.Text)
}

// vexplain-mcp takes an answer of at most 4 MiB, measured as the text that it receives. A page as long as --max-bytes
// allows, and made of what JSON writes longest, comes back whole and under 3 MiB, cut further, and says so.
func TestAFullPageFitsWhatVexplainMCPTakes(t *testing.T) {
	// Each line is 13 bytes long, and 21 in JSON: the text drops the control character.
	line := `""""<>&\\\\` + "\x01\n"
	body := strings.Repeat(line, maxMaxBytes/len(line)+1)[:maxMaxBytes]
	server := served(t, maxMaxBytes, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}))
	session, received := connect(t, server)

	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: toolFetch,
		Arguments: arguments{URL: "https://" + allowed + "/full"}})
	require.NoError(t, err)
	require.False(t, result.IsError)
	require.Nil(t, result.StructuredContent)
	require.Len(t, result.Content, 1)
	text, isText := result.Content[0].(*mcp.TextContent)
	require.True(t, isText)
	require.LessOrEqual(t, len(text.Text), 3<<20)
	// vexplain-mcp reads six bytes of a response for each byte of an answer, and a little more.
	require.LessOrEqual(t, len(received.last()), 6*(4<<20)+64<<10)

	var page fetch.Page
	require.NoError(t, json.Unmarshal([]byte(text.Text), &page))
	require.True(t, page.Truncated)
	whole := strings.ReplaceAll(body, "\x01", "")
	require.True(t, strings.HasPrefix(whole, page.Text))
	// The text ends with a line, and is cut no further than it has to be.
	require.Equal(t, byte('\n'), whole[len(page.Text)])
	require.Greater(t, len(text.Text), 3<<20-1<<10)
}

// The kubelet's probes get an answer on their own path, and nothing but /mcp is served beside it.
func TestTheHealthPathAnswersAProbe(t *testing.T) {
	server := served(t, fetch.DefaultMaxBytes, http.NotFoundHandler())
	for path, want := range map[string]int{
		"/healthz": http.StatusOK, "/": http.StatusNotFound, "/healthz/mcp": http.StatusNotFound,
	} {
		response, err := server.Client().Get(server.URL + path)
		require.NoError(t, err, path)
		require.NoError(t, response.Body.Close())
		require.Equal(t, want, response.StatusCode, path)
	}
}

// Without a certificate the server stops before it listens: it serves over HTTPS alone.
func TestServingNeedsACertificate(t *testing.T) {
	address := freeAddress(t)
	o := options{bindAddress: address, allowedDomains: allowed, maxBytes: 1 << 20, timeoutSeconds: 20}

	require.ErrorContains(t, run(t.Context(), o), "--tls-cert-file")

	o.certFile, o.keyFile = filepath.Join(t.TempDir(), "tls.crt"), filepath.Join(t.TempDir(), "tls.key")
	require.ErrorContains(t, run(t.Context(), o), "read the serving certificate")
	connection, err := net.DialTimeout("tcp", address, time.Second)
	if err == nil {
		_ = connection.Close()
	}
	require.Error(t, err, "something listens on %s", address)
}

// The manager renews the certificate in the Secret that the pod mounts, and the server shows the files as they are
// now, with no restart.
func TestARenewedCertificateIsServedWithoutARestart(t *testing.T) {
	dir := t.TempDir()
	o := options{bindAddress: freeAddress(t), certFile: filepath.Join(dir, "tls.crt"),
		keyFile: filepath.Join(dir, "tls.key"), allowedDomains: allowed, maxBytes: 1 << 20, timeoutSeconds: 20}
	first := writeCertificate(t, o)

	ctx, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- run(ctx, o) }()
	// shown returns the certificate that the server shows, once it listens.
	shown := func() []byte {
		var raw []byte
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			// The test compares the certificate itself.
			connection, err := tls.Dial("tcp", o.bindAddress, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec
			require.NoError(c, err)
			raw = connection.ConnectionState().PeerCertificates[0].Raw
			require.NoError(c, connection.Close())
		}, 5*time.Second, 20*time.Millisecond)
		return raw
	}
	require.Equal(t, first, shown())

	second := writeCertificate(t, o)
	require.NotEqual(t, first, second)
	require.Equal(t, second, shown())

	stop()
	require.NoError(t, <-stopped)
}

// freeAddress returns an address that is free now.
func freeAddress(t *testing.T) string {
	t.Helper()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, free.Close())
	return free.Addr().String()
}

// writeCertificate writes a new self-signed certificate and its key to the options' files, and returns the
// certificate. The key is drawn here, so that the repository holds none.
func writeCertificate(t *testing.T, o options) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "vexplain-advisories"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(o.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(o.keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return der
}
