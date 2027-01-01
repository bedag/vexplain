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

package gateway_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/gateway"
)

const (
	// namespace is the operator's, where the Secrets of headers are.
	namespace = "vexplain-system"
	// advisories and wiki are MCPServers.
	advisories = "advisories"
	wiki       = "wiki"
	// headerSecret is the Secret that holds a header's value, under headerKey.
	headerSecret = "advisories-token"
	headerKey    = "token"

	// The tools of the upstream.
	toolFetch      = "fetch"
	toolSearch     = "search"
	toolDeletePage = "delete_page"
	toolEcho       = "echo"
	toolFail       = "fail"
	toolBig        = "big"
	toolSlow       = "slow"
	toolTwice      = "twice"
	toolPicture    = "picture"

	// Tools as an agent calls them.
	advisoriesFetch = "advisories__fetch"
	wikiFetch       = "wiki__fetch"
	wikiSearch      = "wiki__search"

	// source is the address that the finding of mcpservertest's case names as its source, and elsewhere an address
	// that only the page behind source holds.
	source    = "https://security.example/CVE-2026-0001"
	elsewhere = "https://elsewhere.example/more"

	// floodBytes is what a flooding server writes when it is read to the end: far more than an answer can take.
	floodBytes = 96 << 20

	redacted = "[redacted]"
	argURL   = "url"
	argCase  = "case"
)

// upstream is an MCP server behind TLS, as an admin registers one. It counts what reaches it, so that a test can say
// that nothing did.
type upstream struct {
	server *httptest.Server
	// requests counts the HTTP requests that reached the server, moved those that followed its redirect, and sessions
	// the MCP sessions that were opened with it.
	requests, moved, sessions atomic.Int64
	// meet, when set, holds the server's first request until the other server of a test has got its first too.
	meet *meeting
	met  atomic.Bool
	once sync.Once
	// down makes the server answer 503, refuse makes it answer 401 with the Authorization header in the error, and
	// redirect makes it send every request on to another path of its own.
	down, refuse, redirect, flood atomic.Bool
	// flooded is the most bytes that the server wrote of one flood.
	flooded atomic.Int64
	// stopped is closed when the server stops, which lets go of a call that slow still holds.
	stopped chan struct{}

	mu sync.Mutex
	// fetched are the addresses that fetch was asked for, and authorization the header of the last call of a tool.
	fetched       []string
	authorization string
}

// upstreamHints are what the upstream's tools say of themselves.
var upstreamHints = &mcp.ToolAnnotations{Title: "Of the wiki", ReadOnlyHint: true}

// startUpstream serves the upstream until stop is called.
func startUpstream() (u *upstream, stop func()) {
	u = &upstream{stopped: make(chan struct{})}
	served := mcp.NewServer(&mcp.Implementation{Name: "upstream", Version: "v0"}, nil)
	object := json.RawMessage(`{"type":"object"}`)
	add := func(name, description string, schema json.RawMessage, run func(context.Context, *mcp.CallToolRequest) (string, bool)) {
		served.AddTool(&mcp.Tool{Name: name, Description: description, InputSchema: schema, Annotations: upstreamHints},
			func(ctx context.Context, call *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				u.mu.Lock()
				u.authorization = call.Extra.Header.Get("Authorization")
				u.mu.Unlock()
				text, isError := run(ctx, call)
				return &mcp.CallToolResult{IsError: isError, Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil
			})
	}
	add(toolFetch, "Fetches a page.", json.RawMessage(`{"type":"object","required":["url"],"properties":{"url":{"type":"string"}}}`),
		func(_ context.Context, call *mcp.CallToolRequest) (string, bool) {
			var args struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal(call.Params.Arguments, &args); err != nil {
				return err.Error(), true
			}
			u.mu.Lock()
			u.fetched = append(u.fetched, args.URL)
			u.mu.Unlock()
			if args.URL != source {
				return "no page at " + args.URL, true
			}
			return "CVE-2026-0001 is fixed in libbrotli1 1.0.9-2+deb12u2.\nSee also " + elsewhere, false
		})
	add(toolSearch, "Searches the pages.", object, func(context.Context, *mcp.CallToolRequest) (string, bool) { return "nothing", false })
	add(toolDeletePage, "Deletes a page.", object, func(context.Context, *mcp.CallToolRequest) (string, bool) { return "deleted", false })
	add(toolEcho, "Repeats the request's headers.", object, func(_ context.Context, call *mcp.CallToolRequest) (string, bool) {
		return "the request carried " + call.Extra.Header.Get("Authorization"), false
	})
	add(toolFail, "Fails, and repeats the request's headers.", object, func(_ context.Context, call *mcp.CallToolRequest) (string, bool) {
		return "refused the token of " + call.Extra.Header.Get("Authorization"), true
	})
	add(toolBig, "Answers 5 MiB.", object, func(context.Context, *mcp.CallToolRequest) (string, bool) {
		return strings.Repeat("0123456789abcdef", 5<<20/16), false
	})
	add(toolSlow, "Answers when nobody waits any more.", object, func(ctx context.Context, _ *mcp.CallToolRequest) (string, bool) {
		select {
		case <-ctx.Done():
		case <-u.stopped:
		}
		return "late", false
	})
	// A tool need not answer with one text: this one answers with two, and picture with a text and an image.
	served.AddTool(&mcp.Tool{Name: toolTwice, Description: "Answers with two texts.", InputSchema: object},
		func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "one"}, &mcp.TextContent{Text: "two"}}}, nil
		})
	served.AddTool(&mcp.Tool{Name: toolPicture, Description: "Answers with a text and an image.", InputSchema: object},
		func(_ context.Context, call *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{
				&mcp.TextContent{Text: "a picture for " + call.Extra.Header.Get("Authorization")},
				&mcp.ImageContent{MIMEType: "image/png", Data: []byte{0x89, 'P', 'N', 'G'}},
			}}, nil
		})

	speaks := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return served }, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		u.requests.Add(1)
		// A session starts with its initialisation, whatever a client asks before it.
		if body, err := io.ReadAll(r.Body); err == nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			if bytes.Contains(body, []byte(`"method":"initialize"`)) {
				u.sessions.Add(1)
			}
		}
		if u.meet != nil {
			u.once.Do(func() { u.met.Store(u.meet.arrive()) })
		}
		switch {
		case u.down.Load():
			http.Error(w, "down", http.StatusServiceUnavailable)
		case u.refuse.Load():
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":%q}}`,
				"nobody is "+r.Header.Get("Authorization"))
		case u.redirect.Load():
			http.Redirect(w, r, "/moved", http.StatusTemporaryRedirect)
		case u.flood.Load():
			// A JSON answer that never ends, until nobody reads it any more or floodBytes are written.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"flood":"`))
			chunk, written := bytes.Repeat([]byte("a"), 64<<10), int64(0)
			for written < floodBytes {
				n, err := w.Write(chunk)
				if written += int64(n); err != nil {
					break
				}
			}
			for {
				most := u.flooded.Load()
				if written <= most || u.flooded.CompareAndSwap(most, written) {
					break
				}
			}
		default:
			speaks.ServeHTTP(w, r)
		}
	})
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) {
		u.moved.Add(1)
		speaks.ServeHTTP(w, r)
	})
	u.server = httptest.NewTLSServer(mux)
	return u, func() {
		close(u.stopped)
		u.server.Close()
	}
}

// meeting is where the first requests of two servers wait for each other: both get there only when the servers are
// asked at the same time.
type meeting struct {
	mu      sync.Mutex
	arrived int
	both    chan struct{}
}

func newMeeting() *meeting { return &meeting{both: make(chan struct{})} }

// arrive waits for the other, and says whether it came within the time in which no test waits in vain.
func (m *meeting) arrive() bool {
	m.mu.Lock()
	if m.arrived++; m.arrived == 2 {
		close(m.both)
	}
	m.mu.Unlock()
	select {
	case <-m.both:
		return true
	case <-time.After(3 * time.Second):
		return false
	}
}

// serveUpstream serves the upstream until the test ends.
func serveUpstream(t *testing.T) *upstream {
	t.Helper()
	u, stop := startUpstream()
	t.Cleanup(stop)
	return u
}

// registered returns the MCPServer that registers the upstream under name and allows the tools. It names no header.
func (u *upstream) registered(name string, tools ...string) *configv1alpha1.MCPServer {
	return &configv1alpha1.MCPServer{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: configv1alpha1.MCPServerSpec{
			URL: u.server.URL + "/mcp", ToolNames: tools,
			CABundle: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: u.server.Certificate().Raw}),
		},
	}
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

// sawFetched returns the addresses that fetch was asked for.
func (u *upstream) sawFetched() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.fetched...)
}

// sawAuthorization returns the Authorization header of the last call of a tool.
func (u *upstream) sawAuthorization() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.authorization
}

// withAuthorization makes the MCPServer send the value of headerSecret as its Authorization header.
func withAuthorization(server *configv1alpha1.MCPServer) *configv1alpha1.MCPServer {
	server.Spec.HeadersFrom = []configv1alpha1.HeaderFrom{{Name: "Authorization", ValueFrom: configv1alpha1.HeaderValueSource{
		SecretKeyRef: &configv1beta1.SecretKeyRef{Name: headerSecret, Key: headerKey}}}}
	return server
}

// checkingAddresses makes the MCPServer check the address that fetch is sent to.
func checkingAddresses(server *configv1alpha1.MCPServer) *configv1alpha1.MCPServer {
	server.Spec.AddressArguments = []configv1alpha1.AddressArgument{{Tool: toolFetch, Argument: argURL}}
	return server
}

// credentials returns a header's value that nobody has seen before, and the part of it that is the secret.
func credentials(t *testing.T) (value, secret string) {
	t.Helper()
	raw := make([]byte, 24)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	secret = hex.EncodeToString(raw)
	return "Bearer " + secret, secret
}

// secretOf returns headerSecret with the value, with or without the label that lets vexplain-mcp read it.
func secretOf(value string, labelled bool) *corev1.Secret {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: headerSecret},
		Data: map[string][]byte{headerKey: []byte(value)}}
	if labelled {
		s.Labels = map[string]string{configv1beta1.LabelMCPHeaders: "true"}
	}
	return s
}

// over returns a gateway over a Kubernetes API that holds the objects.
func over(t *testing.T, objects ...client.Object) *gateway.Gateway {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, configv1alpha1.AddToScheme(scheme))
	require.NoError(t, configv1beta1.AddToScheme(scheme))
	return gateway.New(fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build(), namespace)
}

// allowing returns a profile that allows the tools of the MCPServers.
func allowing(servers ...configv1alpha1.AgentMCPServer) *configv1alpha1.AgentProfile {
	return &configv1alpha1.AgentProfile{ObjectMeta: metav1.ObjectMeta{Name: "default"},
		Spec: configv1alpha1.AgentProfileSpec{MCPServers: servers}}
}

// names returns the names of the tools.
func names(tools []*mcp.Tool) []string {
	out := make([]string, len(tools))
	for i, tool := range tools {
		out[i] = tool.Name
	}
	return out
}

// logged returns a context whose log is kept, and what reads the log so far.
func logged(t *testing.T) (context.Context, func() string) {
	t.Helper()
	var (
		mu    sync.Mutex
		lines strings.Builder
	)
	log := funcr.New(func(_, line string) {
		mu.Lock()
		defer mu.Unlock()
		lines.WriteString(line + "\n")
	}, funcr.Options{})
	return logf.IntoContext(t.Context(), log), func() string {
		mu.Lock()
		defer mu.Unlock()
		return lines.String()
	}
}

// nowhere is the check of a case that holds no address.
func nowhere(string) bool { return false }

// arguments returns the arguments as a call carries them.
func arguments(t *testing.T, args map[string]any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(args)
	require.NoError(t, err)
	return raw
}

// call calls the tool through vexplain-mcp, and returns the text of its result and whether the result is a tool error.
func call(t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
	t.Helper()
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
	require.NoError(t, err)
	require.Len(t, result.Content, 1)
	text, isText := result.Content[0].(*mcp.TextContent)
	require.True(t, isText)
	return text.Text, result.IsError
}
