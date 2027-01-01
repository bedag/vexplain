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

// Package gateway is how vexplain-mcp reaches the MCP servers that an admin registered: it offers a profile the tools
// that the MCPServer and the profile both allow, calls one for a case, and keeps each MCPServer's status.
//
// It is a boundary in both directions. A tool's answer may support a pass, so a tool is sent only to an address of
// the case, an answer past the cap is an error and never a cut answer, and no redirect is followed. And the headers
// that a server takes are credentials that the agent must not see: their values are read from labelled Secrets for
// each call, sent over HTTPS alone, and replaced by "[redacted]" in every answer and every error before either leaves
// this package.
package gateway

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/prompt"
)

// MaxAnswerBytes is the largest answer of a tool that is taken: what a ledger entry holds. A larger one is an error.
const MaxAnswerBytes = ledger.MaxOutputBytes

const (
	// maxBodyBytes is the most that is read of one HTTP response of a server. JSON writes a byte of a text in six at
	// most, so no answer within the cap needs more, and a server can't fill the memory with one that is past it.
	maxBodyBytes = 6*MaxAnswerBytes + 64<<10
	// defaultTimeoutSeconds bounds a request to an MCPServer that names no timeout, as the kind's default does.
	defaultTimeoutSeconds = 30
	// separator joins an MCPServer's name, which holds no underscore, and a tool's.
	separator = "__"
	// maxNameLength is the most characters that a ledger entry takes of a tool's name.
	maxNameLength = 127
	// redacted is what replaces a header's value.
	redacted = "[redacted]"
)

var (
	// errPastCap refuses an answer that is larger than a ledger entry holds.
	errPastCap = fmt.Errorf("the answer is past the cap of %d bytes, and an answer is never cut", MaxAnswerBytes)
	// errRedirect refuses every redirect: the headers go to the address that the admin registered, and nowhere else.
	errRedirect = errors.New("the server answered with a redirect, and none is followed")
)

// RefusedError says why a call was itself wrong, so that nothing was asked: what became of a call that a server
// answered or failed to answer is none.
type RefusedError struct{ reason string }

func (e *RefusedError) Error() string { return e.reason }

// Refuse returns the RefusedError of the format.
func Refuse(format string, args ...any) error {
	return &RefusedError{reason: fmt.Sprintf(format, args...)}
}

// ServerOf returns the MCPServer of the tool <server>__<tool>, and nothing for a name that has no server.
func ServerOf(name string) string {
	server, _, _ := strings.Cut(name, separator)
	if server == name {
		return ""
	}
	return server
}

// The gateway reads the MCPServers, and the Secrets of their headers in vexplain-mcp's namespace, from a cache, which
// lists and watches them and sends no get. RBAC can't select by label, so the role reaches every Secret of that
// namespace; the cache asks for those that carry the label of the headers alone.
// +kubebuilder:rbac:groups=config.vexplain.bedag.ch,resources=mcpservers,verbs=list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=list;watch,namespace=vexplain-triage

// Gateway reaches the MCP servers that the cluster's MCPServers register. It keeps no session and no header.
type Gateway struct {
	client    client.Client
	namespace string
	// authorityFile is the file of the PEM bundle of vexplain's own authority, or empty.
	authorityFile string
}

// New returns a gateway that reads the MCPServers through c, and their headers' Secrets in namespace,
// vexplain-mcp's own.
func New(c client.Client, namespace string) *Gateway {
	return &Gateway{client: c, namespace: namespace}
}

// TrustAuthority makes the gateway check the certificate of an MCPServer that names no caBundle against the PEM bundle
// in file too, beside the system's roots: the bundle of vexplain's own authority, which signs the servers that vexplain
// ships. It returns the gateway.
func (g *Gateway) TrustAuthority(file string) *Gateway {
	g.authorityFile = file
	return g
}

// allowance is what profiles may use of one MCPServer: the tools that its toolNames and a profile's entry both allow.
type allowance struct {
	server configv1alpha1.MCPServer
	tools  []string
}

// allowances returns what the profiles may use of each MCPServer that one of them names and the cluster registers,
// in the order in which the servers are first named. An MCPServer's toolNames is the ceiling: an entry narrows it, or,
// without toolNames of its own, allows all of it. Nothing is asked of any server.
func (g *Gateway) allowances(ctx context.Context, profiles ...*configv1alpha1.AgentProfile) ([]*allowance, error) {
	var found []*allowance
	for _, profile := range profiles {
		for _, entry := range profile.Spec.MCPServers {
			i := slices.IndexFunc(found, func(a *allowance) bool { return a.server.Name == entry.Name })
			if i < 0 {
				registered := &allowance{}
				switch err := g.client.Get(ctx, client.ObjectKey{Name: entry.Name}, &registered.server); {
				case apierrors.IsNotFound(err):
					continue
				case err != nil:
					return nil, unread(ctx, "the MCPServer "+entry.Name, err)
				}
				found, i = append(found, registered), len(found)
			}
			for _, tool := range found[i].server.Spec.ToolNames {
				if (len(entry.ToolNames) == 0 || slices.Contains(entry.ToolNames, tool)) && !slices.Contains(found[i].tools, tool) {
					found[i].tools = append(found[i].tools, tool)
				}
			}
		}
	}
	return found, nil
}

// named returns the name under which an agent calls the tool of the server, and whether a ledger entry takes it: a
// tool whose call couldn't be written is not offered.
func named(server, tool string) (string, bool) {
	name := server + separator + tool
	return name, utf8.RuneCountInString(name) <= maxNameLength
}

// Allowed returns the names <server>__<tool> that the profile may call, sorted: the tools that an MCPServer's
// toolNames and the profile's entry both allow. It reads the Kubernetes API alone and asks no server, so it says
// nothing of whether a server has the tool, or answers at all: a call finds that out.
func (g *Gateway) Allowed(ctx context.Context, profile *configv1alpha1.AgentProfile) ([]string, error) {
	found, err := g.allowances(ctx, profile)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, allowed := range found {
		for _, tool := range allowed.tools {
			if name, fits := named(allowed.server.Name, tool); fits {
				names = append(names, name)
			}
		}
	}
	slices.Sort(names)
	return names, nil
}

// Tools returns the tools that the profiles allow together, each once and named <server>__<tool>, with the
// description, the schema and the annotations that its server gives now: the allowed tools that the servers have. It
// is for a list of the tools alone, since it asks every server, each once however many profiles name it, and all at
// the same time. A server that can't be asked is logged and offers nothing, and the others' tools are returned all the
// same.
func (g *Gateway) Tools(ctx context.Context, profiles ...*configv1alpha1.AgentProfile) ([]*mcp.Tool, error) {
	found, err := g.allowances(ctx, profiles...)
	if err != nil {
		return nil, err
	}
	log := logf.FromContext(ctx)
	listed := make([][]*mcp.Tool, len(found))
	var asked sync.WaitGroup
	for i, allowed := range found {
		asked.Go(func() {
			offered, err := g.offered(ctx, &allowed.server)
			if err != nil {
				// The error has passed the gateway's replacements: it holds no header's value.
				log.Error(err, "Could not ask an MCP server for its tools, so none of them is listed", "mcpServer", allowed.server.Name)
				return
			}
			for _, tool := range offered {
				if !slices.Contains(allowed.tools, tool.Name) {
					continue
				}
				name, fits := named(allowed.server.Name, tool.Name)
				if !fits {
					log.Info("A tool of an MCP server is not offered: its name is longer than a ledger entry takes", "tool", name)
					continue
				}
				listed[i] = append(listed[i], &mcp.Tool{Name: name, Description: tool.Description,
					InputSchema: tool.InputSchema, Annotations: tool.Annotations})
			}
		})
	}
	asked.Wait()
	return slices.Concat(listed...), nil
}

// Call calls <server>__<tool> with the arguments, a JSON object, and returns the answer: its text, or its JSON when
// it holds more than text. It asks the server only for a tool that the MCPServer allows, and only when each argument
// that the MCPServer names as an address holds one for which fromCase holds. An error of the tool, an answer past
// MaxAnswerBytes and a server that doesn't answer in its time are errors. Neither the answer nor an error holds a
// header's value, and an error holds no word of the Kubernetes API's: both are written into the ledger. A call that
// was itself wrong, so that nothing was asked, is a *RefusedError.
//
// The arguments must be one JSON object that names each argument once, and none under a name that a server could
// read as an address argument's: see Object and the address check.
func (g *Gateway) Call(ctx context.Context, name string, arguments json.RawMessage, fromCase func(string) bool) ([]byte, error) {
	serverName, tool, found := strings.Cut(name, separator)
	if !found {
		return nil, Refuse("%s is no tool of an MCP server", name)
	}
	var server configv1alpha1.MCPServer
	switch err := g.client.Get(ctx, client.ObjectKey{Name: serverName}, &server); {
	case apierrors.IsNotFound(err):
		return nil, Refuse("no MCPServer %s is registered", serverName)
	case err != nil:
		return nil, unread(ctx, "the MCPServer "+serverName, err)
	}
	if !slices.Contains(server.Spec.ToolNames, tool) {
		return nil, Refuse("the MCPServer %s allows no tool %s", serverName, tool)
	}
	// The server gets the arguments as they were checked: one object, each name once.
	args, err := Object(arguments)
	if err != nil {
		return nil, err
	}
	if err := checkAddresses(&server, tool, args, fromCase); err != nil {
		return nil, err
	}

	var answer []byte
	err = g.ask(ctx, &server, func(ctx context.Context, session *mcp.ClientSession, redact *strings.Replacer) error {
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			return err
		}
		raw, err := answerOf(result)
		if err != nil {
			return err
		}
		// The cap is on what leaves the package, which is what the ledger is asked to hold.
		text := redact.Replace(string(raw))
		switch {
		case result.IsError:
			return fmt.Errorf("the tool %s reported an error: %s", tool, text)
		case result.NeedsInput():
			return fmt.Errorf("the tool %s asks for more input, which nobody gives it", tool)
		case len(text) > MaxAnswerBytes:
			return errPastCap
		}
		answer = []byte(text)
		return nil
	})
	return answer, err
}

// answerOf returns what is kept of a tool's result: its text, when text is all that it holds, and otherwise its JSON,
// so that an answer is kept whole whatever it is made of.
func answerOf(result *mcp.CallToolResult) ([]byte, error) {
	texts := make([]string, 0, len(result.Content))
	for _, content := range result.Content {
		if text, isText := content.(*mcp.TextContent); isText {
			texts = append(texts, text.Text)
		}
	}
	if len(texts) > 0 && len(texts) == len(result.Content) {
		return []byte(strings.Join(texts, "\n")), nil
	}
	return json.Marshal(result)
}

// offered returns the tools that the server lists now, each name once, with no header's value in them.
//
// shortcut: only the first page of the list is read, which holds every tool of the servers known so far; follow the
// list's cursor, up to a bound, when a server pages its tools.
func (g *Gateway) offered(ctx context.Context, server *configv1alpha1.MCPServer) ([]*mcp.Tool, error) {
	var tools []*mcp.Tool
	err := g.ask(ctx, server, func(ctx context.Context, session *mcp.ClientSession, redact *strings.Replacer) error {
		listed, err := session.ListTools(ctx, nil)
		if err != nil {
			return err
		}
		// A description and a schema are text of the server's too, so they pass the same redaction as an answer.
		raw, err := json.Marshal(listed.Tools)
		if err != nil {
			return err
		}
		return json.Unmarshal([]byte(redact.Replace(string(raw))), &tools)
	})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	return slices.DeleteFunc(tools, func(tool *mcp.Tool) bool {
		again := tool == nil || seen[tool.Name]
		if !again {
			seen[tool.Name] = true
		}
		return again
	}), nil
}

// unread logs why an object of the Kubernetes API couldn't be read, and returns an error that names the object alone:
// what Call returns reaches the ledger and the agent, and the API's own words are for neither.
func unread(ctx context.Context, what string, err error) error {
	logf.FromContext(ctx).Error(err, "Could not read an object that an MCP server's call needs", "object", what)
	return fmt.Errorf("%s could not be read", what)
}

// headerError says why the Secret of a header can't be used. It names the Secret, and never a value.
type headerError struct{ reason string }

func (e *headerError) Error() string { return e.reason }

// headers returns the headers that every request to the server carries, each value read now from its Secret in
// vexplain-mcp's namespace. A Secret without the label is not read for a header, whatever it holds: the label is the
// admin's word that vexplain-mcp may send the value. A cache that holds the labelled Secrets alone can't tell a
// missing Secret from one without the label, so the error names both.
func (g *Gateway) headers(ctx context.Context, server *configv1alpha1.MCPServer) (http.Header, error) {
	headers := http.Header{}
	for _, header := range server.Spec.HeadersFrom {
		ref := header.ValueFrom.SecretKeyRef
		if ref == nil {
			return nil, &headerError{fmt.Sprintf("the header %s of the MCPServer %s names no Secret", header.Name, server.Name)}
		}
		key := client.ObjectKey{Namespace: g.namespace, Name: ref.Name}
		var secret corev1.Secret
		err := g.client.Get(ctx, key, &secret)
		switch {
		case apierrors.IsNotFound(err), err == nil && secret.Labels[configv1beta1.LabelMCPHeaders] != "true":
			return nil, &headerError{fmt.Sprintf("the Secret %s of the header %s does not exist, or does not carry the label %s=true",
				key, header.Name, configv1beta1.LabelMCPHeaders)}
		case err != nil:
			return nil, unread(ctx, "the Secret "+key.String(), err)
		}
		// A value with a newline at its end, as `echo value | base64` makes it, is no header.
		value := strings.TrimSpace(string(secret.Data[ref.Key]))
		if value == "" {
			return nil, &headerError{fmt.Sprintf("the Secret %s of the header %s holds no value under the key %q", key, header.Name, ref.Key)}
		}
		headers.Set(header.Name, value)
	}
	return headers, nil
}

// redactor returns what replaces each header's value in a text by "[redacted]": the value as it is and as JSON writes
// it, and, of a value such as "Bearer abc", the credentials after the scheme too, since a server that refuses a token
// repeats it without its scheme.
func redactor(headers http.Header) *strings.Replacer {
	var secrets []string
	add := func(secret string) {
		if secret == "" {
			return
		}
		secrets = append(secrets, secret)
		if written, err := json.Marshal(secret); err == nil && string(written[1:len(written)-1]) != secret {
			secrets = append(secrets, string(written[1:len(written)-1]))
		}
	}
	for _, values := range headers {
		for _, value := range values {
			add(value)
			if _, credentials, found := strings.Cut(value, " "); found {
				add(strings.TrimSpace(credentials))
			}
		}
	}
	return replacing(secrets, redacted)
}

// replacing returns what replaces each of the texts by with, the longest first, so that none is replaced only in
// part. A text of no length is none.
func replacing(texts []string, with string) *strings.Replacer {
	texts = slices.DeleteFunc(slices.Clone(texts), func(text string) bool { return text == "" })
	slices.SortFunc(texts, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	pairs := make([]string, 0, 2*len(texts))
	for _, text := range texts {
		pairs = append(pairs, text, with)
	}
	return strings.NewReplacer(pairs...)
}

// withoutAddress returns what replaces the server's address in an error by "[address]": the URL, and its host with
// and without the scheme and the port, as Go's errors of a connection quote them. An error names its MCPServer, and
// the address stays where the admin wrote it: it is none of the agent's, nor of whoever reads a ledger or a log.
func withoutAddress(server *configv1alpha1.MCPServer) *strings.Replacer {
	parts := []string{server.Spec.URL}
	if address, err := url.Parse(server.Spec.URL); err == nil && address.Host != "" {
		parts = append(parts, address.Scheme+"://"+address.Host, address.Host, address.Hostname())
	}
	return replacing(parts, "[address]")
}

// roots returns what the server's certificate is checked against. An MCPServer's caBundle is the admin's word on who
// signed the server, so it is checked against that alone. Without one it is the system's roots, which nil stands for,
// and, where the gateway knows the file of vexplain's own authority, that bundle beside them. The file is read for
// every call, so a renewed bundle is taken up with no restart. A file that can't be used is logged, and the error names
// the MCPServer alone: it reaches the ledger and the agent, and a path of this pod is for neither.
func (g *Gateway) roots(ctx context.Context, server *configv1alpha1.MCPServer) (*x509.CertPool, error) {
	if len(server.Spec.CABundle) > 0 {
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(server.Spec.CABundle) {
			return nil, fmt.Errorf("the MCPServer %s: spec.caBundle holds no certificate", server.Name)
		}
		return roots, nil
	}
	if g.authorityFile == "" {
		return nil, nil
	}
	// The system's pool is a copy, which the authority's certificates are added to.
	roots, err := x509.SystemCertPool()
	if err == nil {
		var bundle []byte
		if bundle, err = os.ReadFile(g.authorityFile); err == nil && !roots.AppendCertsFromPEM(bundle) {
			err = errors.New("the file holds no certificate")
		}
	}
	if err != nil {
		logf.FromContext(ctx).Error(err, "Could not read the bundle of vexplain's authority", "file", g.authorityFile)
		return nil, fmt.Errorf("the MCPServer %s: the bundle of vexplain's authority could not be read", server.Name)
	}
	return roots, nil
}

// ask opens a session with the server, runs f in it and closes it, within the MCPServer's timeout. The server's
// certificate is checked against what roots returns for the MCPServer. f gets what replaces
// the headers' values in a text, for what it returns besides its error. Every error of ask but a *headerError, which
// names a Secret and is returned before anything is read of it, has passed that replacement, and names the MCPServer
// without its address.
//
// shortcut: no session is kept, so every call pays a TLS handshake and MCP's initialisation; keep one per MCPServer
// when the handshake shows in a run's time.
func (g *Gateway) ask(ctx context.Context, server *configv1alpha1.MCPServer,
	f func(context.Context, *mcp.ClientSession, *strings.Replacer) error) error {
	headers, err := g.headers(ctx, server)
	if err != nil {
		return err
	}
	redact := redactor(headers)
	roots, err := g.roots(ctx, server)
	if err != nil {
		return err
	}
	// A transport of the call's own: the process's default one may be wrapped, and nothing of it is needed. The call's
	// deadline bounds every step, so the transport needs no timeout of its own.
	transport := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		ForceAttemptHTTP2: true,
	}
	defer transport.CloseIdleConnections()

	seconds := ptr.Deref(server.Spec.TimeoutSeconds, defaultTimeoutSeconds)
	timed, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
	defer cancel()
	err = func() error {
		session, err := mcp.NewClient(&mcp.Implementation{Name: identity.AudienceMCP, Version: prompt.ContractVersion}, nil).
			Connect(timed, &mcp.StreamableClientTransport{
				Endpoint: server.Spec.URL,
				HTTPClient: &http.Client{
					Transport:     sending{headers: headers, until: timed, next: transport},
					CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
				},
				// The session lives for one request, so it needs no stream for what the server sends on its own, and
				// a request that fails has failed.
				DisableStandaloneSSE: true,
				MaxRetries:           -1,
				MaxEventSize:         maxBodyBytes,
			}, nil)
		if err != nil {
			return err
		}
		defer func() { _ = session.Close() }()
		return f(timed, session, redact)
	}()
	switch {
	case err == nil:
		return nil
	case timed.Err() != nil && ctx.Err() == nil:
		return fmt.Errorf("the MCPServer %s did not answer in its time (timeoutSeconds: %d)", server.Name, seconds)
	}
	return fmt.Errorf("the MCPServer %s: %s", server.Name, withoutAddress(server).Replace(redact.Replace(err.Error())))
}

// sending adds the headers to every request, which must go over HTTPS, ends it when until does, and bounds what is
// read of the answer.
type sending struct {
	headers http.Header
	until   context.Context
	next    http.RoundTripper
}

func (s sending) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Scheme != "https" {
		return nil, errors.New("an MCP server is reached over HTTPS alone")
	}
	// The SDK closes a session with a request in a time of its own, and the MCPServer's timeout bounds that one too.
	// What cancels here is let go when until ends, which is when the call does.
	ctx, cancel := context.WithCancel(request.Context())
	context.AfterFunc(s.until, cancel)
	request = request.Clone(ctx)
	maps.Copy(request.Header, s.headers)
	response, err := s.next.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	response.Body = &capped{ReadCloser: response.Body, left: maxBodyBytes}
	return response, nil
}

// capped is a response's body that fails once more than left bytes were read of it.
type capped struct {
	io.ReadCloser
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if c.left -= int64(n); c.left < 0 {
		return 0, errPastCap
	}
	return n, err
}
