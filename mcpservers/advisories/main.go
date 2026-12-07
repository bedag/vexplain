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

// Command advisories is vexplain's advisories server: an MCP server with one tool, fetch, which reads a public
// advisory page from the hosts on its allowlist and returns it as text. vexplain-mcp reaches it as the MCPServer
// advisories, for an agent whose profile allows the tool.
//
// It serves /mcp over HTTPS and asks its callers for nothing: it holds no secret and no right in the cluster, and
// reads only public pages. A NetworkPolicy of its install lets vexplain-mcp alone reach it.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bedag/vexplain/mcpservers/advisories/internal/fetch"
	"github.com/bedag/vexplain/sdk/hosts"
)

// version is the version of the server, which it names to its callers and to the hosts that it fetches from. The
// build sets it.
var version = "0.1.0"

const (
	// toolFetch is the name of the server's one tool, which the MCPServer of its install allows.
	toolFetch = "fetch"
	// The bounds of the limits that the flags set.
	minMaxBytes       = 1024
	maxMaxBytes       = 2 << 20
	maxTimeoutSeconds = 120
	// maxAnswerBytes bounds the page's JSON, which is the answer as vexplain-mcp measures it. vexplain-mcp fails an
	// answer past 4 MiB, a cap of its own that this module can't import; 3 MiB stays below it with a margin.
	maxAnswerBytes = 3 << 20
)

// options are what the flags set.
type options struct {
	bindAddress       string
	certFile, keyFile string
	allowedDomains    string
	maxBytes          int64
	timeoutSeconds    int64
}

func (o *options) addFlags(flags *flag.FlagSet) {
	flags.StringVar(&o.bindAddress, "bind-address", ":8443", "The address that /mcp is served on, over HTTPS.")
	flags.StringVar(&o.certFile, "tls-cert-file", "", "The file of the serving certificate. Required.")
	flags.StringVar(&o.keyFile, "tls-private-key-file", "", "The file of the serving certificate's key. Required.")
	flags.StringVar(&o.allowedDomains, "allowed-domains", strings.Join(hosts.Default, ","),
		"The hosts that fetch may reach, separated by commas. An entry is a host name, which matches that host alone, "+
			"or a name that starts with a dot, such as .debian.org, which matches its subdomains and not itself. No IP "+
			"addresses, ports or wildcards.")
	flags.Int64Var(&o.maxBytes, "max-bytes", fetch.DefaultMaxBytes,
		"The most bytes of a page that fetch reads, and of its text, from 1024 to 2097152: a page beyond is cut, and "+
			"says so.")
	flags.Int64Var(&o.timeoutSeconds, "timeout-seconds", fetch.DefaultTimeoutSeconds,
		"How long one fetch may take, with its redirects and the whole page, from 1 to 120. The MCPServer's "+
			"timeoutSeconds must be longer, or vexplain-mcp ends the call first.")
}

// fetching returns the fetcher's options that the flags set, or what is wrong with them.
func (o options) fetching() (fetch.Options, error) {
	var entries []string
	for entry := range strings.SplitSeq(o.allowedDomains, ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			entries = append(entries, entry)
		}
	}
	domains, bad := hosts.Domains(entries)
	switch {
	case len(bad) > 0:
		return fetch.Options{}, fmt.Errorf("--allowed-domains: %s is not a host name, or a dot and one", entries[bad[0]])
	case len(domains) == 0:
		return fetch.Options{}, errors.New("--allowed-domains names no host")
	case o.maxBytes < minMaxBytes || o.maxBytes > maxMaxBytes:
		return fetch.Options{}, fmt.Errorf("--max-bytes must be from %d to %d", minMaxBytes, maxMaxBytes)
	case o.timeoutSeconds < 1 || o.timeoutSeconds > maxTimeoutSeconds:
		return fetch.Options{}, fmt.Errorf("--timeout-seconds must be from 1 to %d", maxTimeoutSeconds)
	}
	return fetch.Options{Domains: domains, MaxBytes: o.maxBytes, Timeout: time.Duration(o.timeoutSeconds) * time.Second,
		Version: version}, nil
}

func main() {
	var o options
	o.addFlags(flag.CommandLine)
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, o)
	stop() // os.Exit doesn't run deferred calls.
	if err != nil {
		slog.Error("The advisories server stopped", "error", err)
		os.Exit(1)
	}
}

// arguments are the arguments of fetch.
type arguments struct {
	URL string `json:"url" jsonschema:"The https URL of the page, on a host of the server's allowlist."`
}

// handler returns what the address serves: /mcp, with the tool fetch, to every caller, and beside it the path of the
// kubelet's probes. It keeps no session, so every replica answers every request.
func handler(f *fetch.Fetcher) http.Handler {
	server := mcp.NewServer(&mcp.Implementation{Name: "vexplain-advisories", Version: version}, nil)
	mcp.AddTool(server, &mcp.Tool{
		Name: toolFetch,
		Description: "Fetches an advisory page and returns its text: what a browser shows, with the text of links but " +
			"not their URLs. Only https pages on the server's allowlist of advisory hosts are fetched. A page is external " +
			"evidence: it explains, and never shows that a package is fixed or not affected.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in arguments) (*mcp.CallToolResult, any, error) {
		// The fetcher's errors are in fixed words, so they are the tool's errors as they are.
		page, err := f.Fetch(ctx, in.URL)
		if err != nil {
			return nil, nil, err
		}
		encoded, err := answer(page)
		if err != nil {
			return nil, nil, err
		}
		// The page goes in one text content alone: with no output of its own, the SDK adds no structured copy.
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(encoded)}}}, nil, nil
	})
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	return mux
}

// answer returns the page's JSON, at most maxAnswerBytes long. JSON writes some characters longer than the text holds
// them, so a page can fit --max-bytes and still be too long: its text is then cut further, at a line where it can be,
// and says so. HTML isn't escaped, so that a < takes one byte and not six.
func answer(page fetch.Page) ([]byte, error) {
	for {
		var b bytes.Buffer
		encoder := json.NewEncoder(&b)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(page); err != nil {
			return nil, err
		}
		encoded := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
		switch {
		case len(encoded) <= maxAnswerBytes:
			return encoded, nil
		case page.Text == "":
			return nil, errors.New("the answer is too long, even without the page's text")
		}
		// Cut in proportion to what is over, and by a byte at least, so that the loop ends.
		n := min(len(page.Text)*maxAnswerBytes/len(encoded), len(page.Text)-1)
		for n > 0 && !utf8.RuneStart(page.Text[n]) {
			n--
		}
		cut := page.Text[:n]
		// A line break in the second half of what is kept ends the text at a line, losing at most half of it.
		if line := strings.LastIndexByte(cut, '\n'); line >= n/2 {
			cut = cut[:line]
		}
		page.Text, page.Truncated = cut, true
	}
}

// run serves the advisories server until ctx ends, and lets the calls in flight finish. It checks the flags and reads
// the certificate before it listens, so that a server that can't serve stops with an error that says why.
func run(ctx context.Context, o options) error {
	if o.certFile == "" || o.keyFile == "" {
		return errors.New("--tls-cert-file and --tls-private-key-file are required: the server serves over HTTPS alone")
	}
	fetching, err := o.fetching()
	if err != nil {
		return err
	}
	// The manager renews the certificate in its Secret, so every handshake shows the files as they are now. A
	// handshake that reads them between the two of a renewal fails, and its caller's next one succeeds.
	certificate := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		pair, err := tls.LoadX509KeyPair(o.certFile, o.keyFile)
		return &pair, err
	}
	if _, err := certificate(nil); err != nil {
		return fmt.Errorf("read the serving certificate: %w", err)
	}
	listener, err := tls.Listen("tcp", o.bindAddress,
		&tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: certificate})
	if err != nil {
		return fmt.Errorf("listen on %s: %w", o.bindAddress, err)
	}
	server := &http.Server{Handler: handler(fetch.New(fetching)), ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout: 2 * time.Minute}
	stopped := make(chan error, 1)
	go func() {
		<-ctx.Done()
		// A call ends within the fetch's own time, so the calls in flight get that long.
		grace, cancel := context.WithTimeout(context.Background(), fetching.Timeout+5*time.Second)
		defer cancel()
		stopped <- server.Shutdown(grace)
	}()
	slog.Info("Starting the advisories server", "address", o.bindAddress, "allowedDomains", fetching.Domains)
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-stopped
}
