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

// Package fetch reads one public advisory page for the advisories server's tool, and turns it into text (text.go).
//
// It is what goes to the internet when an agent asks, so it checks every URL, the first and each redirect's, before
// it connects: https only, a host on the allowlist, no IP address, no user, port 443. It connects to a public address
// alone, whatever a name resolves to, so that no name leads into the cluster. It sends no credential, reads at most
// MaxBytes and gives up after Timeout. Anyone can write a page, so a page is external evidence, and every error is in
// fixed words that repeat nothing of a URL or a page. Behind a proxy, every page goes through it, and the check of the
// address is the proxy's: the proxy resolves the names.
package fetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/html/charset"
	"golang.org/x/net/http/httpproxy"

	"github.com/bedag/vexplain/sdk/hosts"
)

const (
	// maxRedirects is how many redirects a fetch follows.
	maxRedirects = 5
	// DefaultMaxBytes and DefaultTimeoutSeconds are the limits of a server whose flags don't say.
	DefaultMaxBytes       = 1 << 20
	DefaultTimeoutSeconds = 20
)

// Options configure a Fetcher.
type Options struct {
	// Domains are the hosts that a fetch may reach, as hosts.Domains returns them.
	Domains []string
	// MaxBytes is the most bytes of a page that a fetch reads, and of its text: a page beyond is cut, and says so.
	MaxBytes int64
	// Timeout is how long one fetch may take, with its redirects and the whole page.
	Timeout time.Duration
	// Version is the server's version, which the requests name as their agent.
	Version string
	// Proxy is the proxy that the requests go through. Nil means the environment's: HTTPS_PROXY and NO_PROXY. Without
	// an HTTPS proxy, a fetch connects directly, to public addresses alone.
	Proxy *httpproxy.Config
	// Transport makes the requests. Nil means one made from Proxy. A test passes its own.
	Transport *http.Transport
}

// Fetcher fetches pages from the hosts on its allowlist.
type Fetcher struct {
	opts   Options
	client *http.Client
}

// Page is a page as the tool answers it.
type Page struct {
	// URL is the address of the page that was read, after any redirect.
	URL string `json:"url"`
	// Status is the HTTP status of the answer.
	Status int `json:"status"`
	// ContentType is the media type of the page.
	ContentType string `json:"contentType"`
	// Text is the page's text: what a browser shows, with the text of links but not their URLs.
	Text string `json:"text"`
	// Truncated says that the page was longer than the server reads, and the text is its start.
	Truncated bool `json:"truncated"`
}

// failure is why a fetch got no page, in fixed words.
type failure string

func (f failure) Error() string { return string(f) }

// errInside is the error of a connection to an address that is not public.
const errInside failure = "the host's name resolves to an address that is not public"

// errNotProxied is the error of a host that NO_PROXY leaves out while a proxy is set: it would be reached directly,
// without the check of its address.
const errNotProxied failure = "the host is left out of the proxy, through which every page must go"

// inside are the ranges that the internet doesn't route and that the standard library doesn't name: the space that
// carriers share, which some clusters give their pods, "this network", the benchmarking networks, the reserved class E,
// IPv6's deprecated site-local addresses, and its deprecated IPv4-compatible ones, which a stack may reach as the IPv4
// address that they wrap.
var inside = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("fec0::/10"), netip.MustParsePrefix("::/96"),
}

// nat64 is the well-known prefix through which a cluster of IPv6 alone reaches IPv4 hosts: its last 32 bits are one.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Public reports whether the internet routes the address: it is no loopback, private, link-local, carrier-shared,
// multicast, unspecified or reserved address, nor one of those written as an IPv4 address inside an IPv6 one or
// behind the NAT64 prefix.
func Public(addr netip.Addr) bool {
	addr = addr.Unmap()
	if nat64.Contains(addr) {
		wrapped := addr.As16()
		addr = netip.AddrFrom4([4]byte(wrapped[12:]))
	}
	return addr.IsGlobalUnicast() && !addr.IsPrivate() &&
		!slices.ContainsFunc(inside, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// publicOnly lets a socket connect to a public address alone. The dialer calls it with the address that the
// connection is made to, once the name is resolved, so the address that is checked is the one that is reached: no
// second resolution can answer otherwise.
func publicOnly(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil || !Public(to.Addr()) {
		return errInside
	}
	return nil
}

// New returns a fetcher. It trusts its options: the server checks its flags before it makes one.
func New(opts Options) *Fetcher {
	if opts.Transport == nil {
		proxy := opts.Proxy
		if proxy == nil {
			proxy = httpproxy.FromEnvironment()
		}
		opts.Transport = transport(proxy)
	}
	f := &Fetcher{opts: opts}
	// The client holds no cookie jar, and a request carries no credential.
	f.client = &http.Client{Transport: opts.Transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return hosts.Refusal("the page redirects more than 5 times")
		}
		return hosts.Check(opts.Domains, req.URL)
	}}
	return f
}

// transport connects directly, to public addresses alone, unless the proxy has an HTTPS proxy: then every request
// goes through that proxy, which resolves the names and so makes the check of the address its own. The allowlist
// still decides which hosts are asked for, either way.
func transport(proxy *httpproxy.Config) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	if proxy.HTTPSProxy == "" {
		t.Proxy = nil
		dialer.Control = publicOnly
	} else {
		through := proxy.ProxyFunc()
		t.Proxy = func(req *http.Request) (*url.URL, error) {
			u, err := through(req.URL)
			if err == nil && u == nil {
				return nil, errNotProxied
			}
			return u, err
		}
		t.OnProxyConnectResponse = func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
			if resp.StatusCode < 200 || resp.StatusCode > 299 {
				return failure(fmt.Sprintf("the proxy refused the host, with HTTP status %d", resp.StatusCode))
			}
			return nil
		}
	}
	t.DialContext = dialer.DialContext
	return t
}

// Fetch returns the page of the URL: its text, at most MaxBytes, which says whether it was cut. A URL that the check
// refuses is an error before any connection, and so is a redirect to one before it is followed. A page that isn't
// there, one that takes longer than Timeout, one that isn't text and any other answer than a page are errors too,
// each in fixed words. The error of a context that ended is the context's.
func (f *Fetcher) Fetch(ctx context.Context, rawURL string) (Page, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return Page{}, failure("the URL can't be read")
	}
	if err := hosts.Check(f.opts.Domains, u); err != nil {
		return Page{}, err
	}

	timed, cancel := context.WithTimeout(ctx, f.opts.Timeout)
	defer cancel()
	page, err := f.get(timed, u)
	var refused hosts.Refusal
	var failed failure
	switch {
	case err == nil:
		return page, nil
	case ctx.Err() != nil:
		return Page{}, ctx.Err()
	case errors.As(err, &refused):
		return Page{}, failure("a redirect: " + refused.Error())
	case errors.As(err, &failed):
		return Page{}, failed
	case timed.Err() != nil:
		return Page{}, failure(fmt.Sprintf("the page took longer than %d seconds", int(f.opts.Timeout.Seconds())))
	}
	// The error names the host and its addresses: the admin's to read, never the agent's.
	slog.Info("A fetch failed", "host", u.Hostname(), "error", err)
	return Page{}, failure(causeOf(err))
}

// causeOf says, in fixed words, which step of the request failed. The error's own text names the host and its
// address, which the agent never sees.
func causeOf(err error) string {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var op *net.OpError
	switch {
	case errors.As(err, &dns) && dns.IsNotFound:
		return "the host's name does not resolve"
	case errors.As(err, &cert):
		return "the host's certificate is not trusted"
	case errors.As(err, &op):
		return "the host could not be reached"
	}
	return "the page could not be fetched"
}

// get gets the page, checking each redirect before it follows it, and reads at most MaxBytes of it.
func (f *Fetcher) get(ctx context.Context, u *url.URL) (Page, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Page{}, err
	}
	req.Header.Set("User-Agent", "vexplain-advisories/"+f.opts.Version)
	req.Header.Set("Accept", "text/html, application/json;q=0.9")
	resp, err := f.client.Do(req)
	if err != nil {
		return Page{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return Page{}, failure("the host has no such page")
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return Page{}, failure(fmt.Sprintf("the host answered with HTTP status %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.opts.MaxBytes+1))
	if err != nil {
		return Page{}, err
	}
	truncated := int64(len(body)) > f.opts.MaxBytes
	body = body[:min(int64(len(body)), f.opts.MaxBytes)]

	header := resp.Header.Get("Content-Type")
	media, _, err := mime.ParseMediaType(header)
	if err != nil {
		header = http.DetectContentType(body)
		media, _, _ = mime.ParseMediaType(header)
	}
	decoded, err := charset.NewReader(bytes.NewReader(body), header)
	if err != nil {
		return Page{}, err
	}
	var text string
	switch {
	case media == "text/html" || media == "application/xhtml+xml":
		text, err = htmlText(decoded)
	case strings.HasPrefix(media, "text/") || media == "application/json":
		var raw []byte
		raw, err = io.ReadAll(decoded)
		text = collapse(string(raw))
	default:
		return Page{}, failure("the page is not text")
	}
	if err != nil {
		return Page{}, err
	}
	// Decoding can make the text longer than the bytes that it came from.
	if cut := cutBytes(text, int(f.opts.MaxBytes)); len(cut) < len(text) {
		text, truncated = cut, true
	}
	return Page{URL: resp.Request.URL.String(), Status: resp.StatusCode, ContentType: media, Text: text,
		Truncated: truncated}, nil
}
