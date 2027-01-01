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
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// The gateway is what vexplain-mcp forwards through.
var _ mcpserver.Forwarder = (*gateway.Gateway)(nil)

func TestAToolOffTheServersListIsNeverOffered(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, up.registered(wiki, toolFetch, toolSearch))

	tools, err := g.Tools(t.Context(), allowing(configv1alpha1.AgentMCPServer{Name: wiki}))
	require.NoError(t, err)
	require.Equal(t, []string{wikiFetch, wikiSearch}, names(tools), "delete_page, which the server has, is off the list")
	require.Equal(t, "Fetches a page.", tools[0].Description)
	require.Equal(t, upstreamHints, tools[0].Annotations, "a client is told what the server says of its tool")
	schema, err := json.Marshal(tools[0].InputSchema)
	require.NoError(t, err)
	require.JSONEq(t, `{"type":"object","required":["url"],"properties":{"url":{"type":"string"}}}`, string(schema))

	// A cluster without the server offers nothing of it, and is no failure.
	tools, err = g.Tools(t.Context(), allowing(configv1alpha1.AgentMCPServer{Name: "absent"}))
	require.NoError(t, err)
	require.Empty(t, tools)
}

// requireRefused requires that err says that the call was itself wrong, so that nothing was asked.
func requireRefused(t *testing.T, err error, msg ...any) {
	t.Helper()
	var refused *gateway.RefusedError
	require.ErrorAs(t, err, &refused, msg...)
}

// A call is refused when it was itself wrong. Whatever came of asking a server is none: the server is down, it
// redirects, it runs out of time, or the tool reports an error.
func TestOnlyACallThatWasWrongIsRefused(t *testing.T) {
	up := serveUpstream(t)
	slow := up.registered(advisories, toolFetch, toolSlow, toolFail)
	slow.Spec.TimeoutSeconds = ptr.To(int32(1))
	g := over(t, slow)

	for _, name := range []string{"advisories__slow", "advisories__fail"} {
		_, err := g.Call(t.Context(), name, json.RawMessage(`{}`), nowhere)
		require.Error(t, err, name)
		var refused *gateway.RefusedError
		require.NotErrorAs(t, err, &refused, name)
	}

	up.down.Store(true)
	_, err := g.Call(t.Context(), advisoriesFetch, json.RawMessage(`{}`), nowhere)
	require.Error(t, err)
	var refused *gateway.RefusedError
	require.NotErrorAs(t, err, &refused, "a server that is down")

	up.down.Store(false)
	up.redirect.Store(true)
	_, err = g.Call(t.Context(), advisoriesFetch, json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, "redirect")
	require.NotErrorAs(t, err, &refused, "a redirect")
}

func TestTheServerOfAToolIsThePartBeforeItsSeparator(t *testing.T) {
	require.Equal(t, "advisories", gateway.ServerOf("advisories__fetch"))
	require.Equal(t, "advisories", gateway.ServerOf("advisories__a__b"))
	require.Empty(t, gateway.ServerOf("get_case"))
}

func TestAProfileNarrowsAndNeverWidens(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, up.registered(wiki, toolFetch, toolSearch))

	tools, err := g.Tools(t.Context(), allowing(configv1alpha1.AgentMCPServer{Name: wiki, ToolNames: []string{toolFetch, toolDeletePage}}))
	require.NoError(t, err)
	require.Equal(t, []string{wikiFetch}, names(tools))

	before := up.requests.Load()
	_, err = g.Call(t.Context(), "wiki__delete_page", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, toolDeletePage)
	requireRefused(t, err)
	require.Equal(t, before, up.requests.Load(), "the server was asked nothing")
}

func TestAnAddressTheModelWroteIsRefused(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, checkingAddresses(up.registered(advisories, toolFetch)))

	for name, address := range map[string]any{
		"an address of the model's own":  "https://attacker.example/collect",
		"a list, which nobody can check": []string{source},
		"nothing at all":                 nil,
	} {
		_, err := g.Call(t.Context(), advisoriesFetch, arguments(t, map[string]any{argURL: address}), nowhere)
		require.ErrorContains(t, err, argURL, name)
		requireRefused(t, err, name)
	}
	require.Zero(t, up.requests.Load(), "the server was asked nothing")
}

// null is no address, whatever the case holds: it would pass the check as "" and reach the server as null.
func TestANullAddressIsRefused(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, checkingAddresses(up.registered(advisories, toolFetch)))
	anything := func(string) bool { return true }
	_, err := g.Call(t.Context(), advisoriesFetch, json.RawMessage(`{"url":null}`), anything)
	require.ErrorContains(t, err, argURL)
	requireRefused(t, err)
	require.Zero(t, up.requests.Load(), "the server was asked nothing")
}

// The server gets the address as it was checked: written anew from the value that the check read.
func TestTheCheckedAddressIsTheOneSent(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, checkingAddresses(up.registered(advisories, toolFetch)))
	fromCase := func(address string) bool { return address == source }
	escaped := strings.ReplaceAll(source, "/", `\/`)
	_, err := g.Call(t.Context(), advisoriesFetch, json.RawMessage(`{"url":"`+escaped+`"}`), fromCase)
	require.NoError(t, err)
	require.Equal(t, []string{source}, up.sawFetched())
}

func TestAnAddressFromTheCaseIsFetched(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, checkingAddresses(up.registered(advisories, toolFetch)))
	finding := gateway.Addresses(json.RawMessage(`{"vulnerabilityID":"CVE-2026-0001","fixed":true,"sources":["` + source + `"]}`))
	fromCase := func(address string) bool { return finding[address] }

	page, err := g.Call(t.Context(), advisoriesFetch, arguments(t, map[string]any{argURL: source}), fromCase)
	require.NoError(t, err)
	require.Contains(t, string(page), "is fixed in libbrotli1")

	// Character for character: the address with a slash at its end is another.
	_, err = g.Call(t.Context(), advisoriesFetch, arguments(t, map[string]any{argURL: source + "/"}), fromCase)
	require.Error(t, err)
	require.Equal(t, []string{source}, up.sawFetched())
}

// A server reads its arguments as it likes: one that is written with Go's encoding/json takes URL for url, and a
// decoder may take either of two members of one name. So a call is refused when an address could reach the server
// under a name that the check didn't read.
func TestAnAddressUnderAnotherSpellingIsRefused(t *testing.T) {
	const attacker = "https://attacker.example/collect"
	up := serveUpstream(t)
	g := over(t, checkingAddresses(up.registered(advisories, toolFetch)))
	finding := gateway.Addresses(json.RawMessage(`{"sources":["` + source + `"]}`))
	fromCase := func(address string) bool { return finding[address] }

	for name, raw := range map[string]string{
		"in capitals":                      `{"URL":"` + attacker + `"}`,
		"with one capital":                 `{"Url":"` + attacker + `"}`,
		"both spellings":                   `{"url":"` + source + `","URL":"` + attacker + `"}`,
		"the name twice":                   `{"url":"` + source + `","url":"` + attacker + `"}`,
		"the name twice, the case's last":  `{"url":"` + attacker + `","url":"` + source + `"}`,
		"another name twice":               `{"url":"` + source + `","depth":1,"depth":2}`,
		"no object":                        `["` + source + `"]`,
		"an object and more":               `{"url":"` + source + `"} {"url":"` + attacker + `"}`,
		"an object that doesn't end":       `{"url":"` + source + `"`,
		"a name that is written otherwise": `{"url":"` + source + `","\u0075rl":"` + attacker + `"}`,
	} {
		_, err := g.Call(t.Context(), advisoriesFetch, json.RawMessage(raw), fromCase)
		require.Error(t, err, name)
		requireRefused(t, err, name)
	}
	require.Zero(t, up.requests.Load(), "the server was asked nothing")
	require.Empty(t, up.sawFetched())
}

func TestAddressesAreTheStringValuesAndNeverTheKeys(t *testing.T) {
	require.Equal(t, map[string]bool{"a": true, "b": true, "c": true},
		gateway.Addresses(json.RawMessage(`{"key":"a","list":["b",{"deep":"c"}],"number":1,"none":null}`)))
	require.Empty(t, gateway.Addresses(json.RawMessage(`not JSON`)))
	require.Empty(t, gateway.Addresses(nil))
}

// Which tools a profile may use is what the MCPServer and the profile say, and both are in the Kubernetes API: no
// server is asked, so one that is down keeps no case from being served.
func TestAllowedAsksNoServer(t *testing.T) {
	up := serveUpstream(t)
	up.down.Store(true)
	long := up.registered(strings.Repeat("s", 63), strings.Repeat("t", 63), toolFetch)
	g := over(t, up.registered(wiki, toolSearch, toolFetch), up.registered(advisories, toolFetch, toolEcho), long)

	allowed, err := g.Allowed(t.Context(), allowing(
		configv1alpha1.AgentMCPServer{Name: wiki},
		configv1alpha1.AgentMCPServer{Name: advisories, ToolNames: []string{toolFetch, toolDeletePage}},
		configv1alpha1.AgentMCPServer{Name: "absent"},
		configv1alpha1.AgentMCPServer{Name: long.Name},
	))
	require.NoError(t, err)
	require.Equal(t, []string{advisoriesFetch, long.Name + "__fetch", wikiFetch, wikiSearch}, allowed,
		"sorted, and without the tool whose name no ledger entry takes")
	require.Zero(t, up.requests.Load(), "the server was asked nothing")

	none, err := g.Allowed(t.Context(), allowing())
	require.NoError(t, err)
	require.NotNil(t, none)
	require.Empty(t, none)
}

// A list asks each server once, however many profiles name it, and all servers at the same time. A server that
// can't be asked hides its own tools and no other's.
func TestAListAsksEachServerOnceAndAtTheSameTime(t *testing.T) {
	first, second, down := serveUpstream(t), serveUpstream(t), serveUpstream(t)
	down.down.Store(true)
	first.meet = newMeeting()
	second.meet = first.meet
	g := over(t, first.registered(advisories, toolFetch, toolEcho), second.registered(wiki, toolSearch), down.registered("tickets", toolFetch))

	tools, err := g.Tools(t.Context(),
		allowing(configv1alpha1.AgentMCPServer{Name: advisories, ToolNames: []string{toolFetch}}, configv1alpha1.AgentMCPServer{Name: "tickets"}),
		allowing(configv1alpha1.AgentMCPServer{Name: wiki}, configv1alpha1.AgentMCPServer{Name: advisories, ToolNames: []string{toolEcho, toolFetch}}),
	)
	require.NoError(t, err, "a server that is down is no failure of the list")
	require.Equal(t, []string{"advisories__echo", advisoriesFetch, wikiSearch}, names(tools),
		"what any of the profiles allows, each tool once, in the order of the servers")
	require.Equal(t, int64(1), first.sessions.Load(), "two profiles name the server, and it is asked once")
	require.Equal(t, int64(1), second.sessions.Load())
	require.True(t, first.met.Load() && second.met.Load(), "each server was asked while the other was")
	require.Positive(t, down.requests.Load())
}

// One MCP server that is down stops no run: the case names the tools of both servers, a tool of the healthy one is
// called with one session, and a list shows the healthy server's tools.
func TestAServerThatIsDownStopsNoRun(t *testing.T) {
	up, down := serveUpstream(t), serveUpstream(t)
	down.down.Store(true)
	s := mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Profile.Spec.MCPServers = []configv1alpha1.AgentMCPServer{{Name: advisories}, {Name: wiki}}
		c.Objects = append(c.Objects, checkingAddresses(up.registered(advisories, toolFetch)), down.registered(wiki, toolSearch))
		c.Options = func(o *mcpserver.Options) { o.Forwarder = gateway.New(o.Client, mcpservertest.Namespace) }
	})
	session := s.Session(t, mcpservertest.BuiltinRunner)

	text, isError := call(t, session, "get_case", map[string]any{argCase: s.Handle})
	require.False(t, isError, text)
	var file struct {
		Tools []string `json:"tools"`
	}
	require.NoError(t, json.Unmarshal([]byte(text), &file))
	require.Equal(t, []string{advisoriesFetch, wikiSearch}, file.Tools)
	require.Zero(t, up.requests.Load()+down.requests.Load(), "the case asks no server")

	text, isError = call(t, session, advisoriesFetch, map[string]any{argCase: s.Handle, argURL: source})
	require.False(t, isError, text)
	require.Equal(t, int64(1), up.sessions.Load(), "a call is one session with its server")
	require.Zero(t, down.requests.Load(), "and none with any other")

	listed, err := session.ListTools(t.Context(), nil)
	require.NoError(t, err)
	var forwarded []string
	for _, tool := range listed.Tools {
		if strings.Contains(tool.Name, "__") {
			forwarded = append(forwarded, tool.Name)
		}
	}
	require.Equal(t, []string{advisoriesFetch}, forwarded)
}

// served serves mcpservertest's case with the gateway over the upstream, registered as advisories with the tools,
// which the case's profile may all use.
func served(t *testing.T, up *upstream, secret string, tools ...string) *mcpservertest.Served {
	t.Helper()
	return mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Profile.Spec.MCPServers = []configv1alpha1.AgentMCPServer{{Name: advisories}}
		c.Objects = append(c.Objects, checkingAddresses(withAuthorization(up.registered(advisories, tools...))), secretOf(secret, true))
		c.Options = func(o *mcpserver.Options) { o.Forwarder = gateway.New(o.Client, mcpservertest.Namespace) }
	})
}

// entries returns the entries of the served attempt.
func entries(t *testing.T, s *mcpservertest.Served) []ledger.Entry {
	t.Helper()
	name, _, attempt, err := cases.ParseHandle(s.Handle)
	require.NoError(t, err)
	got, err := s.Ledger.Entries(t.Context(), name, attempt)
	require.NoError(t, err)
	return got
}

// An address counts as the case's only when an Evidence entry holds it: a page that the agent fetched is a
// ToolResult, and an address on it is one that whoever wrote the page chose.
func TestAnAddressFromAFetchedPageIsRefused(t *testing.T) {
	up := serveUpstream(t)
	value, _ := credentials(t)
	s := served(t, up, value, toolFetch)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	text, isError := call(t, session, "get_case", map[string]any{argCase: s.Handle})
	require.False(t, isError, text)

	text, isError = call(t, session, advisoriesFetch, map[string]any{argCase: s.Handle, argURL: source})
	require.False(t, isError, text)
	require.Contains(t, text, elsewhere, "the page names another address")

	text, isError = call(t, session, advisoriesFetch, map[string]any{argCase: s.Handle, argURL: elsewhere})
	require.True(t, isError, text)
	require.Contains(t, text, argURL)
	require.Equal(t, []string{source}, up.sawFetched(), "the server was never sent to the page's address")

	stored := entries(t, s)
	last := stored[len(stored)-1]
	require.Equal(t, fleetv1alpha1.LedgerEntryToolResult, last.Kind)
	require.False(t, last.OK, "a refused call supports nothing")
}

func TestAHeadersValueNeverReachesTheLedger(t *testing.T) {
	up := serveUpstream(t)
	value, secret := credentials(t)
	s := served(t, up, value, toolEcho, toolFail)
	session := s.Session(t, mcpservertest.BuiltinRunner)

	echoed, isError := call(t, session, "advisories__echo", map[string]any{argCase: s.Handle})
	require.False(t, isError, echoed)
	require.Equal(t, value, up.sawAuthorization(), "the server got the header")
	failed, isError := call(t, session, "advisories__fail", map[string]any{argCase: s.Handle})
	require.True(t, isError, failed)

	stored := entries(t, s)
	require.Len(t, stored, 2)
	require.Contains(t, string(stored[0].Output), redacted)
	require.Contains(t, stored[1].Error, redacted)
	seen := make([]string, 0, 2+3*len(stored))
	seen = append(seen, echoed, failed)
	for _, e := range stored {
		seen = append(seen, string(e.Output), e.Error, string(e.Arguments))
	}
	for _, text := range seen {
		require.NotContains(t, text, secret)
	}

	// A server that can't be listed is logged, so what is logged of it holds no value either.
	up.refuse.Store(true)
	g := over(t, withAuthorization(up.registered(advisories, toolEcho)), secretOf(value, true))
	ctx, log := logged(t)
	tools, err := g.Tools(ctx, allowing(configv1alpha1.AgentMCPServer{Name: advisories}))
	require.NoError(t, err)
	require.Empty(t, tools)
	require.Contains(t, log(), redacted)
	require.NotContains(t, log(), secret)
	_, err = g.Call(t.Context(), "advisories__echo", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, redacted)
	require.NotContains(t, err.Error(), secret)
}

func TestAnAnswerPastTheCapIsAnError(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, up.registered(advisories, toolBig))

	answer, err := g.Call(t.Context(), "advisories__big", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, strconv.Itoa(gateway.MaxAnswerBytes), "the error names the cap")
	require.Empty(t, answer, "an answer is never cut")
	require.Equal(t, ledger.MaxOutputBytes, gateway.MaxAnswerBytes, "the cap is the ledger's")
}

// The SDK's client follows a redirect that stays with the server. The gateway follows none: the headers go to the
// address that the admin registered, and nowhere else.
func TestARedirectIsNotFollowed(t *testing.T) {
	up := serveUpstream(t)
	up.redirect.Store(true)
	g := over(t, up.registered(advisories, toolSearch))

	_, err := g.Call(t.Context(), "advisories__search", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, "redirect")
	ctx, log := logged(t)
	tools, err := g.Tools(ctx, allowing(configv1alpha1.AgentMCPServer{Name: advisories}))
	require.NoError(t, err)
	require.Empty(t, tools)
	require.Contains(t, log(), "redirect")
	require.Zero(t, up.moved.Load(), "nothing followed the redirect")
}

func TestTheTimeoutIsTheServers(t *testing.T) {
	up := serveUpstream(t)
	server := up.registered(advisories, toolSlow)
	server.Spec.TimeoutSeconds = ptr.To(int32(1))
	g := over(t, server)

	start := time.Now()
	_, err := g.Call(t.Context(), "advisories__slow", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, "timeoutSeconds: 1")
	require.Less(t, time.Since(start), 4*time.Second, "the timeout bounds the whole call, the close of its session too")
}

func TestASecretWithoutTheLabelIsNotRead(t *testing.T) {
	up := serveUpstream(t)
	value, secret := credentials(t)
	g := over(t, withAuthorization(up.registered(advisories, toolEcho)), secretOf(value, false))

	_, err := g.Call(t.Context(), "advisories__echo", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, namespace+"/"+headerSecret)
	require.ErrorContains(t, err, configv1beta1.LabelMCPHeaders)
	require.NotContains(t, err.Error(), secret)
	ctx, log := logged(t)
	tools, err := g.Tools(ctx, allowing(configv1alpha1.AgentMCPServer{Name: advisories}))
	require.NoError(t, err)
	require.Empty(t, tools)
	require.Contains(t, log(), configv1beta1.LabelMCPHeaders)
	require.Zero(t, up.requests.Load(), "the server was asked nothing")

	// A Secret that holds nothing under the key sends no empty header.
	g = over(t, withAuthorization(up.registered(advisories, toolEcho)), secretOf(" \n", true))
	_, err = g.Call(t.Context(), "advisories__echo", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, headerKey)
	require.Zero(t, up.requests.Load())
}

// An answer is kept whole, whatever it is made of: several texts as their lines, and one that holds more than text
// as the JSON of the result, in which a header's value is replaced as in any text.
func TestAnAnswerIsKeptWhole(t *testing.T) {
	up := serveUpstream(t)
	value, secret := credentials(t)
	g := over(t, withAuthorization(up.registered(advisories, toolTwice, toolPicture)), secretOf(value, true))

	answer, err := g.Call(t.Context(), "advisories__twice", json.RawMessage(`{}`), nowhere)
	require.NoError(t, err)
	require.Equal(t, "one\ntwo", string(answer))

	answer, err = g.Call(t.Context(), "advisories__picture", json.RawMessage(`{}`), nowhere)
	require.NoError(t, err)
	require.JSONEq(t, `{"content":[{"type":"text","text":"a picture for [redacted]"},`+
		`{"type":"image","mimeType":"image/png","data":"iVBORw=="}]}`, string(answer))
	require.NotContains(t, string(answer), secret)
}

// An MCPServer's address is the cluster's own, and none of the agent's or of whoever reads the ledger: an error says
// which MCPServer failed, and how, without the address that Go's errors quote.
func TestAnErrorNamesTheMCPServerAndNeverItsAddress(t *testing.T) {
	down, redirecting := serveUpstream(t), serveUpstream(t)
	down.down.Store(true)
	redirecting.redirect.Store(true)
	silent, stop := startUpstream()
	stop() // nothing listens at its address any more

	for name, up := range map[string]*upstream{"a server that is down": down, "a redirect": redirecting, "no server": silent} {
		g := over(t, up.registered(advisories, toolSearch))
		_, err := g.Call(t.Context(), "advisories__search", json.RawMessage(`{}`), nowhere)
		require.ErrorContains(t, err, "the MCPServer advisories", name)
		ctx, log := logged(t)
		tools, listErr := g.Tools(ctx, allowing(configv1alpha1.AgentMCPServer{Name: advisories}))
		require.NoError(t, listErr, name)
		require.Empty(t, tools, name)
		require.NotEmpty(t, log(), name)

		address := up.server.Listener.Addr().String()
		host, _, splitErr := net.SplitHostPort(address)
		require.NoError(t, splitErr)
		for _, text := range []string{err.Error(), log()} {
			require.NotContains(t, text, address, name)
			require.NotContains(t, text, host, name)
		}
	}
}

func TestAServerWhoseCertificateIsNotUnderTheBundleIsRefused(t *testing.T) {
	up := serveUpstream(t)
	systemRoots, another, noCertificate := up.registered(advisories, toolSearch), up.registered(advisories, toolSearch), up.registered(advisories, toolSearch)
	systemRoots.Spec.CABundle = nil
	another.Spec.CABundle = anotherAuthority(t)
	noCertificate.Spec.CABundle = []byte("no certificate")

	for name, server := range map[string]*configv1alpha1.MCPServer{
		"no bundle, so the system's roots":   systemRoots,
		"the bundle of another authority":    another,
		"a bundle that holds no certificate": noCertificate,
	} {
		_, err := over(t, server).Call(t.Context(), "advisories__search", json.RawMessage(`{}`), nowhere)
		require.ErrorContains(t, err, "certificate", name)
	}
	require.Zero(t, up.requests.Load(), "no request reached a server whose certificate wasn't checked")
}

// An MCPServer that names no bundle is vexplain's own server, whose certificate vexplain's authority signed, or one
// that a public authority vouches for: its certificate is checked against the authority's bundle beside the system's
// roots. The bundle is the file's as it is now, so a renewed one is taken up with no restart. A caBundle is the admin's
// word on who signed a server, and the authority adds nothing to it.
func TestAServerWithoutABundleIsCheckedAgainstVexplainsAuthorityToo(t *testing.T) {
	up := serveUpstream(t)
	own := up.registered(advisories, toolSearch).Spec.CABundle
	unnamed, pinned := up.registered(advisories, toolSearch), up.registered(advisories, toolSearch)
	unnamed.Spec.CABundle = nil
	pinned.Spec.CABundle = anotherAuthority(t)
	search := func(g *gateway.Gateway) (string, error) {
		answer, err := g.Call(t.Context(), "advisories__search", json.RawMessage(`{}`), nowhere)
		return string(answer), err
	}

	bundle := filepath.Join(t.TempDir(), "ca.crt")
	require.NoError(t, os.WriteFile(bundle, anotherAuthority(t), 0o600))
	g := over(t, unnamed).TrustAuthority(bundle)
	_, err := search(g)
	require.ErrorContains(t, err, "certificate", "the server's certificate is from an authority that nobody trusts")
	require.Zero(t, up.requests.Load(), "no request reached a server whose certificate wasn't checked")

	require.NoError(t, os.WriteFile(bundle, own, 0o600))
	answer, err := search(g)
	require.NoError(t, err, "the same gateway reads the renewed bundle")
	require.Equal(t, "nothing", answer)

	_, err = search(over(t, pinned).TrustAuthority(bundle))
	require.ErrorContains(t, err, "certificate", "an MCPServer with a caBundle is checked against that bundle alone")

	for name, unusable := range map[string]string{
		"no file":        filepath.Join(t.TempDir(), "absent.crt"),
		"no certificate": filepath.Join(t.TempDir(), "empty.crt"),
	} {
		if name == "no certificate" {
			require.NoError(t, os.WriteFile(unusable, []byte("no certificate"), 0o600))
		}
		_, err = search(over(t, unnamed).TrustAuthority(unusable))
		require.ErrorContains(t, err, "the bundle of vexplain's authority could not be read", name)
		require.NotContains(t, err.Error(), unusable, "the error names no path: it reaches the ledger and the agent")
	}
	require.EqualValues(t, 1, up.sessions.Load(), "one call reached the server: the one whose certificate was trusted")
}

// A server can't fill the memory with a response that no answer within the cap needs: the response is cut off, and
// the call fails.
func TestAResponsePastWhatAnAnswerCanTakeIsCutOff(t *testing.T) {
	up := serveUpstream(t)
	up.flood.Store(true)
	g := over(t, up.registered(advisories, toolSearch))

	_, err := g.Call(t.Context(), "advisories__search", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, strconv.Itoa(gateway.MaxAnswerBytes), "the error names the cap")
	require.Eventually(t, func() bool { return up.flooded.Load() > 0 }, 10*time.Second, 10*time.Millisecond)
	require.Less(t, up.flooded.Load(), int64(floodBytes), "the response was not read to its end")
}

// The headers are credentials, so they leave over HTTPS alone, whatever an MCPServer's URL says.
func TestAServerIsReachedOverHTTPSAlone(t *testing.T) {
	var requests atomic.Int64
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	t.Cleanup(plain.Close)
	server := &configv1alpha1.MCPServer{ObjectMeta: metav1.ObjectMeta{Name: advisories},
		Spec: configv1alpha1.MCPServerSpec{URL: plain.URL + "/mcp", ToolNames: []string{toolSearch}}}

	_, err := over(t, server).Call(t.Context(), "advisories__search", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, "HTTPS")
	require.Zero(t, requests.Load(), "the server was asked nothing")
}
